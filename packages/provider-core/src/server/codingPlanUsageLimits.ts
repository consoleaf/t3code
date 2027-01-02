import type {
  ServerProviderUsageLimits,
  ServerProviderUsageWindow,
} from "@t3tools/contracts/providerUsageLimits";
import * as Digest from "effect/crypto/Digest";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";
import * as Hex from "effect/encoding/Hex";
import * as HttpClient from "effect/http/HttpClient";
import type * as HttpClientError from "effect/http/HttpClientError";
import * as HttpClientRequest from "effect/http/HttpClientRequest";
import * as HttpClientResponse from "effect/http/HttpClientResponse";

import {
  calendarMonthDurationMins,
  clampPercent,
  makeUnavailableUsageLimits,
  makeUsageLimits,
} from "./usageLimits.ts";

// OpenCode's auth.json tags a key "api", an agent's auth.json "api_key" and OpenCode 2's database "key".
const AuthKey = Schema.Struct({
  type: Schema.Literals(["api", "api_key", "key"]),
  key: Schema.String,
});
/** An auth.json maps a provider to its login. */
export const decodeAuthFile = Schema.decodeEffect(
  Schema.fromJsonString(Schema.Record(Schema.String, Schema.Unknown)),
);
export const decodeAuthKey = Schema.decodeUnknownOption(AuthKey);

export interface StoredApiKey {
  readonly integrationId: string;
  readonly key: string;
}

/** Where a provider keeps the keys of the coding plans its models run on. */
export interface PlanCredentials {
  /** Each requested integration's newest stored key. */
  readonly stored: (integrations: {
    readonly ids: readonly string[];
    readonly prefix?: string;
  }) => Effect.Effect<readonly StoredApiKey[]>;
  /** Keys by provider name, as an agent's auth.json lists them. */
  readonly auth: Readonly<Record<string, unknown>>;
}

export interface PlanUsageInput<E = never, R = never> {
  readonly enabled: boolean;
  readonly environment: NodeJS.ProcessEnv;
  readonly credentials: Effect.Effect<PlanCredentials, E, R>;
}

const unavailableUsage = (
  checkedAt: string,
  name: string,
  reason: "unsupported" | "probeFailed",
): ServerProviderUsageLimits =>
  reason === "unsupported"
    ? makeUnavailableUsageLimits({ checkedAt, reason })
    : makeUnavailableUsageLimits({ checkedAt, reason, message: `${name} could not read usage.` });

// Go models are served by the opencode-go provider alone, so its windows never gate other models.
const GO_PROVIDER_IDS = ["opencode-go"];
const UsageWindow = Schema.Struct({
  percent: Schema.Finite,
  resetsAt: Schema.DateTimeUtcFromString,
});
const UsageResponse = Schema.Struct({
  usage: Schema.Struct({ rolling: UsageWindow, weekly: UsageWindow, monthly: UsageWindow }),
});

/** Reads OpenCode Go's windows with the first of `keys` that its usage endpoint accepts. */
export const readGoUsageLimits = Effect.fn("readGoUsageLimits")(function* (
  keys: readonly string[],
) {
  const checkedAt = DateTime.formatIso(yield* DateTime.now);
  const first = keys[0];
  if (first === undefined) return unavailableUsage(checkedAt, "OpenCode Go", "unsupported");

  return yield* Effect.gen(function* () {
    const client = yield* HttpClient.HttpClient;
    const readUsage = (key: string) =>
      client.execute(
        HttpClientRequest.get("https://opencode.ai/zen/go/v1/usage").pipe(
          HttpClientRequest.bearerToken(key),
        ),
      );
    let apiKey = first;
    let response = yield* readUsage(apiKey);
    for (const key of keys.slice(1)) {
      if (response.status !== 401 && response.status !== 403) break;
      apiKey = key;
      response = yield* readUsage(apiKey);
    }
    // A valid Zen key can exist without a Go subscription.
    if (response.status === 403) return unavailableUsage(checkedAt, "OpenCode Go", "unsupported");
    const body = yield* HttpClientResponse.filterStatusOk(response).pipe(
      Effect.flatMap(HttpClientResponse.schemaBodyJson(UsageResponse)),
    );
    const windows: ServerProviderUsageWindow[] = [
      {
        id: "go_rolling",
        kind: "session",
        label: "Go · Session",
        windowDurationMins: 5 * 60,
        providerIds: GO_PROVIDER_IDS,
        usedPercent: clampPercent(body.usage.rolling.percent),
        resetsAt: DateTime.formatIso(body.usage.rolling.resetsAt),
      },
      {
        id: "go_weekly",
        kind: "weekly",
        label: "Go · Weekly",
        windowDurationMins: 7 * 24 * 60,
        providerIds: GO_PROVIDER_IDS,
        usedPercent: clampPercent(body.usage.weekly.percent),
        resetsAt: DateTime.formatIso(body.usage.weekly.resetsAt),
      },
      {
        id: "go_monthly",
        kind: "monthly",
        label: "Go · Monthly",
        windowDurationMins: calendarMonthDurationMins(body.usage.monthly.resetsAt),
        providerIds: GO_PROVIDER_IDS,
        usedPercent: clampPercent(body.usage.monthly.percent),
        resetsAt: DateTime.formatIso(body.usage.monthly.resetsAt),
      },
    ];
    const digest = yield* Digest.Digest;
    // Unkeyed hashes match across environments; random Go keys resist offline guessing.
    const credentialFingerprint = yield* digest
      .digest(Digest.sha256, new TextEncoder().encode(`opencode-go\0${apiKey}`))
      .pipe(Effect.map(Hex.encode), Effect.orDie);
    return {
      ...makeUsageLimits({ checkedAt, windows }),
      credentialFingerprint,
    };
  }).pipe(
    Effect.timeout("5 seconds"),
    Effect.orElseSucceed(() => unavailableUsage(checkedAt, "OpenCode Go", "probeFailed")),
  );
});

/** Windows on success; "rejected" moves on to the next key, "invalid" is the account's own answer. */
type UsageRead = readonly ServerProviderUsageWindow[] | "rejected" | "invalid";

export interface UsagePlan {
  readonly name: string;
  readonly integrations: { readonly ids: readonly string[]; readonly prefix?: string };
  /** auth.json entries and environment variables, tried after the stored keys in this order. */
  readonly authKeys: readonly string[];
  readonly envKeys: readonly string[];
  /** Providers the plan covers when nothing ties its key to one. */
  readonly providerIds: readonly string[];
  readonly read: (
    key: string,
    client: HttpClient.HttpClient,
  ) => Effect.Effect<UsageRead, HttpClientError.HttpClientError | Schema.SchemaError>;
}

interface PlanKey {
  readonly key: string;
  /** Integrations holding this key; they name the providers whose models spend its quota. */
  readonly integrationIds: readonly string[];
}

const readAccepted = <A>(
  client: HttpClient.HttpClient,
  request: HttpClientRequest.HttpClientRequest,
  Body: Schema.Codec<A, unknown>,
  toRead: (body: A) => UsageRead,
): Effect.Effect<UsageRead, HttpClientError.HttpClientError | Schema.SchemaError> =>
  client
    .execute(request)
    .pipe(
      Effect.flatMap((response) =>
        response.status === 401 || response.status === 403
          ? Effect.succeed<UsageRead>("rejected")
          : HttpClientResponse.filterStatusOk(response).pipe(
              Effect.flatMap(HttpClientResponse.schemaBodyJson(Body)),
              Effect.map(toRead),
            ),
      ),
    );

const formatZaiResetTime = (ms: number | null | undefined): string | undefined => {
  if (ms === null || ms === undefined || !Number.isFinite(ms) || ms <= 0) return undefined;
  return DateTime.formatIso(DateTime.makeUnsafe(Math.round(ms)));
};

const ZaiLimit = Schema.Struct({
  type: Schema.String,
  unit: Schema.optionalKey(Schema.NullOr(Schema.Finite)),
  percentage: Schema.Finite,
  nextResetTime: Schema.optionalKey(Schema.NullOr(Schema.Finite)),
});
const ZaiUsageResponse = Schema.Struct({
  code: Schema.optionalKey(Schema.Finite),
  msg: Schema.optionalKey(Schema.String),
  success: Schema.optionalKey(Schema.Boolean),
  data: Schema.optionalKey(
    Schema.NullOr(
      Schema.Struct({
        limits: Schema.optionalKey(Schema.NullOr(Schema.Array(ZaiLimit))),
      }),
    ),
  ),
  limits: Schema.optionalKey(Schema.NullOr(Schema.Array(ZaiLimit))),
});

export const zaiPlan: UsagePlan = {
  name: "Z.ai",
  integrations: { ids: ["zai-coding-plan", "zai"] },
  authKeys: ["zai-coding-plan", "zai"],
  envKeys: ["ZAI_CODING_PLAN_API_KEY", "ZAI_API_KEY"],
  providerIds: ["zai-coding-plan", "zai"],
  read: (key, client) =>
    // Z.ai's monitor endpoint expects the raw API key in Authorization without a Bearer prefix.
    readAccepted(
      client,
      HttpClientRequest.get("https://api.z.ai/api/monitor/usage/quota/limit").pipe(
        HttpClientRequest.setHeader("Authorization", key),
        HttpClientRequest.setHeader("Content-Type", "application/json"),
      ),
      ZaiUsageResponse,
      (body) => {
        // Z.ai reports refusals, such as an unknown key, inside a successful response.
        if (body.success === false || (body.code !== undefined && body.code >= 400))
          return "invalid";
        const limits = body.data?.limits ?? body.limits;
        if (!limits) return "invalid";
        const windows: ServerProviderUsageWindow[] = [];
        for (const limit of limits) {
          const resetsAt = formatZaiResetTime(limit.nextResetTime);
          const isQuotaWindow = limit.type === "TOKENS_LIMIT" || limit.type === "CREDIT_LIMIT";
          const spent = {
            usedPercent: clampPercent(limit.percentage),
            ...(resetsAt ? { resetsAt } : {}),
          };
          if (isQuotaWindow && limit.unit === 3) {
            windows.push({
              id: "zai_rolling",
              kind: "session",
              label: "Z.ai · 5h",
              windowDurationMins: 5 * 60,
              ...spent,
            });
          } else if (isQuotaWindow && limit.unit === 6) {
            windows.push({
              id: "zai_weekly",
              kind: "weekly",
              label: "Z.ai · Weekly",
              windowDurationMins: 7 * 24 * 60,
              ...spent,
            });
          } else if (limit.type === "TIME_LIMIT") {
            // Tools spend this allowance, so it never blocks a model.
            windows.push({
              id: "zai_mcp",
              kind: "other",
              label: "Z.ai · MCP",
              modelIds: [],
              ...spent,
            });
          }
        }
        return windows;
      },
    ),
};

const DAY_MINS = 24 * 60;
const KIMI_UNIT_MINS: Record<string, number> = {
  TIME_UNIT_SECOND: 1 / 60,
  TIME_UNIT_MINUTE: 1,
  TIME_UNIT_HOUR: 60,
  TIME_UNIT_DAY: DAY_MINS,
};

const kimiWindow = (mins: number): Pick<ServerProviderUsageWindow, "kind" | "label"> => {
  if (mins === 5 * 60) return { kind: "session", label: "Kimi · 5h" };
  if (mins === 7 * DAY_MINS) return { kind: "weekly", label: "Kimi · Weekly" };
  if (mins >= 28 * DAY_MINS && mins <= 31 * DAY_MINS)
    return { kind: "monthly", label: "Kimi · Monthly" };
  if (mins < DAY_MINS)
    return { kind: "other", label: `Kimi · ${mins % 60 === 0 ? `${mins / 60}h` : `${mins}m`}` };
  return {
    kind: "other",
    label: `Kimi · ${mins % DAY_MINS === 0 ? `${mins / DAY_MINS}d` : `${mins}m`}`,
  };
};

// Kimi sends numbers as strings, and keeps a limit's length apart from its spending.
const Numeric = Schema.Union([Schema.Finite, Schema.NumberFromString]);
const KimiWindow = Schema.Struct({
  duration: Numeric,
  timeUnit: Schema.optionalKey(Schema.NullOr(Schema.String)),
});
const KimiDetail = Schema.Struct({
  limit: Numeric,
  used: Schema.optionalKey(Numeric),
  remaining: Numeric,
  resetTime: Schema.optionalKey(Schema.NullOr(Schema.String)),
});
const KimiLimit = Schema.Struct({ window: KimiWindow, detail: KimiDetail });
// A ratio pool is the share of a window already spent. Plans name their pools, as in limit_5h.
const KimiPool = Schema.Struct({
  used_ratio: Numeric,
  reset_time: Schema.optionalKey(Schema.NullOr(Schema.String)),
  resetTime: Schema.optionalKey(Schema.NullOr(Schema.String)),
});
const decodeKimiPool = Schema.decodeUnknownOption(KimiPool);
const KimiUsageResponse = Schema.Struct({
  limits: Schema.optionalKey(Schema.NullOr(Schema.Array(KimiLimit))),
  usages: Schema.optionalKey(Schema.NullOr(Schema.Record(Schema.String, Schema.Unknown))),
  // Older plans report their monthly total apart from the limits.
  usage: Schema.optionalKey(Schema.NullOr(KimiDetail)),
});

type ResetTime = Option.Option<DateTime.Utc>;

const kimiReset = (time: string | null | undefined): ResetTime =>
  time ? DateTime.make(time) : Option.none<DateTime.Utc>();

const kimiResetsAt = (at: ResetTime): Pick<ServerProviderUsageWindow, "resetsAt"> =>
  Option.match(at, {
    onNone: () => ({}),
    onSome: (value) => ({ resetsAt: DateTime.formatIso(value) }),
  });

/** Minutes in a limit's window. A month has no fixed length, so it is measured back from its reset. */
const kimiMinutes = (window: typeof KimiWindow.Type, resetsAt: ResetTime): number | undefined => {
  const unit = window.timeUnit ?? "TIME_UNIT_MINUTE";
  if (unit.includes("MONTH")) {
    return Option.isSome(resetsAt) ? calendarMonthDurationMins(resetsAt.value) : undefined;
  }
  const mins = Math.round(window.duration * (KIMI_UNIT_MINS[unit] ?? Number.NaN));
  return mins > 0 ? mins : undefined;
};

/** A ratio pool's share spent, in percent; rounding keeps 0.3991 from becoming 39.910000000000004. */
const kimiRatioPercent = (ratio: number): number => Math.round(ratio * 10_000) / 100;

const kimiSpent = (detail: typeof KimiDetail.Type): number => {
  const used = detail.used ?? detail.limit - detail.remaining;
  // A limit of zero is spent in full.
  return detail.limit > 0 ? clampPercent((used / detail.limit) * 100) : 100;
};

export const kimiPlan: UsagePlan = {
  name: "Kimi",
  // OpenCode's built-in id is kimi-for-coding, an agent's kimi-coding; plans are often added under their own id.
  authKeys: ["kimi-for-coding", "kimi-code", "kimi", "kimi-coding"],
  envKeys: ["KIMI_API_KEY", "KIMI_CODE_API_KEY"],
  integrations: { ids: ["kimi-for-coding", "kimi-code", "kimi"], prefix: "kimi" },
  providerIds: ["kimi-for-coding", "kimi-code", "kimi"],
  read: (key, client) =>
    readAccepted(
      client,
      HttpClientRequest.get("https://api.kimi.com/coding/v1/usages").pipe(
        HttpClientRequest.bearerToken(key),
      ),
      KimiUsageResponse,
      (body) => {
        // Sources describing the same length overwrite each other. A later one keeps a reset
        // time only it was told, because the ratio pools often omit it.
        const windows = new Map<number, ServerProviderUsageWindow>();
        const put = (mins: number, next: ServerProviderUsageWindow) => {
          const resetsAt = windows.get(mins)?.resetsAt;
          windows.set(mins, resetsAt && next.resetsAt === undefined ? { ...next, resetsAt } : next);
        };
        for (const { window, detail } of body.limits ?? []) {
          const resetsAt = kimiReset(detail.resetTime);
          const mins = kimiMinutes(window, resetsAt);
          if (mins === undefined) continue;
          const kind = kimiWindow(mins);
          put(mins, {
            id: kind.kind === "monthly" ? "kimi_monthly" : `kimi_${mins}`,
            ...kind,
            windowDurationMins: mins,
            usedPercent: kimiSpent(detail),
            ...kimiResetsAt(resetsAt),
          });
        }
        const pool = (name: string) => {
          const decoded = decodeKimiPool(body.usages?.[name]);
          return Option.isSome(decoded) ? decoded.value : undefined;
        };
        const total = pool("limit_month_total") ?? pool("limit_month_code");
        const monthly = total
          ? {
              usedPercent: clampPercent(kimiRatioPercent(total.used_ratio)),
              at: kimiReset(total.reset_time ?? total.resetTime),
            }
          : body.usage
            ? { usedPercent: kimiSpent(body.usage), at: kimiReset(body.usage.resetTime) }
            : undefined;
        if (monthly) {
          const mins = Option.isSome(monthly.at) ? calendarMonthDurationMins(monthly.at.value) : 0;
          put(mins, {
            id: "kimi_monthly",
            kind: "monthly",
            label: "Kimi · Monthly",
            ...(mins > 0 ? { windowDurationMins: mins } : {}),
            usedPercent: monthly.usedPercent,
            ...kimiResetsAt(monthly.at),
          });
        }
        for (const [name, mins] of [
          ["limit_5h", 5 * 60],
          ["limit_7d", 7 * DAY_MINS],
        ] as const) {
          const ratio = pool(name);
          if (!ratio) continue;
          put(mins, {
            id: `kimi_${mins}`,
            ...kimiWindow(mins),
            windowDurationMins: mins,
            usedPercent: clampPercent(kimiRatioPercent(ratio.used_ratio)),
            ...kimiResetsAt(kimiReset(ratio.reset_time ?? ratio.resetTime)),
          });
        }
        return [...windows.values()];
      },
    ),
};

/** Reads one plan's windows with the first key of `credentials` the plan's endpoint accepts. */
export const readPlanUsageLimits = Effect.fn("readPlanUsageLimits")(function* <E, R>(
  plan: UsagePlan,
  input: PlanUsageInput<E, R>,
) {
  const checkedAt = DateTime.formatIso(yield* DateTime.now);
  if (!input.enabled) return unavailableUsage(checkedAt, plan.name, "unsupported");

  return yield* Effect.gen(function* () {
    const { auth, stored } = yield* input.credentials;
    const keys = new Map<string, PlanKey>();
    const add = (key: string | undefined, integrationId?: string) => {
      const trimmed = key?.trim();
      // OpenCode stores "-" for a key that lives only in the environment.
      if (!trimmed || trimmed === "-") return;
      const known = keys.get(trimmed);
      keys.set(
        trimmed,
        known
          ? {
              key: trimmed,
              integrationIds:
                integrationId && !known.integrationIds.includes(integrationId)
                  ? [...known.integrationIds, integrationId]
                  : known.integrationIds,
            }
          : { key: trimmed, integrationIds: integrationId ? [integrationId] : [] },
      );
    };
    for (const { integrationId, key } of yield* stored(plan.integrations)) add(key, integrationId);
    for (const name of plan.authKeys) {
      const entry = decodeAuthKey(auth[name]);
      if (Option.isSome(entry)) add(entry.value.key, name);
    }
    for (const name of plan.envKeys) add(input.environment[name]);

    const client = yield* HttpClient.HttpClient;
    const digest = yield* Digest.Digest;
    let invalid = false;
    for (const { key, integrationIds } of keys.values()) {
      const read = yield* plan.read(key, client);
      if (read === "rejected") continue;
      if (read === "invalid") {
        invalid = true;
        continue;
      }
      if (read.length === 0) return unavailableUsage(checkedAt, plan.name, "unsupported");
      const providerIds = [...new Set([...plan.providerIds, ...integrationIds])];
      // Unkeyed hashes match across environments; random API keys resist offline guessing.
      const credentialFingerprint = yield* digest
        .digest(Digest.sha256, new TextEncoder().encode(`${plan.integrations.ids[0]}\0${key}`))
        .pipe(Effect.map(Hex.encode), Effect.orDie);
      return {
        ...makeUsageLimits({
          checkedAt,
          // A window that already names its models keeps that narrower scope.
          windows: read.map((window) =>
            window.modelIds === undefined ? { ...window, providerIds } : window,
          ),
        }),
        credentialFingerprint,
      };
    }
    return unavailableUsage(checkedAt, plan.name, invalid ? "probeFailed" : "unsupported");
  }).pipe(
    Effect.timeout("5 seconds"),
    Effect.orElseSucceed(() => unavailableUsage(checkedAt, plan.name, "probeFailed")),
  );
});

/** Joins reads that each see part of one provider; a failed read shows only when none has windows. */
export function mergeUsageLimits(
  primary: ServerProviderUsageLimits,
  ...others: readonly ServerProviderUsageLimits[]
): ServerProviderUsageLimits {
  const limits = [primary, ...others];
  const externalUsage = limits.find((read) => read.externalUsage)?.externalUsage;
  const withExternalUsage = (read: ServerProviderUsageLimits): ServerProviderUsageLimits =>
    externalUsage && !read.externalUsage ? { ...read, externalUsage } : read;
  const usable = limits.filter((read) => read.unavailable === undefined && read.windows.length > 0);
  if (usable.length === 0) {
    const failed = limits.find((read) => read.unavailable?.reason === "probeFailed");
    return failed ? withExternalUsage(failed) : primary;
  }
  const fingerprints = usable.flatMap((read) =>
    read.credentialFingerprint ? [read.credentialFingerprint] : [],
  );
  let checkedAt = primary.checkedAt;
  for (const read of usable) {
    if (Date.parse(read.checkedAt) > Date.parse(checkedAt)) checkedAt = read.checkedAt;
  }
  return {
    ...makeUsageLimits({ checkedAt, windows: usable.flatMap((read) => read.windows) }),
    ...(fingerprints.length > 0 ? { credentialFingerprint: fingerprints.join("+") } : {}),
    ...(externalUsage ? { externalUsage } : {}),
  };
}
