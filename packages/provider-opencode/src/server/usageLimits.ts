import * as NodeSqlite from "node:sqlite";

import type { ServerProviderUsageLimits, ServerProviderUsageWindow } from "@t3tools/contracts";
import * as Digest from "effect/crypto/Digest";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as FileSystem from "effect/FileSystem";
import * as Option from "effect/Option";
import * as Path from "effect/Path";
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
} from "@t3tools/provider-core/server/usageLimits";
import * as HostProcess from "@t3tools/shared/HostProcess";

// OpenCode's auth.json maps an integration to its login.
const AuthFile = Schema.Record(Schema.String, Schema.Unknown);
const ApiAuth = Schema.Struct({ type: Schema.Literal("api"), key: Schema.String });
const decodeAuthFile = Schema.decodeEffect(Schema.fromJsonString(AuthFile));
const decodeApiAuth = Schema.decodeUnknownOption(ApiAuth);
// OpenCode 2's database tags a stored key "key"; auth.json tags it "api".
const StoredKey = Schema.Struct({
  type: Schema.Literal("key"),
  key: Schema.String,
  metadata: Schema.optionalKey(
    Schema.NullOr(Schema.Struct({ server: Schema.optionalKey(Schema.Unknown) })),
  ),
});
const decodeStoredKey = Schema.decodeOption(Schema.fromJsonString(StoredKey));
const UsageWindow = Schema.Struct({
  percent: Schema.Finite,
  resetsAt: Schema.DateTimeUtcFromString,
});
const UsageResponse = Schema.Struct({
  usage: Schema.Struct({ rolling: UsageWindow, weekly: UsageWindow, monthly: UsageWindow }),
});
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

// Select before decoding so an OAuth or self-hosted connection cannot fall
// through to another stored account. NULL-active rows predate the selection flag.
class OpenCodeCredentialReadError extends Schema.TaggedError<OpenCodeCredentialReadError>()(
  "OpenCodeCredentialReadError",
  { databasePath: Schema.String, cause: Schema.Defect() },
) {
  override get message(): string {
    return `Could not read OpenCode credentials from ${this.databasePath}.`;
  }
}

interface StoredApiKey {
  readonly integrationId: string;
  readonly key: string;
}

// Yields each requested integration's newest active row.
const readStoredApiKeys = (
  databasePath: string,
  integrations: { readonly ids: readonly string[]; readonly prefix?: string },
  options?: { readonly requireConsoleServer?: boolean },
) =>
  Effect.try({
    try: () => {
      const database = new NodeSqlite.DatabaseSync(databasePath, { readOnly: true });
      try {
        database.exec("PRAGMA busy_timeout = 100");
        const rows = database
          .prepare(
            `SELECT integration_id, value FROM credential
             WHERE active IS NOT 0 AND (${[
               ...integrations.ids.map(() => "integration_id = ?"),
               ...(integrations.prefix ? ["integration_id LIKE ?"] : []),
             ].join(" OR ")})
             ORDER BY active DESC, time_created DESC, id DESC`,
          )
          .all(...integrations.ids, ...(integrations.prefix ? [`${integrations.prefix}%`] : []));
        const keyOf = (integrationId: string): string | undefined => {
          const value = rows.find((row) => row.integration_id === integrationId)?.value;
          const stored =
            typeof value === "string" ? Option.getOrUndefined(decodeStoredKey(value)) : undefined;
          const server = stored?.metadata?.server;
          if (options?.requireConsoleServer && typeof server === "string") {
            const url = new URL(server);
            if (
              `${url.origin}${url.pathname.replace(/\/+$/, "")}` !== "https://opencode.ai/console"
            )
              return undefined;
          }
          return stored?.key.trim() || undefined;
        };
        const matched = [...new Set(rows.map((row) => row.integration_id))].filter(
          (id): id is string => typeof id === "string" && !integrations.ids.includes(id),
        );
        const found: StoredApiKey[] = [];
        for (const integrationId of [...integrations.ids, ...matched]) {
          const key = keyOf(integrationId);
          if (key) found.push({ integrationId, key });
        }
        return found;
      } finally {
        database.close();
      }
    },
    catch: (cause) => new OpenCodeCredentialReadError({ databasePath, cause }),
  }).pipe(Effect.orElseSucceed(() => [] as const));

const readAuthContext = Effect.fn("readOpenCodeAuthContext")(function* (env: NodeJS.ProcessEnv) {
  const fs = yield* FileSystem.FileSystem;
  const path = yield* Path.Path;
  const dataHome =
    env.XDG_DATA_HOME ||
    path.join(env.HOME || env.USERPROFILE || (yield* HostProcess.HomeDirectory), ".local", "share");
  const authPath = path.join(dataHome, "opencode", "auth.json");
  const contents =
    env.OPENCODE_AUTH_CONTENT ||
    (yield* fs.readFileString(authPath).pipe(
      Effect.catchTags({
        PlatformError: (error) =>
          error.reason._tag === "NotFound" ? Effect.succeed("{}") : Effect.fail(error),
      }),
    ));
  const auth = yield* decodeAuthFile(contents);
  const databaseFile = env.OPENCODE_DB ?? "opencode.db";
  const databasePath = path.resolve(dataHome, "opencode", databaseFile);
  const canReadDatabase = !env.OPENCODE_AUTH_CONTENT && databaseFile !== ":memory:";
  return { auth, databasePath, canReadDatabase };
});

/** External OpenCode servers own their credentials; never read the host's account for them. */
export const readOpenCodeGoUsageLimits = Effect.fn("readOpenCodeGoUsageLimits")(function* (input: {
  readonly enabled: boolean;
  readonly serverUrl: string;
  readonly environment: NodeJS.ProcessEnv;
}) {
  const checkedAt = DateTime.formatIso(yield* DateTime.now);
  const unsupported = makeUnavailableUsageLimits({ checkedAt, reason: "unsupported" });
  if (!input.enabled || input.serverUrl.trim()) return unsupported;

  return yield* Effect.gen(function* () {
    const env = input.environment;
    const { auth, databasePath, canReadDatabase } = yield* readAuthContext(env);
    const apiAuth = decodeApiAuth(auth["opencode-go"]);
    // OpenCode overlays stored API credentials after environment credentials.
    const goKey = (Option.isSome(apiAuth) ? apiAuth.value.key : env.OPENCODE_API_KEY)?.trim();
    // Console supplies Go credentials in OpenCode 2. Inline auth explicitly
    // overrides local credentials, including the Console connection.
    const storedKeys = canReadDatabase
      ? (yield* readStoredApiKeys(
          databasePath,
          // OpenCode 2 imports auth.json once, so a replaced Go key only exists here.
          { ids: ["opencode", "opencode-go"] },
          { requireConsoleServer: true },
        )).map((stored) => stored.key)
      : [];
    const keys = [...new Set([...storedKeys, goKey].filter((key): key is string => Boolean(key)))];
    let apiKey = keys[0];
    if (!apiKey) return unsupported;

    const client = yield* HttpClient.HttpClient;
    const readUsage = (key: string) =>
      client.execute(
        HttpClientRequest.get("https://opencode.ai/zen/go/v1/usage").pipe(
          HttpClientRequest.bearerToken(key),
        ),
      );
    let response = yield* readUsage(apiKey);
    for (const key of keys.slice(1)) {
      if (response.status !== 401 && response.status !== 403) break;
      apiKey = key;
      response = yield* readUsage(apiKey);
    }
    // A valid Zen key can exist without a Go subscription.
    if (response.status === 403) return unsupported;
    const body = yield* HttpClientResponse.filterStatusOk(response).pipe(
      Effect.flatMap(HttpClientResponse.schemaBodyJson(UsageResponse)),
    );
    const windows: ServerProviderUsageWindow[] = [
      {
        id: "go_rolling",
        kind: "session",
        label: "Go · Session",
        windowDurationMins: 5 * 60,
        usedPercent: clampPercent(body.usage.rolling.percent),
        resetsAt: DateTime.formatIso(body.usage.rolling.resetsAt),
      },
      {
        id: "go_weekly",
        kind: "weekly",
        label: "Go · Weekly",
        windowDurationMins: 7 * 24 * 60,
        usedPercent: clampPercent(body.usage.weekly.percent),
        resetsAt: DateTime.formatIso(body.usage.weekly.resetsAt),
      },
      {
        id: "go_monthly",
        kind: "monthly",
        label: "Go · Monthly",
        windowDurationMins: calendarMonthDurationMins(body.usage.monthly.resetsAt),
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
    Effect.orElseSucceed(() =>
      makeUnavailableUsageLimits({
        checkedAt,
        reason: "probeFailed",
        message: "OpenCode Go could not read usage.",
      }),
    ),
  );
});

interface UsageLimitsInput {
  readonly enabled: boolean;
  readonly serverUrl: string;
  readonly environment: NodeJS.ProcessEnv;
}

/** Windows on success; "rejected" moves on to the next key, "invalid" is the account's own answer. */
type UsageRead = readonly ServerProviderUsageWindow[] | "rejected" | "invalid";

interface UsagePlan {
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

const zaiPlan: UsagePlan = {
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

const kimiSpent = (detail: typeof KimiDetail.Type): number => {
  const used = detail.used ?? detail.limit - detail.remaining;
  // A limit of zero is spent in full.
  return detail.limit > 0 ? clampPercent((used / detail.limit) * 100) : 100;
};

const kimiPlan: UsagePlan = {
  name: "Kimi",
  // OpenCode's built-in id is kimi-for-coding; coding plans are usually added under their own id.
  integrations: { ids: ["kimi-for-coding", "kimi-code", "kimi"], prefix: "kimi" },
  authKeys: ["kimi-for-coding", "kimi-code", "kimi"],
  envKeys: ["KIMI_API_KEY", "KIMI_CODE_API_KEY"],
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
              usedPercent: clampPercent(total.used_ratio * 100),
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
          const at = kimiReset(ratio.reset_time ?? ratio.resetTime);
          const limitSpent = windows.get(mins)?.usedPercent ?? 0;
          // A pool that stays at zero while the limit counts its spend is not this plan's meter,
          // so the limit stands.
          if (ratio.used_ratio === 0 && Option.isNone(at) && limitSpent > 0) continue;
          put(mins, {
            id: `kimi_${mins}`,
            ...kimiWindow(mins),
            windowDurationMins: mins,
            usedPercent: clampPercent(ratio.used_ratio * 100),
            ...kimiResetsAt(at),
          });
        }
        return [...windows.values()];
      },
    ),
};

/** External OpenCode servers own their credentials; never read the host's account for them. */
const readPlanUsageLimits = Effect.fn("readPlanUsageLimits")(function* (
  plan: UsagePlan,
  input: UsageLimitsInput,
) {
  const checkedAt = DateTime.formatIso(yield* DateTime.now);
  const unavailable = (reason: "unsupported" | "probeFailed"): ServerProviderUsageLimits =>
    reason === "unsupported"
      ? makeUnavailableUsageLimits({ checkedAt, reason })
      : makeUnavailableUsageLimits({
          checkedAt,
          reason,
          message: `${plan.name} could not read usage.`,
        });
  if (!input.enabled || input.serverUrl.trim()) return unavailable("unsupported");

  return yield* Effect.gen(function* () {
    const { auth, databasePath, canReadDatabase } = yield* readAuthContext(input.environment);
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
    if (canReadDatabase) {
      for (const { integrationId, key } of yield* readStoredApiKeys(
        databasePath,
        plan.integrations,
      )) {
        add(key, integrationId);
      }
    }
    for (const name of plan.authKeys) {
      const entry = decodeApiAuth(auth[name]);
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
      if (read.length === 0) return unavailable("unsupported");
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
    return unavailable(invalid ? "probeFailed" : "unsupported");
  }).pipe(
    Effect.timeout("5 seconds"),
    Effect.orElseSucceed(() => unavailable("probeFailed")),
  );
});

export const readZaiUsageLimits = (input: UsageLimitsInput) => readPlanUsageLimits(zaiPlan, input);

export const readKimiUsageLimits = (input: UsageLimitsInput) =>
  readPlanUsageLimits(kimiPlan, input);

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
