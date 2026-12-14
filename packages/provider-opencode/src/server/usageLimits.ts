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
import * as HttpClientRequest from "effect/http/HttpClientRequest";
import * as HttpClientResponse from "effect/http/HttpClientResponse";

import {
  calendarMonthDurationMins,
  clampPercent,
  makeUnavailableUsageLimits,
  makeUsageLimits,
} from "@t3tools/provider-core/server/usageLimits";
import * as HostProcess from "@t3tools/shared/HostProcess";

const AuthFile = Schema.Struct({
  "opencode-go": Schema.optionalKey(Schema.Unknown),
  "zai-coding-plan": Schema.optionalKey(Schema.Unknown),
  zai: Schema.optionalKey(Schema.Unknown),
});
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

const readStoredApiKey = (
  databasePath: string,
  integrationId: "opencode" | "opencode-go" | "zai-coding-plan" | "zai",
  options?: { readonly requireConsoleServer?: boolean },
) =>
  Effect.try({
    try: () => {
      const database = new NodeSqlite.DatabaseSync(databasePath, { readOnly: true });
      try {
        database.exec("PRAGMA busy_timeout = 100");
        const row = database
          .prepare(
            `SELECT value FROM credential
             WHERE integration_id = ? AND active IS NOT 0
             ORDER BY active DESC, time_created DESC, id DESC LIMIT 1`,
          )
          .get(integrationId);
        const stored =
          typeof row?.value === "string"
            ? Option.getOrUndefined(decodeStoredKey(row.value))
            : undefined;
        if (options?.requireConsoleServer) {
          const server = stored?.metadata?.server;
          if (typeof server === "string") {
            const url = new URL(server);
            if (
              `${url.origin}${url.pathname.replace(/\/+$/, "")}` !== "https://opencode.ai/console"
            )
              return undefined;
          }
        }
        return stored?.key.trim();
      } finally {
        database.close();
      }
    },
    catch: (cause) => new OpenCodeCredentialReadError({ databasePath, cause }),
  }).pipe(Effect.orElseSucceed(() => undefined));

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
      ? [
          yield* readStoredApiKey(databasePath, "opencode", { requireConsoleServer: true }),
          // OpenCode 2 imports auth.json once, so a replaced Go key only exists here.
          yield* readStoredApiKey(databasePath, "opencode-go", { requireConsoleServer: true }),
        ]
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

const formatZaiResetTime = (ms: number | null | undefined): string | undefined => {
  if (ms === null || ms === undefined || !Number.isFinite(ms) || ms <= 0) return undefined;
  return DateTime.formatIso(DateTime.makeUnsafe(Math.round(ms)));
};

const isZaiApiError = (body: typeof ZaiUsageResponse.Type): boolean =>
  body.success === false || (body.code !== undefined && body.code >= 400);

/** External OpenCode servers own their credentials; never read the host's account for them. */
export const readZaiUsageLimits = Effect.fn("readZaiUsageLimits")(function* (input: {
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
    const codingPlanAuth = decodeApiAuth(auth["zai-coding-plan"]);
    const zaiAuth = decodeApiAuth(auth.zai);
    const authKeys = [
      Option.isSome(codingPlanAuth) ? codingPlanAuth.value.key.trim() : undefined,
      Option.isSome(zaiAuth) ? zaiAuth.value.key.trim() : undefined,
    ];
    const envKeys = [env.ZAI_CODING_PLAN_API_KEY?.trim(), env.ZAI_API_KEY?.trim()];
    const storedKeys = canReadDatabase
      ? [
          yield* readStoredApiKey(databasePath, "zai-coding-plan"),
          yield* readStoredApiKey(databasePath, "zai"),
        ]
      : [];
    const keys = [
      ...new Set(
        [...storedKeys, ...authKeys, ...envKeys].filter(
          (key): key is string => Boolean(key) && key !== "-",
        ),
      ),
    ];
    let apiKey = keys[0];
    if (!apiKey) return unsupported;

    const client = yield* HttpClient.HttpClient;
    // Z.ai's monitor endpoint expects the raw API key in Authorization without a Bearer prefix.
    const readUsage = (key: string) =>
      client.execute(
        HttpClientRequest.get("https://api.z.ai/api/monitor/usage/quota/limit").pipe(
          HttpClientRequest.setHeader("Authorization", key),
          HttpClientRequest.setHeader("Content-Type", "application/json"),
        ),
      );

    let body: typeof ZaiUsageResponse.Type | undefined;
    let lastStatus = 0;
    for (const candidate of keys) {
      apiKey = candidate;
      const response = yield* readUsage(apiKey);
      lastStatus = response.status;
      if (response.status === 401 || response.status === 403) continue;
      const decoded = yield* HttpClientResponse.filterStatusOk(response).pipe(
        Effect.flatMap(HttpClientResponse.schemaBodyJson(ZaiUsageResponse)),
      );
      if (isZaiApiError(decoded)) continue;
      body = decoded;
      break;
    }

    if (!body) {
      if (lastStatus === 401 || lastStatus === 403) return unsupported;
      return makeUnavailableUsageLimits({
        checkedAt,
        reason: "probeFailed",
        message: "Z.ai could not read usage.",
      });
    }

    const limits = body.data?.limits ?? body.limits;
    if (!limits) {
      return makeUnavailableUsageLimits({
        checkedAt,
        reason: "probeFailed",
        message: "Z.ai could not read usage.",
      });
    }

    const windows: ServerProviderUsageWindow[] = [];
    for (const limit of limits) {
      const resetsAt = formatZaiResetTime(limit.nextResetTime);
      const isQuotaWindow = limit.type === "TOKENS_LIMIT" || limit.type === "CREDIT_LIMIT";
      if (isQuotaWindow && limit.unit === 3) {
        windows.push({
          id: "zai_rolling",
          kind: "session",
          label: "Z.ai · 5h",
          windowDurationMins: 5 * 60,
          providerIds: ["zai-coding-plan", "zai"],
          usedPercent: clampPercent(limit.percentage),
          ...(resetsAt ? { resetsAt } : {}),
        });
      } else if (isQuotaWindow && limit.unit === 6) {
        windows.push({
          id: "zai_weekly",
          kind: "weekly",
          label: "Z.ai · Weekly",
          windowDurationMins: 7 * 24 * 60,
          providerIds: ["zai-coding-plan", "zai"],
          usedPercent: clampPercent(limit.percentage),
          ...(resetsAt ? { resetsAt } : {}),
        });
      } else if (limit.type === "TIME_LIMIT") {
        windows.push({
          id: "zai_mcp",
          kind: "other",
          label: "Z.ai · MCP",
          modelIds: [],
          usedPercent: clampPercent(limit.percentage),
          ...(resetsAt ? { resetsAt } : {}),
        });
      }
    }
    if (windows.length === 0) return unsupported;

    const digest = yield* Digest.Digest;
    const credentialFingerprint = yield* digest
      .digest(Digest.sha256, new TextEncoder().encode(`zai-coding-plan\0${apiKey}`))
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
        message: "Z.ai could not read usage.",
      }),
    ),
  );
});

export function mergeUsageLimits(
  primary: ServerProviderUsageLimits,
  secondary: ServerProviderUsageLimits,
): ServerProviderUsageLimits {
  const primaryUsable = primary.unavailable === undefined && primary.windows.length > 0;
  const secondaryUsable = secondary.unavailable === undefined && secondary.windows.length > 0;
  const externalUsage = primary.externalUsage ?? secondary.externalUsage;

  if (primaryUsable && secondaryUsable) {
    const credentialFingerprint =
      primary.credentialFingerprint && secondary.credentialFingerprint
        ? `${primary.credentialFingerprint}+${secondary.credentialFingerprint}`
        : (primary.credentialFingerprint ?? secondary.credentialFingerprint);
    const checkedAt =
      Date.parse(secondary.checkedAt) > Date.parse(primary.checkedAt)
        ? secondary.checkedAt
        : primary.checkedAt;
    return {
      ...makeUsageLimits({
        checkedAt,
        windows: [...primary.windows, ...secondary.windows],
      }),
      ...(credentialFingerprint ? { credentialFingerprint } : {}),
      ...(externalUsage ? { externalUsage } : {}),
    };
  }
  if (primaryUsable) return primary;
  if (secondaryUsable) {
    return externalUsage && !secondary.externalUsage ? { ...secondary, externalUsage } : secondary;
  }
  if (primary.unavailable?.reason === "probeFailed") return primary;
  if (secondary.unavailable?.reason === "probeFailed") {
    return externalUsage && !secondary.externalUsage ? { ...secondary, externalUsage } : secondary;
  }
  return primary;
}
