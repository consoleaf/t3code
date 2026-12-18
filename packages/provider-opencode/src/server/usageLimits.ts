import * as NodeSqlite from "node:sqlite";

import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as FileSystem from "effect/FileSystem";
import * as Option from "effect/Option";
import * as Path from "effect/Path";
import * as Schema from "effect/Schema";

import {
  decodeAuthFile,
  decodeAuthKey,
  kimiPlan,
  readGoUsageLimits,
  readPlanUsageLimits,
  type PlanCredentials,
  type StoredApiKey,
  type UsagePlan,
  zaiPlan,
} from "@t3tools/provider-core/server/codingPlanUsageLimits";
import { makeUnavailableUsageLimits } from "@t3tools/provider-core/server/usageLimits";
import * as HostProcess from "@t3tools/shared/HostProcess";

// OpenCode 2's database tags a stored key "key".
const StoredKey = Schema.Struct({
  type: Schema.Literal("key"),
  key: Schema.String,
  metadata: Schema.optionalKey(
    Schema.NullOr(Schema.Struct({ server: Schema.optionalKey(Schema.Unknown) })),
  ),
});
const decodeStoredKey = Schema.decodeOption(Schema.fromJsonString(StoredKey));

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

export interface OpenCodeUsageInput {
  readonly enabled: boolean;
  readonly serverUrl: string;
  readonly environment: NodeJS.ProcessEnv;
}

/** External OpenCode servers own their credentials; never read the host's account for them. */
export const readOpenCodeGoUsageLimits = Effect.fn("readOpenCodeGoUsageLimits")(function* (
  input: OpenCodeUsageInput,
) {
  const checkedAt = DateTime.formatIso(yield* DateTime.now);
  if (!input.enabled || input.serverUrl.trim())
    return makeUnavailableUsageLimits({ checkedAt, reason: "unsupported" });

  return yield* Effect.gen(function* () {
    const env = input.environment;
    const { auth, databasePath, canReadDatabase } = yield* readAuthContext(env);
    const apiAuth = decodeAuthKey(auth["opencode-go"]);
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
    return yield* readGoUsageLimits(keys);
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

const openCodePlanCredentials = Effect.fn("openCodePlanCredentials")(function* (
  env: NodeJS.ProcessEnv,
) {
  const { auth, databasePath, canReadDatabase } = yield* readAuthContext(env);
  return {
    auth,
    // OpenCode 2 imports auth.json once, so a replaced key only exists here.
    stored: (integrations) =>
      canReadDatabase ? readStoredApiKeys(databasePath, integrations) : Effect.succeed([] as const),
  } satisfies PlanCredentials;
});

/** External OpenCode servers own their credentials; never read the host's account for them. */
const readOpenCodePlanUsageLimits = (plan: UsagePlan, input: OpenCodeUsageInput) =>
  readPlanUsageLimits(plan, {
    enabled: input.enabled && !input.serverUrl.trim(),
    environment: input.environment,
    credentials: openCodePlanCredentials(input.environment),
  });

export const readZaiUsageLimits = (input: OpenCodeUsageInput) =>
  readOpenCodePlanUsageLimits(zaiPlan, input);

export const readKimiUsageLimits = (input: OpenCodeUsageInput) =>
  readOpenCodePlanUsageLimits(kimiPlan, input);
