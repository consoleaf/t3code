import * as NodeAssert from "node:assert/strict";
import * as NodeSqlite from "node:sqlite";

import * as NodeCrypto from "@effect/platform-node/NodeCrypto";
import * as NodeServices from "@effect/platform-node/NodeServices";
import { it } from "@effect/vitest";
import * as Effect from "effect/Effect";
import * as Fiber from "effect/Fiber";
import * as FileSystem from "effect/FileSystem";
import * as Layer from "effect/Layer";
import * as Queue from "effect/Queue";
import * as Stream from "effect/Stream";
import * as Schema from "effect/Schema";
import * as TestClock from "effect/testing/TestClock";
import * as HttpClient from "effect/http/HttpClient";
import * as HttpClientResponse from "effect/http/HttpClientResponse";
import { beforeEach } from "vite-plus/test";
import { settingsSecretLiteral } from "@t3tools/contracts/settingsSecretValue";
import type { ServerProviderUsageLimits } from "@t3tools/contracts/providerUsageLimits";

import { OpenCodeSettings } from "../settings.ts";
import type { ProviderCompatibilityLookup } from "@t3tools/provider-core/server/compatibility";
import * as OpenCodeRuntime from "./OpenCodeRuntime.ts";
import * as OpenCodeServerOwner from "./OpenCodeServerOwner.ts";
import {
  checkOpenCodeProviderStatus,
  makeOpenCode2CatalogWatch,
  makeOpenCode2ModelLoader,
  makeStickyOpenCode2AgentRoster,
  openCode2ProviderModels,
  type OpenCode2AgentListing,
  type OpenCode2Model,
} from "./status.ts";
import { mergeUsageLimits } from "@t3tools/provider-core/server/codingPlanUsageLimits";
import {
  readKimiUsageLimits,
  readOpenCodeGoUsageLimits,
  readZaiUsageLimits,
} from "./usageLimits.ts";
import { probeOpenCodeRuntime } from "./versionProbe.ts";
import {
  OPENCODE_1_RESPONSES,
  OPENCODE_2_RESPONSES,
  replayOpenCodeServer,
} from "./probeResponses.fixture.ts";
import { DEFAULT_VARIANT_CHOICE_ID } from "@t3tools/shared/model";
const decodeOpenCodeSettings = Schema.decodeSync(OpenCodeSettings);

const DEFAULT_VERSION_STDOUT = "opencode 1.14.19\n";

it.effect("reads Go limits with the instance's XDG credentials and preserves reset times", () =>
  Effect.gen(function* () {
    const resetsAt = "2026-09-17T12:00:00.000Z";
    const limits = yield* readOpenCodeGoUsageLimits({
      enabled: true,
      serverUrl: "",
      environment: { XDG_DATA_HOME: "/instance/data", OPENCODE_API_KEY: "env-key" },
    }).pipe(
      Effect.provideService(
        FileSystem.FileSystem,
        FileSystem.makeNoop({
          readFileString: (path) => {
            NodeAssert.equal(path, "/instance/data/opencode/auth.json");
            return Effect.succeed(
              JSON.stringify({ "opencode-go": { type: "api", key: "instance-key" } }),
            );
          },
        }),
      ),
      Effect.provideService(
        HttpClient.HttpClient,
        HttpClient.make((request) => {
          NodeAssert.equal(request.url, "https://opencode.ai/zen/go/v1/usage");
          NodeAssert.equal(request.headers.authorization, "Bearer instance-key");
          return Effect.succeed(
            HttpClientResponse.fromWeb(
              request,
              Response.json({
                usage: {
                  rolling: { percent: 0, resetsAt },
                  weekly: { percent: 10, resetsAt },
                  monthly: { percent: 125, resetsAt },
                },
              }),
            ),
          );
        }),
      ),
      Effect.provide(Layer.mergeAll(NodeServices.layer, NodeCrypto.layer)),
    );
    NodeAssert.equal(limits.unavailable, undefined);
    NodeAssert.equal(
      limits.credentialFingerprint,
      "aba48e85c981a8edc1c9fb4575121accc7235fa55d0f8689f66f153de5566a37",
    );
    NodeAssert.deepEqual(
      limits.windows.map(({ kind, usedPercent, resetsAt: reset, windowDurationMins }) => ({
        kind,
        usedPercent,
        reset,
        windowDurationMins,
      })),
      [
        { kind: "session", usedPercent: 0, reset: resetsAt, windowDurationMins: 300 },
        { kind: "weekly", usedPercent: 10, reset: resetsAt, windowDurationMins: 10_080 },
        { kind: "monthly", usedPercent: 100, reset: resetsAt, windowDurationMins: 44_640 },
      ],
    );
  }),
);

it.effect(
  "uses the selected public Console key for Go limits, falling back only on auth rejection",
  () =>
    Effect.gen(function* () {
      const fs = yield* FileSystem.FileSystem;
      const dataHome = yield* fs.makeTempDirectoryScoped();
      yield* fs.makeDirectory(`${dataHome}/opencode`);
      yield* fs.writeFileString(
        `${dataHome}/opencode/auth.json`,
        JSON.stringify({ "opencode-go": { type: "api", key: "go-key" } }),
      );
      const database = yield* Effect.acquireRelease(
        Effect.sync(() => new NodeSqlite.DatabaseSync(`${dataHome}/opencode/opencode.db`)),
        (database) => Effect.sync(() => database.close()),
      );
      database.exec(
        "CREATE TABLE credential (id text PRIMARY KEY, integration_id text, value text, active integer, time_created integer, time_updated integer)",
      );
      const insert = database.prepare("INSERT INTO credential VALUES (?, ?, ?, ?, ?, ?)");
      const window = { percent: 1, resetsAt: "2026-09-17T12:00:00.000Z" };
      const consoleKey = { type: "key", key: "console-key" };
      const fingerprints = new Map([
        ["console-key", "3e45cfde9158185930d4cc7020a4e390895574fd54bd8f9631d23a336bbf94f0"],
        ["go-key", "d0e590e93fc9bd9353f2b993c0c287391cae505da2a78cb698b75418d2f5367e"],
        ["env-key", "25fc7227fe1c3f8765a8f8bf5dd32d3ea866e9c72464fef182493ef72f85d8a3"],
        ["inline-key", "85649de18e63305548b6407e185f708483727ee6189cc4bc9512ddb17e23e776"],
      ]);
      for (const {
        consoleRow = consoleKey,
        active = 1,
        consoleStatus = 200,
        inline = false,
        environmentKey,
        databaseFile,
        requested,
      } of [
        {
          consoleRow: { ...consoleKey, metadata: { server: "https://opencode.ai/console" } },
          requested: ["console-key"],
        },
        { consoleStatus: 401, requested: ["console-key", "go-key"] },
        { consoleStatus: 403, requested: ["console-key", "go-key"] },
        { consoleStatus: 500, requested: ["console-key"] },
        { active: 0, requested: ["go-key"] },
        { active: 0, environmentKey: "env-key", requested: ["go-key"] },
        { consoleRow: null, environmentKey: "env-key", requested: ["env-key"] },
        {
          consoleRow: {
            type: "oauth",
            methodID: "device",
            access: "token",
            refresh: "refresh",
            expires: 0,
          },
          requested: ["go-key"],
        },
        {
          consoleRow: { ...consoleKey, metadata: { server: "https://console.example" } },
          requested: ["go-key"],
        },
        { inline: true, requested: ["inline-key"] },
        { databaseFile: "selected.db", requested: ["console-key"] },
        { databaseFile: ":memory:", requested: ["go-key"] },
        { active: null, requested: ["console-key"] },
      ]) {
        database.exec("DELETE FROM credential");
        if (consoleRow !== null) {
          insert.run("cred_selected", "opencode", JSON.stringify(consoleRow), active, 2, 2);
          // Legacy selections follow creation order, even when an older key was updated later.
          insert.run(
            "cred_older",
            "opencode",
            JSON.stringify({ type: "key", key: "old-key" }),
            active === null ? null : 0,
            1,
            9,
          );
        }
        insert.run("cred_other", "other", JSON.stringify(consoleKey), 1, 10, 10);
        if (environmentKey !== undefined) {
          const storedGo = JSON.stringify({ type: "key", key: "go-key" });
          insert.run("cred_go", "opencode-go", storedGo, 1, 2, 2);
        }
        if (databaseFile === "selected.db") {
          yield* fs.writeFile(
            `${dataHome}/opencode/selected.db`,
            yield* fs.readFile(`${dataHome}/opencode/opencode.db`),
          );
          database
            .prepare("UPDATE credential SET value = ? WHERE id = 'cred_selected'")
            .run(JSON.stringify({ type: "key", key: "old-key" }));
        }
        const before = yield* fs.readFile(`${dataHome}/opencode/opencode.db`);
        const authorizations: string[] = [];
        const limits = yield* readOpenCodeGoUsageLimits({
          enabled: true,
          serverUrl: "",
          environment: {
            XDG_DATA_HOME: dataHome,
            ...(environmentKey !== undefined ? { OPENCODE_API_KEY: environmentKey } : {}),
            ...(databaseFile !== undefined ? { OPENCODE_DB: databaseFile } : {}),
            ...(inline
              ? { OPENCODE_AUTH_CONTENT: '{"opencode-go":{"type":"api","key":"inline-key"}}' }
              : {}),
          },
        }).pipe(
          Effect.provideService(
            HttpClient.HttpClient,
            HttpClient.make((request) => {
              NodeAssert.equal(request.url, "https://opencode.ai/zen/go/v1/usage");
              const key = (request.headers.authorization ?? "").replace("Bearer ", "");
              authorizations.push(key);
              // The legacy key is expired in the regression; it only works in fallback scenarios.
              const status =
                key === "console-key" ? consoleStatus : requested.includes(key) ? 200 : 401;
              return Effect.succeed(
                HttpClientResponse.fromWeb(
                  request,
                  Response.json(
                    { usage: { rolling: window, weekly: window, monthly: window } },
                    { status },
                  ),
                ),
              );
            }),
          ),
        );
        NodeAssert.deepEqual(authorizations, requested);
        NodeAssert.deepEqual(yield* fs.readFile(`${dataHome}/opencode/opencode.db`), before);
        NodeAssert.deepEqual(
          limits.unavailable,
          consoleStatus === 500
            ? { reason: "probeFailed", message: "OpenCode Go usage request failed (HTTP 500)." }
            : undefined,
        );
        NodeAssert.equal(limits.windows.length, consoleStatus === 500 ? 0 : 3);
        NodeAssert.equal(
          limits.credentialFingerprint,
          consoleStatus === 500 ? undefined : fingerprints.get(requested.at(-1)!),
        );
      }
    }).pipe(Effect.scoped, Effect.provide(Layer.mergeAll(NodeServices.layer, NodeCrypto.layer))),
);

it.effect(
  "reads Z.ai limits with raw Authorization header and maps session, weekly, and MCP windows",
  () =>
    Effect.gen(function* () {
      const rollingResetMs = Date.parse("2026-10-07T22:55:05.649Z");
      const weeklyResetMs = Date.parse("2026-10-14T17:54:54.983Z");
      const mcpResetMs = Date.parse("2026-10-09T14:00:07.998Z");
      const limits = yield* readZaiUsageLimits({
        enabled: true,
        serverUrl: "",
        environment: { XDG_DATA_HOME: "/instance/data", ZAI_API_KEY: "env-key" },
      }).pipe(
        Effect.provideService(
          FileSystem.FileSystem,
          FileSystem.makeNoop({
            readFileString: (path) => {
              NodeAssert.equal(path, "/instance/data/opencode/auth.json");
              return Effect.succeed(
                JSON.stringify({ "zai-coding-plan": { type: "api", key: "zai-key" } }),
              );
            },
          }),
        ),
        Effect.provideService(
          HttpClient.HttpClient,
          HttpClient.make((request) => {
            NodeAssert.equal(request.url, "https://api.z.ai/api/monitor/usage/quota/limit");
            NodeAssert.equal(request.headers.authorization, "zai-key");
            return Effect.succeed(
              HttpClientResponse.fromWeb(
                request,
                Response.json({
                  code: 200,
                  msg: "Operation successful",
                  success: true,
                  data: {
                    limits: [
                      {
                        type: "TOKENS_LIMIT",
                        unit: 3,
                        percentage: 5,
                        nextResetTime: rollingResetMs,
                      },
                      {
                        type: "TOKENS_LIMIT",
                        unit: 6,
                        percentage: 1,
                        nextResetTime: weeklyResetMs,
                      },
                      { type: "TIME_LIMIT", unit: 5, percentage: 0, nextResetTime: mcpResetMs },
                    ],
                  },
                }),
              ),
            );
          }),
        ),
        Effect.provide(Layer.mergeAll(NodeServices.layer, NodeCrypto.layer)),
      );
      NodeAssert.equal(limits.unavailable, undefined);
      NodeAssert.equal(typeof limits.credentialFingerprint, "string");
      NodeAssert.deepEqual(
        limits.windows.map(({ id, kind, usedPercent, resetsAt, providerIds, modelIds }) => ({
          id,
          kind,
          usedPercent,
          resetsAt,
          providerIds,
          modelIds,
        })),
        [
          {
            id: "zai_rolling",
            kind: "session",
            usedPercent: 5,
            resetsAt: "2026-10-07T22:55:05.649Z",
            providerIds: ["zai-coding-plan", "zai"],
            modelIds: undefined,
          },
          {
            id: "zai_weekly",
            kind: "weekly",
            usedPercent: 1,
            resetsAt: "2026-10-14T17:54:54.983Z",
            providerIds: ["zai-coding-plan", "zai"],
            modelIds: undefined,
          },
          {
            id: "zai_mcp",
            kind: "other",
            usedPercent: 0,
            resetsAt: "2026-10-09T14:00:07.998Z",
            providerIds: undefined,
            modelIds: [],
          },
        ],
      );
    }),
);

it.effect("merges OpenCode Go and Z.ai usage limits when both are configured", () =>
  Effect.sync(() => {
    const goLimits = {
      checkedAt: "2026-10-07T12:00:00.000Z",
      credentialFingerprint: "go-fp",
      windows: [
        {
          id: "go_rolling",
          kind: "session" as const,
          label: "Go · Session",
          usedPercent: 10,
        },
      ],
    };
    const zaiLimits = {
      checkedAt: "2026-10-07T12:00:01.000Z",
      credentialFingerprint: "zai-fp",
      windows: [
        {
          id: "zai_rolling",
          kind: "session" as const,
          label: "Z.ai · 5h",
          usedPercent: 25,
        },
      ],
    };
    const merged = mergeUsageLimits(goLimits, zaiLimits);
    NodeAssert.equal(merged.unavailable, undefined);
    NodeAssert.equal(merged.credentialFingerprint, "go-fp+zai-fp");
    NodeAssert.deepEqual(
      merged.windows.map((window) => window.id),
      ["go_rolling", "zai_rolling"],
    );
    const kimiLimits = {
      checkedAt: "2026-10-07T12:00:02.000Z",
      credentialFingerprint: "kimi-fp",
      windows: [{ id: "kimi_300", kind: "session" as const, label: "Kimi · 5h", usedPercent: 5 }],
    };
    const all = mergeUsageLimits(goLimits, zaiLimits, kimiLimits);
    NodeAssert.equal(all.credentialFingerprint, "go-fp+zai-fp+kimi-fp");
    NodeAssert.equal(all.checkedAt, "2026-10-07T12:00:02.000Z");
    const unsupported = {
      checkedAt: all.checkedAt,
      windows: [],
      unavailable: { reason: "unsupported" as const },
    };
    const failed = { ...unsupported, unavailable: { reason: "probeFailed" as const } };
    // A failed read shows only when no other read has windows.
    NodeAssert.equal(
      mergeUsageLimits(unsupported, failed, unsupported).unavailable?.reason,
      "probeFailed",
    );
    NodeAssert.equal(mergeUsageLimits(kimiLimits, failed).unavailable, undefined);
  }),
);

// The shape Kimi's /coding/v1/usages answered with on 2026-12-14: numbers as strings, each
// limit's length kept apart from its spending.
const KIMI_LIMITS = {
  limits: [
    {
      window: { duration: 300, timeUnit: "TIME_UNIT_MINUTE" },
      detail: { limit: "100", remaining: "40", resetTime: "2026-12-15T00:25:54.703545Z" },
    },
    {
      window: { duration: 10080, timeUnit: "TIME_UNIT_MINUTE" },
      detail: { limit: "1000", used: "250", remaining: "750" },
    },
    { window: { duration: 1, timeUnit: "TIME_UNIT_DAY" }, detail: { limit: "0", remaining: "0" } },
    {
      window: { duration: 2, timeUnit: "TIME_UNIT_FORTNIGHT" },
      detail: { limit: "1", remaining: "1" },
    },
  ],
};

const KIMI_PROVIDERS = ["kimi-for-coding", "kimi-code", "kimi"];

/** Reads Kimi limits for a key that auth.json holds under OpenCode's built-in Kimi id. */
const readKimi = (response: unknown) =>
  readKimiUsageLimits({
    enabled: true,
    serverUrl: "",
    environment: { XDG_DATA_HOME: "/instance/data" },
  }).pipe(
    Effect.provideService(
      FileSystem.FileSystem,
      FileSystem.makeNoop({
        readFileString: (path) => {
          NodeAssert.equal(path, "/instance/data/opencode/auth.json");
          return Effect.succeed(
            JSON.stringify({ "kimi-for-coding": { type: "api", key: "kimi-key" } }),
          );
        },
      }),
    ),
    Effect.provideService(
      HttpClient.HttpClient,
      HttpClient.make((request) => {
        NodeAssert.equal(request.url, "https://api.kimi.com/coding/v1/usages");
        NodeAssert.equal(request.headers.authorization, "Bearer kimi-key");
        return Effect.succeed(HttpClientResponse.fromWeb(request, Response.json(response)));
      }),
    ),
    Effect.provide(Layer.mergeAll(NodeServices.layer, NodeCrypto.layer)),
  );

const describeKimiWindows = (limits: ServerProviderUsageLimits) =>
  limits.windows.map(
    ({ id, kind, label, usedPercent, windowDurationMins, resetsAt, providerIds }) => ({
      id,
      kind,
      label,
      usedPercent,
      windowDurationMins,
      resetsAt,
      providerIds,
    }),
  );

it.effect("reads Kimi limits with a Bearer key and names each window after its own length", () =>
  Effect.gen(function* () {
    const limits = yield* readKimi(KIMI_LIMITS);
    NodeAssert.equal(limits.unavailable, undefined);
    NodeAssert.equal(typeof limits.credentialFingerprint, "string");
    NodeAssert.deepEqual(describeKimiWindows(limits), [
      {
        id: "kimi_300",
        kind: "session",
        label: "Kimi · 5h",
        usedPercent: 60,
        windowDurationMins: 300,
        resetsAt: "2026-12-15T00:25:54.703Z",
        providerIds: KIMI_PROVIDERS,
      },
      {
        id: "kimi_10080",
        kind: "weekly",
        label: "Kimi · Weekly",
        usedPercent: 25,
        windowDurationMins: 10080,
        resetsAt: undefined,
        providerIds: KIMI_PROVIDERS,
      },
      // A limit of zero is spent in full; a window of unknown length is dropped.
      {
        id: "kimi_1440",
        kind: "other",
        label: "Kimi · 1d",
        usedPercent: 100,
        windowDurationMins: 1440,
        resetsAt: undefined,
        providerIds: KIMI_PROVIDERS,
      },
    ]);
  }),
);

it.effect("reads Kimi's ratio pools and measures the monthly pool as a calendar month", () =>
  Effect.gen(function* () {
    const limits = yield* readKimi({
      limits: KIMI_LIMITS.limits.slice(0, 3),
      usages: {
        limit_5h: { used_ratio: 0.25 },
        limit_month_total: { used_ratio: 0.72, reset_time: "2027-01-15T00:00:00Z" },
        limit_unrelated: { used_ratio: "not a number" },
      },
    });
    NodeAssert.equal(limits.unavailable, undefined);
    NodeAssert.deepEqual(describeKimiWindows(limits), [
      // The plan's own meter sets the percentage; the counted limit still supplies the reset.
      {
        id: "kimi_300",
        kind: "session",
        label: "Kimi · 5h",
        usedPercent: 25,
        windowDurationMins: 300,
        resetsAt: "2026-12-15T00:25:54.703Z",
        providerIds: KIMI_PROVIDERS,
      },
      {
        id: "kimi_10080",
        kind: "weekly",
        label: "Kimi · Weekly",
        usedPercent: 25,
        windowDurationMins: 10080,
        resetsAt: undefined,
        providerIds: KIMI_PROVIDERS,
      },
      {
        id: "kimi_monthly",
        kind: "monthly",
        label: "Kimi · Monthly",
        usedPercent: 72,
        windowDurationMins: 44_640,
        resetsAt: "2027-01-15T00:00:00.000Z",
        providerIds: KIMI_PROVIDERS,
      },
      {
        id: "kimi_1440",
        kind: "other",
        label: "Kimi · 1d",
        usedPercent: 100,
        windowDurationMins: 1440,
        resetsAt: undefined,
        providerIds: KIMI_PROVIDERS,
      },
    ]);
  }),
);

it.effect("reads the monthly total that older Kimi plans report beside their limits", () =>
  Effect.gen(function* () {
    const limits = yield* readKimi({
      usage: {
        limit: "2048",
        used: "214",
        remaining: "1834",
        resetTime: "2027-01-09T15:23:13.716839Z",
      },
      limits: [
        {
          window: { duration: 300, timeUnit: "TIME_UNIT_MINUTE" },
          detail: {
            limit: "200",
            used: "139",
            remaining: "61",
            resetTime: "2026-01-06T13:33:02.717479433Z",
          },
        },
      ],
    });
    NodeAssert.equal(limits.unavailable, undefined);
    NodeAssert.deepEqual(describeKimiWindows(limits), [
      {
        id: "kimi_300",
        kind: "session",
        label: "Kimi · 5h",
        usedPercent: 69.5,
        windowDurationMins: 300,
        resetsAt: "2026-01-06T13:33:02.717Z",
        providerIds: KIMI_PROVIDERS,
      },
      {
        id: "kimi_monthly",
        kind: "monthly",
        label: "Kimi · Monthly",
        usedPercent: (214 / 2048) * 100,
        windowDurationMins: 44_640,
        resetsAt: "2027-01-09T15:23:13.716Z",
        providerIds: KIMI_PROVIDERS,
      },
    ]);
  }),
);

it.effect("reports Kimi as unsupported when its answer says the plan has ended", () =>
  Effect.gen(function* () {
    const limits = yield* readKimi({});
    NodeAssert.equal(limits.unavailable?.reason, "unsupported");
  }),
);

it.effect(
  "finds a Kimi key stored under a custom integration id and scopes its windows to it",
  () =>
    Effect.gen(function* () {
      const fs = yield* FileSystem.FileSystem;
      const dataHome = yield* fs.makeTempDirectoryScoped();
      yield* fs.makeDirectory(`${dataHome}/opencode`);
      const database = yield* Effect.acquireRelease(
        Effect.sync(() => new NodeSqlite.DatabaseSync(`${dataHome}/opencode/opencode.db`)),
        (database) => Effect.sync(() => database.close()),
      );
      database.exec(
        "CREATE TABLE credential (id text PRIMARY KEY, integration_id text, value text, active integer, time_created integer, time_updated integer)",
      );
      const insert = database.prepare("INSERT INTO credential VALUES (?, ?, ?, ?, ?, ?)");
      insert.run(
        "cred_kimi",
        "kimi-code-plan-global",
        JSON.stringify({ type: "key", key: "stored-kimi-key" }),
        1,
        1,
        1,
      );
      insert.run(
        "cred_unrelated",
        "moonshotai",
        JSON.stringify({ type: "key", key: "unrelated-key" }),
        1,
        1,
        1,
      );
      const authorizations: string[] = [];
      const limits = yield* readKimiUsageLimits({
        enabled: true,
        serverUrl: "",
        environment: { XDG_DATA_HOME: dataHome },
      }).pipe(
        Effect.provideService(
          HttpClient.HttpClient,
          HttpClient.make((request) => {
            authorizations.push(request.headers.authorization ?? "");
            return Effect.succeed(
              HttpClientResponse.fromWeb(
                request,
                Response.json({ limits: KIMI_LIMITS.limits.slice(0, 1) }),
              ),
            );
          }),
        ),
      );
      NodeAssert.deepEqual(authorizations, ["Bearer stored-kimi-key"]);
      NodeAssert.equal(limits.unavailable, undefined);
      NodeAssert.deepEqual(limits.windows[0]?.providerIds, [
        "kimi-for-coding",
        "kimi-code",
        "kimi",
        "kimi-code-plan-global",
      ]);
    }).pipe(Effect.scoped, Effect.provide(Layer.mergeAll(NodeServices.layer, NodeCrypto.layer))),
);

it.effect("reports Kimi as unsupported without a request when no key is stored", () =>
  Effect.gen(function* () {
    const limits = yield* readKimiUsageLimits({
      enabled: true,
      serverUrl: "",
      environment: { XDG_DATA_HOME: "/instance/data" },
    }).pipe(
      Effect.provideService(
        FileSystem.FileSystem,
        FileSystem.makeNoop({ readFileString: () => Effect.succeed("{}") }),
      ),
      Effect.provideService(
        HttpClient.HttpClient,
        HttpClient.make(() => Effect.die("no key is stored, so nothing may be requested")),
      ),
      Effect.provide(Layer.mergeAll(NodeServices.layer, NodeCrypto.layer)),
    );
    NodeAssert.equal(limits.unavailable?.reason, "unsupported");
  }),
);

const runtimeMock = {
  state: {
    runVersionError: null as Error | null,
    runVersionPending: false,
    versionStdout: DEFAULT_VERSION_STDOUT,
    inventoryError: null as Error | null,
    connectionError: null as Error | null,
    inventoryCwd: null as string | null,
    startCalls: 0,
    closeCalls: 0,
    sdkClientInputs: [] as Array<{
      baseUrl: string;
      directory: string;
      serverPassword?: string;
    }>,
    inventory: {
      providerList: { connected: [] as string[], all: [] as unknown[], default: {} },
      agents: [] as unknown[],
      skills: [] as unknown[],
    } as unknown,
  },
  reset() {
    this.state.runVersionError = null;
    this.state.runVersionPending = false;
    this.state.versionStdout = DEFAULT_VERSION_STDOUT;
    this.state.inventoryError = null;
    this.state.connectionError = null;
    this.state.inventoryCwd = null;
    this.state.startCalls = 0;
    this.state.closeCalls = 0;
    this.state.sdkClientInputs.length = 0;
    this.state.inventory = {
      providerList: { connected: [], all: [] as unknown[], default: {} },
      agents: [] as unknown[],
      skills: [] as unknown[],
    };
  },
};

const OpenCodeRuntimeTestDouble: OpenCodeRuntime.OpenCodeRuntime["Service"] = {
  startOpenCodeServerProcess: ({ serverPassword, environment }) =>
    Effect.gen(function* () {
      runtimeMock.state.startCalls += 1;
      yield* Effect.addFinalizer(() =>
        Effect.sync(() => {
          runtimeMock.state.closeCalls += 1;
        }),
      );
      const effectiveServerPassword = OpenCodeRuntime.resolveOpenCodeServerPassword({
        external: false,
        ...(serverPassword !== undefined ? { serverPassword } : {}),
        ...(environment !== undefined ? { environment } : {}),
      });
      return {
        url: "http://127.0.0.1:4301",
        ...(effectiveServerPassword !== undefined
          ? { serverPassword: effectiveServerPassword }
          : {}),
        version: "1.14.19",
        isRunning: Effect.succeed(true),
        exitCode: Effect.never,
      };
    }),
  connectToOpenCodeServer: ({ serverUrl, serverPassword }) =>
    Effect.gen(function* () {
      if (runtimeMock.state.connectionError) {
        return yield* new OpenCodeRuntime.OpenCodeRuntimeError({
          operation: "global.health",
          detail: runtimeMock.state.connectionError.message,
          cause: runtimeMock.state.connectionError,
        });
      }
      if (!serverUrl) {
        yield* Effect.addFinalizer(() =>
          Effect.sync(() => {
            runtimeMock.state.closeCalls += 1;
          }),
        );
      }
      return {
        url: serverUrl ?? "http://127.0.0.1:4301",
        ...(serverPassword ? { serverPassword } : {}),
        version: "1.14.19",
        exitCode: null,
        external: Boolean(serverUrl),
      };
    }),
  runOpenCodeCommand: () =>
    runtimeMock.state.runVersionPending
      ? Effect.never
      : runtimeMock.state.runVersionError
        ? Effect.fail(
            new OpenCodeRuntime.OpenCodeRuntimeError({
              operation: "runOpenCodeCommand",
              detail: runtimeMock.state.runVersionError.message,
              cause: runtimeMock.state.runVersionError,
            }),
          )
        : Effect.succeed({ stdout: runtimeMock.state.versionStdout, stderr: "", code: 0 }),
  createOpenCodeSdkClient: (input) => {
    runtimeMock.state.sdkClientInputs.push(input);
    return Effect.succeed(
      {} as unknown as Effect.Success<
        ReturnType<OpenCodeRuntime.OpenCodeRuntime["Service"]["createOpenCodeSdkClient"]>
      >,
    );
  },
  loadOpenCodeInventory: () =>
    runtimeMock.state.inventoryError
      ? Effect.fail(
          new OpenCodeRuntime.OpenCodeRuntimeError({
            operation: "loadOpenCodeInventory",
            detail: runtimeMock.state.inventoryError.message,
            cause: runtimeMock.state.inventoryError,
          }),
        )
      : Effect.succeed(runtimeMock.state.inventory as OpenCodeRuntime.OpenCodeInventory),
  loadOpenCodeSkills: () => Effect.succeed([]),
};

beforeEach(() => {
  runtimeMock.reset();
});

const layerTest = Layer.succeed(OpenCodeRuntime.OpenCodeRuntime, OpenCodeRuntimeTestDouble).pipe(
  Layer.provideMerge(Layer.mergeAll(NodeServices.layer, NodeCrypto.layer)),
);

// As the instance registry hands them to the driver: a referenced password is already read.
const makeOpenCodeSettings = (overrides?: Partial<OpenCodeSettings>) => {
  const settings = decodeOpenCodeSettings({
    enabled: true,
    binaryPath: "opencode",
    serverUrl: "",
    serverPassword: "",
    customModels: [],
    ...overrides,
  });
  return { ...settings, serverPassword: settingsSecretLiteral(settings.serverPassword) };
};

const checkProvider = Effect.fn("checkProvider")(function* (
  settings: ReturnType<typeof makeOpenCodeSettings>,
  cwd = process.cwd(),
  environment?: NodeJS.ProcessEnv,
  server = replayOpenCodeServer(OPENCODE_1_RESPONSES, settings.serverPassword),
  openCode2Models: Effect.Effect<
    ReadonlyArray<OpenCode2Model>,
    OpenCodeRuntime.OpenCodeRuntimeError
  > = Effect.succeed([]),
  compatibility?: ProviderCompatibilityLookup,
) {
  return yield* Effect.scoped(
    Effect.gen(function* () {
      const serverOwner = yield* OpenCodeServerOwner.make({
        binaryPath: settings.binaryPath,
        directory: cwd,
        ...(settings.serverPassword ? { serverPassword: settings.serverPassword } : {}),
        ...(environment ? { environment } : {}),
      });
      const probe = probeOpenCodeRuntime(settings, environment).pipe(
        Effect.provideService(HttpClient.HttpClient, server),
        Effect.provideService(OpenCodeRuntime.OpenCodeRuntime, OpenCodeRuntimeTestDouble),
      );
      return yield* checkOpenCodeProviderStatus(
        settings,
        cwd,
        probe,
        openCode2Models,
        Effect.succeed([]),
        environment,
        compatibility,
      ).pipe(Effect.provideService(OpenCodeServerOwner.OpenCodeServerOwner, serverOwner));
    }),
  );
});

it.layer(layerTest)("checkOpenCodeProviderStatus", (it) => {
  it("serves the model-picker agent option from the server's agent roster", () => {
    const catalog: ReadonlyArray<OpenCode2Model> = [
      {
        providerID: "zai-coding-plan",
        id: "glm-5.3-flash",
        name: "GLM-5.3-Flash",
        variants: [{ id: "low" }],
      },
    ];
    const agents: ReadonlyArray<OpenCode2AgentListing> = [
      { id: "sisyphus", name: "Sisyphus", mode: "primary", hidden: false },
      { id: "build", name: "Build", mode: "primary", hidden: true },
      { id: "kibitzer-recall", name: "Kibitzer", mode: "subagent", hidden: false },
    ];
    const models = openCode2ProviderModels({ customModels: [] }, catalog, agents);
    const option = models[0]?.capabilities?.optionDescriptors?.find(
      (descriptor) => descriptor.id === "agent",
    );
    // Only primary, non-hidden agents are offered; the first one is the default.
    NodeAssert.equal(option?.type, "select");
    if (option?.type !== "select") return;
    NodeAssert.deepEqual(
      option.options.map((choice) => choice.id),
      ["sisyphus"],
    );
    NodeAssert.equal(option.currentValue, "sisyphus");
    NodeAssert.equal(
      models[0]?.capabilities?.optionDescriptors?.some((descriptor) => descriptor.id === "variant"),
      true,
    );
    NodeAssert.equal(
      openCode2ProviderModels({ customModels: [] }, catalog, []).some((model) =>
        model.capabilities?.optionDescriptors?.some((descriptor) => descriptor.id === "agent"),
      ),
      false,
    );
  });

  it.effect("keeps an empty legacy catalog retryable until connected providers list models", () =>
    Effect.gen(function* () {
      const upstream = { id: "openai", name: "OpenAI", models: {} };
      runtimeMock.state.inventory = {
        providerList: { connected: ["openai"], all: [upstream], default: {} },
        agents: [],
        skills: [],
      };
      const settings = makeOpenCodeSettings();
      const empty = yield* checkProvider(settings);
      NodeAssert.equal(empty.status, "warning");
      NodeAssert.equal(empty.auth.status, "unknown");
      NodeAssert.deepEqual(empty.models, []);

      upstream.models = {
        "gpt-5.4": { id: "gpt-5.4", name: "GPT-5.4", variants: {} },
      };
      const ready = yield* checkProvider(settings);
      NodeAssert.equal(ready.status, "ready");
      NodeAssert.equal(ready.auth.status, "authenticated");
      NodeAssert.deepEqual(
        ready.models.map((model) => model.slug),
        ["openai/gpt-5.4"],
      );
    }),
  );

  it.effect("emits OpenCode variant defaults so trait picker can resolve a visible selection", () =>
    Effect.gen(function* () {
      runtimeMock.state.inventory = {
        providerList: {
          connected: ["openai"],
          all: [
            {
              id: "openai",
              name: "OpenAI",
              models: {
                "gpt-5.4": {
                  id: "gpt-5.4",
                  name: "GPT-5.4",
                  variants: {
                    none: {},
                    low: {},
                    medium: {},
                    high: {},
                    xhigh: {},
                  },
                },
              },
            },
          ],
          default: {},
        },
        agents: [
          { name: "build", hidden: false, mode: "primary" },
          { name: "plan", hidden: false, mode: "primary" },
        ],
      };

      const snapshot = yield* checkProvider(makeOpenCodeSettings());
      const model = snapshot.models.find((entry) => entry.slug === "openai/gpt-5.4");

      NodeAssert.ok(model);
      const variantDescriptor = model.capabilities?.optionDescriptors?.find(
        (descriptor) => descriptor.id === "variant" && descriptor.type === "select",
      );
      NodeAssert.ok(variantDescriptor && variantDescriptor.type === "select");
      NodeAssert.equal(
        variantDescriptor.options.find((option) => option.isDefault === true)?.id,
        "medium",
      );
      NodeAssert.equal(
        variantDescriptor.options.find((option) => option.id === "xhigh")?.label,
        "Extra High",
      );
      const agentDescriptor = model.capabilities?.optionDescriptors?.find(
        (descriptor) => descriptor.id === "agent" && descriptor.type === "select",
      );
      NodeAssert.ok(agentDescriptor && agentDescriptor.type === "select");
      NodeAssert.equal(
        agentDescriptor.options.find((option) => option.isDefault === true)?.id,
        "build",
      );
    }),
  );

  it.effect("includes OpenCode skills in the provider snapshot", () =>
    Effect.gen(function* () {
      runtimeMock.state.inventory = {
        providerList: {
          connected: ["openai"],
          all: [
            {
              id: "openai",
              name: "OpenAI",
              models: {
                "gpt-5.4": {
                  id: "gpt-5.4",
                  name: "GPT-5.4",
                  variants: {},
                },
              },
            },
          ],
          default: {},
        },
        agents: [],
        skills: [
          {
            name: "openclaw-review",
            description: "Review OpenClaw workflow changes.",
            location: "/Users/test/.agents/skills/openclaw-review/SKILL.md",
          },
          {
            name: "openclaw-triage",
            description: "Triage OpenClaw routing issues.",
            location: "/Users/test/.agents/skills/openclaw-triage/SKILL.md",
          },
          {
            name: "missing-location",
            description: "This incomplete SDK row should be skipped.",
            location: "",
          },
        ],
      };

      const snapshot = yield* checkProvider(makeOpenCodeSettings());

      NodeAssert.deepEqual(
        snapshot.skills.map((skill) => ({
          name: skill.name,
          path: skill.path,
          enabled: skill.enabled,
          shortDescription: skill.shortDescription,
        })),
        [
          {
            name: "openclaw-review",
            path: "/Users/test/.agents/skills/openclaw-review/SKILL.md",
            enabled: true,
            shortDescription: "Review OpenClaw workflow changes.",
          },
          {
            name: "openclaw-triage",
            path: "/Users/test/.agents/skills/openclaw-triage/SKILL.md",
            enabled: true,
            shortDescription: "Triage OpenClaw routing issues.",
          },
        ],
      );
    }),
  );

  it.effect("lists a local OpenCode 2 binary's models in Full access only, never via 1.x", () =>
    Effect.gen(function* () {
      runtimeMock.state.versionStdout = "opencode v2.0.18\n";
      const snapshot = yield* checkProvider(
        makeOpenCodeSettings(),
        process.cwd(),
        undefined,
        undefined,
        Effect.succeed([
          { providerID: "opencode", id: "big-pickle", name: "Big Pickle", variants: [] },
          {
            providerID: "opencode",
            id: "space-bunny-free",
            name: "Space Bunny Free",
            variants: [{ id: "low" }, { id: "medium" }, { id: "high" }, { id: "xhigh" }],
          },
          {
            providerID: "opencode-go",
            id: "deepseek-v4.1-flash",
            name: "DeepSeek V4.1 Flash",
            variants: [{ id: "low" }, { id: "high" }, { id: "max" }],
          },
        ]),
      );

      NodeAssert.equal(snapshot.status, "ready");
      NodeAssert.equal(snapshot.version, "2.0.18");
      NodeAssert.equal("installedVersion" in snapshot, false);
      NodeAssert.deepEqual(snapshot.supportedRuntimeModes, [
        "approval-required",
        "auto-accept-edits",
        "auto",
        "full-access",
      ]);
      NodeAssert.equal(snapshot.showInteractionModeToggle, true);
      NodeAssert.deepEqual(
        snapshot.slashCommands.map((command) => command.name),
        ["compact"],
      );
      NodeAssert.deepEqual(
        snapshot.models.map((model) => model.slug),
        ["opencode/big-pickle", "opencode-go/deepseek-v4.1-flash", "opencode/space-bunny-free"],
      );
      const variant = snapshot.models.find((model) => model.slug === "opencode/space-bunny-free")
        ?.capabilities?.optionDescriptors?.[0];
      NodeAssert.deepEqual(
        variant?.type === "select" ? variant.options.map((option) => option.id) : [],
        [DEFAULT_VARIANT_CHOICE_ID, "low", "medium", "high", "xhigh"],
      );
      NodeAssert.equal(
        variant?.type === "select"
          ? variant.options.find((option) => option.id === "xhigh")?.label
          : undefined,
        "Extra High",
      );
      const goVariant = snapshot.models.find(
        (model) => model.slug === "opencode-go/deepseek-v4.1-flash",
      )?.capabilities?.optionDescriptors?.[0];
      const goVariantIds =
        goVariant?.type === "select" ? goVariant.options.map((option) => option.id) : [];
      NodeAssert.deepEqual(goVariantIds, [DEFAULT_VARIANT_CHOICE_ID, "low", "high", "max"]);
      NodeAssert.equal(
        goVariant?.type === "select"
          ? goVariant.options.find((option) => option.isDefault)?.id
          : undefined,
        "high",
        "an OpenCode Go model badges the default reasoning variant T3 infers",
      );
      NodeAssert.equal(runtimeMock.state.sdkClientInputs.length, 0);
    }),
  );

  it.effect("marks older releases of a family and deprecated models as legacy", () =>
    Effect.gen(function* () {
      const releases = [
        ["opencode", "opus-4-5", "claude-opus", "2025-11-24", "active"],
        ["opencode", "opus-5-5", "claude-opus", "2026-09-22", "active"],
        ["opencode", "opus-preview", "claude-opus", "2026-10-01", "deprecated"],
        ["opencode", "flash", "flash", "2026-09-10", "active"],
        ["opencode", "flash-free", "flash", "2026-09-10", "active"],
        ["opencode", "big-pickle", undefined, "2025-10-17", "active"],
        ["openrouter", "opus-4-5", "claude-opus", "2025-11-24", "active"],
        ["openrouter", "~vendor/flash-latest", "flash", "2026-09-10", "active", [1, 5]],
        ["openrouter", "vendor/flash-2", "flash", "2026-11-17", "active", [1, 5]],
        ["opencode", "gemini-4-argon", "gemini", "2026-10-13", "active", [2, 10]],
        ["opencode", "gemini-4-carbon", "gemini", "2026-11-10", "active", [2, 10]],
        ["opencode", "gemini-4-hydrogen", "gemini", "2026-11-12", "active", [1.5, 7.5]],
        ["opencode", "muse-wonder-1.0", "muse", "2026-10-12", "active", [4, 20]],
        ["opencode", "muse-ember-1.0", "muse", "2026-11-09", "active", [0.1, 0.5]],
        ["opencode", "llama-3.1-8b", "llama", "2026-07-23", "active", [0.05, 0.08]],
        ["opencode", "llama-3.3-70b", "llama", "2026-12-06", "active", [0.6, 0.8]],
      ] as const;
      const legacySlugs = (
        models: ReadonlyArray<{ readonly slug: string; readonly isLegacy?: boolean | undefined }>,
      ) =>
        models
          .filter((model) => model.isLegacy)
          .map((model) => model.slug)
          .toSorted();
      // One OpenCode `family` can hold several model sizes: Carbon replaces Argon at its price,
      // while Hydrogen, Wonder, Ember and the 8b and 70b Llamas are other sizes.
      const expected = ["opencode/gemini-4-argon", "opencode/opus-4-5", "opencode/opus-preview"];

      runtimeMock.state.inventory = {
        providerList: {
          connected: ["opencode", "openrouter"],
          all: ["opencode", "openrouter"].map((providerID) => ({
            id: providerID,
            name: providerID,
            models: Object.fromEntries(
              releases
                .filter(([provider]) => provider === providerID)
                .map(([, id, family, releaseDate, status, cost]) => [
                  id,
                  {
                    id,
                    name: id,
                    family,
                    release_date: releaseDate,
                    status,
                    variants: {},
                    ...(cost ? { cost: { input: cost[0], output: cost[1] } } : {}),
                  },
                ]),
            ),
          })),
          default: {},
        },
        agents: [],
      };
      NodeAssert.deepEqual(
        legacySlugs((yield* checkProvider(makeOpenCodeSettings())).models),
        expected,
      );

      runtimeMock.state.versionStdout = "opencode v2.0.18\n";
      const openCode2 = yield* checkProvider(
        makeOpenCodeSettings(),
        process.cwd(),
        undefined,
        undefined,
        Effect.succeed(
          releases.map(([providerID, id, family, releaseDate, status, cost]) => ({
            providerID,
            id,
            name: id,
            variants: [],
            family,
            released: Date.parse(releaseDate),
            deprecated: status === "deprecated",
            ...(cost ? { price: `${cost[0]}/${cost[1]}` } : {}),
          })),
        ),
      );
      NodeAssert.deepEqual(legacySlugs(openCode2.models), expected);
    }),
  );
});

it.layer(layerTest)("checkOpenCodeProviderStatus with configured server URL", (it) => {
  it.effect.each(["401 Unauthorized", "status=403 body={}"])(
    "keeps explicit authentication rejection actionable: %s",
    (detail) =>
      Effect.gen(function* () {
        runtimeMock.state.connectionError = new Error(detail);
        const snapshot = yield* checkProvider(
          makeOpenCodeSettings({ serverUrl: "http://127.0.0.1:9999" }),
        );

        NodeAssert.equal(snapshot.status, "error");
        NodeAssert.equal(snapshot.auth.status, "unauthenticated");
        NodeAssert.equal(
          snapshot.message,
          "OpenCode server rejected authentication. Check the server URL and password.",
        );
      }),
  );

  it.effect("routes a configured OpenCode 2 server to the 2.x check, never via 1.x", () =>
    Effect.gen(function* () {
      const settings = makeOpenCodeSettings({
        serverUrl: "http://127.0.0.1:9999",
        serverPassword: "secret-password",
      });
      const snapshot = yield* checkProvider(
        settings,
        process.cwd(),
        undefined,
        replayOpenCodeServer(OPENCODE_2_RESPONSES, "secret-password"),
      );

      NodeAssert.equal(snapshot.status, "warning");
      NodeAssert.equal(snapshot.version, "2.0.18");
      NodeAssert.equal("installedVersion" in snapshot, false);
      NodeAssert.deepEqual(snapshot.supportedRuntimeModes, [
        "approval-required",
        "auto-accept-edits",
        "auto",
        "full-access",
      ]);
      NodeAssert.equal(runtimeMock.state.sdkClientInputs.length, 0);
    }),
  );

  it.effect("reports a version the policy rates broken before loading inventory", () =>
    Effect.gen(function* () {
      const snapshot = yield* checkProvider(
        makeOpenCodeSettings(),
        undefined,
        undefined,
        undefined,
        undefined,
        () =>
          Effect.succeed({
            status: "broken",
            message: null,
            recommendedVersion: null,
            recommendedRange: ">=2.0.18",
          }),
      );

      NodeAssert.equal(snapshot.status, "error");
      NodeAssert.match(snapshot.message ?? "", /OpenCode 1\.14\.19 does not work/);
      NodeAssert.equal(runtimeMock.state.sdkClientInputs.length, 0);
    }),
  );
});

const model = (id: string): OpenCode2Model => ({
  providerID: "github-copilot",
  id,
  name: id,
  variants: [],
});

const agent = (id: string): OpenCode2AgentListing => ({
  id,
  name: id,
  mode: "primary",
  hidden: false,
});

it.effect("publishes the catalog OpenCode lists after its startup snapshot had settled", () =>
  Effect.gen(function* () {
    const startup = [model("startup-only")];
    const live = [model("live-only")];
    let listed = startup;
    const read = Effect.sync(() => listed);
    const events = yield* Queue.unbounded<{ readonly type: string }>();
    const watch = yield* makeOpenCode2CatalogWatch();
    const seen: Array<ReadonlyArray<OpenCode2Model> | undefined> = [];
    yield* Stream.runForEach(watch.changes, (catalog) =>
      Effect.sync(() => seen.push(catalog)),
    ).pipe(Effect.forkScoped);
    const load = yield* makeOpenCode2ModelLoader(
      watch
        .follow("server", Effect.succeed(Stream.fromQueue(events)), read)
        .pipe(Effect.andThen(read)),
    );
    const check = yield* Effect.forkChild(load);
    yield* TestClock.adjust("1 second");
    NodeAssert.deepEqual(yield* Fiber.join(check), startup);

    // Discovery ends long after two reads agreed, and only the event says so.
    yield* TestClock.adjust("6 seconds");
    listed = live;
    yield* Queue.offer(events, { type: "session.updated" });
    yield* TestClock.adjust("1 second");
    NodeAssert.deepEqual(seen.at(-1), startup);
    yield* Queue.offer(events, { type: "model.updated" });
    yield* TestClock.adjust("1 second");
    NodeAssert.deepEqual(seen.at(-1), live);
  }),
);

it.effect("republishes an unchanged catalog only when the agent roster changes", () =>
  Effect.gen(function* () {
    const live = [model("live-only")];
    const read = Effect.succeed(live);
    const events = yield* Queue.unbounded<{ readonly type: string }>();
    const watch = yield* makeOpenCode2CatalogWatch();
    const seen: Array<ReadonlyArray<OpenCode2Model> | undefined> = [];
    yield* Stream.runForEach(watch.changes, (catalog) =>
      Effect.sync(() => {
        seen.push(catalog);
      }),
    ).pipe(Effect.forkScoped);
    let roster: ReadonlyArray<OpenCode2AgentListing> = [];
    const agentsRead = Effect.sync(() => roster);
    yield* watch.follow(
      "server",
      Effect.succeed(Stream.fromQueue(events)),
      read,
      undefined,
      agentsRead,
    );
    yield* TestClock.adjust("1 second");
    // The subscription replays the current (undefined) value, then the settled catalog lands.
    NodeAssert.deepEqual(seen, [undefined, live]);

    // Agents materialize after models on a fresh server: the roster change re-emits the catalog
    // so the picker's agent option arrives.
    roster = [agent("sisyphus")];
    yield* Queue.offer(events, { type: "agent.updated" });
    yield* TestClock.adjust("1 second");
    NodeAssert.deepEqual(seen, [undefined, live, live]);

    // An idle rotation re-settles the same catalog with the same roster: nothing re-emits, or
    // the picker's agent option would flicker on every rotation.
    yield* Queue.offer(events, { type: "agent.updated" });
    yield* TestClock.adjust("1 second");
    NodeAssert.deepEqual(seen, [undefined, live, live]);

    // A later roster change still re-emits the unchanged catalog.
    roster = [agent("sisyphus"), agent("atlas")];
    yield* Queue.offer(events, { type: "model.updated" });
    yield* TestClock.adjust("1 second");
    NodeAssert.deepEqual(seen, [undefined, live, live, live]);

    // Unrelated events still publish nothing.
    yield* Queue.offer(events, { type: "session.updated" });
    yield* TestClock.adjust("1 second");
    NodeAssert.deepEqual(seen, [undefined, live, live, live]);
  }),
);

it.effect("serves the last non-empty roster when a fresh server reads empty", () =>
  Effect.gen(function* () {
    let current: ReadonlyArray<OpenCode2AgentListing> = [];
    const cell = makeStickyOpenCode2AgentRoster();
    const read = cell.wrap(Effect.sync(() => current));
    // A cold driver has no roster yet: an empty read stays empty.
    NodeAssert.deepEqual(yield* read, []);
    current = [agent("sisyphus")];
    NodeAssert.deepEqual(yield* read, [agent("sisyphus")]);
    // A read racing a fresh server's lazy materialization returns the previous roster.
    current = [];
    NodeAssert.deepEqual(yield* read, [agent("sisyphus")]);
    current = [agent("atlas")];
    NodeAssert.deepEqual(yield* read, [agent("atlas")]);
  }),
);

it.effect("keeps the last listed catalog once its server has stopped", () =>
  Effect.gen(function* () {
    const live = [model("live-only")];
    let running = true;
    const read = Effect.suspend(() =>
      running
        ? Effect.succeed(live)
        : Effect.fail(
            new OpenCodeRuntime.OpenCodeRuntimeError({
              operation: "model.list",
              detail: "stopped",
            }),
          ),
    );
    const events = yield* Queue.unbounded<{ readonly type: string }, "closed">();
    const watch = yield* makeOpenCode2CatalogWatch();
    const seen: Array<ReadonlyArray<OpenCode2Model> | undefined> = [];
    yield* Stream.runForEach(watch.changes, (catalog) =>
      Effect.sync(() => seen.push(catalog)),
    ).pipe(Effect.forkScoped);
    const follow = watch.follow("server", Effect.succeed(Stream.fromQueue(events)), read);
    yield* follow;
    yield* TestClock.adjust("1 second");
    NodeAssert.deepEqual(seen.at(-1), live);

    running = false;
    yield* Queue.offer(events, { type: "model.updated" });
    yield* Queue.fail(events, "closed");
    yield* TestClock.adjust("10 seconds");
    NodeAssert.deepEqual(seen.at(-1), live);

    // The next check's read follows the restarted server instead of the ended stream.
    running = true;
    const restarted = yield* Queue.unbounded<{ readonly type: string }>();
    const next = [model("after-restart")];
    yield* watch.follow(
      "server",
      Effect.succeed(Stream.fromQueue(restarted)),
      Effect.succeed(next),
    );
    yield* TestClock.adjust("1 second");
    NodeAssert.deepEqual(seen.at(-1), next);
  }),
);

it("marks a default OpenCode 2 model so clients do not take the alphabetically first one", () => {
  // OpenCode Go's Beam Contributor sorts first by name, is free, and trains on request data.
  const catalog: ReadonlyArray<OpenCode2Model> = [
    { providerID: "openai", id: "gpt-5.5", name: "GPT 5.5", variants: [] },
    { providerID: "anthropic", id: "claude-sonnet-5-5", name: "Claude Sonnet 5.5", variants: [] },
    {
      providerID: "opencode-go",
      id: "beam-contributor",
      name: "Beam Contributor",
      providerName: "OpenCode Go",
      variants: [],
      price: "0/0",
    },
  ];
  const models = openCode2ProviderModels({ customModels: [] }, catalog);
  const resolved =
    models.find((model) => model.isDefault && !model.isCustom) ??
    models.find((model) => !model.isCustom);

  NodeAssert.notEqual(resolved?.slug, "opencode-go/beam-contributor");
  NodeAssert.ok(models.some((model) => model.isDefault));
});
