import * as NodeAssert from "node:assert/strict";

import type { ServerProviderUsageLimits } from "@t3tools/contracts/providerUsageLimits";
import * as NodeCrypto from "@effect/platform-node/NodeCrypto";
import * as NodeServices from "@effect/platform-node/NodeServices";
import { it } from "@effect/vitest";
import * as Effect from "effect/Effect";
import * as FileSystem from "effect/FileSystem";
import * as HttpClient from "effect/http/HttpClient";
import * as HttpClientResponse from "effect/http/HttpClientResponse";
import * as Layer from "effect/Layer";
import * as Path from "effect/Path";

import { readPiUsageLimits } from "./usageLimits.ts";

const resetsAt = "2026-12-15T00:00:00.000Z";
const USAGE_ANSWERS: Readonly<Record<string, unknown>> = {
  "https://opencode.ai/zen/go/v1/usage": {
    usage: {
      rolling: { percent: 10, resetsAt },
      weekly: { percent: 20, resetsAt },
      monthly: { percent: 30, resetsAt },
    },
  },
  "https://api.z.ai/api/monitor/usage/quota/limit": {
    code: 200,
    data: {
      limits: [
        { type: "TOKENS_LIMIT", unit: 3, percentage: 40, nextResetTime: Date.parse(resetsAt) },
      ],
    },
  },
  "https://api.kimi.com/coding/v1/usages": {
    limits: [
      {
        window: { duration: 300, timeUnit: "TIME_UNIT_MINUTE" },
        detail: { limit: "100", remaining: "50", resetTime: resetsAt },
      },
    ],
  },
};

/** Answers each plan's usage endpoint and records what Authorization it was asked with. */
const usageClient = (calls: string[]) =>
  HttpClient.make((request) => {
    calls.push(`${request.url} ${request.headers.authorization}`);
    return Effect.succeed(
      HttpClientResponse.fromWeb(request, Response.json(USAGE_ANSWERS[request.url] ?? {})),
    );
  });

/** A home folder whose agent holds the given sign-ins, in the form omo and Pi write them. */
const agentHome = Effect.fn("agentHome")(function* (auth: Record<string, unknown>) {
  const fs = yield* FileSystem.FileSystem;
  const path = yield* Path.Path;
  const home = yield* fs.makeTempDirectoryScoped();
  const dir = path.join(home, ".omo", "agent");
  yield* fs.makeDirectory(dir, { recursive: true });
  yield* fs.writeFileString(path.join(dir, "auth.json"), JSON.stringify(auth));
  return home;
});

const read = (input: Parameters<typeof readPiUsageLimits>[0], client: HttpClient.HttpClient) =>
  readPiUsageLimits(input).pipe(Effect.provideService(HttpClient.HttpClient, client));

const describeWindows = (limits: ServerProviderUsageLimits) =>
  limits.windows.map(
    ({ id, usedPercent, providerIds }) => `${id} ${usedPercent} ${providerIds?.join(",")}`,
  );

it.effect("reads Go, Z.ai and Kimi limits with the sign-ins of an omo agent", () =>
  Effect.gen(function* () {
    const home = yield* agentHome({
      "opencode-go": { type: "api_key", key: "go-key" },
      zai: { type: "api_key", key: "zai-key" },
      "kimi-coding": { type: "api_key", key: "kimi-key", env: { KIMI_CODE_REGION: "global" } },
      anthropic: { type: "oauth", access: "token", refresh: "refresh", expires: 0 },
    });
    const calls: string[] = [];
    const limits = yield* read(
      { enabled: true, binaryPath: "/usr/local/bin/omo-t3-shim", environment: { HOME: home } },
      usageClient(calls),
    );
    NodeAssert.deepEqual(
      [...calls].sort(),
      [
        "https://opencode.ai/zen/go/v1/usage Bearer go-key",
        "https://api.z.ai/api/monitor/usage/quota/limit zai-key",
        "https://api.kimi.com/coding/v1/usages Bearer kimi-key",
      ].sort(),
    );
    NodeAssert.equal(limits.unavailable, undefined);
    NodeAssert.deepEqual(describeWindows(limits), [
      "go_rolling 10 opencode-go",
      "kimi_300 50 kimi-for-coding,kimi-code,kimi,kimi-coding",
      "zai_rolling 40 zai-coding-plan,zai",
      "go_weekly 20 opencode-go",
      "go_monthly 30 opencode-go",
    ]);
    // Each plan's key is fingerprinted apart, so environments merge only on matching plans.
    NodeAssert.equal(limits.credentialFingerprint?.split("+").length, 3);
  }).pipe(Effect.scoped, Effect.provide(Layer.mergeAll(NodeServices.layer, NodeCrypto.layer))),
);

it.effect("a Pi binary reads only ~/.pi/agent and a disabled instance reads nothing", () =>
  Effect.gen(function* () {
    const home = yield* agentHome({ zai: { type: "api_key", key: "omo-key" } });
    const calls: string[] = [];
    const client = usageClient(calls);
    const pi = yield* read(
      { enabled: true, binaryPath: "pi", environment: { HOME: home } },
      client,
    );
    NodeAssert.equal(pi.unavailable?.reason, "unsupported");
    const off = yield* read(
      { enabled: false, binaryPath: "omo", environment: { HOME: home } },
      client,
    );
    NodeAssert.equal(off.unavailable?.reason, "unsupported");
    NodeAssert.deepEqual(calls, []);
    // An omo binary finds its folder through any of the names omo itself honors.
    const named = yield* read(
      {
        enabled: true,
        binaryPath: "omo",
        environment: { HOME: "/nonexistent", OMO_CODING_AGENT_DIR: `${home}/.omo/agent` },
      },
      client,
    );
    NodeAssert.deepEqual(calls, ["https://api.z.ai/api/monitor/usage/quota/limit omo-key"]);
    NodeAssert.deepEqual(
      named.windows.map((window) => window.id),
      ["zai_rolling"],
    );
  }).pipe(Effect.scoped, Effect.provide(Layer.mergeAll(NodeServices.layer, NodeCrypto.layer))),
);
