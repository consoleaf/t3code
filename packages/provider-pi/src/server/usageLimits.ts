import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as FileSystem from "effect/FileSystem";
import * as Option from "effect/Option";
import * as Path from "effect/Path";

import {
  decodeAuthFile,
  decodeAuthKey,
  kimiPlan,
  mergeUsageLimits,
  readGoUsageLimits,
  readPlanUsageLimits,
  type PlanCredentials,
  zaiPlan,
} from "@t3tools/provider-core/server/codingPlanUsageLimits";
import { expandHomePath } from "@t3tools/provider-core/server/pathExpansion";
import { makeUnavailableUsageLimits } from "@t3tools/provider-core/server/usageLimits";
import * as HostProcess from "@t3tools/shared/HostProcess";

interface PiUsageInput {
  readonly binaryPath: string | undefined;
  readonly environment: NodeJS.ProcessEnv;
}

/** omo and senpi keep their sign-ins in their own agent folder, Pi in ~/.pi/agent. */
const isOmoBinary = (binaryPath: string | undefined) =>
  /omo|senpi/.test(binaryPath?.split(/[\\/]/).pop() ?? "pi");

const readAgentAuth = Effect.fn("readPiAgentAuth")(function* (input: PiUsageInput) {
  const fs = yield* FileSystem.FileSystem;
  const path = yield* Path.Path;
  const home =
    input.environment.HOME || input.environment.USERPROFILE || (yield* HostProcess.HomeDirectory);
  const omo = isOmoBinary(input.binaryPath);
  const dirs = [
    // omo looks for its folder under three names, in this order.
    ...(omo
      ? ["OMO_CODING_AGENT_DIR", "SENPI_CODING_AGENT_DIR", "PI_CODING_AGENT_DIR"]
      : ["PI_CODING_AGENT_DIR"]
    ).flatMap((name) => {
      const dir = input.environment[name];
      return dir ? [path.resolve(expandHomePath(dir, home))] : [];
    }),
    path.join(home, omo ? ".omo" : ".pi", "agent"),
  ];
  for (const dir of dirs) {
    // The first auth.json that exists is the agent's; an unreadable one counts as missing.
    const contents = yield* fs
      .readFileString(path.join(dir, "auth.json"))
      .pipe(Effect.orElseSucceed(() => undefined));
    if (contents !== undefined) return yield* decodeAuthFile(contents);
  }
  return {};
});

/** Reads the coding plans' limits with the keys the agent itself signs in with. */
export const readPiUsageLimits = Effect.fn("readPiUsageLimits")(function* (
  input: PiUsageInput & { readonly enabled: boolean },
) {
  const checkedAt = DateTime.formatIso(yield* DateTime.now);
  if (!input.enabled) return makeUnavailableUsageLimits({ checkedAt, reason: "unsupported" });

  return yield* Effect.gen(function* () {
    const auth = yield* readAgentAuth(input);
    const stored = decodeAuthKey(auth["opencode-go"]);
    const goKey = (
      Option.isSome(stored) ? stored.value.key : input.environment.OPENCODE_API_KEY
    )?.trim();
    const credentials: PlanCredentials = {
      auth,
      stored: () => Effect.succeed([] as const),
    };
    const go = yield* readGoUsageLimits(goKey ? [goKey] : []);
    const plans = yield* Effect.forEach(
      [zaiPlan, kimiPlan],
      (plan) =>
        readPlanUsageLimits(plan, {
          enabled: true,
          environment: input.environment,
          credentials: Effect.succeed(credentials),
        }),
      { concurrency: "unbounded" },
    );
    return mergeUsageLimits(go, ...plans);
  }).pipe(
    Effect.orElseSucceed(() =>
      makeUnavailableUsageLimits({
        checkedAt,
        reason: "probeFailed",
        message: "The agent's sign-in could not be read.",
      }),
    ),
  );
});
