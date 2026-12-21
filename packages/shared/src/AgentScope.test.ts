// oxlint-disable effecttsgo/node-builtin-import -- runs the generated launch command with spawnSync to check its real quoting
import * as NodeChildProcess from "node:child_process";
import * as NodeFS from "node:fs";
import * as NodeOS from "node:os";
import * as NodePath from "node:path";

import { describe, expect, it } from "@effect/vitest";

import { AGENT_OOM_SCORE_ADJ, agentScopeCommand, agentScopeLauncherScript } from "./AgentScope.ts";
import * as HostProcess from "./HostProcess.ts";

describe.skipIf(HostProcess.Platform.defaultValue() !== "linux")("agentScopeCommand", () => {
  it("raises the OOM score and execs the command with its arguments in the same process", () => {
    const launch = agentScopeCommand({
      command: "/bin/sh",
      args: [
        "-c",
        'printf "%s\\n" "$$" "$(cat /proc/self/oom_score_adj)" "$@"',
        "agent",
        "a b",
        "$HOME",
      ],
    });
    const child = NodeChildProcess.spawnSync(launch.command, [...launch.args], {
      encoding: "utf8",
    });
    const [pid, score, ...args] = child.stdout.trimEnd().split("\n");
    expect(Number(pid)).toBe(child.pid);
    expect(Number(score)).toBe(AGENT_OOM_SCORE_ADJ);
    expect(args).toEqual(["a b", "$HOME"]);

    const directory = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "t3-agent-launcher-"));
    try {
      const launcher = NodePath.join(directory, "launch's");
      NodeFS.writeFileSync(launcher, agentScopeLauncherScript(launch), { mode: 0o700 });
      const launched = NodeChildProcess.spawnSync(launcher, ["--flag", "it's"], {
        encoding: "utf8",
      });
      const [launchedPid, launchedScore, ...launchedArgs] = launched.stdout.trimEnd().split("\n");
      expect(Number(launchedPid)).toBe(launched.pid);
      expect(Number(launchedScore)).toBe(AGENT_OOM_SCORE_ADJ);
      expect(launchedArgs).toEqual(["a b", "$HOME", "--flag", "it's"]);
    } finally {
      NodeFS.rmSync(directory, { recursive: true, force: true });
    }
  });

  it("unsets the variables the scope excludes before it execs the command", () => {
    const scope = {
      systemdRun: "/usr/bin/systemd-run",
      slice: "app.slice",
      unit: "t3code-agent.scope",
      runtimeDir: "/run/user/1000",
      options: [],
    };
    const scriptOf = (unsetEnvironment?: ReadonlyArray<string>) =>
      String(
        agentScopeCommand({
          command: "agent",
          args: [],
          scope: { ...scope, unsetEnvironment },
        }).args[1],
      );
    expect(scriptOf()).not.toContain("unset ");

    const script = scriptOf(["DISPLAY", "WAYLAND_DISPLAY"]);
    const lines = script.split("\n");
    expect(lines.indexOf("shift")).toBeLessThan(lines.indexOf("unset 'DISPLAY' 'WAYLAND_DISPLAY'"));
    expect(lines.at(-1)).toBe('exec "$@"');
    // Stand-ins for systemd-run and the agent: the launch script itself is what runs here.
    const child = NodeChildProcess.spawnSync(
      "/bin/sh",
      [
        "-c",
        script,
        "t3-agent",
        scope.runtimeDir,
        "/bin/sh",
        "-c",
        'printf "%s\\n" "${DISPLAY-unset}" "${WAYLAND_DISPLAY-unset}" "$KEEP"',
      ],
      {
        encoding: "utf8",
        env: { PATH: process.env.PATH, DISPLAY: ":0", WAYLAND_DISPLAY: "w", KEEP: "yes" },
      },
    );
    expect(child.stdout.trimEnd().split("\n")).toEqual(["unset", "unset", "yes"]);
  });
});
