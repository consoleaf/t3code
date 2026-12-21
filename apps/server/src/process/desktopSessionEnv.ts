import * as HostProcess from "@t3tools/shared/HostProcess";
import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";

import * as ServerConfig from "../config.ts";
import * as ProcessRunner from "../processRunner.ts";

/**
 * The session variables a child needs to act as part of the desktop: displays, the session bus,
 * desktop identity (portals, xdg-open, KDE integration), the user's cursor theme, and the data
 * and config dirs sessions extend with per-user and look-and-feel directories. A curated list,
 * because the manager also carries the session's secrets, such as PAM_KWALLET5_LOGIN.
 */
const DESKTOP_SESSION_ENV_KEYS: ReadonlyArray<string> = [
  "DISPLAY",
  "WAYLAND_DISPLAY",
  "XAUTHORITY",
  "DBUS_SESSION_BUS_ADDRESS",
  "XDG_SESSION_TYPE",
  "XDG_CURRENT_DESKTOP",
  "XDG_SESSION_DESKTOP",
  "XDG_DATA_DIRS",
  "XDG_CONFIG_DIRS",
  "KDE_FULL_SESSION",
  "KDE_SESSION_VERSION",
  "QT_QPA_PLATFORM",
  "XCURSOR_THEME",
  "XCURSOR_SIZE",
];

/** Whether an environment names an X11 or Wayland display. */
export const hasGraphicalLinuxSession = (env: NodeJS.ProcessEnv): boolean =>
  [env.DISPLAY, env.WAYLAND_DISPLAY].some(
    (value) => value !== undefined && value.trim().length > 0,
  );

/** Plasma publishes each login's environment to the systemd user manager and restores the
 * previous one at logout, so the manager's `Environment` is the session that is logged in now. */
const MANAGER_ENVIRONMENT_ARGS: ReadonlyArray<string> = [
  "--user",
  "--json=short",
  "get-property",
  "org.freedesktop.systemd1",
  "/org/freedesktop/systemd1",
  "org.freedesktop.systemd1.Manager",
  "Environment",
];

const isManagerEnvironment = (value: unknown): value is { readonly data: ReadonlyArray<unknown> } =>
  typeof value === "object" && value !== null && "data" in value && Array.isArray(value.data);

const noVariables: Readonly<Record<string, string>> = {};

/** The curated variables of the manager's `Environment` JSON, with raw values, unlike
 * `systemctl show-environment`'s `$'...'` quoting. Input that does not parse reads as none. */
const parseDesktopSessionEnv = (
  managerEnvironmentJson: string,
): Readonly<Record<string, string>> => {
  let entries: ReadonlyArray<unknown>;
  try {
    const parsed: unknown = JSON.parse(managerEnvironmentJson);
    if (!isManagerEnvironment(parsed)) return noVariables;
    entries = parsed.data;
  } catch {
    return noVariables;
  }
  const env: Record<string, string> = {};
  for (const entry of entries) {
    if (typeof entry !== "string") continue;
    const separator = entry.indexOf("=");
    const key = entry.slice(0, separator);
    if (separator > 0 && DESKTOP_SESSION_ENV_KEYS.includes(key)) {
      env[key] = entry.slice(separator + 1);
    }
  }
  return env;
};

/** The curated variables an environment holds. */
const pickDesktopSessionEnv = (env: NodeJS.ProcessEnv): Readonly<Record<string, string>> =>
  Object.fromEntries(
    DESKTOP_SESSION_ENV_KEYS.flatMap((key) => {
      const value = env[key];
      return value === undefined ? [] : [[key, value]];
    }),
  );

export interface DesktopSessionOverrides {
  /** The logged-in session's variables, for the child to get. */
  readonly set: Readonly<Record<string, string>>;
  /** For the child not to inherit: a session's variables the user manager no longer holds. */
  readonly unset: ReadonlyArray<string>;
}

const noOverrides: DesktopSessionOverrides = { set: noVariables, unset: [] };

/**
 * A variable the manager held when the server started and holds no longer belongs to a session
 * that ended or changed: the server still carries it, and a child must not. One the manager
 * never held came from elsewhere, such as a desktop that does not publish its session, and stays.
 */
const desktopSessionOverrides = (
  now: Readonly<Record<string, string>>,
  inherited: NodeJS.ProcessEnv,
  atStart: Readonly<Record<string, string>>,
): DesktopSessionOverrides => ({
  set: hasGraphicalLinuxSession(now) ? now : noVariables,
  unset: DESKTOP_SESSION_ENV_KEYS.filter(
    (key) => now[key] === undefined && atStart[key] !== undefined && inherited[key] !== undefined,
  ),
});

export class DesktopSessionEnv extends Context.Service<
  DesktopSessionEnv,
  {
    /** What a child of this server needs added to, and removed from, the environment it inherits. */
    readonly read: Effect.Effect<DesktopSessionOverrides>;
  }
>()("t3/process/desktopSessionEnv") {}

export const make = Effect.gen(function* () {
  const inherited = yield* HostProcess.Environment;
  if ((yield* HostProcess.Platform) !== "linux") {
    return DesktopSessionEnv.of({ read: Effect.succeed(noOverrides) });
  }
  // The desktop app starts its server inside the login session, so its children inherit a live one.
  if (ServerConfig.isDesktopLaunched(yield* ServerConfig.ServerConfig)) {
    return DesktopSessionEnv.of({
      read: Effect.succeed({ set: pickDesktopSessionEnv(inherited), unset: [] }),
    });
  }
  const runner = yield* ProcessRunner.ProcessRunner;
  const readManager = Effect.fn("DesktopSessionEnv.readManager")(function* () {
    const output = yield* runner
      .run({ command: "busctl", args: MANAGER_ENVIRONMENT_ARGS, timeout: "5 seconds" })
      .pipe(Effect.option);
    if (output._tag === "None" || output.value.code !== 0) return noVariables;
    return parseDesktopSessionEnv(output.value.stdout);
  });
  const atStart = yield* readManager();
  return DesktopSessionEnv.of({
    read: Effect.map(readManager(), (now) => desktopSessionOverrides(now, inherited, atStart)),
  });
});

export const layer = Layer.effect(DesktopSessionEnv, make).pipe(Layer.provide(ProcessRunner.layer));
