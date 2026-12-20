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

/** A graphical session is already in the server's environment, so children inherit it. */
export const hasGraphicalLinuxSession = (env: NodeJS.ProcessEnv): boolean =>
  [env.DISPLAY, env.WAYLAND_DISPLAY].some(
    (value) => value !== undefined && value.trim().length > 0,
  );

/** Plasma publishes each login's environment to the systemd user manager and restores the
 * previous one at logout, so the manager's `Environment` is the session that is logged in now. */
export const MANAGER_ENVIRONMENT_ARGS: ReadonlyArray<string> = [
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

/**
 * Pick the curated session keys out of that property's JSON, with raw values, unlike
 * `systemctl show-environment`'s `$'...'` quoting. Nothing is invented: without a display in
 * the manager's environment, nobody is logged in, and a child gets no session variables at all.
 */
export const parseDesktopSessionEnv = (
  managerEnvironmentJson: string,
): Readonly<Record<string, string>> => {
  let entries: ReadonlyArray<unknown>;
  try {
    const parsed: unknown = JSON.parse(managerEnvironmentJson);
    if (!isManagerEnvironment(parsed)) return {};
    entries = parsed.data;
  } catch {
    return {};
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
  return env.DISPLAY === undefined && env.WAYLAND_DISPLAY === undefined ? {} : env;
};
