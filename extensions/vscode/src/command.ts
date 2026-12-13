export type ShellTarget = "unix" | "windows";

const LEASE_NAME_MAX_LENGTH = 63;
const DNS_LABEL_PATTERN = /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/;
const CANONICAL_SHAPE_PATTERN = /(^|-)[0-9a-f]{40}$/;

export const defaultRelayRegistryURL = "https://raw.githubusercontent.com/gosuda/portal-tunnel/main/registry.json";
export const defaultTunnelDownloadBaseURL = "https://github.com/gosuda/portal-tunnel/releases/latest/download";

export interface TunnelCommandOptions {
  readonly host: string;
  readonly name: string;
  readonly relayList: string;
  readonly thumbnail: string;
}

export interface TunnelCommandRuntime {
  readonly platform: NodeJS.Platform;
  readonly arch: string;
}

export function normalizeExposeName(value: string): string {
  const name = normalizeLabel(value);
  return CANONICAL_SHAPE_PATTERN.test(name) ? "" : name;
}

function normalizeLabel(value: string): string {
  const cleaned = sanitizeExposeNameInput(value);
  if (cleaned === "") {
    return "";
  }
  if (/^[a-z0-9-]+$/.test(cleaned)) {
    if (cleaned.startsWith("xn--") && cleaned.length > LEASE_NAME_MAX_LENGTH) {
      return "";
    }
    return cleaned.slice(0, LEASE_NAME_MAX_LENGTH).replace(/-+$/, "");
  }
  const ascii = toASCIILabel(cleaned);
  if (ascii.length > LEASE_NAME_MAX_LENGTH || !DNS_LABEL_PATTERN.test(ascii)) {
    return "";
  }
  return ascii;
}

function sanitizeExposeNameInput(value: string): string {
  const input = value.trim().toLowerCase().normalize("NFC");
  if (input === "") {
    return "";
  }
  let output = "";
  let previousHyphen = false;
  for (const char of input) {
    if (char === "-" || /[\p{L}\p{N}]/u.test(char)) {
      output += char;
      previousHyphen = false;
      continue;
    }
    if (!previousHyphen) {
      output += "-";
      previousHyphen = true;
    }
  }
  return output.replace(/^-+|-+$/g, "");
}

function toASCIILabel(label: string): string {
  const suffix = ".example.test";
  try {
    const hostname = new URL(`https://${label}${suffix}`).hostname;
    if (!hostname.endsWith(suffix)) {
      return "";
    }
    return hostname.slice(0, -suffix.length);
  } catch {
    return "";
  }
}

export function validateName(value: string): string | undefined {
  if (!value.trim()) {
    return undefined;
  }
  if (normalizeExposeName(value) === "") {
    return "Enter a valid DNS service name (not a 40-character hex address)";
  }
  return undefined;
}

export function validateThumbnailUrl(value: string): string | undefined {
  const trimmed = value.trim();
  if (!trimmed) {
    return undefined;
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return "Enter a valid http:// or https:// URL, or leave empty";
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return "Thumbnail URL must use http:// or https://";
  }
  return undefined;
}

export function validateHost(value: string): string | undefined {
  const target = value.trim();
  if (!target) { return "Required"; }
  if (target.startsWith("-")) {
    return "Enter a local target, not a command-line option";
  }
  return undefined;
}

export function validateRelayUrl(value: string): string | undefined {
  const trimmed = value.trim();
  if (!trimmed) {
    return "Required";
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return "Enter a valid https:// URL";
  }
  if (parsed.protocol !== "https:") {
    return "Portal relay URLs must use https://";
  }
  return undefined;
}

export function resolveTunnelInstallerURL(
  platform: NodeJS.Platform = process.platform,
  arch: string = process.arch
): string | undefined {
  if (arch !== "x64" && arch !== "arm64") {
    return undefined;
  }
  if (platform === "darwin" || platform === "linux") {
    return `${defaultTunnelDownloadBaseURL}/install.sh`;
  }
  if (platform === "win32") {
    return `${defaultTunnelDownloadBaseURL}/install.ps1`;
  }
  return undefined;
}

export function buildCommand(
  opts: TunnelCommandOptions,
  runtime: TunnelCommandRuntime = process
): string {
  const { host, name, relayList, thumbnail } = opts;
  const hostError = validateHost(host);
  if (hostError !== undefined) {
    throw new Error(`Invalid tunnel host: ${hostError}`);
  }
  const nameError = validateName(name);
  if (nameError !== undefined) {
    throw new Error(`Invalid tunnel name: ${nameError}`);
  }
  const thumbnailError = validateThumbnailUrl(thumbnail);
  if (thumbnailError !== undefined) {
    throw new Error(`Invalid thumbnail URL: ${thumbnailError}`);
  }
  const target: ShellTarget = runtime.platform === "win32" ? "windows" : "unix";
  const tunnelInstallerURL = resolveTunnelInstallerURL(runtime.platform, runtime.arch);
  if (!tunnelInstallerURL) {
    throw new Error(
      `Unsupported platform ${runtime.platform}/${runtime.arch}. Portal supports macOS, Linux, and Windows on x64 or arm64.`
    );
  }
  const exposeArgs: string[] = [];

  const normalizedName = normalizeExposeName(name);
  if (normalizedName) {
    exposeArgs.push(`--name ${formatToken(normalizedName, target)}`);
  }
  if (relayList.trim()) {
    exposeArgs.push(`--relays ${formatToken(relayList.trim(), target)}`);
  }
  if (thumbnail.trim()) {
    exposeArgs.push(`--thumbnail ${formatToken(thumbnail.trim(), target)}`);
  }

  const exposeCommand = `expose ${[...exposeArgs, "--", formatToken(host.trim(), target)].join(" ")}`;

  if (target === "windows") {
    return [
      `$ProgressPreference = 'SilentlyContinue'`,
      `irm ${formatToken(tunnelInstallerURL, target)} | iex`,
      `$PortalBin = Join-Path $env:LOCALAPPDATA 'portal\\bin\\portal.exe'`,
      `if (-not (Test-Path $PortalBin)) { throw 'Portal install failed: portal.exe not found.' }`,
      `& $PortalBin ${exposeCommand}`,
    ].join(";\n");
  }

  return [
    `set -e`,
    `PORTAL_INSTALLER="$(mktemp "\${TMPDIR:-/tmp}/portal-install.XXXXXX" 2>/dev/null || mktemp -t portal-install)"`,
    `curl -fsSL ${formatToken(tunnelInstallerURL, target)} -o "$PORTAL_INSTALLER"`,
    `sh "$PORTAL_INSTALLER"`,
    `rm -f "$PORTAL_INSTALLER"`,
    `PORTAL_BIN="$(command -v portal 2>/dev/null || true)"`,
    `if [ -z "$PORTAL_BIN" ] && [ -x "$HOME/.local/bin/portal" ]; then PORTAL_BIN="$HOME/.local/bin/portal"; fi`,
    `if [ -z "$PORTAL_BIN" ] && [ -x "$HOME/bin/portal" ]; then PORTAL_BIN="$HOME/bin/portal"; fi`,
    `if [ -z "$PORTAL_BIN" ]; then echo "Portal install failed: portal executable not found." >&2; exit 1; fi`,
    `"$PORTAL_BIN" ${exposeCommand}`,
  ].join("\n");
}

function quoteShellValue(value: string): string {
  return "'" + value.replace(/'/g, `'\"'\"'`) + "'";
}

function quotePowerShellValue(value: string): string {
  return `'${value.replace(/['\u2018-\u201b]/g, "$&$&")}'`;
}

export function formatToken(value: string, target: ShellTarget): string {
  if (/^[A-Za-z0-9:/.=_-]+$/.test(value)) {
    return value;
  }
  return target === "windows" ? quotePowerShellValue(value) : quoteShellValue(value);
}
