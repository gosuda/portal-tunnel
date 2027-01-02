import { normalizeExposeName } from "../../../shared/tunnel/expose-name";
import {
  normalizeRelayURL,
  normalizeRelayURLList,
} from "../../../shared/tunnel/relay-url";
import { formatToken, type TunnelCommandOS } from "../../../shared/tunnel/shell";

export type ShellTarget = TunnelCommandOS;
export { formatToken, normalizeExposeName, normalizeRelayURL };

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
  try {
    normalizeRelayURL(trimmed);
  } catch {
    return "Enter a valid relay URL accepted by portal expose";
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
    let normalizedRelayList: string;
    try {
      normalizedRelayList = normalizeRelayURLList(relayList);
    } catch {
      throw new Error("Invalid relay URL list");
    }
    if (normalizedRelayList !== "") {
      exposeArgs.push(`--relays ${formatToken(normalizedRelayList, target)}`);
    }
  }
  if (thumbnail.trim()) {
    exposeArgs.push(`--thumbnail ${formatToken(thumbnail.trim(), target)}`);
  }

  const exposeCommand = `expose ${[...exposeArgs, "--", formatToken(host.trim(), target)].join(" ")}`;

  if (target === "windows") {
    const installCommand = `irm ${formatToken(tunnelInstallerURL, target)} | iex`;
    return [
      `$ProgressPreference = 'SilentlyContinue'`,
      `$PortalProgramFiles = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64).OpenSubKey('SOFTWARE\\Microsoft\\Windows\\CurrentVersion').GetValue('ProgramFilesDir')`,
      `$PortalBin = Join-Path $PortalProgramFiles 'Portal\\bin\\portal.exe'`,
      `$PortalAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)`,
      `if (-not (Test-Path $PortalBin)) { if ($PortalAdmin) { ${installCommand} } else { throw 'Portal is not installed. Run PowerShell as administrator, then install it: ${installCommand}' } }`,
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
