import { RELAY_API_PATHS } from "@/lib/apiPaths";
import { normalizeExposeName } from "../../../shared/tunnel/expose-name";
import type { ShareKind } from "../../../shared/tunnel/share-input";
import { formatToken, type TunnelCommandOS } from "../../../shared/tunnel/shell";

export type { TunnelCommandOS };

export interface TunnelCommandOptions {
  currentOrigin: string;
  target: string;
  name: string;
  os: TunnelCommandOS;
  shareKind?: ShareKind;
  servePath?: string;
}

export function buildTunnelCommandParts({
  currentOrigin,
  name,
  os,
  target,
  shareKind = "port",
  servePath = "",
}: TunnelCommandOptions): {
  installBlock: string;
  runBlock: string;
  command: string;
} {
  const isFile = shareKind === "file";
  const targetValue = target.trim() === "" ? "3000" : target.trim();
  const normalizedName = normalizeExposeName(name);
  const isOptionLikeTarget = !isFile && targetValue.startsWith("-");
  const leadingArgs = isFile
    ? [
        servePath.startsWith("-")
          ? formatToken(`--serve=${servePath}`, os)
          : `--serve ${formatToken(servePath, os)}`,
      ]
    : isOptionLikeTarget
      ? []
      : [formatToken(targetValue, os)];

  const exposeArgs: string[] = [];
  if (normalizedName !== "") {
    exposeArgs.push(`--name ${formatToken(normalizedName, os)}`);
  }
  if (currentOrigin.trim() !== "") {
    exposeArgs.push(`--relays ${formatToken(currentOrigin, os)}`);
  }

  const exposeOptions = isOptionLikeTarget
    ? [...exposeArgs, "--", formatToken(targetValue, os)]
    : [...leadingArgs, ...exposeArgs];
  const runBlock = ["portal expose", ...exposeOptions].join(" ");

  const installBlock = buildInstallBlock(currentOrigin, os);
  return { installBlock, runBlock, command: `${installBlock}\n${runBlock}` };
}

function buildInstallBlock(currentOrigin: string, os: TunnelCommandOS): string {
  const path = os === "windows" ? RELAY_API_PATHS.install.powershell : RELAY_API_PATHS.install.shell;
  const url = formatToken(new URL(path, currentOrigin).toString(), os);
  if (os === "windows") {
    return `$ProgressPreference = 'SilentlyContinue';\nirm ${url} | iex;`;
  }
  const curlFlags = isLocalRelayOrigin(currentOrigin) ? "-fksSL" : "-fsSL";
  return `curl ${curlFlags} ${url} | bash && export PATH="$HOME/.local/bin:$HOME/bin:$PATH"`;
}

export function isLocalRelayOrigin(origin: string): boolean {
  try {
    const hostname = new URL(origin).hostname.trim().toLowerCase();
    return (
      hostname === "localhost" ||
      hostname === "127.0.0.1" ||
      hostname === "::1" ||
      hostname === "[::1]" ||
      hostname.endsWith(".localhost")
    );
  } catch {
    return false;
  }
}
