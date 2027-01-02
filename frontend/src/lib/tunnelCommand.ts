import { RELAY_API_PATHS } from "@/lib/apiPaths";
import { normalizeExposeName } from "../../../shared/tunnel/expose-name";
import type { ShareInput } from "../../../shared/tunnel/share-input";
import { formatToken, type TunnelCommandOS } from "../../../shared/tunnel/shell";

export type { TunnelCommandOS };

interface TunnelCommandOptions {
  currentOrigin: string;
  share: ShareInput;
  name: string;
  os: TunnelCommandOS;
}

export function buildTunnelCommandParts({
  currentOrigin,
  name,
  os,
  share,
}: TunnelCommandOptions): {
  installBlock: string;
  runBlock: string;
  command: string;
} {
  const isFile = share.kind === "file";
  const targetValue = share.target || "3000";
  const normalizedName = normalizeExposeName(name);
  const isOptionLikeTarget = !isFile && targetValue.startsWith("-");
  const leadingArgs = isFile
    ? [
        share.path.startsWith("-")
          ? formatToken(`--serve=${share.path}`, os)
          : `--serve ${formatToken(share.path, os)}`,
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
    const installer = "https://github.com/gosuda/portal-tunnel/releases/latest/download/install.ps1";
    return `$ProgressPreference = 'SilentlyContinue';\nif (-not (Get-Command portal -ErrorAction SilentlyContinue)) { irm ${installer} | iex };`;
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
