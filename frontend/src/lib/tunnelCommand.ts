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

  const installBlock = buildInstallBlock(os);
  return { installBlock, runBlock, command: `${installBlock}\n${runBlock}` };
}

function buildInstallBlock(os: TunnelCommandOS): string {
  const release = "https://github.com/gosuda/portal-tunnel/releases/latest/download";
  if (os === "windows") {
    return `$ProgressPreference = 'SilentlyContinue';\nirm ${release}/install.ps1 -ErrorAction Stop | iex -ErrorAction Stop;`;
  }
  return `bash -o pipefail -c 'curl -fsSL ${release}/install.sh | bash' && export PATH="$HOME/.local/bin:$HOME/bin:$PATH" &&`;
}
