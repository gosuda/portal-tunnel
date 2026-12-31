import { RELAY_API_PATHS } from "@/lib/apiPaths";
import { normalizeExposeName } from "@/lib/exposeName";
import type { ShareKind } from "@/lib/shareLink";
import {
  authBlocksUDP,
  buildAuthArgs,
  DEFAULT_TUNNEL_AUTH,
  type TunnelAuthOptions,
} from "./tunnelAuth";
import { isLocalRelayOrigin, normalizeAbsoluteHTTPURL } from "./tunnelUrls";
import type { TunnelCommandOS } from "./tunnelShell";
import { formatToken } from "./tunnelShell";

export interface TunnelCommandOptions {
  currentOrigin: string;
  target: string;
  name: string;
  relayUrls: string[];
  discovery: boolean;
  thumbnailURL: string;
  enableUDP?: boolean;
  udpPort?: string;
  os: TunnelCommandOS;
  shareKind?: ShareKind;
  servePath?: string;
  auth?: TunnelAuthOptions;
}

export function buildTunnelCommand(options: TunnelCommandOptions): string {
  const { installLine, exposeHead, exposeOptions } =
    buildTunnelCommandParts(options);

  return joinTunnelCommand(installLine, exposeHead, exposeOptions);
}

export function udpBlockReason(
  shareKind: ShareKind,
  auth: TunnelAuthOptions
): "target" | "auth" | null {
  if (shareKind !== "port") {
    return "target";
  }
  return authBlocksUDP(auth) ? "auth" : null;
}

function udpExposeArgs(udpPort: string, os: TunnelCommandOS): string[] {
  const args = ["--udp"];
  const normalizedUDPPort = udpPort.trim();
  if (normalizedUDPPort !== "") {
    args.push(`--udp-addr ${formatToken(normalizedUDPPort, os)}`);
  }
  return args;
}

function buildTunnelCommandParts({
  currentOrigin,
  discovery,
  enableUDP = false,
  name,
  os,
  relayUrls,
  target,
  thumbnailURL,
  udpPort = "",
  shareKind = "port",
  servePath = "",
  auth = DEFAULT_TUNNEL_AUTH,
}: TunnelCommandOptions): {
  installLine: string;
  exposeHead: string;
  exposeOptions: string[];
} {
  const isFile = shareKind === "file";
  const targetValue = target.trim() === "" ? "3000" : target.trim();
  const normalizedName = normalizeExposeName(name);
  const relayURLValue =
    relayUrls.length > 0 ? relayUrls.join(",") : currentOrigin;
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
  const installScriptURL = new URL(
    RELAY_API_PATHS.install.shell,
    currentOrigin
  ).toString();
  const installPowerShellURL =
    "https://github.com/gosuda/portal-tunnel/releases/latest/download/install.ps1";

  const exposeArgs: string[] = [];

  if (normalizedName !== "") {
    exposeArgs.push(`--name ${formatToken(normalizedName, os)}`);
  }
  if (relayUrls.length > 0) {
    exposeArgs.push(`--relays ${formatToken(relayURLValue, os)}`);
  }
  if (!discovery) {
    exposeArgs.push("--discovery=false");
  }

  const normalizedThumbnailURL = normalizeAbsoluteHTTPURL(thumbnailURL);
  if (normalizedThumbnailURL !== "") {
    exposeArgs.push(`--thumbnail ${formatToken(normalizedThumbnailURL, os)}`);
  }
  if (enableUDP && udpBlockReason(shareKind, auth) === null) {
    exposeArgs.push(...udpExposeArgs(udpPort, os));
  }

  if (auth.method !== "none") {
    exposeArgs.push(...buildAuthArgs(auth, os));
  }

  const exposeOptions = isOptionLikeTarget
    ? [...exposeArgs, "--", formatToken(targetValue, os)]
    : [...leadingArgs, ...exposeArgs];
  if (os === "windows") {
    return {
      installLine: [
        `$ProgressPreference = 'SilentlyContinue';`,
        `if (-not (Get-Command portal -ErrorAction SilentlyContinue)) { irm ${formatToken(installPowerShellURL, os)} | iex };`,
      ].join("\n"),
      exposeHead: "portal expose",
      exposeOptions,
    };
  }

  const curlFlags = isLocalRelayOrigin(currentOrigin) ? "-fksSL" : "-fsSL";
  return {
    installLine: `curl ${curlFlags} ${formatToken(installScriptURL, os)} | bash && export PATH="$HOME/.local/bin:$HOME/bin:$PATH"`,
    exposeHead: "portal expose",
    exposeOptions,
  };
}

function joinTunnelCommand(
  installLine: string,
  exposeHead: string,
  exposeOptions: string[]
): string {
  return [installLine, [exposeHead, ...exposeOptions].join(" ")].join("\n");
}

export type { TunnelCommandOS } from "./tunnelShell";
export {
  authBlocksUDP,
  buildSecretCommand,
  classifyAuthAllow,
  validateTunnelAuth,
  addAuthAllow,
  isListedSubject,
  DEFAULT_TUNNEL_AUTH,
  GOOGLE_OIDC_ISSUER,
} from "./tunnelAuth";
export type {
  TunnelAuthMethod,
  TunnelAuthOptions,
  TunnelAuthField,
  TunnelAuthIssue,
} from "./tunnelAuth";
export {
  buildTunnelPreviewURL,
  buildServiceStatusHostname,
  buildAuthRedirectURLs,
  applicationAuthHost,
  buildAuthIssueCommand,
  normalizeAbsoluteHTTPURL,
} from "./tunnelUrls";
