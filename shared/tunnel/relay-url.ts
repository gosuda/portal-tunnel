export function normalizeRelayURL(raw: string): string {
  let trimmed = raw.trim();
  if (trimmed === "") {
    throw new Error("relay url is empty");
  }
  if (!trimmed.includes("://")) {
    trimmed = `https://${trimmed.replace(/^\/\//, "")}`;
  }

  const authority = relayAuthority(trimmed);
  if (authority.includes("@") || authority.endsWith(":")) {
    throw new Error("relay url is invalid");
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error("relay url is invalid");
  }
  if (parsed.hostname === "") {
    throw new Error("relay url host is empty");
  }
  if (parsed.port !== "") {
    const port = Number(parsed.port);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error("relay url port must be between 1 and 65535");
    }
  }

  let scheme = parsed.protocol.replace(/:$/, "").toLowerCase();
  if (scheme === "http" && isLocalRelayHost(authorityHost(authority))) {
    scheme = "https";
  }
  if (scheme !== "https") {
    throw new Error("relay url must use https");
  }

  let path = parsed.pathname.replace(/\/+$/, "");
  if (path.endsWith("/relay")) {
    path = path.slice(0, -"/relay".length);
  }

  const explicitPort = /^[^\\]*(:\d+)$/.exec(authority)?.[1];
  const host = explicitPort ? parsed.hostname + explicitPort : parsed.host;
  return `${scheme}://${host}${path}`;
}

export function normalizeRelayURLList(raw: string): string {
  const seen = new Set<string>();
  const normalized: string[] = [];
  for (const part of raw.split(",")) {
    if (part.trim() === "") {
      continue;
    }
    const url = normalizeRelayURL(part);
    if (!seen.has(url)) {
      seen.add(url);
      normalized.push(url);
    }
  }
  return normalized.join(",");
}

function relayAuthority(raw: string): string {
  const schemeEnd = raw.indexOf("://");
  const start = schemeEnd >= 0 ? schemeEnd + 3 : 0;
  let end = raw.length;
  for (const delimiter of ["/", "?", "#"]) {
    const at = raw.indexOf(delimiter, start);
    if (at >= 0 && at < end) {
      end = at;
    }
  }
  return raw.slice(start, end);
}

function authorityHost(authority: string): string {
  if (authority.startsWith("[")) {
    const close = authority.indexOf("]");
    return close === -1 ? authority : authority.slice(1, close);
  }
  const colon = authority.indexOf(":");
  return colon === -1 ? authority : authority.slice(0, colon);
}

function isLocalRelayHost(hostname: string): boolean {
  const host = hostname.replace(/^\[|\]$/g, "").toLowerCase().replace(/\.$/, "");
  if (host === "localhost" || host === "::1" || host.endsWith(".localhost")) {
    return true;
  }
  if (/^127(?:\.(?:0|[1-9]\d{0,2})){3}$/.test(host)) {
    return host.split(".").every((part) => Number(part) <= 255);
  }
  return false;
}
