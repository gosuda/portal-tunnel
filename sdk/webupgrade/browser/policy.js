export const RESERVED_PORTAL_ROOT = "/_portal";
export const DISCOVERY_PATH = "/_portal/upgrade/discovery";
export const BYPASS_HEADER = "x-portal-upgrade-bypass";

// Match in the decoded path space used by Go's URL.Path and the file index.
export function matchUpgradePath(allowed, pathname) {
  if (!Array.isArray(allowed) || !allowed.length || !pathname.startsWith("/") || pathname.startsWith("//")) return "";
  if (/%(?:2e|2f|5c)/i.test(pathname)) return "";
  let path;
  try {
    path = decodeURIComponent(pathname);
  } catch {
    return "";
  }
  if (/[\x00-\x1f\x7f\\?#]|%(?![\da-f]{2})|%(?:0[\da-f]|1[\da-f]|7f|2e|2f|5c)/i.test(path)) return "";
  const parts = path.split("/").filter(Boolean);
  if (!parts.length || parts.includes(".") || parts.includes("..")) return "";
  const norm = "/" + parts.join("/");
  if (norm === RESERVED_PORTAL_ROOT || norm.startsWith(RESERVED_PORTAL_ROOT + "/")) return "";
  return allowed.some((prefix) => norm === prefix || norm.startsWith(prefix + "/")) ? norm : "";
}

export function isStrongETag(etag) {
  return typeof etag === "string" && /^"[\x21\x23-\x7e\x80-\xff]+"$/.test(etag.trim());
}
