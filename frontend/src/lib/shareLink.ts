export type ShareKind = "url" | "file" | "port";

export interface ShareInput {
  kind: ShareKind;
  target: string;
  path: string;
}

const WINDOWS_PATH = /^[A-Za-z]:[\\/]/;
const UNC_PATH = /^\\\\/;
const HTML_ENTRY_FILE = /\.html?$/i;

function isFilesystemPathInput(trimmed: string): boolean {
  return (
    WINDOWS_PATH.test(trimmed) ||
    UNC_PATH.test(trimmed) ||
    trimmed === "." ||
    trimmed === ".." ||
    /[\\/]/.test(trimmed) ||
    HTML_ENTRY_FILE.test(trimmed)
  );
}

export function classifyShareInput(raw: string): ShareInput {
  const trimmed = raw.trim();
  if (trimmed === "") {
    return { kind: "port", target: "", path: "" };
  }

  if (/^https?:\/\//i.test(trimmed)) {
    const target = urlToExposeTarget(trimmed);
    return { kind: "url", target, path: "" };
  }

  if (/^file:\/\//i.test(trimmed)) {
    const path = fileURLToPath(trimmed);
    return { kind: "file", target: "", path };
  }

  if (isFilesystemPathInput(trimmed)) {
    return { kind: "file", target: "", path: trimmed };
  }

  return { kind: "port", target: trimmed, path: "" };
}

function urlToExposeTarget(raw: string): string {
  try {
    const parsed = new URL(raw);
    if (parsed.hostname === "") {
      return "";
    }
    if (parsed.protocol === "https:") {
      const port = parsed.port || "443";
      return `https://${parsed.hostname}:${port}`;
    }
    if (parsed.protocol === "http:") {
      return parsed.port ? `${parsed.hostname}:${parsed.port}` : parsed.hostname;
    }
    return "";
  } catch {
    return "";
  }
}

function fileURLToPath(raw: string): string {
  try {
    const parsed = new URL(raw);
    let path = decodeURIComponent(parsed.pathname);
    if (/^\/[A-Za-z]:[\\/]/.test(path)) {
      path = path.slice(1);
    }
    return path;
  } catch {
    return raw.replace(/^file:\/\//i, "");
  }
}
