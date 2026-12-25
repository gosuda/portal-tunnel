export type ShareKind = "url" | "file" | "port";

export interface ShareInput {
  kind: ShareKind;
  target: string;
  path: string;
}

const WINDOWS_PATH = /^[A-Za-z]:[\\/]/;
const UNC_PATH = /^\\\\/;
const HTML_ENTRY_FILE = /\.html?$/i;
const URI_SCHEME = /^[a-z][a-z\d+.-]*:/i;
const HOST_PORT_TARGET = /^[^\s/]+:\d+(?:\/.*)?$/i;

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
    return { kind: "url", target: urlToExposeTarget(trimmed), path: "" };
  }

  if (/^file:\/\//i.test(trimmed)) {
    return { kind: "file", target: "", path: fileURLToPath(trimmed) };
  }

  if (WINDOWS_PATH.test(trimmed) || UNC_PATH.test(trimmed)) {
    return { kind: "file", target: "", path: trimmed };
  }

  if (HOST_PORT_TARGET.test(trimmed)) {
    if (trimmed.includes("/")) {
      return { kind: "url", target: `http://${trimmed}`, path: "" };
    }
    return { kind: "port", target: trimmed, path: "" };
  }

  if (URI_SCHEME.test(trimmed)) {
    return { kind: "url", target: trimmed, path: "" };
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
      return raw.trim();
    }
    parsed.hash = "";
    return parsed.toString();
  } catch {
    return raw.trim();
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
