// Portal Upgrade Manager & Portal Transfer Manager (Window runtime).
// Owns transport provider lifecycle in the Window, binds readiness to the
// current client, origin, and exposure generation, and executes HTTP/1.1
// pass-through and bounded resumable 206 range transfers over provider streams
// with automatic fallback to native HTTPS.

import { createIVNPProvider, verifyDirectStatement } from "./providers/ivnp.js";

const RESERVED_PORTAL_ROOT = "/_portal";
const WORKER_SCRIPT_PATH = "/_portal/upgrade/sw.js";
const DISCOVERY_PATH = "/_portal/upgrade/discovery";
const BYPASS_HEADER = "x-portal-upgrade-bypass";

const DEFAULT_LOGICAL_CHUNK_BYTES = 1024 * 1024; // 1 MiB logical validation chunk
const EMIT_SLICE_BYTES = 64 * 1024; // 64 KiB MessageChannel transfer slice
const MAX_HTTP_HEADER_BYTES = 32 * 1024;
const DEFAULT_MAX_CONCURRENT = 8;
const DEFAULT_MAX_RETRIES = 4;

let registerGuardInstalled = false;
/** @type {Set<() => void>} */
const foreignSWCallbacks = new Set();

function installForeignServiceWorkerGuard() {
  if (registerGuardInstalled || typeof navigator === "undefined" || !navigator.serviceWorker) {
    return;
  }
  const proto = Object.getPrototypeOf(navigator.serviceWorker);
  if (!proto || typeof proto.register !== "function") return;
  const nativeRegister = proto.register;
  proto.register = function patchedRegister(scriptURL, options) {
    try {
      const parsed = new URL(String(scriptURL), window.location.origin);
      if (parsed.origin !== window.location.origin || parsed.pathname !== WORKER_SCRIPT_PATH) {
        for (const cb of [...foreignSWCallbacks]) {
          try {
            cb();
          } catch {
            // Ignore teardown errors.
          }
        }
      }
    } catch {
      // Let native register report any malformed URL.
    }
    return nativeRegister.call(this, scriptURL, options);
  };
  registerGuardInstalled = true;
}

async function hasForeignServiceWorker() {
  if (typeof navigator === "undefined" || !navigator.serviceWorker) return false;
  const regs = await navigator.serviceWorker.getRegistrations();
  for (const reg of regs) {
    const worker = reg.installing || reg.waiting || reg.active;
    if (!worker || !worker.scriptURL) continue;
    try {
      const u = new URL(worker.scriptURL);
      if (u.origin === window.location.origin && u.pathname !== WORKER_SCRIPT_PATH) {
        return true;
      }
    } catch {
      return true;
    }
  }
  return false;
}

export async function disableWebUpgrade() {
  if (typeof navigator === "undefined" || !navigator.serviceWorker) return;
  const regs = await navigator.serviceWorker.getRegistrations();
  for (const reg of regs) {
    const worker = reg.installing || reg.waiting || reg.active;
    if (!worker || !worker.scriptURL) continue;
    try {
      const u = new URL(worker.scriptURL);
      if (u.origin === window.location.origin && u.pathname === WORKER_SCRIPT_PATH) {
        worker.postMessage({ type: "portal-upgrade:disable" });
        await reg.unregister();
      }
    } catch {
      // Ignore.
    }
  }
}

function hasUnsafePathChars(raw) {
  for (let i = 0; i < raw.length; i += 1) {
    const code = raw.charCodeAt(i);
    if (code < 0x20 || code === 0x7f || code === 0x5c || code === 0x3f || code === 0x23) {
      return true;
    }
    if (code === 0x25) {
      if (i + 2 >= raw.length) return true;
      const hex = raw.slice(i + 1, i + 3);
      if (!/^[0-9a-fA-F]{2}$/.test(hex)) return true;
      const val = Number.parseInt(hex, 16);
      if (val < 0x20 || val === 0x7f || val === 0x2e || val === 0x2f || val === 0x5c) {
        return true;
      }
    }
  }
  return false;
}

export function normalizeCleanPath(raw) {
  if (!raw || raw[0] !== "/") return "";
  if (raw.length > 1 && (raw[1] === "/" || raw[1] === "\\")) return "";
  if (hasUnsafePathChars(raw)) return "";
  const parts = raw.split("/");
  const out = [];
  for (let i = 0; i < parts.length; i += 1) {
    const seg = parts[i];
    if (seg === "." || seg === "..") return "";
    if (seg === "" && i > 0) continue;
    if (i > 0) out.push(seg);
  }
  return "/" + out.join("/");
}

export function matchUpgradePath(allowed, rawPathname) {
  if (!Array.isArray(allowed) || allowed.length === 0) return "";
  const norm = normalizeCleanPath(rawPathname);
  if (!norm || norm === "/" || norm === RESERVED_PORTAL_ROOT || norm.startsWith(RESERVED_PORTAL_ROOT + "/")) {
    return "";
  }
  for (const prefix of allowed) {
    if (norm === prefix || norm.startsWith(prefix + "/")) {
      return norm;
    }
  }
  return "";
}

export function isStrongETag(etag) {
  if (typeof etag !== "string") return false;
  const s = etag.trim();
  return s.length >= 3 && s.startsWith('"') && s.endsWith('"') && !s.slice(1, -1).includes('"');
}

async function fetchDiscovery(signal) {
  const resp = await fetch(DISCOVERY_PATH, {
    method: "GET",
    cache: "no-store",
    credentials: "omit",
    headers: { [BYPASS_HEADER]: "1", Accept: "application/json" },
    signal,
  });
  const ct = (resp.headers.get("content-type") || "").toLowerCase();
  if (!resp.ok || !ct.includes("application/json")) {
    return { enabled: false, status: resp.status };
  }
  const data = await resp.json();
  if (!data || data.portal_webupgrade !== true || data.enabled !== true) {
    return { enabled: false, status: resp.status };
  }
  return data;
}

async function ensurePortalWorkerActive(signal) {
  const reg = await navigator.serviceWorker.register(WORKER_SCRIPT_PATH, {
    scope: "/",
    updateViaCache: "none",
  });
  if (signal.aborted) {
    throw new DOMException("Aborted", "AbortError");
  }

  let worker = reg.active;
  if (!worker) {
    const candidate = reg.installing || reg.waiting;
    if (!candidate) {
      throw new Error("Portal Service Worker did not install");
    }
    await new Promise((resolve, reject) => {
      if (candidate.state === "activated") {
        resolve();
        return;
      }
      const onState = () => {
        if (candidate.state === "activated") {
          cleanup();
          resolve();
        } else if (candidate.state === "redundant") {
          cleanup();
          reject(new Error("Portal Service Worker became redundant"));
        }
      };
      const onAbort = () => {
        cleanup();
        reject(new DOMException("Aborted", "AbortError"));
      };
      const cleanup = () => {
        candidate.removeEventListener("statechange", onState);
        signal.removeEventListener("abort", onAbort);
      };
      candidate.addEventListener("statechange", onState);
      signal.addEventListener("abort", onAbort, { once: true });
    });
    worker = reg.active;
  }

  if (!navigator.serviceWorker.controller) {
    await new Promise((resolve, reject) => {
      if (navigator.serviceWorker.controller) {
        resolve();
        return;
      }
      const timer = setTimeout(() => {
        cleanup();
        resolve();
      }, 2000);
      const onCtrl = () => {
        cleanup();
        resolve();
      };
      const onAbort = () => {
        cleanup();
        reject(new DOMException("Aborted", "AbortError"));
      };
      const cleanup = () => {
        clearTimeout(timer);
        navigator.serviceWorker.removeEventListener("controllerchange", onCtrl);
        signal.removeEventListener("abort", onAbort);
      };
      navigator.serviceWorker.addEventListener("controllerchange", onCtrl);
      signal.addEventListener("abort", onAbort, { once: true });
    });
  }

  if (!worker || !navigator.serviceWorker.controller) {
    throw new Error("Portal Service Worker is not controlling this client");
  }
  const ctrlURL = new URL(navigator.serviceWorker.controller.scriptURL);
  if (ctrlURL.origin !== window.location.origin || ctrlURL.pathname !== WORKER_SCRIPT_PATH) {
    throw new Error("Origin is controlled by an application Service Worker");
  }
  return navigator.serviceWorker.controller;
}

class ProtocolMismatchError extends Error {
  constructor(message) {
    super(message);
    this.name = "ProtocolMismatchError";
    this.fatalMismatch = true;
  }
}

class TerminalExposureError extends Error {
  constructor(message) {
    super(message);
    this.name = "TerminalExposureError";
    this.terminalExposure = true;
  }
}

function parseSingleRangeBounds(rawRange, totalSize) {
  if (!rawRange) return null;
  const s = rawRange.trim();
  if (s.includes(",")) return { invalid: true };
  const m = /^bytes=(\d*)-(\d*)$/.exec(s);
  if (!m || (m[1] === "" && m[2] === "")) return { invalid: true };

  if (m[1] === "") {
    const suffix = Number(m[2]);
    if (!Number.isSafeInteger(suffix) || suffix <= 0 || totalSize <= 0) {
      return { unsatisfiable: true };
    }
    const start = Math.max(0, totalSize - suffix);
    return { start, end: totalSize - 1 };
  }
  const start = Number(m[1]);
  if (!Number.isSafeInteger(start) || start < 0 || start >= totalSize) {
    return { unsatisfiable: true };
  }
  if (m[2] === "") {
    return { start, end: totalSize - 1 };
  }
  const rawEnd = Number(m[2]);
  if (!Number.isSafeInteger(rawEnd) || rawEnd < start) {
    return { invalid: true };
  }
  return { start, end: Math.min(totalSize - 1, rawEnd) };
}

function parseContentRangeHeader(raw) {
  if (typeof raw !== "string") return null;
  const m = /^bytes (\d+)-(\d+)\/(\d+)$/.exec(raw.trim());
  if (!m) return null;
  const start = Number(m[1]);
  const end = Number(m[2]);
  const total = Number(m[3]);
  if (
    !Number.isSafeInteger(start) ||
    !Number.isSafeInteger(end) ||
    !Number.isSafeInteger(total) ||
    start < 0 ||
    start > end ||
    end >= total
  ) {
    return null;
  }
  return { start, end, total };
}

function encodeHTTP11Request(method, pathAndQuery, host, headers) {
  if (pathAndQuery.includes("\r") || pathAndQuery.includes("\n") || !pathAndQuery.startsWith("/")) {
    throw new Error("invalid HTTP request target");
  }
  const lines = [`${method} ${pathAndQuery} HTTP/1.1`, `Host: ${host}`, "Accept-Encoding: identity", "Connection: close"];
  for (const [k, v] of headers) {
    const lower = k.toLowerCase();
    if (
      lower === "host" ||
      lower === "connection" ||
      lower === "accept-encoding" ||
      lower === "cookie" ||
      lower === "authorization" ||
      k.includes("\r") ||
      k.includes("\n") ||
      v.includes("\r") ||
      v.includes("\n")
    ) {
      continue;
    }
    lines.push(`${k}: ${v}`);
  }
  lines.push("", "");
  return new TextEncoder().encode(lines.join("\r\n"));
}

function findHeaderEnd(buf, len) {
  for (let i = 0; i + 3 < len; i += 1) {
    if (buf[i] === 13 && buf[i + 1] === 10 && buf[i + 2] === 13 && buf[i + 3] === 10) {
      return i;
    }
  }
  return -1;
}

function parseHTTP11Head(rawBytes) {
  const text = new TextDecoder("latin1").decode(rawBytes);
  const lines = text.split("\r\n");
  const statusLine = lines[0] || "";
  const m = /^HTTP\/1\.[01] (\d{3})(?: (.*))?$/.exec(statusLine);
  if (!m) {
    throw new Error("malformed HTTP/1.1 status line");
  }
  const status = Number(m[1]);
  const statusText = m[2] || "";
  const headers = new Headers();
  const rawPairs = [];
  for (let i = 1; i < lines.length; i += 1) {
    const line = lines[i];
    if (!line) continue;
    if (line[0] === " " || line[0] === "\t") {
      throw new Error("obs-fold HTTP header rejected");
    }
    const colon = line.indexOf(":");
    if (colon <= 0) {
      throw new Error("malformed HTTP header line");
    }
    const name = line.slice(0, colon).trim();
    const val = line.slice(colon + 1).trim();
    headers.append(name, val);
    rawPairs.push([name, val]);
  }
  return { status, statusText, headers, rawPairs };
}

class StreamHTTPReader {
  constructor(readable, signal) {
    this.reader = readable.getReader();
    this.signal = signal;
    this.leftover = new Uint8Array(0);
    this.onAbort = () => {
      void this.reader.cancel().catch(() => {});
    };
    signal?.addEventListener("abort", this.onAbort, { once: true });
  }

  async readHead() {
    let buf = new Uint8Array(4096);
    let len = 0;
    while (true) {
      if (this.signal?.aborted) throw new DOMException("Aborted", "AbortError");
      const { value, done } = await this.reader.read();
      if (done) {
        throw new Error("stream closed before HTTP response headers completed");
      }
      if (value && value.byteLength > 0) {
        if (len + value.byteLength > MAX_HTTP_HEADER_BYTES + 65536 && findHeaderEnd(buf, len) < 0) {
          throw new Error("HTTP response headers exceed maximum size");
        }
        if (len + value.byteLength > buf.byteLength) {
          const next = new Uint8Array(Math.max(buf.byteLength * 2, len + value.byteLength));
          next.set(buf.subarray(0, len));
          buf = next;
        }
        buf.set(value, len);
        len += value.byteLength;
        const headerEnd = findHeaderEnd(buf, len);
        if (headerEnd >= 0) {
          if (headerEnd > MAX_HTTP_HEADER_BYTES) {
            throw new Error("HTTP response headers exceed 32 KiB");
          }
          const head = parseHTTP11Head(buf.subarray(0, headerEnd));
          const bodyStart = headerEnd + 4;
          if (bodyStart < len) {
            this.leftover = buf.slice(bodyStart, len);
          }
          return head;
        }
        if (len > MAX_HTTP_HEADER_BYTES) {
          throw new Error("HTTP response headers exceed 32 KiB");
        }
      }
    }
  }

  async readNextChunk() {
    if (this.signal?.aborted) throw new DOMException("Aborted", "AbortError");
    if (this.leftover.byteLength > 0) {
      const chunk = this.leftover;
      this.leftover = new Uint8Array(0);
      return { value: chunk, done: false };
    }
    return this.reader.read();
  }

  async readExactBytes(expectedLength) {
    const out = new Uint8Array(expectedLength);
    let offset = 0;
    while (offset < expectedLength) {
      const { value, done } = await this.readNextChunk();
      if (done) {
        throw new Error(`truncated stream body: got ${offset} of ${expectedLength} bytes`);
      }
      if (!value || value.byteLength === 0) continue;
      if (offset + value.byteLength > expectedLength) {
        throw new ProtocolMismatchError("response body exceeded declared Content-Length");
      }
      out.set(value, offset);
      offset += value.byteLength;
    }
    const extra = await this.readNextChunk();
    if (!extra.done && extra.value && extra.value.byteLength > 0) {
      throw new ProtocolMismatchError("unexpected trailing bytes after Content-Length");
    }
    return out;
  }

  async close() {
    this.signal?.removeEventListener("abort", this.onAbort);
    try {
      await this.reader.cancel();
    } catch {
      // Ignore.
    }
  }
}

function responseHasPrivateMarkers(headers) {
  if (headers.has("set-cookie") || headers.has("www-authenticate")) return true;
  const cc = (headers.get("cache-control") || "").toLowerCase();
  if (cc.split(",").some((d) => d.trim().split("=")[0] === "private")) return true;
  const vary = (headers.get("vary") || "").toLowerCase();
  if (
    vary
      .split(",")
      .map((s) => s.trim())
      .some((t) => t === "*" || t === "cookie" || t === "authorization")
  ) {
    return true;
  }
  return false;
}

/**
 * Starts the Portal Upgrade Manager in the current Window.
 */
export async function startWebUpgrade(options = {}) {
  if (typeof window === "undefined" || !window.isSecureContext || !("serviceWorker" in navigator)) {
    return { active: false, reason: "unsupported-context", stats: () => emptyStats(), close: async () => {} };
  }

  installForeignServiceWorkerGuard();
  if (await hasForeignServiceWorker()) {
    return { active: false, reason: "foreign-service-worker", stats: () => emptyStats(), close: async () => {} };
  }

  const lifecycle = new AbortController();
  if (options.signal) {
    if (options.signal.aborted) lifecycle.abort();
    else options.signal.addEventListener("abort", () => lifecycle.abort(), { once: true });
  }

  let currentSession = null;
  let swChannelPort = null;
  let closed = false;
  let revoked = false;
  let activeTransfers = 0;

  const stats = {
    directRequests: 0,
    transitRequests: 0,
    httpsFallbackRequests: 0,
    directBytes: 0,
    transitBytes: 0,
    httpsFallbackBytes: 0,
    chunkRetries: 0,
    failedClosed: 0,
  };
  const snapshotStats = () => ({ ...stats });

  const onUnload = () => {
    void shutdown(false);
  };
  window.addEventListener("pagehide", onUnload, { once: true });
  window.addEventListener("beforeunload", onUnload, { once: true });

  const onForeignSW = () => {
    void shutdown(true);
  };
  foreignSWCallbacks.add(onForeignSW);

  async function unbindFromWorker() {
    if (swChannelPort) {
      try {
        swChannelPort.close();
      } catch {
        // Ignore.
      }
      swChannelPort = null;
    }
    try {
      navigator.serviceWorker.controller?.postMessage({ type: "portal-upgrade:unbind" });
    } catch {
      // Ignore.
    }
  }

  async function shutdown(unregisterWorker) {
    if (closed) return;
    closed = true;
    lifecycle.abort();
    window.removeEventListener("pagehide", onUnload);
    window.removeEventListener("beforeunload", onUnload);
    foreignSWCallbacks.delete(onForeignSW);
    await unbindFromWorker();
    const s = currentSession;
    currentSession = null;
    if (s && typeof s.close === "function") {
      try {
        await s.close();
      } catch {
        // Ignore.
      }
    }
    if (unregisterWorker) {
      await disableWebUpgrade();
    }
  }

  let discovery;
  try {
    discovery = await fetchDiscovery(lifecycle.signal);
  } catch {
    await shutdown(false);
    return { active: false, reason: "discovery-failed", stats: snapshotStats, close: () => shutdown(false) };
  }

  if (!discovery.enabled || lifecycle.signal.aborted) {
    await shutdown(!discovery.enabled);
    return { active: false, reason: "disabled", stats: snapshotStats, close: () => shutdown(false) };
  }

  const endpoint = {
    origin: window.location.origin,
    generation: String(discovery.generation || ""),
    expectedAddress: String(discovery.address || ""),
    expectedName: String(discovery.name || ""),
    destination: "",
    streamPort: String(discovery.stream_port || "4021"),
    relayedOnly: Boolean(discovery.relayed_only),
    directStatement: String(discovery.direct_statement || ""),
    signalURL: new URL(discovery.signal_url || "/_portal/upgrade/signal", window.location.origin).toString(),
  };

  if (endpoint.directStatement) {
    try {
      const verifiedStmt = await verifyDirectStatement(endpoint.directStatement, {
        expectedAddress: endpoint.expectedAddress,
        expectedName: endpoint.expectedName,
      });
      endpoint.destination = verifiedStmt.ivnp_destination;
      endpoint.relayedOnly = Boolean(endpoint.relayedOnly || verifiedStmt.relayed_only);
    } catch {
      await shutdown(false);
      return { active: false, reason: "invalid-direct-statement", stats: snapshotStats, close: () => shutdown(false) };
    }
  }

  const provider = options.provider || createIVNPProvider();
  try {
    currentSession = await provider.connect(endpoint, lifecycle.signal);
  } catch {
    await shutdown(false);
    return { active: false, reason: "provider-unavailable", stats: snapshotStats, close: () => shutdown(false) };
  }

  // Discard late connections if tab closed, navigated, or aborted during negotiation.
  if (closed || lifecycle.signal.aborted || !currentSession) {
    await shutdown(false);
    return { active: false, reason: "aborted", stats: snapshotStats, close: () => shutdown(false) };
  }

  // Enforce peer destination and service identity binding.
  if (
    endpoint.destination &&
    typeof currentSession.destination === "string" &&
    currentSession.destination.toLowerCase() !== endpoint.destination.toLowerCase()
  ) {
    await shutdown(false);
    return { active: false, reason: "destination-mismatch", stats: snapshotStats, close: () => shutdown(false) };
  }
  if (
    endpoint.expectedAddress &&
    typeof currentSession.peerAddress === "string" &&
    currentSession.peerAddress &&
    currentSession.peerAddress.toLowerCase() !== endpoint.expectedAddress.toLowerCase()
  ) {
    await shutdown(false);
    return { active: false, reason: "address-mismatch", stats: snapshotStats, close: () => shutdown(false) };
  }
  if (endpoint.relayedOnly && currentSession.route === "direct") {
    await shutdown(false);
    return { active: false, reason: "relayed-only-violation", stats: snapshotStats, close: () => shutdown(false) };
  }

  // Confirm no foreign PWA registered a worker and the exposure generation is still live.
  if (await hasForeignServiceWorker()) {
    await shutdown(false);
    return { active: false, reason: "foreign-service-worker", stats: snapshotStats, close: () => shutdown(false) };
  }
  try {
    const confirm = await fetchDiscovery(lifecycle.signal);
    if (
      !confirm.enabled ||
      confirm.generation !== discovery.generation ||
      (confirm.address || "").toLowerCase() !== (discovery.address || "").toLowerCase()
    ) {
      await shutdown(!confirm.enabled);
      return { active: false, reason: "revoked", stats: snapshotStats, close: () => shutdown(false) };
    }
  } catch {
    await shutdown(false);
    return { active: false, reason: "revoked", stats: snapshotStats, close: () => shutdown(false) };
  }

  const maxConcurrent = options.maxConcurrentTransfers ?? DEFAULT_MAX_CONCURRENT;
  const logicalChunkBytes = options.logicalChunkBytes ?? DEFAULT_LOGICAL_CHUNK_BYTES;
  const maxRetries = options.maxRetries ?? DEFAULT_MAX_RETRIES;

  function recordTransferBytes(route, byteCount) {
    if (route === "direct") {
      stats.directRequests += 1;
      stats.directBytes += byteCount;
    } else if (route === "transit") {
      stats.transitRequests += 1;
      stats.transitBytes += byteCount;
    } else if (route === "https") {
      stats.httpsFallbackRequests += 1;
      stats.httpsFallbackBytes += byteCount;
    } else {
      stats.directRequests += 1;
      stats.directBytes += byteCount;
    }
  }

  async function openProviderStreamWithReconnect(reqSignal) {
    if (revoked || closed || lifecycle.signal.aborted) {
      throw new TerminalExposureError("exposure session closed");
    }
    if (currentSession) {
      try {
        return await currentSession.openStream(reqSignal);
      } catch (err) {
        if (reqSignal.aborted || lifecycle.signal.aborted || revoked) throw err;
        try {
          await currentSession.close();
        } catch {
          // Ignore.
        }
        currentSession = null;
      }
    }
    // Reconnect through the provider if temporary data-path loss dropped the session.
    const reconnected = await provider.connect(endpoint, reqSignal);
    if (closed || lifecycle.signal.aborted || revoked) {
      await reconnected?.close?.().catch(() => {});
      throw new TerminalExposureError("exposure session closed");
    }
    if (
      endpoint.destination &&
      typeof reconnected.destination === "string" &&
      reconnected.destination.toLowerCase() !== endpoint.destination.toLowerCase()
    ) {
      await reconnected?.close?.().catch(() => {});
      throw new TerminalExposureError("reconnected peer destination mismatch");
    }
    currentSession = reconnected;
    return currentSession.openStream(reqSignal);
  }

  async function handleDelegatedRequest(msg, reqPort) {
    reqPort.start();
    if (closed || revoked || lifecycle.signal.aborted || activeTransfers >= maxConcurrent) {
      reqPort.postMessage({ type: "fallback" });
      reqPort.close();
      return;
    }

    let parsedURL;
    try {
      parsedURL = new URL(String(msg.url));
    } catch {
      reqPort.postMessage({ type: "fallback" });
      reqPort.close();
      return;
    }
    const method = String(msg.method || "GET").toUpperCase();
    const normPath = matchUpgradePath(discovery.upgrade_paths || [], parsedURL.pathname);
    if (parsedURL.origin !== window.location.origin || (method !== "GET" && method !== "HEAD") || !normPath) {
      reqPort.postMessage({ type: "fallback" });
      reqPort.close();
      return;
    }

    activeTransfers += 1;
    const reqAbort = new AbortController();
    const onParentAbort = () => reqAbort.abort();
    lifecycle.signal.addEventListener("abort", onParentAbort, { once: true });

    let pullCredits = 0;
    /** @type {(() => void) | null} */
    let pullWake = null;

    reqPort.onmessage = (ev) => {
      const d = ev.data;
      if (!d || typeof d.type !== "string") return;
      if (d.type === "cancel") {
        reqAbort.abort();
        if (pullWake) {
          const wake = pullWake;
          pullWake = null;
          wake();
        }
      } else if (d.type === "pull") {
        pullCredits += 1;
        if (pullWake) {
          const wake = pullWake;
          pullWake = null;
          wake();
        }
      }
    };

    const waitForPull = () =>
      new Promise((resolve, reject) => {
        if (reqAbort.signal.aborted) {
          reject(new DOMException("Aborted", "AbortError"));
          return;
        }
        if (pullCredits > 0) {
          pullCredits -= 1;
          resolve();
          return;
        }
        pullWake = () => {
          if (reqAbort.signal.aborted) {
            reject(new DOMException("Aborted", "AbortError"));
            return;
          }
          if (pullCredits > 0) {
            pullCredits -= 1;
          }
          resolve();
        };
      });

    try {
      const reqHeaders = Array.isArray(msg.headers) ? msg.headers : [];
      const reqHdrObj = new Headers(reqHeaders);
      const fileMeta = discovery.files ? discovery.files[normPath] : null;
      const hasValidators =
        reqHdrObj.has("if-none-match") ||
        reqHdrObj.has("if-modified-since") ||
        reqHdrObj.has("if-match") ||
        reqHdrObj.has("if-unmodified-since");

      let resumablePlan = null;
      if (
        method === "GET" &&
        !hasValidators &&
        fileMeta &&
        typeof fileMeta.size === "number" &&
        fileMeta.size > 0 &&
        isStrongETag(fileMeta.etag)
      ) {
        const ifRange = reqHdrObj.get("if-range");
        if (!ifRange || ifRange.trim() === fileMeta.etag.trim()) {
          const rawRange = reqHdrObj.get("range");
          if (!rawRange) {
            resumablePlan = {
              start: 0,
              end: fileMeta.size - 1,
              total: fileMeta.size,
              etag: fileMeta.etag.trim(),
              encoding: String(fileMeta.content_encoding || ""),
              emit206: false,
            };
          } else {
            const bounds = parseSingleRangeBounds(rawRange, fileMeta.size);
            if (bounds && !bounds.invalid && !bounds.unsatisfiable) {
              resumablePlan = {
                start: bounds.start,
                end: bounds.end,
                total: fileMeta.size,
                etag: fileMeta.etag.trim(),
                encoding: String(fileMeta.content_encoding || ""),
                emit206: true,
              };
            }
          }
        }
      }

      if (resumablePlan) {
        await runResumableTransfer(parsedURL, resumablePlan, reqPort, waitForPull, reqAbort.signal);
      } else {
        await runSingleStreamTransfer(method, parsedURL, reqHeaders, reqPort, waitForPull, reqAbort.signal);
      }
    } finally {
      lifecycle.signal.removeEventListener("abort", onParentAbort);
      activeTransfers -= 1;
      try {
        reqPort.close();
      } catch {
        // Ignore.
      }
    }
  }

  async function emitValidatedChunk(bytes, reqPort, waitForPull, signal) {
    for (let offset = 0; offset < bytes.byteLength; offset += EMIT_SLICE_BYTES) {
      await waitForPull();
      if (signal.aborted) throw new DOMException("Aborted", "AbortError");
      const end = Math.min(bytes.byteLength, offset + EMIT_SLICE_BYTES);
      const slice = bytes.slice(offset, end);
      reqPort.postMessage({ type: "chunk", buffer: slice.buffer }, [slice.buffer]);
    }
  }

  async function fetchRangeChunkOverProvider(parsedURL, chunkStart, chunkEnd, lockedETag, sendIfRange, signal) {
    const stream = await openProviderStreamWithReconnect(signal);
    const route = stream.route || currentSession?.route || "direct";
    const reader = new StreamHTTPReader(stream.readable, signal);
    const writer = stream.writable.getWriter();
    try {
      const hdrs = [["Range", `bytes=${chunkStart}-${chunkEnd}`]];
      if (sendIfRange && lockedETag) {
        hdrs.push(["If-Range", lockedETag]);
      }
      const wireReq = encodeHTTP11Request("GET", parsedURL.pathname + parsedURL.search, parsedURL.host, hdrs);
      await writer.write(wireReq);
      await writer.close();
    } catch (err) {
      try {
        await writer.abort(err);
      } catch {
        // Ignore.
      }
      await reader.close();
      throw err;
    }

    try {
      const head = await reader.readHead();
      if (head.status === 410) {
        revoked = true;
        void unbindFromWorker();
        throw new TerminalExposureError("exposure revoked");
      }
      if (head.status === 403 || head.status === 421) {
        throw new TerminalExposureError("route rejected by tunnel eligibility gate");
      }
      const wantLen = chunkEnd - chunkStart + 1;
      validateResumableChunkHead(head.status, head.headers, chunkStart, chunkEnd, wantLen, lockedETag);
      const body = await reader.readExactBytes(wantLen);
      return { head, body, route };
    } finally {
      await reader.close();
    }
  }

  async function fetchRangeChunkOverHTTPS(parsedURL, chunkStart, chunkEnd, lockedETag, signal) {
    const headers = {
      Range: `bytes=${chunkStart}-${chunkEnd}`,
      "If-Range": lockedETag,
      [BYPASS_HEADER]: "1",
    };
    const resp = await fetch(parsedURL.toString(), {
      method: "GET",
      headers,
      cache: "no-store",
      credentials: "omit",
      signal,
    });
    const wantLen = chunkEnd - chunkStart + 1;
    validateResumableChunkHead(resp.status, resp.headers, chunkStart, chunkEnd, wantLen, lockedETag);
    if (!resp.body) {
      throw new ProtocolMismatchError("HTTPS range response has no body");
    }
    const reader = resp.body.getReader();
    const out = new Uint8Array(wantLen);
    let offset = 0;
    try {
      while (true) {
        if (signal.aborted) throw new DOMException("Aborted", "AbortError");
        const { value, done } = await reader.read();
        if (done) break;
        if (!value || value.byteLength === 0) continue;
        if (offset + value.byteLength > wantLen) {
          throw new ProtocolMismatchError("HTTPS range body exceeded expected length");
        }
        out.set(value, offset);
        offset += value.byteLength;
      }
    } finally {
      try {
        await reader.cancel();
      } catch {
        // Ignore.
      }
    }
    if (offset !== wantLen) {
      throw new ProtocolMismatchError(`truncated HTTPS range body: got ${offset} of ${wantLen} bytes`);
    }
    return {
      head: { status: resp.status, statusText: resp.statusText, headers: resp.headers },
      body: out,
      route: "https",
    };
  }

  function validateResumableChunkHead(status, headers, chunkStart, chunkEnd, wantLen, lockedETag) {
    if (responseHasPrivateMarkers(headers)) {
      throw new ProtocolMismatchError("private response headers on public download");
    }
    if (status !== 206) {
      throw new ProtocolMismatchError(`expected 206 Partial Content, got ${status}`);
    }
    const etag = (headers.get("etag") || "").trim();
    if (!isStrongETag(etag) || (lockedETag && etag !== lockedETag)) {
      throw new ProtocolMismatchError("ETag changed or missing during resumable transfer");
    }
    const cr = parseContentRangeHeader(headers.get("content-range") || "");
    if (!cr || cr.start !== chunkStart || cr.end !== chunkEnd) {
      throw new ProtocolMismatchError("Content-Range mismatch on resumable chunk");
    }
    const clRaw = headers.get("content-length");
    if (clRaw !== null && Number(clRaw) !== wantLen) {
      throw new ProtocolMismatchError("Content-Length mismatch on resumable chunk");
    }
    return cr.total;
  }

  async function runResumableTransfer(parsedURL, plan, reqPort, waitForPull, signal) {
    let committedOffset = plan.start;
    let headCommitted = false;
    const lockedETag = plan.etag;
    const lockedEncoding = plan.encoding;
    const lockedTotal = plan.total;

    while (committedOffset <= plan.end) {
      if (signal.aborted) return;
      const chunkStart = committedOffset;
      const chunkEnd = Math.min(plan.end, chunkStart + logicalChunkBytes - 1);

      let chunkResult = null;
      let retriesUsed = 0;

      while (!chunkResult) {
        if (signal.aborted) return;
        try {
          const res = await fetchRangeChunkOverProvider(
            parsedURL,
            chunkStart,
            chunkEnd,
            lockedETag,
            headCommitted,
            signal,
          );
          const cr = parseContentRangeHeader(res.head.headers.get("content-range") || "");
          const enc = (res.head.headers.get("content-encoding") || "").trim();
          if (!cr || cr.total !== lockedTotal || enc !== lockedEncoding) {
            throw new ProtocolMismatchError("representation length or Content-Encoding changed");
          }
          chunkResult = res;
        } catch (err) {
          if (signal.aborted) return;
          if (!headCommitted) {
            stats.httpsFallbackRequests += 1;
            reqPort.postMessage({ type: "fallback" });
            return;
          }
          if (err instanceof ProtocolMismatchError || err?.fatalMismatch) {
            stats.failedClosed += 1;
            reqPort.postMessage({ type: "error", message: err.message });
            return;
          }
          retriesUsed += 1;
          stats.chunkRetries += 1;
          if (retriesUsed >= maxRetries || err instanceof TerminalExposureError || err?.terminalExposure) {
            // Provider exhausted or unavailable: attempt final recovery over native HTTPS with If-Range.
            try {
              const httpsRes = await fetchRangeChunkOverHTTPS(parsedURL, chunkStart, chunkEnd, lockedETag, signal);
              const cr = parseContentRangeHeader(httpsRes.head.headers.get("content-range") || "");
              const enc = (httpsRes.head.headers.get("content-encoding") || "").trim();
              if (!cr || cr.total !== lockedTotal || enc !== lockedEncoding) {
                throw new ProtocolMismatchError("HTTPS fallback representation mismatch");
              }
              chunkResult = httpsRes;
            } catch (httpsErr) {
              if (!signal.aborted) {
                stats.failedClosed += 1;
                reqPort.postMessage({ type: "error", message: String(httpsErr?.message || httpsErr) });
              }
              return;
            }
          }
        }
      }

      if (!headCommitted) {
        const outHeaders = buildSynthesizedHeaders(chunkResult.head.headers, plan);
        reqPort.postMessage({
          type: "head",
          status: plan.emit206 ? 206 : 200,
          statusText: plan.emit206 ? "Partial Content" : "OK",
          headers: outHeaders,
        });
        headCommitted = true;
      }

      recordTransferBytes(chunkResult.route, chunkResult.body.byteLength);
      await emitValidatedChunk(chunkResult.body, reqPort, waitForPull, signal);
      committedOffset = chunkEnd + 1;
    }

    if (!signal.aborted) {
      reqPort.postMessage({ type: "end" });
    }
  }

  function buildSynthesizedHeaders(firstChunkHeaders, plan) {
    const out = [];
    for (const name of ["content-type", "last-modified", "cache-control", "content-disposition", "content-encoding"]) {
      const v = firstChunkHeaders.get(name);
      if (v !== null) out.push([name, v]);
    }
    out.push(["etag", plan.etag]);
    out.push(["accept-ranges", "bytes"]);
    const totalOutLen = plan.end - plan.start + 1;
    out.push(["content-length", String(totalOutLen)]);
    if (plan.emit206) {
      out.push(["content-range", `bytes ${plan.start}-${plan.end}/${plan.total}`]);
    }
    return out;
  }

  async function runSingleStreamTransfer(method, parsedURL, reqHeaders, reqPort, waitForPull, signal) {
    let stream;
    try {
      stream = await openProviderStreamWithReconnect(signal);
    } catch {
      stats.httpsFallbackRequests += 1;
      reqPort.postMessage({ type: "fallback" });
      return;
    }

    const route = stream.route || currentSession?.route || "direct";
    const reader = new StreamHTTPReader(stream.readable, signal);
    const writer = stream.writable.getWriter();
    try {
      const wireReq = encodeHTTP11Request(method, parsedURL.pathname + parsedURL.search, parsedURL.host, reqHeaders);
      await writer.write(wireReq);
      await writer.close();
    } catch (err) {
      try {
        await writer.abort(err);
      } catch {
        // Ignore.
      }
      await reader.close();
      stats.httpsFallbackRequests += 1;
      reqPort.postMessage({ type: "fallback" });
      return;
    }

    let head;
    try {
      head = await reader.readHead();
    } catch {
      await reader.close();
      stats.httpsFallbackRequests += 1;
      reqPort.postMessage({ type: "fallback" });
      return;
    }

    if (head.status === 410) {
      revoked = true;
      await reader.close();
      void unbindFromWorker();
      stats.httpsFallbackRequests += 1;
      reqPort.postMessage({ type: "fallback" });
      return;
    }
    if (head.status === 403 || head.status === 421 || responseHasPrivateMarkers(head.headers)) {
      await reader.close();
      stats.httpsFallbackRequests += 1;
      reqPort.postMessage({ type: "fallback" });
      return;
    }

    let expectedBodyBytes = 0;
    if (head.status === 200 || head.status === 206) {
      const etag = (head.headers.get("etag") || "").trim();
      const clRaw = head.headers.get("content-length");
      const cl = clRaw !== null && /^\d+$/.test(clRaw.trim()) ? Number(clRaw.trim()) : -1;
      if (!isStrongETag(etag) || cl < 0) {
        await reader.close();
        stats.httpsFallbackRequests += 1;
        reqPort.postMessage({ type: "fallback" });
        return;
      }
      if (head.status === 206) {
        const cr = parseContentRangeHeader(head.headers.get("content-range") || "");
        if (!cr || cr.end - cr.start + 1 !== cl) {
          await reader.close();
          stats.httpsFallbackRequests += 1;
          reqPort.postMessage({ type: "fallback" });
          return;
        }
        if (discovery.upgrade_min_size > 0 && cr.total < discovery.upgrade_min_size) {
          await reader.close();
          stats.httpsFallbackRequests += 1;
          reqPort.postMessage({ type: "fallback" });
          return;
        }
      } else if (discovery.upgrade_min_size > 0 && cl < discovery.upgrade_min_size) {
        await reader.close();
        stats.httpsFallbackRequests += 1;
        reqPort.postMessage({ type: "fallback" });
        return;
      }
      expectedBodyBytes = method === "HEAD" ? 0 : cl;
    } else if (head.status === 304 || head.status === 204) {
      expectedBodyBytes = 0;
    } else if (head.status === 404 || head.status === 412 || head.status === 416) {
      const clRaw = head.headers.get("content-length");
      expectedBodyBytes = method === "HEAD" || clRaw === null ? 0 : Math.max(0, Number(clRaw) || 0);
    } else {
      await reader.close();
      stats.httpsFallbackRequests += 1;
      reqPort.postMessage({ type: "fallback" });
      return;
    }

    reqPort.postMessage({
      type: "head",
      status: head.status,
      statusText: head.statusText,
      headers: head.rawPairs,
      noBody: expectedBodyBytes === 0,
    });

    if (expectedBodyBytes === 0) {
      recordTransferBytes(route, 0);
      await reader.close();
      return;
    }

    let delivered = 0;
    try {
      while (delivered < expectedBodyBytes) {
        await waitForPull();
        if (signal.aborted) return;
        const { value, done } = await reader.readNextChunk();
        if (done) {
          stats.failedClosed += 1;
          reqPort.postMessage({ type: "error", message: "truncated pass-through stream body" });
          return;
        }
        if (!value || value.byteLength === 0) continue;
        if (delivered + value.byteLength > expectedBodyBytes) {
          stats.failedClosed += 1;
          reqPort.postMessage({ type: "error", message: "stream body exceeded Content-Length" });
          return;
        }
        delivered += value.byteLength;
        const copy = value.slice();
        reqPort.postMessage({ type: "chunk", buffer: copy.buffer }, [copy.buffer]);
      }
      recordTransferBytes(route, delivered);
      reqPort.postMessage({ type: "end" });
    } catch (err) {
      if (!signal.aborted) {
        stats.failedClosed += 1;
        reqPort.postMessage({ type: "error", message: String(err?.message || err) });
      }
    } finally {
      await reader.close();
    }
  }

  function bindChannelToWorker(targetWorker) {
    if (swChannelPort) {
      try {
        swChannelPort.close();
      } catch {
        // Ignore.
      }
    }
    const channel = new MessageChannel();
    swChannelPort = channel.port1;
    targetWorker.postMessage(
      {
        type: "portal-upgrade:bind",
        origin: window.location.origin,
        generation: discovery.generation,
        address: discovery.address || "",
        name: discovery.name || "",
        upgradePaths: discovery.upgrade_paths || [],
        upgradeMinSize: Number(discovery.upgrade_min_size || 0),
        files: discovery.files || {},
      },
      [channel.port2],
    );

    // A fetch can reach the worker before it processes the bind message.
    return new Promise((resolve) => {
      const finish = (ready) => {
        clearTimeout(timer);
        lifecycle.signal.removeEventListener("abort", onAbort);
        resolve(ready);
      };
      const onAbort = () => finish(false);
      const timer = setTimeout(onAbort, 2000);
      lifecycle.signal.addEventListener("abort", onAbort, { once: true });
      channel.port1.onmessage = (ev) => {
        const d = ev.data;
        if (d?.type === "bound") {
          finish(d.generation === discovery.generation);
        } else if (d?.type === "request" && ev.ports[0]) {
          void handleDelegatedRequest(d, ev.ports[0]);
        }
      };
    });
  }

  let bound = false;
  try {
    const controller = await ensurePortalWorkerActive(lifecycle.signal);
    if (!lifecycle.signal.aborted) {
      bound = await bindChannelToWorker(controller);
    }
  } catch {
    await shutdown(false);
    return { active: false, reason: "worker-registration-failed", stats: snapshotStats, close: () => shutdown(false) };
  }
  if (!bound || lifecycle.signal.aborted) {
    const reason = lifecycle.signal.aborted ? "aborted" : "worker-binding-failed";
    await shutdown(false);
    return { active: false, reason, stats: snapshotStats, close: () => shutdown(false) };
  }

  return {
    active: true,
    generation: discovery.generation,
    stats: snapshotStats,
    rebind: () => {
      if (!closed && !revoked && navigator.serviceWorker.controller) {
        return bindChannelToWorker(navigator.serviceWorker.controller);
      }
    },
    close: () => shutdown(false),
    disable: () => shutdown(true),
  };
}

function emptyStats() {
  return {
    directRequests: 0,
    transitRequests: 0,
    httpsFallbackRequests: 0,
    directBytes: 0,
    transitBytes: 0,
    httpsFallbackBytes: 0,
    chunkRetries: 0,
    failedClosed: 0,
  };
}
