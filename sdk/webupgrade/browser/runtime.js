// Portal Upgrade Manager & Portal Transfer Manager (Window runtime).
// Owns transport provider lifecycle in the Window, binds readiness to the
// current client, origin, and exposure generation, and executes HTTP/1.1
// pass-through and bounded resumable 206 range transfers over provider streams
// with automatic fallback to native HTTPS.

import { BYPASS_HEADER, DISCOVERY_PATH, isStrongETag, matchUpgradePath } from "./policy.js";

const WORKER_SCRIPT_PATH = "/_portal/upgrade/sw.js";
const UNNAMED_SERVICE_LABEL = "default";

const DEFAULT_LOGICAL_CHUNK_BYTES = 1024 * 1024; // 1 MiB logical validation chunk
const EMIT_SLICE_BYTES = 64 * 1024; // 64 KiB MessageChannel transfer slice
const MAX_HTTP_HEADER_BYTES = 32 * 1024;
const DEFAULT_MAX_CONCURRENT = 8;
const DEFAULT_MAX_RETRIES = 4;
const DEFAULT_STREAM_READ_TIMEOUT_MS = 15000;
const PROGRESS_HEARTBEAT_MS = 2000;
const HOP_BY_HOP_HEADERS = new Set(["connection", "keep-alive", "transfer-encoding", "te", "trailer", "upgrade"]);

let registerGuardInstalled = false;
/** @type {Set<(foreignScopePath: string) => void>} */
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
      const parsed = new URL(String(scriptURL), window.location.href);
      if (parsed.origin === window.location.origin && parsed.pathname !== WORKER_SCRIPT_PATH) {
        const scopeURL = new URL(options?.scope ?? ".", parsed);
        const scopePath = scopeURL.origin === window.location.origin ? scopeURL.pathname : "";
        for (const cb of [...foreignSWCallbacks]) {
          try {
            cb(scopePath);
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

function verifyDiscoveryHostBinding(hostname, rawAddress, rawName) {
  if (typeof rawAddress !== "string" || !/^0[xX][0-9a-fA-F]{40}$/.test(rawAddress.trim())) {
    return false;
  }
  const host = String(hostname || "").trim().toLowerCase().replace(/\.$/, "");
  if (!host || host === "localhost" || /^[\d.]+$/.test(host) || host.startsWith("[")) {
    return true;
  }
  const labels = host.split(".");
  const normAddrHex = rawAddress.trim().slice(2).toLowerCase();
  const normName = String(rawName || "").trim().toLowerCase();
  if (labels.length >= 3 && /^[0-9a-f]{40}$/.test(labels[1])) {
    if (normAddrHex !== labels[1]) {
      return false;
    }
    return normName === "" ? labels[0] === UNNAMED_SERVICE_LABEL : normName === labels[0];
  }
  if (labels.length >= 2) {
    return normName !== "" && normName === labels[0];
  }
  return true;
}

function validateProviderSession(session, endpoint) {
  if (!session || typeof session.openStream !== "function") {
    return "invalid-provider-session";
  }
  if (endpoint.destination) {
    if (
      typeof session.destination !== "string" ||
      session.destination.trim().toLowerCase() !== endpoint.destination.toLowerCase()
    ) {
      return "destination-mismatch";
    }
  }
  if (
    endpoint.expectedAddress &&
    session.peerAddress !== undefined &&
    (typeof session.peerAddress !== "string" ||
      session.peerAddress.trim().toLowerCase() !== endpoint.expectedAddress.toLowerCase())
  ) {
    return "address-mismatch";
  }
  if (endpoint.relayedOnly && session.route === "direct") {
    return "relayed-only-violation";
  }
  return "";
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
    type: "module",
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

function hasNonIdentityEncoding(headers) {
  const enc = (headers.get("content-encoding") || "").trim().toLowerCase();
  return enc !== "" && enc !== "identity";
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
    if (!HOP_BY_HOP_HEADERS.has(name.toLowerCase())) {
      rawPairs.push([name, val]);
    }
  }
  return { status, statusText, headers, rawPairs };
}

class StreamHTTPReader {
  constructor(readable, signal, readTimeoutMs = DEFAULT_STREAM_READ_TIMEOUT_MS, onProgress = null) {
    this.reader = readable.getReader();
    this.signal = signal;
    this.readTimeoutMs = readTimeoutMs;
    this.onProgress = onProgress;
    this.lastProgressMs = 0;
    this.leftover = new Uint8Array(0);
    this.onAbort = () => {
      void this.reader.cancel().catch(() => {});
    };
    signal?.addEventListener("abort", this.onAbort, { once: true });
  }

  async readRaw() {
    if (this.signal?.aborted) throw new DOMException("Aborted", "AbortError");
    let timer = null;
    try {
      const res =
        this.readTimeoutMs > 0
          ? await Promise.race([
              this.reader.read(),
              new Promise((_, reject) => {
                timer = setTimeout(() => {
                  void this.reader.cancel().catch(() => {});
                  reject(new Error("provider stream read timed out"));
                }, this.readTimeoutMs);
              }),
            ])
          : await this.reader.read();
      if (!res.done && res.value?.byteLength > 0 && this.onProgress) {
        const now = Date.now();
        if (now - this.lastProgressMs >= PROGRESS_HEARTBEAT_MS) {
          this.lastProgressMs = now;
          this.onProgress();
        }
      }
      return res;
    } finally {
      if (timer !== null) clearTimeout(timer);
    }
  }

  async readHead() {
    let buf = new Uint8Array(4096);
    let len = 0;
    while (true) {
      if (this.signal?.aborted) throw new DOMException("Aborted", "AbortError");
      const { value, done } = await this.readRaw();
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
    return this.readRaw();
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

  let currentSession = null;
  let swChannelPort = null;
  let rebindInFlight = null;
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

  const onForeignSW = (foreignScopePath) => {
    // When an application registers its own worker at scope "/", nativeRegister
    // replaces Portal's worker on that shared registration; calling unregister()
    // would race and tear down the application's new worker.
    void shutdown(foreignScopePath !== "/");
  };
  foreignSWCallbacks.add(onForeignSW);

  const onControllerChange = () => {
    const ctrl = navigator.serviceWorker.controller;
    if (!ctrl) return;
    try {
      const u = new URL(ctrl.scriptURL);
      if (u.origin !== window.location.origin || u.pathname !== WORKER_SCRIPT_PATH) {
        void shutdown(false);
      }
    } catch {
      void shutdown(false);
    }
  };
  navigator.serviceWorker.addEventListener("controllerchange", onControllerChange);

  let onWorkerMessage = null;

  if (options.signal?.aborted) {
    await shutdown(false);
    return { active: false, reason: "aborted", stats: snapshotStats, close: () => shutdown(false) };
  }
  options.signal?.addEventListener("abort", onUnload, { once: true });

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

  async function closeSession(session) {
    try {
      await session?.close?.();
    } catch {
      // Ignore cleanup errors.
    }
  }

  async function shutdown(unregisterWorker) {
    if (closed) return;
    closed = true;
    lifecycle.abort();
    options.signal?.removeEventListener("abort", onUnload);
    window.removeEventListener("pagehide", onUnload);
    window.removeEventListener("beforeunload", onUnload);
    navigator.serviceWorker.removeEventListener("controllerchange", onControllerChange);
    if (onWorkerMessage) {
      navigator.serviceWorker.removeEventListener("message", onWorkerMessage);
      onWorkerMessage = null;
    }
    foreignSWCallbacks.delete(onForeignSW);
    await unbindFromWorker();
    const s = currentSession;
    currentSession = null;
    await closeSession(s);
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
  if (!verifyDiscoveryHostBinding(window.location.hostname, discovery.address, discovery.name)) {
    await shutdown(false);
    return { active: false, reason: "invalid-service-binding", stats: snapshotStats, close: () => shutdown(false) };
  }

  const endpoint = {
    origin: window.location.origin,
    generation: String(discovery.generation || ""),
    expectedAddress: String(discovery.address || "").trim(),
    expectedName: String(discovery.name || "").trim(),
    destination: "",
    streamPort: String(discovery.stream_port || "4021"),
    relayedOnly: Boolean(discovery.relayed_only),
    directStatement: String(discovery.direct_statement || ""),
    signalURL: new URL(discovery.signal_url || "/_portal/upgrade/signal", window.location.origin).toString(),
  };

  let provider = options.provider;
  if (!provider && (!endpoint.directStatement || !globalThis.__PORTAL_IVNP_CLIENT__)) {
    await shutdown(false);
    return { active: false, reason: "provider-unavailable", stats: snapshotStats, close: () => shutdown(false) };
  }
  if (endpoint.directStatement) {
    try {
      const { verifyDirectStatement, createIVNPProvider } = await import("./providers/ivnp.js");
      const verifiedStmt = await verifyDirectStatement(endpoint.directStatement, {
        expectedAddress: endpoint.expectedAddress,
        expectedName: endpoint.expectedName,
      });
      if (discovery.stream_port && String(discovery.stream_port).trim() !== verifiedStmt.stream_port) {
        throw new Error("discovery stream_port does not match signed direct_statement");
      }
      endpoint.destination = verifiedStmt.ivnp_destination;
      endpoint.streamPort = verifiedStmt.stream_port;
      provider ??= createIVNPProvider();
      endpoint.relayedOnly = Boolean(endpoint.relayedOnly || verifiedStmt.relayed_only);
    } catch {
      await shutdown(false);
      return { active: false, reason: "invalid-direct-statement", stats: snapshotStats, close: () => shutdown(false) };
    }
  }

  let connected;
  try {
    lifecycle.signal.throwIfAborted();
    connected = await provider.connect(endpoint, lifecycle.signal);
  } catch {
    const reason = lifecycle.signal.aborted ? "aborted" : "provider-unavailable";
    await shutdown(false);
    return { active: false, reason, stats: snapshotStats, close: () => shutdown(false) };
  }

  // Shutdown may already have finished before a provider honors cancellation.
  if (lifecycle.signal.aborted || !connected) {
    await closeSession(connected);
    await shutdown(false);
    return { active: false, reason: "aborted", stats: snapshotStats, close: () => shutdown(false) };
  }
  currentSession = connected;

  const sessionViolation = validateProviderSession(currentSession, endpoint);
  if (sessionViolation) {
    await shutdown(false);
    return { active: false, reason: sessionViolation, stats: snapshotStats, close: () => shutdown(false) };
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
      !verifyDiscoveryHostBinding(window.location.hostname, confirm.address, confirm.name) ||
      confirm.generation !== discovery.generation ||
      (confirm.address || "").toLowerCase() !== endpoint.expectedAddress.toLowerCase() ||
      (confirm.name || "").trim().toLowerCase() !== endpoint.expectedName.toLowerCase()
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
  const streamReadTimeoutMs = options.streamReadTimeoutMs ?? DEFAULT_STREAM_READ_TIMEOUT_MS;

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
    reqSignal.throwIfAborted();
    if (revoked || closed || lifecycle.signal.aborted) {
      throw new TerminalExposureError("exposure session closed");
    }
    const session = currentSession;
    if (session) {
      try {
        return await session.openStream(reqSignal);
      } catch (err) {
        if (reqSignal.aborted || lifecycle.signal.aborted || revoked) throw err;
        if (currentSession === session) {
          currentSession = null;
          await closeSession(session);
        }
      }
    }
    // Reconnect through the provider if temporary data-path loss dropped the session.
    reqSignal.throwIfAborted();
    if (revoked) throw new TerminalExposureError("exposure session closed");
    if (currentSession) return currentSession.openStream(reqSignal);

    // Cancel the dial with this request, but don't let a later body cancel tear
    // down a session that other requests are already using.
    const dial = new AbortController();
    const abortDial = () => dial.abort();
    reqSignal.addEventListener("abort", abortDial, { once: true });
    let reconnected;
    try {
      reconnected = await provider.connect(endpoint, dial.signal);
    } finally {
      reqSignal.removeEventListener("abort", abortDial);
    }
    if (reqSignal.aborted || closed || lifecycle.signal.aborted || revoked || currentSession) {
      await closeSession(reconnected);
      reqSignal.throwIfAborted();
      if (currentSession && !revoked) return currentSession.openStream(reqSignal);
      throw new TerminalExposureError("exposure session closed");
    }
    const reconnectViolation = validateProviderSession(reconnected, endpoint);
    if (reconnectViolation) {
      await closeSession(reconnected);
      throw new TerminalExposureError(`reconnected session invalid: ${reconnectViolation}`);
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
    let pullCredits = 0;
    /** @type {(() => void) | null} */
    let pullWake = null;

    const finish = () => {
      lifecycle.signal.removeEventListener("abort", onParentAbort);
      activeTransfers -= 1;
      reqPort.onmessage = null;
      reqPort.close();
    };
    const cancel = () => {
      finish();
      reqAbort.abort();
      pullWake?.();
    };
    const onParentAbort = () => {
      // Port closure alone does not notify the worker's pending read.
      reqPort.postMessage({ type: "error", message: "upgrade manager closed" });
      cancel();
    };
    lifecycle.signal.addEventListener("abort", onParentAbort, { once: true });

    reqPort.onmessage = (ev) => {
      if (ev.data?.type === "cancel") {
        cancel();
      } else if (ev.data?.type === "pull") {
        if (pullWake) {
          pullWake();
          pullWake = null;
        } else {
          pullCredits += 1;
        }
      }
    };

    const waitForPull = () => {
      if (pullCredits > 0) {
        pullCredits -= 1;
      } else if (!reqAbort.signal.aborted) {
        return new Promise((resolve) => {
          pullWake = resolve;
        });
      }
    };

    try {
      const reqHeaders = Array.isArray(msg.headers) ? msg.headers : [];
      const reqHdrObj = new Headers(reqHeaders);
      const fileMeta = discovery.files ? discovery.files[normPath] : null;
      const metaEnc =
        fileMeta && typeof fileMeta.content_encoding === "string"
          ? fileMeta.content_encoding.trim().toLowerCase()
          : "";
      if (metaEnc && metaEnc !== "identity") {
        reqPort.postMessage({ type: "fallback" });
        return;
      }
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
      if (!reqAbort.signal.aborted) finish();
    }
  }

  async function emitValidatedChunk(bytes, reqPort, waitForPull, signal) {
    for (let offset = 0; offset < bytes.byteLength; offset += EMIT_SLICE_BYTES) {
      await waitForPull();
      if (signal.aborted) return;
      const end = Math.min(bytes.byteLength, offset + EMIT_SLICE_BYTES);
      const slice = bytes.slice(offset, end);
      reqPort.postMessage({ type: "chunk", buffer: slice.buffer }, [slice.buffer]);
    }
  }

  async function sendProviderRequest(method, parsedURL, headers, signal, onProgress = null) {
    const stream = await openProviderStreamWithReconnect(signal);
    const route = stream.route || currentSession?.route || "direct";
    if (endpoint.relayedOnly && route === "direct") {
      try {
        await stream.readable?.cancel();
      } catch {
        // Ignore.
      }
      try {
        await stream.writable?.abort();
      } catch {
        // Ignore.
      }
      throw new TerminalExposureError("direct stream route is forbidden by relayed_only policy");
    }
    const reader = new StreamHTTPReader(stream.readable, signal, streamReadTimeoutMs, onProgress);
    const writer = stream.writable.getWriter();
    const abortWrite = () => {
      void writer.abort(signal.reason).catch(() => {});
    };
    signal.addEventListener("abort", abortWrite, { once: true });
    try {
      // A provider can resolve openStream after cancellation. Close both halves
      // without sending the request in that case.
      signal.throwIfAborted();
      const wireReq = encodeHTTP11Request(method, parsedURL.pathname + parsedURL.search, parsedURL.host, headers);
      await writer.write(wireReq);
      signal.throwIfAborted();
      await writer.close();
      return { reader, route };
    } catch (err) {
      void writer.abort(err).catch(() => {});
      await reader.close();
      throw err;
    } finally {
      signal.removeEventListener("abort", abortWrite);
    }
  }

  async function fetchRangeChunkOverProvider(parsedURL, chunkStart, chunkEnd, lockedETag, sendIfRange, signal, onProgress) {
    const hdrs = [["Range", `bytes=${chunkStart}-${chunkEnd}`]];
    if (sendIfRange && lockedETag) {
      hdrs.push(["If-Range", lockedETag]);
    }
    const { reader, route } = await sendProviderRequest("GET", parsedURL, hdrs, signal, onProgress);
    try {
      const head = await reader.readHead();
      signal.throwIfAborted();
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
      onProgress?.();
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
    if (!resp.body) {
      throw new ProtocolMismatchError("HTTPS range response has no body");
    }
    const reader = resp.body.getReader();
    let out;
    let offset = 0;
    try {
      signal.throwIfAborted();
      validateResumableChunkHead(resp.status, resp.headers, chunkStart, chunkEnd, wantLen, lockedETag);
      out = new Uint8Array(wantLen);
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
    if (hasNonIdentityEncoding(headers)) {
      throw new ProtocolMismatchError("non-identity Content-Encoding on upgraded download");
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
    const lockedTotal = plan.total;

    const notifyPreHeadProgress = () => {
      if (!headCommitted && !signal.aborted) {
        try {
          reqPort.postMessage({ type: "progress" });
        } catch {
          // Ignore closed port.
        }
      }
    };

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
            headCommitted ? null : notifyPreHeadProgress,
          );
          const cr = parseContentRangeHeader(res.head.headers.get("content-range") || "");
          if (!cr || cr.total !== lockedTotal || hasNonIdentityEncoding(res.head.headers)) {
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
              if (!cr || cr.total !== lockedTotal || hasNonIdentityEncoding(httpsRes.head.headers)) {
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

      if (signal.aborted) return;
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
    for (const name of ["content-type", "last-modified", "cache-control", "content-disposition"]) {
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
    let reader;
    let route;
    let head;
    const fallback = async () => {
      await reader?.close();
      if (signal.aborted) return;
      stats.httpsFallbackRequests += 1;
      reqPort.postMessage({ type: "fallback" });
    };

    try {
      ({ reader, route } = await sendProviderRequest(method, parsedURL, reqHeaders, signal));
      head = await reader.readHead();
      signal.throwIfAborted();
    } catch {
      return fallback();
    }

    if (head.status === 410) {
      revoked = true;
      void unbindFromWorker();
      return fallback();
    }
    if (
      head.status === 403 ||
      head.status === 421 ||
      responseHasPrivateMarkers(head.headers) ||
      hasNonIdentityEncoding(head.headers) ||
      head.headers.has("transfer-encoding")
    ) {
      return fallback();
    }

    let expectedBodyBytes = 0;
    if (head.status === 200 || head.status === 206) {
      const etag = (head.headers.get("etag") || "").trim();
      const clRaw = head.headers.get("content-length");
      const cl = clRaw !== null && /^\d+$/.test(clRaw.trim()) ? Number(clRaw.trim()) : -1;
      if (!isStrongETag(etag) || cl < 0) {
        return fallback();
      }
      if (head.status === 206) {
        const cr = parseContentRangeHeader(head.headers.get("content-range") || "");
        if (!cr || cr.end - cr.start + 1 !== cl) {
          return fallback();
        }
        if (discovery.upgrade_min_size > 0 && cr.total < discovery.upgrade_min_size) {
          return fallback();
        }
      } else if (discovery.upgrade_min_size > 0 && cl < discovery.upgrade_min_size) {
        return fallback();
      }
      expectedBodyBytes = method === "HEAD" ? 0 : cl;
    } else if (head.status === 304 || head.status === 204) {
      expectedBodyBytes = 0;
    } else if (head.status === 404 || head.status === 412 || head.status === 416) {
      if (method === "HEAD") {
        expectedBodyBytes = 0;
      } else {
        const clRaw = head.headers.get("content-length");
        const cl = clRaw !== null && /^\d+$/.test(clRaw.trim()) ? Number(clRaw.trim()) : -1;
        if (cl < 0) {
          return fallback();
        }
        expectedBodyBytes = cl;
      }
    } else {
      return fallback();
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
        if (signal.aborted) return;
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
        address: endpoint.expectedAddress,
        name: endpoint.expectedName,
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

  onWorkerMessage = (ev) => {
    if (closed || revoked || lifecycle.signal.aborted) return;
    if (ev.data?.type !== "portal-upgrade:need-bind") return;
    const ctrl = navigator.serviceWorker.controller;
    if (!ctrl) return;
    try {
      const u = new URL(ctrl.scriptURL);
      if (u.origin !== window.location.origin || u.pathname !== WORKER_SCRIPT_PATH) return;
    } catch {
      return;
    }
    if (!rebindInFlight) {
      rebindInFlight = bindChannelToWorker(ctrl).finally(() => {
        rebindInFlight = null;
      });
    }
  };
  navigator.serviceWorker.addEventListener("message", onWorkerMessage);

  return {
    active: true,
    generation: discovery.generation,
    stats: snapshotStats,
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
