// Portal Browser Download Upgrade Service Worker.
// Transport-neutral request gate: checks synchronous request eligibility and
// delegates over a per-Window MessageChannel only when that tab owns a ready
// verified session. Never imports IVNP, interprets peer addresses, selects a
// route, or borrows another tab's session.

import { BYPASS_HEADER, DISCOVERY_PATH, RESERVED_PORTAL_ROOT, isStrongETag, matchUpgradePath } from "./policy.js";
const HEAD_TIMEOUT_MS = 10000;
const CLIENT_CHECK_MS = 250;
const DISCOVERY_RECHECK_MS = 15000;
const REBIND_NOTIFY_COOLDOWN_MS = 2000;
const HOP_BY_HOP_HEADERS = new Set(["connection", "keep-alive", "transfer-encoding", "te", "trailer", "upgrade"]);

/** @type {Map<string, {port: MessagePort, generation: string, address: string, name: string, upgradePaths: string[], upgradeMinSize: number, files: Record<string, {size: number, etag: string, content_encoding?: string}>}>} */
const clientSessions = new Map();
/** @type {Map<string, number>} */
const lastRebindNotifyByClient = new Map();

let lastTenantAddress = "";
let lastTenantName = "";
let discoveryCheckPending = false;
let lastDiscoveryCheckMs = 0;

self.addEventListener("install", (event) => {
  event.waitUntil(self.skipWaiting());
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    (async () => {
      await self.clients.claim();
      void checkOriginStillEnabled(true);
    })(),
  );
});

function closeBinding(clientId) {
  lastRebindNotifyByClient.delete(clientId);
  const existing = clientSessions.get(clientId);
  if (!existing) return;
  clientSessions.delete(clientId);
  try {
    existing.port.close();
  } catch {
    // Ignore closed port errors.
  }
}

function clearAllBindings() {
  for (const clientId of [...clientSessions.keys()]) {
    closeBinding(clientId);
  }
  lastRebindNotifyByClient.clear();
}

async function pruneDeadBindings() {
  for (const clientId of [...clientSessions.keys()]) {
    const live = await self.clients.get(clientId);
    if (!live) {
      closeBinding(clientId);
    }
  }
}

async function disableAndUnregister() {
  clearAllBindings();
  try {
    await self.registration.unregister();
  } catch {
    // Ignore unregister errors during teardown.
  }
}

async function checkOriginStillEnabled(force = false) {
  const now = Date.now();
  if (discoveryCheckPending || (!force && now - lastDiscoveryCheckMs < DISCOVERY_RECHECK_MS)) {
    return;
  }
  discoveryCheckPending = true;
  lastDiscoveryCheckMs = now;
  try {
    await pruneDeadBindings();
    const resp = await fetch(DISCOVERY_PATH, {
      method: "GET",
      cache: "no-store",
      credentials: "omit",
      headers: { [BYPASS_HEADER]: "1" },
    });
    const ct = (resp.headers.get("content-type") || "").toLowerCase();
    if (!resp.ok || !ct.includes("application/json")) {
      await disableAndUnregister();
      return;
    }
    const data = await resp.json();
    if (!data || data.portal_webupgrade !== true || data.enabled !== true) {
      await disableAndUnregister();
      return;
    }
    const curAddr = typeof data.address === "string" ? data.address.trim().toLowerCase() : "";
    const curName = typeof data.name === "string" ? data.name.trim().toLowerCase() : "";
    if (!/^0x[0-9a-f]{40}$/.test(curAddr)) {
      await disableAndUnregister();
      return;
    }
    for (const [cid, session] of [...clientSessions.entries()]) {
      if (
        (session.address || "").toLowerCase() !== curAddr ||
        (session.name || "").toLowerCase() !== curName
      ) {
        closeBinding(cid);
      }
    }
    lastTenantAddress = curAddr;
    lastTenantName = curName;
  } catch {
    // Transient offline/relay blip does not force unregister while active tabs exist.
  } finally {
    discoveryCheckPending = false;
  }
}

function requestClientRebind(clientId) {
  if (!clientId) return;
  const now = Date.now();
  if (now - (lastRebindNotifyByClient.get(clientId) || 0) < REBIND_NOTIFY_COOLDOWN_MS) {
    return;
  }
  lastRebindNotifyByClient.set(clientId, now);
  void (async () => {
    try {
      const client = await self.clients.get(clientId);
      client?.postMessage({ type: "portal-upgrade:need-bind" });
    } catch {
      // Ignore client lookup races.
    }
  })();
}

self.addEventListener("message", (event) => {
  const data = event.data;
  if (!data || typeof data.type !== "string") return;

  const source = event.source;
  const sourceId = source && typeof source.id === "string" ? source.id : "";
  if (source && typeof source.url === "string") {
    try {
      if (new URL(source.url).origin !== self.location.origin) {
        return;
      }
    } catch {
      return;
    }
  }

  if (data.type === "portal-upgrade:disable") {
    event.waitUntil(disableAndUnregister());
    return;
  }

  if (!sourceId) return;

  if (data.type === "portal-upgrade:unbind") {
    closeBinding(sourceId);
    return;
  }

  if (data.type === "portal-upgrade:bind") {
    const port = event.ports && event.ports[0];
    if (!port) return;
    const bindAddr = typeof data.address === "string" ? data.address.trim() : "";
    const bindName = typeof data.name === "string" ? data.name.trim() : "";
    if (
      data.origin !== self.location.origin ||
      !/^0[xX][0-9a-fA-F]{40}$/.test(bindAddr) ||
      !Array.isArray(data.upgradePaths) ||
      data.upgradePaths.length === 0
    ) {
      try {
        port.close();
      } catch {
        // Ignore.
      }
      return;
    }
    if (
      (lastTenantAddress && bindAddr.toLowerCase() !== lastTenantAddress.toLowerCase()) ||
      (lastTenantName && bindName.toLowerCase() !== lastTenantName.toLowerCase())
    ) {
      clearAllBindings();
    }
    lastTenantAddress = bindAddr.toLowerCase();
    lastTenantName = bindName.toLowerCase();
    closeBinding(sourceId);
    port.start();
    clientSessions.set(sourceId, {
      port,
      generation: String(data.generation || ""),
      address: bindAddr,
      name: bindName,
      upgradePaths: data.upgradePaths.map(String),
      upgradeMinSize: Number(data.upgradeMinSize || 0),
      files: data.files && typeof data.files === "object" ? data.files : {},
    });
    try {
      port.postMessage({ type: "bound", clientId: sourceId, generation: String(data.generation || "") });
    } catch {
      closeBinding(sourceId);
    }
  }
});

function isSingleByteRange(rawRange) {
  if (typeof rawRange !== "string") return false;
  const s = rawRange.trim();
  if (s.includes(",")) return false;
  const m = /^bytes=(\d*)-(\d*)$/.exec(s);
  if (!m) return false;
  if (m[1] === "" && m[2] === "") return false;
  if (m[1] !== "" && m[2] !== "" && BigInt(m[1]) > BigInt(m[2])) return false;
  return true;
}

const FORWARDED_REQ_HEADERS = [
  "range",
  "if-range",
  "if-match",
  "if-none-match",
  "if-modified-since",
  "if-unmodified-since",
  "accept",
  "cache-control",
];

function serializeSafeHeaders(headers) {
  const out = [];
  for (const name of FORWARDED_REQ_HEADERS) {
    const val = headers.get(name);
    if (val !== null && !val.includes("\r") && !val.includes("\n")) {
      out.push([name, val]);
    }
  }
  return out;
}

self.addEventListener("fetch", (event) => {
  const req = event.request;
  if (req.method !== "GET" && req.method !== "HEAD") return;
  if (req.mode === "navigate" || req.cache === "only-if-cached") return;
  if (req.headers.get(BYPASS_HEADER) === "1" || req.headers.has("authorization") || req.headers.has("upgrade")) {
    return;
  }

  let url;
  try {
    url = new URL(req.url);
  } catch {
    return;
  }
  if (url.origin !== self.location.origin) return;
  if (url.pathname === RESERVED_PORTAL_ROOT || url.pathname.startsWith(RESERVED_PORTAL_ROOT + "/")) {
    return;
  }

  const clientId = event.clientId;
  if (!clientId) {
    void checkOriginStillEnabled(false);
    return;
  }
  const binding = clientSessions.get(clientId);
  if (!binding) {
    requestClientRebind(clientId);
    void checkOriginStillEnabled(false);
    return;
  }
  if (Date.now() - lastDiscoveryCheckMs >= DISCOVERY_RECHECK_MS) {
    void checkOriginStillEnabled(false);
  }

  const normPath = matchUpgradePath(binding.upgradePaths, url.pathname);
  if (!normPath) return;

  if (req.headers.has("range") && !isSingleByteRange(req.headers.get("range"))) {
    return;
  }

  const meta = binding.files[normPath];
  if (!meta || !Number.isSafeInteger(meta.size) || meta.size < binding.upgradeMinSize || !isStrongETag(meta.etag)) {
    return;
  }
  const metaEnc = typeof meta.content_encoding === "string" ? meta.content_encoding.trim().toLowerCase() : "";
  if (metaEnc && metaEnc !== "identity") {
    return;
  }

  event.respondWith(delegateRequestToClient(clientId, binding, req));
});

async function delegateRequestToClient(clientId, binding, req) {
  req.signal.throwIfAborted();
  const liveClient = await self.clients.get(clientId);
  req.signal.throwIfAborted();
  if (!liveClient) {
    closeBinding(clientId);
    return fetch(req);
  }

  const reqChannel = new MessageChannel();
  const reqPort = reqChannel.port1;
  reqPort.start();

  /** @type {Array<any>} */
  const msgQueue = [];
  /** @type {((msg: any) => void) | null} */
  let waitingResolver = null;
  let portClosed = false;
  let bodyController = null;

  reqPort.onmessage = (ev) => {
    if (waitingResolver) waitingResolver(ev.data);
    else msgQueue.push(ev.data);
  };

  const onAbort = () => {
    closeReqPort("aborted");
    bodyController?.error(req.signal.reason);
  };

  const closeReqPort = (sendCancelReason) => {
    if (portClosed) return;
    portClosed = true;
    req.signal.removeEventListener("abort", onAbort);
    reqPort.onmessage = null;
    msgQueue.length = 0;
    waitingResolver?.(null);
    if (sendCancelReason !== null) {
      try {
        reqPort.postMessage({ type: "cancel", reason: sendCancelReason });
      } catch {
        // Ignore.
      }
    }
    try {
      reqPort.close();
    } catch {
      // Ignore.
    }
  };

  const waitNextMessage = (timeoutMs) =>
    new Promise((resolve) => {
      if (msgQueue.length > 0) {
        resolve(msgQueue.shift());
        return;
      }
      const finish = (msg) => {
        waitingResolver = null;
        clearInterval(livenessInterval);
        clearTimeout(timer);
        resolve(msg);
      };
      const livenessInterval = setInterval(async () => {
        const c = await self.clients.get(clientId);
        // An earlier poll can finish after cancellation or during the next pull.
        if (!c && waitingResolver === finish) {
          closeBinding(clientId);
          finish({ type: "client-lost" });
        }
      }, CLIENT_CHECK_MS);
      const timer = timeoutMs > 0 ? setTimeout(() => finish({ type: "timeout" }), timeoutMs) : null;
      waitingResolver = finish;
    });

  req.signal.addEventListener("abort", onAbort, { once: true });
  try {
    binding.port.postMessage(
      {
        type: "request",
        method: req.method,
        url: req.url,
        headers: serializeSafeHeaders(req.headers),
      },
      [reqChannel.port2],
    );
  } catch {
    closeReqPort(null);
    closeBinding(clientId);
    return fetch(req);
  }

  let headMsg = await waitNextMessage(HEAD_TIMEOUT_MS);
  while (headMsg?.type === "progress") {
    req.signal.throwIfAborted();
    headMsg = await waitNextMessage(HEAD_TIMEOUT_MS);
  }
  req.signal.throwIfAborted();
  if (headMsg?.type === "error") {
    closeReqPort(null);
    throw new TypeError(headMsg.message || "upgrade transfer interrupted");
  }
  if (!headMsg || headMsg.type !== "head") {
    closeReqPort("fallback");
    return fetch(req);
  }

  const responseHeaders = new Headers();
  if (Array.isArray(headMsg.headers)) {
    for (const pair of headMsg.headers) {
      if (Array.isArray(pair) && pair.length === 2) {
        const k = String(pair[0]);
        const lower = k.toLowerCase();
        if (!lower.startsWith("x-portal-") && !HOP_BY_HOP_HEADERS.has(lower)) {
          responseHeaders.append(k, String(pair[1]));
        }
      }
    }
  }

  const status = Number(headMsg.status) || 200;
  const statusText = String(headMsg.statusText || "");
  if (req.method === "HEAD" || status === 204 || status === 304 || headMsg.noBody === true) {
    closeReqPort(null);
    return new Response(null, { status, statusText, headers: responseHeaders });
  }

  const bodyStream = new ReadableStream(
    {
      start(controller) {
        bodyController = controller;
      },
      async pull(controller) {
        try {
          reqPort.postMessage({ type: "pull" });
        } catch {
          closeReqPort(null);
          controller.error(new TypeError("upgrade transfer channel closed"));
          return;
        }
        const msg = await waitNextMessage(0);
        if (portClosed) return;
        if (!msg) {
          closeReqPort(null);
          controller.error(new TypeError("upgrade transfer interrupted"));
          return;
        }
        if (msg.type === "chunk" && msg.buffer instanceof ArrayBuffer) {
          controller.enqueue(new Uint8Array(msg.buffer));
          return;
        }
        if (msg.type === "end") {
          closeReqPort(null);
          controller.close();
          return;
        }
        closeReqPort(null);
        controller.error(new TypeError(String(msg.message || msg.type || "upgrade stream failed")));
      },
      cancel(reason) {
        closeReqPort(typeof reason === "string" ? reason : "canceled");
      },
    },
    { highWaterMark: 2 },
  );

  return new Response(bodyStream, { status, statusText, headers: responseHeaders });
}
