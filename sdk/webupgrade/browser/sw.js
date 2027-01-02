// Portal Browser Download Upgrade Service Worker.
// Transport-neutral request gate: checks synchronous request eligibility and
// delegates over a per-Window MessageChannel only when that tab owns a ready
// verified session. Never imports IVNP, interprets peer addresses, selects a
// route, or borrows another tab's session.

const RESERVED_PORTAL_ROOT = "/_portal";
const DISCOVERY_PATH = "/_portal/upgrade/discovery";
const BYPASS_HEADER = "x-portal-upgrade-bypass";
const HEAD_TIMEOUT_MS = 10000;
const CLIENT_CHECK_MS = 250;

/** @type {Map<string, {port: MessagePort, generation: string, address: string, name: string, upgradePaths: string[], upgradeMinSize: number, files: Record<string, {size: number, etag: string, content_encoding?: string}>}>} */
const clientSessions = new Map();

let lastTenantAddress = "";
let discoveryCheckPending = false;

self.addEventListener("install", (event) => {
  event.waitUntil(self.skipWaiting());
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    (async () => {
      await self.clients.claim();
      void checkOriginStillEnabled();
    })(),
  );
});

function closeBinding(clientId) {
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
}

async function disableAndUnregister() {
  clearAllBindings();
  try {
    await self.registration.unregister();
  } catch {
    // Ignore unregister errors during teardown.
  }
}

async function checkOriginStillEnabled() {
  if (discoveryCheckPending) return;
  discoveryCheckPending = true;
  try {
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
    if (
      lastTenantAddress &&
      typeof data.address === "string" &&
      data.address &&
      data.address.toLowerCase() !== lastTenantAddress.toLowerCase()
    ) {
      for (const [cid, session] of [...clientSessions.entries()]) {
        if ((session.address || "").toLowerCase() !== data.address.toLowerCase()) {
          closeBinding(cid);
        }
      }
      lastTenantAddress = data.address;
    }
  } catch {
    // Transient offline/relay blip does not force unregister while active tabs exist.
  } finally {
    discoveryCheckPending = false;
  }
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
    if (data.origin !== self.location.origin || !Array.isArray(data.upgradePaths) || data.upgradePaths.length === 0) {
      try {
        port.close();
      } catch {
        // Ignore.
      }
      return;
    }
    if (
      lastTenantAddress &&
      typeof data.address === "string" &&
      data.address &&
      data.address.toLowerCase() !== lastTenantAddress.toLowerCase()
    ) {
      clearAllBindings();
    }
    if (typeof data.address === "string" && data.address) {
      lastTenantAddress = data.address;
    }
    closeBinding(sourceId);
    port.start();
    clientSessions.set(sourceId, {
      port,
      generation: String(data.generation || ""),
      address: String(data.address || ""),
      name: String(data.name || ""),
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

function normalizeCleanPath(raw) {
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

function matchUpgradePath(allowed, rawPathname) {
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

function isStrongETag(etag) {
  if (typeof etag !== "string") return false;
  const s = etag.trim();
  return s.length >= 3 && s.startsWith('"') && s.endsWith('"') && !s.slice(1, -1).includes('"');
}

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
    if (clientSessions.size === 0) void checkOriginStillEnabled();
    return;
  }
  const binding = clientSessions.get(clientId);
  if (!binding) {
    if (clientSessions.size === 0) void checkOriginStillEnabled();
    return;
  }

  const normPath = matchUpgradePath(binding.upgradePaths, url.pathname);
  if (!normPath) return;

  if (req.headers.has("range") && !isSingleByteRange(req.headers.get("range"))) {
    return;
  }

  if (binding.upgradeMinSize > 0) {
    const meta = binding.files ? binding.files[normPath] : null;
    if (
      !meta ||
      typeof meta.size !== "number" ||
      meta.size < binding.upgradeMinSize ||
      !isStrongETag(meta.etag)
    ) {
      return;
    }
  }

  event.respondWith(delegateRequestToClient(clientId, binding, req));
});

async function delegateRequestToClient(clientId, binding, req) {
  const liveClient = await self.clients.get(clientId);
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

  const pushMsg = (msg) => {
    if (waitingResolver) {
      const resolve = waitingResolver;
      waitingResolver = null;
      resolve(msg);
    } else {
      msgQueue.push(msg);
    }
  };

  reqPort.onmessage = (ev) => {
    pushMsg(ev.data);
  };

  const closeReqPort = (sendCancelReason) => {
    if (portClosed) return;
    portClosed = true;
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
      let settled = false;
      let timer = null;
      const livenessInterval = setInterval(async () => {
        if (settled) return;
        const c = await self.clients.get(clientId);
        if (!c && !settled) {
          settled = true;
          clearInterval(livenessInterval);
          if (timer !== null) clearTimeout(timer);
          waitingResolver = null;
          closeBinding(clientId);
          resolve({ type: "client-lost" });
        }
      }, CLIENT_CHECK_MS);

      if (timeoutMs > 0) {
        timer = setTimeout(() => {
          if (settled) return;
          settled = true;
          clearInterval(livenessInterval);
          waitingResolver = null;
          resolve({ type: "timeout" });
        }, timeoutMs);
      }

      waitingResolver = (msg) => {
        if (settled) return;
        settled = true;
        clearInterval(livenessInterval);
        if (timer !== null) clearTimeout(timer);
        resolve(msg);
      };
    });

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

  const headMsg = await waitNextMessage(HEAD_TIMEOUT_MS);
  if (!headMsg || headMsg.type !== "head") {
    closeReqPort("fallback");
    return fetch(req);
  }

  const responseHeaders = new Headers();
  if (Array.isArray(headMsg.headers)) {
    for (const pair of headMsg.headers) {
      if (Array.isArray(pair) && pair.length === 2) {
        const k = String(pair[0]);
        if (!k.toLowerCase().startsWith("x-portal-")) {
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
      async pull(controller) {
        try {
          reqPort.postMessage({ type: "pull" });
        } catch {
          closeReqPort(null);
          controller.error(new TypeError("upgrade transfer channel closed"));
          return;
        }
        const msg = await waitNextMessage(0);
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
        closeReqPort(String(reason ?? "canceled"));
      },
    },
    { highWaterMark: 2 },
  );

  return new Response(bodyStream, { status, statusText, headers: responseHeaders });
}
