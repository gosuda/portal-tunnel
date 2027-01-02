// IVNP Browser Stream Client Adapter for Portal Download Upgrade.
// Verifies signed portal-direct-v1 DirectStatements cryptographically against
// the expected Portal secp256k1 service identity, enforces relayed_only before
// any candidate gathering, and delegates stream dialing to an IVNP browser
// stream client without exposing routing or NetDB state to Portal.

import { keccak256, recoverPublicKey } from "../crypto.js";

const STATEMENT_VERSION = "portal-direct-v1";
const STATEMENT_TOKEN_PREFIX = STATEMENT_VERSION + ".";
const STATEMENT_SIGN_DOMAIN = "portal-direct-statement-v1";
const MAX_ENCODED_STATEMENT_BYTES = 4096;
const CLOCK_SKEW_NS = 120n * 1000000000n;
const MAX_LIFETIME_NS = 365n * 24n * 3600n * 1000000000n;

const ALLOWED_STATEMENT_KEYS = new Set([
  "version",
  "address",
  "name",
  "ivnp_destination",
  "stream_port",
  "packet_port",
  "relayed_only",
  "issued_at",
  "expires_at",
  "signature",
]);

function bytesToHex(bytes) {
  let out = "";
  for (const b of bytes) {
    out += b.toString(16).padStart(2, "0");
  }
  return out;
}

export function normalizeEVMAddress(raw) {
  if (typeof raw !== "string") throw new Error("invalid EVM address");
  const trimmed = raw.trim();
  if (!/^0[xX][0-9a-fA-F]{40}$/.test(trimmed)) {
    throw new Error("invalid EVM address");
  }
  const hexPart = trimmed.slice(2);
  const lower = hexPart.toLowerCase();
  const hash = keccak256(new TextEncoder().encode(lower));
  let checksummed = "";
  for (let i = 0; i < 40; i += 1) {
    const ch = lower[i];
    if (ch >= "0" && ch <= "9") {
      checksummed += ch;
      continue;
    }
    const nibble = i % 2 === 0 ? (hash[i >> 1] >> 4) & 0x0f : hash[i >> 1] & 0x0f;
    checksummed += nibble > 7 ? ch.toUpperCase() : ch;
  }
  if (hexPart !== lower && hexPart !== hexPart.toUpperCase() && hexPart !== checksummed) {
    throw new Error("invalid EVM address checksum");
  }
  return "0x" + checksummed;
}

function recoverCompactSecp256k1Address(digest32, sig65) {
  if (!(sig65 instanceof Uint8Array) || sig65.length !== 65) {
    throw new Error("invalid compact secp256k1 signature length");
  }
  const header = sig65[0];
  let recId;
  if (header >= 27 && header <= 30) {
    recId = header - 27;
  } else if (header >= 31 && header <= 34) {
    recId = header - 31;
  } else {
    throw new Error("invalid compact secp256k1 recovery header");
  }
  // Go compact signatures use a header starting at 27; noble expects the
  // zero-based recovery ID followed by the same 64 signature bytes.
  const recovered65 = sig65.slice();
  recovered65[0] = recId;
  const publicKey = recoverPublicKey(recovered65, digest32, { prehash: false, isCompressed: false });
  const pubHash = keccak256(publicKey.subarray(1));
  return normalizeEVMAddress("0x" + bytesToHex(pubHash.subarray(12)));
}

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

function parseIVNPDestination(raw) {
  if (typeof raw !== "string") throw new Error("invalid IVNP destination");
  const lower = raw.trim().toLowerCase();
  if (!lower.endsWith(".b32.i2p")) {
    throw new Error("destination must end with .b32.i2p");
  }
  const label = lower.slice(0, -".b32.i2p".length);
  if (label.length !== 52) {
    throw new Error("destination must be a 52-char base32 .b32.i2p address");
  }
  const upper = label.toUpperCase();
  let bits = 0;
  let value = 0;
  const out = [];
  for (let i = 0; i < upper.length; i += 1) {
    const idx = BASE32_ALPHABET.indexOf(upper[i]);
    if (idx < 0) throw new Error("invalid base32 character in destination");
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out.push((value >> bits) & 0xff);
    }
  }
  if (out.length !== 32 || (value & ((1 << bits) - 1)) !== 0) {
    throw new Error("non-canonical 32-byte .b32.i2p destination");
  }
  return lower;
}

function normalizeVirtualPort(raw, fallback) {
  let s = typeof raw === "string" ? raw.trim() : "";
  if (s.startsWith(":")) s = s.slice(1);
  if (!s) s = fallback;
  if (!/^\d+$/.test(s)) throw new Error("invalid virtual port");
  const n = Number(s);
  if (!Number.isInteger(n) || n < 1 || n > 65535) {
    throw new Error("virtual port out of range");
  }
  return String(n);
}

function parseRFC3339TruncatedMicrosToUnixNano(raw) {
  if (typeof raw !== "string") throw new Error("invalid timestamp");
  const m = /^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})$/i.exec(
    raw.trim(),
  );
  if (!m) throw new Error("invalid RFC3339 timestamp");
  const year = Number(m[1]);
  const month = Number(m[2]);
  const day = Number(m[3]);
  const hour = Number(m[4]);
  const minute = Number(m[5]);
  const second = Number(m[6]);
  const fracRaw = (m[7] || "").padEnd(9, "0").slice(0, 6); // Truncate(time.Microsecond)
  const micros = BigInt(fracRaw || "0");
  const tz = m[8].toUpperCase();

  let offsetSeconds = 0;
  if (tz !== "Z") {
    const sign = tz[0] === "-" ? -1 : 1;
    const tzH = Number(tz.slice(1, 3));
    const tzM = Number(tz.slice(4, 6));
    offsetSeconds = sign * (tzH * 3600 + tzM * 60);
  }

  const utcMs = Date.UTC(year, month - 1, day, hour, minute, second) - offsetSeconds * 1000;
  const checkDate = new Date(utcMs + offsetSeconds * 1000);
  if (
    checkDate.getUTCFullYear() !== year ||
    checkDate.getUTCMonth() !== month - 1 ||
    checkDate.getUTCDate() !== day
  ) {
    throw new Error("timestamp calendar date out of range");
  }
  const utcYear = new Date(utcMs).getUTCFullYear();
  if (utcYear < 2020 || utcYear > 2200) {
    throw new Error("timestamp year out of valid range");
  }
  const unixSeconds = BigInt(Math.floor(utcMs / 1000));
  return unixSeconds * 1000000000n + micros * 1000n;
}

function decodeBase64Standard(b64) {
  const trimmed = b64.trim();
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(trimmed) || trimmed.length % 4 !== 0) {
    throw new Error("invalid base64 signature");
  }
  const bin = atob(trimmed);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

function decodeBase64RawURL(b64url) {
  if (!/^[A-Za-z0-9_-]+$/.test(b64url) || b64url.length % 4 === 1) {
    throw new Error("invalid base64url token");
  }
  let std = b64url.replace(/-/g, "+").replace(/_/g, "/");
  while (std.length % 4 !== 0) std += "=";
  return decodeBase64Standard(std);
}

function escapeGoJSONString(str) {
  return JSON.stringify(str)
    .replace(/</g, "\\u003c")
    .replace(/>/g, "\\u003e")
    .replace(/&/g, "\\u0026");
}

function buildCanonicalStatementBytes(norm) {
  const parts = [
    `"domain":${escapeGoJSONString(STATEMENT_SIGN_DOMAIN)}`,
    `"version":${escapeGoJSONString(norm.version)}`,
    `"address":${escapeGoJSONString(norm.address)}`,
  ];
  if (norm.name) {
    parts.push(`"name":${escapeGoJSONString(norm.name)}`);
  }
  parts.push(`"ivnp_destination":${escapeGoJSONString(norm.ivnp_destination)}`);
  parts.push(`"stream_port":${escapeGoJSONString(norm.stream_port)}`);
  if (norm.packet_port) {
    parts.push(`"packet_port":${escapeGoJSONString(norm.packet_port)}`);
  }
  if (norm.relayed_only) {
    parts.push(`"relayed_only":true`);
  }
  parts.push(`"issued_at_unix_nano":${norm.issuedAtNano.toString()}`);
  parts.push(`"expires_at_unix_nano":${norm.expiresAtNano.toString()}`);
  return new TextEncoder().encode("{" + parts.join(",") + "}");
}

/**
 * Decodes and cryptographically verifies a signed portal-direct-v1 DirectStatement
 * against the expected Portal service identity (address + name) and validity window.
 */
export async function verifyDirectStatement(rawToken, expected = {}) {
  if (typeof rawToken !== "string") {
    throw new Error("direct_statement is required");
  }
  const trimmed = rawToken.trim();
  if (!trimmed || trimmed.length > MAX_ENCODED_STATEMENT_BYTES) {
    throw new Error("invalid direct_statement length");
  }

  let jsonText;
  if (trimmed.startsWith(STATEMENT_TOKEN_PREFIX)) {
    const bytes = decodeBase64RawURL(trimmed.slice(STATEMENT_TOKEN_PREFIX.length));
    jsonText = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } else if (trimmed.startsWith("{")) {
    jsonText = trimmed;
  } else {
    throw new Error("unsupported direct_statement encoding");
  }

  const parsed = JSON.parse(jsonText);
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("invalid direct_statement object");
  }
  for (const key of Object.keys(parsed)) {
    if (!ALLOWED_STATEMENT_KEYS.has(key)) {
      throw new Error(`unknown field in direct_statement: ${key}`);
    }
  }

  const version = typeof parsed.version === "string" && parsed.version.trim() ? parsed.version.trim() : STATEMENT_VERSION;
  if (version !== STATEMENT_VERSION) {
    throw new Error(`unsupported direct_statement version: ${version}`);
  }
  const rawSig = typeof parsed.signature === "string" ? parsed.signature.trim() : "";
  if (!rawSig) {
    throw new Error("direct_statement is unsigned");
  }

  const address = normalizeEVMAddress(parsed.address);
  const name = typeof parsed.name === "string" ? parsed.name.trim() : "";
  if (new TextEncoder().encode(name).length > 64) {
    throw new Error("direct_statement name exceeds 64 bytes");
  }
  const ivnpDestination = parseIVNPDestination(parsed.ivnp_destination);
  const streamPort = normalizeVirtualPort(parsed.stream_port, "4019");
  const packetPort =
    typeof parsed.packet_port === "string" && parsed.packet_port.trim()
      ? normalizeVirtualPort(parsed.packet_port, "")
      : "";
  const relayedOnly = Boolean(parsed.relayed_only);
  const issuedAtNano = parseRFC3339TruncatedMicrosToUnixNano(parsed.issued_at);
  const expiresAtNano = parseRFC3339TruncatedMicrosToUnixNano(parsed.expires_at);

  if (issuedAtNano >= expiresAtNano) {
    throw new Error("direct_statement issued_at must precede expires_at");
  }
  if (expiresAtNano - issuedAtNano > MAX_LIFETIME_NS) {
    throw new Error("direct_statement lifetime exceeds maximum");
  }

  const nowMs = typeof expected.nowMs === "number" ? expected.nowMs : Date.now();
  const nowNano = BigInt(Math.trunc(nowMs)) * 1000000n;
  if (nowNano > expiresAtNano) {
    throw new Error("direct_statement has expired");
  }
  if (nowNano + CLOCK_SKEW_NS < issuedAtNano) {
    throw new Error("direct_statement is not valid yet");
  }

  const canonical = buildCanonicalStatementBytes({
    version,
    address,
    name,
    ivnp_destination: ivnpDestination,
    stream_port: streamPort,
    packet_port: packetPort,
    relayed_only: relayedOnly,
    issuedAtNano,
    expiresAtNano,
  });
  const sigBytes = decodeBase64Standard(rawSig);
  const shaDigest = new Uint8Array(await crypto.subtle.digest("SHA-256", canonical));
  const recovered = recoverCompactSecp256k1Address(shaDigest, sigBytes);
  if (recovered.toLowerCase() !== address.toLowerCase()) {
    throw new Error("direct_statement signature does not match claimed service address");
  }

  if ("expectedAddress" in expected) {
    const wantAddr = normalizeEVMAddress(expected.expectedAddress);
    if (address.toLowerCase() !== wantAddr.toLowerCase()) {
      throw new Error("direct_statement signer does not match expected service identity");
    }
  }
  if (typeof expected.expectedName === "string") {
    if (name.toLowerCase() !== expected.expectedName.trim().toLowerCase()) {
      throw new Error("direct_statement service name mismatch");
    }
  }

  return {
    version,
    address,
    name,
    ivnp_destination: ivnpDestination,
    stream_port: streamPort,
    packet_port: packetPort,
    relayed_only: relayedOnly,
  };
}

/**
 * Creates the IVNP TransportProvider adapter.
 * Resolves connect() only after verifying the signed direct_statement against
 * the expected Portal service binding and establishing an authenticated IVNP
 * browser client session (direct or transit via a reachable IVNP first hop).
 */
export function createIVNPProvider(options = {}) {
  return {
    async connect(target, signal) {
      if (signal?.aborted) {
        throw new DOMException("Aborted", "AbortError");
      }
      if (!target || typeof target !== "object") {
        throw new Error("verified target endpoint is required");
      }
      if (!target.directStatement) {
        throw new Error("exposure does not advertise a signed direct_statement");
      }

      const verified = await verifyDirectStatement(target.directStatement, {
        expectedAddress: target.expectedAddress,
        expectedName: target.expectedName ?? "",
      });
      if (target.destination && verified.ivnp_destination !== target.destination.toLowerCase()) {
        throw new Error("verified direct_statement destination mismatch");
      }
      if (target.streamPort && normalizeVirtualPort(String(target.streamPort), "") !== verified.stream_port) {
        throw new Error("verified direct_statement stream_port mismatch");
      }

      const relayedOnly = Boolean(target.relayedOnly || verified.relayed_only);
      const streamPort = verified.stream_port;

      const client =
        options.client ||
        (typeof globalThis !== "undefined" && globalThis.__PORTAL_IVNP_CLIENT__
          ? globalThis.__PORTAL_IVNP_CLIENT__
          : null);
      if (!client || typeof client.connect !== "function") {
        throw new Error("IVNP browser stream client is unavailable");
      }

      // Respect relayed_only before gathering or sharing any direct candidates.
      const dialConfig = {
        destination: verified.ivnp_destination,
        streamPort,
        relayedOnly,
        allowDirectCandidates: !relayedOnly,
        peerIPVisible: !relayedOnly,
        origin: target.origin,
        signalURL: target.signalURL,
      };

      const rawSession = await client.connect(dialConfig, signal);
      if (signal?.aborted) {
        await safeCloseSession(rawSession);
        throw new DOMException("Aborted", "AbortError");
      }
      if (!rawSession || typeof rawSession.openStream !== "function") {
        await safeCloseSession(rawSession);
        throw new Error("invalid IVNP transport session");
      }
      const peerDest = String(rawSession.destination || "").trim().toLowerCase();
      if (!peerDest || peerDest !== verified.ivnp_destination) {
        await safeCloseSession(rawSession);
        throw new Error("authenticated IVNP peer destination does not match service binding");
      }
      if (relayedOnly && rawSession.route === "direct") {
        await safeCloseSession(rawSession);
        throw new Error("direct peer route is forbidden by relayed_only policy");
      }

      let closed = false;
      const activeStreams = new Set();

      const onAbort = () => {
        void close();
      };
      signal?.addEventListener("abort", onAbort, { once: true });

      async function close() {
        if (closed) return;
        closed = true;
        signal?.removeEventListener("abort", onAbort);
        for (const ctrl of [...activeStreams]) {
          ctrl.abort();
        }
        activeStreams.clear();
        await safeCloseSession(rawSession);
      }

      return {
        destination: verified.ivnp_destination,
        peerAddress: verified.address,
        route: rawSession.route === "direct" ? "direct" : "transit",
        async openStream(streamSignal) {
          if (closed || signal?.aborted || streamSignal?.aborted) {
            throw new DOMException("Session closed", "AbortError");
          }
          const combined = new AbortController();
          activeStreams.add(combined);
          const abortStream = () => combined.abort();
          streamSignal?.addEventListener("abort", abortStream, { once: true });
          try {
            const opened = await rawSession.openStream(combined.signal);
            if (closed || combined.signal.aborted) {
              await safeCloseStream(opened);
              throw new DOMException("Stream aborted", "AbortError");
            }
            const streamRoute = opened.route || (rawSession.route === "direct" ? "direct" : "transit");
            if (relayedOnly && streamRoute === "direct") {
              await safeCloseStream(opened);
              throw new Error("direct peer stream route is forbidden by relayed_only policy");
            }
            return {
              readable: opened.readable,
              writable: opened.writable,
              route: streamRoute,
            };
          } finally {
            streamSignal?.removeEventListener("abort", abortStream);
            activeStreams.delete(combined);
          }
        },
        close,
      };
    },
  };
}

async function safeCloseSession(session) {
  if (session && typeof session.close === "function") {
    try {
      await session.close();
    } catch {
      // Ignore cleanup errors.
    }
  }
}

async function safeCloseStream(stream) {
  if (!stream) return;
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
}
