// IVNP Browser Stream Client Adapter for Portal Download Upgrade.
// Verifies signed portal-direct-v1 DirectStatements cryptographically against
// the expected Portal secp256k1 service identity, enforces relayed_only before
// any candidate gathering, and delegates stream dialing to an IVNP browser
// stream client without exposing routing or NetDB state to Portal.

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

const SECP256K1_P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
const SECP256K1_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const SECP256K1_GX = 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n;
const SECP256K1_GY = 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n;

const KECCAK_ROUNDS = 24;
const KECCAK_RC = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
  0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
  0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
  0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
  0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];
const KECCAK_RHO = [
  1n, 3n, 6n, 10n, 15n, 21n, 28n, 36n, 45n, 55n, 2n, 14n,
  27n, 41n, 56n, 8n, 25n, 43n, 62n, 18n, 39n, 61n, 20n, 44n,
];
const KECCAK_PI = [
  10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
  15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];
const MASK_64 = 0xffffffffffffffffn;

function rotl64(x, n) {
  return ((x << n) | (x >> (64n - n))) & MASK_64;
}

export function keccak256(inputBytes) {
  const rate = 136;
  const paddedLen = Math.ceil((inputBytes.length + 1) / rate) * rate;
  const buf = new Uint8Array(paddedLen);
  buf.set(inputBytes);
  buf[inputBytes.length] = 0x01;
  buf[paddedLen - 1] |= 0x80;

  const state = new Array(25).fill(0n);
  for (let offset = 0; offset < paddedLen; offset += rate) {
    for (let lane = 0; lane < 17; lane += 1) {
      let word = 0n;
      const base = offset + lane * 8;
      for (let b = 0; b < 8; b += 1) {
        word |= BigInt(buf[base + b]) << BigInt(8 * b);
      }
      state[lane] ^= word;
    }
    keccakF1600(state);
  }

  const out = new Uint8Array(32);
  for (let lane = 0; lane < 4; lane += 1) {
    let word = state[lane];
    for (let b = 0; b < 8; b += 1) {
      out[lane * 8 + b] = Number(word & 0xffn);
      word >>= 8n;
    }
  }
  return out;
}

function keccakF1600(s) {
  const c = new Array(5);
  for (let round = 0; round < KECCAK_ROUNDS; round += 1) {
    for (let x = 0; x < 5; x += 1) {
      c[x] = s[x] ^ s[x + 5] ^ s[x + 10] ^ s[x + 15] ^ s[x + 20];
    }
    for (let x = 0; x < 5; x += 1) {
      const d = c[(x + 4) % 5] ^ rotl64(c[(x + 1) % 5], 1n);
      for (let y = 0; y < 25; y += 5) {
        s[x + y] = (s[x + y] ^ d) & MASK_64;
      }
    }
    let cur = s[1];
    for (let i = 0; i < 24; i += 1) {
      const j = KECCAK_PI[i];
      const tmp = s[j];
      s[j] = rotl64(cur, KECCAK_RHO[i]);
      cur = tmp;
    }
    for (let y = 0; y < 25; y += 5) {
      const t0 = s[y];
      const t1 = s[y + 1];
      const t2 = s[y + 2];
      const t3 = s[y + 3];
      const t4 = s[y + 4];
      s[y] = (t0 ^ ((~t1 & MASK_64) & t2)) & MASK_64;
      s[y + 1] = (t1 ^ ((~t2 & MASK_64) & t3)) & MASK_64;
      s[y + 2] = (t2 ^ ((~t3 & MASK_64) & t4)) & MASK_64;
      s[y + 3] = (t3 ^ ((~t4 & MASK_64) & t0)) & MASK_64;
      s[y + 4] = (t4 ^ ((~t0 & MASK_64) & t1)) & MASK_64;
    }
    s[0] = (s[0] ^ KECCAK_RC[round]) & MASK_64;
  }
}

function mod(a, m) {
  const r = a % m;
  return r >= 0n ? r : r + m;
}

function modInv(a, m) {
  let t = 0n;
  let newT = 1n;
  let r = m;
  let newR = mod(a, m);
  while (newR !== 0n) {
    const q = r / newR;
    [t, newT] = [newT, t - q * newT];
    [r, newR] = [newR, r - q * newR];
  }
  if (r !== 1n) throw new Error("value is not invertible");
  return t < 0n ? t + m : t;
}

function modPow(base, exp, m) {
  let result = 1n;
  let b = mod(base, m);
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % m;
    b = (b * b) % m;
    e >>= 1n;
  }
  return result;
}

function pointAdd(p1, p2) {
  if (!p1) return p2;
  if (!p2) return p1;
  if (p1.x === p2.x) {
    if (mod(p1.y + p2.y, SECP256K1_P) === 0n) return null;
    const lam = mod(3n * p1.x * p1.x * modInv(2n * p1.y, SECP256K1_P), SECP256K1_P);
    const x3 = mod(lam * lam - 2n * p1.x, SECP256K1_P);
    const y3 = mod(lam * (p1.x - x3) - p1.y, SECP256K1_P);
    return { x: x3, y: y3 };
  }
  const lam = mod((p2.y - p1.y) * modInv(p2.x - p1.x, SECP256K1_P), SECP256K1_P);
  const x3 = mod(lam * lam - p1.x - p2.x, SECP256K1_P);
  const y3 = mod(lam * (p1.x - x3) - p1.y, SECP256K1_P);
  return { x: x3, y: y3 };
}

function scalarMul(k, pt) {
  let acc = null;
  let addend = pt;
  let n = k;
  while (n > 0n) {
    if (n & 1n) acc = pointAdd(acc, addend);
    addend = pointAdd(addend, addend);
    n >>= 1n;
  }
  return acc;
}

function bytesToBigInt(bytes) {
  let acc = 0n;
  for (const b of bytes) {
    acc = (acc << 8n) | BigInt(b);
  }
  return acc;
}

function bigIntTo32Bytes(value) {
  const out = new Uint8Array(32);
  let v = value;
  for (let i = 31; i >= 0; i -= 1) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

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
  const r = bytesToBigInt(sig65.subarray(1, 33));
  const s = bytesToBigInt(sig65.subarray(33, 65));
  if (r <= 0n || r >= SECP256K1_N || s <= 0n || s >= SECP256K1_N) {
    throw new Error("invalid secp256k1 signature scalar");
  }
  const x = r + BigInt(recId >> 1) * SECP256K1_N;
  if (x >= SECP256K1_P) {
    throw new Error("recovered x exceeds field prime");
  }
  const alpha = mod(x * x * x + 7n, SECP256K1_P);
  const beta = modPow(alpha, (SECP256K1_P + 1n) >> 2n, SECP256K1_P);
  if (mod(beta * beta, SECP256K1_P) !== alpha) {
    throw new Error("recovered point is not on secp256k1");
  }
  const y = (beta & 1n) === BigInt(recId & 1) ? beta : SECP256K1_P - beta;
  const R = { x, y };
  const e = mod(bytesToBigInt(digest32), SECP256K1_N);
  const rInv = modInv(r, SECP256K1_N);
  const u1 = mod((SECP256K1_N - e) * rInv, SECP256K1_N);
  const u2 = mod(s * rInv, SECP256K1_N);
  const Q = pointAdd(scalarMul(u1, { x: SECP256K1_GX, y: SECP256K1_GY }), scalarMul(u2, R));
  if (!Q) {
    throw new Error("recovered public key at infinity");
  }
  const uncompressed64 = new Uint8Array(64);
  uncompressed64.set(bigIntTo32Bytes(Q.x), 0);
  uncompressed64.set(bigIntTo32Bytes(Q.y), 32);
  const pubHash = keccak256(uncompressed64);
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

  if (expected.expectedAddress) {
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

      const relayedOnly = Boolean(target.relayedOnly || verified.relayed_only);
      const streamPort = String(target.streamPort || verified.stream_port || "4021");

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
            return {
              readable: opened.readable,
              writable: opened.writable,
              route: opened.route || (rawSession.route === "direct" ? "direct" : "transit"),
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
