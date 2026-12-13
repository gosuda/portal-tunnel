"use strict";

(function installPortalSocketsFactory(root) {
  const encoder = new TextEncoder();
  const PRIVATE_STREAM_TOKEN = Symbol("portal.stream");

  function parseIPv4(raw) {
    const parts = raw.split(".");
    if (parts.length !== 4) return null;
    const out = [0, 0, 0, 0];
    for (let i = 0; i < 4; i += 1) {
      const part = parts[i];
      if (!/^(?:0|[1-9]\d*)$/.test(part)) return null;
      const n = Number(part);
      if (n < 0 || n > 255) return null;
      out[i] = n;
    }
    return out;
  }

  function parseIPv6(raw) {
    let input = raw;
    const zoneIdx = input.indexOf("%");
    if (zoneIdx !== -1) {
      if (zoneIdx === 0 || zoneIdx === input.length - 1) return null;
      input = input.slice(0, zoneIdx);
    }
    if (input.length < 2) return null;

    let ipv4Tail = null;
    if (input.includes(".")) {
      const lastColon = input.lastIndexOf(":");
      if (lastColon === -1) return null;
      ipv4Tail = parseIPv4(input.slice(lastColon + 1));
      if (!ipv4Tail) return null;
      input = input.slice(0, lastColon) + ":0:0";
    }

    const doubleColonParts = input.split("::");
    if (doubleColonParts.length > 2) return null;

    const parseSide = (side) => {
      if (side === "") return [];
      const groups = side.split(":");
      const nums = [];
      for (const g of groups) {
        if (!/^[0-9a-fA-F]{1,4}$/.test(g)) return null;
        nums.push(parseInt(g, 16));
      }
      return nums;
    };

    let segments;
    if (doubleColonParts.length === 2) {
      const left = parseSide(doubleColonParts[0]);
      const right = parseSide(doubleColonParts[1]);
      if (!left || !right || left.length + right.length >= 8) return null;
      const fill = new Array(8 - left.length - right.length).fill(0);
      segments = [...left, ...fill, ...right];
    } else {
      segments = parseSide(doubleColonParts[0]);
      if (!segments || segments.length !== 8) return null;
    }

    if (ipv4Tail) {
      segments[6] = (ipv4Tail[0] << 8) | ipv4Tail[1];
      segments[7] = (ipv4Tail[2] << 8) | ipv4Tail[3];
    }
    return segments;
  }

  function isIP(input) {
    if (typeof input !== "string") return 0;
    const trimmed = input.trim();
    if (parseIPv4(trimmed)) return 4;
    if (parseIPv6(trimmed)) return 6;
    return 0;
  }

  function isIPv4(input) {
    return isIP(input) === 4;
  }

  function isIPv6(input) {
    return isIP(input) === 6;
  }

  function formatIPv6(segments) {
    let bestStart = -1;
    let bestLen = 0;
    let curStart = -1;
    let curLen = 0;
    for (let i = 0; i < 8; i += 1) {
      if (segments[i] === 0) {
        if (curStart === -1) curStart = i;
        curLen += 1;
        if (curLen > bestLen && curLen > 1) {
          bestStart = curStart;
          bestLen = curLen;
        }
      } else {
        curStart = -1;
        curLen = 0;
      }
    }
    const parts = [];
    for (let i = 0; i < 8; i += 1) {
      if (bestStart !== -1 && i >= bestStart && i < bestStart + bestLen) {
        if (i === bestStart) parts.push("");
        continue;
      }
      parts.push(segments[i].toString(16));
    }
    if (bestStart === 0) parts.unshift("");
    if (bestStart !== -1 && bestStart + bestLen === 8) parts.push("");
    return parts.join(":");
  }

  function splitHostPort(raw) {
    if (typeof raw !== "string" || raw.trim() === "") return null;
    const value = raw.trim();
    if (value.startsWith("[")) {
      const closeIdx = value.indexOf("]");
      if (closeIdx === -1) return null;
      const host = value.slice(1, closeIdx);
      const rest = value.slice(closeIdx + 1);
      const port = rest.startsWith(":") ? Number(rest.slice(1)) : 0;
      return { host, port: Number.isInteger(port) && port >= 0 && port <= 65535 ? port : 0 };
    }
    const lastColon = value.lastIndexOf(":");
    if (lastColon !== -1 && value.indexOf(":") === lastColon) {
      const host = value.slice(0, lastColon);
      const port = Number(value.slice(lastColon + 1));
      if (Number.isInteger(port) && port >= 0 && port <= 65535) {
        return { host, port };
      }
    }
    return { host: value, port: 0 };
  }

  function toUint8Array(chunk, encoding) {
    if (chunk instanceof Uint8Array) return chunk;
    if (ArrayBuffer.isView(chunk)) {
      return new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength);
    }
    if (chunk instanceof ArrayBuffer) {
      return new Uint8Array(chunk);
    }
    if (typeof chunk === "string") {
      const enc = (encoding || "utf8").toLowerCase();
      if (enc === "utf8" || enc === "utf-8") {
        return encoder.encode(chunk);
      }
      if (enc === "hex") {
        if (chunk.length % 2 !== 0 || /[^0-9a-fA-F]/.test(chunk)) {
          throw new TypeError("Invalid hex string");
        }
        const out = new Uint8Array(chunk.length / 2);
        for (let i = 0; i < out.length; i += 1) {
          out[i] = parseInt(chunk.slice(i * 2, i * 2 + 2), 16);
        }
        return out;
      }
      if (enc === "base64") {
        const bin = atob(chunk);
        const out = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
        return out;
      }
      if (enc === "latin1" || enc === "binary" || enc === "ascii") {
        const mask = enc === "ascii" ? 0x7f : 0xff;
        const out = new Uint8Array(chunk.length);
        for (let i = 0; i < chunk.length; i += 1) out[i] = chunk.charCodeAt(i) & mask;
        return out;
      }
      throw new TypeError(`Unsupported encoding: ${encoding}`);
    }
    throw new TypeError("Chunk must be a string, BufferSource, or Uint8Array");
  }

  function createNotSupportedError(message) {
    if (typeof root.DOMException === "function") {
      return new root.DOMException(message, "NotSupportedError");
    }
    const err = new Error(message);
    err.name = "NotSupportedError";
    err.code = "ENOTSUP";
    return err;
  }

  class EventEmitter {
    constructor() {
      this._events = new Map();
      this._maxListeners = 10;
    }

    on(event, listener) {
      if (typeof listener !== "function") {
        throw new TypeError("The \"listener\" argument must be of type function");
      }
      let list = this._events.get(event);
      if (!list) {
        list = [];
        this._events.set(event, list);
      }
      list.push(listener);
      return this;
    }

    addListener(event, listener) {
      return this.on(event, listener);
    }

    once(event, listener) {
      if (typeof listener !== "function") {
        throw new TypeError("The \"listener\" argument must be of type function");
      }
      const wrapper = (...args) => {
        this.off(event, wrapper);
        listener.apply(this, args);
      };
      wrapper._original = listener;
      return this.on(event, wrapper);
    }

    off(event, listener) {
      const list = this._events.get(event);
      if (!list) return this;
      for (let i = list.length - 1; i >= 0; i -= 1) {
        if (list[i] === listener || list[i]._original === listener) {
          list.splice(i, 1);
          break;
        }
      }
      if (list.length === 0) this._events.delete(event);
      return this;
    }

    removeListener(event, listener) {
      return this.off(event, listener);
    }

    removeAllListeners(event) {
      if (event === undefined) {
        this._events.clear();
      } else {
        this._events.delete(event);
      }
      return this;
    }

    emit(event, ...args) {
      const list = this._events.get(event);
      if (!list || list.length === 0) {
        if (event === "error") {
          const err = args[0] instanceof Error ? args[0] : new Error(String(args[0] ?? "Unhandled error"));
          throw err;
        }
        return false;
      }
      for (const fn of [...list]) {
        fn.apply(this, args);
      }
      return true;
    }

    listenerCount(event) {
      const list = this._events.get(event);
      return list ? list.length : 0;
    }

    listeners(event) {
      const list = this._events.get(event);
      return list ? list.map((fn) => fn._original || fn) : [];
    }

    setMaxListeners(n) {
      this._maxListeners = n;
      return this;
    }

    getMaxListeners() {
      return this._maxListeners;
    }
  }

  class PortalStream {
    constructor(bridge, info) {
      this._bridge = bridge;
      this.id = info.id;
      this.family = info.family;
      this.localAddress = info.localAddress;
      this.localPort = info.localPort;
      this.remoteAddress = info.remoteAddress;
      this.remotePort = info.remotePort;

      this._chunks = [];
      this._headOffset = 0;
      this.bufferedBytes = 0;
      this.eof = false;
      this.readShutDown = false;
      this.writeEnded = false;
      this._writeClosed = false;
      this._gracefulClosePromise = null;
      this.closed = false;
      this.error = null;
      this.pendingWriteBytes = 0;
      this.highWaterMark = 65536;
      this._subscribers = new Set();
    }

    subscribe(fn) {
      this._subscribers.add(fn);
      return () => this._subscribers.delete(fn);
    }

    _notify() {
      for (const fn of [...this._subscribers]) {
        try {
          fn();
        } catch {
          // Subscriber errors do not corrupt transport state.
        }
      }
    }

    _pushData(chunk) {
      if (this.closed) return;
      if (this.readShutDown) {
        if (chunk.byteLength > 0) this._bridge.readCredit(this.id, chunk.byteLength);
        return;
      }
      if (this.eof || chunk.byteLength === 0) return;
      const buf = chunk instanceof Uint8Array ? chunk : new Uint8Array(chunk);
      this._chunks.push(buf);
      this.bufferedBytes += buf.byteLength;
      this._notify();
    }

    _pushEnd() {
      if (this.closed || this.eof) return;
      this.eof = true;
      this._notify();
      this._maybeAutoFinalize();
    }

    _pushError(message) {
      if (this.closed) return;
      this.error = new Error(message || "Portal stream I/O error");
      this.closed = true;
      this._notify();
    }

    _pushClose() {
      if (this.closed) return;
      this.closed = true;
      this.eof = true;
      this.writeEnded = true;
      this._writeClosed = true;
      this._notify();
    }

    _maybeAutoFinalize() {
      if (!this.closed && this.eof && this.bufferedBytes === 0 && this._writeClosed && this.pendingWriteBytes === 0) {
        this.close();
      }
    }

    readChunk() {
      if (this.readShutDown || this._chunks.length === 0) return null;
      const head = this._chunks.shift();
      const out = this._headOffset > 0 ? head.subarray(this._headOffset) : head;
      this._headOffset = 0;
      this.bufferedBytes -= out.byteLength;
      this._bridge.readCredit(this.id, out.byteLength);
      this._maybeAutoFinalize();
      return out;
    }

    readUpTo(maxBytes) {
      const limit = Math.max(0, Math.floor(Number(maxBytes)));
      if (limit === 0 || this.readShutDown || this.bufferedBytes === 0) {
        return new Uint8Array(0);
      }
      const take = Math.min(limit, this.bufferedBytes);
      const first = this._chunks[0];
      const firstAvail = first.byteLength - this._headOffset;
      let out;
      if (take <= firstAvail) {
        out = first.slice(this._headOffset, this._headOffset + take);
        if (take === firstAvail) {
          this._chunks.shift();
          this._headOffset = 0;
        } else {
          this._headOffset += take;
        }
      } else {
        out = new Uint8Array(take);
        let written = 0;
        while (written < take && this._chunks.length > 0) {
          const cur = this._chunks[0];
          const avail = cur.byteLength - this._headOffset;
          const n = Math.min(avail, take - written);
          out.set(cur.subarray(this._headOffset, this._headOffset + n), written);
          written += n;
          if (n === avail) {
            this._chunks.shift();
            this._headOffset = 0;
          } else {
            this._headOffset += n;
          }
        }
      }
      this.bufferedBytes -= out.byteLength;
      this._bridge.readCredit(this.id, out.byteLength);
      this._maybeAutoFinalize();
      return out;
    }

    skipUpTo(maxBytes) {
      const dropped = this.readUpTo(maxBytes);
      return dropped.byteLength;
    }

    shutdownRead() {
      if (this.readShutDown) return;
      this.readShutDown = true;
      if (this.bufferedBytes > 0) {
        const credit = this.bufferedBytes;
        this._chunks.length = 0;
        this._headOffset = 0;
        this.bufferedBytes = 0;
        this._bridge.readCredit(this.id, credit);
      }
      this.eof = true;
      this._notify();
      this._maybeAutoFinalize();
    }

    async write(bytes) {
      if (this.closed || this.writeEnded) {
        throw this.error || new Error("Socket write side is closed");
      }
      const data = toUint8Array(bytes);
      if (data.byteLength === 0) return;
      this.pendingWriteBytes += data.byteLength;
      try {
        await this._bridge.writeConn(this.id, data);
      } catch (err) {
        if (!this.error) {
          this.error = err instanceof Error ? err : new Error(String(err));
        }
        throw this.error;
      } finally {
        this.pendingWriteBytes = Math.max(0, this.pendingWriteBytes - data.byteLength);
        this._notify();
        this._maybeAutoFinalize();
      }
    }

    closeWrite() {
      if (this.closed) return Promise.resolve();
      if (this._closeWritePromise) return this._closeWritePromise;
      this.writeEnded = true;
      this._notify();
      this._closeWritePromise = Promise.resolve(this._bridge.closeWriteConn(this.id)).finally(() => {
        this._writeClosed = true;
        this._notify();
        this._maybeAutoFinalize();
      });
      return this._closeWritePromise;
    }

    gracefulClose() {
      if (this.closed) return Promise.resolve();
      if (this._gracefulClosePromise) return this._gracefulClosePromise;
      this.shutdownRead();
      this._gracefulClosePromise = this.closeWrite()
        .catch(() => {})
        .finally(() => this.close());
      return this._gracefulClosePromise;
    }

    close(err) {
      if (this.closed) return;
      if (err && !this.error) {
        this.error = err instanceof Error ? err : new Error(String(err));
      }
      this.closed = true;
      this.eof = true;
      this.writeEnded = true;
      this._writeClosed = true;
      if (this.bufferedBytes > 0) {
        this._chunks.length = 0;
        this._headOffset = 0;
        this.bufferedBytes = 0;
      }
      this._bridge.closeConn(this.id);
      this._notify();
    }
  }

  class PortalListener {
    constructor(core, options) {
      this._core = core;
      this._bridge = core._bridge;
      this.id = core._nextListenerId();
      this.localAddress = options.localAddress;
      this.localPort = options.localPort;
      this.family = options.family;
      this.backlog = options.backlog;
      this._options = options;

      this.state = "opening";
      this.openError = null;
      this.endpoints = null;
      this.acceptQueue = [];
      this._streams = new Map();
      this._subscribers = new Set();
      this._openPromise = null;
      this._closePromise = null;
    }

    subscribe(fn) {
      this._subscribers.add(fn);
      return () => this._subscribers.delete(fn);
    }

    _notify() {
      for (const fn of [...this._subscribers]) {
        try {
          fn();
        } catch {
          // Ignore subscriber errors.
        }
      }
    }

    open() {
      if (this._openPromise) return this._openPromise;
      const relayList = [];
      if (Array.isArray(this._options.relays)) {
        for (const r of this._options.relays) {
          if (typeof r === "string" && r.trim() !== "") relayList.push(r.trim());
        }
      }
      if (typeof this._options.relayURL === "string" && this._options.relayURL.trim() !== "") {
        relayList.unshift(this._options.relayURL.trim());
      }

      const callbacks = {
        onAccept: (connID, rawLocal, rawRemote) => {
          if (this.state === "closed" || this.state === "closing") {
            this._bridge.closeConn(connID);
            return;
          }
          const parsedRemote = splitHostPort(rawRemote);
          const remoteFamily = parsedRemote ? isIP(parsedRemote.host) : 0;
          const wantFamily = this.family === "IPv6" ? 6 : 4;
          const remoteAddress =
            remoteFamily === wantFamily
              ? parsedRemote.host
              : this.family === "IPv6"
                ? "::1"
                : "127.0.0.1";
          const remotePort =
            parsedRemote && parsedRemote.port > 0
              ? parsedRemote.port
              : 49152 + (Number(connID) % 16383);

          const stream = new PortalStream(this._bridge, {
            id: connID,
            family: this.family,
            localAddress: this.localAddress,
            localPort: this.localPort,
            remoteAddress,
            remotePort,
          });
          this._streams.set(connID, stream);
          stream.subscribe(() => {
            if (stream.closed) this._streams.delete(connID);
          });
          this.acceptQueue.push(stream);
          if (this.state === "listening") {
            this._notify();
          }
        },
        onData: (connID, chunk) => {
          const stream = this._streams.get(connID);
          if (stream) stream._pushData(chunk);
        },
        onEnd: (connID) => {
          const stream = this._streams.get(connID);
          if (stream) stream._pushEnd();
        },
        onConnError: (connID, message) => {
          const stream = this._streams.get(connID);
          if (stream) stream._pushError(message);
        },
        onConnClose: (connID) => {
          const stream = this._streams.get(connID);
          this._streams.delete(connID);
          if (stream) stream._pushClose();
        },
        onListenerClose: (_id, errMsg) => {
          if (this.state === "closed") return;
          if (errMsg && !this.openError) this.openError = new Error(errMsg);
          this.state = "closed";
          this._core._releasePort(this);
          this._core._unregisterListener(this);
          this._notify();
        },
      };

      this._core._registerListener(this);
      this._openPromise = this._bridge
        .openListener(
          this.id,
          {
            name: this._options.name || "",
            relayURL: relayList[0] || "",
            relays: relayList,
            tls: Boolean(this._options.tls),
            backlog: this.backlog,
          },
          callbacks
        )
        .then((ready) => {
          if (this.state === "closed" || this.state === "closing") {
            throw this.openError || new Error("Listener closed before becoming ready");
          }
          const parsedPublic = splitHostPort(ready.tcpAddr || "");
          let publicAddress = parsedPublic ? parsedPublic.host : "";
          let publicPort = parsedPublic ? parsedPublic.port : 0;
          if (!publicAddress && ready.publicURL) {
            try {
              const u = new URL(ready.publicURL);
              publicAddress = u.hostname;
              publicPort = Number(u.port) || (u.protocol === "https:" ? 443 : 80);
            } catch {
              // Ignore malformed URL.
            }
          }
          if (this.localPort === 0) {
            this.localPort = this._core._allocateEphemeralPort(this, publicPort);
            for (const queued of this.acceptQueue) {
              queued.localPort = this.localPort;
            }
          }
          this.endpoints = Object.freeze({
            tcpAddr: ready.tcpAddr || "",
            publicAddress,
            publicPort,
            publicURL: ready.publicURL || "",
            aliasURL: ready.aliasURL || "",
            relayURL: ready.relayURL || relayList[0] || "",
          });
          this.state = "listening";
          this._core._emitListenerReady(this);
          this._notify();
          return this.endpoints;
        })
        .catch((err) => {
          const error = err instanceof Error ? err : new Error(String(err));
          this.openError = error;
          this.state = "closed";
          this._core._releasePort(this);
          this._core._unregisterListener(this);
          this._notify();
          throw error;
        });

      return this._openPromise;
    }

    accept() {
      if (this.acceptQueue.length === 0) return null;
      const stream = this.acceptQueue.shift();
      this._bridge.acceptAck(this.id);
      this._notify();
      return stream;
    }

    snapshot() {
      return {
        id: this.id,
        state: this.state,
        localAddress: this.localAddress,
        localPort: this.localPort,
        family: this.family,
        ...(this.endpoints || {}),
      };
    }

    stopAccepting() {
      if (this.state === "closed" || this.state === "closing") return;
      this.state = "closing";
      this._core._releasePort(this);
      this._core._unregisterListener(this);
      while (this.acceptQueue.length > 0) {
        const pending = this.acceptQueue.shift();
        pending.close();
      }
      this._notify();
    }

    close() {
      if (this._closePromise) return this._closePromise;
      this.stopAccepting();
      this.state = "closed";
      const flushing = [];
      for (const stream of [...this._streams.values()]) {
        if (stream._gracefulClosePromise) {
          flushing.push(stream._gracefulClosePromise.catch(() => {}));
        } else if (stream._closeWritePromise) {
          flushing.push(stream._closeWritePromise.catch(() => {}).finally(() => stream.close()));
        } else {
          stream.close();
        }
      }
      this._notify();
      this._closePromise = Promise.all(flushing)
        .then(() => {
          for (const stream of [...this._streams.values()]) {
            stream.close();
          }
          this._streams.clear();
          return this._bridge.closeListener(this.id);
        })
        .then(() => undefined);
      return this._closePromise;
    }
  }

  class PortalSocketCore {
    constructor(bridge) {
      this._bridge = bridge;
      this._defaults = {
        relayURL: "",
        relays: [],
        name: "",
        tls: false,
      };
      this._listenerSeq = 0;
      this._boundPorts = new Map();
      this._ephemeralCursor = 49152;
      this._activeListeners = new Map();
      this._listenerHooks = new Set();
    }

    _nextListenerId() {
      this._listenerSeq += 1;
      return this._listenerSeq;
    }

    configure(options = {}) {
      if (!options || typeof options !== "object") {
        throw new TypeError("Portal configuration must be an object");
      }
      if (options.relayURL !== undefined) this._defaults.relayURL = String(options.relayURL || "").trim();
      if (options.relays !== undefined) {
        if (!Array.isArray(options.relays)) throw new TypeError("relays must be an array of URLs");
        this._defaults.relays = options.relays.map((r) => String(r).trim()).filter(Boolean);
      }
      if (options.name !== undefined) this._defaults.name = String(options.name || "").trim();
      if (options.tls !== undefined) this._defaults.tls = Boolean(options.tls);
      return { ...this._defaults, relays: [...this._defaults.relays] };
    }

    resolveOptions(overrides = {}, scopedDefaults = {}) {
      return {
        relayURL: overrides.relayURL ?? scopedDefaults.relayURL ?? this._defaults.relayURL,
        relays: overrides.relays ?? scopedDefaults.relays ?? this._defaults.relays,
        name: overrides.name ?? scopedDefaults.name ?? this._defaults.name,
        tls: overrides.tls ?? scopedDefaults.tls ?? this._defaults.tls,
      };
    }

    _portKey(family, port) {
      return `${family}:${port}`;
    }

    reservePort(owner, family, port) {
      if (port === 0) return;
      const key = this._portKey(family, port);
      const existing = this._boundPorts.get(key);
      if (existing && existing !== owner) {
        const err = new Error(`Address already in use: ${family} port ${port}`);
        err.code = "EADDRINUSE";
        throw err;
      }
      this._boundPorts.set(key, owner);
    }

    _allocateEphemeralPort(owner, preferredPort) {
      if (preferredPort > 0 && preferredPort <= 65535) {
        const prefKey = this._portKey(owner.family, preferredPort);
        if (!this._boundPorts.has(prefKey)) {
          this._boundPorts.set(prefKey, owner);
          return preferredPort;
        }
      }
      for (let i = 0; i < 16384; i += 1) {
        const candidate = 49152 + ((this._ephemeralCursor - 49152 + i) % 16384);
        const key = this._portKey(owner.family, candidate);
        if (!this._boundPorts.has(key)) {
          this._ephemeralCursor = candidate + 1;
          this._boundPorts.set(key, owner);
          return candidate;
        }
      }
      return preferredPort || 49152;
    }

    _releasePort(owner) {
      for (const [key, holder] of this._boundPorts.entries()) {
        if (holder === owner) this._boundPorts.delete(key);
      }
    }

    _registerListener(listener) {
      this._activeListeners.set(listener.id, listener);
    }

    _unregisterListener(listener) {
      this._activeListeners.delete(listener.id);
    }

    _emitListenerReady(listener) {
      const snap = listener.snapshot();
      for (const fn of [...this._listenerHooks]) {
        try {
          fn(snap);
        } catch {
          // Ignore observer errors.
        }
      }
    }

    onListener(callback) {
      if (typeof callback !== "function") {
        throw new TypeError("onListener requires a function");
      }
      this._listenerHooks.add(callback);
      return () => this._listenerHooks.delete(callback);
    }

    listeners() {
      const out = [];
      for (const listener of this._activeListeners.values()) {
        if (listener.state === "listening") out.push(listener.snapshot());
      }
      return out;
    }

    createListener(params, scopedDefaults = {}) {
      const addr = params.localAddress ?? "0.0.0.0";
      const familyNum = isIP(addr);
      if (familyNum === 0) {
        throw new TypeError(`Invalid IP address: ${addr}`);
      }
      const family = familyNum === 6 ? "IPv6" : "IPv4";
      const port = params.localPort === undefined ? 0 : Number(params.localPort);
      if (!Number.isInteger(port) || port < 0 || port > 65535) {
        throw new TypeError(`Invalid port: ${params.localPort}`);
      }
      const backlog = params.backlog === undefined ? 128 : Number(params.backlog);
      if (!Number.isInteger(backlog) || backlog < 1) {
        throw new TypeError(`Invalid backlog: ${params.backlog}`);
      }
      const resolved = this.resolveOptions(params, scopedDefaults);
      const listener = new PortalListener(this, {
        localAddress: addr.trim(),
        localPort: port,
        family,
        backlog: Math.min(backlog, 1024),
        ...resolved,
      });
      try {
        this.reservePort(listener, family, port);
      } catch (err) {
        this._unregisterListener(listener);
        throw err;
      }
      return listener;
    }
  }

  // ---------------------------------------------------------------------------
  // 1. IWA Direct Sockets Compatibility (TCPServerSocket, TCPSocket, UDPSocket)
  // ---------------------------------------------------------------------------
  function createDirectSockets(core, scopedDefaults = {}) {
    class TCPSocket {
      constructor(remoteAddress, remotePort, options = {}) {
        if (remoteAddress === PRIVATE_STREAM_TOKEN) {
          const stream = remotePort;
          this._stream = stream;
          let resolveClosed;
          let rejectClosed;
          this.closed = new Promise((res, rej) => {
            resolveClosed = res;
            rejectClosed = rej;
          });
          this.closed.catch(() => {});

          let readableCancelled = false;
          const readable = new ReadableStream({
            start: (controller) => {
              const pump = () => {
                if (readableCancelled) return;
                while (stream.bufferedBytes > 0) {
                  const chunk = stream.readChunk();
                  if (chunk) controller.enqueue(chunk);
                }
                if (stream.error) {
                  try {
                    controller.error(stream.error);
                  } catch {
                    // Already closed/errored.
                  }
                } else if (stream.eof || stream.closed) {
                  try {
                    controller.close();
                  } catch {
                    // Already closed.
                  }
                }
              };
              this._unsubRead = stream.subscribe(pump);
              pump();
            },
            cancel: () => {
              readableCancelled = true;
              if (this._unsubRead) this._unsubRead();
              stream.shutdownRead();
            },
          });

          const writable = new WritableStream({
            write: (chunk) => stream.write(toUint8Array(chunk)),
            close: () => stream.closeWrite(),
            abort: (reason) => stream.close(reason),
          });

          this._unsubClose = stream.subscribe(() => {
            if (!stream.closed) return;
            if (this._unsubClose) {
              const unsub = this._unsubClose;
              this._unsubClose = null;
              unsub();
            }
            if (stream.error) {
              rejectClosed(stream.error);
            } else {
              resolveClosed(undefined);
            }
          });

          this.opened = Promise.resolve({
            readable,
            writable,
            remoteAddress: stream.remoteAddress,
            remotePort: stream.remotePort,
            localAddress: stream.localAddress,
            localPort: stream.localPort,
          });
          return;
        }

        if (typeof remoteAddress !== "string" || remoteAddress.trim() === "") {
          throw new TypeError("TCPSocket requires a non-empty remoteAddress");
        }
        const portNum = Number(remotePort);
        if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
          throw new TypeError("TCPSocket requires a valid remotePort (1..65535)");
        }
        if (options !== undefined && (options === null || typeof options !== "object")) {
          throw new TypeError("TCPSocket options must be an object");
        }
        const err = createNotSupportedError(
          "Outbound TCPSocket connections are not supported by the Portal reverse tunnel connector"
        );
        this.opened = Promise.reject(err);
        this.closed = Promise.reject(err);
        this.opened.catch(() => {});
        this.closed.catch(() => {});
      }

      async close() {
        if (this._stream) {
          this._stream.close();
          await this.closed.catch(() => {});
        }
      }
    }

    class TCPServerSocket {
      constructor(localAddress, options = {}) {
        if (typeof localAddress !== "string" || localAddress.trim() === "") {
          throw new TypeError("TCPServerSocket requires a localAddress string");
        }
        const addr = localAddress.trim();
        if (isIP(addr) === 0) {
          throw new TypeError(`TCPServerSocket requires a valid IP literal, got "${localAddress}"`);
        }
        if (options !== undefined && (options === null || typeof options !== "object")) {
          throw new TypeError("TCPServerSocket options must be an object");
        }
        if (options.ipv6Only === true && addr !== "::") {
          throw new TypeError("ipv6Only can only be set when localAddress is \"::\"");
        }
        if (options.localPort !== undefined) {
          const p = Number(options.localPort);
          if (!Number.isInteger(p) || p < 0 || p > 65535) {
            throw new TypeError("localPort must be an integer between 0 and 65535");
          }
        }
        if (options.backlog !== undefined) {
          const b = Number(options.backlog);
          if (!Number.isInteger(b) || b < 1) {
            throw new TypeError("backlog must be a positive integer");
          }
        }

        let listener;
        try {
          listener = core.createListener(
            {
              localAddress: addr,
              localPort: options.localPort,
              backlog: options.backlog,
              relayURL: options.relayURL,
              relays: options.relays,
              name: options.name,
              tls: options.tls,
            },
            scopedDefaults
          );
        } catch (err) {
          if (err && err.code === "EADDRINUSE") {
            this.opened = Promise.reject(err);
            this.closed = Promise.reject(err);
            this.opened.catch(() => {});
            this.closed.catch(() => {});
            return;
          }
          throw err;
        }

        this._listener = listener;
        this._closedByUser = false;
        let resolveClosed;
        let rejectClosed;
        this.closed = new Promise((res, rej) => {
          resolveClosed = res;
          rejectClosed = rej;
        });
        this.closed.catch(() => {});

        this.opened = listener.open().then(
          (endpoints) => {
            let unsub = null;
            const readable = new ReadableStream({
              start: (controller) => {
                const pump = () => {
                  while (
                    (controller.desiredSize === null || controller.desiredSize > 0) &&
                    listener.acceptQueue.length > 0
                  ) {
                    const stream = listener.accept();
                    if (stream) {
                      controller.enqueue(new TCPSocket(PRIVATE_STREAM_TOKEN, stream));
                    }
                  }
                  if (listener.state === "closed" && listener.acceptQueue.length === 0) {
                    if (unsub) {
                      unsub();
                      unsub = null;
                    }
                    try {
                      controller.close();
                    } catch {
                      // Already closed.
                    }
                  }
                };
                unsub = listener.subscribe(pump);
                this._pumpReadable = pump;
                pump();
              },
              pull: () => {
                if (this._pumpReadable) this._pumpReadable();
              },
              cancel: () => {
                if (unsub) {
                  unsub();
                  unsub = null;
                }
                return this.close();
              },
            });

            const closeUnsub = listener.subscribe(() => {
              if (listener.state === "closed") {
                closeUnsub();
                resolveClosed(undefined);
              }
            });
            if (listener.state === "closed") {
              closeUnsub();
              resolveClosed(undefined);
            }

            return {
              readable,
              localAddress: listener.localAddress,
              localPort: listener.localPort,
              publicAddress: endpoints.publicAddress,
              publicPort: endpoints.publicPort,
              publicURL: endpoints.publicURL,
              aliasURL: endpoints.aliasURL,
              tcpAddr: endpoints.tcpAddr,
            };
          },
          (err) => {
            if (this._closedByUser) {
              resolveClosed(undefined);
            } else {
              rejectClosed(err);
            }
            throw err;
          }
        );
        this.opened.catch(() => {});
      }

      async close() {
        if (!this._listener) return;
        this._closedByUser = true;
        await this._listener.close();
        await this.closed.catch(() => {});
      }
    }

    class UDPSocket {
      constructor(options = {}) {
        if (!options || typeof options !== "object") {
          throw new TypeError("UDPSocket options must be an object");
        }
        const hasRemote = options.remoteAddress !== undefined || options.remotePort !== undefined;
        const hasLocal = options.localAddress !== undefined || options.localPort !== undefined;
        if (!hasRemote && !hasLocal) {
          throw new TypeError("UDPSocket requires remoteAddress/remotePort or localAddress");
        }
        if (hasRemote) {
          if (typeof options.remoteAddress !== "string" || options.remoteAddress.trim() === "") {
            throw new TypeError("UDPSocket remoteAddress must be a non-empty string");
          }
          const p = Number(options.remotePort);
          if (!Number.isInteger(p) || p < 1 || p > 65535) {
            throw new TypeError("UDPSocket remotePort must be between 1 and 65535");
          }
        }
        if (options.localAddress !== undefined && isIP(String(options.localAddress)) === 0) {
          throw new TypeError("UDPSocket localAddress must be a valid IP literal");
        }
        const err = createNotSupportedError(
          "UDPSocket is not supported in the browser WASM connector because Portal UDP transport requires native QUIC datagrams"
        );
        this.opened = Promise.reject(err);
        this.closed = Promise.reject(err);
        this.opened.catch(() => {});
        this.closed.catch(() => {});
      }

      async close() {}
    }

    return { TCPSocket, TCPServerSocket, UDPSocket };
  }

  // ---------------------------------------------------------------------------
  // 2. Node.js `net` Compatibility (Server, Socket, createServer, isIP, ...)
  // ---------------------------------------------------------------------------
  function createNodeNet(core, scopedDefaults = {}) {
    class Socket extends EventEmitter {
      constructor(options = {}) {
        super();
        const stream = options && options[PRIVATE_STREAM_TOKEN] ? options[PRIVATE_STREAM_TOKEN] : null;
        this.allowHalfOpen = Boolean(options && options.allowHalfOpen);
        this.connecting = false;
        this.pending = !stream;
        this.destroyed = false;
        this.readable = Boolean(stream);
        this.writable = Boolean(stream);
        this.bytesRead = 0;
        this.bytesWritten = 0;

        this._stream = stream;
        this._flowing = options && options.pauseOnConnect ? false : null;
        this._readableNotified = false;
        this._eofReadableNotified = false;
        this._encoding = null;
        this._decoder = null;
        this._b64Remainder = null;
        this._needDrain = false;
        this._endedRead = false;
        this._endedWrite = false;
        this._finishedWrite = false;
        this._closeEmitted = false;
        this._hadError = false;
        this._timeoutMs = 0;
        this._timeoutTimer = null;

        if (stream) {
          this.localAddress = stream.localAddress;
          this.localPort = stream.localPort;
          this.localFamily = stream.family;
          this.remoteAddress = stream.remoteAddress;
          this.remotePort = stream.remotePort;
          this.remoteFamily = stream.family;
          this._bindStream(stream);
        }
      }

      get readyState() {
        if (this.connecting) return "opening";
        if (this.readable && this.writable) return "open";
        if (this.readable && !this.writable) return "readOnly";
        if (!this.readable && this.writable) return "writeOnly";
        return "closed";
      }

      get readableFlowing() {
        return this._flowing;
      }

      get readableEnded() {
        return this._endedRead;
      }

      get readableLength() {
        return this._stream ? this._stream.bufferedBytes : 0;
      }

      get writableEnded() {
        return this._endedWrite;
      }

      get writableFinished() {
        return this._finishedWrite;
      }

      get writableLength() {
        return this._stream ? this._stream.pendingWriteBytes : 0;
      }

      get errored() {
        return this._stream ? this._stream.error : null;
      }

      on(event, listener) {
        super.on(event, listener);
        if (event === "data" && this._flowing === null) {
          this._flowing = true;
          queueMicrotask(() => this._pump());
        } else if (event === "readable" && !this.destroyed) {
          if (this._flowing === true) this._flowing = false;
          queueMicrotask(() => this._pump());
        }
        return this;
      }

      _bindStream(stream) {
        this._unsub = stream.subscribe(() => this._pump());
      }

      _startAcceptedFlow() {
        this._pump();
      }

      _resetTimeout() {
        if (this._timeoutTimer) {
          clearTimeout(this._timeoutTimer);
          this._timeoutTimer = null;
        }
        if (this._timeoutMs > 0 && !this.destroyed) {
          this._timeoutTimer = setTimeout(() => {
            this._timeoutTimer = null;
            if (!this.destroyed) this.emit("timeout");
          }, this._timeoutMs);
        }
      }

      _decodeChunk(chunk, flush = false) {
        if (!this._encoding) return chunk;
        if (this._encoding === "utf8") {
          if (!this._decoder) this._decoder = new TextDecoder("utf-8");
          return this._decoder.decode(chunk, { stream: !flush });
        }
        if (this._encoding === "hex") {
          let hex = "";
          for (let i = 0; i < chunk.byteLength; i += 1) {
            hex += chunk[i].toString(16).padStart(2, "0");
          }
          return hex;
        }
        if (this._encoding === "base64") {
          let src = chunk;
          if (this._b64Remainder && this._b64Remainder.byteLength > 0) {
            const merged = new Uint8Array(this._b64Remainder.byteLength + chunk.byteLength);
            merged.set(this._b64Remainder, 0);
            merged.set(chunk, this._b64Remainder.byteLength);
            src = merged;
            this._b64Remainder = null;
          }
          if (src.byteLength === 0) return "";
          if (!flush) {
            const rem = src.byteLength % 3;
            if (rem !== 0) {
              this._b64Remainder = src.slice(src.byteLength - rem);
              src = src.subarray(0, src.byteLength - rem);
            }
          }
          if (src.byteLength === 0) return "";
          let bin = "";
          for (let i = 0; i < src.byteLength; i += 1) bin += String.fromCharCode(src[i]);
          return btoa(bin);
        }
        let str = "";
        const mask = this._encoding === "ascii" ? 0x7f : 0xff;
        for (let i = 0; i < chunk.byteLength; i += 1) {
          str += String.fromCharCode(chunk[i] & mask);
        }
        return str;
      }

      _completeEOF() {
        if (this._endedRead || this.destroyed) return;
        this._endedRead = true;
        this.readable = false;
        if (this._encoding === "utf8" && this._decoder) {
          const tail = this._decoder.decode(new Uint8Array(0), { stream: false });
          if (tail.length > 0) this.emit("data", tail);
        } else if (this._encoding === "base64" && this._b64Remainder && this._b64Remainder.byteLength > 0) {
          const tail = this._decodeChunk(new Uint8Array(0), true);
          if (tail.length > 0) this.emit("data", tail);
        }
        this.emit("end");
        if (!this.allowHalfOpen && !this._endedWrite) {
          this.end();
        }
      }

      _pump() {
        const stream = this._stream;
        if (!stream) return;

        if (this._needDrain && stream.pendingWriteBytes === 0 && this.writable && !this.destroyed) {
          this._needDrain = false;
          this.emit("drain");
        }

        if (this._flowing === true && !this.destroyed) {
          while (this._flowing === true && stream.bufferedBytes > 0 && !this.destroyed) {
            const chunk = stream.readChunk();
            if (!chunk) break;
            this._readableNotified = false;
            this.bytesRead += chunk.byteLength;
            this._resetTimeout();
            const payload = this._decodeChunk(chunk, false);
            if (typeof payload !== "string" || payload.length > 0) {
              this.emit("data", payload);
            }
          }
        } else if (!this.destroyed && stream.bufferedBytes > 0 && this.listenerCount("readable") > 0 && !this._readableNotified) {
          this._readableNotified = true;
          this.emit("readable");
        }

        if (!this._endedRead && stream.eof && stream.bufferedBytes === 0 && !this.destroyed) {
          if (this._flowing === true) {
            this._completeEOF();
          } else if (this.listenerCount("readable") > 0 && !this._eofReadableNotified) {
            this._eofReadableNotified = true;
            this.emit("readable");
          }
        }

        if (stream.error && !this._hadError) {
          this._hadError = true;
          this.emit("error", stream.error);
        }

        if (stream.closed && !this._closeEmitted) {
          this._emitClose();
        }
      }

      _emitClose() {
        if (this._closeEmitted) return;
        this._closeEmitted = true;
        this.destroyed = true;
        this.readable = false;
        this.writable = false;
        if (this._timeoutTimer) {
          clearTimeout(this._timeoutTimer);
          this._timeoutTimer = null;
        }
        if (this._unsub) {
          const u = this._unsub;
          this._unsub = null;
          u();
        }
        this.emit("close", this._hadError);
      }

      setEncoding(encoding) {
        this._b64Remainder = null;
        if (!encoding) {
          this._encoding = null;
          this._decoder = null;
          return this;
        }
        const norm = String(encoding).toLowerCase();
        if (norm === "utf8" || norm === "utf-8") {
          this._encoding = "utf8";
          this._decoder = new TextDecoder("utf-8");
        } else if (norm === "hex" || norm === "base64" || norm === "ascii") {
          this._encoding = norm;
          this._decoder = null;
        } else if (norm === "latin1" || norm === "binary") {
          this._encoding = "latin1";
          this._decoder = null;
        } else {
          throw new TypeError(`Unknown encoding: ${encoding}`);
        }
        return this;
      }

      read(size) {
        const stream = this._stream;
        if (!stream || this.destroyed) return null;
        if (size === 0) return this._encoding ? "" : new Uint8Array(0);
        this._readableNotified = false;
        while (stream.bufferedBytes > 0) {
          const chunk =
            size === undefined || size === null ? stream.readChunk() : stream.readUpTo(size);
          if (!chunk || chunk.byteLength === 0) break;
          this.bytesRead += chunk.byteLength;
          this._resetTimeout();
          const out = this._decodeChunk(chunk, false);
          if (typeof out === "string" && out.length === 0) {
            continue;
          }
          if (stream.bufferedBytes === 0 && stream.eof) {
            queueMicrotask(() => this._completeEOF());
          }
          return out;
        }
        if (stream.eof && !this._endedRead) {
          if (this._encoding === "utf8" && this._decoder) {
            const tail = this._decoder.decode(new Uint8Array(0), { stream: false });
            if (tail.length > 0) {
              queueMicrotask(() => this._completeEOF());
              return tail;
            }
          } else if (this._encoding === "base64" && this._b64Remainder && this._b64Remainder.byteLength > 0) {
            const tail = this._decodeChunk(new Uint8Array(0), true);
            if (tail.length > 0) {
              queueMicrotask(() => this._completeEOF());
              return tail;
            }
          }
          queueMicrotask(() => this._completeEOF());
        }
        return null;
      }

      pipe(destination, options = {}) {
        const endDest = options === undefined || options.end !== false;
        const onData = (chunk) => {
          if (destination.write(chunk) === false && typeof destination.once === "function") {
            this.pause();
            destination.once("drain", () => this.resume());
          }
        };
        const onEnd = () => {
          if (endDest && typeof destination.end === "function") {
            destination.end();
          }
        };
        this.on("data", onData);
        this.once("end", onEnd);
        return destination;
      }

      pause() {
        this._flowing = false;
        return this;
      }

      resume() {
        if (this._flowing !== true) {
          this._flowing = true;
          queueMicrotask(() => this._pump());
        }
        return this;
      }

      write(chunk, encoding, callback) {
        let enc = encoding;
        let cb = callback;
        if (typeof enc === "function") {
          cb = enc;
          enc = undefined;
        }
        if (this.destroyed || !this.writable || !this._stream) {
          const err = new Error("Cannot write after end or destroy");
          err.code = "ERR_STREAM_WRITE_AFTER_END";
          queueMicrotask(() => {
            if (cb) cb(err);
            else this.emit("error", err);
          });
          return false;
        }
        const bytes = toUint8Array(chunk, enc);
        this.bytesWritten += bytes.byteLength;
        this._resetTimeout();
        const belowMark = this._stream.pendingWriteBytes + bytes.byteLength < this._stream.highWaterMark;
        if (!belowMark) this._needDrain = true;

        this._stream.write(bytes).then(
          () => {
            if (cb) cb(null);
          },
          (err) => {
            this._hadError = true;
            if (cb) cb(err);
            else this.emit("error", err);
          }
        );
        return belowMark;
      }

      end(chunk, encoding, callback) {
        let data = chunk;
        let enc = encoding;
        let cb = callback;
        if (typeof data === "function") {
          cb = data;
          data = undefined;
          enc = undefined;
        } else if (typeof enc === "function") {
          cb = enc;
          enc = undefined;
        }

        if (this._endedWrite) {
          if (cb) queueMicrotask(cb);
          return this;
        }
        if (data !== undefined && data !== null) {
          this.write(data, enc);
        }
        this._endedWrite = true;
        this.writable = false;
        if (this._stream) {
          this._stream.closeWrite().then(
            () => {
              this._finishedWrite = true;
              this.emit("finish");
              if (cb) cb();
            },
            (err) => {
              if (cb) cb(err);
            }
          );
        } else if (cb) {
          queueMicrotask(cb);
        }
        return this;
      }

      destroy(error) {
        if (this.destroyed) return this;
        this.destroyed = true;
        this.readable = false;
        this.writable = false;
        if (error) {
          this._hadError = true;
        }
        if (this._stream) {
          this._stream.close(error);
        }
        queueMicrotask(() => {
          if (error) this.emit("error", error);
          this._emitClose();
        });
        return this;
      }

      destroySoon() {
        if (this.writable) {
          this.end(() => this.destroy());
        } else {
          this.destroy();
        }
      }

      setTimeout(msecs, callback) {
        const ms = Number(msecs) || 0;
        this._timeoutMs = ms;
        if (typeof callback === "function") {
          this.once("timeout", callback);
        }
        this._resetTimeout();
        return this;
      }

      setNoDelay() {
        return this;
      }

      setKeepAlive() {
        return this;
      }

      ref() {
        return this;
      }

      unref() {
        return this;
      }

      address() {
        if (this.destroyed || !this._stream) return {};
        return {
          address: this.localAddress,
          family: this.localFamily,
          port: this.localPort,
        };
      }

      connect(...args) {
        const cb = typeof args[args.length - 1] === "function" ? args[args.length - 1] : null;
        if (cb) this.once("connect", cb);
        this.connecting = true;
        queueMicrotask(() => {
          this.connecting = false;
          const err = new Error(
            "Outbound net.Socket.connect is not supported by the Portal reverse tunnel connector"
          );
          err.code = "ENOTSUP";
          this.destroy(err);
        });
        return this;
      }

      [Symbol.asyncIterator]() {
        const queue = [];
        let done = false;
        let failure = null;
        let waiter = null;

        const wake = () => {
          if (!waiter) return;
          const resolve = waiter.resolve;
          const reject = waiter.reject;
          waiter = null;
          if (queue.length > 0) {
            resolve({ value: queue.shift(), done: false });
          } else if (failure) {
            reject(failure);
          } else if (done) {
            resolve({ value: undefined, done: true });
          }
        };

        const onData = (chunk) => {
          queue.push(chunk);
          wake();
        };
        const onEnd = () => {
          done = true;
          cleanup();
          wake();
        };
        const onClose = () => {
          done = true;
          cleanup();
          wake();
        };
        const onError = (err) => {
          failure = err;
          cleanup();
          wake();
        };
        const cleanup = () => {
          this.off("data", onData);
          this.off("end", onEnd);
          this.off("close", onClose);
          this.off("error", onError);
        };

        this.on("data", onData);
        this.on("end", onEnd);
        this.on("close", onClose);
        this.on("error", onError);
        this.resume();

        return {
          next: () => {
            if (queue.length > 0) return Promise.resolve({ value: queue.shift(), done: false });
            if (failure) return Promise.reject(failure);
            if (done || (this._endedRead && !this.readable)) {
              cleanup();
              return Promise.resolve({ value: undefined, done: true });
            }
            return new Promise((resolve, reject) => {
              waiter = { resolve, reject };
            });
          },
          return: () => {
            done = true;
            cleanup();
            this.destroy();
            return Promise.resolve({ value: undefined, done: true });
          },
          [Symbol.asyncIterator]() {
            return this;
          },
        };
      }
    }

    class Server extends EventEmitter {
      constructor(options, connectionListener) {
        super();
        let opts = options;
        let listener = connectionListener;
        if (typeof opts === "function") {
          listener = opts;
          opts = {};
        }
        opts = opts || {};
        this._allowHalfOpen = Boolean(opts.allowHalfOpen);
        this._pauseOnConnect = Boolean(opts.pauseOnConnect);
        this._portalDefaults = {
          relayURL: opts.relayURL,
          relays: opts.relays,
          name: opts.name,
          tls: opts.tls,
        };
        this.listening = false;
        this.endpoints = null;
        this._opening = false;
        this._closing = false;
        this._listener = null;
        this._connections = new Set();
        this._abortHandler = null;
        this._signal = null;

        if (typeof listener === "function") {
          this.on("connection", listener);
        }
      }

      listen(...args) {
        if (this.listening || this._opening || this._closing) {
          const err = new Error("Server is already listening");
          err.code = "ERR_SERVER_ALREADY_LISTEN";
          throw err;
        }

        let port = 0;
        let host = "0.0.0.0";
        let backlog = 128;
        let signal = null;
        let cb = null;
        let extraPortal = {};

        let list = [...args];
        if (typeof list[list.length - 1] === "function") {
          cb = list.pop();
        }
        if (list.length > 0 && list[0] && typeof list[0] === "object") {
          const o = list[0];
          if (o.port !== undefined) port = Number(o.port);
          if (o.host !== undefined) host = String(o.host);
          else if (o.ipv6Only) host = "::";
          if (o.backlog !== undefined) backlog = Number(o.backlog);
          if (o.signal) signal = o.signal;
          extraPortal = {
            relayURL: o.relayURL,
            relays: o.relays,
            name: o.name,
            tls: o.tls,
          };
        } else {
          if (list[0] !== undefined) port = Number(list[0]);
          if (typeof list[1] === "string") {
            host = list[1];
            if (typeof list[2] === "number") backlog = list[2];
          } else if (typeof list[1] === "number") {
            backlog = list[1];
          }
        }

        if (host === "localhost") host = "127.0.0.1";
        if (cb) this.once("listening", cb);

        if (signal) {
          if (signal.aborted) {
            queueMicrotask(() => this.close());
            return this;
          }
          this._signal = signal;
          this._abortHandler = () => this.close();
          signal.addEventListener("abort", this._abortHandler, { once: true });
        }

        let portalListener;
        try {
          portalListener = core.createListener(
            {
              localAddress: host,
              localPort: port,
              backlog,
              relayURL: extraPortal.relayURL ?? this._portalDefaults.relayURL,
              relays: extraPortal.relays ?? this._portalDefaults.relays,
              name: extraPortal.name ?? this._portalDefaults.name,
              tls: extraPortal.tls ?? this._portalDefaults.tls,
            },
            scopedDefaults
          );
        } catch (err) {
          queueMicrotask(() => this.emit("error", err));
          return this;
        }

        this._listener = portalListener;
        this._opening = true;

        const drainAccepted = () => {
          while (this.listening && portalListener.acceptQueue.length > 0) {
            const stream = portalListener.accept();
            if (!stream) break;
            const socket = new Socket({
              [PRIVATE_STREAM_TOKEN]: stream,
              allowHalfOpen: this._allowHalfOpen,
              pauseOnConnect: this._pauseOnConnect,
            });
            this._connections.add(socket);
            socket.once("close", () => {
              this._connections.delete(socket);
              if (this._closing && this._connections.size === 0) {
                this._finalizeClose();
              }
            });
            this.emit("connection", socket);
            queueMicrotask(() => socket._startAcceptedFlow());
          }
        };

        this._unsubListener = portalListener.subscribe(drainAccepted);
        portalListener.open().then(
          (endpoints) => {
            if (this._listener !== portalListener) return;
            this._opening = false;
            if (portalListener.state === "closed") return;
            this.listening = true;
            this.endpoints = endpoints;
            this.emit("listening");
            drainAccepted();
          },
          (err) => {
            if (this._listener !== portalListener) return;
            this._opening = false;
            this.listening = false;
            if (this._unsubListener) {
              this._unsubListener();
              this._unsubListener = null;
            }
            this._listener = null;
            this.emit("error", err);
          }
        );
        return this;
      }

      address() {
        if (!this.listening || !this._listener) return null;
        return {
          address: this._listener.localAddress,
          family: this._listener.family,
          port: this._listener.localPort,
        };
      }

      getConnections(callback) {
        if (typeof callback === "function") {
          queueMicrotask(() => callback(null, this._connections.size));
        }
        return this;
      }

      _finalizeClose() {
        const listener = this._listener;
        this._listener = null;
        Promise.resolve(listener ? listener.close() : undefined).finally(() => {
          this._closing = false;
          this.emit("close");
        });
      }

      close(callback) {
        if (this._closing) {
          if (typeof callback === "function") {
            this.once("close", () => callback());
          }
          return this;
        }
        if (typeof callback === "function") {
          if (!this.listening && !this._opening) {
            const err = new Error("Server is not running");
            err.code = "ERR_SERVER_NOT_RUNNING";
            queueMicrotask(() => callback(err));
            return this;
          }
          this.once("close", () => callback());
        }
        if (!this.listening && !this._opening && !this._listener) {
          return this;
        }
        if (this._signal && this._abortHandler) {
          this._signal.removeEventListener("abort", this._abortHandler);
          this._signal = null;
          this._abortHandler = null;
        }
        if (this._unsubListener) {
          this._unsubListener();
          this._unsubListener = null;
        }
        this._opening = false;
        this.listening = false;
        this._closing = true;
        if (this._listener) {
          this._listener.stopAccepting();
        }
        if (this._connections.size === 0) {
          this._finalizeClose();
        }
        return this;
      }

      ref() {
        return this;
      }

      unref() {
        return this;
      }
    }

    function createServer(options, connectionListener) {
      return new Server(options, connectionListener);
    }

    function connect(...args) {
      const sock = new Socket();
      return sock.connect(...args);
    }

    return {
      Server,
      Socket,
      Stream: Socket,
      createServer,
      connect,
      createConnection: connect,
      isIP,
      isIPv4,
      isIPv6,
    };
  }

  // ---------------------------------------------------------------------------
  // 3. WASI Sockets Compatibility (`wasi:sockets@0.2.0`, `wasi:io@0.2.0`, and
  //    `wasi_snapshot_preview1` pre-opened listening socket FDs)
  // ---------------------------------------------------------------------------
  class ComponentError extends Error {
    constructor(payload, message) {
      super(message || (typeof payload === "string" ? payload : payload?.tag || "WASI component error"));
      this.name = "ComponentError";
      this.payload = payload;
      if (typeof payload === "string") {
        this.code = payload;
      } else if (payload && typeof payload === "object" && "tag" in payload) {
        this.tag = payload.tag;
        this.code = payload.tag;
        if ("val" in payload) this.val = payload.val;
      }
    }
  }

  function createWASISockets(core, scopedDefaults = {}) {
    class WasiIoError {
      constructor(message) {
        this._message = String(message || "stream error");
      }
      toDebugString() {
        return this._message;
      }
      [Symbol.dispose]() {}
    }

    function streamClosedError() {
      return new ComponentError({ tag: "closed" }, "stream closed");
    }

    function streamLastOpFailed(err) {
      const msg = err instanceof Error ? err.message : String(err || "I/O error");
      return new ComponentError({ tag: "last-operation-failed", val: new WasiIoError(msg) }, msg);
    }

    function socketError(code, detail) {
      return new ComponentError(code, detail ? `${code}: ${detail}` : code);
    }

    function mapErrorToWasiCode(err) {
      if (!err) return "unknown";
      if (err.code === "EADDRINUSE") return "address-in-use";
      const msg = String(err.message || err).toLowerCase();
      if (
        msg.includes("disabled") ||
        msg.includes("not supported") ||
        msg.includes("unsupported") ||
        msg.includes("unavailable")
      ) {
        return "not-supported";
      }
      if (
        msg.includes("denied") ||
        msg.includes("forbidden") ||
        msg.includes("unauthorized") ||
        msg.includes("refused by relay")
      ) {
        return "access-denied";
      }
      if (msg.includes("conflict") || msg.includes("already in use")) return "address-in-use";
      if (msg.includes("timeout") || msg.includes("deadline")) return "timeout";
      return "remote-unreachable";
    }

    class WasiPollable {
      constructor(checkReady, subscribe) {
        this._checkReady = checkReady;
        this._subscribe = subscribe;
      }

      ready() {
        return Boolean(this._checkReady());
      }

      block() {
        if (this.ready()) return;
        throw new Error(
          "Synchronous Pollable.block() cannot suspend the single-threaded JS event loop while not ready; check ready()/poll() or await pollable.promise()"
        );
      }

      promise() {
        if (this.ready()) return Promise.resolve();
        if (!this._subscribe) return Promise.resolve();
        return new Promise((resolve) => {
          const unsub = this._subscribe(() => {
            if (this.ready()) {
              unsub();
              resolve();
            }
          });
          if (this.ready()) {
            unsub();
            resolve();
          }
        });
      }

      [Symbol.dispose]() {}
    }

    function poll(list) {
      if (!Array.isArray(list) || list.length === 0) {
        throw new TypeError("wasi:io/poll.poll requires a non-empty list of Pollables");
      }
      const readyIndices = [];
      for (let i = 0; i < list.length; i += 1) {
        if (list[i] && typeof list[i].ready === "function" && list[i].ready()) {
          readyIndices.push(i);
        }
      }
      return new Uint32Array(readyIndices);
    }

    async function pollAsync(list) {
      const immediate = poll(list);
      if (immediate.length > 0) return immediate;
      await Promise.race(
        list.map((p) => (p && typeof p.promise === "function" ? p.promise() : Promise.resolve()))
      );
      return poll(list);
    }

    class WasiInputStream {
      constructor(stream) {
        this._stream = stream;
        this._disposed = false;
      }

      read(len) {
        if (this._disposed) throw streamClosedError();
        const max = Number(len);
        if (!Number.isFinite(max) || max < 0) throw streamLastOpFailed(new Error("invalid read length"));
        if (max === 0) {
          if (this._stream.error) throw streamLastOpFailed(this._stream.error);
          if (this._stream.closed || (this._stream.eof && this._stream.bufferedBytes === 0)) {
            throw streamClosedError();
          }
          return new Uint8Array(0);
        }
        if (this._stream.bufferedBytes > 0) {
          return this._stream.readUpTo(max);
        }
        if (this._stream.error) throw streamLastOpFailed(this._stream.error);
        if (this._stream.eof || this._stream.closed || this._stream.readShutDown) {
          throw streamClosedError();
        }
        return new Uint8Array(0);
      }

      blockingRead(len) {
        return this.read(len);
      }

      async asyncRead(len) {
        while (true) {
          const out = this.read(len);
          if (out.byteLength > 0 || Number(len) === 0) return out;
          await this.subscribe().promise();
        }
      }

      skip(len) {
        if (this._disposed) throw streamClosedError();
        const max = Number(len);
        if (this._stream.bufferedBytes > 0) {
          return BigInt(this._stream.skipUpTo(max));
        }
        if (this._stream.error) throw streamLastOpFailed(this._stream.error);
        if (this._stream.eof || this._stream.closed || this._stream.readShutDown) {
          throw streamClosedError();
        }
        return 0n;
      }

      blockingSkip(len) {
        return this.skip(len);
      }

      subscribe() {
        return new WasiPollable(
          () =>
            this._disposed ||
            this._stream.bufferedBytes > 0 ||
            this._stream.eof ||
            this._stream.closed ||
            this._stream.error !== null,
          (fn) => this._stream.subscribe(fn)
        );
      }

      [Symbol.dispose]() {
        this._disposed = true;
      }
    }

    class WasiOutputStream {
      constructor(stream) {
        this._stream = stream;
        this._disposed = false;
        this._lastWriteErr = null;
      }

      checkWrite() {
        if (this._lastWriteErr) {
          const err = this._lastWriteErr;
          this._lastWriteErr = null;
          throw streamLastOpFailed(err);
        }
        if (this._stream.error) throw streamLastOpFailed(this._stream.error);
        if (this._disposed || this._stream.writeEnded || this._stream.closed) {
          throw streamClosedError();
        }
        const avail = Math.max(0, this._stream.highWaterMark - this._stream.pendingWriteBytes);
        return BigInt(avail);
      }

      write(contents) {
        const permit = this.checkWrite();
        const bytes = toUint8Array(contents);
        if (BigInt(bytes.byteLength) > permit && permit === 0n) {
          throw streamLastOpFailed(new Error("write buffer full"));
        }
        this._stream.write(bytes).catch((err) => {
          this._lastWriteErr = err;
        });
      }

      flush() {
        if (this._lastWriteErr) {
          const err = this._lastWriteErr;
          this._lastWriteErr = null;
          throw streamLastOpFailed(err);
        }
        if (this._stream.error) throw streamLastOpFailed(this._stream.error);
        if (this._disposed || this._stream.closed) throw streamClosedError();
      }

      blockingFlush() {
        this.flush();
      }

      blockingWriteAndFlush(contents) {
        this.write(contents);
        this.flush();
      }

      async asyncWriteAndFlush(contents) {
        if (this._disposed) throw streamClosedError();
        await this._stream.write(toUint8Array(contents));
      }

      writeZeroes(len) {
        const count = Number(len);
        if (!Number.isInteger(count) || count < 0) throw socketError("invalid-argument");
        this.write(new Uint8Array(count));
      }

      blockingWriteZeroesAndFlush(len) {
        this.writeZeroes(len);
        this.flush();
      }

      splice(src, len) {
        const permit = this.checkWrite();
        const max = BigInt(len) < permit ? BigInt(len) : permit;
        if (max <= 0n) return 0n;
        const data = src.read(max);
        if (data.byteLength > 0) this.write(data);
        return BigInt(data.byteLength);
      }

      blockingSplice(src, len) {
        return this.splice(src, len);
      }

      subscribe() {
        return new WasiPollable(
          () =>
            this._disposed ||
            this._lastWriteErr !== null ||
            this._stream.error !== null ||
            this._stream.closed ||
            this._stream.writeEnded ||
            this._stream.pendingWriteBytes < this._stream.highWaterMark,
          (fn) => this._stream.subscribe(fn)
        );
      }

      [Symbol.dispose]() {
        this._disposed = true;
      }
    }

    class WasiNetwork {
      [Symbol.dispose]() {}
    }

    const defaultNetwork = new WasiNetwork();
    function instanceNetwork() {
      return defaultNetwork;
    }

    function toWasiSocketAddress(family, addressStr, port) {
      if (family === "ipv6" || family === "IPv6") {
        const segs = parseIPv6(addressStr) || [0, 0, 0, 0, 0, 0, 0, 1];
        return {
          tag: "ipv6",
          val: {
            port: Number(port) || 0,
            flowInfo: 0,
            address: tuple8(segs),
            scopeId: 0,
          },
        };
      }
      const octets = parseIPv4(addressStr) || [127, 0, 0, 1];
      return {
        tag: "ipv4",
        val: {
          port: Number(port) || 0,
          address: [octets[0], octets[1], octets[2], octets[3]],
        },
      };
    }

    function tuple8(segs) {
      return [segs[0], segs[1], segs[2], segs[3], segs[4], segs[5], segs[6], segs[7]];
    }

    function fromWasiSocketAddress(expectedFamily, sockAddr) {
      if (!sockAddr || typeof sockAddr !== "object" || sockAddr.tag !== expectedFamily || !sockAddr.val) {
        throw socketError("invalid-argument", "address family mismatch");
      }
      const port = Number(sockAddr.val.port);
      if (!Number.isInteger(port) || port < 0 || port > 65535) {
        throw socketError("invalid-argument", "invalid port");
      }
      const raw = sockAddr.val.address;
      if (expectedFamily === "ipv4") {
        if (!Array.isArray(raw) || raw.length !== 4) {
          throw socketError("invalid-argument", "invalid ipv4 address tuple");
        }
        for (const b of raw) {
          if (!Number.isInteger(b) || b < 0 || b > 255) {
            throw socketError("invalid-argument", "invalid ipv4 octet");
          }
        }
        return { address: `${raw[0]}.${raw[1]}.${raw[2]}.${raw[3]}`, port };
      }
      if (!Array.isArray(raw) || raw.length !== 8) {
        throw socketError("invalid-argument", "invalid ipv6 address tuple");
      }
      for (const s of raw) {
        if (!Number.isInteger(s) || s < 0 || s > 0xffff) {
          throw socketError("invalid-argument", "invalid ipv6 segment");
        }
      }
      return { address: formatIPv6(raw), port };
    }

    class WasiTcpSocket {
      constructor(addressFamily, connectedStream = null) {
        if (addressFamily !== "ipv4" && addressFamily !== "ipv6") {
          throw socketError("invalid-argument", `unsupported address family: ${addressFamily}`);
        }
        this._family = addressFamily;
        this.family = addressFamily === "ipv6" ? "IPv6" : "IPv4";
        this._coreFamily = this.family;
        this._backlog = 128;
        this._keepAlive = false;
        this._keepAliveIdleTime = 7200_000_000_000n;
        this._keepAliveInterval = 75_000_000_000n;
        this._keepAliveCount = 9;
        this._hopLimit = 64;
        this._recvBufSize = 262144n;
        this._sendBufSize = 65536n;

        if (connectedStream) {
          this._state = "connected";
          this._stream = connectedStream;
          this._localAddress = connectedStream.localAddress;
          this._localPort = connectedStream.localPort;
          this._listener = null;
        } else {
          this._state = "unbound";
          this._stream = null;
          this._localAddress = null;
          this._localPort = 0;
          this._pendingBind = null;
          this._listener = null;
        }
      }

      startBind(network, localAddress) {
        if (this._state !== "unbound") throw socketError("invalid-state");
        if (!(network instanceof WasiNetwork)) throw socketError("invalid-argument", "invalid network handle");
        const parsed = fromWasiSocketAddress(this._family, localAddress);
        try {
          core.reservePort(this, this._coreFamily, parsed.port);
        } catch (err) {
          throw socketError(mapErrorToWasiCode(err), err.message);
        }
        this._pendingBind = parsed;
        this._state = "bind-in-progress";
      }

      finishBind() {
        if (this._state !== "bind-in-progress") throw socketError("invalid-state");
        const bind = this._pendingBind;
        this._pendingBind = null;
        this._localAddress = bind.address;
        this._localPort = bind.port === 0 ? core._allocateEphemeralPort(this, 0) : bind.port;
        this._state = "bound";
      }

      startConnect(network, remoteAddress) {
        if (this._state !== "unbound" && this._state !== "bound") {
          throw socketError("invalid-state");
        }
        if (!(network instanceof WasiNetwork)) throw socketError("invalid-argument");
        fromWasiSocketAddress(this._family, remoteAddress);
        throw socketError("not-supported", "outbound TCP connect is not supported by Portal reverse tunnel");
      }

      finishConnect() {
        throw socketError("invalid-state");
      }

      startListen() {
        if (this._state !== "bound") throw socketError("invalid-state");
        core._releasePort(this);
        let listener;
        try {
          listener = core.createListener(
            {
              localAddress: this._localAddress,
              localPort: this._localPort,
              backlog: this._backlog,
            },
            scopedDefaults
          );
        } catch (err) {
          this._state = "closed";
          throw socketError(mapErrorToWasiCode(err), err.message);
        }
        this._listener = listener;
        this._state = "listen-in-progress";
        listener.open().catch(() => {});
      }

      finishListen() {
        if (this._state !== "listen-in-progress") throw socketError("invalid-state");
        const listener = this._listener;
        if (listener.state === "opening") {
          throw socketError("would-block");
        }
        if (listener.openError || listener.state !== "listening") {
          const err = listener.openError;
          this._listener = null;
          this._state = "closed";
          throw socketError(mapErrorToWasiCode(err), err?.message);
        }
        this._localPort = listener.localPort;
        this.endpoints = listener.endpoints;
        this._state = "listening";
      }

      accept() {
        if (this._state !== "listening" || !this._listener) {
          throw socketError("invalid-state");
        }
        const stream = this._listener.accept();
        if (!stream) {
          if (this._listener.state === "closed") {
            throw socketError("connection-aborted");
          }
          throw socketError("would-block");
        }
        const clientSock = new WasiTcpSocket(this._family, stream);
        const input = new WasiInputStream(stream);
        const output = new WasiOutputStream(stream);
        return [clientSock, input, output];
      }

      localAddress() {
        if (
          this._state !== "bound" &&
          this._state !== "listen-in-progress" &&
          this._state !== "listening" &&
          this._state !== "connected"
        ) {
          throw socketError("invalid-state");
        }
        return toWasiSocketAddress(this._family, this._localAddress, this._localPort);
      }

      remoteAddress() {
        if (this._state !== "connected" || !this._stream) {
          throw socketError("invalid-state");
        }
        return toWasiSocketAddress(this._family, this._stream.remoteAddress, this._stream.remotePort);
      }

      isListening() {
        return this._state === "listening";
      }

      addressFamily() {
        return this._family;
      }

      setListenBacklogSize(value) {
        const n = BigInt(value);
        if (n <= 0n) throw socketError("invalid-argument");
        if (
          this._state === "bind-in-progress" ||
          this._state === "listen-in-progress" ||
          this._state === "connected" ||
          this._state === "closed"
        ) {
          throw socketError("invalid-state");
        }
        this._backlog = Number(n > 1024n ? 1024n : n);
      }

      keepAliveEnabled() {
        if (this._state === "closed") throw socketError("invalid-state");
        return this._keepAlive;
      }

      setKeepAliveEnabled(value) {
        if (this._state === "closed") throw socketError("invalid-state");
        this._keepAlive = Boolean(value);
      }

      keepAliveIdleTime() {
        if (this._state === "closed") throw socketError("invalid-state");
        return this._keepAliveIdleTime;
      }

      setKeepAliveIdleTime(value) {
        if (this._state === "closed") throw socketError("invalid-state");
        const v = BigInt(value);
        if (v < 1n) throw socketError("invalid-argument");
        this._keepAliveIdleTime = v;
      }

      keepAliveInterval() {
        if (this._state === "closed") throw socketError("invalid-state");
        return this._keepAliveInterval;
      }

      setKeepAliveInterval(value) {
        if (this._state === "closed") throw socketError("invalid-state");
        const v = BigInt(value);
        if (v < 1n) throw socketError("invalid-argument");
        this._keepAliveInterval = v;
      }

      keepAliveCount() {
        if (this._state === "closed") throw socketError("invalid-state");
        return this._keepAliveCount;
      }

      setKeepAliveCount(value) {
        if (this._state === "closed") throw socketError("invalid-state");
        const v = Number(value);
        if (!Number.isInteger(v) || v < 1) throw socketError("invalid-argument");
        this._keepAliveCount = v;
      }

      hopLimit() {
        if (this._state === "closed") throw socketError("invalid-state");
        return this._hopLimit;
      }

      setHopLimit(value) {
        if (this._state === "closed") throw socketError("invalid-state");
        const v = Number(value);
        if (!Number.isInteger(v) || v < 1 || v > 255) throw socketError("invalid-argument");
        this._hopLimit = v;
      }

      receiveBufferSize() {
        if (this._state === "closed") throw socketError("invalid-state");
        return this._recvBufSize;
      }

      setReceiveBufferSize(value) {
        if (this._state === "closed") throw socketError("invalid-state");
        const v = BigInt(value);
        if (v <= 0n) throw socketError("invalid-argument");
        this._recvBufSize = v;
      }

      sendBufferSize() {
        if (this._state === "closed") throw socketError("invalid-state");
        return this._sendBufSize;
      }

      setSendBufferSize(value) {
        if (this._state === "closed") throw socketError("invalid-state");
        const v = BigInt(value);
        if (v <= 0n) throw socketError("invalid-argument");
        this._sendBufSize = v;
      }

      subscribe() {
        return new WasiPollable(
          () => {
            if (this._state === "listen-in-progress" && this._listener) {
              return this._listener.state !== "opening";
            }
            if (this._state === "listening" && this._listener) {
              return this._listener.acceptQueue.length > 0 || this._listener.state === "closed";
            }
            return true;
          },
          (fn) => {
            if (this._listener) return this._listener.subscribe(fn);
            if (this._stream) return this._stream.subscribe(fn);
            return () => {};
          }
        );
      }

      shutdown(shutdownType) {
        if (this._state !== "connected" || !this._stream) {
          throw socketError("invalid-state");
        }
        if (shutdownType === "receive") {
          this._stream.shutdownRead();
        } else if (shutdownType === "send") {
          this._stream.closeWrite().catch(() => {});
        } else if (shutdownType === "both") {
          this._stream.shutdownRead();
          this._stream.closeWrite().catch(() => {});
        } else {
          throw socketError("invalid-argument", `unknown shutdown type: ${shutdownType}`);
        }
      }

      close() {
        if (this._state === "closed") return Promise.resolve();
        this._state = "closed";
        core._releasePort(this);
        if (this._listener) {
          const l = this._listener;
          this._listener = null;
          return l.close();
        }
        if (this._stream) {
          const s = this._stream;
          this._stream = null;
          return s.gracefulClose();
        }
        return Promise.resolve();
      }

      [Symbol.dispose]() {
        this.close();
      }
    }

    function createTcpSocket(addressFamily) {
      return new WasiTcpSocket(addressFamily);
    }

    class WasiUdpSocket {
      constructor(addressFamily) {
        if (addressFamily !== "ipv4" && addressFamily !== "ipv6") {
          throw socketError("invalid-argument", `unsupported address family: ${addressFamily}`);
        }
        this._family = addressFamily;
      }
      startBind() {
        throw socketError("not-supported", "UDP sockets are not supported in browser WASM");
      }
      finishBind() {
        throw socketError("invalid-state");
      }
      stream() {
        throw socketError("not-supported", "UDP sockets are not supported in browser WASM");
      }
      addressFamily() {
        return this._family;
      }
      subscribe() {
        return new WasiPollable(() => true, null);
      }
      [Symbol.dispose]() {}
    }

    class WasiIncomingDatagramStream {
      receive() {
        throw socketError("not-supported", "UDP sockets are not supported in browser WASM");
      }
      subscribe() {
        return new WasiPollable(() => true, null);
      }
      [Symbol.dispose]() {}
    }

    class WasiOutgoingDatagramStream {
      checkSend() {
        throw socketError("not-supported", "UDP sockets are not supported in browser WASM");
      }
      send() {
        throw socketError("not-supported", "UDP sockets are not supported in browser WASM");
      }
      subscribe() {
        return new WasiPollable(() => true, null);
      }
      [Symbol.dispose]() {}
    }

    function createUdpSocket(addressFamily) {
      return new WasiUdpSocket(addressFamily);
    }

    class WasiResolveAddressStream {
      constructor(addresses, errCode = null) {
        this._addresses = addresses;
        this._index = 0;
        this._errCode = errCode;
        this._disposed = false;
      }

      resolveNextAddress() {
        if (this._disposed) throw socketError("invalid-state");
        if (this._errCode) {
          const code = this._errCode;
          this._errCode = null;
          throw socketError(code);
        }
        if (this._index >= this._addresses.length) return undefined;
        const next = this._addresses[this._index];
        this._index += 1;
        return next;
      }

      subscribe() {
        return new WasiPollable(() => true, null);
      }

      [Symbol.dispose]() {
        this._disposed = true;
      }
    }

    function resolveAddresses(network, name) {
      if (!(network instanceof WasiNetwork)) throw socketError("invalid-argument", "invalid network handle");
      if (typeof name !== "string" || name.trim() === "") {
        throw socketError("invalid-argument", "hostname must be non-empty");
      }
      const host = name.trim().toLowerCase().replace(/\.$/, "");
      const v4 = parseIPv4(host);
      if (v4) {
        return new WasiResolveAddressStream([{ tag: "ipv4", val: [v4[0], v4[1], v4[2], v4[3]] }]);
      }
      const v6 = parseIPv6(host.startsWith("[") && host.endsWith("]") ? host.slice(1, -1) : host);
      if (v6) {
        return new WasiResolveAddressStream([{ tag: "ipv6", val: tuple8(v6) }]);
      }
      if (host === "localhost") {
        return new WasiResolveAddressStream([
          { tag: "ipv4", val: [127, 0, 0, 1] },
          { tag: "ipv6", val: [0, 0, 0, 0, 0, 0, 0, 1] },
        ]);
      }
      return new WasiResolveAddressStream([], "name-unresolvable");
    }

    // WASI Preview 1 (`wasi_snapshot_preview1`) pre-opened listening socket host
    // for raw WASM modules compiled with clang/rustc/tinygo/go (`wasip1`).
    async function createPreview1SocketHost(options = {}) {
      const listenFd = options.fd === undefined ? 3 : Number(options.fd);
      const listener = core.createListener(
        {
          localAddress: options.localAddress || "0.0.0.0",
          localPort: options.localPort === undefined ? 0 : options.localPort,
          backlog: options.backlog,
          relayURL: options.relayURL,
          relays: options.relays,
          name: options.name,
          tls: options.tls,
        },
        scopedDefaults
      );
      const endpoints = await listener.open();

      const ESUCCESS = 0;
      const EAGAIN = 6;
      const EBADF = 8;
      const EINVAL = 28;
      const ENOTCONN = 53;
      const ECONNRESET = 54;
      const ENOTSOCK = 57;

      const fds = new Map();
      fds.set(listenFd, { kind: "listener", listener });
      let nextFd = Math.max(listenFd + 1, 4);
      let memory = options.memory || null;

      const view = () => {
        if (!memory) throw new Error("WASI Preview 1 memory is not bound; call bindMemory(instance.exports.memory)");
        return new DataView(memory.buffer);
      };
      const bytes = () => new Uint8Array(memory.buffer);

      const imports = {
        sock_accept(fd, _flags, roFdPtr) {
          const entry = fds.get(fd);
          if (!entry) return EBADF;
          if (entry.kind !== "listener") return ENOTSOCK;
          const stream = entry.listener.accept();
          if (!stream) return EAGAIN;
          const clientFd = nextFd;
          nextFd += 1;
          fds.set(clientFd, { kind: "stream", stream });
          view().setUint32(roFdPtr >>> 0, clientFd, true);
          return ESUCCESS;
        },

        fd_read(fd, iovsPtr, iovsLen, nreadPtr) {
          const entry = fds.get(fd);
          if (!entry) return EBADF;
          if (entry.kind !== "stream") return EINVAL;
          const dv = view();
          const mem = bytes();
          let totalCap = 0;
          const spans = [];
          for (let i = 0; i < iovsLen; i += 1) {
            const base = dv.getUint32((iovsPtr + i * 8) >>> 0, true);
            const len = dv.getUint32((iovsPtr + i * 8 + 4) >>> 0, true);
            spans.push({ base, len });
            totalCap += len;
          }
          if (totalCap === 0) {
            dv.setUint32(nreadPtr >>> 0, 0, true);
            return ESUCCESS;
          }
          if (entry.stream.bufferedBytes === 0) {
            if (entry.stream.error) {
              return ECONNRESET;
            }
            if (entry.stream.eof || entry.stream.closed) {
              dv.setUint32(nreadPtr >>> 0, 0, true);
              return ESUCCESS;
            }
            return EAGAIN;
          }
          const data = entry.stream.readUpTo(totalCap);
          let offset = 0;
          for (const span of spans) {
            if (offset >= data.byteLength) break;
            const n = Math.min(span.len, data.byteLength - offset);
            mem.set(data.subarray(offset, offset + n), span.base >>> 0);
            offset += n;
          }
          dv.setUint32(nreadPtr >>> 0, data.byteLength, true);
          return ESUCCESS;
        },

        sock_recv(fd, riDataPtr, riDataLen, _riFlags, roDataLenPtr, roFlagsPtr) {
          const rc = imports.fd_read(fd, riDataPtr, riDataLen, roDataLenPtr);
          if (rc === ESUCCESS && roFlagsPtr) {
            view().setUint16(roFlagsPtr >>> 0, 0, true);
          }
          return rc;
        },

        fd_write(fd, ciovsPtr, ciovsLen, nwrittenPtr) {
          const entry = fds.get(fd);
          if (!entry) return EBADF;
          if (entry.kind !== "stream") return EINVAL;
          if (entry.stream.closed || entry.stream.writeEnded) return ENOTCONN;
          const dv = view();
          const mem = bytes();
          let totalLen = 0;
          const parts = [];
          for (let i = 0; i < ciovsLen; i += 1) {
            const base = dv.getUint32((ciovsPtr + i * 8) >>> 0, true);
            const len = dv.getUint32((ciovsPtr + i * 8 + 4) >>> 0, true);
            if (len > 0) {
              parts.push(mem.subarray(base >>> 0, (base + len) >>> 0));
              totalLen += len;
            }
          }
          const combined = new Uint8Array(totalLen);
          let offset = 0;
          for (const p of parts) {
            combined.set(p, offset);
            offset += p.byteLength;
          }
          if (totalLen > 0) {
            entry.stream.write(combined).catch(() => {});
          }
          dv.setUint32(nwrittenPtr >>> 0, totalLen, true);
          return ESUCCESS;
        },

        sock_send(fd, siDataPtr, siDataLen, _siFlags, soDataLenPtr) {
          return imports.fd_write(fd, siDataPtr, siDataLen, soDataLenPtr);
        },

        sock_shutdown(fd, how) {
          const entry = fds.get(fd);
          if (!entry) return EBADF;
          if (entry.kind !== "stream") return ENOTSOCK;
          if ((how & 3) === 0) return EINVAL;
          if (how & 1) entry.stream.shutdownRead();
          if (how & 2) entry.stream.closeWrite().catch(() => {});
          return ESUCCESS;
        },

        fd_close(fd) {
          const entry = fds.get(fd);
          if (!entry) return EBADF;
          fds.delete(fd);
          if (entry.kind === "stream") entry.stream.gracefulClose();
          else entry.listener.close();
          return ESUCCESS;
        },

        fd_fdstat_get(fd, bufPtr) {
          const entry = fds.get(fd);
          if (!entry) return EBADF;
          const dv = view();
          const p = bufPtr >>> 0;
          for (let i = 0; i < 24; i += 1) dv.setUint8(p + i, 0);
          dv.setUint8(p, 6); // __WASI_FILETYPE_SOCKET_STREAM
          dv.setUint16(p + 2, 4, true); // __WASI_FDFLAGS_NONBLOCK
          dv.setBigUint64(p + 8, 0xffffffffffffffffn, true);
          dv.setBigUint64(p + 16, 0xffffffffffffffffn, true);
          return ESUCCESS;
        },
      };

      return {
        fd: listenFd,
        endpoints,
        listener,
        bindMemory(mem) {
          memory = mem;
        },
        waitReadable(fd) {
          const entry = fds.get(fd);
          if (!entry) return Promise.resolve();
          if (entry.kind === "listener") {
            if (entry.listener.acceptQueue.length > 0 || entry.listener.state === "closed") {
              return Promise.resolve();
            }
            return new Promise((res) => {
              const unsub = entry.listener.subscribe(() => {
                if (entry.listener.acceptQueue.length > 0 || entry.listener.state === "closed") {
                  unsub();
                  res();
                }
              });
            });
          }
          if (entry.stream.bufferedBytes > 0 || entry.stream.eof || entry.stream.closed) {
            return Promise.resolve();
          }
          return new Promise((res) => {
            const unsub = entry.stream.subscribe(() => {
              if (entry.stream.bufferedBytes > 0 || entry.stream.eof || entry.stream.closed) {
                unsub();
                res();
              }
            });
          });
        },
        wasi_snapshot_preview1: imports,
        close: () => listener.close(),
      };
    }

    const errorMod = { Error: WasiIoError };
    const pollMod = { Pollable: WasiPollable, poll, pollAsync };
    const streamsMod = { InputStream: WasiInputStream, OutputStream: WasiOutputStream };
    const networkMod = { Network: WasiNetwork };
    const instanceNetworkMod = { instanceNetwork };
    const ipNameLookupMod = { ResolveAddressStream: WasiResolveAddressStream, resolveAddresses };
    const tcpMod = { TcpSocket: WasiTcpSocket };
    const tcpCreateMod = { createTcpSocket };
    const udpMod = {
      UdpSocket: WasiUdpSocket,
      IncomingDatagramStream: WasiIncomingDatagramStream,
      OutgoingDatagramStream: WasiOutgoingDatagramStream,
    };
    const udpCreateMod = { createUdpSocket };

    const baseImports = {
      "wasi:io/error": errorMod,
      "wasi:io/poll": pollMod,
      "wasi:io/streams": streamsMod,
      "wasi:sockets/network": networkMod,
      "wasi:sockets/instance-network": instanceNetworkMod,
      "wasi:sockets/ip-name-lookup": ipNameLookupMod,
      "wasi:sockets/tcp": tcpMod,
      "wasi:sockets/tcp-create-socket": tcpCreateMod,
      "wasi:sockets/udp": udpMod,
      "wasi:sockets/udp-create-socket": udpCreateMod,
    };
    const rawImports = {};
    for (const [key, mod] of Object.entries(baseImports)) {
      rawImports[key] = mod;
      for (const ver of ["0.2.0", "0.2.1", "0.2.2", "0.2.3"]) {
        rawImports[`${key}@${ver}`] = mod;
      }
    }
    const imports = new Proxy(rawImports, {
      get(target, prop, receiver) {
        if (typeof prop === "string" && !(prop in target)) {
          const atIdx = prop.indexOf("@0.2.");
          if (atIdx !== -1) {
            const unversioned = prop.slice(0, atIdx);
            if (unversioned in baseImports) return baseImports[unversioned];
          }
        }
        return Reflect.get(target, prop, receiver);
      },
      has(target, prop) {
        if (typeof prop === "string" && !(prop in target)) {
          const atIdx = prop.indexOf("@0.2.");
          if (atIdx !== -1 && prop.slice(0, atIdx) in baseImports) return true;
        }
        return Reflect.has(target, prop);
      },
    });

    return {
      ComponentError,
      error: errorMod,
      poll: pollMod,
      streams: streamsMod,
      network: networkMod,
      instanceNetwork: instanceNetworkMod,
      ipNameLookup: ipNameLookupMod,
      tcp: tcpMod,
      tcpCreateSocket: tcpCreateMod,
      udp: udpMod,
      udpCreateSocket: udpCreateMod,
      imports,
      createPreview1SocketHost,
    };
  }

  root.__portalInstallSockets = function installPortalSockets(bridge) {
    const core = new PortalSocketCore(bridge);
    const directSockets = createDirectSockets(core);
    const net = createNodeNet(core);
    const wasi = createWASISockets(core);

    const api = {
      start: (options) => bridge.start(options),
      stop: () => bridge.stop(),
      configure: (options) => core.configure(options),
      listeners: () => core.listeners(),
      onListener: (callback) => core.onListener(callback),
      listen: async (options = {}) => {
        const listener = core.createListener({
          localAddress: options.localAddress || "0.0.0.0",
          localPort: options.localPort ?? 0,
          backlog: options.backlog,
          relayURL: options.relayURL,
          relays: options.relays,
          name: options.name,
          tls: options.tls,
        });
        await listener.open();
        return listener;
      },
      directSockets,
      createDirectSockets: (options = {}) => createDirectSockets(core, options),
      installDirectSockets: (options = {}, target = root) => {
        const ds = Object.keys(options).length > 0 ? createDirectSockets(core, options) : directSockets;
        target.TCPSocket = ds.TCPSocket;
        target.TCPServerSocket = ds.TCPServerSocket;
        target.UDPSocket = ds.UDPSocket;
        return ds;
      },
      net,
      createNodeNet: (options = {}) => createNodeNet(core, options),
      wasi,
      createWASISockets: (options = {}) => createWASISockets(core, options),
    };

    root.portalTunnel = api;
    return api;
  };
})(typeof globalThis !== "undefined" ? globalThis : self);
