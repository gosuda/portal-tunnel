"use strict";

(function installPortalSocketsFactory(root) {
  const MAX_WRITE_CHUNK = 64 * 1024;

  function toUint8Array(chunk) {
    if (chunk instanceof Uint8Array) return chunk;
    if (ArrayBuffer.isView(chunk)) {
      return new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength);
    }
    if (chunk instanceof ArrayBuffer) {
      return new Uint8Array(chunk);
    }
    throw new TypeError("Write chunk must be a Uint8Array, ArrayBufferView, or ArrayBuffer");
  }

  function normalizeRelays(options, defaults) {
    const out = [];
    const seen = new Set();
    const add = (value) => {
      if (typeof value !== "string") return;
      for (const part of value.split(",")) {
        const trimmed = part.trim();
        if (trimmed === "" || seen.has(trimmed)) continue;
        seen.add(trimmed);
        out.push(trimmed);
      }
    };
    add(options.relayURL);
    if (Array.isArray(options.relays)) {
      for (const r of options.relays) add(r);
    }
    if (out.length === 0) {
      add(defaults.relayURL);
      if (Array.isArray(defaults.relays)) {
        for (const r of defaults.relays) add(r);
      }
    }
    return out;
  }

  class PortalConnection {
    constructor(bridge, listener, id, tls) {
      this._bridge = bridge;
      this._listener = listener;
      this.id = id;
      this.remoteAddress = null;
      this.remotePort = null;
      this.endpoint = Object.freeze({
        tcpAddr: listener.tcpAddr,
        publicURL: listener.publicURL,
        aliasURL: listener.aliasURL,
        relayURL: listener.relayURL,
        tls,
      });

      this._readQueue = [];
      this._readController = null;
      this._pullPending = false;
      this._readEnded = false;
      this._readCancelled = false;
      this._readSettled = false;
      this._writeController = null;
      this._writeEnded = false;
      this._writeCloseSettled = false;
      this._closed = false;
      this._error = null;

      this.closed = new Promise((resolve) => {
        this._resolveClosed = resolve;
      });

      this.readable = new ReadableStream(
        {
          start: (controller) => {
            this._readController = controller;
          },
          pull: (controller) => {
            if (this._readQueue.length > 0) {
              const chunk = this._readQueue.shift();
              controller.enqueue(chunk);
              this._bridge.readCredit(this.id, chunk.byteLength);
              if (this._readQueue.length === 0 && this._readEnded && !this._error) {
                this._settleRead(null);
              }
              return;
            }
            if (this._error) {
              this._settleRead(this._error);
              return;
            }
            if (this._readEnded || this._closed) {
              this._settleRead(null);
              return;
            }
            this._pullPending = true;
          },
          cancel: () => {
            this._readCancelled = true;
            this._readSettled = true;
            this._pullPending = false;
            this._drainReadQueue(true);
            this._maybeTerminateWhenDrained();
          },
        },
        new CountQueuingStrategy({ highWaterMark: 0 })
      );

      this.writable = new WritableStream(
        {
          start: (controller) => {
            this._writeController = controller;
            // The sink's abort callback would wait for a blocked write to finish.
            controller.signal.addEventListener("abort", () => this._terminate(null, true), { once: true });
          },
          write: async (chunk) => {
            if (this._closed) throw this._error || new Error("Socket is closed");
            if (this._writeEnded) throw new Error("Socket write side is closed");
            try {
              const bytes = toUint8Array(chunk);
              if (bytes.byteLength === 0) return;
              for (let offset = 0; offset < bytes.byteLength; offset += MAX_WRITE_CHUNK) {
                const end = Math.min(offset + MAX_WRITE_CHUNK, bytes.byteLength);
                const slice = offset === 0 && end === bytes.byteLength ? bytes : bytes.subarray(offset, end);
                await this._bridge.writeConn(this.id, slice);
              }
            } catch (err) {
              this._writeCloseSettled = true;
              this._maybeTerminateWhenDrained();
              throw err;
            }
          },
          close: async () => {
            await this._closeWrite();
          },
        },
        new CountQueuingStrategy({ highWaterMark: 1 })
      );
    }

    get isClosed() {
      return this._closed;
    }

    _drainReadQueue(grantCredit) {
      if (this._readQueue.length === 0) return;
      let bytes = 0;
      for (const chunk of this._readQueue) {
        bytes += chunk.byteLength;
      }
      this._readQueue.length = 0;
      if (grantCredit && bytes > 0 && !this._closed) {
        this._bridge.readCredit(this.id, bytes);
      }
    }

    _settleRead(err) {
      if (this._readSettled || !this._readController) return;
      this._readSettled = true;
      this._pullPending = false;
      try {
        if (err) {
          this._readController.error(err);
        } else {
          this._readController.close();
        }
      } catch (_) {}
      this._maybeTerminateWhenDrained();
    }

    _pushData(chunk) {
      if (this._closed) return;
      if (this._readCancelled || this._readSettled) {
        this._bridge.readCredit(this.id, chunk.byteLength);
        return;
      }
      if (this._pullPending && this._readController) {
        this._pullPending = false;
        this._readController.enqueue(chunk);
        this._bridge.readCredit(this.id, chunk.byteLength);
        if (this._readEnded && !this._error) {
          this._settleRead(null);
        }
        return;
      }
      this._readQueue.push(chunk);
    }

    _pushEnd() {
      this._readEnded = true;
      if (this._readQueue.length === 0) {
        this._settleRead(null);
      }
      this._maybeTerminateWhenDrained();
    }

    _pushError(message) {
      const err = new Error(message || "Socket error");
      this._terminate(err, false);
    }

    _pushClose(err) {
      this._terminate(err || null, false);
    }

    _terminate(err, notifyBridge) {
      if (this._closed) return;
      this._closed = true;
      this._writeEnded = true;
      this._readEnded = true;
      if (err && !this._error) this._error = err;

      this._listener._deleteConnection(this.id);
      this._drainReadQueue(false);
      if (!this._readSettled) {
        this._settleRead(this._error || new Error("Socket is closed"));
      }

      if (this._writeController && !this._writeController.signal.aborted) {
        try {
          this._writeController.error(this._error || new Error("Socket is closed"));
        } catch (_) {}
      }

      if (notifyBridge) {
        this._bridge.closeConn(this.id);
      }
      this._resolveClosed();
    }

    _maybeTerminateWhenDrained() {
      if (!this._closed && this._readSettled && this._writeCloseSettled) {
        this._terminate(null, true);
      }
    }

    async _closeWrite() {
      if (this._closed || this._writeEnded) return;
      this._writeEnded = true;
      try {
        await this._bridge.closeWriteConn(this.id);
        this._writeCloseSettled = true;
        this._maybeTerminateWhenDrained();
      } catch (err) {
        this._writeCloseSettled = true;
        this._maybeTerminateWhenDrained();
        throw err;
      }
    }

    async close() {
      this._terminate(null, true);
    }
  }

  class PortalListener {
    constructor(bridge, core, id, options) {
      this._bridge = bridge;
      this._core = core;
      this.id = id;
      this._options = options;

      this.tcpAddr = "";
      this.publicURL = "";
      this.aliasURL = "";
      this.relayURL = "";
      this.tls = Boolean(options.tls);
      this.state = "opening";
      this.closeError = null;

      this._conns = new Map();
      this._acceptQueue = new Map();
      this._acceptController = null;
      this._acceptPullPending = false;
      this._acceptSettled = false;
      this._acceptReader = null;
      this._closePromise = null;

      this.closed = new Promise((resolve) => {
        this._resolveClosed = resolve;
      });

      this.connections = new ReadableStream(
        {
          start: (controller) => {
            this._acceptController = controller;
          },
          pull: (controller) => {
            if (this._acceptQueue.size > 0) {
              const conn = this._acceptQueue.values().next().value;
              this._acceptQueue.delete(conn.id);
              controller.enqueue(conn);
              this._bridge.acceptAck(this.id);
              return;
            }
            if (this.state === "closed") {
              this._settleAccept(this.closeError);
              return;
            }
            this._acceptPullPending = true;
          },
          cancel: () => {
            this._acceptSettled = true;
            this._acceptPullPending = false;
            void this.close();
          },
        },
        new CountQueuingStrategy({ highWaterMark: 0 })
      );
    }

    metadata() {
      return {
        id: this.id,
        tcpAddr: this.tcpAddr,
        publicURL: this.publicURL,
        aliasURL: this.aliasURL,
        relayURL: this.relayURL,
        tls: this.tls,
        state: this.state,
      };
    }

    _deleteConnection(connID) {
      this._conns.delete(connID);
      if (this._acceptQueue.delete(connID)) {
        this._bridge.acceptAck(this.id);
      }
    }

    _settleAccept(err) {
      if (this._acceptSettled || !this._acceptController) return;
      this._acceptSettled = true;
      this._acceptPullPending = false;
      try {
        if (err) {
          this._acceptController.error(err);
        } else {
          this._acceptController.close();
        }
      } catch (_) {}
    }

    _finalize(err) {
      if (this.state === "closed") return;
      this.state = "closed";
      if (err && !this.closeError) {
        this.closeError = err;
      }

      this._acceptQueue.clear();
      for (const conn of this._conns.values()) {
        conn._terminate(this.closeError, false);
      }

      this._settleAccept(this.closeError);
      this._core._unregisterListener(this);
      this._resolveClosed();
    }

    async _open(signal) {
      signal?.throwIfAborted();
      const callbacks = {
        onEndpoint: (tcpAddr, publicURL, aliasURL, relayURL) => {
          this.tcpAddr = typeof tcpAddr === "string" ? tcpAddr : "";
          this.publicURL = typeof publicURL === "string" ? publicURL : "";
          this.aliasURL = typeof aliasURL === "string" ? aliasURL : "";
          this.relayURL = typeof relayURL === "string" ? relayURL : this._options.relays[0] || "";
        },
        onAccept: (connID, _rawLocal, _rawRemote, tls) => {
          if (this.state === "closed" || this.state === "closing") {
            this._bridge.closeConn(connID);
            this._bridge.acceptAck(this.id);
            return;
          }
          const conn = new PortalConnection(this._bridge, this, connID, tls);
          this._conns.set(connID, conn);
          if (this._acceptSettled) {
            conn._terminate(null, true);
            this._bridge.acceptAck(this.id);
            return;
          }
          if (this._acceptPullPending && this._acceptController) {
            this._acceptPullPending = false;
            this._acceptController.enqueue(conn);
            this._bridge.acceptAck(this.id);
            return;
          }
          this._acceptQueue.set(connID, conn);
        },
        onData: (connID, chunk) => {
          const conn = this._conns.get(connID);
          if (conn) conn._pushData(chunk);
        },
        onEnd: (connID) => {
          const conn = this._conns.get(connID);
          if (conn) conn._pushEnd();
        },
        onConnError: (connID, message) => {
          const conn = this._conns.get(connID);
          if (conn) conn._pushError(message);
        },
        onConnClose: (connID) => {
          const conn = this._conns.get(connID);
          if (conn) conn._pushClose(this.closeError);
        },
        onListenerClose: (_id, errMsg) => {
          const err = typeof errMsg === "string" && errMsg !== "" ? new Error(errMsg) : null;
          this._finalize(err);
        },
      };

      const abort = () => { void this.close(); };
      signal?.addEventListener("abort", abort, { once: true });
      let ready;
      try {
        ready = await this._bridge.openListener(this.id, this._options, callbacks);
        signal?.throwIfAborted();
      } catch (err) {
        if (signal?.aborted) {
          await this.close();
          throw signal.reason;
        }
        throw err;
      } finally {
        signal?.removeEventListener("abort", abort);
      }
      if (this.state === "closed" || this.state === "closing") {
        throw this.closeError || new Error("Listener closed before becoming ready");
      }
      this.tcpAddr = ready.tcpAddr || "";
      this.publicURL = ready.publicURL || "";
      this.aliasURL = ready.aliasURL || "";
      this.relayURL = ready.relayURL || this._options.relays[0] || "";
      this.state = "listening";
      this._core._registerListener(this);
      return this;
    }

    async accept() {
      if (!this._acceptReader) {
        this._acceptReader = this.connections.getReader();
      }
      const { value, done } = await this._acceptReader.read();
      if (done) return null;
      return value;
    }

    close() {
      if (this._closePromise) return this._closePromise;
      if (this.state !== "closed") {
        this.state = "closing";
      }
      this._closePromise = Promise.resolve()
        .then(() => this._bridge.closeListener(this.id))
        .finally(() => {
          this._finalize(null);
        });
      return this._closePromise;
    }
  }

  class PortalCore {
    constructor(bridge) {
      this._bridge = bridge;
      this._defaults = { relayURL: "", relays: [], name: "" };
      this._nextListenerID = 1;
      this._listeners = new Map();
      this._observers = new Set();
    }

    configure(options) {
      if (!options || typeof options !== "object") return;
      if (typeof options.relayURL === "string") {
        this._defaults.relayURL = options.relayURL.trim();
      }
      if (Array.isArray(options.relays)) {
        this._defaults.relays = options.relays
          .filter((r) => typeof r === "string" && r.trim() !== "")
          .map((r) => r.trim());
      }
      if (typeof options.name === "string") {
        this._defaults.name = options.name.trim();
      }
    }

    _registerListener(listener) {
      this._listeners.set(listener.id, listener);
      const meta = listener.metadata();
      for (const fn of this._observers) {
        try {
          fn("open", meta);
        } catch (_) {}
      }
    }

    _unregisterListener(listener) {
      if (!this._listeners.delete(listener.id)) return;
      const meta = listener.metadata();
      for (const fn of this._observers) {
        try {
          fn("close", meta);
        } catch (_) {}
      }
    }

    listeners() {
      const out = [];
      for (const listener of this._listeners.values()) {
        out.push(listener.metadata());
      }
      return out;
    }

    onListener(fn) {
      if (typeof fn !== "function") {
        throw new TypeError("Listener observer must be a function");
      }
      this._observers.add(fn);
      return () => {
        this._observers.delete(fn);
      };
    }

    async listen(options) {
      const opts = options && typeof options === "object" ? options : {};
      for (const forbidden of ["localAddress", "host", "hostname"]) {
        if (typeof opts[forbidden] === "string" && opts[forbidden].trim() !== "") {
          throw new TypeError(
            "Portal listeners expose public relay endpoints and do not support local-only bind addresses"
          );
        }
      }
      const relays = normalizeRelays(opts, this._defaults);
      if (relays.length === 0) {
        throw new Error("relay URL is required");
      }
      if (relays.length !== 1) {
        throw new Error("Portal socket listeners require exactly one relay URL so accepted connection endpoint metadata is unambiguous");
      }
      const name = typeof opts.name === "string" ? opts.name.trim() : this._defaults.name;
      const backlog = Number.isInteger(opts.backlog) && opts.backlog > 0 ? opts.backlog : 128;
      const id = this._nextListenerID;
      this._nextListenerID += 1;
      const listener = new PortalListener(this._bridge, this, id, {
        name,
        relays,
        tls: Boolean(opts.tls),
        backlog,
      });
      // Other users of a shared signal can stop propagation of its abort event.
      return listener._open(opts.signal == null ? undefined : AbortSignal.any([opts.signal]));
    }
  }

  function install(bridge) {
    const core = new PortalCore(bridge);
    root.portalTunnel = {
      start: (options) => bridge.start(options),
      stop: () => bridge.stop(),
      configure: (options) => core.configure(options),
      listen: (options) => core.listen(options),
      listeners: () => core.listeners(),
      onListener: (fn) => core.onListener(fn),
    };
  }

  root.__portalInstallSockets = install;
})(globalThis);
