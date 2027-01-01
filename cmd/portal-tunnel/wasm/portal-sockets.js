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

  class PortalConnection {
    constructor(bridge, listener, id, tls, readWindow) {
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

      this._readWindow = readWindow;
      this._outstanding = 0;
      this._readEnded = false;
      this._writeSettled = false;
      this._closed = false;
      this.closed = new Promise((resolve) => {
        this._resolveClosed = resolve;
      });

      // The stream owns the only byte queue. Go never sends more than one
      // window ahead, including bytes delivered directly to pending reads.
      this.readable = new ReadableStream({
        start: (controller) => { this._readController = controller; },
        pull: () => this._syncRead(),
        cancel: () => {
          this._readController = null;
          this._syncRead();
        },
      }, new ByteLengthQueuingStrategy({ highWaterMark: readWindow }));

      this.writable = new WritableStream(
        {
          start: (controller) => {
            this._writeController = controller;
            // The sink's abort callback would wait for a blocked write to finish.
            controller.signal.addEventListener("abort", () => this.close(), { once: true });
          },
          write: async (chunk) => {
            if (this._closed) throw new Error("Socket is closed");
            try {
              const bytes = toUint8Array(chunk);
              for (let offset = 0; offset < bytes.byteLength; offset += MAX_WRITE_CHUNK) {
                const slice = bytes.byteLength <= MAX_WRITE_CHUNK ? bytes : bytes.subarray(offset, offset + MAX_WRITE_CHUNK);
                await bridge.writeConn(listener.id, id, slice);
              }
            } catch (err) {
              this._writeSettled = true;
              this._finish();
              throw err;
            }
          },
          close: async () => {
            try {
              await bridge.closeWriteConn(listener.id, id);
            } finally {
              this._writeSettled = true;
              this._finish();
            }
          },
        }
      );
    }

    get isClosed() {
      return this._closed;
    }

    _syncRead() {
      const controller = this._readController;
      const queued = controller ? this._readWindow - controller.desiredSize : 0;
      const consumed = this._outstanding - queued;
      this._outstanding = queued;
      if (this._readEnded && !queued && controller) {
        this._readController = null;
        controller.close();
      }
      if (consumed && !this._readEnded && this._bridge) {
        this._bridge.readCredit(this._listener.id, this.id, consumed);
      }
      this._finish();
    }

    _pushData(chunk) {
      this._outstanding += chunk.byteLength;
      if (this._readController) {
        this._readController.enqueue(chunk);
      } else {
        // A cancelled reader still allows the writer to send a response.
        this._syncRead();
      }
    }

    _pushEnd() {
      this._readEnded = true;
      this._syncRead();
    }

    _finish() {
      if (!this._writeSettled || (this._readController && !this._readEnded)) return;
      // After both halves finish, unread bytes belong to the page. A later
      // carrier disconnect must not turn their clean EOF into a stream error.
      this._releaseTransport();
      if (!this._readController) this._terminate();
    }

    _releaseTransport() {
      // Keep the child registered until drain or listener shutdown settles closed.
      const bridge = this._bridge;
      this._bridge = null;
      bridge?.closeConn(this._listener.id, this.id);
    }

    _terminate(err) {
      if (this._closed) return;
      this._closed = true;
      this._listener._deleteConnection(this.id);
      this._bridge = null;
      if (this._readEnded && this._writeSettled) {
        // ReadableStream.close preserves already queued data for a late reader.
        this._readController?.close();
      } else {
        const reason = err || new Error("Socket is closed");
        this._readController?.error(reason);
        if (!this._writeController.signal.aborted) this._writeController.error(reason);
      }
      this._readController = null;
      this._resolveClosed();
    }

    async close() {
      this._releaseTransport();
      this._terminate();
    }
  }

  class PortalListener {
    constructor(bridge, id, tls) {
      this._bridge = bridge;
      this.id = id;

      this.tcpAddr = "";
      this.publicURL = "";
      this.aliasURL = "";
      this.relayURL = "";
      this.tls = tls;
      this.state = "opening";
      this.closeError = null;

      this._conns = new Map();
      this._acceptQueue = new Map();
      this._acceptPullPending = false;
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
            this._acceptPullPending = true;
          },
          cancel: () => {
            this._acceptController = null;
            void this.close();
          },
        },
        new CountQueuingStrategy({ highWaterMark: 0 })
      );
    }

    _deleteConnection(connID) {
      this._conns.delete(connID);
      if (this._acceptQueue.delete(connID)) {
        this._bridge.acceptAck(this.id);
      }
    }

    _finalize(err) {
      if (this.state === "closed") return;
      this.state = "closed";
      this.closeError = err;
      this._acceptQueue.clear();
      for (const conn of this._conns.values()) conn._terminate(err);
      if (err) this._acceptController?.error(err);
      else this._acceptController?.close();
      this._resolveClosed();
    }

    async _open(options, signal) {
      signal?.throwIfAborted();
      const callbacks = {
        onEndpoint: (tcpAddr, publicURL, aliasURL, relayURL) => {
          if (this.state === "closed" || this.state === "closing") return;
          this.tcpAddr = tcpAddr;
          this.publicURL = publicURL;
          this.aliasURL = aliasURL;
          this.relayURL = relayURL;
        },
        onAccept: (connID, tls, readWindow) => {
          if (this.state === "closed" || this.state === "closing") {
            this._bridge.closeConn(this.id, connID);
            this._bridge.acceptAck(this.id);
            return;
          }
          const conn = new PortalConnection(this._bridge, this, connID, tls, readWindow);
          this._conns.set(connID, conn);
          if (this._acceptPullPending) {
            this._acceptPullPending = false;
            this._acceptController.enqueue(conn);
            this._bridge.acceptAck(this.id);
          } else {
            this._acceptQueue.set(connID, conn);
          }
        },
        onData: (id, chunk) => this._conns.get(id)?._pushData(chunk),
        onEnd: (id) => this._conns.get(id)?._pushEnd(),
        onConnError: (id, message) => this._conns.get(id)?._terminate(new Error(message || "Socket error")),
        onConnClose: (id) => this._conns.get(id)?._terminate(this.closeError),
        onListenerClose: (message) => this._finalize(message ? new Error(message) : null),
      };

      const abort = () => { void this.close(); };
      signal?.addEventListener("abort", abort, { once: true });
      try {
        await this._bridge.openListener(this.id, options, callbacks);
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
      this.state = "listening";
      return this;
    }

    async accept() {
      this._acceptReader ??= this.connections.getReader();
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

  function install(bridge) {
    let nextListenerID = 1;
    async function listen(options) {
      const opts = options && typeof options === "object" ? options : {};
      for (const forbidden of ["localAddress", "host", "hostname"]) {
        if (typeof opts[forbidden] === "string" && opts[forbidden].trim() !== "") {
          throw new TypeError(
            "Portal listeners expose public relay endpoints and do not support local-only bind addresses"
          );
        }
      }
      const { name, relayURL, relays, backlog, signal } = opts;
      const tls = Boolean(opts.tls);
      const listener = new PortalListener(bridge, nextListenerID++, tls);
      // Keep unsupported JS values (notably BigInt) out of syscall/js.
      const config = {
        name: typeof name === "string" ? name : "",
        relayURL: typeof relayURL === "string" ? relayURL : "",
        relays: Array.isArray(relays) ? [...relays].filter((r) => typeof r === "string") : [],
        tls,
        backlog: Number.isSafeInteger(backlog) ? backlog : undefined,
      };
      // Other users of a shared signal can stop propagation of its abort event.
      return listener._open(config, signal == null ? undefined : AbortSignal.any([signal]));
    }

    root.portalTunnel = {
      start: (options) => bridge.start(options),
      stop: () => bridge.stop(),
      listen,
    };
  }

  root.__portalInstallSockets = install;
})(globalThis);
