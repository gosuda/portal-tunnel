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
              this._bridge.readCredit(this._listener.id, this.id, chunk.byteLength);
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
            try {
              const bytes = toUint8Array(chunk);
              if (bytes.byteLength === 0) return;
              for (let offset = 0; offset < bytes.byteLength; offset += MAX_WRITE_CHUNK) {
                const end = Math.min(offset + MAX_WRITE_CHUNK, bytes.byteLength);
                const slice = offset === 0 && end === bytes.byteLength ? bytes : bytes.subarray(offset, end);
                await this._bridge.writeConn(this._listener.id, this.id, slice);
              }
            } catch (err) {
              this._writeCloseSettled = true;
              this._maybeTerminateWhenDrained();
              throw err;
            }
          },
          close: async () => {
            try {
              await this._bridge.closeWriteConn(this._listener.id, this.id);
            } finally {
              this._writeCloseSettled = true;
              this._maybeTerminateWhenDrained();
            }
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
        this._bridge.readCredit(this._listener.id, this.id, bytes);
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
        this._bridge.readCredit(this._listener.id, this.id, chunk.byteLength);
        return;
      }
      if (this._pullPending && this._readController) {
        this._pullPending = false;
        this._readController.enqueue(chunk);
        this._bridge.readCredit(this._listener.id, this.id, chunk.byteLength);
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
        this._bridge.closeConn(this._listener.id, this.id);
      }
      this._resolveClosed();
    }

    _maybeTerminateWhenDrained() {
      if (!this._closed && this._readSettled && this._writeCloseSettled) {
        this._terminate(null, true);
      }
    }

    async close() {
      this._terminate(null, true);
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
        onAccept: (connID, tls) => {
          if (this.state === "closed" || this.state === "closing") {
            this._bridge.closeConn(this.id, connID);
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
        onListenerClose: (errMsg) => {
          const err = typeof errMsg === "string" && errMsg !== "" ? new Error(errMsg) : null;
          this._finalize(err);
        },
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
