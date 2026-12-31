package e2e_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/gosuda/portal-tunnel/v2/portal"
)

const browserSocketsPage = `<!doctype html>
<meta http-equiv="Content-Security-Policy" content="default-src 'self'; connect-src 'self' https: wss:; script-src 'self' 'wasm-unsafe-eval'">
<script src="/portal-sockets.js"></script>
<script src="/wasm_exec.js"></script>
<script src="/browser-sockets-app.js"></script>`

const browserSocketsStrictCSPPage = `<!doctype html>
<meta http-equiv="Content-Security-Policy" content="default-src 'self'; connect-src 'self' https: wss:; script-src 'self' 'wasm-unsafe-eval'">
<script src="/wasm_exec.js"></script>
<script src="/browser-sockets-app.js"></script>`

const browserSocketsAppJS = `"use strict";

window.addEventListener("error", (event) => {
  fetch("/browser-error", { method: "POST", body: String(event?.error?.stack ?? event?.message ?? event) });
});
window.addEventListener("unhandledrejection", (event) => {
  fetch("/browser-error", { method: "POST", body: String(event?.reason?.stack ?? event?.reason ?? event) });
});

function assert(cond, msg) {
  if (!cond) throw new Error("Assertion failed: " + msg);
}

function progress(stage) {
  fetch("/progress", { method: "POST", body: stage }).catch(() => {});
}

async function bootPortalWasm(relayURL) {
  const previous = window.portalTunnel;
  const go = new Go();
  const exit = go.exit;
  go.exit = (code) => {
    exit.call(go, code);
    if (code !== 0) {
      void fetch("/browser-error", { method: "POST", body: "WASM exited with code " + code });
    }
  };
  const result = await WebAssembly.instantiateStreaming(fetch("/portal-js-wasm.wasm"), go.importObject);
  void go.run(result.instance);
  for (let attempt = 0; attempt < 200; attempt += 1) {
    if (window.portalTunnel && window.portalTunnel !== previous) {
      window.portalTunnel.configure({ relayURL });
      return;
    }
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  throw new Error("WASM did not install a new portalTunnel instance");
}

async function readAll(readable) {
  const reader = readable.getReader();
  const chunks = [];
  let total = 0;
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    chunks.push(value);
    total += value.byteLength;
  }
  reader.releaseLock();
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.byteLength;
  }
  return out;
}

async function startUnderStrictCSP(relayURL) {
  assert(typeof window.portalTunnel.start === "function", "portalTunnel.start must be a function under strict CSP");
  assert(typeof window.portalTunnel.stop === "function", "portalTunnel.stop must be a function under strict CSP");
  assert(
    Array.isArray(window.portalTunnel.listeners()) && window.portalTunnel.listeners().length === 0,
    "listeners() must return an empty array under strict CSP",
  );
  let strictCSPError = null;
  try {
    await window.portalTunnel.listen({ name: "strict-csp" });
  } catch (err) {
    strictCSPError = err;
  }
  const strictCSPMessage = String(strictCSPError?.message ?? strictCSPError);
  assert(/strict CSP/.test(strictCSPMessage), "listen under strict CSP must reject with strict CSP error: " + strictCSPMessage);
  const ready = await window.portalTunnel.start({ name: "strict-csp", relayURL, body: "strict-csp-ok" });
  assert(ready.publicURL.startsWith("https://"), "start must return a public URL under strict CSP");
  return ready;
}

async function runStrictCSPMode(relayURL) {
  await startUnderStrictCSP(relayURL);
  await window.portalTunnel.stop();
  await bootPortalWasm(relayURL);
  const ready = await startUnderStrictCSP(relayURL);
  await fetch("/socket-ready", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ mode: "strict-csp", publicURL: ready.publicURL }),
  });
  progress("strict-csp-ready");
  await fetch("/wait-client-done");
  progress("strict-csp-stopping");
  await window.portalTunnel.stop();
  progress("strict-csp-stopped");
  await fetch("/socket-done", { method: "POST" });
}

async function runCoreTCPMode() {
  // Verify local-only bind options are explicitly rejected rather than silently exposed publicly.
  for (const forbidden of [{ host: "127.0.0.1" }, { localAddress: "::1" }, { hostname: "localhost" }]) {
    let rejected = false;
    try {
      await window.portalTunnel.listen(forbidden);
    } catch (err) {
      rejected = err instanceof TypeError;
    }
    assert(rejected, "local-only bind option must reject with TypeError: " + JSON.stringify(forbidden));
  }

  const relayBase = new URLSearchParams(window.location.search).get("relay") || window.location.origin;
  for (const multiRelayOpts of [{relays:[relayBase, relayBase+"/other"]}, {relayURL: relayBase+","+relayBase+"/other"}, {relays:[relayBase+","+relayBase+"/other"]}, {relayURL: relayBase, relays:[relayBase+"/other"]}]) {
    let multiRelayRejected = false;
    try {
      await window.portalTunnel.listen(multiRelayOpts);
    } catch (err) {
      multiRelayRejected = /exactly one relay/.test(String(err && err.message ? err.message : err));
    }
    assert(multiRelayRejected, "multi-relay socket listener must reject because endpoint metadata would be ambiguous");
  }

  const events = [];
  const unsub = window.portalTunnel.onListener((type, meta) => {
    events.push({ type, tcpAddr: meta.tcpAddr, tls: meta.tls });
  });

  for (const stage of ["before", "pending", "shared"]) {
    const controller = new AbortController();
    const reason = new Error("cancel " + stage);
    if (stage === "shared") {
      controller.signal.addEventListener("abort", (event) => event.stopImmediatePropagation());
    }
    if (stage === "before") controller.abort(reason);
    const opening = window.portalTunnel.listen({ name: "cancel-" + stage, signal: controller.signal });
    if (stage !== "before") controller.abort(reason);
    const [result] = await Promise.allSettled([opening]);
    assert(result.status === "rejected" && result.reason === reason, "listen must preserve the abort reason");
    assert(events.length === 0 && window.portalTunnel.listeners().length === 0, "cancelled listen published an endpoint");
  }

  const opening = new AbortController();
  const listener = await window.portalTunnel.listen({ name: "core-tcp", signal: opening.signal });
  opening.abort();
  assert(typeof listener.tcpAddr === "string" && listener.tcpAddr.includes(":"), "listener must expose public tcpAddr");
  assert(listener.tls === false, "raw TCP listener tls flag must be false");
  assert(window.portalTunnel.listeners().some((l) => l.id === listener.id), "listener must appear in listeners()");
  assert(events.some((e) => e.type === "open" && e.tcpAddr === listener.tcpAddr), "onListener must observe open");

  await fetch("/socket-ready", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ mode: "core-tcp", tcpAddr: listener.tcpAddr }),
  });

  // Handle 1 binary half-close, 1 large (>256 KiB) payload, 4 concurrent clients, and 1 cancelled-read stream.
  const handleEcho = async (conn) => {
    assert(conn.endpoint.tcpAddr === listener.tcpAddr, "connection endpoint must match listener tcpAddr");
    assert(conn.remoteAddress === null || typeof conn.remoteAddress === "string", "remoteAddress must be string or null");
    assert(conn.remotePort === null || (Number.isInteger(conn.remotePort) && conn.remotePort >= 1 && conn.remotePort <= 65535), "remotePort must be valid port or null");
    assert(conn.remoteAddress === null && conn.remotePort === null, "must not fabricate peer address when unavailable");

    const received = await readAll(conn.readable);
    const prefix = new TextEncoder().encode("echo:");
    const writer = conn.writable.getWriter();
    await writer.write(prefix);
    await writer.write(received);
    await writer.close(); // TCP half-close
    writer.releaseLock();
    await conn.close();
  };

  // 1. Arbitrary binary round-trip + 2. Large (>256 KiB read window) round-trip
  for (let i = 0; i < 2; i += 1) {
    const conn = await listener.accept();
    assert(conn !== null, "expected accepted connection " + i);
    await handleEcho(conn);
  }

  // 3. Four concurrent connections
  const concurrentTasks = [];
  for (let i = 0; i < 4; i += 1) {
    const conn = await listener.accept();
    assert(conn !== null, "expected concurrent connection " + i);
    concurrentTasks.push(handleEcho(conn));
  }
  await Promise.all(concurrentTasks);

  // 4. Cancelled read stream while write side still replies cleanly
  const cancelConn = await listener.accept();
  assert(cancelConn !== null, "expected cancel-read connection");
  const cancelReader = cancelConn.readable.getReader();
  const first = await cancelReader.read();
  assert(!first.done && first.value.byteLength > 0, "expected initial chunk before cancel");
  await cancelReader.cancel();
  cancelReader.releaseLock();
  const cancelWriter = cancelConn.writable.getWriter();
  await cancelWriter.write(new TextEncoder().encode("cancelled-read-ok"));
  await cancelWriter.close();
  cancelWriter.releaseLock();
  await cancelConn.close();

  // 5. Buffered payload is drained after a delay, then writable close fully closes the connection.
  const drainConn = await listener.accept();
  assert(drainConn !== null, "expected drain-eof connection");
  await new Promise((resolve) => setTimeout(resolve, 300));
  const drainReader = drainConn.readable.getReader();
  const drainDecoder = new TextDecoder();
  let drainText = "";
  while (drainText !== "drain-eof-payload") {
    const { value, done } = await drainReader.read();
    if (done) break;
    drainText += drainDecoder.decode(value, { stream: true });
  }
  assert(drainText === "drain-eof-payload", "drain-eof payload mismatch: " + drainText);
  const drainWriter = drainConn.writable.getWriter();
  await drainWriter.write(new TextEncoder().encode("drain-eof-ok"));
  await drainWriter.close();
  drainWriter.releaseLock();
  const drainClosed = Promise.all([drainReader.closed, drainConn.closed]).then(() => "settled");
  const drainOutcome = await Promise.race([
    drainClosed,
    new Promise((resolve) => setTimeout(() => resolve("timed-out"), 3000)),
  ]);
  assert(drainOutcome === "settled", "drain-eof streams must settle after writable close");
  assert(drainConn.isClosed === true, "drain-eof connection must transition to closed after writable close");
  drainReader.releaseLock();

  // 6. A failed non-bytes write rejects with TypeError without dropping buffered payload.
  const failedWriteConn = await listener.accept();
  assert(failedWriteConn !== null, "expected write-fail connection");
  const failedWriteReader = failedWriteConn.readable.getReader();
  const failedWriteDecoder = new TextDecoder();
  let failedWriteFirstText = "";
  while (failedWriteFirstText !== "write-fail-one|") {
    const { value, done } = await failedWriteReader.read();
    if (done) break;
    failedWriteFirstText += failedWriteDecoder.decode(value, { stream: true });
  }
  assert(failedWriteFirstText === "write-fail-one|", "write-fail first payload mismatch: " + failedWriteFirstText);
  const failedWriteWriter = failedWriteConn.writable.getWriter();
  let failedWriteRejected = false;
  try {
    await failedWriteWriter.write("not-bytes");
  } catch (err) {
    failedWriteRejected = err instanceof TypeError;
  }
  assert(failedWriteRejected, "writer.write(string) must reject with TypeError");
  await fetch("/armed", { method: "POST" });
  let failedWriteSecondText = "";
  while (failedWriteSecondText !== "write-fail-two") {
    const { value, done } = await failedWriteReader.read();
    if (done) break;
    failedWriteSecondText += failedWriteDecoder.decode(value, { stream: true });
  }
  assert(failedWriteSecondText === "write-fail-two", "write-fail second payload mismatch: " + failedWriteSecondText);
  const failedWriteClosed = Promise.all([failedWriteReader.closed, failedWriteConn.closed]).then(
    () => "settled",
    () => "settled",
  );
  const failedWriteOutcome = await Promise.race([
    failedWriteClosed,
    new Promise((resolve) => setTimeout(() => resolve("timed-out"), 3000)),
  ]);
  assert(failedWriteOutcome === "settled", "write-fail streams must settle without writer close");
  assert(failedWriteConn.isClosed === true, "write-fail connection must transition to closed");
  failedWriteReader.releaseLock();

  await fetch("/wait-client-done");
  await listener.close();
  await listener.closed;
  unsub();
  assert(events.some((e) => e.type === "close" && e.tcpAddr === listener.tcpAddr), "onListener must observe close");
  assert(await listener.accept() === null, "accept after clean close must return null");
  await fetch("/socket-done", { method: "POST" });
}

async function runBackpressureMode() {
  const listener = await window.portalTunnel.listen({ name: "core-backpressure" });
  await fetch("/socket-ready", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ mode: "backpressure", tcpAddr: listener.tcpAddr }),
  });

  // Connection 1: write 1 MiB (> 256 KiB write window) to a slow/non-reading peer via WritableStream.
  const conn1 = await listener.accept();
  assert(conn1 !== null, "expected backpressure connection 1");
  const totalBytes = 1024 * 1024;
  const payload = new Uint8Array(totalBytes);
  for (let i = 0; i < totalBytes; i += 1) {
    payload[i] = (i * 31 + 7) & 0xff;
  }
  const writer1 = conn1.writable.getWriter();
  // Fire concurrent writer.write() calls (8 x 128 KiB) to exercise Web Streams queuing + Go bounded write admission.
  const writes = [];
  for (let off = 0; off < totalBytes; off += 128 * 1024) {
    writes.push(writer1.write(payload.subarray(off, off + 128 * 1024)));
  }
  await Promise.all(writes);
  await writer1.close();
  writer1.releaseLock();
  await conn1.close();

  await fetch("/wait-client-done");
  await listener.close();
  await listener.closed;
  await fetch("/socket-done", { method: "POST" });
}

async function runLeaseLossMode() {
  // Part A: listener.close() must propagate to active streams (with pending reads),
  // queued unaccepted streams, and pending listener.accept() calls.
  const listener1 = await window.portalTunnel.listen({ name: "core-shutdown-prop" });
  // Part B: abrupt relay shutdown must settle active stream reads without hanging.
  const listener2 = await window.portalTunnel.listen({ name: "core-lease-loss" });

  await fetch("/socket-ready", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      mode: "lease-loss",
      tcpAddr: listener1.tcpAddr,
      secondTCPAddr: listener2.tcpAddr,
    }),
  });

  // Wait for active stream on listener1 and arm both a pending read and a pending accept().
  const active1 = await listener1.accept();
  assert(active1 !== null, "expected active stream on listener1");
  const reader1 = active1.readable.getReader();
  const pendingRead1 = reader1.read().then(() => "settled", () => "settled");
  const pendingAccept1 = listener1.accept();

  // Also accept active stream on listener2 and leave a pending read armed before relay shutdown.
  const active2 = await listener2.accept();
  assert(active2 !== null, "expected active stream on listener2");
  const reader2 = active2.readable.getReader();
  const pendingRead2 = reader2.read().then(() => "settled", () => "settled");

  // Part A: Close listener1 while active1 has a pending read and listener1.accept() is pending.
  await listener1.close();
  const [read1Outcome, nextConn1] = await Promise.all([
    pendingRead1,
    pendingAccept1,
    active1.closed,
    listener1.closed,
  ]);
  assert(read1Outcome === "settled", "active child stream read must settle on listener shutdown");
  assert(nextConn1 === null, "pending listener.accept() must resolve to null on clean shutdown");
  assert(active1.isClosed === true, "active child stream must transition to closed on listener shutdown");
  assert(await listener1.accept() === null, "accept after listener close must return null");

  // Part B: Tell Go harness to abruptly shut down the relay server; active2's pending read must settle.
  await fetch("/armed", { method: "POST" });
  progress("armed");
  const read2Outcome = await pendingRead2;
  progress("read-settled");
  assert(read2Outcome === "settled", "active stream read must settle when relay shuts down");
  await active2.closed;
  progress("active-closed");
  assert(active2.isClosed === true, "active2 must transition to closed before listener close");
  await listener2.close();
  progress("listener-close-returned");
  await listener2.closed;
  progress("listener-closed");

  await fetch("/socket-done", { method: "POST" });
}

async function runKeylessTLSMode(mode) {
  const mixed = mode === "mixed-tcp-tls";
  const listener = await window.portalTunnel.listen({ name: "core-tls", tls: !mixed });
  assert(typeof listener.publicURL === "string" && listener.publicURL.startsWith("https://"), "TLS listener must expose publicURL");
  if (mixed) {
    assert(listener.tls === false, "TCP listener tls flag must be false");
    assert(listener.tcpAddr.includes(":"), "TCP listener must also expose tcpAddr");
  } else {
    assert(listener.tls === true, "TLS listener tls flag must be true");
  }

  await fetch("/socket-ready", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ mode, tcpAddr: listener.tcpAddr, publicURL: listener.publicURL }),
  });

  if (mixed) {
    const raw = await listener.accept();
    assert(raw !== null, "expected raw TCP connection");
    assert(raw.endpoint.tls === false && raw.endpoint.tcpAddr === listener.tcpAddr, "raw endpoint must identify the TCP stream");
    const payload = await readAll(raw.readable);
    const writer = raw.writable.getWriter();
    await writer.write(payload);
    await writer.close();
    await raw.closed;
  }

  const conn = await listener.accept();
  assert(conn !== null, "expected TLS connection");
  assert(conn.endpoint.tls === true && conn.endpoint.publicURL === listener.publicURL, "HTTPS endpoint must identify the TLS stream");
  assert(listener.tls === !mixed, "accepted TLS stream must not change the listener mode");
  const reader = conn.readable.getReader();
  let headerText = "";
  const decoder = new TextDecoder();
  while (!headerText.includes("\r\n\r\n")) {
    const { value, done } = await reader.read();
    if (done) break;
    headerText += decoder.decode(value, { stream: true });
  }

  const body = "portal-core-tls-ok";
  const response =
    "HTTP/1.1 200 OK\r\n" +
    "Content-Type: text/plain; charset=utf-8\r\n" +
    "Content-Length: " + body.length + "\r\n" +
    "Connection: close\r\n\r\n" +
    body;
  const writer = conn.writable.getWriter();
  await writer.write(new TextEncoder().encode(response));
  let tlsWriterCloseError = null;
  try {
    await writer.close();
  } catch (err) {
    tlsWriterCloseError = err;
  }
  assert(/half-close is unsupported/.test(String(tlsWriterCloseError?.message ?? tlsWriterCloseError)), "TLS writer.close() must reject because half-close is unsupported: " + String(tlsWriterCloseError));
  await reader.cancel();
  reader.releaseLock();
  const tlsClosed = conn.closed.then(() => "settled", () => "settled");
  const tlsOutcome = await Promise.race([
    tlsClosed,
    new Promise((resolve) => setTimeout(() => resolve("timed-out"), 3000)),
  ]);
  assert(tlsOutcome === "settled", "TLS connection must settle after rejected writer half-close");
  assert(conn.isClosed === true, "TLS connection must transition to closed without explicit close");

  const secondConn = await listener.accept();
  assert(secondConn !== null, "expected second TLS connection");
  assert(secondConn.endpoint.tls === true, "second HTTPS endpoint must identify the TLS stream");
  const secondReader = secondConn.readable.getReader();
  let secondRequestText = "";
  while (!secondRequestText.includes("\r\n\r\n")) {
    const { value, done } = await secondReader.read();
    assert(!done, "missing second request headers");
    secondRequestText += decoder.decode(value, { stream: true });
  }
  await secondReader.cancel();
  secondReader.releaseLock();
  assert(secondRequestText.includes("GET /marker"), "second TLS connection must request GET /marker: " + secondRequestText);
  const secondWriter = secondConn.writable.getWriter();
  await secondWriter.write(new TextEncoder().encode(response));
  let secondTlsWriterCloseError = null;
  try {
    await secondWriter.close();
  } catch (err) {
    secondTlsWriterCloseError = err;
  }
  assert(/half-close is unsupported/.test(String(secondTlsWriterCloseError?.message ?? secondTlsWriterCloseError)), "second TLS writer.close() must reject because half-close is unsupported: " + String(secondTlsWriterCloseError));
  const secondTlsClosed = secondConn.closed.then(() => "settled", () => "settled");
  const secondTlsOutcome = await Promise.race([
    secondTlsClosed,
    new Promise((resolve) => setTimeout(() => resolve("timed-out"), 3000)),
  ]);
  assert(secondTlsOutcome === "settled", "second TLS connection must settle after rejected writer half-close");
  assert(secondConn.isClosed === true, "second TLS connection must transition to closed without explicit close");

  await fetch("/wait-client-done");
  await listener.close();
  await listener.closed;
  await fetch("/socket-done", { method: "POST" });
}

(async () => {
  const params = new URLSearchParams(window.location.search);
  const mode = params.get("mode") || "core-tcp";
  const relayURL = params.get("relay") || window.location.origin;
  await bootPortalWasm(relayURL);
  if (mode === "core-tcp") {
    await runCoreTCPMode();
  } else if (mode === "backpressure") {
    await runBackpressureMode();
  } else if (mode === "lease-loss") {
    await runLeaseLossMode();
  } else if (mode === "strict-csp") {
    await runStrictCSPMode(relayURL);
  } else if (mode === "keyless-tls" || mode === "mixed-tcp-tls") {
    await runKeylessTLSMode(mode);
  } else {
    throw new Error("unknown socket mode: " + mode);
  }
})().catch((err) => {
  fetch("/browser-error", { method: "POST", body: String(err?.stack ?? err) });
});
`

type browserSocketReady struct {
	Mode          string `json:"mode"`
	TCPAddr       string `json:"tcpAddr"`
	SecondTCPAddr string `json:"secondTCPAddr"`
	PublicURL     string `json:"publicURL"`
	err           error
}

type browserSocketHarness struct {
	relay        *portal.Server
	sniAddr      string
	certPath     string
	ready        browserSocketReady
	armedCh      <-chan struct{}
	doneCh       <-chan error
	finish       func()
	awaitDone    func()
	browserLog   func() string
	shutdownOnce sync.Once
}

func (h *browserSocketHarness) waitArmed(t *testing.T) {
	t.Helper()
	select {
	case <-h.armedCh:
	case err := <-h.doneCh:
		t.Fatalf("browser failed before armed: %v", err)
	case <-time.After(15 * time.Second):
		t.Fatalf("timed out waiting for browser active streams to be armed; log=%s", h.browserLog())
	}
}

func (h *browserSocketHarness) shutdownRelayNow() {
	h.shutdownOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = h.relay.Shutdown(ctx)
		_ = h.relay.Wait()
	})
}

func TestBrowserWASMSocketCore(t *testing.T) {
	wasmPath := filepath.Join("..", "cmd", "relay-server", "dist", "tunnel", "portal-js-wasm.wasm")
	socketsJSPath := filepath.Join("..", "cmd", "relay-server", "dist", "tunnel", "portal-sockets.js")
	wasmExecPath := filepath.Join("..", "cmd", "relay-server", "dist", "tunnel", "wasm_exec.js")
	for _, p := range []string{wasmPath, socketsJSPath, wasmExecPath} {
		if _, err := os.Stat(p); err != nil {
			t.Skipf("browser artifact %s is not built; run make build-wasm", p)
		}
	}
	browser := requireBrowser(t)

	t.Run("raw_tcp_binary_half_close_and_concurrent", func(t *testing.T) {
		h := startBrowserSocketHarness(t, browser, wasmPath, socketsJSPath, wasmExecPath, "core-tcp", true)

		// 1. Arbitrary binary bytes (0x00..0xFF repeated) over half-closed TCP.
		binPayload := make([]byte, 256*4)
		for i := range binPayload {
			binPayload[i] = byte(i)
		}
		gotBin := exchangeHalfClosedTCPBytes(t, h.ready.TCPAddr, [][]byte{binPayload[:300], binPayload[300:]})
		wantBin := append([]byte("echo:"), binPayload...)
		if !bytes.Equal(gotBin, wantBin) {
			t.Fatalf("binary round-trip mismatch: got len=%d, want len=%d", len(gotBin), len(wantBin))
		}

		// 2. Large (> 256 KiB read window) payload.
		largePayload := bytes.Repeat([]byte("0123456789abcdef"), (512*1024)/16)
		gotLarge := exchangeHalfClosedTCPBytes(t, h.ready.TCPAddr, [][]byte{largePayload[:64*1024], largePayload[64*1024:]})
		wantLarge := append([]byte("echo:"), largePayload...)
		if !bytes.Equal(gotLarge, wantLarge) {
			t.Fatalf("large payload mismatch: got len=%d, want len=%d", len(gotLarge), len(wantLarge))
		}

		// 3. Four concurrent connections.
		var wg sync.WaitGroup
		errs := make(chan error, 4)
		for i := range 4 {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				msg := []byte(fmt.Sprintf("concurrent-worker-%d-payload", idx))
				got := exchangeHalfClosedTCPBytes(t, h.ready.TCPAddr, [][]byte{msg})
				want := append([]byte("echo:"), msg...)
				if !bytes.Equal(got, want) {
					errs <- fmt.Errorf("worker %d mismatch: got %q, want %q", idx, got, want)
				}
			}(i)
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Fatal(err)
		}

		// 4. Cancelled read stream while write side still replies cleanly.
		discardPayload := bytes.Repeat([]byte("x"), 320*1024)
		gotCancel := exchangeCancelledReadTCP(t, h.ready.TCPAddr, discardPayload)
		if gotCancel != "cancelled-read-ok" {
			t.Fatalf("cancelled-read reply = %q, want %q", gotCancel, "cancelled-read-ok")
		}

		gotDrain := exchangeHalfClosedTCPBytes(t, h.ready.TCPAddr, [][]byte{[]byte("drain-eof-payload")})
		if string(gotDrain) != "drain-eof-ok" {
			t.Fatalf("drain-eof reply = %q, want %q", string(gotDrain), "drain-eof-ok")
		}

		gotFailedWrite := exchangeFailedWriteThenEOFTCP(t, h, []byte("write-fail-one|"), []byte("write-fail-two"))
		if len(gotFailedWrite) != 0 {
			t.Fatalf("failed-write reply = %q, want empty", string(gotFailedWrite))
		}

		h.finish()
	})

	t.Run("slow_peer_backpressure_and_concurrent_writes", func(t *testing.T) {
		h := startBrowserSocketHarness(t, browser, wasmPath, socketsJSPath, wasmExecPath, "backpressure", true)

		conn, err := net.DialTimeout("tcp", h.ready.TCPAddr, 10*time.Second)
		if err != nil {
			t.Fatalf("dial relay TCP %s: %v", h.ready.TCPAddr, err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(20 * time.Second))

		// Intentionally stall before reading so the browser's 1 MiB concurrent writes
		// exercise backpressure across the 256 KiB write admission window.
		time.Sleep(150 * time.Millisecond)

		got, err := io.ReadAll(conn)
		if err != nil {
			t.Fatalf("read backpressure payload: %v", err)
		}
		const wantLen = 1024 * 1024
		if len(got) != wantLen {
			t.Fatalf("backpressure payload len = %d, want %d", len(got), wantLen)
		}
		want := make([]byte, wantLen)
		for i := range want {
			want[i] = byte((i*31 + 7) & 0xff)
		}
		if sha256.Sum256(got) != sha256.Sum256(want) {
			t.Fatal("backpressure payload digest mismatch")
		}

		h.finish()
	})

	t.Run("listener_shutdown_and_lease_loss_propagation", func(t *testing.T) {
		h := startBrowserSocketHarness(t, browser, wasmPath, socketsJSPath, wasmExecPath, "lease-loss", true)

		// Active stream on listener1, and active stream on listener2.
		conn1Active, err := net.DialTimeout("tcp", h.ready.TCPAddr, 10*time.Second)
		if err != nil {
			t.Fatalf("dial listener1 active TCP %s: %v", h.ready.TCPAddr, err)
		}
		defer conn1Active.Close()
		conn2Active, err := net.DialTimeout("tcp", h.ready.SecondTCPAddr, 10*time.Second)
		if err != nil {
			t.Fatalf("dial listener2 active TCP %s: %v", h.ready.SecondTCPAddr, err)
		}
		defer conn2Active.Close()

		h.waitArmed(t)

		// Abruptly shut down the relay server to trigger unexpected disconnect on listener2.
		h.shutdownRelayNow()
		h.awaitDone()
	})

	for _, tc := range []struct {
		name, mode string
		rawTCP     bool
	}{
		{"keyless_tls_stream", "keyless-tls", false},
		{"tcp_and_keyless_tls_stream", "mixed-tcp-tls", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := startBrowserSocketHarness(t, browser, wasmPath, socketsJSPath, wasmExecPath, tc.mode, tc.rawTCP)
			if tc.rawTCP {
				payload := []byte("raw-before-https")
				if got := exchangeHalfClosedTCPBytes(t, h.ready.TCPAddr, [][]byte{payload}); !bytes.Equal(got, payload) {
					t.Fatalf("raw TCP reply = %q, want %q", got, payload)
				}
			}

			body, ok := tenantGet(h.sniAddr, h.certPath, h.ready.PublicURL)
			if !ok || body != "portal-core-tls-ok" {
				t.Fatalf("keyless TLS stream response = %q, ok=%v, want %q", body, ok, "portal-core-tls-ok")
			}

			body, ok = tenantGet(h.sniAddr, h.certPath, h.ready.PublicURL)
			if !ok || body != "portal-core-tls-ok" {
				t.Fatalf("response after TLS read cancellation = %q, ok=%v", body, ok)
			}
			h.finish()
		})
	}

	t.Run("strict_csp_two_script_boot", func(t *testing.T) {
		h := startBrowserSocketHarness(t, browser, wasmPath, socketsJSPath, wasmExecPath, "strict-csp", true)
		body, ok := tenantGet(h.sniAddr, h.certPath, h.ready.PublicURL)
		if !ok || body != "strict-csp-ok" {
			t.Fatalf("restarted strict CSP tunnel response = %q, ok=%v", body, ok)
		}
		h.finish()
	})
}

func startBrowserSocketHarness(
	t *testing.T,
	browser, wasmPath, socketsJSPath, wasmExecPath, mode string,
	enableRawTCP bool,
) *browserSocketHarness {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	t.Cleanup(cancel)

	port := harnessPort(t, "127.0.0.1")
	minRawPort := harnessPort(t, "127.0.0.1")
	stateDir := t.TempDir()
	sniAddr := "127.0.0.1:" + strconv.Itoa(port)
	relayURL := "https://" + sniAddr

	readyCh := make(chan browserSocketReady, 1)
	doneCh := make(chan error, 2)
	armedCh := make(chan struct{}, 1)
	progressCh := make(chan string, 32)
	clientDone := make(chan struct{})
	var closeClientDone sync.Once
	t.Cleanup(func() { closeClientDone.Do(func() { close(clientDone) }) })

	controlMux := http.NewServeMux()
	controlMux.HandleFunc("GET /wait-client-done", func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-clientDone:
			w.WriteHeader(http.StatusNoContent)
		case <-r.Context().Done():
		}
	})
	controlMux.HandleFunc("GET /browser-sockets", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.URL.Query().Get("mode") == "strict-csp" {
			_, _ = w.Write([]byte(browserSocketsStrictCSPPage))
		} else {
			_, _ = w.Write([]byte(browserSocketsPage))
		}
	})
	controlMux.HandleFunc("GET /browser-sockets-app.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		_, _ = w.Write([]byte(browserSocketsAppJS))
	})
	controlMux.HandleFunc("GET /portal-sockets.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		http.ServeFile(w, r, socketsJSPath)
	})
	controlMux.HandleFunc("GET /wasm_exec.js", func(w http.ResponseWriter, r *http.Request) {
		http.ServeFile(w, r, wasmExecPath)
	})
	controlMux.HandleFunc("GET /portal-js-wasm.wasm", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/wasm")
		http.ServeFile(w, r, wasmPath)
	})
	controlMux.HandleFunc("POST /socket-ready", func(w http.ResponseWriter, r *http.Request) {
		var payload browserSocketReady
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			readyCh <- browserSocketReady{err: fmt.Errorf("decode socket-ready: %w", err)}
		} else {
			readyCh <- payload
		}
		w.WriteHeader(http.StatusNoContent)
	})
	controlMux.HandleFunc("POST /armed", func(w http.ResponseWriter, _ *http.Request) {
		select {
		case armedCh <- struct{}{}:
		default:
		}
		w.WriteHeader(http.StatusNoContent)
	})
	controlMux.HandleFunc("POST /progress", func(w http.ResponseWriter, r *http.Request) {
		var message bytes.Buffer
		_, _ = message.ReadFrom(http.MaxBytesReader(w, r.Body, 4096))
		select {
		case progressCh <- message.String():
		default:
		}
		w.WriteHeader(http.StatusNoContent)
	})
	controlMux.HandleFunc("POST /socket-done", func(w http.ResponseWriter, _ *http.Request) {
		doneCh <- nil
		w.WriteHeader(http.StatusNoContent)
	})
	controlMux.HandleFunc("POST /browser-error", func(w http.ResponseWriter, r *http.Request) {
		var message bytes.Buffer
		_, _ = message.ReadFrom(http.MaxBytesReader(w, r.Body, 64<<10))
		err := fmt.Errorf("browser socket script failed: %s", message.String())
		select {
		case readyCh <- browserSocketReady{err: err}:
		default:
		}
		select {
		case doneCh <- err:
		default:
		}
		w.WriteHeader(http.StatusNoContent)
	})

	controlServer := httptest.NewServer(controlMux)
	t.Cleanup(controlServer.Close)

	cfg := portal.ServerConfig{
		PortalURL:     relayURL,
		StateDir:      stateDir,
		SNIListenAddr: sniAddr,
		SNIPort:       port,
	}
	if enableRawTCP {
		cfg.MinPort = minRawPort
		cfg.MaxPort = minRawPort + 16
	}
	relay, err := portal.NewServer(cfg)
	if err != nil {
		t.Fatalf("create relay: %v", err)
	}
	if enableRawTCP {
		if err := relay.SetTransportPolicy(false, 0, true, 0); err != nil {
			t.Fatalf("enable raw TCP transport: %v", err)
		}
	}
	baseHandler := relayHandler(relay, http.NewServeMux())
	corsHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "*")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		baseHandler.ServeHTTP(w, r)
	})
	if err := relay.Start(ctx, corsHandler); err != nil {
		t.Fatalf("start relay: %v", err)
	}

	h := &browserSocketHarness{
		relay:    relay,
		sniAddr:  sniAddr,
		certPath: filepath.Join(stateDir, "fullchain.pem"),
		armedCh:  armedCh,
		doneCh:   doneCh,
	}
	t.Cleanup(h.shutdownRelayNow)

	logFile, err := os.Create(filepath.Join(t.TempDir(), "browser.log"))
	if err != nil {
		t.Fatalf("create browser log: %v", err)
	}
	t.Cleanup(func() { _ = logFile.Close() })

	pageURL := controlServer.URL + "/browser-sockets?mode=" + url.QueryEscape(mode) + "&relay=" + url.QueryEscape(relayURL)
	browserDone, browserErr := launchSmokeBrowser(t, ctx, browser, pageURL, logFile)

	var ready browserSocketReady
	waitBrowser := browserDone
waitReady:
	for {
		select {
		case ready = <-readyCh:
			break waitReady
		case <-waitBrowser:
			if *browserErr != nil {
				t.Fatalf("browser exited before socket became ready: %v; log=%s", *browserErr, readBrowserLog(logFile.Name()))
			}
			waitBrowser = nil
		case <-ctx.Done():
			t.Fatalf("socket mode %q did not become ready: %v; log=%s", mode, ctx.Err(), readBrowserLog(logFile.Name()))
		}
	}
	if ready.err != nil {
		t.Fatal(ready.err)
	}

	h.ready = ready
	h.browserLog = func() string { return readBrowserLog(logFile.Name()) }
	h.awaitDone = func() { awaitBrowserSocketDone(t, doneCh, progressCh) }
	h.finish = func() {
		closeClientDone.Do(func() { close(clientDone) })
		awaitBrowserSocketDone(t, doneCh, progressCh)
	}
	return h
}

func exchangeHalfClosedTCPBytes(t *testing.T, addr string, chunks [][]byte) []byte {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		t.Fatalf("dial relay TCP %s: %v", addr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	for _, chunk := range chunks {
		if _, err := conn.Write(chunk); err != nil {
			t.Fatalf("write TCP chunk to %s: %v", addr, err)
		}
	}
	tcpConn, ok := conn.(*net.TCPConn)
	if !ok {
		t.Fatalf("expected *net.TCPConn, got %T", conn)
	}
	if err := tcpConn.CloseWrite(); err != nil {
		t.Fatalf("half-close TCP write to %s: %v", addr, err)
	}
	reply, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read TCP reply from %s: %v", addr, err)
	}
	return reply
}

func exchangeCancelledReadTCP(t *testing.T, addr string, payload []byte) string {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		t.Fatalf("dial relay TCP %s: %v", addr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	writeDone := make(chan struct{})
	go func() {
		defer close(writeDone)
		_, _ = conn.Write(payload)
		if tcpConn, ok := conn.(*net.TCPConn); ok {
			_ = tcpConn.CloseWrite()
		}
	}()
	reply, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read cancelled-read TCP reply from %s: %v", addr, err)
	}
	<-writeDone
	return string(reply)
}

func exchangeFailedWriteThenEOFTCP(t *testing.T, h *browserSocketHarness, payload1, payload2 []byte) []byte {
	t.Helper()
	addr := h.ready.TCPAddr
	conn, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		t.Fatalf("dial relay TCP %s: %v", addr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err := conn.Write(payload1); err != nil {
		t.Fatalf("write first failed-write TCP chunk to %s: %v", addr, err)
	}
	h.waitArmed(t)
	if _, err := conn.Write(payload2); err != nil {
		t.Fatalf("write second failed-write TCP chunk to %s: %v", addr, err)
	}
	tcpConn, ok := conn.(*net.TCPConn)
	if !ok {
		t.Fatalf("expected *net.TCPConn, got %T", conn)
	}
	if err := tcpConn.CloseWrite(); err != nil {
		t.Fatalf("half-close TCP write to %s: %v", addr, err)
	}
	reply, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read failed-write TCP reply from %s: %v", addr, err)
	}
	return reply
}

func awaitBrowserSocketDone(t *testing.T, done <-chan error, progress <-chan string) {
	t.Helper()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(15 * time.Second):
		var stages []string
		for {
			select {
			case stage := <-progress:
				stages = append(stages, stage)
			default:
				t.Fatalf("timed out waiting for browser socket server clean shutdown; progress=%q", stages)
			}
		}
	}
}
