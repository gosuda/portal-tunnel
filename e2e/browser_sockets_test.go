package e2e_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/gosuda/portal-tunnel/v2/portal"
)

const browserSocketsPage = `<!doctype html>
<meta http-equiv="Content-Security-Policy" content="default-src 'self'; connect-src 'self' wss:; script-src 'self' 'wasm-unsafe-eval'">
<script src="/portal-sockets.js"></script>
<script src="/wasm_exec.js"></script>
<script src="/browser-sockets-app.js"></script>`

const browserSocketsAppJS = `"use strict";

window.addEventListener("error", (event) => {
  fetch("/browser-error", { method: "POST", body: String(event?.error?.stack ?? event?.message ?? event) });
});
window.addEventListener("unhandledrejection", (event) => {
  fetch("/browser-error", { method: "POST", body: String(event?.reason?.stack ?? event?.reason ?? event) });
});

function uleb(v) {
  const out = [];
  let n = v >>> 0;
  do {
    let b = n & 0x7f;
    n >>>= 7;
    if (n !== 0) b |= 0x80;
    out.push(b);
  } while (n !== 0);
  return out;
}

function sleb(v) {
  const out = [];
  let n = v | 0;
  let more = true;
  while (more) {
    let b = n & 0x7f;
    n >>= 7;
    if ((n === 0 && (b & 0x40) === 0) || (n === -1 && (b & 0x40) !== 0)) {
      more = false;
    } else {
      b |= 0x80;
    }
    out.push(b);
  }
  return out;
}

function wasmStr(s) {
  const bytes = Array.from(new TextEncoder().encode(s));
  return [...uleb(bytes.length), ...bytes];
}

function wasmVec(items) {
  return [...uleb(items.length), ...items.flat()];
}

function wasmSec(id, payload) {
  return [id, ...uleb(payload.length), ...payload];
}

// Builds a real WebAssembly binary module importing wasi_snapshot_preview1
// sock_accept, sock_recv, sock_send, sock_shutdown, and fd_close.
// It accepts connections on a pre-opened listening socket FD, uppercases ASCII
// letters in WASM linear memory, echoes them back, and half-closes on EOF.
function buildWasiPreview1UpperEchoWasm() {
  const I32 = 0x7f;
  const types = wasmVec([
    [0x60, 3, I32, I32, I32, 1, I32],
    [0x60, 6, I32, I32, I32, I32, I32, I32, 1, I32],
    [0x60, 5, I32, I32, I32, I32, I32, 1, I32],
    [0x60, 2, I32, I32, 1, I32],
    [0x60, 1, I32, 1, I32],
  ]);

  const mod = "wasi_snapshot_preview1";
  const imports = wasmVec([
    [...wasmStr(mod), ...wasmStr("sock_accept"), 0x00, 0],
    [...wasmStr(mod), ...wasmStr("sock_recv"), 0x00, 1],
    [...wasmStr(mod), ...wasmStr("sock_send"), 0x00, 2],
    [...wasmStr(mod), ...wasmStr("sock_shutdown"), 0x00, 3],
    [...wasmStr(mod), ...wasmStr("fd_close"), 0x00, 4],
  ]);

  const funcs = wasmVec([[4], [4]]);
  const memories = wasmVec([[0x00, 1]]);
  const exportsSec = wasmVec([
    [...wasmStr("memory"), 0x02, 0],
    [...wasmStr("try_accept"), 0x00, 5],
    [...wasmStr("step_echo_upper"), 0x00, 6],
  ]);

  const tryAcceptInstructions = [
    0x20, 0,          // local.get 0 (listen_fd)
    0x41, ...sleb(0), // flags = 0
    0x41, ...sleb(0), // ro_fd_ptr = 0
    0x10, 0,          // call sock_accept
    0x21, 1,          // local.set 1 (rc)
    0x20, 1,          // local.get 1
    0x04, 0x40,       // if
      0x41, ...sleb(0),
      0x20, 1,
      0x6b,           // 0 - rc
      0x0f,           // return
    0x0b,             // end
    0x41, ...sleb(0),
    0x28, 2, 0,       // i32.load offset=0
    0x0b,             // end func
  ];
  const tryAcceptBody = [...wasmVec([[1, I32]]), ...tryAcceptInstructions];

  const stepInstructions = [
    0x41, ...sleb(16), 0x41, ...sleb(64), 0x36, 2, 0,   // mem32[16] = 64
    0x41, ...sleb(20), 0x41, ...sleb(1024), 0x36, 2, 0, // mem32[20] = 1024
    0x20, 0,
    0x41, ...sleb(16),
    0x41, ...sleb(1),
    0x41, ...sleb(0),
    0x41, ...sleb(24),
    0x41, ...sleb(28),
    0x10, 1,          // call sock_recv
    0x21, 1,
    0x20, 1,
    0x04, 0x40,
      0x41, ...sleb(0), 0x20, 1, 0x6b, 0x0f,
    0x0b,
    0x41, ...sleb(24), 0x28, 2, 0, 0x21, 2, // n = mem32[24]
    0x20, 2, 0x45,    // n == 0 (EOF)
    0x04, 0x40,
      0x20, 0, 0x41, ...sleb(2), 0x10, 3, 0x1a, // sock_shutdown(fd, SHUT_WR)
      0x20, 0, 0x10, 4, 0x1a,                   // fd_close(fd)
      0x41, ...sleb(0), 0x0f,
    0x0b,
    0x41, ...sleb(0), 0x21, 3, // i = 0
    0x02, 0x40,       // block
      0x03, 0x40,     // loop
        0x20, 3, 0x20, 2, 0x4f, 0x0d, 1, // br_if 1 if i >= n
        0x41, ...sleb(64), 0x20, 3, 0x6a, 0x2d, 0, 0, 0x21, 4, // ch = mem8[64+i]
        0x20, 4, 0x41, ...sleb(97), 0x4f,
        0x20, 4, 0x41, ...sleb(122), 0x4d,
        0x71,
        0x04, 0x40,
          0x41, ...sleb(64), 0x20, 3, 0x6a,
          0x20, 4, 0x41, ...sleb(32), 0x6b,
          0x3a, 0, 0, // mem8[64+i] = ch - 32
        0x0b,
        0x20, 3, 0x41, ...sleb(1), 0x6a, 0x21, 3, // i += 1
        0x0c, 0,      // br 0
      0x0b,
    0x0b,
    0x41, ...sleb(16), 0x41, ...sleb(64), 0x36, 2, 0,
    0x41, ...sleb(20), 0x20, 2, 0x36, 2, 0,
    0x20, 0,
    0x41, ...sleb(16),
    0x41, ...sleb(1),
    0x41, ...sleb(0),
    0x41, ...sleb(32),
    0x10, 2,          // call sock_send
    0x21, 1,
    0x20, 1,
    0x04, 0x40,
      0x41, ...sleb(0), 0x20, 1, 0x6b, 0x0f,
    0x0b,
    0x41, ...sleb(32), 0x28, 2, 0,
    0x0b,
  ];
  const stepBody = [...wasmVec([[4, I32]]), ...stepInstructions];

  const code = wasmVec([
    [...uleb(tryAcceptBody.length), ...tryAcceptBody],
    [...uleb(stepBody.length), ...stepBody],
  ]);

  return new Uint8Array([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...wasmSec(1, types),
    ...wasmSec(2, imports),
    ...wasmSec(3, funcs),
    ...wasmSec(5, memories),
    ...wasmSec(7, exportsSec),
    ...wasmSec(10, code),
  ]);
}

function assert(cond, msg) {
  if (!cond) throw new Error("Assertion failed: " + msg);
}

async function bootPortalWasm() {
  const go = new Go();
  const result = await WebAssembly.instantiateStreaming(fetch("/portal-js-wasm.wasm"), go.importObject);
  void go.run(result.instance);
  for (let attempt = 0; attempt < 200; attempt += 1) {
    if (window.portalTunnel) break;
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  if (!window.portalTunnel) throw new Error("portalTunnel was not installed");
  window.portalTunnel.configure({ relayURL: window.location.origin });
}

async function runDirectSocketsMode() {
  const { TCPSocket, TCPServerSocket, UDPSocket } = window.portalTunnel.installDirectSockets();
  assert(window.TCPServerSocket === TCPServerSocket, "TCPServerSocket installed on window");

  let threwInvalidIP = false;
  try {
    new TCPServerSocket("not-an-ip");
  } catch (err) {
    threwInvalidIP = err instanceof TypeError;
  }
  assert(threwInvalidIP, "invalid IP must throw TypeError");

  let threwIPv6Only = false;
  try {
    new TCPServerSocket("127.0.0.1", { ipv6Only: true });
  } catch (err) {
    threwIPv6Only = err instanceof TypeError;
  }
  assert(threwIPv6Only, "ipv6Only with IPv4 address must throw TypeError");

  let outboundRejected = false;
  try {
    await new TCPSocket("127.0.0.1", 80).opened;
  } catch (err) {
    outboundRejected = err && err.name === "NotSupportedError";
  }
  assert(outboundRejected, "outbound TCPSocket must reject with NotSupportedError");

  let udpRejected = false;
  try {
    await new UDPSocket({ remoteAddress: "127.0.0.1", remotePort: 53 }).opened;
  } catch (err) {
    udpRejected = err && err.name === "NotSupportedError";
  }
  assert(udpRejected, "UDPSocket must reject with NotSupportedError");

  // Pre-open close() must resolve .closed cleanly and release localPort 8080.
  const abortedServer = new TCPServerSocket("0.0.0.0", { localPort: 8080 });
  await abortedServer.close();
  await abortedServer.closed;

  // Verify IPv6 "::" with ipv6Only: true is accepted and cleans up cleanly.
  const v6Aborted = new TCPServerSocket("::", { localPort: 8089, ipv6Only: true });
  await v6Aborted.close();

  const server = new TCPServerSocket("0.0.0.0", { localPort: 8080, backlog: 16 });
  const openInfo = await server.opened;
  assert(openInfo.localAddress === "0.0.0.0" && openInfo.localPort === 8080, "bound localAddress/localPort");
  assert(Boolean(openInfo.tcpAddr), "relay allocated tcpAddr");

  let portInUseRejected = false;
  try {
    await new TCPServerSocket("0.0.0.0", { localPort: 8080 }).opened;
  } catch (err) {
    portInUseRejected = err && err.code === "EADDRINUSE";
  }
  assert(portInUseRejected, "duplicate localPort must reject with EADDRINUSE");

  const acceptReader = openInfo.readable.getReader();
  const handleAccepted = async (clientSocket, idx) => {
    const connInfo = await clientSocket.opened;
    const reader = connInfo.readable.getReader();
    const writer = connInfo.writable.getWriter();
    if (idx === 3) {
      // Connection 4: cancel readable early while remote peer sends > 256 KiB,
      // verifying read-window credits are still returned after shutdownRead().
      const first = await reader.read();
      assert(!first.done && first.value.byteLength > 0, "read first chunk before cancel");
      await reader.cancel();
      await writer.write(new TextEncoder().encode("iwa-cancelled-read-ok"));
      await writer.close();
      return;
    }
    const decoder = new TextDecoder();
    let requestText = "";
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      requestText += decoder.decode(value, { stream: true });
    }
    requestText += decoder.decode();
    await writer.write(new TextEncoder().encode("iwa-reply:" + requestText));
    await writer.close();
    await clientSocket.closed;
  };

  const serveDone = (async () => {
    for (let i = 0; i < 4; i += 1) {
      const { value: clientSocket, done } = await acceptReader.read();
      assert(!done && clientSocket instanceof TCPSocket, "accepted TCPSocket instance");
      await handleAccepted(clientSocket, i);
    }
    acceptReader.releaseLock();
    await fetch("/wait-client-done");
    await server.close();
    await server.closed;
  })();

  await fetch("/socket-ready", {
    method: "POST",
    body: JSON.stringify({ mode: "direct", tcpAddr: openInfo.tcpAddr }),
  });
  await serveDone;
  await fetch("/socket-done", { method: "POST", body: "ok" });
}

async function runNodeNetMode() {
  const net = window.portalTunnel.net;
  assert(net.isIP("127.0.0.1") === 4, "isIP v4");
  assert(net.isIP("::1") === 6, "isIP v6");
  assert(net.isIP("example.com") === 0, "isIP hostname");

  await new Promise((resolve, reject) => {
    const c = net.connect(80, "127.0.0.1");
    c.on("error", (err) => {
      if (err && err.code === "ENOTSUP") resolve();
      else reject(new Error("unexpected connect error: " + err));
    });
  });

  // Pre-listen close() must emit 'close' without emitting an uncaught 'error'.
  await new Promise((resolve) => {
    const aborted = net.createServer();
    aborted.listen(8095, "0.0.0.0");
    aborted.close(() => resolve());
  });

  let connectionIndex = 0;
  let serverClosedEmitted = false;
  let resolveServerClosed;
  const serverClosedPromise = new Promise((res) => { resolveServerClosed = res; });

  const server = net.createServer({ allowHalfOpen: true }, (socket) => {
    connectionIndex += 1;
    const idx = connectionIndex;
    socket.setNoDelay(true).setKeepAlive(true, 1000);

    if (idx === 1) {
      socket.setEncoding("utf8");
      socket.pause();
      let received = "";
      socket.on("data", (chunk) => {
        received += chunk;
      });
      socket.on("end", () => {
        socket.end("node-reply-1:" + received);
      });
      setTimeout(() => socket.resume(), 15);
    } else if (idx === 2) {
      // Streaming base64 across non-3-byte-aligned chunks + paused 'readable'/read() pull mode.
      socket.setEncoding("base64");
      let b64 = "";
      socket.on("readable", () => {
        let part;
        while ((part = socket.read()) !== null) {
          b64 += part;
        }
      });
      socket.on("end", () => {
        socket.end("node-b64:" + b64);
      });
    } else {
      // Connection 3: attach data listener AFTER a delay (verifying readableFlowing === null
      // buffers incoming data without dropping it), call server.close() while connection 3 is
      // still active (verifying server.close() drains active connections), and pipeline write+end.
      (async () => {
        assert(socket.readableFlowing === null, "initial readableFlowing must be null");
        server.close(() => {
          serverClosedEmitted = true;
          resolveServerClosed();
        });
        assert(server.listening === false && !serverClosedEmitted, "server.close() must wait for active socket");
        await new Promise((r) => setTimeout(r, 25));
        socket.setEncoding("utf8");
        let received = "";
        socket.on("data", (chunk) => {
          received += chunk;
          if (received.includes("\n")) {
            socket.write("node-reply-3a:");
            socket.end("node-reply-3b:" + received.trim());
          }
        });
      })().catch((err) => {
        fetch("/browser-error", { method: "POST", body: String(err?.stack ?? err) });
      });
    }
  });

  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "0.0.0.0", resolve);
  });

  const addr = server.address();
  assert(addr && addr.family === "IPv4" && addr.port > 0, "server.address() populated");
  assert(server.endpoints && server.endpoints.tcpAddr, "server.endpoints.tcpAddr populated");

  await fetch("/socket-ready", {
    method: "POST",
    body: JSON.stringify({ mode: "node-net", tcpAddr: server.endpoints.tcpAddr }),
  });

  await serverClosedPromise;
  await fetch("/socket-done", { method: "POST", body: "ok" });
}

async function runWasiSocketsMode() {
  const wasi = window.portalTunnel.wasi;
  const netHandle = wasi.imports["wasi:sockets/instance-network@0.2.2"].instanceNetwork();
  const { createTcpSocket } = wasi.imports["wasi:sockets/tcp-create-socket@0.2.2"];
  const { poll } = wasi.imports["wasi:io/poll@0.2.2"];
  const { resolveAddresses } = wasi.imports["wasi:sockets/ip-name-lookup@0.2.2"];
  const udpMod = wasi.imports["wasi:sockets/udp@0.2.2"];
  assert(
    typeof udpMod.IncomingDatagramStream === "function" && typeof udpMod.OutgoingDatagramStream === "function",
    "wasi:sockets/udp exports datagram stream resources"
  );
  const resolvedLocal = resolveAddresses(netHandle, "localhost");
  const firstLocal = resolvedLocal.resolveNextAddress();
  const secondLocal = resolvedLocal.resolveNextAddress();
  assert(
    firstLocal && firstLocal.tag === "ipv4" && secondLocal && secondLocal.tag === "ipv6" && resolvedLocal.resolveNextAddress() === undefined,
    "wasi ip-name-lookup resolves localhost ipv4 + ipv6"
  );
  resolvedLocal[Symbol.dispose]();

  // Verify WASI IPv6 address bind/format/release round-trip.
  const v6Sock = createTcpSocket("ipv6");
  v6Sock.startBind(netHandle, {
    tag: "ipv6",
    val: { port: 9099, flowInfo: 0, address: [0, 0, 0, 0, 0, 0, 0, 0], scopeId: 0 },
  });
  v6Sock.finishBind();
  assert(v6Sock.localAddress().tag === "ipv6" && v6Sock.localAddress().val.port === 9099, "wasi ipv6 localAddress");
  await v6Sock.close();

  const sock = createTcpSocket("ipv4");
  let invalidListenThrew = false;
  try {
    sock.startListen();
  } catch (err) {
    invalidListenThrew = err && err.payload === "invalid-state";
  }
  assert(invalidListenThrew, "startListen before bind must throw invalid-state");

  sock.setListenBacklogSize(32n);
  sock.startBind(netHandle, { tag: "ipv4", val: { port: 9000, address: [0, 0, 0, 0] } });
  sock.finishBind();
  const boundAddr = sock.localAddress();
  assert(boundAddr.tag === "ipv4" && boundAddr.val.port === 9000, "wasi bound port 9000");

  sock.startListen();
  while (true) {
    try {
      sock.finishListen();
      break;
    } catch (err) {
      assert(err && err.payload === "would-block", "expected would-block during finishListen, got " + err);
      await sock.subscribe().promise();
    }
  }
  assert(sock.isListening() === true, "sock.isListening() === true");

  let emptyAcceptWouldBlock = false;
  try {
    sock.accept();
  } catch (err) {
    emptyAcceptWouldBlock = err && err.payload === "would-block";
  }
  assert(emptyAcceptWouldBlock, "empty accept must throw would-block");

  // Also boot a real WebAssembly binary module using wasi_snapshot_preview1 sockets.
  const p1Host = await wasi.createPreview1SocketHost({ localPort: 9001 });
  const wasmBytes = buildWasiPreview1UpperEchoWasm();
  const { instance } = await WebAssembly.instantiate(wasmBytes, {
    wasi_snapshot_preview1: p1Host.wasi_snapshot_preview1,
  });
  p1Host.bindMemory(instance.exports.memory);

  const p2Done = (async () => {
    const listenPollable = sock.subscribe();
    while (poll([listenPollable]).length === 0) {
      await listenPollable.promise();
    }
    const [client, input, output] = sock.accept();
    assert(client.remoteAddress().tag === "ipv4", "client remoteAddress ipv4");

    const chunks = [];
    let total = 0;
    while (true) {
      const part = input.read(7n); // Exercise partial-chunk slicing across boundaries
      if (part.byteLength > 0) {
        chunks.push(part);
        total += part.byteLength;
        continue;
      }
      const inPoll = input.subscribe();
      await inPoll.promise();
      try {
        const next = input.read(7n);
        if (next.byteLength > 0) {
          chunks.push(next);
          total += next.byteLength;
        }
      } catch (err) {
        if (err && err.payload && err.payload.tag === "closed") break;
        throw err;
      }
    }
    const full = new Uint8Array(total);
    let off = 0;
    for (const c of chunks) {
      full.set(c, off);
      off += c.byteLength;
    }
    const reqStr = new TextDecoder().decode(full);
    assert(output.checkWrite() > 0n, "output.checkWrite() > 0n");
    output.blockingWriteAndFlush(new TextEncoder().encode("wasi-p2:" + reqStr));
    output[Symbol.dispose]();
    input[Symbol.dispose]();
    client[Symbol.dispose]();
  })();

  const p1Done = (async () => {
    let clientFd = -6;
    while (clientFd === -6) {
      await p1Host.waitReadable(p1Host.fd);
      clientFd = instance.exports.try_accept(p1Host.fd);
    }
    assert(clientFd >= 4, "wasi preview1 accepted fd >= 4, got " + clientFd);
    while (true) {
      const rc = instance.exports.step_echo_upper(clientFd);
      if (rc === 0) break;
      if (rc === -6) {
        await p1Host.waitReadable(clientFd);
        continue;
      }
      if (rc < 0) throw new Error("wasi preview1 step_echo_upper failed with errno " + (-rc));
    }
  })();

  await fetch("/socket-ready", {
    method: "POST",
    body: JSON.stringify({
      mode: "wasi",
      tcpAddr: sock.endpoints.tcpAddr,
      secondTCPAddr: p1Host.endpoints.tcpAddr,
    }),
  });

  await Promise.all([p2Done, p1Done]);
  await fetch("/wait-client-done");
  await Promise.all([sock.close(), p1Host.close()]);
  await fetch("/socket-done", { method: "POST", body: "ok" });
}

async function runNodeNetTLSMode() {
  // On a relay with raw TCP disabled, raw TCP WASI listen must fail terminally with access-denied.
  const wasi = window.portalTunnel.wasi;
  const netHandle = wasi.instanceNetwork.instanceNetwork();
  const deniedSock = wasi.tcpCreateSocket.createTcpSocket("ipv4");
  deniedSock.startBind(netHandle, { tag: "ipv4", val: { port: 8443, address: [0, 0, 0, 0] } });
  deniedSock.finishBind();
  deniedSock.startListen();
  let deniedCode = "";
  while (true) {
    try {
      deniedSock.finishListen();
      break;
    } catch (err) {
      if (err && err.payload === "would-block") {
        await deniedSock.subscribe().promise();
        continue;
      }
      deniedCode = err && err.payload;
      break;
    }
  }
  assert(deniedCode === "not-supported", "disabled raw TCP must map to not-supported, got " + deniedCode);

  const net = window.portalTunnel.createNodeNet({
    relayURL: window.location.origin,
    name: "wasm-net-http",
    tls: true,
  });
  const server = net.createServer((socket) => {
    socket.setEncoding("utf8");
    let rawReq = "";
    socket.on("data", (chunk) => {
      rawReq += chunk;
      if (rawReq.includes("\r\n\r\n")) {
        const body = "portal-node-net-tls-ok";
        socket.end(
          "HTTP/1.1 200 OK\r\n" +
          "Content-Type: text/plain; charset=utf-8\r\n" +
          "Content-Length: " + body.length + "\r\n" +
          "Connection: close\r\n\r\n" +
          body
        );
      }
    });
  });

  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(8443, "0.0.0.0", resolve);
  });

  await fetch("/socket-ready", {
    method: "POST",
    body: JSON.stringify({
      mode: "node-net-tls",
      publicURL: server.endpoints.publicURL,
    }),
  });
}

async function main() {
  await bootPortalWasm();
  const mode = new URLSearchParams(window.location.search).get("mode");
  if (mode === "direct") await runDirectSocketsMode();
  else if (mode === "node-net") await runNodeNetMode();
  else if (mode === "wasi") await runWasiSocketsMode();
  else if (mode === "node-net-tls") await runNodeNetTLSMode();
  else throw new Error("unknown mode: " + mode);
}

main().catch(async (error) => {
  await fetch("/browser-error", { method: "POST", body: String(error?.stack ?? error) });
});
`

type browserSocketReady struct {
	Mode          string `json:"mode"`
	TCPAddr       string `json:"tcpAddr"`
	SecondTCPAddr string `json:"secondTCPAddr"`
	PublicURL     string `json:"publicURL"`
	err           error
}

func TestBrowserWASMSocketAPIs(t *testing.T) {
	wasmPath := filepath.Join("..", "cmd", "relay-server", "dist", "tunnel", "portal-js-wasm.wasm")
	socketsJSPath := filepath.Join("..", "cmd", "relay-server", "dist", "tunnel", "portal-sockets.js")
	wasmExecPath := filepath.Join("..", "cmd", "relay-server", "dist", "tunnel", "wasm_exec.js")
	for _, p := range []string{wasmPath, socketsJSPath, wasmExecPath} {
		if _, err := os.Stat(p); err != nil {
			t.Skipf("browser artifact %s is not built; run make build-wasm", p)
		}
	}
	browser := requireBrowser(t)

	t.Run("iwa_direct_sockets", func(t *testing.T) {
		runBrowserSocketSubtest(t, browser, wasmPath, socketsJSPath, wasmExecPath, "direct", true, func(t *testing.T, _ string, _ string, ready browserSocketReady, finish func()) {
			largePayload := string(bytes.Repeat([]byte("0123456789abcdef"), (512*1024)/16)) // 512 KiB (> 256 KiB read window)
			for i, msg := range []string{"direct-chunk-1|direct-chunk-2", largePayload, "final-after-512k-payload"} {
				got := exchangeHalfClosedTCP(t, ready.TCPAddr, []string{msg[:12], msg[12:]})
				want := "iwa-reply:" + msg
				if got != want {
					t.Fatalf("connection %d reply len=%d, want len=%d", i+1, len(got), len(want))
				}
			}
			// Connection 4: stream 320 KiB (> 256 KiB read window) while server cancels readable early.
			discardPayload := bytes.Repeat([]byte("x"), 320*1024)
			got4 := exchangeCancelledReadTCP(t, ready.TCPAddr, discardPayload)
			if got4 != "iwa-cancelled-read-ok" {
				t.Fatalf("connection 4 reply = %q, want %q", got4, "iwa-cancelled-read-ok")
			}
			finish()
		})
	})

	t.Run("nodejs_net", func(t *testing.T) {
		runBrowserSocketSubtest(t, browser, wasmPath, socketsJSPath, wasmExecPath, "node-net", true, func(t *testing.T, _ string, _ string, ready browserSocketReady, finish func()) {
			utf8Msg := "hello-포털-🚀"
			// Split inside multi-byte UTF-8 sequences to verify streaming TextDecoder behavior.
			raw := []byte(utf8Msg)
			got1 := exchangeHalfClosedTCP(t, ready.TCPAddr, []string{string(raw[:7]), string(raw[7:])})
			if want1 := "node-reply-1:" + utf8Msg; got1 != want1 {
				t.Fatalf("node connection 1 reply = %q, want %q", got1, want1)
			}

			// Connection 2: split 4-byte input ("a" + "bcd") across delayed writes so streaming
			// base64 encoding exercises non-3-byte chunk remainder buffering + 'readable'/read().
			got2 := exchangeDelayedChunksTCP(t, ready.TCPAddr, []string{"a", "bcd"}, 15*time.Millisecond)
			if want2 := "node-b64:YWJjZA=="; got2 != want2 {
				t.Fatalf("node connection 2 base64 reply = %q, want %q", got2, want2)
			}

			// Connection 3: full-duplex (keep client->server open until server reply + FIN are read)
			// while server delays data listener attachment, calls server.close() mid-connection,
			// and pipelines write() + end().
			got3 := exchangeFullDuplexLineTCP(t, ready.TCPAddr, "ping-while-closing\n")
			if want3 := "node-reply-3a:node-reply-3b:ping-while-closing"; got3 != want3 {
				t.Fatalf("node connection 3 reply = %q, want %q", got3, want3)
			}
			finish()
		})
	})

	t.Run("wasi_sockets_preview2_and_preview1_wasm_binary", func(t *testing.T) {
		runBrowserSocketSubtest(t, browser, wasmPath, socketsJSPath, wasmExecPath, "wasi", true, func(t *testing.T, _ string, _ string, ready browserSocketReady, finish func()) {
			var wg sync.WaitGroup
			var p2Reply, p1Reply string
			wg.Add(2)
			go func() {
				defer wg.Done()
				p2Reply = exchangeHalfClosedTCP(t, ready.TCPAddr, []string{"rust-c-go-", "wasip2-payload"})
			}()
			go func() {
				defer wg.Done()
				p1Reply = exchangeHalfClosedTCP(t, ready.SecondTCPAddr, []string{"wasm-binary-", "ping-123"})
			}()
			wg.Wait()

			if want := "wasi-p2:rust-c-go-wasip2-payload"; p2Reply != want {
				t.Fatalf("wasi preview2 reply = %q, want %q", p2Reply, want)
			}
			if want := "WASM-BINARY-PING-123"; p1Reply != want {
				t.Fatalf("wasi preview1 binary reply = %q, want %q", p1Reply, want)
			}
			finish()
		})
	})

	t.Run("nodejs_net_over_keyless_tls", func(t *testing.T) {
		runBrowserSocketSubtest(t, browser, wasmPath, socketsJSPath, wasmExecPath, "node-net-tls", false, func(t *testing.T, sniAddr, certPath string, ready browserSocketReady, _ func()) {
			body, ok := tenantGet(sniAddr, certPath, ready.PublicURL)
			if !ok || body != "portal-node-net-tls-ok" {
				t.Fatalf("node net TLS response = %q, ok=%v, want %q", body, ok, "portal-node-net-tls-ok")
			}
		})
	})
}

func runBrowserSocketSubtest(
	t *testing.T,
	browser, wasmPath, socketsJSPath, wasmExecPath, mode string,
	enableRawTCP bool,
	verify func(t *testing.T, sniAddr, certPath string, ready browserSocketReady, finish func()),
) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	port := harnessPort(t, "127.0.0.1")
	minRawPort := harnessPort(t, "127.0.0.1")

	stateDir := t.TempDir()
	sniAddr := "127.0.0.1:" + strconv.Itoa(port)
	relayURL := "https://" + sniAddr

	readyCh := make(chan browserSocketReady, 1)
	doneCh := make(chan error, 2)
	clientDone := make(chan struct{})
	var closeClientDone sync.Once
	defer closeClientDone.Do(func() { close(clientDone) })
	mux := http.NewServeMux()
	mux.HandleFunc("GET /wait-client-done", func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-clientDone:
			w.WriteHeader(http.StatusNoContent)
		case <-r.Context().Done():
		}
	})
	mux.HandleFunc("GET /browser-sockets", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(browserSocketsPage))
	})
	mux.HandleFunc("GET /browser-sockets-app.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		_, _ = w.Write([]byte(browserSocketsAppJS))
	})
	mux.HandleFunc("GET /portal-sockets.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		http.ServeFile(w, r, socketsJSPath)
	})
	mux.HandleFunc("GET /wasm_exec.js", func(w http.ResponseWriter, r *http.Request) {
		http.ServeFile(w, r, wasmExecPath)
	})
	mux.HandleFunc("GET /portal-js-wasm.wasm", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/wasm")
		http.ServeFile(w, r, wasmPath)
	})
	mux.HandleFunc("POST /socket-ready", func(w http.ResponseWriter, r *http.Request) {
		var payload browserSocketReady
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			readyCh <- browserSocketReady{err: fmt.Errorf("decode socket-ready: %w", err)}
		} else {
			readyCh <- payload
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /socket-done", func(w http.ResponseWriter, _ *http.Request) {
		doneCh <- nil
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /browser-error", func(w http.ResponseWriter, r *http.Request) {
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
	if err := relay.Start(ctx, relayHandler(relay, mux)); err != nil {
		t.Fatalf("start relay: %v", err)
	}
	t.Cleanup(func() {
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutdownCancel()
		_ = relay.Shutdown(shutdownCtx)
		_ = relay.Wait()
	})

	logFile, err := os.Create(filepath.Join(t.TempDir(), "browser.log"))
	if err != nil {
		t.Fatalf("create browser log: %v", err)
	}
	t.Cleanup(func() { _ = logFile.Close() })
	browserDone, browserErr := launchSmokeBrowser(t, ctx, browser, relayURL+"/browser-sockets?mode="+mode, logFile)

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

	finish := func() {
		closeClientDone.Do(func() { close(clientDone) })
		awaitBrowserSocketDone(t, doneCh)
	}
	verify(t, sniAddr, filepath.Join(stateDir, "fullchain.pem"), ready, finish)
}

func exchangeHalfClosedTCP(t *testing.T, addr string, chunks []string) string {
	return exchangeDelayedChunksTCP(t, addr, chunks, 0)
}

func exchangeDelayedChunksTCP(t *testing.T, addr string, chunks []string, delay time.Duration) string {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		t.Fatalf("dial relay TCP %s: %v", addr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	for i, chunk := range chunks {
		if i > 0 && delay > 0 {
			time.Sleep(delay)
		}
		if _, err := conn.Write([]byte(chunk)); err != nil {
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
	return string(reply)
}

func exchangeFullDuplexLineTCP(t *testing.T, addr, line string) string {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		t.Fatalf("dial relay TCP %s: %v", addr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err := conn.Write([]byte(line)); err != nil {
		t.Fatalf("write full-duplex TCP line to %s: %v", addr, err)
	}
	reply, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read full-duplex TCP reply from %s: %v", addr, err)
	}
	return string(reply)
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

func awaitBrowserSocketDone(t *testing.T, done <-chan error) {
	t.Helper()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("timed out waiting for browser socket server clean shutdown")
	}
}
