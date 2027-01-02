package e2e_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/gosuda/portal-tunnel/v2/cmd/portal-tunnel/tunnel"
	"github.com/gosuda/portal-tunnel/v2/portal"
	"github.com/gosuda/portal-tunnel/v2/portal/direct"
	"github.com/gosuda/portal-tunnel/v2/portal/identity"
	"github.com/gosuda/portal-tunnel/v2/sdk/webupgrade"
	"github.com/gosuda/portal-tunnel/v2/types"
)

const testIVNPDestinationA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.b32.i2p"
const testIVNPDestinationB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbba.b32.i2p"

type switchableTCPProxy struct {
	ln      net.Listener
	target  string
	blocked atomic.Bool

	mu           sync.Mutex
	visitorConns map[net.Conn]struct{}
	allConns     map[net.Conn]struct{}
	wg           sync.WaitGroup
}

func startSwitchableTCPProxy(t *testing.T, listenAddr, targetAddr string) *switchableTCPProxy {
	t.Helper()
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		t.Fatalf("listen switchable proxy: %v", err)
	}
	p := &switchableTCPProxy{
		ln:           ln,
		target:       targetAddr,
		visitorConns: make(map[net.Conn]struct{}),
		allConns:     make(map[net.Conn]struct{}),
	}
	p.wg.Add(1)
	go p.serve()
	t.Cleanup(p.Close)
	return p
}

func (p *switchableTCPProxy) serve() {
	defer p.wg.Done()
	for {
		client, err := p.ln.Accept()
		if err != nil {
			return
		}
		_ = client.SetReadDeadline(time.Now().Add(3 * time.Second))
		head := make([]byte, 512)
		n, rErr := client.Read(head)
		_ = client.SetReadDeadline(time.Time{})
		if n <= 0 || rErr != nil {
			_ = client.Close()
			continue
		}
		head = head[:n]
		// Browser tenant requests carry *.localhost in TLS ClientHello SNI;
		// tunnel control/backhaul dials 127.0.0.1 (no .localhost SNI).
		isVisitor := bytes.Contains(head, []byte(".localhost"))
		if isVisitor && p.blocked.Load() {
			_ = client.Close()
			continue
		}
		upstream, err := net.DialTimeout("tcp", p.target, 3*time.Second)
		if err != nil {
			_ = client.Close()
			continue
		}
		if _, err := upstream.Write(head); err != nil {
			_ = client.Close()
			_ = upstream.Close()
			continue
		}
		p.track(client, isVisitor, true)
		p.track(upstream, isVisitor, true)
		p.wg.Add(2)
		go func() {
			defer p.wg.Done()
			defer p.track(client, isVisitor, false)
			defer client.Close()
			_, _ = io.Copy(upstream, client)
			_ = upstream.Close()
		}()
		go func() {
			defer p.wg.Done()
			defer p.track(upstream, isVisitor, false)
			defer upstream.Close()
			_, _ = io.Copy(client, upstream)
			_ = client.Close()
		}()
	}
}

func (p *switchableTCPProxy) track(c net.Conn, isVisitor, add bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if add {
		p.allConns[c] = struct{}{}
		if isVisitor {
			p.visitorConns[c] = struct{}{}
		}
	} else {
		delete(p.allConns, c)
		delete(p.visitorConns, c)
	}
}

func (p *switchableTCPProxy) SetBlocked(blocked bool) {
	p.blocked.Store(blocked)
	if blocked {
		p.mu.Lock()
		for c := range p.visitorConns {
			_ = c.Close()
		}
		p.mu.Unlock()
	}
}

func (p *switchableTCPProxy) Close() {
	_ = p.ln.Close()
	p.blocked.Store(true)
	p.mu.Lock()
	for c := range p.allConns {
		_ = c.Close()
	}
	p.mu.Unlock()
	p.wg.Wait()
}

// wsStreamBridge exposes a tunnel's webupgrade.StreamHandler over a real
// bidirectional TLS WebSocket listener completely independent of the Portal
// relay data path, with controllable fault injection and byte accounting.
type wsStreamBridge struct {
	URL            string
	SPKIHash       string
	directBlocked  atomic.Bool
	transitBlocked atomic.Bool

	directDials  atomic.Int64
	transitDials atomic.Int64
	pipeWritten  atomic.Int64
	activeConns  atomic.Int64

	faultMu         sync.Mutex
	dropNextOnRoute map[string]int // route -> drop stream after N response bytes
	overrideHandler http.Handler

	srv *http.Server
}

func startWSStreamBridge(t *testing.T, ctx context.Context, streamHandler http.Handler) *wsStreamBridge {
	t.Helper()
	cert, spkiHash := selfSignedLoopbackCert(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
	})
	if err != nil {
		t.Fatalf("listen ws stream bridge: %v", err)
	}

	b := &wsStreamBridge{
		URL:             "wss://" + ln.Addr().String() + "/stream",
		SPKIHash:        spkiHash,
		dropNextOnRoute: make(map[string]int),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/stream", func(w http.ResponseWriter, r *http.Request) {
		route := r.URL.Query().Get("route")
		switch route {
		case "transit":
			b.transitDials.Add(1)
			if b.transitBlocked.Load() {
				http.Error(w, "transit path blocked", http.StatusServiceUnavailable)
				return
			}
		default:
			route = "direct"
			b.directDials.Add(1)
			if b.directBlocked.Load() {
				http.Error(w, "direct path blocked", http.StatusServiceUnavailable)
				return
			}
		}

		ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		ws.SetReadLimit(16 << 20)
		b.activeConns.Add(1)
		defer b.activeConns.Add(-1)
		defer ws.CloseNow()

		b.faultMu.Lock()
		dropAfter := b.dropNextOnRoute[route]
		if dropAfter > 0 {
			delete(b.dropNextOnRoute, route)
		}
		customHandler := b.overrideHandler
		b.faultMu.Unlock()

		activeHandler := streamHandler
		if customHandler != nil {
			activeHandler = customHandler
		}

		streamRoute := webupgrade.StreamRouteDirect
		if route == "transit" {
			streamRoute = webupgrade.StreamRouteTransit
		}

		clientConn, serverConn := net.Pipe()
		oneShotLn := &singleConnListener{conn: serverConn, done: make(chan struct{})}
		serveCtx, serveCancel := context.WithCancel(r.Context())
		defer serveCancel()

		httpSrv := &http.Server{
			Handler: activeHandler,
			BaseContext: func(net.Listener) context.Context {
				return webupgrade.WithStreamRoute(serveCtx, streamRoute)
			},
			ReadHeaderTimeout: 10 * time.Second,
		}
		go func() {
			_ = httpSrv.Serve(oneShotLn)
		}()
		defer httpSrv.Close()

		// Initial stream receive window: 8 frames (128 KiB), replenished by text
		// "credit" frames whenever the browser's TransportSession ReadableStream is pulled.
		credits := make(chan struct{}, 2048)
		for range 8 {
			credits <- struct{}{}
		}

		var wg sync.WaitGroup
		wg.Add(2)
		// Browser -> Go HTTP server (binary = HTTP stream bytes, text = flow-control credit)
		go func() {
			defer wg.Done()
			defer serveCancel()
			defer clientConn.Close()
			for {
				typ, data, rErr := ws.Read(serveCtx)
				if rErr != nil {
					return
				}
				if typ == websocket.MessageText && string(data) == "credit" {
					select {
					case credits <- struct{}{}:
					default:
					}
					continue
				}
				if typ != websocket.MessageBinary || len(data) == 0 {
					continue
				}
				if _, wErr := clientConn.Write(data); wErr != nil {
					return
				}
			}
		}()
		// Go HTTP server -> Browser (16 KiB frames gated by receive credits)
		go func() {
			defer wg.Done()
			buf := make([]byte, 16*1024)
			sent := 0
			for {
				select {
				case <-credits:
				case <-serveCtx.Done():
					_ = clientConn.Close()
					return
				}
				n, rErr := clientConn.Read(buf)
				if n > 0 {
					chunk := buf[:n]
					if dropAfter > 0 && sent+len(chunk) >= dropAfter {
						keep := dropAfter - sent
						if keep > 0 {
							_ = ws.Write(serveCtx, websocket.MessageBinary, chunk[:keep])
							b.pipeWritten.Add(int64(keep))
						}
						_ = ws.CloseNow()
						_ = clientConn.Close()
						return
					}
					if wErr := ws.Write(serveCtx, websocket.MessageBinary, chunk); wErr != nil {
						_ = clientConn.Close()
						return
					}
					sent += len(chunk)
					b.pipeWritten.Add(int64(len(chunk)))
				}
				if rErr != nil {
					_ = ws.Close(websocket.StatusNormalClosure, "eof")
					return
				}
			}
		}()
		wg.Wait()
	})

	b.srv = &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = b.srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = b.srv.Close()
	})
	_ = ctx
	return b
}

func (b *wsStreamBridge) DropNextAfter(route string, byteCount int) {
	b.faultMu.Lock()
	defer b.faultMu.Unlock()
	b.dropNextOnRoute[route] = byteCount
}

func (b *wsStreamBridge) SetOverrideHandler(h http.Handler) {
	b.faultMu.Lock()
	defer b.faultMu.Unlock()
	b.overrideHandler = h
}

type singleConnListener struct {
	conn net.Conn
	once sync.Once
	done chan struct{}
}

func (l *singleConnListener) Accept() (net.Conn, error) {
	var c net.Conn
	l.once.Do(func() {
		c = l.conn
	})
	if c != nil {
		return c, nil
	}
	<-l.done
	return nil, net.ErrClosed
}

func (l *singleConnListener) Close() error {
	select {
	case <-l.done:
	default:
		close(l.done)
	}
	return nil
}

func (l *singleConnListener) Addr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}
}

func selfSignedLoopbackCert(t *testing.T) (tls.Certificate, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	spkiSum := sha256.Sum256(parsed.RawSubjectPublicKeyInfo)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return tlsCert, base64.StdEncoding.EncodeToString(spkiSum[:])
}

func certFileSPKIHashes(t *testing.T, pemPath string) []string {
	t.Helper()
	raw, err := os.ReadFile(pemPath)
	if err != nil {
		t.Fatalf("read cert %q: %v", pemPath, err)
	}
	var hashes []string
	for len(raw) > 0 {
		var block *pem.Block
		block, raw = pem.Decode(raw)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
		hashes = append(hashes, base64.StdEncoding.EncodeToString(sum[:]))
	}
	return hashes
}

func deterministicPayload(size int, seed byte) ([]byte, string) {
	buf := make([]byte, size)
	x := uint32(seed)*2654435761 + 17
	for i := range buf {
		x ^= x << 13
		x ^= x >> 17
		x ^= x << 5
		buf[i] = byte(x)
	}
	sum := sha256.Sum256(buf)
	return buf, hex.EncodeToString(sum[:])
}

func signTestDirectStatement(t *testing.T, id types.Identity, dest string, relayedOnly bool, issuedAt, expiresAt time.Time) string {
	t.Helper()
	stmt, err := direct.SignStatement(direct.Statement{
		Version:         direct.StatementVersion,
		Address:         id.Address,
		Name:            id.Name,
		IVNPDestination: dest,
		StreamPort:      types.WebUpgradeStreamPort,
		RelayedOnly:     relayedOnly,
		IssuedAt:        issuedAt,
		ExpiresAt:       expiresAt,
	}, identity.NewLocalAuthority(id))
	if err != nil {
		t.Fatalf("SignStatement: %v", err)
	}
	tok, err := direct.EncodeStatement(stmt)
	if err != nil {
		t.Fatalf("EncodeStatement: %v", err)
	}
	return tok
}

// Chrome's debugging pipe requires ExtraFiles, which is unavailable on Windows.
// Connect to the ephemeral loopback socket of this test's isolated profile instead.
type upgradeCDP struct {
	*websocket.Conn
	id        int
	sessionID string
}

func dialUpgradeCDP(ctx context.Context, profile string) (*upgradeCDP, error) {
	raw, err := os.ReadFile(filepath.Join(profile, "DevToolsActivePort"))
	if err != nil {
		return nil, err
	}
	fields := strings.Fields(string(raw))
	if len(fields) != 2 {
		return nil, fmt.Errorf("invalid DevToolsActivePort: %q", raw)
	}
	conn, _, err := websocket.Dial(ctx, "ws://127.0.0.1:"+fields[0]+fields[1], nil)
	if err != nil {
		return nil, err
	}
	return &upgradeCDP{Conn: conn}, nil
}

func (c *upgradeCDP) call(ctx context.Context, method string, params map[string]any, result any) error {
	c.id++
	cmd := map[string]any{"id": c.id, "method": method, "params": params}
	if c.sessionID != "" {
		cmd["sessionId"] = c.sessionID
	}
	raw, err := json.Marshal(cmd)
	if err != nil {
		return err
	}
	if err := c.Write(ctx, websocket.MessageText, raw); err != nil {
		return err
	}
	for {
		_, data, err := c.Read(ctx)
		if err != nil {
			return fmt.Errorf("read %s reply: %w", method, err)
		}
		reply, matched, err := parseCallReply(data, c.id)
		if err != nil {
			return err
		}
		if !matched {
			continue
		}
		if reply.Error != nil {
			return fmt.Errorf("%s: %s", method, reply.Error.Message)
		}
		if result == nil {
			return nil
		}
		return json.Unmarshal(reply.Result, result)
	}
}

func stopUpgradeWorker(ctx context.Context, profile, driverURL string) error {
	c, err := dialUpgradeCDP(ctx, profile)
	if err != nil {
		return err
	}
	defer c.CloseNow()
	var targets struct {
		Infos []struct {
			Type, URL, TargetID string
		} `json:"targetInfos"`
	}
	if err := c.call(ctx, "Target.getTargets", map[string]any{}, &targets); err != nil {
		return err
	}
	for _, info := range targets.Infos {
		if info.Type != "page" || info.URL != driverURL {
			continue
		}
		var attached struct{ SessionID string }
		if err := c.call(ctx, "Target.attachToTarget", map[string]any{"targetId": info.TargetID, "flatten": true}, &attached); err != nil {
			return err
		}
		c.sessionID = attached.SessionID
		if err := c.call(ctx, "ServiceWorker.enable", map[string]any{}, nil); err != nil {
			return err
		}
		// Only the Portal worker is registered in this profile at this point.
		// Unlike stopWorker, stopAllWorkers replies after shutdown completes.
		return c.call(ctx, "ServiceWorker.stopAllWorkers", map[string]any{}, nil)
	}
	return fmt.Errorf("Chrome driver tab not found: %s", driverURL)
}

func (c *upgradeCDP) awaitDownload(ctx context.Context, dir, wantURL, wantSHA string) error {
	defer c.CloseNow()
	var guid string
	for {
		_, raw, err := c.Read(ctx)
		if err != nil {
			return fmt.Errorf("wait for Chrome download: %w", err)
		}
		var event struct {
			Method string
			Params struct{ GUID, URL, State string }
		}
		if err := json.Unmarshal(raw, &event); err != nil {
			return err
		}
		switch event.Method {
		case "Browser.downloadWillBegin":
			if event.Params.URL != wantURL {
				return fmt.Errorf("unexpected download URL %q, want %q", event.Params.URL, wantURL)
			}
			guid = event.Params.GUID
		case "Browser.downloadProgress":
			if guid == "" || event.Params.GUID != guid {
				continue
			}
			switch event.Params.State {
			case "canceled":
				return fmt.Errorf("Chrome canceled download of %s", wantURL)
			case "completed":
				f, err := os.Open(filepath.Join(dir, "8mb.bin"))
				if err != nil {
					return err
				}
				defer f.Close()
				hash := sha256.New()
				if _, err := io.Copy(hash, f); err != nil {
					return err
				}
				if got := hex.EncodeToString(hash.Sum(nil)); got != wantSHA {
					return fmt.Errorf("saved 8mb.bin SHA-256 = %s, want %s", got, wantSHA)
				}
				return nil
			}
		}
	}
}

// TestBrowserDownloadUpgradeEndToEnd runs Chromium against a Portal relay
// and tunnels. Both provider routes use the test WSS bridge, not an IVNP network.
func TestBrowserDownloadUpgradeEndToEnd(t *testing.T) {
	browser := requireBrowser(t)

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	// 1. Start local Portal relay behind a switchable TCP proxy so we can
	// interrupt the Portal relay data path mid-test while keeping the exposure active.
	relayInternalPort := harnessPort(t, "127.0.0.1")
	relayPublicPort := harnessPort(t, "127.0.0.1")
	relayStateDir := t.TempDir()
	relayInternalAddr := "127.0.0.1:" + strconv.Itoa(relayInternalPort)
	relayPublicAddr := "127.0.0.1:" + strconv.Itoa(relayPublicPort)
	relayPublicURL := "https://" + relayPublicAddr

	relay, err := portal.NewServer(portal.ServerConfig{
		TenantCertificates: true,
		PortalURL:          relayPublicURL,
		StateDir:           relayStateDir,
		SNIListenAddr:      relayInternalAddr,
		SNIPort:            relayPublicPort,
	})
	if err != nil {
		t.Fatalf("create relay: %v", err)
	}
	if err := relay.Start(ctx, relayHandler(relay, nil)); err != nil {
		t.Fatalf("start relay: %v", err)
	}
	t.Cleanup(func() {
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutdownCancel()
		_ = relay.Shutdown(shutdownCtx)
		_ = relay.Wait()
	})
	relayProxy := startSwitchableTCPProxy(t, relayPublicAddr, relayInternalAddr)

	// 2. Prepare origin HTTP application serving unmodified pages, a strict-CSP
	// page, a publisher manifest, static downloads (7 MiB, 8 MiB, 10 MiB, 1.5 MiB),
	// a private route, a POST write counter, and a private cookie route.
	const minThreshold = 8 << 20
	file7MB, sha7MB := deterministicPayload(7<<20, 7)
	file8MB, sha8MB := deterministicPayload(8<<20, 8)
	file10MB, sha10MB := deterministicPayload(10<<20, 10)
	range1MBStart := 1 << 20
	range1MBEnd := (2 << 20) - 1
	range1MBSum := sha256.Sum256(file10MB[range1MBStart : range1MBEnd+1])
	sha10MBRange1MB := hex.EncodeToString(range1MBSum[:])

	// For resumable transfer tests we expose a second tunnel with min-size 0 so
	// 1.5 MiB (3 x 512 KiB chunks) and backpressure/cancellation tests run fast.
	file1536KB, sha1536KB := deterministicPayload(1536<<10, 42)
	modTime := time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC)

	// Both delivery paths reach this origin. Pair these counts with the
	// tunnel's stream counters to distinguish native HTTPS from a provider GET.
	var hits7MB, hits8MB, hitsResumable atomic.Int64

	var writeCount atomic.Int64
	var dynamicHTTPSFault atomic.Value // "" | "etag" | "status200" | "badrange" | "truncate"
	dynamicHTTPSFault.Store("")

	serveBlob := func(w http.ResponseWriter, r *http.Request, name string, data []byte, etag string) {
		_ = name
		fault, _ := dynamicHTTPSFault.Load().(string)
		if fault != "" && r.Header.Get("X-Portal-Upgrade-Bypass") == "1" && strings.HasSuffix(r.URL.Path, "/resumable.bin") {
			switch fault {
			case "etag":
				w.Header().Set("ETag", `"changed-etag-v2"`)
				http.ServeContent(w, r, "resumable.bin", modTime, bytes.NewReader(data))
				return
			case "status200":
				w.Header().Set("ETag", etag)
				w.Header().Set("Content-Length", strconv.Itoa(len(data)))
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(data)
				return
			case "badrange":
				w.Header().Set("ETag", etag)
				w.Header().Set("Content-Range", fmt.Sprintf("bytes 0-15/%d", len(data)))
				w.Header().Set("Content-Length", "16")
				w.WriteHeader(http.StatusPartialContent)
				_, _ = w.Write(data[:16])
				return
			case "truncate":
				// Claim 512 KiB range in Content-Range & Content-Length, then hijack and close after 32 KiB!
				w.Header().Set("ETag", etag)
				w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", 1024<<10, len(data)-1, len(data)))
				w.Header().Set("Content-Length", strconv.Itoa(512<<10))
				w.WriteHeader(http.StatusPartialContent)
				_, _ = w.Write(data[1024<<10 : (1024<<10)+(32<<10)])
				if hj, ok := w.(http.Hijacker); ok {
					if conn, _, hErr := hj.Hijack(); hErr == nil {
						_ = conn.Close()
					}
				}
				return
			}
		}
		w.Header().Set("ETag", etag)
		w.Header().Set("Content-Disposition", `attachment; filename="`+filepath.Base(r.URL.Path)+`"`)
		http.ServeContent(w, r, filepath.Base(r.URL.Path), modTime, bytes.NewReader(data))
	}

	originMux := http.NewServeMux()
	originMux.HandleFunc("GET /", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, `<!doctype html><html><head><title>Unmodified Portal Site</title></head><body><h1 id="ready">Loaded</h1><a id="dl8" href="/downloads/8mb.bin" download="8mb.bin">Download 8MB</a></body></html>`)
	})
	originMux.HandleFunc("GET /strict-csp", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'none'")
		_, _ = io.WriteString(w, `<!doctype html><html><head><title>Strict CSP</title></head><body>strict</body></html>`)
	})
	originMux.HandleFunc("GET "+types.PathWebUpgradePublisherManifest, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"version": "1",
			"files": map[string]any{
				"/downloads/7mb.bin":          map[string]any{"size": len(file7MB), "etag": `"etag-7mb"`},
				"/downloads/8mb.bin":          map[string]any{"size": len(file8MB), "etag": `"etag-8mb"`},
				"/downloads/10mb.bin":         map[string]any{"size": len(file10MB), "etag": `"etag-10mb"`},
				"/downloads/resumable.bin":    map[string]any{"size": len(file1536KB), "etag": `"etag-resumable"`},
				"/downloads/stream-128mb.bin": map[string]any{"size": 128 << 20, "etag": `"etag-128mb"`},
			},
		})
	})
	originMux.HandleFunc("GET /downloads/7mb.bin", func(w http.ResponseWriter, r *http.Request) {
		hits7MB.Add(1)
		serveBlob(w, r, "7mb.bin", file7MB, `"etag-7mb"`)
	})
	originMux.HandleFunc("HEAD /downloads/7mb.bin", func(w http.ResponseWriter, r *http.Request) {
		serveBlob(w, r, "7mb.bin", file7MB, `"etag-7mb"`)
	})
	originMux.HandleFunc("GET /downloads/8mb.bin", func(w http.ResponseWriter, r *http.Request) {
		hits8MB.Add(1)
		serveBlob(w, r, "8mb.bin", file8MB, `"etag-8mb"`)
	})
	originMux.HandleFunc("HEAD /downloads/8mb.bin", func(w http.ResponseWriter, r *http.Request) {
		serveBlob(w, r, "8mb.bin", file8MB, `"etag-8mb"`)
	})
	originMux.HandleFunc("GET /downloads/10mb.bin", func(w http.ResponseWriter, r *http.Request) {
		serveBlob(w, r, "10mb.bin", file10MB, `"etag-10mb"`)
	})
	originMux.HandleFunc("GET /downloads/resumable.bin", func(w http.ResponseWriter, r *http.Request) {
		hitsResumable.Add(1)
		serveBlob(w, r, "resumable.bin", file1536KB, `"etag-resumable"`)
	})
	originMux.HandleFunc("GET /downloads/stream-128mb.bin", func(w http.ResponseWriter, r *http.Request) {
		const total = 128 << 20
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("ETag", `"etag-128mb"`)
		w.Header().Set("Content-Length", strconv.Itoa(total))
		w.WriteHeader(http.StatusOK)
		chunk := bytes.Repeat([]byte{0x5a}, 32*1024)
		remaining := total
		for remaining > 0 {
			if r.Context().Err() != nil {
				return
			}
			n := min(remaining, len(chunk))
			if _, wErr := w.Write(chunk[:n]); wErr != nil {
				return
			}
			remaining -= n
		}
	})
	originMux.HandleFunc("GET /downloads/unknown.bin", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		// Chunked / no strong ETag / not in manifest -> must stay on native HTTPS.
		_, _ = w.Write([]byte("unknown-size-payload"))
	})
	originMux.HandleFunc("GET /downloads/cookie-gated.bin", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("ETag", `"etag-cookie"`)
		w.Header().Set("Set-Cookie", "session=secret; HttpOnly")
		w.Header().Set("Content-Length", "12")
		_, _ = io.WriteString(w, "cookie-gated")
	})
	originMux.HandleFunc("GET /downloads-private/secret.bin", func(w http.ResponseWriter, r *http.Request) {
		serveBlob(w, r, "secret.bin", file8MB, `"etag-private"`)
	})
	originMux.HandleFunc("POST /api/write", func(w http.ResponseWriter, _ *http.Request) {
		n := writeCount.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"count":%d}`, n)
	})
	originMux.HandleFunc("GET /late-app-sw.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		_, _ = io.WriteString(w, `self.addEventListener("install", (e) => e.waitUntil(self.skipWaiting())); self.addEventListener("activate", (e) => e.waitUntil(self.clients.claim()));`)
	})
	originMux.HandleFunc("GET /driver", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		// Include X-Content-Signature so tunnel leaves driver HTML untouched while
		// driver imports /_portal/upgrade/runtime.js directly.
		w.Header().Set("X-Content-Signature", "driver")
		_, _ = io.WriteString(w, browserE2EDriverHTML)
	})

	originLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	originSrv := &http.Server{Handler: originMux, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = originSrv.Serve(originLn) }()
	t.Cleanup(func() { _ = originSrv.Close() })

	// 3. Configure each scenario directly through the tunnel runtime.
	startTestTunnel := func(name string, modify func(*tunnel.Config)) (*tunnel.Runtime, string) {
		t.Helper()
		disc := false
		cfg := tunnel.Config{
			Name:         name,
			IdentityPath: filepath.Join(t.TempDir(), "identity.json"),
			TargetAddr:   "http://" + originLn.Addr().String(),
			RelayURLs:    []string{relayPublicURL},
			Discovery:    &disc,
		}
		if modify != nil {
			modify(&cfg)
		}
		rt, err := tunnel.Start(ctx, cfg)
		if err != nil {
			t.Fatalf("start tunnel %q: %v", name, err)
		}
		runCtx, runCancel := context.WithCancel(ctx)
		done := make(chan error, 1)
		go func() { done <- rt.Run(runCtx) }()
		t.Cleanup(func() {
			runCancel()
			_ = rt.Close()
			<-done
		})

		deadline := time.Now().Add(15 * time.Second)
		for time.Now().Before(deadline) {
			for _, rel := range rt.Exposure.Relays() {
				if rel.AliasURL != "" {
					return rt, rel.AliasURL
				}
			}
			time.Sleep(30 * time.Millisecond)
		}
		t.Fatalf("tunnel %q did not receive alias URL", name)
		return nil, ""
	}

	// Tunnel 1: Feature OFF (`portal expose` baseline)
	offRT, offURL := startTestTunnel("offsite", nil)
	_ = offRT

	// Tunnel 2: Existing PWA site (`--serve` with its own /app-sw.js)
	pwaDir := t.TempDir()
	pwaHTML := `<!doctype html><html><head><title>PWA</title><script>
navigator.serviceWorker.register('/app-sw.js', {scope: '/'});
window.addEventListener('load', async () => {
  await navigator.serviceWorker.ready;
  await new Promise((r) => setTimeout(r, 250));
  const regs = await navigator.serviceWorker.getRegistrations();
  const scripts = regs.map((r) => (r.active || r.waiting || r.installing)?.scriptURL || '');
  const txt = await (await fetch('/downloads/item.bin')).text();
  if (window.parent && window.parent !== window) {
    window.parent.postMessage({ portalSubMode: 'pwa', ok: true, result: { scripts, txt } }, '*');
  }
});
</script></head><body>pwa</body></html>`
	if err := os.WriteFile(filepath.Join(pwaDir, "index.html"), []byte(pwaHTML), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pwaDir, "app-sw.js"), []byte(`self.addEventListener('install', (e) => e.waitUntil(self.skipWaiting())); self.addEventListener('activate', (e) => e.waitUntil(self.clients.claim()));`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(pwaDir, "downloads"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pwaDir, "downloads", "item.bin"), []byte("pwa-native-payload"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, pwaURL := startTestTunnel("pwasite", func(c *tunnel.Config) {
		c.TargetAddr = ""
		c.Serve = pwaDir
		c.UpgradePaths = []string{"/downloads/"}
	})

	// Tunnel 3: Upgrade files of at least 8 MiB under /downloads/.
	threshRT, threshURL := startTestTunnel("threshsite", func(c *tunnel.Config) {
		c.UpgradePaths = []string{"/downloads/"}
		c.UpgradeMinSize = minThreshold
	})
	now := time.Now().UTC()
	validThreshStmt := signTestDirectStatement(t, threshRT.Identity, testIVNPDestinationA, false, now.Add(-time.Minute), now.Add(time.Hour))
	if err := threshRT.UpdateMetadata(types.LeaseMetadata{DirectStatement: validThreshStmt}); err != nil {
		t.Fatal(err)
	}
	threshBridge := startWSStreamBridge(t, ctx, threshRT.WebUpgradeStreamHandler())

	// Tunnel 4: Resumable transfers and lifecycle, no minimum size.
	resumeRT, resumeURL := startTestTunnel("resumesite", func(c *tunnel.Config) {
		c.UpgradePaths = []string{"/downloads/"}
	})
	validResumeStmt := signTestDirectStatement(t, resumeRT.Identity, testIVNPDestinationA, false, now.Add(-time.Minute), now.Add(time.Hour))
	relayedOnlyResumeStmt := signTestDirectStatement(t, resumeRT.Identity, testIVNPDestinationA, true, now.Add(-time.Minute), now.Add(time.Hour))
	expiredResumeStmt := signTestDirectStatement(t, resumeRT.Identity, testIVNPDestinationA, false, now.Add(-2*time.Hour), now.Add(-time.Hour))
	otherID, err := identity.Generate("impostor")
	if err != nil {
		t.Fatal(err)
	}
	wrongSignerStmt := signTestDirectStatement(t, otherID, testIVNPDestinationA, false, now.Add(-time.Minute), now.Add(time.Hour))
	wrongNameID := resumeRT.Identity
	wrongNameID.Name = "wrongname"
	wrongNameStmt := signTestDirectStatement(t, wrongNameID, testIVNPDestinationA, false, now.Add(-time.Minute), now.Add(time.Hour))

	if err := resumeRT.UpdateMetadata(types.LeaseMetadata{DirectStatement: validResumeStmt}); err != nil {
		t.Fatal(err)
	}
	resumeBridge := startWSStreamBridge(t, ctx, resumeRT.WebUpgradeStreamHandler())

	// Tunnel 5: Ephemeral tunnel revoked mid-negotiation.
	revokeRT, revokeURL := startTestTunnel("revokesite", func(c *tunnel.Config) {
		c.UpgradePaths = []string{"/downloads/"}
	})
	revokeBridge := startWSStreamBridge(t, ctx, revokeRT.WebUpgradeStreamHandler())

	// Verify the feature-off tunnel serves HTML without bootstrap injection.
	relayCertPath := filepath.Join(relayStateDir, "fullchain.pem")
	offBody, ok := tenantGet(relayPublicAddr, relayCertPath, offURL+"/")
	if !ok || strings.Contains(offBody, types.PathWebUpgradeBootstrap) {
		t.Fatalf("feature-off HTML unexpected response ok=%v body=%q", ok, offBody)
	}

	// 4. Coordinator HTTP server that receives step commands & final assertion results from Chrome.
	coordCert, coordSPKI := selfSignedLoopbackCert(t)
	coordLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{coordCert},
		MinVersion:   tls.VersionTLS13,
	})
	if err != nil {
		t.Fatal(err)
	}
	coordURL := "https://" + coordLn.Addr().String()
	reportCh := make(chan error, 1)
	startURL := resumeURL + "/driver?coord=" + coordURL
	profile := filepath.Join(t.TempDir(), "chrome-profile")
	downloadDir := t.TempDir()
	downloadDone := make(chan error, 1)

	coordMux := http.NewServeMux()
	coordMux.HandleFunc("/control", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		var cmd struct {
			Action string `json:"action"`
			Target string `json:"target"`
			Route  string `json:"route"`
			Bytes  int    `json:"bytes"`
			Fault  string `json:"fault"`
		}
		if err := json.NewDecoder(r.Body).Decode(&cmd); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		resp := map[string]any{"ok": true}
		switch cmd.Action {
		case "config":
			resp = map[string]any{
				"threshURL":             threshURL,
				"threshWS":              threshBridge.URL,
				"resumeURL":             resumeURL,
				"resumeWS":              resumeBridge.URL,
				"revokeURL":             revokeURL,
				"revokeWS":              revokeBridge.URL,
				"pwaURL":                pwaURL,
				"destA":                 testIVNPDestinationA,
				"destB":                 testIVNPDestinationB,
				"validResumeStmt":       validResumeStmt,
				"relayedOnlyResumeStmt": relayedOnlyResumeStmt,
				"expiredResumeStmt":     expiredResumeStmt,
				"wrongSignerStmt":       wrongSignerStmt,
				"wrongNameStmt":         wrongNameStmt,
				"expectedAddress":       resumeRT.Identity.Address,
				"expectedName":          resumeRT.Identity.Name,
				"sha7MB":                sha7MB,
				"sha8MB":                sha8MB,
				"sha10MB":               sha10MB,
				"sha10MBRange1MB":       sha10MBRange1MB,
				"sha1536KB":             sha1536KB,
			}
		case "set-relay-blocked":
			relayProxy.SetBlocked(cmd.Target == "true")
		case "set-bridge-blocked":
			bridge := resumeBridge
			if cmd.Target == "thresh" {
				bridge = threshBridge
			}
			switch cmd.Route {
			case "direct":
				bridge.directBlocked.Store(cmd.Fault == "true")
			case "transit":
				bridge.transitBlocked.Store(cmd.Fault == "true")
			}
		case "drop-next":
			bridge := resumeBridge
			if cmd.Target == "thresh" {
				bridge = threshBridge
			}
			bridge.DropNextAfter(cmd.Route, cmd.Bytes)
		case "set-https-fault":
			dynamicHTTPSFault.Store(cmd.Fault)
		case "bridge-stats":
			bridge := resumeBridge
			rt := resumeRT
			if cmd.Target == "thresh" {
				bridge = threshBridge
				rt = threshRT
			}
			tuStats := rt.WebUpgradeStats()
			resp = map[string]any{
				"directDials":    bridge.directDials.Load(),
				"transitDials":   bridge.transitDials.Load(),
				"pipeWritten":    bridge.pipeWritten.Load(),
				"activeConns":    bridge.activeConns.Load(),
				"originHits7MB":  hits7MB.Load(),
				"originHits8MB":  hits8MB.Load(),
				"resumableHits":  hitsResumable.Load(),
				"writeCount":     writeCount.Load(),
				"tuStreamReqs":   tuStats.StreamRequests,
				"tuDirectReqs":   tuStats.DirectRequests,
				"tuTransitReqs":  tuStats.TransitRequests,
				"tuDirectBytes":  tuStats.DirectBytes,
				"tuTransitBytes": tuStats.TransitBytes,
				"tuRejectedReqs": tuStats.RejectedRequests,
			}
		case "revoke-exposure":
			_ = revokeRT.Close()
		case "set-relayed-only-stmt":
			stmt := validResumeStmt
			if cmd.Fault == "true" {
				stmt = relayedOnlyResumeStmt
			}
			_ = resumeRT.UpdateMetadata(types.LeaseMetadata{DirectStatement: stmt})
		case "prepare-download":
			c, err := dialUpgradeCDP(ctx, profile)
			if err == nil {
				err = c.call(ctx, "Browser.setDownloadBehavior", map[string]any{
					"behavior":      "allow",
					"downloadPath":  downloadDir,
					"eventsEnabled": true,
				}, nil)
				if err != nil {
					_ = c.CloseNow()
				}
			}
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			go func() {
				waitCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
				defer cancel()
				downloadDone <- c.awaitDownload(waitCtx, downloadDir, resumeURL+"/downloads/8mb.bin?dl_link=1", sha8MB)
			}()
		case "check-download":
			select {
			case err := <-downloadDone:
				if err != nil {
					http.Error(w, err.Error(), http.StatusInternalServerError)
					return
				}
			case <-r.Context().Done():
				return
			}
		case "stop-worker":
			if err := stopUpgradeWorker(ctx, profile, startURL); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})
	coordMux.HandleFunc("/report", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		var rep struct {
			OK    bool   `json:"ok"`
			Error string `json:"error"`
		}
		if err := json.NewDecoder(r.Body).Decode(&rep); err != nil {
			reportCh <- err
		} else if !rep.OK {
			reportCh <- fmt.Errorf("browser E2E assertion failed: %s", rep.Error)
		} else {
			reportCh <- nil
		}
		w.WriteHeader(http.StatusNoContent)
	})
	coordSrv := &http.Server{Handler: coordMux, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = coordSrv.Serve(coordLn) }()
	t.Cleanup(func() { _ = coordSrv.Close() })

	// 5. Launch headless Chromium with local test certificates and a fresh profile.
	spkiList := append(certFileSPKIHashes(t, relayCertPath), threshBridge.SPKIHash, resumeBridge.SPKIHash, revokeBridge.SPKIHash, coordSPKI)
	logFile, err := os.Create(filepath.Join(t.TempDir(), "webupgrade-browser.log"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = logFile.Close() })

	chromeArgs := headlessBrowserArgs(
		profile,
		"--remote-debugging-port=0",
		"--allow-insecure-localhost",
		"--disable-popup-blocking",
		"--ignore-certificate-errors-spki-list="+strings.Join(spkiList, ","),
		startURL,
	)
	cmd := exec.CommandContext(ctx, browser, chromeArgs...)
	cmd.Env = headlessBrowserEnv()
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	cmd.SysProcAttr = browserSysProcAttr()
	if err := cmd.Start(); err != nil {
		t.Fatalf("start headless browser: %v", err)
	}
	tree := newBrowserTree(cmd)
	browserDone := make(chan struct{})
	var browserErr error
	go func() {
		browserErr = cmd.Wait()
		close(browserDone)
	}()
	t.Cleanup(func() { waitBrowserExit(t, browserDone, tree) })

	select {
	case err := <-reportCh:
		if err != nil {
			t.Fatalf("%v\nbrowser log:\n%s", err, readBrowserLog(logFile.Name()))
		}
	case <-browserDone:
		t.Fatalf("browser exited before reporting test results (err=%v)\nbrowser log:\n%s", browserErr, readBrowserLog(logFile.Name()))
	case <-ctx.Done():
		t.Fatalf("timed out waiting for browser E2E suite\nbrowser log:\n%s", readBrowserLog(logFile.Name()))
	}
}

const browserE2EDriverHTML = `<!doctype html>
<html>
<head><meta charset="utf-8"><title>WebUpgrade E2E Driver</title></head>
<body>
<script type="module">
const coord = new URLSearchParams(location.search).get("coord");

async function ctrl(action, extra = {}) {
  const r = await fetch(coord + "/control", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ action, ...extra }),
  });
  if (!r.ok) throw new Error("control " + action + " failed: " + r.status + " " + await r.text());
  return r.json();
}

function assert(cond, msg) {
  if (!cond) throw new Error(msg);
}

async function sha256Hex(buffer) {
  const digest = await crypto.subtle.digest("SHA-256", buffer);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

// Builds a real WSS-backed TransportStream over wsURL (?route=direct|transit)
// with genuine WebSocket bufferedAmount backpressure.
function openWebSocketByteStream(wsURL, route, signal) {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(new DOMException("Aborted", "AbortError"));
      return;
    }
    const ws = new WebSocket(wsURL + "?route=" + encodeURIComponent(route));
    ws.binaryType = "arraybuffer";
    let settled = false;
    let streamController = null;

    const onAbort = () => {
      try { ws.close(); } catch {}
      if (!settled) {
        settled = true;
        reject(new DOMException("Aborted", "AbortError"));
      }
    };
    signal?.addEventListener("abort", onAbort, { once: true });

    ws.onerror = () => {
      if (!settled) {
        settled = true;
        signal?.removeEventListener("abort", onAbort);
        reject(new Error("ws stream connect failed: " + route));
      } else if (streamController) {
        try { streamController.error(new Error("ws stream error")); } catch {}
      }
    };

    ws.onopen = () => {
      if (settled) return;
      settled = true;
      const queue = [];
      let closed = false;
      let errored = false;
      let pullWake = null;

      ws.onmessage = (ev) => {
        if (!(ev.data instanceof ArrayBuffer)) return;
        queue.push(new Uint8Array(ev.data));
        if (pullWake) {
          const w = pullWake;
          pullWake = null;
          w();
        }
      };
      ws.onclose = (ev) => {
        closed = true;
        // Abnormal closure (1006) means mid-stream transport drop!
        if (ev.code !== 1000 && ev.code !== 1005) {
          errored = true;
        }
        if (pullWake) {
          const w = pullWake;
          pullWake = null;
          w();
        }
      };

      const readable = new ReadableStream({
        async pull(c) {
          streamController = c;
          while (queue.length === 0 && !closed) {
            await new Promise((r) => { pullWake = r; });
          }
          if (queue.length > 0) {
            c.enqueue(queue.shift());
            if (ws.readyState === WebSocket.OPEN) {
              try { ws.send("credit"); } catch {}
            }
            return;
          }
          if (errored) {
            c.error(new Error("ws transport interrupted mid-stream"));
            return;
          }
          c.close();
        },
        cancel() {
          try { ws.close(); } catch {}
        },
      }, { highWaterMark: 2 });

      const writable = new WritableStream({
        async write(chunk) {
          while (ws.readyState === WebSocket.OPEN && ws.bufferedAmount > 256 * 1024) {
            await new Promise((r) => setTimeout(r, 5));
          }
          if (ws.readyState !== WebSocket.OPEN) throw new Error("ws closed");
          ws.send(chunk);
        },
        close() {
          // Half-close write side is implicit once HTTP/1.1 request headers finish.
        },
        abort() {
          try { ws.close(); } catch {}
        },
      });

      resolve({ readable, writable, route });
    };
  });
}

function makeFixtureProvider(wsURL, opts = {}) {
  return {
    async connect(target, signal) {
      if (opts.failConnect) {
        throw new Error("simulated provider failure");
      }
      let closed = false;
      return {
        destination: opts.overrideDestination || target.destination,
        peerAddress: opts.overrideAddress || target.expectedAddress,
        route: opts.route || "direct",
        async openStream(streamSignal) {
          if (closed) throw new Error("session closed");
          return openWebSocketByteStream(wsURL, opts.route || "direct", streamSignal);
        },
        async close() {
          closed = true;
          if (opts.onClose) opts.onClose();
        },
      };
    },
  };
}

// Exercise the IVNP adapter contract with two labels on a local WSS fixture.
// No overlay dialing or peer authentication takes place in this client.
function makeMockIVNPClient(wsURL, destination) {
  return {
    async connect(dialCfg, signal) {
      // Probe direct first unless relayedOnly forbids direct candidate gathering!
      const routes = dialCfg.relayedOnly ? ["transit"] : ["direct", "transit"];
      let firstProbe = null;
      let chosenRoute = "";
      for (const r of routes) {
        try {
          firstProbe = await openWebSocketByteStream(wsURL, r, signal);
          chosenRoute = r;
          break;
        } catch {
          // Try next route leg.
        }
      }
      if (!firstProbe) {
        throw new Error("both fixture routes unreachable");
      }
      // Close the probe and report the destination supplied by the test.
      await firstProbe.readable.cancel().catch(() => {});
      let closed = false;
      return {
        destination,
        route: chosenRoute,
        async openStream(streamSignal) {
          if (closed) throw new Error("fixture session closed");
          return openWebSocketByteStream(wsURL, chosenRoute, streamSignal);
        },
        async close() {
          closed = true;
        },
      };
    },
  };
}

function runCrossOriginSubmode(url, expectedMode) {
  return new Promise((resolve, reject) => {
    const iframe = document.createElement("iframe");
    const timer = setTimeout(() => {
      window.removeEventListener("message", onMsg);
      iframe.remove();
      reject(new Error("timed out waiting for submode " + expectedMode));
    }, 25000);
    const onMsg = (ev) => {
      if (!ev.data || ev.data.portalSubMode !== expectedMode) return;
      clearTimeout(timer);
      window.removeEventListener("message", onMsg);
      iframe.remove();
      if (ev.data.ok) resolve(ev.data.result);
      else reject(new Error(ev.data.error));
    };
    window.addEventListener("message", onMsg);
    iframe.src = url;
    document.body.appendChild(iframe);
  });
}

async function runRevokeSubmode() {
  const { startWebUpgrade } = await import("/_portal/upgrade/runtime.js");
  let closedOnRevoke = false;
  const h = await startWebUpgrade({
    provider: {
      async connect(target) {
        await ctrl("revoke-exposure");
        return {
          destination: target.destination,
          openStream: async () => { throw new Error("should not open"); },
          close: async () => { closedOnRevoke = true; },
        };
      },
    },
  });
  return { active: h.active, reason: h.reason, closedOnRevoke };
}

async function runThreshSubmode() {
  const cfg = await ctrl("config");
  const { startWebUpgrade, disableWebUpgrade } = await import("/_portal/upgrade/runtime.js");
  const { createIVNPProvider } = await import("/_portal/upgrade/providers/ivnp.js");
  await disableWebUpgrade();

  // Load the origin page with the injected bootstrap before connecting the provider.
  const unmod = await new Promise((resolve, reject) => {
    const f = document.createElement("iframe");
    f.src = "/";
    document.body.appendChild(f);
    f.onload = () => resolve(f);
    f.onerror = () => reject(new Error("failed to load unmodified /"));
  });
  const initialTitle = unmod.contentDocument.title;
  const hasHeading = unmod.contentDocument.getElementById("ready")?.textContent === "Loaded";
  const hasBootstrapScript = [...unmod.contentDocument.querySelectorAll("script")].some((s) =>
    (s.getAttribute("src") || "").includes("/_portal/upgrade/bootstrap.js"),
  );

  const ivnpProvider = createIVNPProvider({
    client: makeMockIVNPClient(cfg.threshWS, cfg.destA),
  });
  const h = await startWebUpgrade({ provider: ivnpProvider });
  if (!h.active) throw new Error("thresh upgrade failed: " + h.reason);

  // 1. 7 MiB (< 8 MiB threshold) MUST stay on HTTPS (0 directBytes).
  const r7 = await unmod.contentWindow.fetch("/downloads/7mb.bin");
  const sum7 = await sha256Hex(await r7.arrayBuffer());
  const after7 = h.stats().directBytes;

  // 2. Non-matching /downloads-private/secret.bin and unknown.bin MUST stay on HTTPS.
  const rPriv = await unmod.contentWindow.fetch("/downloads-private/secret.bin");
  const sumPriv = await sha256Hex(await rPriv.arrayBuffer());
  const rUnk = await unmod.contentWindow.fetch("/downloads/unknown.bin");
  const txtUnk = await rUnk.text();
  const afterNonEligible = h.stats().directBytes;

  unmod.remove();

  // 3. Repeat from the bound client. Only the 8 MiB file should upgrade.
  const r7Main = await fetch("/downloads/7mb.bin?main=1");
  const sum7Main = await sha256Hex(await r7Main.arrayBuffer());
  const after7Main = h.stats().directBytes;

  const rPrivMain = await fetch("/downloads-private/secret.bin?main=1");
  const sumPrivMain = await sha256Hex(await rPrivMain.arrayBuffer());
  const rUnkMain = await fetch("/downloads/unknown.bin?main=1");
  const txtUnkMain = await rUnkMain.text();
  const afterNonEligibleMain = h.stats().directBytes;

  const r8 = await fetch("/downloads/8mb.bin");
  const sum8 = await sha256Hex(await r8.arrayBuffer());
  const after8 = h.stats().directBytes;

  // 4. 1 MiB Range of 10 MiB file MUST upgrade and preserve 206 + Content-Range!
  const rRange = await fetch("/downloads/10mb.bin", {
    headers: { Range: "bytes=1048576-2097151" },
  });
  const rangeStatus = rRange.status;
  const rangeCR = rRange.headers.get("content-range");
  const sumRange = await sha256Hex(await rRange.arrayBuffer());
  const afterRange = h.stats().directBytes;

  // 5. Out-of-bounds Range MUST preserve 416!
  const r416 = await fetch("/downloads/10mb.bin", {
    headers: { Range: "bytes=99999999-100000000" },
  });
  const status416 = r416.status;

  // 6. Interrupt the relay data path, then fetch uncached data through the WSS fixture.
  await ctrl("set-relay-blocked", { target: "true" });
  let sumRelayDown = "";
  try {
    const rOffline = await fetch("/downloads/8mb.bin?relay_down=1");
    sumRelayDown = await sha256Hex(await rOffline.arrayBuffer());
  } finally {
    await ctrl("set-relay-blocked", { target: "false" });
  }
  await h.close();
  await disableWebUpgrade();

  return {
    initialTitle,
    hasHeading,
    hasBootstrapScript,
    sum7: sum7 === sum7Main ? sum7Main : "mismatch",
    after7: after7 + after7Main,
    sumPriv: sumPriv === sumPrivMain ? sumPrivMain : "mismatch",
    txtUnk: txtUnk === txtUnkMain ? txtUnkMain : "mismatch",
    afterNonEligible: afterNonEligible + afterNonEligibleMain,
    sum8,
    after8,
    rangeStatus,
    rangeCR,
    sumRange,
    afterRange,
    status416,
    sumRelayDown,
  };
}

async function main() {
  const cfg = await ctrl("config");
  const { startWebUpgrade, disableWebUpgrade } = await import("/_portal/upgrade/runtime.js");
  const { verifyDirectStatement, createIVNPProvider } = await import("/_portal/upgrade/providers/ivnp.js");

  await disableWebUpgrade();

  // =========================================================================
  // Cryptographic DirectStatement verification in ivnp.js
  // =========================================================================
  const verified = await verifyDirectStatement(cfg.validResumeStmt, {
    expectedAddress: cfg.expectedAddress,
    expectedName: cfg.expectedName,
  });
  assert(verified.ivnp_destination === cfg.destA, "verified destination mismatch");

  for (const [label, badStmt, opts] of [
    ["expired", cfg.expiredResumeStmt, { expectedAddress: cfg.expectedAddress, expectedName: cfg.expectedName }],
    ["wrong signer", cfg.wrongSignerStmt, { expectedAddress: cfg.expectedAddress, expectedName: cfg.expectedName }],
    ["wrong service name", cfg.wrongNameStmt, { expectedAddress: cfg.expectedAddress, expectedName: cfg.expectedName }],
    ["empty expectedAddress", cfg.validResumeStmt, { expectedAddress: "", expectedName: cfg.expectedName }],
    ["tampered token", cfg.validResumeStmt.slice(0, -4) + "AAAA", { expectedAddress: cfg.expectedAddress, expectedName: cfg.expectedName }],
  ]) {
    let rejected = false;
    try {
      await verifyDirectStatement(badStmt, opts);
    } catch {
      rejected = true;
    }
    assert(rejected, "verifyDirectStatement failed to reject " + label);
  }
  {
    let portMismatchRejected = false;
    try {
      const p = createIVNPProvider({ client: makeMockIVNPClient(cfg.resumeWS, cfg.destA) });
      await p.connect({
        directStatement: cfg.validResumeStmt,
        expectedAddress: cfg.expectedAddress,
        expectedName: cfg.expectedName,
        streamPort: "4019",
      });
    } catch {
      portMismatchRejected = true;
    }
    assert(portMismatchRejected, "createIVNPProvider accepted unsigned streamPort mismatch");
  }

  // =========================================================================
  // Provider-independent runtime: failed connection, byte equality, native
  // navigation, worker lifecycle, backpressure, and cancellation.
  // =========================================================================
  const failHandle = await startWebUpgrade({
    provider: makeFixtureProvider(cfg.resumeWS, { failConnect: true }),
  });
  assert(failHandle.active === false, "failing provider must not activate session");
  const fallbackResp = await fetch("/downloads/resumable.bin?fallback=1");
  assert(fallbackResp.status === 200, "native HTTPS fallback failed after provider error");
  assert((await sha256Hex(await fallbackResp.arrayBuffer())) === cfg.sha1536KB, "HTTPS fallback bytes mismatch");

  // Activate the WSS fixture provider directly.
  const fixtureHandle = await startWebUpgrade({
    provider: makeFixtureProvider(cfg.resumeWS),
    logicalChunkBytes: 512 * 1024,
  });
  assert(fixtureHandle.active === true, "fixture provider failed to activate: " + fixtureHandle.reason);

  // Byte equality over upgraded stream.
  const upgradedResp = await fetch("/downloads/resumable.bin");
  assert(upgradedResp.status === 200, "upgraded fetch status=" + upgradedResp.status);
  assert(!upgradedResp.headers.has("x-portal-upgrade-ineligible"), "leaked internal header");
  assert((await sha256Hex(await upgradedResp.arrayBuffer())) === cfg.sha1536KB, "upgraded bytes SHA-256 mismatch");
  assert(fixtureHandle.stats().directBytes === 1536 * 1024, "expected 1.5 MiB directBytes");

  // Chromium can block downloads initiated by cross-origin iframes. Click from
  // the bound top-level page. Native downloads/navigations are not upgraded
  // fetches: wait for Chrome's completion event and hash the actual saved file.
  const beforeDownload = await ctrl("bridge-stats");
  await ctrl("prepare-download");
  const dlLink = document.createElement("a");
  dlLink.href = "/downloads/8mb.bin?dl_link=1";
  dlLink.download = "8mb.bin";
  document.body.appendChild(dlLink);
  dlLink.click();
  await ctrl("check-download");
  dlLink.remove();
  const afterDownload = await ctrl("bridge-stats");
  assert(afterDownload.originHits8MB > beforeDownload.originHits8MB &&
    afterDownload.tuStreamReqs === beforeDownload.tuStreamReqs, "anchor download did not stay on native HTTPS");

  assert(!("rebind" in fixtureHandle), "production handle must not expose test-only rebind seam");
  // Stop the running worker without unregistering it or closing this Window's
  // session. The next fetch wakes a fresh worker with no in-memory bindings,
  // falls back to native HTTPS immediately, and triggers automatic rebinding.
  const controller = navigator.serviceWorker.controller;
  assert(controller?.scriptURL === location.origin + "/_portal/upgrade/sw.js", "missing Portal controller");
  const beforeStop = fixtureHandle.stats().directBytes;
  await ctrl("stop-worker");
  const unbound = await fetch("/downloads/resumable.bin?unbound=1", { cache: "no-store" });
  assert(unbound.status === 200 && (await sha256Hex(await unbound.arrayBuffer())) === cfg.sha1536KB,
    "unbound worker did not fall back to native HTTPS");
  assert(navigator.serviceWorker.controller === controller && controller.state === "activated",
    "worker restart replaced the controller");
  const afterUnbound = await ctrl("bridge-stats");
  assert(afterUnbound.resumableHits > afterDownload.resumableHits &&
    afterUnbound.tuStreamReqs === afterDownload.tuStreamReqs && fixtureHandle.stats().directBytes === beforeStop,
    "unbound request did not reach the origin over native HTTPS");
  let autoRebound = false;
  for (let i = 0; i < 40; i += 1) {
    const probe = await fetch("/downloads/resumable.bin?rebound=" + i, { cache: "no-store" });
    assert(probe.status === 200 && (await sha256Hex(await probe.arrayBuffer())) === cfg.sha1536KB,
      "rebound worker response mismatch");
    if (fixtureHandle.stats().directBytes === beforeStop + 1536 * 1024) {
      autoRebound = true;
      break;
    }
    await new Promise((r) => setTimeout(r, 25));
  }
  assert(autoRebound, "restarted worker did not automatically rebind and resume provider delivery");

  // Backpressure & Cancellation over pass-through stream (/downloads/stream-128mb.bin):
  // Chromium's internal Mojo DataPipe + Blink BufferingBytesConsumer prefetches up to ~64 MiB
  // before stalling the Service Worker's ReadableStream. Using a 128 MiB stream proves end-to-end
  // backpressure stalls server writes well before EOF, and aborting tears down the stream immediately.
  const beforePipe = (await ctrl("bridge-stats", { target: "resume" })).pipeWritten;
  const bpAbort = new AbortController();
  const bpResp = await fetch("/downloads/stream-128mb.bin", {
    headers: { "If-Match": '"etag-128mb"' },
    signal: bpAbort.signal,
  });
  assert(bpResp.status === 200, "pass-through 200 status=" + bpResp.status);
  const bpReader = bpResp.body.getReader();
  const firstChunk = await bpReader.read();
  assert(!firstChunk.done && firstChunk.value.byteLength > 0, "expected initial stream chunk");

  // Wait for Mojo DataPipe / SW highWaterMark to fill and verify server writes stall completely!
  let stalled = false;
  let pausedStats2 = null;
  for (let attempt = 0; attempt < 15; attempt += 1) {
    const s1 = await ctrl("bridge-stats", { target: "resume" });
    await new Promise((r) => setTimeout(r, 120));
    const s2 = await ctrl("bridge-stats", { target: "resume" });
    pausedStats2 = s2;
    if (s2.pipeWritten === s1.pipeWritten) {
      stalled = true;
      break;
    }
  }
  const bufferedDelta = pausedStats2.pipeWritten - beforePipe;
  assert(stalled && bufferedDelta < 80 * 1024 * 1024,
    "backpressure failed: stalled=" + stalled + " wrote=" + bufferedDelta + " of 134217728 bytes");

  // Cancel mid-stream and verify server connection tears down promptly.
  bpAbort.abort();
  await bpReader.cancel().catch(() => {});
  let tornDown = false;
  for (let i = 0; i < 30; i += 1) {
    const s = await ctrl("bridge-stats", { target: "resume" });
    if (s.activeConns === 0) {
      tornDown = true;
      break;
    }
    await new Promise((r) => setTimeout(r, 50));
  }
  assert(tornDown, "active stream connection leaked after cancellation");

  // Cross-tab isolation: an uncontrolled/unbound sibling window on the same origin
  // must NEVER borrow this tab's session!
  const tabCheck = await new Promise((resolve, reject) => {
    const popup = window.open("/strict-csp", "_blank");
    if (!popup) {
      reject(new Error("popup failed to open"));
      return;
    }
    popup.onload = async () => {
      try {
        const beforeBytes = fixtureHandle.stats().directBytes;
        const r = await popup.fetch("/downloads/resumable.bin");
        const sum = await sha256Hex(await r.arrayBuffer());
        const afterBytes = fixtureHandle.stats().directBytes;
        const scriptsInStrictCSP = popup.document.querySelectorAll("script").length;
        popup.close();
        resolve({ sum, borrowed: afterBytes !== beforeBytes, scriptsInStrictCSP });
      } catch (e) {
        popup.close();
        reject(e);
      }
    };
  });
  assert(tabCheck.sum === cfg.sha1536KB, "sibling tab native HTTPS fetch failed");
  assert(tabCheck.borrowed === false, "sibling tab borrowed another tab's upgrade session!");
  assert(tabCheck.scriptsInStrictCSP === 0, "strict CSP page must not have bootstrap script injected");

  // Protected writes & private cookie routes stay on native HTTPS and are never duplicated.
  const writeResp = await fetch("/api/write", { method: "POST", body: "payload" });
  const writeJson = await writeResp.json();
  assert(writeJson.count === 1, "POST write count=" + writeJson.count + ", want 1");
  const cookieResp = await fetch("/downloads/cookie-gated.bin");
  assert((await cookieResp.text()) === "cookie-gated", "cookie-gated route failed native HTTPS fallback");

  // Manager shutdown with a live tab must reject a pending body read, not
  // leave the worker waiting forever on a closed MessagePort.
  const pending = await fetch("/downloads/stream-128mb.bin?shutdown=1", {
    headers: { "If-Match": '"etag-128mb"' },
  });
  const reader = pending.body.getReader();
  assert(!(await reader.read()).done, "shutdown test never started streaming");
  await fixtureHandle.close();
  let interrupted = false;
  try {
    while (!(await reader.read()).done) { /* drain prefetched bytes */ }
  } catch {
    interrupted = true;
  }
  assert(interrupted, "closing the manager did not interrupt the active stream");

  // =========================================================================
  // Late session discard on abort, exposure revocation, and destination mismatch.
  // =========================================================================
  let lateClosed = false;
  const abortMidNegotiation = new AbortController();
  const lateProvider = makeFixtureProvider(cfg.resumeWS, {
    onClose: () => { lateClosed = true; },
  });
  const abortedHandle = await startWebUpgrade({
    signal: abortMidNegotiation.signal,
    provider: {
      async connect(target, signal) {
        const session = await lateProvider.connect(target, signal);
        abortMidNegotiation.abort();
        return session;
      },
    },
  });
  assert(abortedHandle.active === false && abortedHandle.reason === "aborted", "aborted negotiation activated late session");
  assert(lateClosed === true, "late session was not closed after tab abort");

  // A provider reporting the wrong destination must be rejected.
  let mismatchClosed = false;
  const mismatchHandle = await startWebUpgrade({
    provider: makeFixtureProvider(cfg.resumeWS, {
      overrideDestination: cfg.destB,
      onClose: () => { mismatchClosed = true; },
    }),
  });
  assert(mismatchHandle.active === false && mismatchHandle.reason === "destination-mismatch", "mismatched destination peer was accepted");
  assert(mismatchClosed === true, "mismatched destination session was not closed");

  // A provider omitting destination altogether when endpoint binds a destination must also fail closed.
  let missingDestClosed = false;
  const missingDestHandle = await startWebUpgrade({
    provider: {
      async connect() {
        return {
          route: "direct",
          openStream: async () => { throw new Error("should not open"); },
          close: async () => { missingDestClosed = true; },
        };
      },
    },
  });
  assert(missingDestHandle.active === false && missingDestHandle.reason === "destination-mismatch" && missingDestClosed,
    "undefined provider destination bypassed destination check");

  // Mid-chunk silent stream stall must time out and recover cleanly via retry / HTTPS.
  let stallStreamCalls = 0;
  const stallHandle = await startWebUpgrade({
    streamReadTimeoutMs: 300,
    logicalChunkBytes: 512 * 1024,
    maxRetries: 2,
    provider: {
      async connect(target) {
        return {
          destination: target.destination,
          route: "direct",
          async openStream(sig) {
            stallStreamCalls += 1;
            if (stallStreamCalls === 2) {
              // Blackhole Chunk 1 forever until read timeout cancels the stream!
              return {
                readable: new ReadableStream({ pull: () => new Promise(() => {}) }),
                writable: new WritableStream({ write() {}, close() {}, abort() {} }),
                route: "direct",
              };
            }
            return openWebSocketByteStream(cfg.resumeWS, "direct", sig);
          },
          close: async () => {},
        };
      },
    },
  });
  assert(stallHandle.active === true, "stallHandle failed to activate");
  const stallResp = await fetch("/downloads/resumable.bin?stalled_chunk=1");
  assert((await sha256Hex(await stallResp.arrayBuffer())) === cfg.sha1536KB, "stalled chunk recovery SHA-256 mismatch");
  assert(stallHandle.stats().chunkRetries >= 1, "stalled chunk did not trigger timeout retry");
  await stallHandle.close();

  // Exposure revocation during negotiation (on revokeURL origin) must never publish a late session!
  const revokeRes = await runCrossOriginSubmode(
    cfg.revokeURL + "/driver?submode=revoke&coord=" + encodeURIComponent(coord),
    "revoke",
  );
  assert(revokeRes.active === false && revokeRes.reason === "revoked" && revokeRes.closedOnRevoke === true,
    "revoked exposure published late session: " + JSON.stringify(revokeRes));

  // =========================================================================
  // Existing PWA Service Worker is never replaced.
  // =========================================================================
  const pwaRes = await runCrossOriginSubmode(cfg.pwaURL + "/", "pwa");
  assert(pwaRes.scripts.length === 1 && pwaRes.scripts[0].endsWith("/app-sw.js"), "PWA Service Worker was replaced: " + JSON.stringify(pwaRes.scripts));
  assert(pwaRes.txt === "pwa-native-payload", "PWA native fetch broken");

  // =========================================================================
  // Initial render, 8 MiB threshold, range semantics, path exclusions and
  // eligible fetches while the Portal relay data path is interrupted.
  // =========================================================================
  const threshRes = await runCrossOriginSubmode(
    cfg.threshURL + "/driver?submode=thresh&coord=" + encodeURIComponent(coord),
    "thresh",
  );

  assert(threshRes.initialTitle === "Unmodified Portal Site" && threshRes.hasHeading && threshRes.hasBootstrapScript,
    "unmodified site failed initial render: " + JSON.stringify(threshRes));
  assert(threshRes.sum7 === cfg.sha7MB && threshRes.after7 === 0, "7 MiB file should have stayed on native HTTPS");
  assert(threshRes.sumPriv === cfg.sha8MB && threshRes.txtUnk === "unknown-size-payload" && threshRes.afterNonEligible === 0,
    "/downloads-private or unknown-size response leaked onto upgrade path");
  assert(threshRes.sum8 === cfg.sha8MB && threshRes.after8 === 8 * 1024 * 1024, "8 MiB file did not upgrade");
  assert(threshRes.rangeStatus === 206 && threshRes.rangeCR === "bytes 1048576-2097151/10485760",
    "206 Content-Range mismatch: " + threshRes.rangeStatus + " " + threshRes.rangeCR);
  assert(threshRes.sumRange === cfg.sha10MBRange1MB && threshRes.afterRange === 9 * 1024 * 1024,
    "1 MiB Range of 10 MiB file did not upgrade properly");
  assert(threshRes.status416 === 416, "expected 416 status, got " + threshRes.status416);
  assert(threshRes.sumRelayDown === cfg.sha8MB, "eligible download failed when Portal relay data path was interrupted!");

  // =========================================================================
  // Block the fixture's direct route, leaving its transit route available.
  // Check adapter route accounting and relayed_only probe suppression.
  // =========================================================================
  await ctrl("set-bridge-blocked", { target: "resume", route: "direct", fault: "true" });
  await ctrl("set-bridge-blocked", { target: "resume", route: "transit", fault: "false" });

  const transitHandle = await startWebUpgrade({
    provider: createIVNPProvider({ client: makeMockIVNPClient(cfg.resumeWS, cfg.destA) }),
    logicalChunkBytes: 512 * 1024,
  });
  assert(transitHandle.active === true, "fixture transit session failed to connect: " + transitHandle.reason);

  // The fixture's transit stream is independent of the Portal relay.
  await ctrl("set-relay-blocked", { target: "true" });
  try {
    const trResp = await fetch("/downloads/resumable.bin?via=transit");
    assert(trResp.status === 200, "fixture transit fetch status=" + trResp.status);
    assert((await sha256Hex(await trResp.arrayBuffer())) === cfg.sha1536KB, "fixture transit payload mismatch");
  } finally {
    await ctrl("set-relay-blocked", { target: "false" });
  }
  const trStats = transitHandle.stats();
  assert(trStats.transitBytes === 1536 * 1024 && trStats.directBytes === 0,
    "expected transit counters only, got " + JSON.stringify(trStats));
  const goTransitStats = await ctrl("bridge-stats", { target: "resume" });
  assert(goTransitStats.tuTransitBytes >= 1536 * 1024, "tunnel-side transit byte counter did not record payload");
  await transitHandle.close();

  // Verify relayed_only: even with direct unblocked, relayed_only statement must NEVER dial direct!
  await ctrl("set-bridge-blocked", { target: "resume", route: "direct", fault: "false" });
  await ctrl("set-relayed-only-stmt", { fault: "true" });
  const dialsBeforeRelayedOnly = (await ctrl("bridge-stats", { target: "resume" })).directDials;
  const relayedOnlyHandle = await startWebUpgrade({
    provider: createIVNPProvider({ client: makeMockIVNPClient(cfg.resumeWS, cfg.destA) }),
  });
  assert(relayedOnlyHandle.active === true, "relayed_only session failed");
  const dialsAfterRelayedOnly = (await ctrl("bridge-stats", { target: "resume" })).directDials;
  assert(dialsAfterRelayedOnly === dialsBeforeRelayedOnly, "relayed_only probed the direct fixture route");
  await relayedOnlyHandle.close();
  await ctrl("set-relayed-only-stmt", { fault: "false" });

  // Block both fixture routes; native HTTPS remains usable.
  await ctrl("set-bridge-blocked", { target: "resume", route: "direct", fault: "true" });
  await ctrl("set-bridge-blocked", { target: "resume", route: "transit", fault: "true" });
  const bothBlockedHandle = await startWebUpgrade({
    provider: createIVNPProvider({ client: makeMockIVNPClient(cfg.resumeWS, cfg.destA) }),
  });
  assert(bothBlockedHandle.active === false, "session should not activate with both fixture routes blocked");
  const bothBlockedResp = await fetch("/downloads/resumable.bin?both_blocked=1");
  assert((await sha256Hex(await bothBlockedResp.arrayBuffer())) === cfg.sha1536KB, "HTTPS unusable when both fixture routes blocked");

  // =========================================================================
  // Interrupt the fixture's direct and transit streams mid-chunk, then
  // recover via HTTPS and check byte equality.
  // Then repeat with changed ETag, ignored Range (200), invalid Content-Range,
  // and truncated body -> all fail closed!
  // =========================================================================
  await ctrl("set-bridge-blocked", { target: "resume", route: "direct", fault: "false" });
  await ctrl("set-bridge-blocked", { target: "resume", route: "transit", fault: "false" });

  const recoveryHandle = await startWebUpgrade({
    provider: createIVNPProvider({ client: makeMockIVNPClient(cfg.resumeWS, cfg.destA) }),
    logicalChunkBytes: 512 * 1024, // 3 chunks of 512 KiB for 1536 KiB file
    maxRetries: 2,
  });
  assert(recoveryHandle.active === true, "recovery session failed to start");

  await recoveryHandle.close();

  // Script the provider's stream sequence independently of the adapter.
  let streamSeq = 0;
  const scriptedMultiHopProvider = {
    async connect(target) {
      return {
        destination: target.destination,
        route: "direct",
        async openStream(sig) {
          streamSeq += 1;
          if (streamSeq === 1) {
            // Chunk 0: succeeds on direct!
            return openWebSocketByteStream(cfg.resumeWS, "direct", sig);
          }
          if (streamSeq === 2) {
            // Chunk 1 attempt 1: interrupt mid-chunk at 200 KiB on direct!
            await ctrl("drop-next", { target: "resume", route: "direct", bytes: 200 * 1024 });
            return openWebSocketByteStream(cfg.resumeWS, "direct", sig);
          }
          if (streamSeq === 3) {
            // Chunk 1 attempt 2: recover over the fixture's transit stream.
            return openWebSocketByteStream(cfg.resumeWS, "transit", sig);
          }
          if (streamSeq === 4) {
            // Chunk 2 attempt 1: interrupt mid-chunk at 150 KiB on transit!
            await ctrl("drop-next", { target: "resume", route: "transit", bytes: 150 * 1024 });
            return openWebSocketByteStream(cfg.resumeWS, "transit", sig);
          }
          // Chunk 2 attempt 2+: provider completely unreachable -> forces recovery over native HTTPS!
          throw new Error("all provider paths lost");
        },
        close: async () => {},
      };
    },
  };

  const hopHandle = await startWebUpgrade({
    provider: scriptedMultiHopProvider,
    logicalChunkBytes: 512 * 1024,
    maxRetries: 2,
  });
  assert(hopHandle.active === true, "hopHandle failed to activate");

  const recoveredResp = await fetch("/downloads/resumable.bin?multihop=1");
  assert(recoveredResp.status === 200, "recovered response status=" + recoveredResp.status);
  const recoveredBuf = await recoveredResp.arrayBuffer();
  assert(recoveredBuf.byteLength === 1536 * 1024, "recovered byteLength=" + recoveredBuf.byteLength);
  assert((await sha256Hex(recoveredBuf)) === cfg.sha1536KB, "multi-hop recovered bytes SHA-256 mismatch!");
  const hopStats = hopHandle.stats();
  assert(
    hopStats.directBytes === 512 * 1024 &&
      hopStats.transitBytes === 512 * 1024 &&
      hopStats.httpsFallbackBytes === 512 * 1024 &&
      hopStats.chunkRetries >= 2,
    "expected 512 KiB each across direct -> transit -> HTTPS, got " + JSON.stringify(hopStats),
  );
  await hopHandle.close();

  // Repeat mid-transfer fail-closed tests for:
  // 1) changed ETag, 2) ignored Range (200 OK), 3) invalid Content-Range, 4) truncated body!
  for (const fault of ["etag", "status200", "badrange", "truncate"]) {
    await ctrl("set-https-fault", { fault });
    let chunkCall = 0;
    const fh = await startWebUpgrade({
      provider: {
        async connect(target) {
          return {
            destination: target.destination,
            route: "direct",
            async openStream(sig) {
              chunkCall += 1;
              if (chunkCall <= 2) {
                // Deliver Chunks 0 and 1 (first 1 MiB) cleanly so delivery has started!
                return openWebSocketByteStream(cfg.resumeWS, "direct", sig);
              }
              // Force Chunk 2 onto HTTPS where the server fault triggers!
              throw new Error("force https fault leg");
            },
            close: async () => {},
          };
        },
      },
      logicalChunkBytes: 512 * 1024,
      maxRetries: 1,
    });
    assert(fh.active === true, "fault handle failed to start for " + fault);

    let streamFailedClosed = false;
    try {
      const r = await fetch("/downloads/resumable.bin?fault=" + fault);
      await r.arrayBuffer();
    } catch {
      streamFailedClosed = true;
    }
    const stats = fh.stats();
    assert(stats.directBytes === 1024 * 1024,
      "expected 1 MiB before HTTPS recovery on " + fault + ": " + JSON.stringify(stats));
    assert(streamFailedClosed && stats.failedClosed >= 1,
      "resumable transfer did NOT fail closed on " + fault + ": " + JSON.stringify(stats));
    await fh.close();
  }
  await ctrl("set-https-fault", { fault: "" });

  // Clean disable / unregister check on Portal's worker first.
  await disableWebUpgrade();
  const remainingRegs = await navigator.serviceWorker.getRegistrations();
  assert(remainingRegs.length === 0, "disableWebUpgrade left Service Worker registered");

  // Late root-scope foreign PWA registration after Portal's worker is already
  // active must shut down Portal's session without unregistering the app's new worker.
  let latePWAClosed = false;
  const beforeLatePWA = await startWebUpgrade({
    provider: makeFixtureProvider(cfg.resumeWS, {
      onClose: () => { latePWAClosed = true; },
    }),
  });
  assert(beforeLatePWA.active === true, "beforeLatePWA failed to start");
  const lateReg = await navigator.serviceWorker.register("/late-app-sw.js", { scope: "/" });
  await navigator.serviceWorker.ready;
  for (let i = 0; i < 40; i += 1) {
    if (navigator.serviceWorker.controller?.scriptURL.endsWith("/late-app-sw.js")) break;
    await new Promise((r) => setTimeout(r, 25));
  }
  const lateRegs = await navigator.serviceWorker.getRegistrations();
  const lateScripts = lateRegs.map((r) => (r.active || r.waiting || r.installing)?.scriptURL || "");
  assert(latePWAClosed === true, "late foreign SW registration did not close Portal provider session");
  assert(lateScripts.length === 1 && lateScripts[0].endsWith("/late-app-sw.js"),
    "late root-scope foreign SW was unregistered or replaced: " + JSON.stringify(lateScripts));
  await lateReg.unregister();

  await fetch(coord + "/report", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ ok: true }),
  });
}

const submode = new URLSearchParams(location.search).get("submode");
if (submode === "revoke" || submode === "thresh") {
  (async () => {
    try {
      const result = submode === "revoke" ? await runRevokeSubmode() : await runThreshSubmode();
      window.parent.postMessage({ portalSubMode: submode, ok: true, result }, "*");
    } catch (err) {
      window.parent.postMessage({ portalSubMode: submode, ok: false, error: String(err?.stack || err) }, "*");
    }
  })();
} else {
  main().catch(async (err) => {
    try {
      await fetch(coord + "/report", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ok: false, error: String(err?.stack || err) }),
      });
    } catch {}
  });
}
</script>
</body>
</html>
`
