//go:build js && wasm

package main

import (
	"context"
	"crypto/tls"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"syscall/js"
	"time"

	"github.com/gosuda/portal-tunnel/v2/portal/identity"
	"github.com/gosuda/portal-tunnel/v2/sdk"
	"github.com/gosuda/portal-tunnel/v2/utils"
)

//go:embed portal-sockets.js
var portalSocketsJS string

const (
	defaultListenerBacklog = 128
	maxListenerBacklog     = 1024
	connReadChunkSize      = 32 * 1024
	maxConnReadWindow      = 256 * 1024
	maxConnWriteWindow     = 256 * 1024
	maxConnWriteRequests   = 64
	connResetProbeInterval = 50 * time.Millisecond
)

var (
	errBrowserTunnelOptionsAreRequired = errors.New("browser tunnel options are required")
	errRelayURLIsRequired              = errors.New("relay URL is required")
	errRelayDidNotReturnPublicURL      = errors.New("relay did not return a public URL")
	errRelayDidNotReturnTCPAddress     = errors.New("relay did not return a public TCP address")
	errListenerOptionsAreRequired      = errors.New("listener options and callbacks are required")
	errSocketClosed                    = errors.New("socket is closed")
	errSocketStreamReset               = errors.New("stream reset")
	errSocketWriteClosed               = errors.New("socket write side is closed")
	errInvalidWriteBuffer              = errors.New("write payload must be a Uint8Array")
	errWritePayloadTooLarge            = errors.New("write payload exceeds socket write window")
	errWriteBufferFull                 = errors.New("socket write buffer full")
	errExactlyOneRelayRequired         = errors.New("browser socket listeners require exactly one relay URL")
	errTLSHalfCloseUnsupported         = errors.New("half-close is unsupported on Keyless TLS browser sockets; close the connection instead")
	errSocketAPIUnavailable            = errors.New("strict CSP blocked the socket API installer; load /api/install/bin/js-sockets before the WASM module")
)

type browserConnector struct {
	mu       sync.Mutex
	cancel   context.CancelFunc
	exposure *sdk.Exposure

	// mu protects listener membership, its exposure and its child sockets.
	listeners  map[uint64]*socketListener
	nextConnID atomic.Uint64
}

type socketListener struct {
	id          uint64
	ctx         context.Context
	cancel      context.CancelFunc
	callbacks   js.Value
	acceptSlots chan struct{}

	exposure *sdk.Exposure
	conns    map[uint64]*socketConn
}

type writeRequest struct {
	data    []byte // nil is the ordered write-side FIN.
	resolve js.Value
	reject  js.Value
}

type socketConn struct {
	id       uint64
	listener *socketListener
	conn     net.Conn
	useTLS   bool
	ctx      context.Context
	cancel   context.CancelFunc

	creditMu     sync.Mutex
	buffered     int
	creditSignal chan struct{}

	writeMu           sync.Mutex
	writes            chan *writeRequest
	pendingWriteBytes int
	pendingWriteCount int
	writeClosed       bool
}

func main() {
	connector := &browserConnector{listeners: make(map[uint64]*socketListener)}
	bridge := map[string]any{
		"start":          js.FuncOf(connector.start),
		"stop":           js.FuncOf(connector.stop),
		"openListener":   js.FuncOf(connector.openListener),
		"closeListener":  js.FuncOf(connector.closeListener),
		"acceptAck":      js.FuncOf(connector.acceptAck),
		"readCredit":     js.FuncOf(connector.readCredit),
		"writeConn":      js.FuncOf(connector.writeConn),
		"closeWriteConn": js.FuncOf(connector.closeWriteConn),
		"closeConn":      js.FuncOf(connector.closeConn),
	}

	installPortalSockets(bridge)
	select {}
}

func installPortalSockets(bridge map[string]any) {
	installFn := js.Global().Get("__portalInstallSockets")
	dynamic := false
	if installFn.Type() != js.TypeFunction {
		installFn = evaluatePortalSockets()
		dynamic = installFn.Type() == js.TypeFunction
	}
	if installFn.Type() != js.TypeFunction {
		installStrictCSPFallback(bridge)
		return
	}
	installFn.Invoke(js.ValueOf(bridge))
	if dynamic {
		js.Global().Delete("__portalInstallSockets")
	}
}

func evaluatePortalSockets() (installFn js.Value) {
	defer func() {
		if recovered := recover(); recovered != nil {
			switch recovered.(type) {
			case js.Error, *js.Error:
				installFn = js.Undefined()
			default:
				panic(recovered)
			}
		}
	}()
	js.Global().Get("Function").New("globalThis", portalSocketsJS).Invoke(js.Global())
	return js.Global().Get("__portalInstallSockets")
}

func installStrictCSPFallback(bridge map[string]any) {
	js.Global().Set("portalTunnel", map[string]any{
		"start": bridge["start"],
		"stop":  bridge["stop"],
		"listen": js.FuncOf(func(_ js.Value, _ []js.Value) any {
			return rejectedPromise(errSocketAPIUnavailable)
		}),
		"socketAPIError": errSocketAPIUnavailable.Error(),
	})
}

func (c *browserConnector) start(_ js.Value, args []js.Value) any {
	return promise(func() (any, error) {
		if len(args) != 1 || args[0].Type() != js.TypeObject {
			return nil, errBrowserTunnelOptionsAreRequired
		}
		options := args[0]
		name := strings.TrimSpace(jsString(options.Get("name")))
		relays := jsRelayList(options)
		body := jsString(options.Get("body"))
		if len(relays) == 0 {
			return nil, errRelayURLIsRequired
		}

		ctx, cancel, exposure, err := exposeStartBrowserConnector(name, relays)
		if err != nil {
			return nil, err
		}

		c.mu.Lock()
		previousCancel := c.cancel
		previousExposure := c.exposure
		c.cancel = cancel
		c.exposure = exposure
		c.mu.Unlock()
		if previousCancel != nil {
			previousCancel()
		}
		if previousExposure != nil {
			_ = previousExposure.Close()
		}
		return awaitStartBrowserConnectorReady(ctx, c, exposure, body)
	})
}

func exposeStartBrowserConnector(name string, relays []string) (context.Context, context.CancelFunc, *sdk.Exposure, error) {
	id, err := identity.Generate(name)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("generate browser identity: %w", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	exposure, err := sdk.Expose(ctx, id, relays)
	if err != nil {
		cancel()
		return nil, nil, nil, err
	}
	return ctx, cancel, exposure, nil
}

func awaitStartBrowserConnectorReady(ctx context.Context, c *browserConnector, exposure *sdk.Exposure, body string) (map[string]any, error) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte(body))
	})
	go func() {
		_ = sdk.RunHTTP(ctx, exposure, handler, "")
	}()

	ready, err := exposure.WaitReady(ctx)
	if err != nil {
		c.clear(exposure)
		return nil, err
	}
	if len(ready) == 0 || ready[0].PublicURL == "" {
		c.clear(exposure)
		return nil, errRelayDidNotReturnPublicURL
	}
	return map[string]any{
		"publicURL": ready[0].PublicURL,
		"aliasURL":  ready[0].AliasURL,
	}, nil
}

func (c *browserConnector) stop(_ js.Value, _ []js.Value) any {
	return promise(func() (any, error) {
		c.mu.Lock()
		cancel := c.cancel
		exposure := c.exposure
		c.cancel = nil
		c.exposure = nil
		c.mu.Unlock()
		if cancel != nil {
			cancel()
		}
		if exposure != nil {
			return nil, exposure.Close()
		}
		return nil, nil
	})
}

func (c *browserConnector) clear(exposure *sdk.Exposure) {
	c.mu.Lock()
	var cancel context.CancelFunc
	if c.exposure == exposure {
		cancel = c.cancel
		c.cancel = nil
		c.exposure = nil
	}
	c.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	_ = exposure.Close()
}

func (c *browserConnector) openListener(_ js.Value, args []js.Value) any {
	if len(args) < 3 || args[1].Type() != js.TypeObject || args[2].Type() != js.TypeObject {
		return rejectedPromise(errListenerOptionsAreRequired)
	}
	listenerID, ok := jsUint64(args[0])
	if !ok {
		return rejectedPromise(errListenerOptionsAreRequired)
	}
	options := args[1]
	callbacks := args[2]
	name := strings.TrimSpace(jsString(options.Get("name")))
	relays := jsRelayList(options)
	useTLS := jsBool(options.Get("tls"))
	backlog := clampBacklog(jsInt(options.Get("backlog"), defaultListenerBacklog))

	ctx, cancel := context.WithCancel(context.Background())
	listener := &socketListener{
		id:          listenerID,
		ctx:         ctx,
		cancel:      cancel,
		callbacks:   callbacks,
		acceptSlots: make(chan struct{}, backlog),
		conns:       make(map[uint64]*socketConn),
	}

	c.mu.Lock()
	c.listeners[listenerID] = listener
	c.mu.Unlock()

	return promise(func() (_ any, err error) {
		defer func() {
			if err != nil {
				c.shutdownListener(listener, err.Error())
			}
		}()
		relays, err := utils.NormalizeRelayURLs(relays...)
		if err != nil {
			return nil, err
		}
		if len(relays) == 0 {
			return nil, errRelayURLIsRequired
		}
		if len(relays) != 1 {
			return nil, errExactlyOneRelayRequired
		}
		id, err := identity.Generate(name)
		if err != nil {
			return nil, fmt.Errorf("generate browser identity: %w", err)
		}
		var exposeOpts []sdk.Option
		if !useTLS {
			exposeOpts = append(exposeOpts, sdk.WithTCP())
		}
		exposure, err := sdk.Expose(ctx, id, relays, exposeOpts...)
		if err != nil {
			return nil, err
		}
		c.mu.Lock()
		if c.listeners[listenerID] != listener {
			c.mu.Unlock()
			_ = exposure.Close()
			return nil, context.Canceled
		}
		listener.exposure = exposure
		c.mu.Unlock()

		var ready []sdk.RelayStatus
		if useTLS {
			ready, err = exposure.WaitReady(ctx)
		} else {
			ready, err = exposure.WaitTCPReady(ctx)
		}
		if err != nil {
			return nil, err
		}
		if useTLS && (len(ready) == 0 || ready[0].PublicURL == "") {
			return nil, errRelayDidNotReturnPublicURL
		}
		if !useTLS && (len(ready) == 0 || ready[0].TCPAddr == "") {
			return nil, errRelayDidNotReturnTCPAddress
		}

		emitListenerEndpoint(listener, ready[0])
		go c.runEndpointUpdates(listener, exposure)
		go c.runAcceptLoop(listener, exposure)
		return nil, nil
	})
}

func emitListenerEndpoint(listener *socketListener, status sdk.RelayStatus) {
	listener.callbacks.Call("onEndpoint", status.TCPAddr, status.PublicURL, status.AliasURL, status.RelayURL)
}

func (c *browserConnector) runEndpointUpdates(listener *socketListener, exposure *sdk.Exposure) {
	updates := exposure.Updates()
	for {
		select {
		case <-listener.ctx.Done():
			return
		case _, ok := <-updates:
			if !ok {
				return
			}
		}
		// Updates may be coalesced or predate WaitReady. Only the single
		// configured relay's current snapshot describes the live endpoint.
		relays := exposure.Relays()
		if len(relays) == 0 || relays[0].Deselected || relays[0].State == sdk.RelayFailed {
			reason := "relay listener failed"
			if len(relays) > 0 && relays[0].Err != nil {
				reason = relays[0].Err.Error()
			}
			c.shutdownListener(listener, reason)
			return
		}
		emitListenerEndpoint(listener, relays[0])
	}
}

func (c *browserConnector) listener(args []js.Value) *socketListener {
	if len(args) == 0 {
		return nil
	}
	id, ok := jsUint64(args[0])
	if !ok {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.listeners[id]
}

func (c *browserConnector) closeListener(_ js.Value, args []js.Value) any {
	listener := c.listener(args)
	return promise(func() (any, error) {
		if listener != nil {
			c.shutdownListener(listener, "")
		}
		return nil, nil
	})
}

func (c *browserConnector) acceptAck(_ js.Value, args []js.Value) any {
	if listener := c.listener(args); listener != nil {
		select {
		case <-listener.acceptSlots:
		default:
		}
	}
	return nil
}

func (c *browserConnector) socket(args []js.Value) *socketConn {
	if len(args) < 2 {
		return nil
	}
	listenerID, validListener := jsUint64(args[0])
	connID, validConn := jsUint64(args[1])
	if !validListener || !validConn {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if listener := c.listeners[listenerID]; listener != nil {
		return listener.conns[connID]
	}
	return nil
}

func (c *browserConnector) readCredit(_ js.Value, args []js.Value) any {
	if sc := c.socket(args); sc != nil && len(args) == 3 {
		if delta := jsInt(args[2], 0); delta > 0 {
			sc.grantReadCredit(delta)
		}
	}
	return nil
}

func (c *browserConnector) writeConn(_ js.Value, args []js.Value) any {
	sc := c.socket(args)
	if sc == nil || len(args) != 3 {
		return rejectedPromise(errSocketClosed)
	}
	chunk := args[2]
	length, err := inspectJSBytes(chunk)
	if err != nil {
		return rejectedPromise(err)
	}
	if length > maxConnWriteWindow {
		return rejectedPromise(errWritePayloadTooLarge)
	}
	if err := sc.reserveWrite(length); err != nil {
		return rejectedPromise(err)
	}
	data := make([]byte, length)
	if length > 0 {
		js.CopyBytesToGo(data, chunk)
	}
	return sc.enqueueWrite(data)
}

func (c *browserConnector) closeWriteConn(_ js.Value, args []js.Value) any {
	if sc := c.socket(args); sc != nil {
		return sc.enqueueWrite(nil)
	}
	return rejectedPromise(errSocketClosed)
}

func (c *browserConnector) closeConn(_ js.Value, args []js.Value) any {
	if sc := c.socket(args); sc != nil && c.removeSocket(sc) {
		sc.close()
	}
	return nil
}

func (c *browserConnector) shutdownListener(listener *socketListener, reason string) {
	c.mu.Lock()
	if c.listeners[listener.id] != listener {
		c.mu.Unlock()
		return
	}
	delete(c.listeners, listener.id)
	conns := listener.conns
	listener.conns = nil
	c.mu.Unlock()

	listener.cancel()
	listener.callbacks.Call("onListenerClose", reason)
	for _, sc := range conns {
		sc.close()
	}
	if listener.exposure != nil {
		_ = listener.exposure.Close()
	}
}

func (c *browserConnector) runAcceptLoop(listener *socketListener, exposure *sdk.Exposure) {
	for {
		select {
		case <-listener.ctx.Done():
			return
		case listener.acceptSlots <- struct{}{}:
		}

		conn, err := exposure.Accept()
		if err != nil {
			reason := ""
			if listener.ctx.Err() == nil && !errors.Is(err, net.ErrClosed) {
				reason = err.Error()
			}
			c.shutdownListener(listener, reason)
			return
		}

		if !c.acceptSocket(listener, conn) {
			return
		}
	}
}

func (c *browserConnector) acceptSocket(listener *socketListener, conn net.Conn) bool {
	stateful, ok := conn.(interface{ ConnectionState() tls.ConnectionState })
	ctx, cancel := context.WithCancel(listener.ctx)
	sc := &socketConn{
		id:           c.nextConnID.Add(1),
		listener:     listener,
		conn:         conn,
		useTLS:       ok && stateful.ConnectionState().HandshakeComplete,
		ctx:          ctx,
		cancel:       cancel,
		creditSignal: make(chan struct{}, 1),
		// Admission counts in-flight writes too. One extra slot guarantees
		// that the final CloseWrite never blocks a JS callback.
		writes: make(chan *writeRequest, maxConnWriteRequests+1),
	}
	c.mu.Lock()
	if c.listeners[listener.id] != listener {
		c.mu.Unlock()
		cancel()
		_ = conn.Close()
		return false
	}
	listener.conns[sc.id] = sc
	c.mu.Unlock()

	listener.callbacks.Call("onAccept", float64(sc.id), sc.useTLS, maxConnReadWindow)
	go c.runConnReadLoop(sc)
	go sc.runWrites()
	return true
}

func (c *browserConnector) removeSocket(sc *socketConn) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if sc.listener.conns[sc.id] == nil {
		return false
	}
	delete(sc.listener.conns, sc.id)
	return true
}

func (c *browserConnector) closeSocketConn(sc *socketConn) {
	if c.removeSocket(sc) {
		sc.close()
		sc.listener.callbacks.Call("onConnClose", float64(sc.id))
	}
}

// Only the owner that removed the socket or detached its listener closes it.
func (sc *socketConn) close() {
	sc.writeMu.Lock()
	sc.cancel()
	close(sc.writes)
	sc.writeMu.Unlock()
	go func() { _ = sc.conn.Close() }()
}

func (c *browserConnector) runConnReadLoop(sc *socketConn) {
	var transportDone <-chan struct{}
	if carrier, ok := sc.conn.(interface{ TransportDone() <-chan struct{} }); ok {
		transportDone = carrier.TransportDone()
	}
	uint8ArrayCtor := js.Global().Get("Uint8Array")
	buf := make([]byte, connReadChunkSize)
	for {
		credit := sc.waitReadWindow(transportDone)
		if credit == 0 {
			if sc.ctx.Err() == nil {
				if probeStreamReset(sc.conn) {
					sc.listener.callbacks.Call("onConnError", float64(sc.id), errSocketStreamReset.Error())
				}
				c.closeSocketConn(sc)
			}
			return
		}
		n, err := sc.conn.Read(buf[:min(credit, len(buf))])
		if n > 0 {
			sc.addBuffered(n)
			chunk := uint8ArrayCtor.New(n)
			js.CopyBytesToJS(chunk, buf[:n])
			sc.listener.callbacks.Call("onData", float64(sc.id), chunk)
		}
		if err == nil {
			continue
		}
		if sc.ctx.Err() != nil {
			return
		}
		if errors.Is(err, io.EOF) {
			select {
			case <-transportDone:
				c.closeSocketConn(sc)
				return
			default:
			}
			sc.listener.callbacks.Call("onEnd", float64(sc.id))
			// A peer FIN leaves the other direction usable until the carrier dies.
			select {
			case <-sc.ctx.Done():
			case <-transportDone:
				c.closeSocketConn(sc)
			}
			return
		}
		if !errors.Is(err, net.ErrClosed) {
			sc.listener.callbacks.Call("onConnError", float64(sc.id), err.Error())
		}
		c.closeSocketConn(sc)
		return
	}
}

func (sc *socketConn) runWrites() {
	for req := range sc.writes {
		err := sc.write(req.data)
		if req.data != nil {
			sc.releaseWrite(len(req.data))
		}
		if err != nil {
			rejectError(req.reject, err)
		} else {
			req.resolve.Invoke(js.Undefined())
		}
	}
}

func (sc *socketConn) write(data []byte) error {
	if sc.ctx.Err() != nil {
		return errSocketClosed
	}
	if data == nil {
		if sc.useTLS {
			return errTLSHalfCloseUnsupported
		}
		if half, ok := sc.conn.(interface{ CloseWrite() error }); ok {
			if err := half.CloseWrite(); !errors.Is(err, net.ErrClosed) {
				return err
			}
		}
		return nil
	}
	for len(data) > 0 {
		n, err := sc.conn.Write(data)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

func (sc *socketConn) addBuffered(n int) {
	sc.creditMu.Lock()
	sc.buffered += n
	sc.creditMu.Unlock()
}

func (sc *socketConn) grantReadCredit(delta int) {
	sc.creditMu.Lock()
	sc.buffered = max(sc.buffered-delta, 0)
	ready := sc.buffered < maxConnReadWindow
	sc.creditMu.Unlock()
	if ready {
		select {
		case sc.creditSignal <- struct{}{}:
		default:
		}
	}
}

func probeStreamReset(conn net.Conn) bool {
	prober, ok := conn.(interface{ ProbeReset() bool })
	return ok && prober.ProbeReset()
}

func (sc *socketConn) waitReadWindow(transportDone <-chan struct{}) int {
	sc.creditMu.Lock()
	credit := maxConnReadWindow - sc.buffered
	sc.creditMu.Unlock()
	if credit > 0 {
		return credit
	}

	var resetTicks <-chan time.Time
	if _, ok := sc.conn.(interface{ ProbeReset() bool }); ok {
		ticker := time.NewTicker(connResetProbeInterval)
		defer ticker.Stop()
		resetTicks = ticker.C
	}
	for sc.ctx.Err() == nil {
		select {
		case <-sc.ctx.Done():
			return 0
		case <-transportDone:
			return 0
		case <-resetTicks:
			if probeStreamReset(sc.conn) {
				return 0
			}
		case <-sc.creditSignal:
			sc.creditMu.Lock()
			credit = maxConnReadWindow - sc.buffered
			sc.creditMu.Unlock()
			if credit > 0 {
				return credit
			}
		}
	}
	return 0
}

func (sc *socketConn) reserveWrite(length int) error {
	sc.writeMu.Lock()
	defer sc.writeMu.Unlock()
	if sc.ctx.Err() != nil {
		return errSocketClosed
	}
	if sc.writeClosed {
		return errSocketWriteClosed
	}
	if sc.pendingWriteCount >= maxConnWriteRequests || sc.pendingWriteBytes+length > maxConnWriteWindow {
		return errWriteBufferFull
	}
	sc.pendingWriteBytes += length
	sc.pendingWriteCount++
	return nil
}

func (sc *socketConn) releaseWrite(length int) {
	sc.writeMu.Lock()
	sc.pendingWriteBytes -= length
	sc.pendingWriteCount--
	sc.writeMu.Unlock()
}

// Copying from JS can re-enter the bridge. Recheck closure after the copy,
// and never invoke a JS callback under writeMu.
func (sc *socketConn) enqueueWrite(data []byte) js.Value {
	p, resolve, reject := newDeferredPromise()
	sc.writeMu.Lock()
	closed := sc.ctx.Err() != nil
	if !closed && !sc.writeClosed {
		sc.writeClosed = data == nil
		sc.writes <- &writeRequest{data: data, resolve: resolve, reject: reject}
		sc.writeMu.Unlock()
		return p
	}
	sc.writeMu.Unlock()
	if data == nil {
		resolve.Invoke(js.Undefined())
		return p
	}
	sc.releaseWrite(len(data))
	if closed {
		rejectError(reject, errSocketClosed)
	} else {
		rejectError(reject, errSocketWriteClosed)
	}
	return p
}

func promise(run func() (any, error)) js.Value {
	p, resolve, reject := newDeferredPromise()
	go func() {
		value, err := run()
		if err != nil {
			rejectError(reject, err)
			return
		}
		resolve.Invoke(js.ValueOf(value))
	}()
	return p
}

func newDeferredPromise() (promiseVal, resolve, reject js.Value) {
	executor := js.FuncOf(func(_ js.Value, args []js.Value) any {
		resolve = args[0]
		reject = args[1]
		return nil
	})
	promiseVal = js.Global().Get("Promise").New(executor)
	executor.Release()
	return promiseVal, resolve, reject
}

func rejectedPromise(err error) js.Value {
	return js.Global().Get("Promise").Call("reject", js.Global().Get("Error").New(err.Error()))
}

func rejectError(reject js.Value, err error) {
	reject.Invoke(js.Global().Get("Error").New(err.Error()))
}

func clampBacklog(backlog int) int {
	if backlog <= 0 {
		return defaultListenerBacklog
	}
	return min(backlog, maxListenerBacklog)
}

func jsRelayList(options js.Value) []string {
	var relays []string
	seen := make(map[string]bool)
	add := func(value string) {
		trimmed := strings.TrimSpace(value)
		if trimmed == "" || seen[trimmed] {
			return
		}
		seen[trimmed] = true
		relays = append(relays, trimmed)
	}
	add(jsString(options.Get("relayURL")))
	rawList := options.Get("relays")
	if rawList.Type() == js.TypeObject && js.Global().Get("Array").Call("isArray", rawList).Bool() {
		n := rawList.Length()
		for i := range n {
			add(jsString(rawList.Index(i)))
		}
	}
	return relays
}

func jsString(v js.Value) string {
	if v.Type() == js.TypeString {
		return v.String()
	}
	return ""
}

func jsBool(v js.Value) bool {
	if v.Type() == js.TypeBoolean {
		return v.Bool()
	}
	return false
}

func jsInt(v js.Value, fallback int) int {
	if v.Type() == js.TypeNumber {
		return v.Int()
	}
	return fallback
}

func jsUint64(v js.Value) (uint64, bool) {
	if v.Type() != js.TypeNumber {
		return 0, false
	}
	f := v.Float()
	if !(f >= 0 && f <= 9007199254740991) {
		return 0, false
	}
	u := uint64(f)
	if float64(u) != f {
		return 0, false
	}
	return u, true
}

func inspectJSBytes(chunk js.Value) (int, error) {
	if chunk.Type() != js.TypeObject {
		return 0, errInvalidWriteBuffer
	}
	uint8ArrayCtor := js.Global().Get("Uint8Array")
	clampedCtor := js.Global().Get("Uint8ClampedArray")
	if !chunk.InstanceOf(uint8ArrayCtor) && (clampedCtor.Type() != js.TypeFunction || !chunk.InstanceOf(clampedCtor)) {
		return 0, errInvalidWriteBuffer
	}
	length := jsInt(chunk.Get("byteLength"), -1)
	if length < 0 {
		return 0, errInvalidWriteBuffer
	}
	return length, nil
}
