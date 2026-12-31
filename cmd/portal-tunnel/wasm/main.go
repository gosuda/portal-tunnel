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
)

var (
	errBrowserTunnelOptionsAreRequired = errors.New("browser tunnel options are required")
	errRelayURLIsRequired              = errors.New("relay URL is required")
	errRelayDidNotReturnPublicURL      = errors.New("relay did not return a public URL")
	errRelayDidNotReturnTCPAddress     = errors.New("relay did not return a public TCP address")
	errListenerOptionsAreRequired      = errors.New("listener options and callbacks are required")
	errSocketClosed                    = errors.New("socket is closed")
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

	listeners  map[uint64]*socketListener
	conns      map[uint64]*socketConn
	nextConnID atomic.Uint64
}

type socketListener struct {
	id          uint64
	ctx         context.Context
	cancel      context.CancelFunc
	callbacks   js.Value
	acceptSlots chan struct{}

	mu         sync.Mutex
	closed     bool
	exposure   *sdk.Exposure
	conns      map[uint64]*socketConn
	notifyOnce sync.Once
}

type writeRequest struct {
	data       []byte
	closeWrite bool
	resolve    js.Value
	reject     js.Value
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
	writeQueue        []writeRequest
	pendingWriteBytes int
	pendingWriteCount int
	writeClosed       bool
	connClosed        bool
	writeSignal       chan struct{}

	closeOnce sync.Once
}

func main() {
	connector := &browserConnector{
		listeners: make(map[uint64]*socketListener),
		conns:     make(map[uint64]*socketConn),
	}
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
	noop := js.FuncOf(func(_ js.Value, _ []js.Value) any { return nil })
	js.Global().Set("portalTunnel", map[string]any{
		"start":     bridge["start"],
		"stop":      bridge["stop"],
		"configure": noop,
		"listen": js.FuncOf(func(_ js.Value, _ []js.Value) any {
			return rejectedPromise(errSocketAPIUnavailable)
		}),
		"listeners": js.FuncOf(func(_ js.Value, _ []js.Value) any {
			return js.Global().Get("Array").New()
		}),
		"onListener": js.FuncOf(func(_ js.Value, _ []js.Value) any {
			return noop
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
	previous := c.listeners[listenerID]
	c.listeners[listenerID] = listener
	c.mu.Unlock()
	if previous != nil {
		go c.shutdownListener(previous, "")
	}

	return promise(func() (any, error) {
		normalizedRelays, err := utils.NormalizeRelayURLs(relays...)
		if err != nil {
			c.removeListener(listener)
			return nil, err
		}
		relays = normalizedRelays
		if len(relays) == 0 {
			c.removeListener(listener)
			return nil, errRelayURLIsRequired
		}
		if len(relays) != 1 {
			c.removeListener(listener)
			return nil, errExactlyOneRelayRequired
		}
		id, err := identity.Generate(name)
		if err != nil {
			c.removeListener(listener)
			return nil, fmt.Errorf("generate browser identity: %w", err)
		}
		var exposeOpts []sdk.Option
		if !useTLS {
			exposeOpts = append(exposeOpts, sdk.WithTCP())
		}
		exposure, err := sdk.Expose(ctx, id, relays, exposeOpts...)
		if err != nil {
			c.removeListener(listener)
			return nil, err
		}
		if !listener.attachExposure(exposure) {
			_ = exposure.Close()
			return nil, context.Canceled
		}

		var ready []sdk.RelayStatus
		if useTLS {
			ready, err = exposure.WaitReady(ctx)
		} else {
			ready, err = exposure.WaitTCPReady(ctx)
		}
		if err != nil {
			c.shutdownListener(listener, err.Error())
			return nil, err
		}
		if len(ready) == 0 {
			openErr := errRelayDidNotReturnTCPAddress
			if useTLS {
				openErr = errRelayDidNotReturnPublicURL
			}
			c.shutdownListener(listener, openErr.Error())
			return nil, openErr
		}
		first := ready[0]
		if useTLS && first.PublicURL == "" {
			c.shutdownListener(listener, errRelayDidNotReturnPublicURL.Error())
			return nil, errRelayDidNotReturnPublicURL
		}
		if !useTLS && first.TCPAddr == "" {
			c.shutdownListener(listener, errRelayDidNotReturnTCPAddress.Error())
			return nil, errRelayDidNotReturnTCPAddress
		}

		emitListenerEndpoint(listener, first)
		go c.runEndpointUpdates(listener, exposure, first.RelayURL, useTLS)
		go c.runAcceptLoop(listener, exposure)
		return map[string]any{
			"tcpAddr":   first.TCPAddr,
			"publicURL": first.PublicURL,
			"aliasURL":  first.AliasURL,
			"relayURL":  first.RelayURL,
		}, nil
	})
}

func emitListenerEndpoint(listener *socketListener, status sdk.RelayStatus) {
	listener.callbacks.Call("onEndpoint", status.TCPAddr, status.PublicURL, status.AliasURL, status.RelayURL)
}

func (c *browserConnector) runEndpointUpdates(listener *socketListener, exposure *sdk.Exposure, relayURL string, useTLS bool) {
	updates := exposure.Updates()
	for {
		select {
		case <-listener.ctx.Done():
			return
		case status, ok := <-updates:
			if !ok {
				return
			}
			if status.RelayURL != relayURL {
				continue
			}
			if status.Deselected || status.State == sdk.RelayFailed {
				reason := "relay listener failed"
				if status.Err != nil {
					reason = status.Err.Error()
				}
				go c.shutdownListener(listener, reason)
				return
			}
			if endpointStatusValid(status, useTLS) {
				emitListenerEndpoint(listener, status)
			} else {
				listener.callbacks.Call("onEndpoint", "", "", "", relayURL)
			}
		}
	}
}

func endpointStatusValid(status sdk.RelayStatus, useTLS bool) bool {
	if status.Deselected || status.State == sdk.RelayFailed {
		return false
	}
	if useTLS {
		return status.PublicURL != ""
	}
	return status.TCPAddr != ""
}

func (c *browserConnector) closeListener(_ js.Value, args []js.Value) any {
	if len(args) < 1 {
		return promise(func() (any, error) { return nil, nil })
	}
	listenerID, ok := jsUint64(args[0])
	if !ok {
		return promise(func() (any, error) { return nil, nil })
	}
	c.mu.Lock()
	listener := c.listeners[listenerID]
	delete(c.listeners, listenerID)
	c.mu.Unlock()
	return promise(func() (any, error) {
		if listener == nil {
			return nil, nil
		}
		c.shutdownListener(listener, "")
		return nil, nil
	})
}

func (c *browserConnector) acceptAck(_ js.Value, args []js.Value) any {
	if len(args) < 1 {
		return nil
	}
	listenerID, ok := jsUint64(args[0])
	if !ok {
		return nil
	}
	c.mu.Lock()
	listener := c.listeners[listenerID]
	c.mu.Unlock()
	if listener == nil {
		return nil
	}
	select {
	case <-listener.acceptSlots:
	default:
	}
	return nil
}

func (c *browserConnector) readCredit(_ js.Value, args []js.Value) any {
	if len(args) < 2 {
		return nil
	}
	connID, ok := jsUint64(args[0])
	if !ok {
		return nil
	}
	delta := jsInt(args[1], 0)
	if delta <= 0 {
		return nil
	}
	c.mu.Lock()
	sc := c.conns[connID]
	c.mu.Unlock()
	if sc == nil {
		return nil
	}
	sc.grantReadCredit(delta)
	return nil
}

func (c *browserConnector) writeConn(_ js.Value, args []js.Value) any {
	if len(args) < 2 {
		return rejectedPromise(errSocketClosed)
	}
	connID, ok := jsUint64(args[0])
	if !ok {
		return rejectedPromise(errSocketClosed)
	}
	chunk := args[1]
	c.mu.Lock()
	sc := c.conns[connID]
	c.mu.Unlock()
	if sc == nil {
		return rejectedPromise(errSocketClosed)
	}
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
	p, resolve, reject := newDeferredPromise()
	sc.enqueueReservedWrite(writeRequest{
		data:    data,
		resolve: resolve,
		reject:  reject,
	})
	return p
}

func (c *browserConnector) closeWriteConn(_ js.Value, args []js.Value) any {
	if len(args) < 1 {
		return rejectedPromise(errSocketClosed)
	}
	connID, ok := jsUint64(args[0])
	if !ok {
		return rejectedPromise(errSocketClosed)
	}
	c.mu.Lock()
	sc := c.conns[connID]
	c.mu.Unlock()
	if sc == nil {
		p, resolve, _ := newDeferredPromise()
		resolve.Invoke(js.Undefined())
		return p
	}
	p, resolve, reject := newDeferredPromise()
	sc.enqueueCloseWrite(writeRequest{
		closeWrite: true,
		resolve:    resolve,
		reject:     reject,
	})
	return p
}

func (c *browserConnector) closeConn(_ js.Value, args []js.Value) any {
	if len(args) < 1 {
		return nil
	}
	connID, ok := jsUint64(args[0])
	if !ok {
		return nil
	}
	c.mu.Lock()
	sc := c.conns[connID]
	c.mu.Unlock()
	if sc != nil {
		c.closeSocketConn(sc, false)
	}
	return nil
}

func (c *browserConnector) removeListener(listener *socketListener) {
	listener.cancel()
	c.mu.Lock()
	if c.listeners[listener.id] == listener {
		delete(c.listeners, listener.id)
	}
	c.mu.Unlock()
}

func (c *browserConnector) shutdownListener(listener *socketListener, reason string) {
	c.removeListener(listener)
	exposure, conns := listener.detach()
	listener.emitClose(reason)
	for _, sc := range conns {
		c.closeSocketConn(sc, true)
	}
	if exposure != nil {
		_ = exposure.Close()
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

		connID := c.nextConnID.Add(1)
		connCtx, connCancel := context.WithCancel(listener.ctx)
		stateful, ok := conn.(interface{ ConnectionState() tls.ConnectionState })
		sc := &socketConn{
			id:           connID,
			listener:     listener,
			conn:         conn,
			useTLS:       ok && stateful.ConnectionState().HandshakeComplete,
			ctx:          connCtx,
			cancel:       connCancel,
			creditSignal: make(chan struct{}, 1),
			writeSignal:  make(chan struct{}, 1),
		}

		if !c.registerSocketConn(listener, sc) {
			connCancel()
			_ = conn.Close()
			continue
		}

		listener.callbacks.Call("onAccept", float64(connID), addrString(conn.LocalAddr()), addrString(conn.RemoteAddr()), sc.useTLS)
		go c.runConnReadLoop(sc)
		go c.runConnWriteLoop(sc)
	}
}

func (c *browserConnector) registerSocketConn(listener *socketListener, sc *socketConn) bool {
	listener.mu.Lock()
	if listener.closed {
		listener.mu.Unlock()
		return false
	}
	listener.conns[sc.id] = sc
	listener.mu.Unlock()

	c.mu.Lock()
	c.conns[sc.id] = sc
	c.mu.Unlock()
	return true
}

func (c *browserConnector) closeSocketConn(sc *socketConn, notifyJS bool) {
	sc.closeOnce.Do(func() {
		sc.cancel()
		go func() { _ = sc.conn.Close() }()

		sc.creditMu.Lock()
		sc.buffered = 0
		sc.creditMu.Unlock()

		sc.writeMu.Lock()
		sc.connClosed = true
		sc.writeMu.Unlock()

		select {
		case sc.creditSignal <- struct{}{}:
		default:
		}
		select {
		case sc.writeSignal <- struct{}{}:
		default:
		}

		c.mu.Lock()
		delete(c.conns, sc.id)
		c.mu.Unlock()

		sc.listener.mu.Lock()
		delete(sc.listener.conns, sc.id)
		sc.listener.mu.Unlock()

		if notifyJS {
			sc.listener.callbacks.Call("onConnClose", float64(sc.id))
		}
	})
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
				c.closeSocketConn(sc, true)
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
		if err != nil {
			if sc.ctx.Err() != nil {
				return
			}
			if errors.Is(err, io.EOF) {
				if transportDone != nil {
					select {
					case <-transportDone:
						c.closeSocketConn(sc, true)
						return
					default:
					}
				}
				sc.listener.callbacks.Call("onEnd", float64(sc.id))
				if transportDone != nil {
					go c.closeConnWhenTransportDone(sc, transportDone)
				}
				return
			}
			if errors.Is(err, net.ErrClosed) {
				c.closeSocketConn(sc, true)
				return
			}
			sc.listener.callbacks.Call("onConnError", float64(sc.id), err.Error())
			c.closeSocketConn(sc, true)
			return
		}
	}
}

func (c *browserConnector) closeConnWhenTransportDone(sc *socketConn, transportDone <-chan struct{}) {
	select {
	case <-transportDone:
		c.closeSocketConn(sc, true)
	case <-sc.ctx.Done():
	}
}

func (c *browserConnector) runConnWriteLoop(sc *socketConn) {
	for {
		batch, closed := sc.nextWriteBatch()
		for _, req := range batch {
			c.executeWriteRequest(sc, req)
		}
		if closed {
			return
		}
	}
}

func (c *browserConnector) executeWriteRequest(sc *socketConn, req writeRequest) {
	if !req.closeWrite {
		defer sc.releaseWrite(len(req.data))
	}
	if sc.ctx.Err() != nil {
		rejectError(req.reject, errSocketClosed)
		return
	}
	if req.closeWrite {
		if sc.useTLS {
			rejectError(req.reject, errTLSHalfCloseUnsupported)
			return
		}
		var err error
		if half, ok := sc.conn.(interface{ CloseWrite() error }); ok {
			err = half.CloseWrite()
		}
		if err != nil && !errors.Is(err, net.ErrClosed) {
			rejectError(req.reject, err)
			return
		}
		req.resolve.Invoke(js.Undefined())
		return
	}
	written := 0
	for written < len(req.data) {
		n, err := sc.conn.Write(req.data[written:])
		if err != nil {
			rejectError(req.reject, err)
			return
		}
		if n == 0 {
			rejectError(req.reject, io.ErrShortWrite)
			return
		}
		written += n
	}
	req.resolve.Invoke(js.Undefined())
}

func (l *socketListener) attachExposure(exposure *sdk.Exposure) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return false
	}
	l.exposure = exposure
	return true
}

func (l *socketListener) detach() (*sdk.Exposure, []*socketConn) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closed = true
	l.cancel()
	exposure := l.exposure
	l.exposure = nil
	conns := make([]*socketConn, 0, len(l.conns))
	for _, sc := range l.conns {
		conns = append(conns, sc)
	}
	clear(l.conns)
	return exposure, conns
}

func (l *socketListener) emitClose(message string) {
	l.notifyOnce.Do(func() {
		l.callbacks.Call("onListenerClose", float64(l.id), message)
	})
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

func (sc *socketConn) waitReadWindow(transportDone <-chan struct{}) int {
	for sc.ctx.Err() == nil {
		sc.creditMu.Lock()
		credit := maxConnReadWindow - sc.buffered
		sc.creditMu.Unlock()
		if credit > 0 {
			return credit
		}
		select {
		case <-sc.ctx.Done():
			return 0
		case <-transportDone:
			return 0
		case <-sc.creditSignal:
		}
	}
	return 0
}

func (sc *socketConn) reserveWrite(length int) error {
	sc.writeMu.Lock()
	defer sc.writeMu.Unlock()
	if sc.connClosed {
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
	sc.pendingWriteBytes = max(sc.pendingWriteBytes-length, 0)
	sc.pendingWriteCount = max(sc.pendingWriteCount-1, 0)
	sc.writeMu.Unlock()
}

func (sc *socketConn) enqueueReservedWrite(req writeRequest) {
	sc.writeMu.Lock()
	if sc.connClosed || sc.writeClosed {
		closed := sc.connClosed
		sc.pendingWriteBytes = max(sc.pendingWriteBytes-len(req.data), 0)
		sc.pendingWriteCount = max(sc.pendingWriteCount-1, 0)
		sc.writeMu.Unlock()
		if closed {
			rejectError(req.reject, errSocketClosed)
		} else {
			rejectError(req.reject, errSocketWriteClosed)
		}
		return
	}
	sc.writeQueue = append(sc.writeQueue, req)
	sc.writeMu.Unlock()

	select {
	case sc.writeSignal <- struct{}{}:
	default:
	}
}

func (sc *socketConn) enqueueCloseWrite(req writeRequest) {
	sc.writeMu.Lock()
	if sc.connClosed || sc.writeClosed {
		sc.writeMu.Unlock()
		req.resolve.Invoke(js.Undefined())
		return
	}
	sc.writeClosed = true
	sc.writeQueue = append(sc.writeQueue, req)
	sc.writeMu.Unlock()

	select {
	case sc.writeSignal <- struct{}{}:
	default:
	}
}

func (sc *socketConn) nextWriteBatch() ([]writeRequest, bool) {
	for {
		sc.writeMu.Lock()
		if len(sc.writeQueue) > 0 {
			batch := sc.writeQueue
			sc.writeQueue = nil
			closed := sc.connClosed
			sc.writeMu.Unlock()
			return batch, closed
		}
		if sc.connClosed {
			sc.writeMu.Unlock()
			return nil, true
		}
		sc.writeMu.Unlock()

		select {
		case <-sc.ctx.Done():
			sc.writeMu.Lock()
			batch := sc.writeQueue
			sc.writeQueue = nil
			sc.connClosed = true
			sc.writeMu.Unlock()
			return batch, true
		case <-sc.writeSignal:
		}
	}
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
	p, _, reject := newDeferredPromise()
	rejectError(reject, err)
	return p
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

func addrString(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	return addr.String()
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
