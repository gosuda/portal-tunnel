package webupgrade

import (
	"bytes"
	"context"
	"crypto/rand"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/gosuda/portal-tunnel/v2/types"
	"github.com/gosuda/portal-tunnel/v2/utils"
)

//go:generate bun install --cwd browser --frozen-lockfile --ignore-scripts
//go:generate bun --cwd browser run build-crypto.js
//go:embed browser/bootstrap.js browser/runtime.js browser/sw.js browser/policy.js browser/crypto.js browser/providers/ivnp.js
var browserFS embed.FS

const (
	maxInspectHTMLBytes    = 256 << 10
	maxPublisherManifest   = 1 << 20
	publisherFetchTimeout  = 2 * time.Second
	bootstrapScriptTag     = `<script type="module" src="` + types.PathWebUpgradeBootstrap + `" async></script>`
	injectedETagSuffix     = `-pu"`
	unregisterWorkerScript = `self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (event) => {
  event.waitUntil(self.registration.unregister());
});
`
)

// StreamRoute classifies the transport route that carried an upgraded stream
// request for tunnel-side observability counters.
type StreamRoute string

const (
	StreamRouteUnknown StreamRoute = ""
	StreamRouteDirect  StreamRoute = "direct"
	StreamRouteTransit StreamRoute = "transit"
)

type streamRouteContextKey struct{}

// WithStreamRoute tags ctx with the underlying transport route class.
func WithStreamRoute(ctx context.Context, route StreamRoute) context.Context {
	return context.WithValue(ctx, streamRouteContextKey{}, route)
}

// StreamRouteFromContext extracts the transport route class from ctx.
func StreamRouteFromContext(ctx context.Context) StreamRoute {
	if ctx == nil {
		return StreamRouteUnknown
	}
	route, _ := ctx.Value(streamRouteContextKey{}).(StreamRoute)
	return route
}

// Config configures opt-in browser download upgrade on a tunnel HTTP gateway.
type Config struct {
	Identity         types.Identity
	UpgradePaths     []string
	UpgradeMinSize   int64
	StaticRoot       string
	RoutePrefixes    []string
	RelayedOnly      bool
	DirectStatement  func() string
	AllowedHost      func(host string) bool
	SignalingHandler http.Handler
}

// FileMeta describes a verified static representation eligible for size-gated
// or resumable range upgrades without speculative HEAD probes.
type FileMeta struct {
	Size            int64  `json:"size"`
	ETag            string `json:"etag"`
	ContentEncoding string `json:"content_encoding,omitempty"`
}

// DiscoveryResponse is served at GET /_portal/upgrade/discovery on the tenant origin.
type DiscoveryResponse struct {
	PortalWebUpgrade bool                `json:"portal_webupgrade"`
	Enabled          bool                `json:"enabled"`
	Generation       string              `json:"generation,omitempty"`
	Address          string              `json:"address,omitempty"`
	Name             string              `json:"name,omitempty"`
	RelayedOnly      bool                `json:"relayed_only,omitempty"`
	DirectStatement  string              `json:"direct_statement,omitempty"`
	StreamPort       string              `json:"stream_port,omitempty"`
	SignalURL        string              `json:"signal_url,omitempty"`
	UpgradePaths     []string            `json:"upgrade_paths,omitempty"`
	UpgradeMinSize   int64               `json:"upgrade_min_size,omitempty"`
	Files            map[string]FileMeta `json:"files,omitempty"`
}

type publisherManifest struct {
	Version string              `json:"version"`
	Files   map[string]FileMeta `json:"files"`
}

// Stats reports point-in-time tunnel-side browser upgrade request and payload counters.
type Stats struct {
	StreamRequests   uint64 `json:"stream_requests"`
	DirectRequests   uint64 `json:"direct_requests"`
	TransitRequests  uint64 `json:"transit_requests"`
	StreamBytes      uint64 `json:"stream_bytes"`
	DirectBytes      uint64 `json:"direct_bytes"`
	TransitBytes     uint64 `json:"transit_bytes"`
	RejectedRequests uint64 `json:"rejected_requests"`
}

// Handler wraps a tunnel HTTP handler with opt-in browser download upgrade
// endpoints, conflict-safe HTML bootstrap injection, and a strict StreamHandler
// gate for upgraded provider streams.
type Handler struct {
	next            http.Handler
	identity        types.Identity
	generation      string
	upgradePaths    []string
	upgradeMinSize  int64
	relayedOnly     bool
	directStatement func() string
	allowedHost     func(string) bool
	signaling       http.Handler
	enabled         bool
	closed          atomic.Bool

	streamRequests   atomic.Uint64
	directRequests   atomic.Uint64
	transitRequests  atomic.Uint64
	streamBytes      atomic.Uint64
	directBytes      atomic.Uint64
	transitBytes     atomic.Uint64
	rejectedRequests atomic.Uint64
}

// New validates cfg, checks for route or static-file conflicts on /_portal/upgrade/,
// and returns a Handler wrapping next.
func New(next http.Handler, cfg Config) (*Handler, error) {
	if next == nil {
		return nil, errors.New("webupgrade: next handler is required")
	}
	if cfg.UpgradeMinSize < 0 {
		return nil, errors.New("webupgrade: upgrade_min_size cannot be negative")
	}
	paths, err := NormalizePaths(cfg.UpgradePaths)
	if err != nil {
		return nil, err
	}
	if cfg.UpgradeMinSize > 0 && len(paths) == 0 {
		return nil, errors.New("webupgrade: upgrade_min_size requires at least one upgrade_path")
	}
	gen, err := randomGenerationHex()
	if err != nil {
		return nil, err
	}
	enabled := len(paths) > 0
	if enabled && hasReservedConflict(cfg.StaticRoot, cfg.RoutePrefixes) {
		log.Warn().
			Str("reserved_prefix", types.PathWebUpgradePrefix).
			Msg("skipping browser download upgrade activation due to conflicting route or static path")
		enabled = false
	}
	return &Handler{
		next:            next,
		identity:        cfg.Identity,
		generation:      gen,
		upgradePaths:    paths,
		upgradeMinSize:  cfg.UpgradeMinSize,
		relayedOnly:     cfg.RelayedOnly,
		directStatement: cfg.DirectStatement,
		allowedHost:     cfg.AllowedHost,
		signaling:       cfg.SignalingHandler,
		enabled:         enabled,
	}, nil
}

func randomGenerationHex() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("webupgrade: draw generation id: %w", err)
	}
	return hex.EncodeToString(raw[:]), nil
}

func hasReservedConflict(staticRoot string, routePrefixes []string) bool {
	reservedNoSlash := strings.TrimSuffix(types.PathWebUpgradePrefix, "/")
	for _, prefix := range routePrefixes {
		norm := utils.NormalizeURLPath(prefix)
		if norm == "/" {
			continue
		}
		if PathsOverlap(norm, reservedNoSlash) {
			return true
		}
	}
	if root := strings.TrimSpace(staticRoot); root != "" {
		dir, err := os.OpenRoot(root)
		if err != nil {
			return false
		}
		defer dir.Close()
		if _, err := dir.Stat("_portal/upgrade"); err == nil {
			return true
		}
	}
	return false
}

// Enabled reports whether browser download upgrade is active on this handler.
func (h *Handler) Enabled() bool {
	return h != nil && h.enabled && !h.closed.Load()
}

// Generation returns the unique per-exposure generation identifier.
func (h *Handler) Generation() string {
	if h == nil {
		return ""
	}
	return h.generation
}

// Close marks the exposure generation closed/revoked so in-flight or late
// sessions fail closed immediately.
func (h *Handler) Close() error {
	if h != nil {
		h.closed.Store(true)
	}
	return nil
}

// Stats returns a snapshot of upgraded stream request and payload counters.
func (h *Handler) Stats() Stats {
	if h == nil {
		return Stats{}
	}
	return Stats{
		StreamRequests:   h.streamRequests.Load(),
		DirectRequests:   h.directRequests.Load(),
		TransitRequests:  h.transitRequests.Load(),
		StreamBytes:      h.streamBytes.Load(),
		DirectBytes:      h.directBytes.Load(),
		TransitBytes:     h.transitBytes.Load(),
		RejectedRequests: h.rejectedRequests.Load(),
	}
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h == nil {
		http.NotFound(w, r)
		return
	}
	if !h.enabled {
		h.next.ServeHTTP(w, r)
		return
	}
	if r.URL != nil && IsReservedPath(r.URL.Path) {
		h.serveReservedEndpoint(w, r)
		return
	}
	if !h.shouldInspectForBootstrap(r) {
		h.next.ServeHTTP(w, r)
		return
	}

	hadInjectedINM := stripInjectedIfNoneMatch(r.Header)
	bw := &htmlBootstrapWriter{
		ResponseWriter: w,
		reqMethod:      r.Method,
		hadInjectedINM: hadInjectedINM,
	}
	h.next.ServeHTTP(bw, r)
	bw.finish()
}

func (h *Handler) shouldInspectForBootstrap(r *http.Request) bool {
	if h.closed.Load() || r == nil || r.URL == nil {
		return false
	}
	if r.Method != http.MethodGet {
		return false
	}
	if r.Header.Get("Range") != "" || r.Header.Get("Upgrade") != "" || r.Header.Get("X-Portal-Upgrade-Bypass") != "" {
		return false
	}
	if secDest := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Dest"))); secDest != "" &&
		secDest != "document" && secDest != "iframe" {
		return false
	}
	if strings.HasPrefix(utils.NormalizeURLPath(r.URL.Path), reservedPortalRoot) {
		return false
	}
	if _, matched := MatchPath(h.upgradePaths, r.URL.Path); matched {
		return false
	}
	return true
}

func (h *Handler) serveReservedEndpoint(w http.ResponseWriter, r *http.Request) {
	cleanPath := utils.NormalizeURLPath(r.URL.Path)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")

	switch cleanPath {
	case types.PathWebUpgradeBootstrap:
		h.serveEmbeddedJS(w, r, "browser/bootstrap.js", false)
	case types.PathWebUpgradeRuntime:
		h.serveEmbeddedJS(w, r, "browser/runtime.js", false)
	case types.PathWebUpgradePolicy:
		h.serveEmbeddedJS(w, r, "browser/policy.js", false)
	case types.PathWebUpgradeCrypto:
		h.serveEmbeddedJS(w, r, "browser/crypto.js", false)
	case types.PathWebUpgradeProviderIVNP:
		h.serveEmbeddedJS(w, r, "browser/providers/ivnp.js", false)
	case types.PathWebUpgradeWorker:
		w.Header().Set("Service-Worker-Allowed", "/")
		if !h.Enabled() {
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			if r.Method == http.MethodGet {
				_, _ = io.WriteString(w, unregisterWorkerScript)
			}
			return
		}
		h.serveEmbeddedJS(w, r, "browser/sw.js", true)
	case types.PathWebUpgradeDiscovery:
		h.serveDiscovery(w, r)
	case types.PathWebUpgradeSignal:
		if !h.Enabled() {
			http.Error(w, "web upgrade closed", http.StatusGone)
			return
		}
		if h.signaling == nil {
			http.NotFound(w, r)
			return
		}
		h.signaling.ServeHTTP(w, r)
	default:
		if strings.HasPrefix(cleanPath, types.PathWebUpgradeSignal+"/") && h.signaling != nil {
			if !h.Enabled() {
				http.Error(w, "web upgrade closed", http.StatusGone)
				return
			}
			h.signaling.ServeHTTP(w, r)
			return
		}
		http.NotFound(w, r)
	}
}

func (h *Handler) serveEmbeddedJS(w http.ResponseWriter, r *http.Request, assetPath string, allowWhenDisabled bool) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !allowWhenDisabled && !h.Enabled() {
		http.Error(w, "web upgrade disabled", http.StatusGone)
		return
	}
	data, err := browserFS.ReadFile(assetPath)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(data)
	}
}

func (h *Handler) serveDiscovery(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if !h.Enabled() {
		status := http.StatusOK
		if h.closed.Load() {
			status = http.StatusGone
		}
		w.WriteHeader(status)
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(DiscoveryResponse{
				PortalWebUpgrade: true,
				Enabled:          false,
			})
		}
		return
	}
	host, hostErr := canonicalRequestAuthority(r.Host)
	if hostErr != nil || (h.allowedHost != nil && !h.allowedHost(host)) {
		http.Error(w, "request host is not a public address of this tunnel", http.StatusMisdirectedRequest)
		return
	}

	var stmt string
	if h.directStatement != nil {
		stmt = strings.TrimSpace(h.directStatement())
	}
	resp := DiscoveryResponse{
		PortalWebUpgrade: true,
		Enabled:          true,
		Generation:       h.generation,
		Address:          h.identity.Address,
		Name:             h.identity.Name,
		RelayedOnly:      h.relayedOnly,
		DirectStatement:  stmt,
		StreamPort:       types.WebUpgradeStreamPort,
		SignalURL:        types.PathWebUpgradeSignal,
		UpgradePaths:     slices.Clone(h.upgradePaths),
		UpgradeMinSize:   h.upgradeMinSize,
		Files:            h.fetchPublisherManifest(r.Context(), host),
	}
	payload, err := json.Marshal(resp)
	if err != nil {
		http.Error(w, "encode discovery metadata", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(payload)
	}
}

// File metadata alone cannot identify a representation across range requests.
// Only the publisher can supply a version that the origin also enforces.
func (h *Handler) fetchPublisherManifest(ctx context.Context, host string) map[string]FileMeta {
	reqCtx, cancel := context.WithTimeout(ctx, publisherFetchTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, "https://"+host+types.PathWebUpgradePublisherManifest, nil)
	if err != nil {
		return nil
	}
	req.Host = host
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("Accept", "application/json")

	rec := &boundedRecorder{header: make(http.Header), limit: maxPublisherManifest}
	h.next.ServeHTTP(rec, req)
	if rec.code != http.StatusOK || rec.overflow {
		return nil
	}
	mediaType, _, err := mime.ParseMediaType(rec.header.Get("Content-Type"))
	if err != nil || !strings.EqualFold(mediaType, "application/json") {
		return nil
	}
	var manifest publisherManifest
	dec := json.NewDecoder(bytes.NewReader(rec.body.Bytes()))
	if err := dec.Decode(&manifest); err != nil || strings.TrimSpace(manifest.Version) == "" || len(manifest.Files) == 0 {
		return nil
	}

	out := make(map[string]FileMeta, len(manifest.Files))
	for rawPath, meta := range manifest.Files {
		norm, ok := MatchPath(h.upgradePaths, rawPath)
		if !ok || meta.Size < 0 || !IsStrongETag(meta.ETag) || !isIdentityEncoding(meta.ContentEncoding) {
			continue
		}
		out[norm] = FileMeta{
			Size: meta.Size,
			ETag: strings.TrimSpace(meta.ETag),
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

type boundedRecorder struct {
	header      http.Header
	body        bytes.Buffer
	code        int
	wroteHeader bool
	limit       int
	overflow    bool
}

func (r *boundedRecorder) Header() http.Header { return r.header }
func (r *boundedRecorder) WriteHeader(code int) {
	if !r.wroteHeader {
		r.wroteHeader = true
		r.code = code
	}
}
func (r *boundedRecorder) Write(p []byte) (int, error) {
	if !r.wroteHeader {
		r.WriteHeader(http.StatusOK)
	}
	if r.overflow || r.body.Len()+len(p) > r.limit {
		r.overflow = true
		return len(p), nil
	}
	return r.body.Write(p)
}

// StreamHandler returns an http.Handler that enforces browser upgrade trust
// boundaries at the tunnel for requests arriving over upgraded provider streams.
func (h *Handler) StreamHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h == nil || !h.enabled {
			http.NotFound(w, r)
			return
		}
		if h.closed.Load() {
			h.rejectedRequests.Add(1)
			http.Error(w, "web upgrade closed", http.StatusGone)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			h.rejectedRequests.Add(1)
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed on upgrade stream", http.StatusMethodNotAllowed)
			return
		}
		if r.Header.Get("Upgrade") != "" || headerContainsToken(r.Header, "Connection", "upgrade") {
			h.rejectedRequests.Add(1)
			http.Error(w, "protocol upgrade is not allowed on download stream", http.StatusForbidden)
			return
		}
		host, hostErr := canonicalRequestAuthority(r.Host)
		if hostErr != nil || (h.allowedHost != nil && !h.allowedHost(host)) {
			h.rejectedRequests.Add(1)
			http.Error(w, "request host is not a public address of this tunnel", http.StatusMisdirectedRequest)
			return
		}
		if r.URL == nil {
			h.rejectedRequests.Add(1)
			http.Error(w, "invalid request target", http.StatusBadRequest)
			return
		}
		if _, ok := MatchPath(h.upgradePaths, r.URL.Path); !ok {
			h.rejectedRequests.Add(1)
			http.Error(w, "path is not eligible for browser download upgrade", http.StatusForbidden)
			return
		}

		// Strip ambient credentials, content-encoding negotiation, and untrusted
		// forwarding headers before invoking the tunnel gateway.
		utils.DelHeaderSpellings(
			r.Header,
			"Accept-Encoding",
			"Cookie",
			"Authorization",
			"Proxy-Authorization",
			"X-Forwarded-Proto",
			"X-Forwarded-For",
			"X-Forwarded-Host",
			"X-Forwarded-Prefix",
			"X-Real-IP",
			"Forwarded",
			types.HeaderAccessCredential,
		)
		utils.DelHeaderSpellings(r.Header, types.PortalIdentityHeaders...)
		r.Header.Set("X-Forwarded-Proto", "https")

		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()
		gate := &streamResponseGate{
			underlying:     w,
			header:         make(http.Header),
			cancel:         cancel,
			upgradeMinSize: h.upgradeMinSize,
		}
		gate.serve(h.next, r.WithContext(ctx))
		gate.finalize()

		if gate.rejected {
			h.rejectedRequests.Add(1)
			return
		}
		route := StreamRouteFromContext(r.Context())
		h.streamRequests.Add(1)
		h.streamBytes.Add(gate.bytesWritten)
		switch route {
		case StreamRouteDirect:
			h.directRequests.Add(1)
			h.directBytes.Add(gate.bytesWritten)
		case StreamRouteTransit:
			h.transitRequests.Add(1)
			h.transitBytes.Add(gate.bytesWritten)
		}
	})
}

type streamResponseGate struct {
	underlying     http.ResponseWriter
	header         http.Header
	cancel         context.CancelFunc
	upgradeMinSize int64
	decided        bool
	rejected       bool
	bytesWritten   uint64
}

func (g *streamResponseGate) serve(next http.Handler, r *http.Request) {
	// ReverseProxy aborts the HTTP connection on body copy errors. On an
	// intentional rejection the complete 403, not the upstream body, is ours.
	defer func() {
		if p := recover(); p != nil {
			err, _ := p.(error)
			if !g.rejected || !errors.Is(err, http.ErrAbortHandler) {
				panic(p)
			}
		}
	}()
	next.ServeHTTP(g, r)
}

func (g *streamResponseGate) Header() http.Header {
	return g.header
}

func (g *streamResponseGate) WriteHeader(code int) {
	if code >= 100 && code < 200 && code != http.StatusSwitchingProtocols {
		return
	}
	if g.decided {
		return
	}
	g.decided = true
	if reason := g.checkEligibility(code); reason != "" {
		g.rejected = true
		g.cancel()
		dst := g.underlying.Header()
		dst.Set("Cache-Control", "no-store")
		dst.Set("X-Portal-Upgrade-Ineligible", reason)
		http.Error(g.underlying, "response is not eligible for browser download upgrade: "+reason, http.StatusForbidden)
		return
	}
	dst := g.underlying.Header()
	for k, vals := range g.header {
		dst[k] = slices.Clone(vals)
	}
	g.underlying.WriteHeader(code)
}

func (g *streamResponseGate) Write(p []byte) (int, error) {
	if !g.decided {
		g.WriteHeader(http.StatusOK)
	}
	if g.rejected {
		return 0, context.Canceled
	}
	n, err := g.underlying.Write(p)
	if n > 0 {
		g.bytesWritten += uint64(n)
	}
	return n, err
}

func (g *streamResponseGate) Flush() {
	if g.decided && !g.rejected {
		if fl, ok := g.underlying.(http.Flusher); ok {
			fl.Flush()
		}
	}
}

func (g *streamResponseGate) finalize() {
	if !g.decided {
		g.WriteHeader(http.StatusOK)
	}
}

func (g *streamResponseGate) checkEligibility(code int) string {
	if len(g.header.Values("Set-Cookie")) > 0 || len(g.header.Values("WWW-Authenticate")) > 0 {
		return "authenticated-response"
	}
	if headerContainsDirective(g.header, "Cache-Control", "private") {
		return "private-cache-control"
	}
	if varyDependsOnCredentials(g.header) {
		return "credentialed-vary"
	}
	if !hasIdentityContentEncoding(g.header) {
		return "encoded-response"
	}
	mediaType, _, _ := mime.ParseMediaType(g.header.Get("Content-Type"))
	if mediaType == "text/html" {
		return "html-document"
	}

	switch code {
	case http.StatusNotModified, http.StatusNotFound, http.StatusPreconditionFailed, http.StatusRequestedRangeNotSatisfiable:
		return ""
	case http.StatusOK:
		if !IsStrongETag(g.header.Get("ETag")) {
			return "missing-strong-etag"
		}
		total, ok := parseExactNonNegativeInt64(g.header.Get("Content-Length"))
		if !ok {
			return "unknown-content-length"
		}
		if g.upgradeMinSize > 0 && total < g.upgradeMinSize {
			return "below-min-size"
		}
		return ""
	case http.StatusPartialContent:
		if !IsStrongETag(g.header.Get("ETag")) {
			return "missing-strong-etag"
		}
		if mediaType == "multipart/byteranges" {
			return "multipart-range"
		}
		start, end, total, ok := parseSingleContentRange(g.header.Get("Content-Range"))
		if !ok {
			return "invalid-content-range"
		}
		if clRaw := strings.TrimSpace(g.header.Get("Content-Length")); clRaw != "" {
			cl, clOK := parseExactNonNegativeInt64(clRaw)
			if !clOK || cl != (end-start+1) {
				return "content-length-mismatch"
			}
		} else {
			g.header.Set("Content-Length", strconv.FormatInt(end-start+1, 10))
		}
		if g.upgradeMinSize > 0 && total < g.upgradeMinSize {
			return "below-min-size"
		}
		return ""
	default:
		return "unsupported-status"
	}
}

func parseExactNonNegativeInt64(raw string) (int64, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, false
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil || v < 0 {
		return 0, false
	}
	return v, true
}

func parseSingleContentRange(raw string) (start, end, total int64, ok bool) {
	s := strings.TrimSpace(raw)
	rest, hasPrefix := strings.CutPrefix(s, "bytes ")
	if !hasPrefix {
		return 0, 0, 0, false
	}
	rangePart, totalPart, hasSlash := strings.Cut(strings.TrimSpace(rest), "/")
	if !hasSlash || rangePart == "*" || totalPart == "*" {
		return 0, 0, 0, false
	}
	startStr, endStr, hasDash := strings.Cut(rangePart, "-")
	if !hasDash {
		return 0, 0, 0, false
	}
	start, ok1 := parseExactNonNegativeInt64(startStr)
	end, ok2 := parseExactNonNegativeInt64(endStr)
	total, ok3 := parseExactNonNegativeInt64(totalPart)
	if !ok1 || !ok2 || !ok3 || start > end || end >= total {
		return 0, 0, 0, false
	}
	return start, end, total, true
}

func headerContainsToken(h http.Header, key, want string) bool {
	for _, raw := range h.Values(key) {
		for tok := range strings.SplitSeq(raw, ",") {
			if strings.EqualFold(strings.TrimSpace(tok), want) {
				return true
			}
		}
	}
	return false
}

func headerContainsDirective(h http.Header, key, want string) bool {
	for _, raw := range h.Values(key) {
		for part := range strings.SplitSeq(raw, ",") {
			name, _, _ := strings.Cut(strings.TrimSpace(part), "=")
			if strings.EqualFold(strings.TrimSpace(name), want) {
				return true
			}
		}
	}
	return false
}

func varyDependsOnCredentials(h http.Header) bool {
	for _, raw := range h.Values("Vary") {
		for tok := range strings.SplitSeq(raw, ",") {
			t := strings.ToLower(strings.TrimSpace(tok))
			if t == "*" || t == "cookie" || t == "authorization" {
				return true
			}
		}
	}
	return false
}

func canonicalRequestAuthority(rawHost string) (string, error) {
	if strings.Contains(rawHost, "/") {
		return "", errors.New("invalid request host")
	}
	return utils.NormalizeHTTPSAuthority(rawHost)
}

func isIdentityEncoding(raw string) bool {
	s := strings.TrimSpace(raw)
	return s == "" || strings.EqualFold(s, "identity")
}

func hasIdentityContentEncoding(h http.Header) bool {
	for _, raw := range h.Values("Content-Encoding") {
		if !isIdentityEncoding(raw) {
			return false
		}
	}
	return true
}
