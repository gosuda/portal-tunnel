// Package tenantpay serves preconfigured tunnel payment policies on a relay.
package tenantpay

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"

	x402http "github.com/gosuda/x402-facilitator/resource/http"
	"github.com/gosuda/x402-facilitator/resource/paywall"
	"github.com/gosuda/x402-facilitator/resource/paywall/all"
	"github.com/gosuda/x402-facilitator/resource/paywall/nano"
	casperscheme "github.com/gosuda/x402-facilitator/scheme/casper"
	nanoscheme "github.com/gosuda/x402-facilitator/scheme/nano"
	suischeme "github.com/gosuda/x402-facilitator/scheme/sui"

	"github.com/gosuda/portal-tunnel/v2/types"
)

// Tenant fixes the terms and backend credentials a bearer can use.
type Tenant struct {
	Token  string          `json:"token"`
	Config paywall.Config  `json:"config"`
	Routes []paywall.Route `json:"routes"`
}

type account struct {
	network, asset, payTo string
	prices                map[string]string
	wall                  *paywall.Paywall
	handler               http.Handler
	slots                 chan struct{}
}

type Server struct {
	accounts map[[sha256.Size]byte]*account
	slots    chan struct{}
}

// New opens one shared paywall per tenant, including its durable claim store.
func New(tenants []Tenant) (*Server, error) {
	if len(tenants) == 0 {
		return nil, errors.New("x402 tenants must not be empty")
	}
	s := &Server{accounts: make(map[[sha256.Size]byte]*account, len(tenants)), slots: make(chan struct{}, 64)}
	recipients := make(map[[2]string]bool, len(tenants))
	for i, t := range tenants {
		if err := s.add(t, recipients); err != nil {
			_ = s.Close()
			return nil, fmt.Errorf("x402 tenant %d: %w", i+1, err)
		}
	}
	return s, nil
}

func (s *Server) add(t Tenant, recipients map[[2]string]bool) error {
	if len(t.Token) < 32 || strings.IndexFunc(t.Token, func(r rune) bool { return r < '!' || r > '~' }) >= 0 {
		return errors.New("token must contain at least 32 visible ASCII characters")
	}
	key := sha256.Sum256([]byte(t.Token))
	if s.accounts[key] != nil {
		return errors.New("duplicate token")
	}
	cfg := t.Config
	a := &account{
		network: strings.ToLower(strings.TrimSpace(cfg.Network)),
		asset:   strings.TrimSpace(cfg.Asset),
		payTo:   strings.TrimSpace(cfg.PayTo),
		prices:  make(map[string]string, len(t.Routes)),
		slots:   make(chan struct{}, 8),
	}
	if a.network == "" || a.payTo == "" || len(t.Routes) == 0 {
		return errors.New("network, recipient and paid routes are required")
	}
	// Require the exact recipient the backend publishes in its challenge.
	var recipient string
	switch namespace, _, _ := strings.Cut(a.network, ":"); namespace {
	case "nano":
		if strings.TrimSpace(cfg.Options[nano.OptionNanoClaimsFile]) == "" {
			return errors.New("a durable nano_claims_file is required for Nano")
		}
		recipient, _ = nanoscheme.CanonicalAddress(a.payTo)
	case "sui":
		recipient = suischeme.NormalizeAddress(a.payTo)
	case "casper":
		recipient = casperscheme.NormalizeAddress(a.payTo)
		if a.asset != strings.ToLower(a.asset) {
			return errors.New("the Casper asset must be lowercase")
		}
	}
	if recipient != "" && a.payTo != recipient {
		return errors.New("payment recipient must be canonical")
	}
	id := [2]string{a.network, recipient}
	if recipients[id] {
		return errors.New("duplicate network and recipient")
	}
	for _, route := range t.Routes {
		prefix, amount := paywall.CleanPath(route.Prefix), strings.TrimSpace(route.Amount)
		if prefix == paywall.ClientPath || prefix == paywall.PreparePath {
			return fmt.Errorf("reserved payment path %q", prefix)
		}
		if amount == "" || len(route.Methods) != 0 {
			return errors.New("routes require an amount and must not specify methods")
		}
		a.prices[prefix] = amount
	}
	wall, err := paywall.New(all.Open, cfg, t.Routes)
	if err != nil {
		return err
	}
	a.wall = wall
	a.handler = wall.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	s.accounts[key] = a
	recipients[id] = true
	return nil
}

func (s *Server) Close() error {
	var err error
	for _, a := range s.accounts {
		err = errors.Join(err, a.wall.Close())
	}
	return err
}

func decodeRequest(body io.Reader, q *types.TenantPaymentRequest) error {
	dec := json.NewDecoder(body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(q); err != nil {
		return err
	}
	if err := dec.Decode(new(struct{})); err != io.EOF {
		if err == nil {
			return errors.New("multiple JSON values")
		}
		return err
	}
	return nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	a := s.accounts[sha256.Sum256([]byte(token))]
	if !strings.EqualFold(scheme, "Bearer") || len(r.Header.Values("Authorization")) != 1 || a == nil {
		w.Header().Set("WWW-Authenticate", "Bearer")
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if media, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); media != "application/json" {
		http.Error(w, "expected application/json", http.StatusUnsupportedMediaType)
		return
	}
	for _, slots := range []chan struct{}{a.slots, s.slots} {
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			http.Error(w, "payment service busy", http.StatusTooManyRequests)
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 35*time.Second)
	defer cancel()
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(5 * time.Second))
	var q types.TenantPaymentRequest
	if err := decodeRequest(http.MaxBytesReader(w, r.Body, 1<<20), &q); err != nil {
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
		} else {
			http.Error(w, "invalid payment request", http.StatusBadRequest)
		}
		return
	}
	if q.Network != a.network || q.Asset != a.asset || q.PayTo != a.payTo || q.Amount == "" || a.prices[q.Prefix] != q.Amount {
		http.Error(w, "payment policy unavailable", http.StatusForbidden)
		return
	}

	// Construct only the request understood by the fixed paywall. In particular,
	// no caller host, forwarding headers or bearer credentials reach the gate.
	inner := &http.Request{Method: http.MethodGet, URL: &url.URL{Path: q.Prefix}}
	switch r.URL.Path {
	case types.PathTenantPayment + "policy":
	case types.PathTenantPayment + "settle":
		inner.Header = make(http.Header)
		inner.Header.Set(x402http.HeaderPaymentSignature, q.Signature)
	case types.PathTenantPayment + "prepare":
		body, _ := json.Marshal(map[string]string{"path": q.Prefix, "sender": q.Sender})
		inner.Method = http.MethodPost
		inner.URL.Path = paywall.PreparePath
		inner.Body = io.NopCloser(bytes.NewReader(body))
	default:
		http.NotFound(w, r)
		return
	}
	a.handler.ServeHTTP(w, inner.WithContext(ctx))
}
