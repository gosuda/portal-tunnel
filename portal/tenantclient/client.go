// Package tenantclient lets an application use paywall.New with a trusted
// Portal payment authority, independently of its forwarding relays.
package tenantclient

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	x402http "github.com/gosuda/x402-facilitator/resource/http"
	"github.com/gosuda/x402-facilitator/resource/paywall"
	x402 "github.com/gosuda/x402-facilitator/types"

	"github.com/gosuda/portal-tunnel/v2/types"
	"github.com/gosuda/portal-tunnel/v2/utils"
)

type network struct {
	origin string
	token  string
	terms  types.TenantPaymentRequest
}

// Open is called only for paid routes. Never select an authority from a
// discovered relay, a chain RPC endpoint, or a redirect.
func Open(cfg paywall.Config) (paywall.Network, error) {
	if len(cfg.Endpoints) != 0 {
		return nil, errors.New("configure x402 endpoints on the payment relay, not the tunnel")
	}
	if err := cfg.CheckOptions("relay_url"); err != nil {
		return nil, err
	}
	u, err := url.Parse(cfg.Options["relay_url"])
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
		(u.EscapedPath() != "" && u.EscapedPath() != "/") ||
		(u.Scheme != "https" && (u.Scheme != "http" || !utils.IsLoopbackHost(u.Hostname()))) {
		return nil, errors.New("x402 requires relay_url set to a trusted HTTPS origin (HTTP only on loopback)")
	}
	if cfg.PayTo == "" || len(cfg.FacilitatorToken) < 32 {
		return nil, errors.New("x402 requires a tenant recipient and a payment relay token of at least 32 characters")
	}
	return &network{
		origin: u.Scheme + "://" + u.Host, token: cfg.FacilitatorToken,
		terms: types.TenantPaymentRequest{Network: cfg.Network, Asset: cfg.Asset, PayTo: cfg.PayTo},
	}, nil
}

// Close has no per-network connections to release; requests share the default transport.
func (*network) Close() error { return nil }

var paymentHTTP = &http.Client{
	Timeout:       35 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

func (n *network) post(ctx context.Context, operation string, input types.TenantPaymentRequest) (*http.Response, error) {
	data, err := json.Marshal(input)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.origin+types.PathTenantPayment+operation, bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+n.token)
	req.Header.Set("Content-Type", "application/json")
	return paymentHTTP.Do(req)
}

type route struct {
	network *network
	terms   types.TenantPaymentRequest
}

func (n *network) Policy(prefix, amount string) (*paywall.Policy, error) {
	r := &route{network: n, terms: n.terms}
	r.terms.Prefix, r.terms.Amount = prefix, amount
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	resp, err := n.post(ctx, "policy", r.terms)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusPaymentRequired {
		return nil, fmt.Errorf("payment relay did not confirm policy (HTTP %d)", resp.StatusCode)
	}
	var challenge struct {
		Version int                        `json:"x402Version"`
		Accepts []x402.PaymentRequirements `json:"accepts"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&challenge); err != nil {
		return nil, fmt.Errorf("payment relay challenge: %w", err)
	}
	if challenge.Version != 2 || len(challenge.Accepts) != 1 {
		return nil, errors.New("expected a single x402 v2 payment policy")
	}
	req := challenge.Accepts[0]
	if req.Network != n.terms.Network || req.PayTo != n.terms.PayTo || req.Scheme != "exact" ||
		(n.terms.Asset != "" && req.Asset != n.terms.Asset) {
		return nil, errors.New("payment relay returned different payment terms")
	}
	policy, err := paywall.NewPolicy(prefix, req, r)
	if err != nil {
		return nil, err
	}
	if req.Extra["assetTransferMethod"] == "sui-gasless-stablecoin-address-balance" {
		policy.Prepare = func(w http.ResponseWriter, request *http.Request, sender string) {
			r.prepare(w, request, sender, req)
		}
	}
	return policy, nil
}

// Tenant policies are upfront only. Verification is never authorization to serve.
func (*route) Verify(context.Context, *x402.PaymentPayload, *x402.PaymentRequirements) (*x402.PaymentVerifyResponse, error) {
	return nil, errors.New("tenant payments require upfront settlement")
}

func (r *route) Settle(ctx context.Context, payment *x402.PaymentPayload, _ *x402.PaymentRequirements) (*x402.PaymentSettleResponse, error) {
	data, err := json.Marshal(payment)
	if err != nil {
		return nil, err
	}
	input := r.terms
	input.Signature = base64.StdEncoding.EncodeToString(data)
	resp, err := r.network.post(ctx, "settle", input)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusPaymentRequired {
		return nil, fmt.Errorf("payment relay settlement: HTTP %d", resp.StatusCode)
	}
	raw, err := base64.StdEncoding.DecodeString(resp.Header.Get(x402http.HeaderPaymentResponse))
	if err != nil {
		return nil, err
	}
	var receipt x402.PaymentSettleResponse
	if err := json.Unmarshal(raw, &receipt); err != nil {
		return nil, err
	}
	if receipt.Success != (resp.StatusCode == http.StatusNoContent) || string(receipt.Network) != input.Network ||
		(receipt.Success && strings.TrimSpace(receipt.Transaction) == "") {
		return nil, errors.New("invalid payment relay receipt")
	}
	return &receipt, nil
}

func (r *route) prepare(w http.ResponseWriter, req *http.Request, sender string, price x402.PaymentRequirements) {
	input := r.terms
	input.Sender = sender
	resp, err := r.network.post(req.Context(), "prepare", input)
	if err != nil {
		http.Error(w, "payment relay unavailable", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	const maxPrepare = 4 << 20
	w.Header().Set("Cache-Control", "no-store")
	if resp.StatusCode/100 == 4 {
		http.Error(w, "payment preparation rejected", resp.StatusCode)
		return
	}
	// The authority knows only the prefix. Restore the public URL locally
	// rather than forwarding application headers or the caller's query.
	var result struct {
		Version            int                      `json:"x402Version"`
		Price              x402.PaymentRequirements `json:"paymentRequirements"`
		Resource           *x402.ResourceInfo       `json:"resource"`
		PrepareTransaction json.RawMessage          `json:"prepareTransaction,omitempty"`
		PaymentTransaction json.RawMessage          `json:"paymentTransaction"`
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, maxPrepare)).Decode(&result) != nil ||
		result.Version != 2 || result.Resource == nil || result.Resource.URL != input.Prefix ||
		result.Price.Network != price.Network || result.Price.PayTo != price.PayTo ||
		result.Price.Amount != price.Amount || result.Price.Asset != price.Asset || result.Price.Scheme != price.Scheme ||
		len(result.PaymentTransaction) == 0 {
		http.Error(w, "payment preparation failed", http.StatusBadGateway)
		return
	}
	result.Resource.URL = utils.PublicURLForPath(req, input.Prefix)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(result)
}
