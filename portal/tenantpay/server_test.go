package tenantpay

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gosuda/x402-facilitator/resource/paywall"
	x402 "github.com/gosuda/x402-facilitator/types"

	"github.com/gosuda/portal-tunnel/v2/types"
)

func casperTenant() Tenant {
	return Tenant{
		Token: strings.Repeat("a", 32),
		Config: paywall.Config{
			Network:          "casper:casper-test",
			PayTo:            "account-hash-" + strings.Repeat("1", 64),
			Asset:            "hash-" + strings.Repeat("2", 64),
			FacilitatorToken: "hosted-credential",
			Endpoints:        []string{"http://localhost:1"},
		},
		Routes: []paywall.Route{{Prefix: "/paid", Amount: "0.5"}},
	}
}

func TestInvalidTenant(t *testing.T) {
	for name, change := range map[string]func(*Tenant){
		"short token":     func(c *Tenant) { c.Token = "short" },
		"missing network": func(c *Tenant) { c.Config.Network = "" },
		"free":            func(c *Tenant) { c.Routes[0].Amount = "" },
		"method":          func(c *Tenant) { c.Routes[0].Methods = []string{"GET"} },
		"prepare":         func(c *Tenant) { c.Routes[0].Prefix = "/paid/../x402/prepare" },
		"client":          func(c *Tenant) { c.Routes[0].Prefix = paywall.ClientPath },
		"recipient alias": func(c *Tenant) { c.Config = paywall.Config{Network: "sui:mainnet", PayTo: "0x1"} },
		"volatile claims": func(c *Tenant) {
			c.Config = paywall.Config{Network: "nano:mainnet", PayTo: "nano_1111111111111111111111111111111111111111111111111111hifc8npp"}
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := casperTenant()
			change(&c)
			if s, err := New([]Tenant{c}); err == nil {
				s.Close()
				t.Fatal("accepted invalid configuration")
			}
		})
	}
	for _, duplicateToken := range []bool{false, true} {
		other := casperTenant()
		if duplicateToken {
			other.Config.PayTo = "account-hash-" + strings.Repeat("3", 64)
		} else {
			other.Token = strings.Repeat("b", 32)
		}
		if s, err := New([]Tenant{casperTenant(), other}); err == nil {
			s.Close()
			t.Fatal("accepted duplicate tenant")
		}
	}
}

func post(t *testing.T, s *Server, op, token string, q types.TenantPaymentRequest) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(q)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, types.PathTenantPayment+op, bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "Bearer "+token)
	r.Header.Set("X-Forwarded-Host", "private.invalid")
	r.Header.Set("PAYMENT-SIGNATURE", "not a valid payment")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

func TestTenantPolicyIsolation(t *testing.T) {
	c, other := casperTenant(), casperTenant()
	other.Token = strings.Repeat("b", 32)
	other.Config.PayTo = "account-hash-" + strings.Repeat("3", 64)
	s, err := New([]Tenant{c, other})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	q := types.TenantPaymentRequest{Network: c.Config.Network, PayTo: c.Config.PayTo, Asset: c.Config.Asset, Prefix: "/paid", Amount: "0.5"}
	for _, op := range []string{"policy", "prepare", "settle"} {
		if got := post(t, s, op, "wrong", q).Code; got != http.StatusUnauthorized {
			t.Fatalf("%s: wrong token got %d", op, got)
		}
		if got := post(t, s, op, other.Token, q).Code; got != http.StatusForbidden {
			t.Fatalf("%s: cross-tenant got %d", op, got)
		}
		for _, field := range []*string{&q.Network, &q.Asset, &q.PayTo, &q.Prefix, &q.Amount} {
			old := *field
			*field += "0"
			if got := post(t, s, op, c.Token, q).Code; got != http.StatusForbidden {
				t.Fatalf("%s: modified %q got %d", op, old, got)
			}
			*field = old
		}
		w := post(t, s, op, c.Token, q)
		if w.Code != http.StatusPaymentRequired || w.Header().Get("PAYMENT-REQUIRED") == "" || strings.Contains(w.Body.String(), "private.invalid") {
			t.Fatalf("%s: %d %s", op, w.Code, w.Body)
		}
	}
}

func TestTenantSettlementReceipt(t *testing.T) {
	for _, success := range []bool{true, false} {
		c := casperTenant()
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/settle" || r.Header.Get("Authorization") != c.Config.FacilitatorToken || r.Header.Get("X-Forwarded-Host") != "" {
				t.Error("unexpected upstream request")
			}
			json.NewEncoder(w).Encode(x402.PaymentSettleResponse{Success: success, Transaction: "tx", Network: x402.Network(c.Config.Network)})
		}))
		defer upstream.Close()
		c.Config.Endpoints = []string{upstream.URL}
		s, err := New([]Tenant{c})
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		q := types.TenantPaymentRequest{Network: c.Config.Network, PayTo: c.Config.PayTo, Asset: c.Config.Asset, Prefix: "/paid", Amount: "0.5"}
		w := post(t, s, "policy", c.Token, q)
		var challenge struct{ Accepts []x402.PaymentRequirements }
		if err := json.Unmarshal(w.Body.Bytes(), &challenge); err != nil || len(challenge.Accepts) != 1 || challenge.Accepts[0].Amount != "500000000" {
			t.Fatalf("policy: %s", w.Body)
		}
		payload, err := json.Marshal(x402.PaymentPayload{X402Version: 2, Accepted: challenge.Accepts[0]})
		if err != nil {
			t.Fatal(err)
		}
		q.Signature = base64.StdEncoding.EncodeToString(payload)
		w = post(t, s, "settle", c.Token, q)
		want := http.StatusNoContent
		if !success {
			want = http.StatusPaymentRequired
		}
		raw, err := base64.StdEncoding.DecodeString(w.Header().Get("PAYMENT-RESPONSE"))
		var receipt x402.PaymentSettleResponse
		if w.Code != want || err != nil || json.Unmarshal(raw, &receipt) != nil || receipt.Transaction != "tx" || receipt.Success != success {
			t.Fatalf("success=%v: %d receipt=%s", success, w.Code, raw)
		}
	}
}
