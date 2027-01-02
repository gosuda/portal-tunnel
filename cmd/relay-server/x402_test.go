package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gosuda/portal-tunnel/v2/types"
)

func TestTenantPaymentsIndependentOfRelayCharges(t *testing.T) {
	const token = "0123456789abcdef0123456789abcdef"
	path := filepath.Join(t.TempDir(), "tenants.json")
	data := `[{"token":"` + token + `","config":{"Network":"casper:casper-test","PayTo":"account-hash-` + strings.Repeat("1", 64) + `","Asset":"hash-` + strings.Repeat("2", 64) + `","Endpoints":["http://localhost:1"]},"routes":[{"Prefix":"/","Amount":"1"}]}]`
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := resolveAppConfig(nil, []string{"X402_TENANTS=" + path})
	if err != nil {
		t.Fatal(err)
	}
	settings, err := resolveX402Facilitator(cfg)
	if err != nil {
		t.Fatal(err)
	}
	api, server, err := newTestRelayAPI(t, "")
	if err != nil {
		t.Fatal(err)
	}
	mux := api.Handler()
	closePayments, err := mountRelayRoutes(settings, server, api.policies, mux)
	if err != nil {
		t.Fatal(err)
	}
	defer closePayments()
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, types.PathSDKDomain, nil))
	var response types.APIEnvelope[domainResponse]
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	info := response.Data.X402Tenant
	if response.Data.X402.Enabled || info == nil || !info.Enabled || info.URL != "https://localhost/api/x402/tenant" || strings.Contains(w.Body.String(), token) {
		t.Fatalf("incorrect domain report: %s", w.Body)
	}
	w = httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodPost, types.PathTenantPayment+"policy", nil))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated policy status = %d", w.Code)
	}
}

func TestTenantFileRejectsInvalidConfiguration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tenants.json")
	cfg, _, err := resolveAppConfig([]string{"--x402-tenants", path}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{"null", "[]", `[{}] []`, `[{"unexpected":true}]`} {
		if err := os.WriteFile(path, []byte(invalid), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := resolveX402Facilitator(cfg); err == nil {
			t.Fatalf("accepted %q", invalid)
		}
	}
}
