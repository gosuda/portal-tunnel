package tenantclient

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gosuda/x402-facilitator/resource/paywall"
)

func TestPaymentAuthorityRequiresPinnedOrigin(t *testing.T) {
	for _, origin := range []string{"", "http://payments.example", "https://user@payments.example", "https://payments.example/path", "https://payments.example?token=x", "https://payments.example#frag"} {
		_, err := Open(paywall.Config{Network: "sui:testnet", PayTo: "recipient", FacilitatorToken: strings.Repeat("x", 32), Options: map[string]string{"relay_url": origin}})
		if err == nil {
			t.Errorf("accepted %q as payment authority", origin)
		}
	}
}

func TestPaymentAuthorityDoesNotFollowRedirects(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("payment request followed a redirect to an untrusted authority")
	}))
	defer other.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
	}))
	defer origin.Close()
	cfg := paywall.Config{Network: "sui:testnet", PayTo: "recipient", FacilitatorToken: strings.Repeat("x", 32), Options: map[string]string{"relay_url": origin.URL}}
	if _, err := paywall.New(Open, cfg, []paywall.Route{{Prefix: "/", Amount: "1"}}); err == nil || !strings.Contains(err.Error(), "307") {
		t.Fatalf("redirected policy returned %v", err)
	}
}
