package e2e_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	x402http "github.com/gosuda/x402-facilitator/resource/http"
	x402types "github.com/gosuda/x402-facilitator/types"

	"github.com/gosuda/portal-tunnel/v2/cmd/portal-tunnel/gateway"
	"github.com/gosuda/portal-tunnel/v2/cmd/portal-tunnel/tunnel"
)

func TestNanoPayment(t *testing.T) {
	t.Parallel()
	testNanoPayment(t, exposeTunnel)
}

func TestAgentNanoPayment(t *testing.T) {
	t.Parallel()
	testNanoPayment(t, exposeAgentTunnel)
}

func testNanoPayment(t *testing.T, start startTunnel) {
	t.Helper()
	const (
		payTo = "nano_3t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr3"
		other = "nano_1111111111111111111111111111111111111111111111111111hifc8npp"
		price = "10000000000000000000000000000" // 0.01 XNO
	)
	paid, oneNode, cheap, elsewhere, pending := strings.Repeat("A", 64), strings.Repeat("B", 64), strings.Repeat("C", 64), strings.Repeat("D", 64), strings.Repeat("E", 64)
	ledger := map[string]nanoBlock{
		paid: {payTo, price, "true"}, cheap: {payTo, "1", "true"}, elsewhere: {other, price, "true"}, pending: {payTo, price, "false"},
	}
	second := startNanoNode(t, ledger)
	ledger = maps.Clone(ledger)
	ledger[oneNode] = nanoBlock{payTo, price, "true"}
	first := startNanoNode(t, ledger)
	testPayment(t, start,
		gateway.X402Config{Network: "nano:mainnet", PayTo: payTo, Endpoints: []string{first, second}},
		x402types.PaymentRequirements{Network: "nano:mainnet", Asset: "XNO", Amount: price, PayTo: payTo},
		[]payment{
			{"a block that one node does not know", map[string]any{"blockHash": oneNode}, false},
			{"a block that sends too little", map[string]any{"blockHash": cheap}, false},
			{"a block that pays someone else", map[string]any{"blockHash": elsewhere}, false},
			{"a block that is not confirmed", map[string]any{"blockHash": pending}, false},
			{"a confirmed block", map[string]any{"blockHash": paid}, true},
			{"the same block again", map[string]any{"blockHash": paid}, false},
		})
}

type nanoBlock struct{ payTo, amount, confirmed string }

// startNanoNode runs a Nano RPC node that knows the blocks in ledger by hash.
func startNanoNode(t *testing.T, ledger map[string]nanoBlock) string {
	t.Helper()
	node := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct{ Action, Hash string }
		_ = json.NewDecoder(r.Body).Decode(&request)
		block, known := ledger[request.Hash]
		if request.Action != "block_info" || !known {
			_, _ = io.WriteString(w, `{"error":"Block not found"}`)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"block_account": "nano_1111111111111111111111111111111111111111111111111111hifc8npp",
			"amount":        block.amount, "confirmed": block.confirmed, "subtype": "send",
			"contents": map[string]string{"type": "state", "link_as_account": block.payTo},
		})
	}))
	t.Cleanup(node.Close)
	return node.URL
}

func TestCasperPayment(t *testing.T) {
	t.Parallel()
	testCasperPayment(t, exposeTunnel)
}

func TestAgentCasperPayment(t *testing.T) {
	t.Parallel()
	testCasperPayment(t, exposeAgentTunnel)
}

func testCasperPayment(t *testing.T, start startTunnel) {
	t.Helper()
	price := x402types.PaymentRequirements{
		Network: "casper:casper-test", Asset: strings.Repeat("b", 64), Amount: "10000000", // 0.01 wCSPR
		PayTo: "account-hash-" + strings.Repeat("a", 64),
	}
	facilitator := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request x402types.PaymentSettleRequest
		err := json.NewDecoder(r.Body).Decode(&request)
		if err != nil || r.URL.Path != "/settle" || r.Header.Get("Authorization") != "facilitator-token" || !samePrice(request.PaymentRequirements, price) {
			t.Errorf("facilitator got %s with token %q for %+v: %v", r.URL.Path, r.Header.Get("Authorization"), request.PaymentRequirements, err)
		}
		_ = json.NewEncoder(w).Encode(x402types.PaymentSettleResponse{
			Success: request.PaymentPayload.Payload["signature"] == "good", Transaction: "1", Network: "casper:casper-test",
		})
	}))
	t.Cleanup(facilitator.Close)
	testPayment(t, start,
		gateway.X402Config{Network: price.Network, Asset: price.Asset, PayTo: price.PayTo, Endpoints: []string{facilitator.URL}, FacilitatorToken: "facilitator-token"},
		price,
		[]payment{
			{"a transfer that the facilitator refuses", map[string]any{"signature": "bad"}, false},
			{"a transfer that the facilitator settles", map[string]any{"signature": "good"}, true},
		})
}

type payment struct {
	name    string
	proof   map[string]any
	accepts bool
}

// testPayment visits a tunnel whose /paid costs 0.01 and whose other paths are
// free, and makes payments in order. Only an accepted one may reach the app.
func testPayment(t *testing.T, start startTunnel, config gateway.X402Config, price x402types.PaymentRequirements, payments []payment) {
	t.Helper()
	var served atomic.Int32
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		served.Add(1)
		_, _ = io.WriteString(w, marker)
	}))
	t.Cleanup(app.Close)
	relay := startMembershipRelay(t, context.Background())
	started := start(t, tunnel.Config{
		Name: "web", RelayURLs: []string{relay.relayURL}, X402Config: config,
		HTTPRoutes: []tunnel.HTTPRoute{{Prefix: "/", Upstream: app.URL}, {Prefix: "/paid", Upstream: app.URL, Amount: "0.01"}},
	})
	publicURL, visitor := started.urls[relay.relayURL], newVisitor(t, relay)
	if response, body := visitPath(t, visitor, publicURL+"/free"); response.StatusCode != http.StatusOK || body != marker {
		t.Fatalf("free path = %d %q", response.StatusCode, body)
	}

	want := served.Load()
	for _, payment := range payments {
		asked, _ := visitPath(t, visitor, publicURL+"/paid")
		requirements := askedPrice(t, asked)
		if !samePrice(requirements, price) {
			t.Fatalf("asked price = %+v, want %+v", requirements, price)
		}
		signature, err := json.Marshal(x402types.PaymentPayload{X402Version: int(x402types.X402VersionV2), Accepted: requirements, Payload: payment.proof})
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, publicURL+"/paid", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set(x402http.HeaderPaymentSignature, base64.StdEncoding.EncodeToString(signature))
		response, body := visit(t, visitor, req)
		status := http.StatusPaymentRequired
		if payment.accepts {
			status = http.StatusOK
			want++
		}
		if response.StatusCode != status || (body == marker) != payment.accepts || served.Load() != want {
			t.Errorf("%s = %d %q after %d served requests, want %d after %d", payment.name, response.StatusCode, body, served.Load(), status, want)
		}
	}
}

// askedPrice reads the one price that an unpaid request is answered with.
func askedPrice(t *testing.T, response *http.Response) x402types.PaymentRequirements {
	t.Helper()
	var challenge struct {
		Accepts []x402types.PaymentRequirements `json:"accepts"`
	}
	header, err := base64.StdEncoding.DecodeString(response.Header.Get(x402http.HeaderPaymentRequired))
	if err == nil {
		err = json.Unmarshal(header, &challenge)
	}
	if err != nil || response.StatusCode != http.StatusPaymentRequired || len(challenge.Accepts) != 1 {
		t.Fatalf("unpaid request = %d, challenge %q: %v", response.StatusCode, header, err)
	}
	return challenge.Accepts[0]
}

func samePrice(a, b x402types.PaymentRequirements) bool {
	return a.Network == b.Network && a.Asset == b.Asset && a.Amount == b.Amount && a.PayTo == b.PayTo
}
