package e2e_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	x402http "github.com/gosuda/x402-facilitator/resource/http"
	"github.com/gosuda/x402-facilitator/resource/paywall"
	"github.com/gosuda/x402-facilitator/scheme/sui"
	suirpc "github.com/gosuda/x402-facilitator/scheme/sui/grpc/pb/sui/rpc/v2"
	suihttp "github.com/gosuda/x402-facilitator/scheme/sui/http"
	x402types "github.com/gosuda/x402-facilitator/types"
	"google.golang.org/grpc"

	"github.com/gosuda/portal-tunnel/v2/cmd/portal-tunnel/gateway"
	"github.com/gosuda/portal-tunnel/v2/cmd/portal-tunnel/tunnel"
	"github.com/gosuda/portal-tunnel/v2/portal"
	"github.com/gosuda/portal-tunnel/v2/portal/tenantpay"
	"github.com/gosuda/portal-tunnel/v2/types"
	"github.com/gosuda/portal-tunnel/v2/utils"
)

func nanoClaims(t testing.TB) map[string]string {
	t.Helper()
	return map[string]string{"nano_claims_file": filepath.Join(t.TempDir(), "claims.json")}
}

func startPaymentAuthority(t testing.TB, config paywall.Config) gateway.X402Config {
	t.Helper()
	cfg, _ := paymentAuthority(t, config)
	return cfg
}

func paymentAuthority(t testing.TB, config paywall.Config) (gateway.X402Config, *httptest.Server) {
	t.Helper()
	const token = "tenant-test-token-0123456789abcdef"
	server, err := tenantpay.New([]tenantpay.Tenant{{
		Token: token, Config: config,
		Routes: []paywall.Route{{Prefix: "/paid", Amount: "0.01"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := server.Close(); err != nil {
			t.Error(err)
		}
	})
	authority := httptest.NewServer(server)
	t.Cleanup(authority.Close)
	return gateway.X402Config{
		Network: config.Network, Asset: config.Asset, PayTo: config.PayTo,
		FacilitatorToken: token, Options: map[string]string{"relay_url": authority.URL},
	}, authority
}

// The forwarding relay advertises its own Sui recipient. Neither that address
// nor its facilitator may be used for the tenant's payments.
func paymentTransport(t *testing.T) membershipRelay {
	t.Helper()
	relay, _ := startMembershipRelayWithHandler(t, context.Background(), func(server *portal.Server) http.Handler {
		mux := http.NewServeMux()
		mux.Handle("/", relayHandler(server, nil))
		mux.HandleFunc(types.PathSDKDomain, func(w http.ResponseWriter, r *http.Request) {
			utils.WriteAPIData(w, http.StatusOK, struct {
				types.DomainResponse
				X402 map[string]any `json:"x402"`
			}{server.DomainReport(), map[string]any{
				"enabled": true, "network": "sui:testnet", "pay_to": "0x" + strings.Repeat("b", 64),
				"url": server.PortalURL() + "/api/x402",
			}})
		})
		mux.HandleFunc("/api/x402/", func(w http.ResponseWriter, r *http.Request) {
			t.Errorf("payment operation sent to transport relay: %s", r.URL.Path)
			w.WriteHeader(http.StatusForbidden)
		})
		return mux
	})
	return relay
}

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
	config := paywall.Config{Network: "nano:mainnet", PayTo: payTo, Endpoints: []string{first, second}, Options: nanoClaims(t)}
	terms := x402types.PaymentRequirements{Network: config.Network, Asset: "XNO", Amount: price, PayTo: payTo}
	t.Run("settle", func(t *testing.T) {
		testPayment(t, start, config, terms, []payment{
			{"a block that one node does not know", map[string]any{"blockHash": oneNode}, false},
			{"a block that sends too little", map[string]any{"blockHash": cheap}, false},
			{"a block that pays someone else", map[string]any{"blockHash": elsewhere}, false},
			{"a block that is not confirmed", map[string]any{"blockHash": pending}, false},
			{"a confirmed block", map[string]any{"blockHash": paid}, true},
			{"the same block again", map[string]any{"blockHash": paid}, false},
		})
	})
	t.Run("restart", func(t *testing.T) {
		testPayment(t, start, config, terms, []payment{
			{"a block claimed before restart", map[string]any{"blockHash": paid}, false},
		})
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
		paywall.Config{Network: price.Network, Asset: price.Asset, PayTo: price.PayTo, Endpoints: []string{facilitator.URL}, FacilitatorToken: "facilitator-token"},
		price,
		[]payment{
			{"a transfer that the facilitator refuses", map[string]any{"signature": "bad"}, false},
			{"a transfer that the facilitator settles", map[string]any{"signature": "good"}, true},
		})
}

func TestSuiPayment(t *testing.T) {
	t.Parallel()
	testSuiPayment(t, exposeTunnel)
}

func TestAgentSuiPayment(t *testing.T) {
	t.Parallel()
	testSuiPayment(t, exposeAgentTunnel)
}

func testSuiPayment(t *testing.T, start startTunnel) {
	t.Helper()
	price := x402types.PaymentRequirements{
		Network: "sui:testnet", Asset: sui.TestnetUSDCType, Amount: "10000", PayTo: "0x" + strings.Repeat("a", 64), // 0.01 USDC
	}
	node := suiNode{ledger: map[string]suiTransfer{}}
	pay := func(transfer suiTransfer) map[string]any {
		t.Helper()
		return node.sign(t, price.Network, transfer)
	}
	forged := pay(suiTransfer{payTo: price.PayTo, amount: price.Amount})
	transaction, err := base64.StdEncoding.DecodeString(forged["transaction"].(string))
	if err != nil {
		t.Fatal(err)
	}
	if forged["signature"], err = newSuiSigner(t).SignTransaction(transaction); err != nil {
		t.Fatal(err)
	}
	payments := []payment{
		{"a transfer that someone else signed", forged, false},
		{"a transfer that sends too little", pay(suiTransfer{payTo: price.PayTo, amount: "9999"}), false},
		{"a transfer to someone else", pay(suiTransfer{payTo: "0x" + strings.Repeat("b", 64), amount: price.Amount}), false},
		{"a transfer that fails on the chain", pay(suiTransfer{payTo: price.PayTo, amount: price.Amount, fails: true}), false},
		{"a settled transfer", pay(suiTransfer{payTo: price.PayTo, amount: price.Amount}), true},
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer()
	suirpc.RegisterTransactionExecutionServiceServer(server, node)
	suirpc.RegisterStateServiceServer(server, suiState{})
	suirpc.RegisterLedgerServiceServer(server, suiLedger{})
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	testPayment(t, start, paywall.Config{Network: price.Network, PayTo: price.PayTo, Endpoints: []string{"http://" + listener.Addr().String()}}, price, payments)
}

type suiState struct {
	suirpc.UnimplementedStateServiceServer
}

func (suiState) GetBalance(context.Context, *suirpc.GetBalanceRequest) (*suirpc.GetBalanceResponse, error) {
	return &suirpc.GetBalanceResponse{Balance: &suirpc.Balance{
		CoinType: new(sui.TestnetUSDCType), Balance: new(uint64(10000)), AddressBalance: new(uint64(10000)),
	}}, nil
}

type suiLedger struct {
	suirpc.UnimplementedLedgerServiceServer
}

func (suiLedger) GetServiceInfo(context.Context, *suirpc.GetServiceInfoRequest) (*suirpc.GetServiceInfoResponse, error) {
	return &suirpc.GetServiceInfoResponse{Epoch: new(uint64(42))}, nil
}

func checkSuiPrepare(t *testing.T, visitor *http.Client, publicURL string, price x402types.PaymentRequirements) {
	t.Helper()
	body := `{"sender":"` + newSuiSigner(t).Address() + `","method":"GET","path":"/paid"}`
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, publicURL+"/x402/prepare", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	response, data := visit(t, visitor, req)
	var prepared suihttp.PreparePaymentResponse
	if err := json.Unmarshal([]byte(data), &prepared); err != nil || response.StatusCode != http.StatusOK ||
		prepared.Resource == nil || prepared.Resource.URL != publicURL+"/paid" ||
		!samePrice(prepared.PaymentRequirements, price) || prepared.PaymentTransaction.Transaction == "" {
		t.Fatalf("prepare = %d %q: %v", response.StatusCode, data, err)
	}
}

type suiTransfer struct {
	payTo, amount string
	fails         bool // only when it is executed
}

// suiNode is a Sui RPC node that knows what the transactions in ledger do, by
// their bytes. It never answers with an RPC error, because the tunnel would then
// ask the public node.
type suiNode struct {
	suirpc.UnimplementedTransactionExecutionServiceServer
	ledger map[string]suiTransfer
}

func newSuiSigner(t testing.TB) *sui.Ed25519Signer {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := sui.NewEd25519SignerFromPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

// sign adds a transfer from a new account to the ledger and returns its proof.
func (n suiNode) sign(t testing.TB, network string, transfer suiTransfer) map[string]any {
	t.Helper()
	signer := newSuiSigner(t)
	expiration, err := sui.TransactionExpirationValidDuring(sui.GetNetworkInfo(network).ChainDigest, 1, 2, 1)
	if err != nil {
		t.Fatal(err)
	}
	transaction, err := sui.BuildGaslessStablecoinTransferTransaction(t.Context(), sui.GaslessStablecoinTransfer{
		Sender: signer.Address(), Recipient: transfer.payTo, Network: network, Asset: "USDC", Amount: transfer.amount, Expiration: expiration,
	})
	if err != nil {
		t.Fatal(err)
	}
	payload, err := sui.NewSignedPayload(transaction, signer)
	if err != nil {
		t.Fatal(err)
	}
	n.ledger[string(transaction)] = transfer
	return map[string]any{"signature": payload.Signature, "transaction": payload.Transaction}
}

func (n suiNode) SimulateTransaction(_ context.Context, request *suirpc.SimulateTransactionRequest) (*suirpc.SimulateTransactionResponse, error) {
	return &suirpc.SimulateTransactionResponse{Transaction: n.run(request.GetTransaction(), false)}, nil
}

func (n suiNode) ExecuteTransaction(_ context.Context, request *suirpc.ExecuteTransactionRequest) (*suirpc.ExecuteTransactionResponse, error) {
	return &suirpc.ExecuteTransactionResponse{Transaction: n.run(request.GetTransaction(), true)}, nil
}

func (n suiNode) run(transaction *suirpc.Transaction, execute bool) *suirpc.ExecutedTransaction {
	transfer, known := n.ledger[string(transaction.GetBcs().GetValue())]
	return &suirpc.ExecutedTransaction{
		Effects: &suirpc.TransactionEffects{Status: &suirpc.ExecutionStatus{Success: new(known && (!execute || !transfer.fails))}},
		BalanceChanges: []*suirpc.BalanceChange{
			{Address: &transfer.payTo, CoinType: new(sui.TestnetUSDCType), Amount: &transfer.amount},
		},
	}
}

type payment struct {
	name    string
	proof   map[string]any
	accepts bool
}

// testPayment visits a tunnel whose /paid costs 0.01 and whose other paths are
// free, and makes payments in order. Only an accepted one may reach the app.
func testPayment(t *testing.T, start startTunnel, config paywall.Config, price x402types.PaymentRequirements, payments []payment) {
	t.Helper()
	var served atomic.Int32
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		served.Add(1)
		_, _ = io.WriteString(w, marker)
	}))
	t.Cleanup(app.Close)
	relay := paymentTransport(t)
	started := start(t, tunnel.Config{
		Name: "web", RelayURLs: []string{relay.relayURL}, X402Config: startPaymentAuthority(t, config),
		HTTPRoutes: []tunnel.HTTPRoute{{Prefix: "/", Upstream: app.URL}, {Prefix: "/paid", Upstream: app.URL, Amount: "0.01"}},
	})
	publicURL, visitor := started.urls[relay.relayURL], newVisitor(t, relay)
	if response, body := visitPath(t, visitor, publicURL+"/free"); response.StatusCode != http.StatusOK || body != marker {
		t.Fatalf("free path = %d %q", response.StatusCode, body)
	}

	if price.Network == "sui:testnet" {
		checkSuiPrepare(t, visitor, publicURL, price)
	}
	want := served.Load()
	for _, payment := range payments {
		asked, _ := visitPath(t, visitor, publicURL+"/paid")
		requirements := askedPrice(t, asked)
		if !samePrice(requirements, price) {
			t.Fatalf("asked price = %+v, want %+v", requirements, price)
		}
		req := paidRequest(t, publicURL, requirements, payment.proof)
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

func paidRequest(t *testing.T, publicURL string, terms x402types.PaymentRequirements, proof map[string]any) *http.Request {
	t.Helper()
	signature, err := json.Marshal(x402types.PaymentPayload{X402Version: int(x402types.X402VersionV2), Accepted: terms, Payload: proof})
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, publicURL+"/paid", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(x402http.HeaderPaymentSignature, base64.StdEncoding.EncodeToString(signature))
	return req
}

func TestPaymentRelayFailover(t *testing.T) {
	t.Parallel()
	var submissions, served atomic.Int32
	pending, release := make(chan struct{}), make(chan struct{})
	facilitator := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if submissions.Add(1) == 1 {
			close(pending)
			select {
			case <-release:
			case <-r.Context().Done():
			}
		}
		http.Error(w, "outcome unknown", http.StatusBadGateway)
	}))
	t.Cleanup(facilitator.Close)
	config, authority := paymentAuthority(t, paywall.Config{
		Network: "casper:casper-test", Asset: strings.Repeat("b", 64), PayTo: "account-hash-" + strings.Repeat("a", 64),
		Endpoints: []string{facilitator.URL}, FacilitatorToken: "facilitator-token",
	})
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/paid" {
			served.Add(1)
		}
		_, _ = io.WriteString(w, marker)
	}))
	t.Cleanup(app.Close)
	first, failing := startMembershipRelayServer(t, context.Background())
	second := paymentTransport(t)
	started := exposeTunnel(t, tunnel.Config{
		Name: "web", RelayURLs: []string{first.relayURL, second.relayURL}, X402Config: config,
		HTTPRoutes: []tunnel.HTTPRoute{{Prefix: "/", Upstream: app.URL}, {Prefix: "/paid", Upstream: app.URL, Amount: "0.01"}},
	})
	challenge, _ := visitPath(t, newVisitor(t, first), started.urls[first.relayURL]+"/paid")
	terms := askedPrice(t, challenge)
	visitor, url := newVisitor(t, second), started.urls[second.relayURL]
	req := paidRequest(t, url, terms, map[string]any{"signature": "submitted"})
	done := make(chan error, 1)
	go func() {
		resp, err := visitor.Do(req)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode < 400 {
				t.Errorf("ambiguous settlement returned %d", resp.StatusCode)
			}
		}
		done <- err
	}()
	select {
	case <-pending:
	case <-time.After(10 * time.Second):
		close(release)
		t.Fatal("settlement never reached pinned authority")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	err := failing.Shutdown(ctx)
	close(release)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	authority.Close()
	req = paidRequest(t, url, terms, map[string]any{"signature": "fresh"})
	if resp, body := visit(t, visitor, req); resp.StatusCode < 400 || body == marker {
		t.Fatalf("authority down: paid route returned %d %q", resp.StatusCode, body)
	}
	if resp, body := visitPath(t, visitor, url+"/free"); resp.StatusCode != http.StatusOK || body != marker {
		t.Fatalf("authority down: free route returned %d %q", resp.StatusCode, body)
	}
	if submissions.Load() != 1 || served.Load() != 0 {
		t.Fatalf("submissions = %d, paid accesses = %d", submissions.Load(), served.Load())
	}
}

// askedPrice reads the one price that an unpaid request is answered with.
func askedPrice(t testing.TB, response *http.Response) x402types.PaymentRequirements {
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
