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
	"strings"
	"sync/atomic"
	"testing"

	x402http "github.com/gosuda/x402-facilitator/resource/http"
	"github.com/gosuda/x402-facilitator/scheme/sui"
	suirpc "github.com/gosuda/x402-facilitator/scheme/sui/grpc/pb/sui/rpc/v2"
	x402types "github.com/gosuda/x402-facilitator/types"
	"google.golang.org/grpc"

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
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	testPayment(t, start, gateway.X402Config{Network: price.Network, PayTo: price.PayTo, Endpoints: []string{"http://" + listener.Addr().String()}}, price, payments)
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

func newSuiSigner(t *testing.T) *sui.Ed25519Signer {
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
func (n suiNode) sign(t *testing.T, network string, transfer suiTransfer) map[string]any {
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
