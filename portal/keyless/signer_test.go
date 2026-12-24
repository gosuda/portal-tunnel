package keyless

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gosuda/keyless_tls/relay/signrpc"
	"golang.org/x/crypto/cryptobyte"

	"github.com/gosuda/portal-tunnel/v2/types"
)

const tenantHostname = "tenant.test.example"

type relayCertificate struct {
	leaf *x509.Certificate
	tls  tls.Certificate
}

type testIssuer struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
}

func newTestIssuer(t *testing.T) *testIssuer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "relay test ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &testIssuer{cert: cert, key: key, pool: pool}
}

func (i *testIssuer) issue(t *testing.T, serial int64) relayCertificate {
	t.Helper()
	return i.issueFor(t, serial, tenantHostname)
}

func (i *testIssuer) issueFor(t *testing.T, serial int64, dnsName string) relayCertificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, i.cert, &key.PublicKey, i.key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return relayCertificate{leaf: leaf, tls: tls.Certificate{Certificate: [][]byte{der, i.cert.Raw}, PrivateKey: key}}
}

type relayStandIn struct {
	srv              *httptest.Server
	url              string
	bindings         *BindingRegistry
	issuanceRequests atomic.Int64

	mu      sync.Mutex
	serving relayCertificate
	keys    map[string]crypto.Signer
}

func createNewRelayStandInSigner(t *testing.T, relay *relayStandIn) *Signer {
	t.Helper()
	relay.keys[string(relay.serving.leaf.Raw)] = relay.serving.tls.PrivateKey.(crypto.Signer)
	signer, err := NewSigner(relay.bindings, func(leafDER []byte) crypto.Signer {
		relay.mu.Lock()
		defer relay.mu.Unlock()
		return relay.keys[string(leafDER)]
	})
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

func startNewRelayStandInServer(t *testing.T, relay *relayStandIn, signer *Signer) {
	t.Helper()
	relay.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == types.PathV1TenantCertificate {
			relay.issuanceRequests.Add(1)
		}
		if r.URL.Path != signrpc.SignPath {
			http.NotFound(w, r)
			return
		}
		signer.ServeHTTP(w, r, "lease")
	}))
	relay.srv.Listener = tls.NewListener(relay.srv.Listener, &tls.Config{
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			relay.mu.Lock()
			defer relay.mu.Unlock()
			serving := relay.serving.tls
			return &serving, nil
		},
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
	})
	relay.srv.Start()
	t.Cleanup(relay.srv.Close)
	relay.url = "https://" + relay.srv.Listener.Addr().String()
}

func newRelayStandIn(t *testing.T, first relayCertificate) *relayStandIn {
	t.Helper()
	relay := &relayStandIn{bindings: NewBindingRegistry(time.Minute), serving: first, keys: map[string]crypto.Signer{}}
	signer := createNewRelayStandInSigner(t, relay)
	startNewRelayStandInServer(t, relay, signer)
	return relay
}

func (r *relayStandIn) renew(next relayCertificate, retire bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if retire {
		delete(r.keys, string(r.serving.leaf.Raw))
	}
	r.serving = next
	r.keys[string(next.leaf.Raw)] = next.tls.PrivateKey.(crypto.Signer)
}

func (r *relayStandIn) newClient(t *testing.T) *Client {
	t.Helper()
	client, err := NewClient(t.Context(), ClientConfig{RelayURL: r.url, Hostname: tenantHostname, AccessToken: "token"})
	if err != nil {
		t.Fatalf("NewClient() error = %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client
}

func (r *relayStandIn) visit(t *testing.T, client *Client, roots *x509.CertPool) (*x509.Certificate, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	binding := r.bindings.Issue("lease", nil)
	relayEnd, tenantEnd := net.Pipe()
	defer relayEnd.Close()
	visitor := tls.Client(r.bindings.FixHelloOnWrite(relayEnd, binding), &tls.Config{ServerName: tenantHostname, RootCAs: roots, MinVersion: tls.VersionTLS13})
	defer visitor.Close()
	visitorDone := make(chan error, 1)
	go func() { visitorDone <- visitor.HandshakeContext(ctx) }()

	terminated, err := client.TerminateConn(ctx, tenantEnd, binding[:])
	if err != nil {
		_ = relayEnd.Close()
		<-visitorDone
		return nil, err
	}
	defer terminated.Close()
	if err := <-visitorDone; err != nil {
		return nil, err
	}
	return visitor.ConnectionState().PeerCertificates[0], nil
}

func checkTenantLeafBeforeRenewal(t *testing.T, relay *relayStandIn, client *Client, issuer *testIssuer, before relayCertificate) {
	t.Helper()
	if leaf, err := relay.visit(t, client, issuer.pool); err != nil || !leaf.Equal(before.leaf) {
		t.Fatalf("tenant registered before the renewal: leaf %v, error %v; want the old certificate and no error", leaf, err)
	}
}

func checkTenantLeafAfterRenewal(t *testing.T, relay *relayStandIn, client *Client, issuer *testIssuer, renewed relayCertificate) {
	t.Helper()
	if leaf, err := relay.visit(t, client, issuer.pool); err != nil || !leaf.Equal(renewed.leaf) {
		t.Fatalf("tenant registered after the renewal: leaf %v, error %v; want the new certificate and no error", leaf, err)
	}
}

func checkTenantRefreshPinsRenewal(t *testing.T, relay *relayStandIn, client *Client, issuer *testIssuer, renewed relayCertificate) {
	t.Helper()
	changed, err := client.RefreshChain(context.Background())
	if err != nil || !changed {
		t.Fatalf("RefreshChain() = %v, %v; want the new chain pinned", changed, err)
	}
	if leaf, err := relay.visit(t, client, issuer.pool); err != nil || !leaf.Equal(renewed.leaf) {
		t.Fatalf("tenant after RefreshChain: leaf %v, error %v; want the new certificate and no error", leaf, err)
	}
	pinned := x509.NewCertPool()
	pinned.AddCert(renewed.leaf)
	pinned.AddCert(issuer.cert)
	if !client.TenantCertPool().Equal(pinned) {
		t.Fatal("TenantCertPool() after RefreshChain is not the chain the tenant presents")
	}
	if changed, err := client.RefreshChain(context.Background()); err != nil || changed {
		t.Fatalf("RefreshChain() with nothing renewed = %v, %v; want no change", changed, err)
	}
}

func TestTenantsAcrossARelayCertificateRenewal(t *testing.T) {
	t.Parallel()

	issuer := newTestIssuer(t)
	before, renewed := issuer.issue(t, 2), issuer.issue(t, 3)
	relay := newRelayStandIn(t, before)
	registeredBefore := relay.newClient(t)

	relay.renew(renewed, false)

	checkTenantLeafBeforeRenewal(t, relay, registeredBefore, issuer, before)
	registeredAfter := relay.newClient(t)
	checkTenantLeafAfterRenewal(t, relay, registeredAfter, issuer, renewed)

	checkTenantRefreshPinsRenewal(t, relay, registeredBefore, issuer, renewed)
}

func TestClientRepinsWhenTheRelayHoldsNoKeyForItsChain(t *testing.T) {
	t.Parallel()

	issuer := newTestIssuer(t)
	before, renewed := issuer.issue(t, 2), issuer.issue(t, 3)
	relay := newRelayStandIn(t, before)
	client := relay.newClient(t)

	relay.renew(renewed, true)

	if leaf, err := relay.visit(t, client, issuer.pool); err == nil || !strings.Contains(err.Error(), types.KeylessUnknownCertificateMessage) {
		t.Fatalf("handshake with an unknown certificate: leaf %v, error %v; want the relay's refusal", leaf, err)
	}
	if leaf, err := relay.visit(t, client, issuer.pool); err != nil || !leaf.Equal(renewed.leaf) {
		t.Fatalf("handshake after the refusal: leaf %v, error %v; want the new certificate and no error", leaf, err)
	}
}

func certificateMessage(entries ...[]byte) []byte {
	var list cryptobyte.Builder
	for _, entry := range entries {
		list.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(entry) })
		list.AddUint16(0)
	}
	var out cryptobyte.Builder
	out.AddUint8(handshakeTypeCertificate)
	out.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint8(0)
		b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(list.BytesOrPanic()) })
	})
	return out.BytesOrPanic()
}

func TestSignerAnswers(t *testing.T) {
	t.Parallel()

	known, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	bindings := NewBindingRegistry(time.Minute)
	signer, err := NewSigner(bindings, func(leafDER []byte) crypto.Signer {
		if string(leafDER) == "known leaf" {
			return known
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []signerAnswerCase{
		{"known certificate", types.KeylessRelayKeyID, certificateMessage([]byte("known leaf")), http.StatusOK, ""},
		{"other key id", "other", certificateMessage([]byte("known leaf")), http.StatusForbidden, "unknown key id"},
		{"unknown certificate", types.KeylessRelayKeyID, certificateMessage([]byte("another leaf")), http.StatusForbidden, types.KeylessUnknownCertificateMessage},
		{"malformed certificate message", types.KeylessRelayKeyID, []byte("not a certificate message"), http.StatusBadRequest, "malformed certificate message"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			checkSignerAnswer(t, signer, bindings, tc)
		})
	}
}

type signerAnswerCase struct {
	name        string
	keyID       string
	certificate []byte
	status      int
	message     string
}

type slowSigner struct{ crypto.Signer }

func (s slowSigner) Sign(random io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	time.Sleep(20 * time.Millisecond)
	return s.Signer.Sign(random, digest, opts)
}

// Every tunnel of a relay signs with one key, so a wave of handshakes on one
// tunnel must delay the others at most, never fail them.
func TestSignerQueuesAWaveOfHandshakes(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	bindings := NewBindingRegistry(time.Minute)
	signer, err := NewSigner(bindings, func([]byte) crypto.Signer { return slowSigner{key} })
	if err != nil {
		t.Fatal(err)
	}
	certificate := certificateMessage([]byte("known leaf"))
	answers := make(chan *httptest.ResponseRecorder, 4*maxConcurrentSigns)
	for range cap(answers) {
		request := newSignRequest(t, bindings, types.KeylessRelayKeyID, certificate)
		go func() {
			recorder := httptest.NewRecorder()
			signer.ServeHTTP(recorder, request, "lease")
			answers <- recorder
		}()
	}
	for range cap(answers) {
		if answer := <-answers; answer.Code != http.StatusOK {
			t.Fatalf("sign answer in a wave = %d %q, want %d", answer.Code, answer.Body.String(), http.StatusOK)
		}
	}
}

func newSignRequest(t *testing.T, bindings *BindingRegistry, keyID string, certificate []byte) *http.Request {
	t.Helper()
	hello := []byte("client hello")
	binding := bindings.Issue("lease", hello)
	body, err := json.Marshal(signrpc.TranscriptSignRequest{
		KeyID:               keyID,
		Algorithm:           signrpc.AlgorithmECDSASHA256,
		Binding:             binding[:],
		ClientHello:         hello,
		ServerHello:         []byte("server hello"),
		EncryptedExtensions: []byte("encrypted extensions"),
		Certificate:         certificate,
		TimestampUnix:       time.Now().Unix(),
		Nonce:               "nonce",
	})
	if err != nil {
		t.Fatal(err)
	}
	return httptest.NewRequest(http.MethodPost, signrpc.SignPath, bytes.NewReader(body))
}

func checkSignerAnswer(t *testing.T, signer *Signer, bindings *BindingRegistry, tc signerAnswerCase) {
	t.Helper()
	recorder := httptest.NewRecorder()
	signer.ServeHTTP(recorder, newSignRequest(t, bindings, tc.keyID, tc.certificate), "lease")
	if recorder.Code != tc.status || !strings.Contains(recorder.Body.String(), tc.message) {
		t.Fatalf("sign answer = %d %q, want %d containing %q", recorder.Code, recorder.Body.String(), tc.status, tc.message)
	}
}

func TestClientRepinsWhenARenewalComesFromAnotherIssuer(t *testing.T) {
	t.Parallel()

	pinnedIssuer, otherIssuer := newTestIssuer(t), newTestIssuer(t)
	before, renewed := pinnedIssuer.issue(t, 2), otherIssuer.issue(t, 3)
	relay := newRelayStandIn(t, before)
	client := relay.newClient(t)
	visitors := x509.NewCertPool()
	visitors.AddCert(pinnedIssuer.cert)
	visitors.AddCert(otherIssuer.cert)

	relay.renew(renewed, false)

	if _, err := relay.visit(t, client, visitors); err == nil {
		t.Fatal("the handshake that found the pin stale succeeded; want it lost, as the one handshake this recovery costs")
	}
	if leaf, err := relay.visit(t, client, visitors); err != nil || !leaf.Equal(renewed.leaf) {
		t.Fatalf("handshake after the relay chain was checked: leaf %v, error %v; want the new certificate and no error", leaf, err)
	}
}

func checkBurstFirstPinsRenewal(t *testing.T, ctx context.Context, client *Client, stale *pinnedChain) {
	t.Helper()
	if changed, err := client.refreshChain(ctx, stale); err != nil || !changed {
		t.Fatalf("first check of the burst = %v, %v; want the new chain pinned", changed, err)
	}
}

func checkBurstLaterSharesFetch(t *testing.T, ctx context.Context, client *Client, stale *pinnedChain) {
	t.Helper()
	if changed, err := client.refreshChain(ctx, stale); err != nil || changed {
		t.Fatalf("later check of the same burst = %v, %v; want it to share the first check", changed, err)
	}
}

func checkBurstScheduledPinsNewest(t *testing.T, ctx context.Context, client *Client, issuer *testIssuer, second relayCertificate) {
	t.Helper()
	pinned := x509.NewCertPool()
	pinned.AddCert(second.leaf)
	pinned.AddCert(issuer.cert)
	if !client.TenantCertPool().Equal(pinned) {
		t.Fatal("a check of the same burst fetched the relay chain again")
	}
	if changed, err := client.RefreshChain(ctx); err != nil || !changed {
		t.Fatalf("scheduled check = %v, %v; want the newest chain pinned", changed, err)
	}
}

func TestStaleChainChecksOfOneBurstShareOneFetch(t *testing.T) {
	t.Parallel()

	issuer := newTestIssuer(t)
	first, second, third := issuer.issue(t, 2), issuer.issue(t, 3), issuer.issue(t, 4)
	relay := newRelayStandIn(t, first)
	client := relay.newClient(t)
	staleOfTheBurst := client.pinned()
	ctx := context.Background()

	relay.renew(second, false)
	checkBurstFirstPinsRenewal(t, ctx, client, staleOfTheBurst)
	relay.renew(third, false)
	checkBurstLaterSharesFetch(t, ctx, client, staleOfTheBurst)
	checkBurstScheduledPinsNewest(t, ctx, client, issuer, second)
}

func TestRefreshChainPinsNothingAfterClose(t *testing.T) {
	t.Parallel()

	issuer := newTestIssuer(t)
	before, renewed := issuer.issue(t, 2), issuer.issue(t, 3)
	relay := newRelayStandIn(t, before)
	client := relay.newClient(t)
	pinnedBefore := client.TenantCertPool()

	if err := client.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	relay.renew(renewed, false)

	if changed, err := client.RefreshChain(context.Background()); err != nil || changed {
		t.Fatalf("RefreshChain() after Close = %v, %v; want nothing pinned", changed, err)
	}
	if client.TenantCertPool() != pinnedBefore {
		t.Fatal("RefreshChain() after Close replaced the pinned chain")
	}
}

func TestRefreshChainKeepsThePinOfAChainThatDoesNotCoverTheHostname(t *testing.T) {
	t.Parallel()

	issuer := newTestIssuer(t)
	before, other := issuer.issue(t, 2), issuer.issueFor(t, 3, "other.test.example")
	relay := newRelayStandIn(t, before)
	client := relay.newClient(t)

	relay.renew(other, false)

	if changed, err := client.RefreshChain(context.Background()); err == nil || changed || !strings.Contains(err.Error(), "does not cover") {
		t.Fatalf("RefreshChain() = %v, %v; want the chain refused", changed, err)
	}
	if leaf, err := relay.visit(t, client, issuer.pool); err != nil || !leaf.Equal(before.leaf) {
		t.Fatalf("tenant after a refused refresh: leaf %v, error %v; want the pinned certificate and no error", leaf, err)
	}
}

func TestPresentedLeaf(t *testing.T) {
	t.Parallel()

	valid := certificateMessage([]byte("leaf"), []byte("intermediate"))
	if leaf, err := presentedLeaf(valid); err != nil || string(leaf) != "leaf" {
		t.Fatalf("presentedLeaf(valid) = %q, %v; want the first certificate", leaf, err)
	}
	wrongType := append([]byte{handshakeTypeCertificate + 1}, valid[1:]...)
	for name, input := range map[string][]byte{
		"empty":         nil,
		"wrong type":    wrongType,
		"truncated":     valid[:len(valid)-1],
		"trailing data": append(append([]byte{}, valid...), 0),
		"no entries":    certificateMessage(),
		"empty leaf":    certificateMessage(nil),
	} {
		if leaf, err := presentedLeaf(input); err == nil {
			t.Errorf("presentedLeaf(%s) = %q, want an error", name, leaf)
		}
	}
}
