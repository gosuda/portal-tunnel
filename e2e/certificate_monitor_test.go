package e2e_test

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/gosuda/portal-tunnel/v2/cmd/portal-tunnel/tunnel"
	"github.com/gosuda/portal-tunnel/v2/portal/namespace"
)

const (
	ctSearchHost = "api.certspotter.com"
	observedCAA  = "ca.example"
)

func TestCertificateMonitoring(t *testing.T) {
	t.Parallel()
	testCertificateMonitoring(t, exposeArgs)
}

func TestAgentCertificateMonitoring(t *testing.T) {
	t.Parallel()
	testCertificateMonitoring(t, agentArgs)
}

// The public CT log has two certificates for the tunnel's hostname: the
// tunnel's own and one with a key that the tunnel never had.
func testCertificateMonitoring(t *testing.T, command func(*testing.T, tunnel.Config) []string) {
	t.Helper()
	owner, identityPath := writeIdentity(t, "web")
	hostname, err := namespace.LocalTLSHostname(owner.Name, owner.Address, "localhost")
	if err != nil {
		t.Fatal(err)
	}
	certFile, keyFile := writeTenantCertificate(t, hostname)
	otherFile, otherKeyFile := writeTenantCertificate(t, hostname)
	own, other := loadLeaf(t, certFile, keyFile), loadLeaf(t, otherFile, otherKeyFile)

	searching, served := make(chan struct{}), make(chan struct{})
	release := sync.OnceFunc(func() { close(served) })
	search, searchCert := startCTSearch(t, hostname, sync.OnceFunc(func() { close(searching) }), served, own, other)
	service := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, marker) }))
	t.Cleanup(service.Close)
	relay := startMembershipRelay(t, t.Context())
	baseline := filepath.Join(t.TempDir(), "baseline.json")
	config := tunnel.Config{
		Name: owner.Name, IdentityPath: identityPath, TargetAddr: service.Listener.Addr().String(), Discovery: new(false),
		RelayURLs: []string{relay.relayURL}, TLSCert: certFile, TLSKey: keyFile,
		TLSMonitorStateDir: t.TempDir(), TLSMonitorBaseline: baseline, TLSMonitorDNSResolver: serveLocalDNSStub(t, answerCAA(hostname)).LocalAddr().String(),
	}
	portalBin := buildPortalTunnelBinary(t)

	// observe runs the command until it has looked at both sources, and returns
	// what it printed.
	observe := func(name, caa string, approved ...string) string {
		t.Helper()
		data, err := json.Marshal(map[string]any{
			"hostname": hostname, "caa": []any{map[string]any{"flags": 0, "tag": "issue", "value": caa}}, "approved_spki_sha256": approved,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(baseline, data, 0o600); err != nil {
			t.Fatal(err)
		}
		started := time.Now()
		var output *bytes.Buffer
		if !t.Run(name, func(t *testing.T) {
			output = runPortal(t, portalBin, search, searchCert, command(t, config)...)
			tenant := relay
			tenant.certPath = certFile
			// The CT search hangs until the first visitor was served.
			select {
			case <-searching:
			case <-time.After(15 * time.Second):
				t.Fatal("no CT search")
			}
			waitServesMarker(t, name, tenant, "https://"+net.JoinHostPort(hostname, strconv.Itoa(relay.sniPort)), 10*time.Second)
			release()
			waitEvidence(t, filepath.Join(config.TLSMonitorStateDir, sha256Hex([]byte(hostname)), "evidence.json"), started, own, other)
		}) {
			t.FailNow()
		}
		return output.String()
	}

	output := observe("findings", "letsencrypt.org")
	if !strings.Contains(output, sha256Hex(other.RawSubjectPublicKeyInfo)) || !strings.Contains(output, "certificate monitor: CAA policy differs") {
		t.Errorf("no warning about the unknown key or the CAA policy:\n%s", output)
	}
	if strings.Contains(output, sha256Hex(own.RawSubjectPublicKeyInfo)) {
		t.Errorf("warning about the tunnel's own key:\n%s", output)
	}
	if output := observe("reviewed", observedCAA, sha256Hex(other.RawSubjectPublicKeyInfo)); strings.Contains(output, "certificate monitor:") {
		t.Errorf("warning about what the operator approved:\n%s", output)
	}
}

func sha256Hex(data []byte) string {
	hash := sha256.Sum256(data)
	return hex.EncodeToString(hash[:])
}

func loadLeaf(t *testing.T, certFile, keyFile string) *x509.Certificate {
	t.Helper()
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	return pair.Leaf
}

// startCTSearch stands in for the Cert Spotter API. It calls searching for each
// request and answers after served closes. It returns its address and the
// certificate that it uses.
func startCTSearch(t *testing.T, hostname string, searching func(), served <-chan struct{}, logged ...*x509.Certificate) (string, string) {
	t.Helper()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query := r.URL.Query()
		if r.Host != ctSearchHost || r.URL.Path != "/v1/issuances" || query.Get("domain") != hostname || !slices.Contains(query["expand"], "cert_der") {
			t.Errorf("CT search got %s%s", r.Host, r.URL)
		}
		searching()
		select {
		case <-served:
		case <-r.Context().Done():
		}
		issuances := []map[string]any{}
		if query.Get("after") == "" {
			for i, certificate := range logged {
				issuances = append(issuances, map[string]any{
					"id": strconv.Itoa(i + 1), "tbs_sha256": sha256Hex(certificate.RawTBSCertificate), "cert_der": certificate.Raw,
				})
			}
		}
		_ = json.NewEncoder(w).Encode(issuances)
	}))
	certFile, keyFile := writeTenantCertificate(t, ctSearchHost)
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	server.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server.Listener.Addr().String(), certFile
}

// answerCAA knows one CAA record, for hostname.
func answerCAA(hostname string) dns.Handler {
	return dns.HandlerFunc(func(w dns.ResponseWriter, request *dns.Msg) {
		reply := new(dns.Msg)
		reply.SetReply(request)
		reply.RecursionAvailable = true
		if question := request.Question[0]; question.Name == dns.Fqdn(hostname) && question.Qtype == dns.TypeCAA {
			reply.Answer = []dns.RR{&dns.CAA{
				Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeCAA, Class: dns.ClassINET, Ttl: 60}, Tag: "issue", Value: observedCAA,
			}}
		}
		_ = w.WriteMsg(reply)
	})
}

// waitEvidence waits until the file at path shows a complete look at the CT
// search after started, and checks what the monitor kept.
func waitEvidence(t *testing.T, path string, started time.Time, logged ...*x509.Certificate) {
	t.Helper()
	var evidence struct {
		Complete time.Time `json:"ct_last_complete_at"`
		CAA      []struct {
			Records []struct{ Tag, Value string } `json:"records"`
		} `json:"caa_observations"`
		Certificates map[string]struct {
			DER []byte `json:"certificate_der"`
		} `json:"certificates"`
	}
	for deadline := time.Now().Add(15 * time.Second); !evidence.Complete.After(started); <-time.After(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("certificate monitor did not finish; evidence = %+v", evidence)
		}
		if data, err := os.ReadFile(path); err == nil {
			if err := json.Unmarshal(data, &evidence); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, certificate := range logged {
		if kept := evidence.Certificates[sha256Hex(certificate.Raw)]; !slices.Equal(kept.DER, certificate.Raw) {
			t.Errorf("evidence lacks certificate %s", sha256Hex(certificate.Raw))
		}
	}
	records := evidence.CAA[len(evidence.CAA)-1].Records
	if len(records) != 1 || records[0].Tag != "issue" || records[0].Value != observedCAA {
		t.Errorf("evidence has CAA records %v, want issue %s", records, observedCAA)
	}
}
