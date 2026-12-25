package e2e_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/gosuda/portal-tunnel/v2/cmd/portal-tunnel/tunnel"
	"github.com/gosuda/portal-tunnel/v2/portal"
	"github.com/gosuda/portal-tunnel/v2/portal/acme"
	"github.com/gosuda/portal-tunnel/v2/portal/identity"
	"github.com/gosuda/portal-tunnel/v2/portal/namespace"
	"github.com/gosuda/portal-tunnel/v2/types"
)

const dnsZone = "portal.example.test"

// zoneRelay is a relay for dnsZone with a certificate from its operator. Only
// its own DNS server knows the zone. The relay and the tunnel still ask the
// resolver of the machine for these names, which are reserved and never exist.
type zoneRelay struct {
	membershipRelay
	server     *portal.Server
	nameserver string
}

func startZoneRelay(t *testing.T, stateDir string) zoneRelay {
	t.Helper()
	port, dnsPort := harnessPort(t, "127.0.0.1"), harnessPort(t, "127.0.0.1")
	sniAddr, relayURL := "127.0.0.1:"+strconv.Itoa(port), "https://"+dnsZone+":"+strconv.Itoa(port)
	server := startRelayServer(t, context.Background(), portal.ServerConfig{
		PortalURL:     relayURL,
		StateDir:      stateDir,
		SNIListenAddr: sniAddr,
		SNIPort:       port,
		ACME:          acme.Config{EmbeddedDNSPort: dnsPort, PublicIPs: []string{"203.0.113.10", "2001:db8::10"}, ENSGaslessEnabled: true},
	})
	return zoneRelay{
		membershipRelay: membershipRelay{relayURL: relayURL, sniAddr: sniAddr, sniPort: port, certPath: filepath.Join(stateDir, "fullchain.pem"), stateDir: stateDir},
		server:          server,
		nameserver:      "127.0.0.1:" + strconv.Itoa(dnsPort),
	}
}

func newZoneStateDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	certFile, keyFile := writeTenantCertificate(t, dnsZone, "*."+dnsZone)
	for from, to := range map[string]string{certFile: "fullchain.pem", keyFile: "privatekey.pem"} {
		if err := os.Rename(from, filepath.Join(dir, to)); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func (r zoneRelay) ask(t *testing.T, name string, recordType uint16) *dns.Msg {
	t.Helper()
	query := new(dns.Msg)
	query.SetQuestion(dns.Fqdn(name), recordType)
	query.SetEdns0(4096, true)
	answer, _, err := new(dns.Client).Exchange(query, r.nameserver)
	if err != nil {
		t.Fatalf("ask for %s %s: %v", name, dns.TypeToString[recordType], err)
	}
	return answer
}

// lookup returns the values of the records at name. It checks the signatures the
// way a resolver does that has the DS record of the relay from the parent zone.
func (r zoneRelay) lookup(t *testing.T, name string, recordType uint16) []string {
	t.Helper()
	records, signature := splitSignature(r.ask(t, name, recordType))
	if len(records) == 0 {
		return nil
	}
	keys, keySignature := splitSignature(r.ask(t, dnsZone, dns.TypeDNSKEY))
	if len(keys) != 1 || keySignature == nil || signature == nil {
		t.Fatalf("%s %s has signature %v; zone keys = %v with signature %v", name, dns.TypeToString[recordType], signature, keys, keySignature)
	}
	key := keys[0].(*dns.DNSKEY)
	if ds := r.server.DomainReport().ENS.DSRecord; key.ToDS(dns.SHA256).String() != ds {
		t.Fatalf("zone key %v does not match the DS record %q that the relay reports", key, ds)
	}
	if err := errors.Join(keySignature.Verify(key, keys), signature.Verify(key, records)); err != nil {
		t.Fatalf("signatures of %v and %v: %v", keys, records, err)
	}
	if now := time.Now(); !keySignature.ValidityPeriod(now) || !signature.ValidityPeriod(now) {
		t.Fatalf("signatures are not valid now: %v, %v", keySignature, signature)
	}
	var values []string
	for _, record := range records {
		values = append(values, strings.TrimPrefix(record.String(), record.Header().String()))
	}
	return values
}

func splitSignature(answer *dns.Msg) (records []dns.RR, signature *dns.RRSIG) {
	for _, record := range answer.Answer {
		if found, ok := record.(*dns.RRSIG); ok {
			signature = found
		} else {
			records = append(records, record)
		}
	}
	return records, signature
}

func TestRelayDNS(t *testing.T) {
	t.Parallel()
	stateDir := newZoneStateDir(t)
	var published string // the DS record that the operator puts in the parent zone
	for _, run := range []string{"first start", "restart"} {
		t.Run(run, func(t *testing.T) {
			relay := startZoneRelay(t, stateDir)
			for _, tc := range []struct {
				name       string
				recordType uint16
				want       string
			}{
				{dnsZone, dns.TypeNS, "ns." + dnsZone + "."},
				{"ns." + dnsZone, dns.TypeA, "203.0.113.10"},
				{dnsZone, dns.TypeA, "203.0.113.10"},
				{dnsZone, dns.TypeAAAA, "2001:db8::10"},
				{"any-tunnel." + dnsZone, dns.TypeA, "203.0.113.10"},
				{"any-tunnel." + dnsZone, dns.TypeAAAA, "2001:db8::10"},
			} {
				if got := relay.lookup(t, tc.name, tc.recordType); !slices.Equal(got, []string{tc.want}) {
					t.Errorf("%s %s = %q, want %q", tc.name, dns.TypeToString[tc.recordType], got, tc.want)
				}
			}
			if answer := relay.ask(t, "example.test", dns.TypeA); answer.Rcode != dns.RcodeRefused {
				t.Errorf("name outside the zone = %s, want REFUSED", dns.RcodeToString[answer.Rcode])
			}
			ds := relay.server.DomainReport().ENS.DSRecord
			if published != "" && ds != published {
				t.Errorf("DS record changed from %q to %q", published, ds)
			}
			published = ds
			if response, _ := visitPath(t, newVisitor(t, relay.membershipRelay), "https://"+dnsZone+types.PathHealthz); response.StatusCode != http.StatusOK {
				t.Errorf("the relay answers %d under its own name", response.StatusCode)
			}
		})
	}
}

func TestENSNames(t *testing.T) {
	t.Parallel()
	testENSNames(t, func(t *testing.T, config tunnel.Config) []string {
		return []string{
			"expose", "--name", config.Name, "--identity-path", config.IdentityPath, "--relays", config.RelayURLs[0], "--discovery=false",
			"--tls-cert", config.TLSCert, "--tls-key", config.TLSKey, config.TargetAddr,
		}
	})
}

func TestAgentENSNames(t *testing.T) {
	t.Parallel()
	testENSNames(t, func(t *testing.T, config tunnel.Config) []string {
		return []string{"agent", "run", "--foreground", "--config", writeAgentConfig(t, t.TempDir(), config)}
	})
}

func testENSNames(t *testing.T, command func(*testing.T, tunnel.Config) []string) {
	t.Helper()
	owner, err := identity.Generate("web")
	if err != nil {
		t.Fatal(err)
	}
	data, err := identity.Marshal(owner)
	if err != nil {
		t.Fatal(err)
	}
	identityPath := filepath.Join(t.TempDir(), "identity.json")
	if err := os.WriteFile(identityPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	canonical, err := namespace.LocalTLSHostname(owner.Name, owner.Address, dnsZone)
	if err != nil {
		t.Fatal(err)
	}
	certFile, keyFile := writeTenantCertificate(t, canonical)
	portalBin := buildPortalTunnelBinary(t)
	relay := startZoneRelay(t, newZoneStateDir(t))
	names := []string{canonical, "web." + dnsZone}

	// The command stops at the end of this part.
	t.Run("published", func(t *testing.T) {
		relay.runPortal(t, portalBin, command(t, tunnel.Config{
			Name: owner.Name, IdentityPath: identityPath, TargetAddr: "127.0.0.1:1", Discovery: new(false),
			RelayURLs: []string{relay.relayURL}, TLSCert: certFile, TLSKey: keyFile,
		})...)
		relay.waitENS(t, names, owner.Address)
	})
	relay.waitENS(t, names, "")
	operator, err := identity.LoadOrCreateRelayIdentity(filepath.Join(relay.stateDir, types.RelayIdentityFilename), dnsZone)
	if err != nil {
		t.Fatal(err)
	}
	relay.waitENS(t, []string{dnsZone}, operator.Address)
}

// runPortal runs the portal command until the test ends. The command trusts the
// relay's certificate and registers through a proxy, because only the relay
// knows its own address. Its reverse sessions do not use a proxy, so it holds
// its names without serving them.
func (r zoneRelay) runPortal(t *testing.T, portalBin string, args ...string) {
	t.Helper()
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstream, err := net.Dial("tcp", r.sniAddr)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer upstream.Close()
		client, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Errorf("hijack proxy connection: %v", err)
			return
		}
		defer client.Close()
		_, _ = io.WriteString(client, "HTTP/1.1 200 OK\r\n\r\n")
		go func() {
			_, _ = io.Copy(upstream, client)
			_ = upstream.Close()
		}()
		_, _ = io.Copy(client, upstream)
	}))
	t.Cleanup(proxy.Close)
	var output bytes.Buffer
	cmd := exec.Command(portalBin, args...)
	cmd.Env = append(os.Environ(), "HTTPS_PROXY="+proxy.URL, "NO_PROXY=", "SSL_CERT_FILE="+r.certPath)
	cmd.Stdout, cmd.Stderr = &output, &output
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Signal(os.Interrupt)
		kill := time.AfterFunc(15*time.Second, func() { _ = cmd.Process.Kill() })
		defer kill.Stop()
		if err := cmd.Wait(); err != nil {
			t.Errorf("stop portal %s: %v", args[0], err)
		}
		if t.Failed() {
			t.Log(output.String())
		}
	})
}

// waitENS waits until each name has the ENS record of address, or none if
// address is empty. The relay publishes records after it answers the tunnel.
func (r zoneRelay) waitENS(t *testing.T, names []string, address string) {
	t.Helper()
	var want []string
	if address != "" {
		want = []string{`"ENS1 0x238A8F792dFA6033814B18618aD4100654aeef01 ` + address + `"`}
	}
	deadline := time.Now().Add(15 * time.Second)
	for _, name := range names {
		for {
			got := r.lookup(t, name, dns.TypeTXT)
			if slices.Equal(got, want) {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("ENS record of %s = %q, want %q", name, got, want)
			}
			<-time.After(50 * time.Millisecond)
		}
	}
}
