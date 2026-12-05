package keyless

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func issueLeafForSigner(t *testing.T, issuer *testIssuer, priv crypto.Signer, host string) ([]byte, tls.Certificate) {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer.cert, priv.Public(), issuer.key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	return der, tls.Certificate{
		Certificate: [][]byte{der, issuer.cert.Raw},
		PrivateKey:  priv,
	}
}

func TestKeylessTLSNegotiatesPQCHybridWithP384AndRSA4096(t *testing.T) {
	issuer := newTestIssuer(t)
	p384Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsa4096Key, err := rsa.GenerateKey(rand.Reader, 4096)
	if err != nil {
		t.Fatal(err)
	}

	for _, keyCase := range []struct {
		name string
		priv crypto.Signer
	}{
		{"P-384", p384Key},
		{"RSA-4096", rsa4096Key},
	} {
		t.Run(keyCase.name, func(t *testing.T) {
			leafDER, relayTLSCert := issueLeafForSigner(t, issuer, keyCase.priv, tenantHostname)
			bindings := NewBindingRegistry(time.Minute)
			signer, err := NewSigner(bindings, func(reqLeafDER []byte) crypto.Signer {
				if string(reqLeafDER) == string(leafDER) {
					return keyCase.priv
				}
				return nil
			})
			if err != nil {
				t.Fatalf("NewSigner: %v", err)
			}
			signServer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				signer.ServeHTTP(w, r, "lease-pqc")
			}))
			signServer.TLS = &tls.Config{
				Certificates: []tls.Certificate{relayTLSCert},
				MinVersion:   tls.VersionTLS13,
			}
			signServer.StartTLS()
			defer signServer.Close()

			client, err := NewClient(t.Context(), ClientConfig{
				RelayURL:    signServer.URL,
				Hostname:    tenantHostname,
				AccessToken: "tok",
			})
			if err != nil {
				t.Fatalf("NewClient: %v", err)
			}
			defer client.Close()

			for _, curveCase := range []struct {
				name      string
				curves    []tls.CurveID
				wantCurve tls.CurveID
			}{
				{"DefaultX25519MLKEM768", nil, tls.X25519MLKEM768},
				{"CNSASecP384r1MLKEM1024", []tls.CurveID{tls.SecP384r1MLKEM1024}, tls.SecP384r1MLKEM1024},
			} {
				t.Run(curveCase.name, func(t *testing.T) {
					binding := bindings.Issue("lease-pqc", nil)
					relayEnd, tenantEnd := net.Pipe()
					defer relayEnd.Close()
					defer tenantEnd.Close()

					cli := tls.Client(bindings.FixHelloOnWrite(relayEnd, binding), &tls.Config{
						ServerName:       tenantHostname,
						RootCAs:          issuer.pool,
						MinVersion:       tls.VersionTLS13,
						CurvePreferences: curveCase.curves,
					})
					errCh := make(chan error, 1)
					go func() { errCh <- cli.HandshakeContext(t.Context()) }()
					terminated, serr := client.TerminateConn(t.Context(), tenantEnd, binding[:])
					if serr != nil {
						_ = relayEnd.Close()
						<-errCh
						t.Fatalf("Keyless TLS TerminateConn (%s / %s) failed: %v", keyCase.name, curveCase.name, serr)
					}
					if cerr := <-errCh; cerr != nil {
						_ = terminated.Close()
						t.Fatalf("Keyless TLS client handshake (%s / %s) failed: %v", keyCase.name, curveCase.name, cerr)
					}
					got := cli.ConnectionState().CurveID
					_ = relayEnd.Close()
					_ = terminated.Close()
					if got != curveCase.wantCurve {
						t.Fatalf("Keyless TLS negotiated CurveID = %v, want %v", got, curveCase.wantCurve)
					}
				})
			}
		})
	}
}
