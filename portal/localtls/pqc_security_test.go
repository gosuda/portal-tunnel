package localtls

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gosuda/portal-tunnel/v2/types"
)

func TestAutomaticBundleGeneratesP384AndRotatesLegacyP256OnRenewal(t *testing.T) {
	const hostname = "tenant.test.example"

	// 1. Fresh bundle generates ECDSA P-384.
	freshDir := t.TempDir()
	fresh := &automaticSource{hostname: hostname, relayURL: "https://127.0.0.1:1", headers: func() http.Header { return http.Header{} }, certificateDir: freshDir}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	_, _ = fresh.acquire(ctx)
	bundle, err := fresh.readBundle()
	if err != nil {
		t.Fatalf("readBundle(fresh): %v", err)
	}
	block, _ := pem.Decode([]byte(bundle.KeyPEM))
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatalf("ParsePKCS8PrivateKey(fresh): %v", err)
	}
	ecKey, ok := key.(*ecdsa.PrivateKey)
	if !ok || ecKey.Curve != elliptic.P384() {
		t.Fatalf("fresh automatic tenant key = %T (%v), want ECDSA P-384", key, key)
	}

	// 2. Legacy persisted P-256 certificate entering its renewal window rotates to P-384.
	issuer := newTestIssuer(t)
	relayCert := issuer.issueFor(t, 2, "127.0.0.1")

	var issuedCurve elliptic.Curve
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req types.TenantCertificateRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		csrBlock, _ := pem.Decode([]byte(req.CSRPEM))
		csr, err := x509.ParseCertificateRequest(csrBlock.Bytes)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if ecPub, ok := csr.PublicKey.(*ecdsa.PublicKey); ok {
			issuedCurve = ecPub.Curve
		}
		template := *issuer.issueFor(t, 9, hostname).leaf
		template.IPAddresses = nil
		template.NotBefore = time.Now().Add(-time.Hour)
		template.NotAfter = time.Now().Add(48 * time.Hour)
		der, err := x509.CreateCertificate(rand.Reader, &template, issuer.cert, csr.PublicKey, issuer.key)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		chain := append(
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuer.cert.Raw})...,
		)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(types.APIEnvelope[types.TenantCertificateResponse]{
			OK:   true,
			Data: types.TenantCertificateResponse{CertificatePEM: string(chain)},
		})
	}))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{relayCert.tls}, MinVersion: tls.VersionTLS13}
	server.StartTLS()
	defer server.Close()

	// Seed a legacy P-256 bundle already inside its renewal window (only 5m remaining of 2h lifetime).
	legacyKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	legacyTmpl := *issuer.issueFor(t, 5, hostname).leaf
	legacyTmpl.IPAddresses = nil
	legacyTmpl.NotBefore = time.Now().Add(-2 * time.Hour)
	legacyTmpl.NotAfter = time.Now().Add(5 * time.Minute)
	legacyDER, err := x509.CreateCertificate(rand.Reader, &legacyTmpl, issuer.cert, &legacyKey.PublicKey, issuer.key)
	if err != nil {
		t.Fatal(err)
	}
	legacyKeyDER, err := x509.MarshalPKCS8PrivateKey(legacyKey)
	if err != nil {
		t.Fatal(err)
	}

	rotateDir := t.TempDir()
	src := &automaticSource{
		hostname:       hostname,
		relayURL:       server.URL,
		headers:        func() http.Header { return http.Header{} },
		certificateDir: rotateDir,
	}
	if err := src.saveBundle(certificateBundle{
		Hostname:       hostname,
		KeyPEM:         string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: legacyKeyDER})),
		CertificatePEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: legacyDER})),
	}); err != nil {
		t.Fatal(err)
	}

	pin, err := src.acquire(t.Context())
	if err != nil {
		t.Fatalf("acquire(rotate P-256 -> P-384): %v", err)
	}
	if issuedCurve != elliptic.P384() {
		t.Fatalf("CSR curve on renewal = %v, want P-384", issuedCurve)
	}
	rotatedPub, ok := pin.leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || rotatedPub.Curve != elliptic.P384() {
		t.Fatalf("rotated pin leaf key = %T (%v), want ECDSA P-384", pin.leaf.PublicKey, pin.leaf.PublicKey)
	}

	// Verify LocalTLS TLS 1.3 handshake negotiates hybrid PQC (X25519MLKEM768 & SecP384r1MLKEM1024).
	certFile := filepath.Join(t.TempDir(), "cert.pem")
	keyFile := filepath.Join(t.TempDir(), "key.pem")
	persisted, err := src.readBundle()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certFile, []byte(persisted.CertificatePEM), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, []byte(persisted.KeyPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	client, err := NewClient(t.Context(), ClientConfig{
		RelayURL: server.URL,
		Hostname: hostname,
		CertFile: certFile,
		KeyFile:  keyFile,
	})
	if err != nil {
		t.Fatalf("NewClient(P-384): %v", err)
	}
	defer client.Close()

	for _, tc := range []struct {
		name      string
		curves    []tls.CurveID
		wantCurve tls.CurveID
	}{
		{"DefaultX25519MLKEM768", nil, tls.X25519MLKEM768},
		{"CNSASecP384r1MLKEM1024", []tls.CurveID{tls.SecP384r1MLKEM1024}, tls.SecP384r1MLKEM1024},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cRaw, sRaw := net.Pipe()
			defer cRaw.Close()
			defer sRaw.Close()

			tlsCfg := client.TenantTLSConfig()
			tlsCfg.CurvePreferences = tc.curves
			cli := tls.Client(cRaw, tlsCfg)

			errCh := make(chan error, 1)
			go func() { errCh <- cli.Handshake() }()
			sConn, serr := client.TerminateConn(t.Context(), sRaw, nil)
			if serr != nil {
				_ = cRaw.Close()
				<-errCh
				t.Fatalf("LocalTLS TerminateConn failed: %v", serr)
			}
			if cerr := <-errCh; cerr != nil {
				_ = sConn.Close()
				t.Fatalf("LocalTLS client handshake failed: %v", cerr)
			}
			got := cli.ConnectionState().CurveID
			_ = cRaw.Close()
			_ = sConn.Close()
			if got != tc.wantCurve {
				t.Fatalf("LocalTLS negotiated CurveID = %v, want %v", got, tc.wantCurve)
			}
		})
	}
}

func TestAutomaticBundleFallsBackToP256AgainstLegacyRelay(t *testing.T) {
	const hostname = "tenant.test.example"
	issuer := newTestIssuer(t)
	relayCert := issuer.issueFor(t, 2, "127.0.0.1")

	var seenCurves []elliptic.Curve
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req types.TenantCertificateRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		csrBlock, _ := pem.Decode([]byte(req.CSRPEM))
		csr, err := x509.ParseCertificateRequest(csrBlock.Bytes)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		ecPub, ok := csr.PublicKey.(*ecdsa.PublicKey)
		if !ok {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		seenCurves = append(seenCurves, ecPub.Curve)
		// Simulate an origin/main relay that only accepts ECDSA P-256 CSRs.
		if ecPub.Curve != elliptic.P256() {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(types.APIEnvelope[any]{
				OK:    false,
				Error: &types.APIError{Code: types.APIErrorCodeInvalidRequest, Message: "unsupported tenant certificate public key"},
			})
			return
		}
		template := *issuer.issueFor(t, 12, hostname).leaf
		template.IPAddresses = nil
		template.NotBefore = time.Now().Add(-time.Hour)
		template.NotAfter = time.Now().Add(48 * time.Hour)
		der, err := x509.CreateCertificate(rand.Reader, &template, issuer.cert, csr.PublicKey, issuer.key)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		chain := append(
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuer.cert.Raw})...,
		)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(types.APIEnvelope[types.TenantCertificateResponse]{
			OK:   true,
			Data: types.TenantCertificateResponse{CertificatePEM: string(chain)},
		})
	}))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{relayCert.tls}, MinVersion: tls.VersionTLS13}
	server.StartTLS()
	defer server.Close()

	src := &automaticSource{
		hostname:       hostname,
		relayURL:       server.URL,
		headers:        func() http.Header { return http.Header{} },
		certificateDir: t.TempDir(),
	}
	pin, err := src.acquire(t.Context())
	if err != nil {
		t.Fatalf("acquire(legacy P-256 relay fallback): %v", err)
	}
	if len(seenCurves) != 2 || seenCurves[0] != elliptic.P384() || seenCurves[1] != elliptic.P256() {
		t.Fatalf("CSR curve attempts = %v, want [P-384 P-256]", seenCurves)
	}
	leafPub, ok := pin.leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || leafPub.Curve != elliptic.P256() {
		t.Fatalf("fallback pin leaf key = %T (%v), want ECDSA P-256", pin.leaf.PublicKey, pin.leaf.PublicKey)
	}
}
