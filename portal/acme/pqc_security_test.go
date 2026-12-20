package acme

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestEmergencySecurityResponseKeyDefaultsAndCompatibility(t *testing.T) {
	t.Parallel()

	// 1. New ACME account keys use ECDSA P-384.
	accountKeyPath := filepath.Join(t.TempDir(), accountKeyFileName)
	key, err := loadOrCreateAccountKey(accountKeyPath)
	if err != nil {
		t.Fatalf("loadOrCreateAccountKey(new): %v", err)
	}
	ecKey, ok := key.(*ecdsa.PrivateKey)
	if !ok || ecKey.Curve != elliptic.P384() {
		t.Fatalf("new ACME account key = %T (%v), want ECDSA P-384", key, key)
	}

	// 2. Existing persisted legacy P-256 ACME account keys still load cleanly.
	legacyDir := t.TempDir()
	legacyKeyPath := filepath.Join(legacyDir, accountKeyFileName)
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p256DER, err := x509.MarshalPKCS8PrivateKey(p256Key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(legacyKeyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: p256DER}), 0o600); err != nil {
		t.Fatal(err)
	}
	loadedLegacy, err := loadOrCreateAccountKey(legacyKeyPath)
	if err != nil {
		t.Fatalf("loadOrCreateAccountKey(legacy P-256): %v", err)
	}
	loadedEC, ok := loadedLegacy.(*ecdsa.PrivateKey)
	if !ok || loadedEC.Curve != elliptic.P256() {
		t.Fatalf("loaded legacy account key = %T, want ECDSA P-256", loadedLegacy)
	}

	// 3. Local development certificate uses ECDSA P-384.
	localDir := t.TempDir()
	if err := ensureLocalDevelopmentCertificate(localDir, "localhost"); err != nil {
		t.Fatalf("ensureLocalDevelopmentCertificate: %v", err)
	}
	localCert, err := loadCertificate(filepath.Join(localDir, fullChainFileName))
	if err != nil {
		t.Fatalf("loadCertificate(local dev): %v", err)
	}
	localPub, ok := localCert.PublicKey.(*ecdsa.PublicKey)
	if !ok || localPub.Curve != elliptic.P384() {
		t.Fatalf("local dev cert public key = %T (%v), want ECDSA P-384", localCert.PublicKey, localCert.PublicKey)
	}
}

func TestEvaluateRenewalTriggersUpgradeForLegacyKeyStrength(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC)
	domains := []string{"relay.example.com", "*.relay.example.com"}

	rsa2048, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsa4096, err := rsa.GenerateKey(rand.Reader, 4096)
	if err != nil {
		t.Fatal(err)
	}
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name      string
		pub       any
		wantRenew bool
	}{
		{"RSA-2048 triggers upgrade", &rsa2048.PublicKey, true},
		{"ECDSA P-256 triggers upgrade", &p256.PublicKey, true},
		{"RSA-4096 stays fresh", &rsa4096.PublicKey, false},
		{"ECDSA P-384 stays fresh", &p384.PublicKey, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cert := newEvaluateRenewalCert(now, domains, 60*24*time.Hour, 90*24*time.Hour)
			cert.PublicKey = tc.pub
			renew, replacesID, _ := evaluateRenewal(cert, domains, nil, now)
			if renew != tc.wantRenew {
				t.Fatalf("evaluateRenewal(%s) renew = %v, want %v", tc.name, renew, tc.wantRenew)
			}
			if replacesID != "" {
				t.Fatalf("evaluateRenewal(%s, ari=nil) replacesCertID = %q, want empty", tc.name, replacesID)
			}
		})
	}
}

func TestSupportedTenantCSRPublicKeyBounds(t *testing.T) {
	t.Parallel()

	rsa3072Mod := new(big.Int).Lsh(big.NewInt(1), 3071)
	rsa4096Mod := new(big.Int).Lsh(big.NewInt(1), 4095)
	rsa5120Mod := new(big.Int).Lsh(big.NewInt(1), 5119)
	rsa2048Mod := new(big.Int).Lsh(big.NewInt(1), 2047)

	if !supportedTenantCSRPublicKey(&rsa.PublicKey{N: rsa3072Mod, E: 65537}) {
		t.Fatal("RSA-3072 rejected")
	}
	if !supportedTenantCSRPublicKey(&rsa.PublicKey{N: rsa4096Mod, E: 65537}) {
		t.Fatal("RSA-4096 rejected")
	}
	if supportedTenantCSRPublicKey(&rsa.PublicKey{N: rsa2048Mod, E: 65537}) {
		t.Fatal("RSA-2048 unexpectedly accepted")
	}
	if supportedTenantCSRPublicKey(&rsa.PublicKey{N: rsa5120Mod, E: 65537}) {
		t.Fatal("RSA-5120 unexpectedly accepted (exceeds 4096-bit upper bound)")
	}
}
