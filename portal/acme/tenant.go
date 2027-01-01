package acme

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/go-acme/lego/v4/certificate"
	"golang.org/x/net/publicsuffix"

	"github.com/gosuda/portal-tunnel/v2/utils"
)

var (
	ErrTenantIssuanceDisabled   = errors.New("public tenant issuance requires an existing relay ACME account")
	ErrTenantOrderLimited       = errors.New("tenant certificate order budget exhausted")
	errTenantCSRInvalid         = errors.New("invalid tenant certificate request")
	errTenantCSRNames           = errors.New("tenant certificate request contains an unauthorized name")
	errTenantCSRKey             = errors.New("unsupported tenant certificate public key")
	ErrTenantIssuerBusy         = errors.New("certificate issuance is already in progress")
	errTenantCertificateMissing = errors.New("issuer returned no tenant certificate")
)

// ParseTenantCSR accepts an ECDSA P-384 (preferred), transitional ECDSA P-256,
// or RSA >= 3072-bit key and one exact authorized canonical DNS name, not
// wildcard, IP, email or URI identities. The common name cannot add an order
// identifier.
func ParseTenantCSR(encoded string, allowed []string) (*x509.CertificateRequest, error) {
	block, rest := pem.Decode([]byte(encoded))
	if block == nil || block.Type != "CERTIFICATE REQUEST" || len(strings.TrimSpace(string(rest))) != 0 {
		return nil, errTenantCSRInvalid
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errTenantCSRInvalid, err)
	}
	if !supportedTenantCSRPublicKey(csr.PublicKey) {
		return nil, errTenantCSRKey
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("%w: %w", errTenantCSRInvalid, err)
	}
	if len(csr.DNSNames) != 1 || len(csr.IPAddresses) != 0 || len(csr.EmailAddresses) != 0 || len(csr.URIs) != 0 {
		return nil, errTenantCSRNames
	}
	for _, name := range csr.DNSNames {
		if name == "" || strings.Contains(name, "*") || name != utils.NormalizeHostname(name) || !slices.Contains(allowed, name) {
			return nil, errTenantCSRNames
		}
	}
	if csr.Subject.CommonName != "" && !slices.Contains(csr.DNSNames, csr.Subject.CommonName) {
		return nil, errTenantCSRNames
	}

	seenSAN := false
	for _, extension := range csr.Extensions {
		if seenSAN || !extension.Id.Equal([]int{2, 5, 29, 17}) {
			return nil, errTenantCSRInvalid
		}
		seenSAN = true
		var names []asn1.RawValue
		rest, err := asn1.Unmarshal(extension.Value, &names)
		if err != nil || len(rest) != 0 {
			return nil, errTenantCSRInvalid
		}
		if len(names) != len(csr.DNSNames) {
			return nil, errTenantCSRInvalid
		}
		for _, name := range names {
			if name.Class != asn1.ClassContextSpecific || name.Tag != 2 || name.IsCompound {
				return nil, errTenantCSRNames
			}
			rawName := string(name.Bytes)
			if !slices.Contains(allowed, rawName) || !slices.Contains(csr.DNSNames, rawName) {
				return nil, errTenantCSRNames
			}
		}
	}
	return csr, nil
}

func supportedTenantCSRPublicKey(pub any) bool {
	switch key := pub.(type) {
	case *ecdsa.PublicKey:
		return key != nil && (key.Curve == elliptic.P384() || key.Curve == elliptic.P256())
	case *rsa.PublicKey:
		if key == nil || key.N == nil {
			return false
		}
		bits := key.N.BitLen()
		return bits >= 3072 && bits <= 4096
	default:
		return false
	}
}

// TenantIssuanceConfigured reports whether the relay can offer issuance
// without acquiring the issuance lock or opening the journal.
func (m *Manager) TenantIssuanceConfigured() bool {
	if m == nil {
		return false
	}
	if utils.IsLocalRelayHost(m.cfg.BaseDomain) {
		return true
	}
	info, err := os.Stat(filepath.Join(m.cfg.KeyDir, accountKeyFileName))
	return err == nil && info.Mode().IsRegular() && m.cfg.tenantIssuanceStateAvailable()
}

// ObtainTenantCertificate completes a lease-authorized CSR using the relay's
// existing ACME account and DNS provider. The caller must first authenticate
// lease ownership and validate this CSR with ParseTenantCSR. Only public material
// is returned.
func (m *Manager) ObtainTenantCertificate(ctx context.Context, csr *x509.CertificateRequest) ([]byte, error) {
	if m == nil {
		return nil, errACMEManagerIsNil
	}

	if csr != nil && len(csr.DNSNames) == 1 && !utils.IsLocalRelayHost(m.cfg.BaseDomain) {
		if err := m.waitLeaseDNS(ctx, csr.DNSNames[0]); err != nil {
			return nil, err
		}
	}
	if !m.issuanceMu.TryLock() {
		return nil, ErrTenantIssuerBusy
	}
	defer m.issuanceMu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if utils.IsLocalRelayHost(m.cfg.BaseDomain) {
		material := m.TLSMaterial()
		if material == nil {
			return nil, errRelayCertificateIsNotLoaded
		}
		ca := material.Certificate.Leaf
		if ca == nil {
			var err error
			ca, err = x509.ParseCertificate(material.Certificate.Certificate[0])
			if err != nil {
				return nil, err
			}
		}
		serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
		if err != nil {
			return nil, err
		}
		notAfter := time.Now().Add(24 * time.Hour)
		if ca.NotAfter.Before(notAfter) {
			notAfter = ca.NotAfter
		}
		leaf := &x509.Certificate{
			SerialNumber: serial, DNSNames: slices.Clone(csr.DNSNames),
			NotBefore: time.Now().Add(-time.Minute), NotAfter: notAfter,
			KeyUsage:              x509.KeyUsageDigitalSignature,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			BasicConstraintsValid: true,
		}
		der, err := x509.CreateCertificate(rand.Reader, leaf, ca, csr.PublicKey, material.Certificate.PrivateKey)
		if err != nil {
			return nil, err
		}
		return append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), material.CertPEM...), nil
	}

	user, registrationFile, err := m.newClientLoadUser(defaultACMEEmailPrefix+m.cfg.BaseDomain, false)
	if err != nil {
		return nil, err
	}
	reservation, err := m.reserveTenantOrder(csr.DNSNames[0], time.Now())
	if err != nil {
		return nil, err
	}
	defer reservation.lock.Close()
	client, err := m.newClientWithLoadedUser(ctx, user, registrationFile)
	if err != nil {
		return nil, err
	}
	obtained, err := client.Certificate.ObtainForCSR(certificate.ObtainForCSRRequest{CSR: csr, Bundle: true})
	if err != nil {
		return nil, fmt.Errorf("obtain tenant certificate: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if obtained == nil || len(obtained.Certificate) == 0 {
		return nil, errTenantCertificateMissing
	}
	if err := reservation.reconcile(obtained.Certificate, csr); err != nil {
		return nil, err
	}
	return obtained.Certificate, nil
}

const (
	tenantBudgetWindow            = 7 * 24 * time.Hour
	tenantJournalFile             = "tenant-orders.jsonl"
	tenantJournalClockSkew        = 5 * time.Minute
	tenantJournalCompactThreshold = 1 << 20
	tenantJournalMaxBytes         = 16 << 20
)

var (
	errTenantStateRequired     = errors.New("public tenant issuance requires a shared tenant issuance state directory")
	errTenantJournalCapacity   = errors.New("tenant order journal capacity exceeded")
	errTenantJournalIncomplete = errors.New("incomplete tenant order journal")
	errTenantJournalEntry      = errors.New("invalid tenant order journal entry")
	errTenantJournalResult     = errors.New("invalid tenant order journal result")
	errTenantJournalDuplicate  = errors.New("duplicate tenant order reservation")
	errTenantIssuedMismatch    = errors.New("issuer returned a mismatched tenant certificate")
)

// Reservations are never refunded, including failed, canceled and ambiguous
// orders. Results only establish eligibility for the separate renewal budget.
// All relays sharing a CA quota must use the same durable state directory.
type tenantOrderEntry struct {
	ID        string    `json:"id"`
	CA        string    `json:"ca"`
	Domain    string    `json:"domain"`
	Host      string    `json:"host"`
	At        time.Time `json:"at"`
	Renewal   bool      `json:"renewal,omitempty"`
	NotBefore time.Time `json:"not_before,omitempty"`
	NotAfter  time.Time `json:"not_after,omitempty"`
}

type tenantOrderReservation struct {
	lock  *os.File
	path  string
	entry tenantOrderEntry
}

func (cfg Config) tenantJournalPath() (string, error) {
	if cfg.TenantIssuanceStateDir == "" {
		return "", errTenantStateRequired
	}
	// A cleaned relative path can start with whitespace that atomic writes trim.
	return filepath.Abs(filepath.Join(cfg.TenantIssuanceStateDir, tenantJournalFile))
}

func (cfg Config) tenantIssuanceStateAvailable() bool {
	path, err := cfg.tenantJournalPath()
	if err != nil {
		return false
	}
	dirInfo, err := os.Stat(filepath.Dir(path))
	if err != nil || !dirInfo.IsDir() {
		return false
	}
	for _, candidate := range []string{path, path + ".lock"} {
		info, err := os.Stat(candidate)
		if err == nil && !info.Mode().IsRegular() {
			return false
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return false
		}
	}
	return true
}

// ValidateTenantIssuanceState checks local directory, lock-file, and journal
// usability at startup without holding the journal open while another replica replaces it.
func (cfg Config) ValidateTenantIssuanceState() error {
	if utils.IsLocalRelayHost(cfg.BaseDomain) {
		return nil
	}
	path, err := cfg.tenantJournalPath()
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	dirInfo, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("stat tenant issuance state: %w", err)
	}
	if !dirInfo.IsDir() {
		return fmt.Errorf("tenant issuance state %q is not a directory", dir)
	}
	probe, err := os.CreateTemp(dir, ".probe-*")
	if err != nil {
		return fmt.Errorf("write tenant issuance state: %w", err)
	}
	probeName := probe.Name()
	if err := errors.Join(probe.Close(), os.Remove(probeName)); err != nil {
		return fmt.Errorf("clean tenant issuance state probe: %w", err)
	}
	lockPath := path + ".lock"
	lockFile, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return fmt.Errorf("open tenant issuance lock: %w", err)
	}
	if err := lockFile.Close(); err != nil {
		return fmt.Errorf("close tenant issuance lock: %w", err)
	}
	if info, err := os.Stat(path); err == nil && !info.Mode().IsRegular() {
		return fmt.Errorf("tenant issuance journal %q is not a regular file", path)
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat tenant issuance state: %w", err)
	}
	lock, err := utils.TryLockFile(lockPath)
	if errors.Is(err, utils.ErrFileLocked) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("lock tenant issuance state: %w", err)
	}
	defer lock.Close()
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return fmt.Errorf("open tenant issuance state: %w", err)
	}
	return file.Close()
}

func (m *Manager) reserveTenantOrder(host string, now time.Time) (*tenantOrderReservation, error) {
	path, err := m.cfg.tenantJournalPath()
	if err != nil {
		return nil, err
	}
	domain, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return nil, err
	}

	// Compaction replaces the journal. Hold a stable lock through reconciliation.
	lock, err := utils.TryLockFile(path + ".lock")
	if err != nil {
		if errors.Is(err, utils.ErrFileLocked) {
			return nil, ErrTenantIssuerBusy
		}
		return nil, err
	}
	reservation := &tenantOrderReservation{
		lock: lock, path: path,
		entry: tenantOrderEntry{CA: m.cfg.CADirURL, Domain: domain, Host: host, At: now},
	}
	err = reservation.admit()
	// Persist creation or replacement before authorizing an order. Windows
	// has no directory Sync; the shared volume must provide durable renames.
	if err == nil && runtime.GOOS != "windows" {
		var dir *os.File
		dir, err = os.Open(filepath.Dir(path))
		if err == nil {
			err = errors.Join(dir.Sync(), dir.Close())
		}
	}
	if err != nil {
		_ = lock.Close()
		return nil, err
	}
	return reservation, nil
}

func (r *tenantOrderReservation) admit() error {
	file, err := os.OpenFile(r.path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	data, err := io.ReadAll(io.LimitReader(file, tenantJournalMaxBytes+1))
	// Windows cannot replace a journal that we still have open.
	if err := errors.Join(err, file.Close()); err != nil {
		return err
	}
	if len(data) > tenantJournalMaxBytes {
		return errTenantJournalCapacity
	}
	if len(data) > 0 && data[len(data)-1] != '\n' {
		return errTenantJournalIncomplete
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	compact := len(data) >= tenantJournalCompactThreshold
	var ordered []*tenantOrderEntry
	reservations := make(map[string]*tenantOrderEntry)
	latestByHost := make(map[[2]string]*tenantOrderEntry)
	var newOrders, renewals, caOrders, hostOrders int
	for {
		var entry tenantOrderEntry
		if err := decoder.Decode(&entry); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return fmt.Errorf("read tenant order journal: %w", err)
		}
		missingIdentity := entry.ID == "" || entry.CA == "" || entry.Domain == "" || entry.Host == ""
		invalidTime := entry.At.IsZero() || entry.At.After(r.entry.At.Add(tenantJournalClockSkew))
		if missingIdentity || invalidTime {
			return errTenantJournalEntry
		}
		if !entry.NotAfter.IsZero() {
			original := reservations[entry.ID]
			if original == nil || !original.NotAfter.IsZero() {
				return errTenantJournalResult
			}
			sameOrder := original.CA == entry.CA && original.Domain == entry.Domain && original.Host == entry.Host
			sameReservation := original.At.Equal(entry.At) && original.Renewal == entry.Renewal
			validCertificate := entry.NotAfter.After(entry.NotBefore) && !entry.NotBefore.IsZero() && entry.NotAfter.After(entry.At)
			if !sameOrder || !sameReservation || !validCertificate {
				return errTenantJournalResult
			}
			original.NotBefore, original.NotAfter = entry.NotBefore, entry.NotAfter
			key := [2]string{entry.CA, entry.Host}
			if prev := latestByHost[key]; prev == nil || entry.At.After(prev.At) {
				latestByHost[key] = original
			}
			continue
		}
		if _, exists := reservations[entry.ID]; exists {
			return errTenantJournalDuplicate
		}
		reservations[entry.ID] = &entry
		if compact {
			ordered = append(ordered, &entry)
		}
		if entry.CA != r.entry.CA || r.entry.At.Sub(entry.At) >= tenantBudgetWindow {
			continue
		}
		caOrders++
		if entry.Domain != r.entry.Domain {
			continue
		}
		if entry.Renewal {
			renewals++
		} else {
			newOrders++
		}
		if entry.Host == r.entry.Host {
			hostOrders++
			if r.entry.At.Sub(entry.At) < time.Hour {
				return ErrTenantOrderLimited
			}
		}
	}

	if latest := latestByHost[[2]string{r.entry.CA, r.entry.Host}]; latest != nil {
		renewFrom := latest.NotBefore.Add(latest.NotAfter.Sub(latest.NotBefore) * 2 / 3)
		r.entry.Renewal = !r.entry.At.Before(renewFrom) && r.entry.At.Before(latest.NotAfter)
	}
	categoryFull := !r.entry.Renewal && newOrders >= 20 || r.entry.Renewal && renewals >= 10
	if hostOrders >= 3 || caOrders >= 40 || categoryFull {
		return ErrTenantOrderLimited
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return err
	}
	r.entry.ID = hex.EncodeToString(id[:])
	if !compact {
		return r.append(r.entry)
	}

	// Keep charges a slower replica can still count, plus the latest live
	// certificate per CA and hostname. Reuse the decoded journal's storage.
	earliest := r.entry.At.Add(-tenantJournalClockSkew)
	buf := bytes.NewBuffer(data[:0])
	enc := json.NewEncoder(buf)
	for _, order := range ordered {
		if earliest.Sub(order.At) >= tenantBudgetWindow {
			key := [2]string{order.CA, order.Host}
			if !order.NotAfter.After(earliest) || latestByHost[key] != order {
				continue
			}
		}
		if !order.NotAfter.IsZero() {
			reservation := *order
			reservation.NotBefore, reservation.NotAfter = time.Time{}, time.Time{}
			if err := enc.Encode(reservation); err != nil {
				return err
			}
		}
		if err := enc.Encode(order); err != nil {
			return err
		}
	}
	if err := enc.Encode(r.entry); err != nil {
		return err
	}
	if buf.Len() > tenantJournalMaxBytes {
		return errTenantJournalCapacity
	}
	info, err := os.Stat(r.path)
	if err != nil {
		return err
	}
	return utils.WriteFileAtomic(r.path, buf.Bytes(), info.Mode().Perm())
}

func (r *tenantOrderReservation) append(entry tenantOrderEntry) error {
	file, err := os.OpenFile(r.path, os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return err
	}
	if err = json.NewEncoder(file).Encode(entry); err == nil {
		err = file.Sync()
	}
	return errors.Join(err, file.Close())
}

func (r *tenantOrderReservation) reconcile(chain []byte, csr *x509.CertificateRequest) error {
	block, _ := pem.Decode(chain)
	if block == nil || block.Type != "CERTIFICATE" {
		return errTenantCertificateMissing
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return err
	}
	if leaf.IsCA || len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != r.entry.Host || !bytes.Equal(leaf.RawSubjectPublicKeyInfo, csr.RawSubjectPublicKeyInfo) || !leaf.NotAfter.After(r.entry.At) {
		return errTenantIssuedMismatch
	}
	entry := r.entry
	entry.NotBefore, entry.NotAfter = leaf.NotBefore, leaf.NotAfter
	return r.append(entry)
}
