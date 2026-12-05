package localtls

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/gosuda/portal-tunnel/v2/types"
	"github.com/gosuda/portal-tunnel/v2/utils"
)

var (
	errAutomaticCertificateDirectoryRequired = errors.New("local TLS needs automatic certificate storage or certificate files")
	errAutomaticAndManualCertificateConflict = errors.New("automatic certificate storage cannot be combined with certificate files")
	errAutomaticBundleInvalid                = errors.New("invalid automatic tenant certificate bundle")
	errAutomaticCertificateMissing           = errors.New("automatic tenant certificate is not available yet")
	errAutomaticCertificateBusy              = errors.New("another process is issuing this tenant certificate")
)

// automaticSource owns persisted keys, issuance requests, and the renewal worker.
// Cancellation interrupts the local HTTP request; the relay owns order cleanup.
type automaticSource struct {
	relayURL       string
	hostname       string
	headers        func() http.Header
	certificateDir string
	cancel         context.CancelFunc
	done           chan struct{}
}

type certificateRetryError struct {
	error
	delay time.Duration
}

func lockCertificate(path string) (*os.File, error) {
	file, err := utils.TryLockFile(path)
	if errors.Is(err, utils.ErrFileLocked) {
		return nil, errAutomaticCertificateBusy
	}
	return file, err
}

func (e *certificateRetryError) Unwrap() error { return e.error }

// The private key is persisted before contacting the CA, and the completed pair
// replaces the same bundle atomically. Lease credentials never enter this file.
type certificateBundle struct {
	Hostname       string `json:"hostname"`
	KeyPEM         string `json:"key_pem"`
	CertificatePEM string `json:"certificate_pem,omitempty"`
}

func (c *automaticSource) bundlePath() string {
	hash := sha256.Sum256([]byte(c.hostname))
	return filepath.Join(c.certificateDir, hex.EncodeToString(hash[:])+".json")
}

func (c *automaticSource) readBundle() (certificateBundle, error) {
	path := c.bundlePath()
	if err := utils.EnsurePrivateFile(path); err != nil {
		return certificateBundle{}, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return certificateBundle{}, err
	}
	var bundle certificateBundle
	if err := json.Unmarshal(data, &bundle); err != nil {
		return bundle, fmt.Errorf("%w: %w", errAutomaticBundleInvalid, err)
	}
	if bundle.Hostname != c.hostname || bundle.KeyPEM == "" {
		return bundle, errAutomaticBundleInvalid
	}
	block, _ := pem.Decode([]byte(bundle.KeyPEM))
	if block == nil {
		return bundle, errAutomaticBundleInvalid
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return bundle, fmt.Errorf("%w: %w", errAutomaticBundleInvalid, err)
	}
	if signer, ok := key.(*ecdsa.PrivateKey); !ok || (signer.Curve != elliptic.P384() && signer.Curve != elliptic.P256()) {
		return bundle, errAutomaticBundleInvalid
	}
	return bundle, nil
}

func (c *automaticSource) saveBundle(bundle certificateBundle) error {
	data, err := json.Marshal(bundle)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(c.certificateDir, ".tenant-*")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name)
	defer f.Close()
	if err := utils.EnsurePrivateFile(name); err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(name, c.bundlePath())
}

// initial loads durable local material; missing material waits for issuance.
func (a *automaticSource) initial(ctx context.Context) (*pinnedChain, error) {
	if err := utils.EnsurePrivateDir(a.certificateDir); err != nil {
		return nil, err
	}
	bundle, err := a.readBundle()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if bundle.CertificatePEM != "" {
		pin, err := newLocalPin([]byte(bundle.CertificatePEM), []byte(bundle.KeyPEM), a.hostname)
		if err == nil {
			return pin, nil
		}
		var invalid x509.CertificateInvalidError
		if !errors.As(err, &invalid) || invalid.Reason != x509.Expired {
			return nil, err
		}
		// Expired persisted local material must renew, never restore relay signing.
		return nil, nil
	}
	return nil, nil
}

func (a *automaticSource) start(c *Client) {
	workerCtx, cancel := context.WithCancel(context.Background())
	a.cancel, a.done = cancel, make(chan struct{})
	go a.maintainCertificate(workerCtx, c)
}
func (a *automaticSource) maintainCertificate(ctx context.Context, c *Client) {
	defer close(a.done)
	delay := time.Duration(0)
	backoff := time.Minute
	for {
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		issueCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		// Only this worker issues. Lease checks must not lend their shorter
		// deadline to CA/DNS work or bypass the worker's retry backoff.
		_, err := a.acquire(issueCtx)
		if err == nil {
			_, err = c.refreshChain(issueCtx, nil)
		}
		cancel()
		if ctx.Err() != nil {
			return
		}
		c.setIssuanceError(err)
		if err != nil {
			log.Warn().Err(err).Str("hostname", c.hostname).Msg("tenant certificate issuance or renewal failed; retaining current TLS material")
			delay = backoff
			var retry *certificateRetryError
			if errors.As(err, &retry) {
				delay = max(delay, retry.delay)
			}
			backoff = min(2*backoff, time.Hour)
		} else {
			delay, backoff = time.Hour, time.Minute
			if pin := c.pinned(); pin != nil {
				untilRenewal := time.Until(pin.leaf.NotAfter) - pin.leaf.NotAfter.Sub(pin.leaf.NotBefore)/3
				delay = min(delay, max(time.Second, untilRenewal))
			}
		}
	}
}

// acquire serializes issuance across processes, reuses the persisted key,
// and never returns relay-backed material. Failure cannot downgrade a live pin.
func (c *automaticSource) acquire(ctx context.Context) (*pinnedChain, error) {
	lock, err := lockCertificate(c.bundlePath() + ".lock")
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	bundle, err := c.readBundle()
	if errors.Is(err, os.ErrNotExist) {
		key, genErr := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if genErr != nil {
			return nil, genErr
		}
		der, marshalErr := x509.MarshalPKCS8PrivateKey(key)
		if marshalErr != nil {
			return nil, marshalErr
		}
		bundle = certificateBundle{Hostname: c.hostname, KeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))}
		if err := c.saveBundle(bundle); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	if bundle.CertificatePEM != "" {
		pin, err := newLocalPin([]byte(bundle.CertificatePEM), []byte(bundle.KeyPEM), c.hostname)
		if err == nil {
			renewBefore := pin.leaf.NotAfter.Sub(pin.leaf.NotBefore) / 3
			if time.Until(pin.leaf.NotAfter) > renewBefore {
				return pin, nil
			}
		}
	}
	block, _ := pem.Decode([]byte(bundle.KeyPEM))
	origKey, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	// Prefer ECDSA P-384 for new issuances and renewals of legacy P-256 bundles.
	// The rotated key is persisted only alongside the verified certificate so a
	// failed issuance never corrupts or downgrades a live pin on disk.
	activeKey := origKey
	activeKeyPEM := bundle.KeyPEM
	if existingEC, ok := origKey.(*ecdsa.PrivateKey); ok && existingEC.Curve == elliptic.P256() {
		upgradedKey, genErr := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if genErr != nil {
			return nil, genErr
		}
		der, marshalErr := x509.MarshalPKCS8PrivateKey(upgradedKey)
		if marshalErr != nil {
			return nil, marshalErr
		}
		activeKey = upgradedKey
		activeKeyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	}

	endpoint, err := url.Parse(c.relayURL)
	if err != nil {
		return nil, err
	}
	tlsConfig, httpClient, transport, err := utils.NewHTTPTLSClient(ctx, endpoint, 2*time.Minute)
	if err != nil {
		return nil, err
	}
	defer transport.CloseIdleConnections()
	// Never forward the lease credential across a redirect.
	httpClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	endpoint.Path, endpoint.RawPath, endpoint.RawQuery = types.PathV1TenantCertificate, "", ""

	chain, err := c.requestTenantCertificate(ctx, httpClient, endpoint.String(), activeKey)
	if err != nil && isRelayLegacyP256OnlyError(err) {
		if activeEC, ok := activeKey.(*ecdsa.PrivateKey); ok && activeEC.Curve == elliptic.P384() {
			fallbackKey, fallbackKeyPEM, fbErr := legacyP256FallbackKey(origKey, bundle.KeyPEM)
			if fbErr != nil {
				return nil, fbErr
			}
			activeKey = fallbackKey
			activeKeyPEM = fallbackKeyPEM
			chain, err = c.requestTenantCertificate(ctx, httpClient, endpoint.String(), activeKey)
		}
	}
	if err != nil {
		return nil, err
	}
	pair, err := tls.X509KeyPair(chain, []byte(activeKeyPEM))
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, err
	}
	intermediates := x509.NewCertPool()
	for _, der := range pair.Certificate[1:] {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, err
		}
		intermediates.AddCert(cert)
	}
	// Production uses system trust. Local development uses only the existing
	// local relay CA; the returned bundle cannot introduce another trust root.
	if _, err := leaf.Verify(x509.VerifyOptions{DNSName: c.hostname, Roots: tlsConfig.RootCAs, Intermediates: intermediates}); err != nil {
		return nil, fmt.Errorf("verify issued tenant certificate: %w", err)
	}
	pin, err := newLocalPin(chain, []byte(activeKeyPEM), c.hostname)
	if err != nil {
		return nil, err
	}
	bundle.KeyPEM = activeKeyPEM
	bundle.CertificatePEM = string(chain)
	if err := c.saveBundle(bundle); err != nil {
		return nil, err
	}
	return pin, nil
}

func (c *automaticSource) requestTenantCertificate(ctx context.Context, httpClient *http.Client, endpoint string, key any) ([]byte, error) {
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{c.hostname}}, key)
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(types.TenantCertificateRequest{CSRPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr}))})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header = c.headers()
	req.Header.Set("Content-Type", "application/json")
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		err := utils.DecodeAPIRequestError(resp)
		// The relay is untrusted: bound seconds before conversion, and never
		// let its response defer renewal checks indefinitely.
		value := strings.TrimSpace(resp.Header.Get("Retry-After"))
		var delay time.Duration
		if seconds, parseErr := strconv.ParseUint(value, 10, 64); parseErr == nil {
			delay = time.Duration(min(seconds, uint64(time.Hour/time.Second))) * time.Second
		} else if when, parseErr := http.ParseTime(value); parseErr == nil {
			delay = min(time.Hour, max(0, time.Until(when)))
		}
		return nil, &certificateRetryError{error: err, delay: delay}
	}
	var envelope types.APIEnvelope[types.TenantCertificateResponse]
	if err := json.NewDecoder(io.LimitReader(resp.Body, 128<<10)).Decode(&envelope); err != nil {
		return nil, err
	}
	if !envelope.OK || envelope.Data.CertificatePEM == "" {
		return nil, errAutomaticCertificateMissing
	}
	return []byte(envelope.Data.CertificatePEM), nil
}

func isRelayLegacyP256OnlyError(err error) bool {
	var apiErr *types.APIRequestError
	if !errors.As(err, &apiErr) {
		return false
	}
	return apiErr.StatusCode == http.StatusBadRequest &&
		strings.Contains(strings.ToLower(apiErr.Message), "unsupported tenant certificate public key")
}

func legacyP256FallbackKey(origKey any, origKeyPEM string) (any, string, error) {
	if existingEC, ok := origKey.(*ecdsa.PrivateKey); ok && existingEC.Curve == elliptic.P256() {
		return existingEC, origKeyPEM, nil
	}
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, "", err
	}
	der, err := x509.MarshalPKCS8PrivateKey(p256Key)
	if err != nil {
		return nil, "", err
	}
	return p256Key, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), nil
}

// WaitReady gates traffic until local TLS initialization has a usable
// certificate. Lease renewal remains the SDK's responsibility while this waits.
func (c *Client) WaitReady(ctx context.Context) error {
	if c.pinned() != nil {
		return nil
	}
	if c == nil || c.automatic == nil {
		return errLocalClientIsUnavailable
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-c.ready:
		return nil
	case <-c.automatic.done:
		return errLocalClientIsUnavailable
	}
}
