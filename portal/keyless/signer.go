package keyless

import (
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	ksigner "github.com/gosuda/keyless_tls/relay/signer"
	"github.com/gosuda/keyless_tls/relay/signrpc"
	"golang.org/x/crypto/cryptobyte"

	"github.com/gosuda/portal-tunnel/v2/types"
)

var (
	errPortalBindingRegistryIsRequired     = errors.New("portal binding registry is required")
	errSigningKeyLookupIsRequired          = errors.New("signing key lookup is required")
	errSigningRequestNotBoundVerifiedLease = errors.New("signing request is not bound to a verified lease")
)

const (
	handshakeTypeCertificate = 11
	defaultAllowedSkew       = 30 * time.Second
	maxSignRequestBody       = 512 << 10
	maxConcurrentSigns       = 8
)

type Signer struct {
	service *ksigner.Service
	signing chan struct{}
}

// NewSigner builds the relay-side transcript signer bound to Portal's
// connection-binding policy. signingKey returns the private key of the
// certificate whose leaf (DER) a request presents, or nil when the relay holds
// none: a tenant pins the relay chain when it registers, so the key must be
// the one of that certificate and not necessarily of the one served now.
func NewSigner(bindings *BindingRegistry, signingKey func(leafDER []byte) crypto.Signer) (*Signer, error) {
	if bindings == nil {
		return nil, errPortalBindingRegistryIsRequired
	}
	if signingKey == nil {
		return nil, errSigningKeyLookupIsRequired
	}

	return &Signer{
		signing: make(chan struct{}, maxConcurrentSigns),
		service: &ksigner.Service{
			Store:                    certificateKeys(signingKey),
			AllowedSkew:              defaultAllowedSkew,
			MaxConcurrentSignsPerKey: maxConcurrentSigns,
			TranscriptValidator: ksigner.TranscriptValidatorFunc(func(ctx context.Context, req *signrpc.TranscriptSignRequest) error {
				leaseID, _ := ctx.Value(signLeaseIDContextKey{}).(string)
				if leaseID == "" {
					return errSigningRequestNotBoundVerifiedLease
				}
				return bindings.ValidateAndConsume(req.Binding, leaseID, req.ClientHello)
			}),
		},
	}, nil
}

type (
	signLeaseIDContextKey   struct{}
	presentedLeafContextKey struct{}
)

type certificateKeys func(leafDER []byte) crypto.Signer

func (keys certificateKeys) Signer(ctx context.Context, keyID string) (crypto.Signer, error) {
	if keyID != types.KeylessRelayKeyID {
		return nil, fmt.Errorf("unknown key id: %s", keyID)
	}
	leaf, _ := ctx.Value(presentedLeafContextKey{}).([]byte)
	if signer := keys(leaf); signer != nil {
		return signer, nil
	}
	return nil, errors.New(types.KeylessUnknownCertificateMessage)
}

func presentedLeaf(message []byte) ([]byte, error) {
	malformed := errors.New("malformed certificate message")
	var messageType uint8
	var body, requestContext, entries, leaf cryptobyte.String
	input := cryptobyte.String(message)
	if !input.ReadUint8(&messageType) || messageType != handshakeTypeCertificate || !input.ReadUint24LengthPrefixed(&body) || !input.Empty() {
		return nil, malformed
	}
	if !body.ReadUint8LengthPrefixed(&requestContext) || !body.ReadUint24LengthPrefixed(&entries) || !body.Empty() {
		return nil, malformed
	}
	if !entries.ReadUint24LengthPrefixed(&leaf) || len(leaf) == 0 {
		return nil, malformed
	}
	return leaf, nil
}

// ServeHTTP serves one transcript-signing request for an authenticated lease.
func (s *Signer) ServeHTTP(w http.ResponseWriter, r *http.Request, leaseID string) {
	r = r.WithContext(context.WithValue(r.Context(), signLeaseIDContextKey{}, leaseID))
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if ct := r.Header.Get("Content-Type"); ct != "" && !strings.HasPrefix(ct, "application/json") {
		writeJSONError(w, http.StatusUnsupportedMediaType, "content type must be application/json")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxSignRequestBody)

	resp, status, message := s.transcriptResponse(r)
	if status != 0 {
		writeJSONError(w, status, message)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func (s *Signer) transcriptResponse(r *http.Request) (*signrpc.TranscriptSignResponse, int, string) {
	var req signrpc.TranscriptSignRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		return nil, http.StatusBadRequest, "invalid json body"
	}
	leaf, err := presentedLeaf(req.Certificate)
	if err != nil {
		return nil, http.StatusBadRequest, err.Error()
	}
	// Every tunnel signs with one key, and the service refuses work over its
	// limit, so wait here: one busy tunnel must not fail the handshakes of others.
	select {
	case s.signing <- struct{}{}:
		defer func() { <-s.signing }()
	case <-r.Context().Done():
		return nil, http.StatusServiceUnavailable, r.Context().Err().Error()
	}
	ctx := context.WithValue(r.Context(), presentedLeafContextKey{}, leaf)
	resp, err := s.service.SignTranscript(ctx, &req)
	if err != nil {
		return nil, transcriptErrorStatus(err), err.Error()
	}
	return resp, 0, ""
}

func transcriptErrorStatus(err error) int {
	status := http.StatusInternalServerError
	switch {
	case errors.Is(err, ksigner.ErrInvalidArgument):
		status = http.StatusBadRequest
	case errors.Is(err, ksigner.ErrPermissionDenied):
		status = http.StatusForbidden
	}
	return status
}

func writeJSONError(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(signrpc.ErrorResponse{Error: message})
}
