package directstatement

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/gosuda/portal-tunnel/v2/portal/identity"
	"github.com/gosuda/portal-tunnel/v2/types"
	"github.com/gosuda/portal-tunnel/v2/utils"
)

const (
	// Version identifies the signed Direct Connect statement format.
	Version = "portal-direct-v1"
	// TokenPrefix prefixes compact URL-safe encoded statement tokens.
	TokenPrefix = Version + "."
	// DefaultTTL is the default validity window of a signed statement.
	DefaultTTL = 24 * time.Hour

	signDomain          = "portal-direct-statement-v1"
	clockSkew           = 2 * time.Minute
	maxEncodedByteCount = 4096
)

var (
	ErrAuthorityRequired = errors.New("direct: signing authority is required")
	ErrInvalidStatement  = errors.New("direct: invalid direct connect statement")
	ErrStatementUnsigned = errors.New("direct: statement is not signed")
	ErrStatementExpired  = errors.New("direct: statement has expired")
	ErrStatementNotYet   = errors.New("direct: statement is not valid yet")
	ErrStatementMismatch = errors.New("direct: statement address does not match recovered signing key")
)

// Statement cryptographically binds a Portal secp256k1 service identity to an
// IVNP .b32.i2p destination for Direct Connect (preventing destination spoofing).
type Statement struct {
	Version         string    `json:"version"`
	Address         string    `json:"address"`
	Name            string    `json:"name,omitempty"`
	IVNPDestination string    `json:"ivnp_destination"`
	StreamPort      string    `json:"stream_port"`
	PacketPort      string    `json:"packet_port,omitempty"`
	RelayedOnly     bool      `json:"relayed_only,omitempty"`
	IssuedAt        time.Time `json:"issued_at"`
	ExpiresAt       time.Time `json:"expires_at"`
	Signature       string    `json:"signature"`
}

// Normalize validates and canonicalizes stmt without checking its signature.
func Normalize(stmt Statement) (Statement, error) {
	stmt.Version = strings.TrimSpace(stmt.Version)
	if stmt.Version == "" {
		stmt.Version = Version
	}
	if stmt.Version != Version {
		return Statement{}, fmt.Errorf("%w: unsupported version %q", ErrInvalidStatement, stmt.Version)
	}
	addr, err := identity.NormalizeEVMAddress(stmt.Address)
	if err != nil {
		return Statement{}, fmt.Errorf("%w: address: %w", ErrInvalidStatement, err)
	}
	stmt.Address = addr
	stmt.Name = strings.TrimSpace(stmt.Name)
	if len(stmt.Name) > 64 {
		return Statement{}, fmt.Errorf("%w: name exceeds 64 bytes", ErrInvalidStatement)
	}
	dest, err := utils.ParseIVNPDestination(stmt.IVNPDestination)
	if err != nil {
		return Statement{}, fmt.Errorf("%w: %w", ErrInvalidStatement, err)
	}
	stmt.IVNPDestination = dest

	streamPort, err := NormalizePort(stmt.StreamPort, types.DirectConnectStreamPort)
	if err != nil {
		return Statement{}, fmt.Errorf("%w: stream_port: %w", ErrInvalidStatement, err)
	}
	stmt.StreamPort = streamPort

	if strings.TrimSpace(stmt.PacketPort) != "" {
		packetPort, err := NormalizePort(stmt.PacketPort, "")
		if err != nil {
			return Statement{}, fmt.Errorf("%w: packet_port: %w", ErrInvalidStatement, err)
		}
		stmt.PacketPort = packetPort
	} else {
		stmt.PacketPort = ""
	}

	if stmt.IssuedAt.IsZero() || stmt.ExpiresAt.IsZero() {
		return Statement{}, fmt.Errorf("%w: issued_at and expires_at are required", ErrInvalidStatement)
	}
	stmt.IssuedAt = stmt.IssuedAt.UTC().Truncate(time.Microsecond)
	stmt.ExpiresAt = stmt.ExpiresAt.UTC().Truncate(time.Microsecond)
	if stmt.IssuedAt.Year() < 2020 || stmt.ExpiresAt.Year() > 2200 {
		return Statement{}, fmt.Errorf("%w: timestamp out of valid range", ErrInvalidStatement)
	}
	if !stmt.IssuedAt.Before(stmt.ExpiresAt) {
		return Statement{}, fmt.Errorf("%w: issued_at must be before expires_at", ErrInvalidStatement)
	}
	if stmt.ExpiresAt.Sub(stmt.IssuedAt) > 365*24*time.Hour {
		return Statement{}, fmt.Errorf("%w: statement lifetime exceeds maximum", ErrInvalidStatement)
	}
	stmt.Signature = strings.TrimSpace(stmt.Signature)
	return stmt, nil
}

// Sign returns stmt signed by authority's secp256k1 identity key.
func Sign(stmt Statement, authority identity.Authority) (Statement, error) {
	if authority == nil {
		return Statement{}, ErrAuthorityRequired
	}
	signingIdentity := authority.Identity()
	if strings.TrimSpace(stmt.Address) == "" {
		stmt.Address = signingIdentity.Address
	}
	if strings.TrimSpace(stmt.Name) == "" {
		stmt.Name = signingIdentity.Name
	}
	stmt.Signature = ""
	normalized, err := Normalize(stmt)
	if err != nil {
		return Statement{}, err
	}
	if signingIdentity.Address != "" && !strings.EqualFold(strings.TrimSpace(signingIdentity.Address), normalized.Address) {
		return Statement{}, ErrStatementMismatch
	}
	canonical, err := canonicalBytes(normalized)
	if err != nil {
		return Statement{}, err
	}
	sig, err := authority.SignSHA256Secp256k1(canonical)
	if err != nil {
		return Statement{}, err
	}
	compact, err := sig.Compact()
	if err != nil {
		return Statement{}, err
	}
	normalized.Signature = base64.StdEncoding.EncodeToString(compact)
	return normalized, nil
}

// Verify checks stmt's signature, recovered secp256k1 address, and validity window.
// A zero now defaults to time.Now().UTC() so expiry checks fail closed.
func Verify(stmt Statement, now time.Time) (Statement, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	return verify(stmt, now, true)
}

// VerifyForService decodes raw, verifies its cryptographic signature and
// validity window at now, and checks that it matches address (when non-empty)
// and name.
func VerifyForService(raw, address, name string, now time.Time) (Statement, error) {
	stmt, err := Decode(raw)
	if err != nil {
		return Statement{}, err
	}
	verified, err := Verify(stmt, now)
	if err != nil {
		return Statement{}, err
	}
	if addr := strings.TrimSpace(address); addr != "" && !strings.EqualFold(verified.Address, addr) {
		return Statement{}, fmt.Errorf("%w: statement signed by %s, service claims %s", ErrStatementMismatch, verified.Address, addr)
	}
	expectedName := strings.TrimSpace(name)
	if !strings.EqualFold(verified.Name, expectedName) {
		return Statement{}, fmt.Errorf("%w: statement name %q does not match service name %q", ErrStatementMismatch, verified.Name, expectedName)
	}
	return verified, nil
}

func verify(stmt Statement, now time.Time, checkTime bool) (Statement, error) {
	rawSig := strings.TrimSpace(stmt.Signature)
	if rawSig == "" {
		return Statement{}, ErrStatementUnsigned
	}
	normalized, err := Normalize(stmt)
	if err != nil {
		return Statement{}, err
	}
	if checkTime {
		nowUTC := now.UTC()
		if nowUTC.After(normalized.ExpiresAt) {
			return Statement{}, ErrStatementExpired
		}
		if nowUTC.Add(clockSkew).Before(normalized.IssuedAt) {
			return Statement{}, ErrStatementNotYet
		}
	}
	sigBytes, err := base64.StdEncoding.DecodeString(rawSig)
	if err != nil {
		return Statement{}, fmt.Errorf("%w: decode signature: %w", ErrInvalidStatement, err)
	}
	canonical, err := canonicalBytes(normalized)
	if err != nil {
		return Statement{}, err
	}
	derivedAddr, err := identity.RecoverSHA256Secp256k1Address(canonical, sigBytes)
	if err != nil {
		return Statement{}, fmt.Errorf("%w: recover signature: %w", ErrInvalidStatement, err)
	}
	if !strings.EqualFold(derivedAddr, normalized.Address) {
		return Statement{}, ErrStatementMismatch
	}
	normalized.Signature = rawSig
	return normalized, nil
}

// Encode serializes a signed statement into a compact single-line token.
func Encode(stmt Statement) (string, error) {
	verified, err := verify(stmt, time.Time{}, false)
	if err != nil {
		return "", err
	}
	raw, err := json.Marshal(verified)
	if err != nil {
		return "", err
	}
	return TokenPrefix + base64.RawURLEncoding.EncodeToString(raw), nil
}

// Decode parses either a compact TokenPrefix token or raw JSON.
func Decode(raw string) (Statement, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > maxEncodedByteCount {
		return Statement{}, ErrInvalidStatement
	}
	var payload []byte
	if encoded, ok := strings.CutPrefix(trimmed, TokenPrefix); ok {
		decoded, err := base64.RawURLEncoding.DecodeString(encoded)
		if err != nil {
			return Statement{}, fmt.Errorf("%w: decode token: %w", ErrInvalidStatement, err)
		}
		payload = decoded
	} else if strings.HasPrefix(trimmed, "{") {
		payload = []byte(trimmed)
	} else {
		return Statement{}, ErrInvalidStatement
	}
	var stmt Statement
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&stmt); err != nil {
		return Statement{}, fmt.Errorf("%w: decode json: %w", ErrInvalidStatement, err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return Statement{}, fmt.Errorf("%w: trailing data", ErrInvalidStatement)
	}
	return stmt, nil
}

// NormalizePort parses and canonicalizes a numeric virtual port string.
func NormalizePort(raw, defaultPort string) (string, error) {
	portStr := strings.TrimPrefix(strings.TrimSpace(raw), ":")
	if portStr == "" {
		portStr = defaultPort
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", fmt.Errorf("invalid virtual port %q", raw)
	}
	return strconv.Itoa(port), nil
}

func canonicalBytes(stmt Statement) ([]byte, error) {
	canonical := struct {
		Domain            string `json:"domain"`
		Version           string `json:"version"`
		Address           string `json:"address"`
		Name              string `json:"name,omitempty"`
		IVNPDestination   string `json:"ivnp_destination"`
		StreamPort        string `json:"stream_port"`
		PacketPort        string `json:"packet_port,omitempty"`
		RelayedOnly       bool   `json:"relayed_only,omitempty"`
		IssuedAtUnixNano  int64  `json:"issued_at_unix_nano"`
		ExpiresAtUnixNano int64  `json:"expires_at_unix_nano"`
	}{
		Domain:            signDomain,
		Version:           stmt.Version,
		Address:           stmt.Address,
		Name:              stmt.Name,
		IVNPDestination:   stmt.IVNPDestination,
		StreamPort:        stmt.StreamPort,
		PacketPort:        stmt.PacketPort,
		RelayedOnly:       stmt.RelayedOnly,
		IssuedAtUnixNano:  stmt.IssuedAt.UTC().UnixNano(),
		ExpiresAtUnixNano: stmt.ExpiresAt.UTC().UnixNano(),
	}
	return json.Marshal(canonical)
}
