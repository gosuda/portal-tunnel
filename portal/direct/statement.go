package direct

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/gosuda/portal-tunnel/v2/portal/identity"
	"github.com/gosuda/portal-tunnel/v2/portal/ivnpnet"
	"github.com/gosuda/portal-tunnel/v2/types"
)

const (
	// StatementVersion identifies the signed Direct Connect statement format.
	StatementVersion = "portal-direct-v1"
	// StatementTokenPrefix prefixes compact URL-safe encoded statement tokens.
	StatementTokenPrefix = StatementVersion + "."
	// DefaultStatementTTL is the default validity window of a signed statement.
	DefaultStatementTTL = 24 * time.Hour

	statementSignDomain      = "portal-direct-statement-v1"
	statementClockSkew       = 2 * time.Minute
	maxStatementEncodedBytes = 4096
)

var (
	errAuthorityRequired = errors.New("direct: signing authority is required")
	errInvalidStatement  = errors.New("direct: invalid direct connect statement")
	errStatementUnsigned = errors.New("direct: statement is not signed")
	errStatementExpired  = errors.New("direct: statement has expired")
	errStatementNotYet   = errors.New("direct: statement is not valid yet")
	errStatementMismatch = errors.New("direct: statement address does not match recovered signing key")
	errInvalidTarget     = errors.New("direct: invalid target (expected signed statement or .b32.i2p address)")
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

// Target represents a resolved Direct Connect dial target.
type Target struct {
	Destination       string
	StreamPort        string
	PacketPort        string
	RelayedOnly       bool
	ExpectedAddress   string
	Name              string
	ResolvedFromRelay string
	Statement         *Statement
}

// NormalizeStatement validates and canonicalizes stmt without checking its signature.
func NormalizeStatement(stmt Statement) (Statement, error) {
	stmt.Version = strings.TrimSpace(stmt.Version)
	if stmt.Version == "" {
		stmt.Version = StatementVersion
	}
	if stmt.Version != StatementVersion {
		return Statement{}, fmt.Errorf("%w: unsupported version %q", errInvalidStatement, stmt.Version)
	}
	addr, err := identity.NormalizeEVMAddress(stmt.Address)
	if err != nil {
		return Statement{}, fmt.Errorf("%w: address: %w", errInvalidStatement, err)
	}
	stmt.Address = addr
	stmt.Name = strings.TrimSpace(stmt.Name)
	if len(stmt.Name) > 64 {
		return Statement{}, fmt.Errorf("%w: name exceeds 64 bytes", errInvalidStatement)
	}
	dest, err := ivnpnet.ParseDestination(stmt.IVNPDestination)
	if err != nil {
		return Statement{}, fmt.Errorf("%w: %w", errInvalidStatement, err)
	}
	stmt.IVNPDestination = dest

	streamPort, err := normalizePort(stmt.StreamPort, types.DirectConnectStreamPort)
	if err != nil {
		return Statement{}, fmt.Errorf("%w: stream_port: %w", errInvalidStatement, err)
	}
	stmt.StreamPort = streamPort

	if strings.TrimSpace(stmt.PacketPort) != "" {
		packetPort, err := normalizePort(stmt.PacketPort, "")
		if err != nil {
			return Statement{}, fmt.Errorf("%w: packet_port: %w", errInvalidStatement, err)
		}
		stmt.PacketPort = packetPort
	} else {
		stmt.PacketPort = ""
	}

	if stmt.IssuedAt.IsZero() || stmt.ExpiresAt.IsZero() {
		return Statement{}, fmt.Errorf("%w: issued_at and expires_at are required", errInvalidStatement)
	}
	stmt.IssuedAt = stmt.IssuedAt.UTC().Truncate(time.Microsecond)
	stmt.ExpiresAt = stmt.ExpiresAt.UTC().Truncate(time.Microsecond)
	if !stmt.IssuedAt.Before(stmt.ExpiresAt) {
		return Statement{}, fmt.Errorf("%w: issued_at must be before expires_at", errInvalidStatement)
	}
	stmt.Signature = strings.TrimSpace(stmt.Signature)
	return stmt, nil
}

// SignStatement returns stmt signed by authority's secp256k1 identity key.
func SignStatement(stmt Statement, authority identity.Authority) (Statement, error) {
	if authority == nil {
		return Statement{}, errAuthorityRequired
	}
	signingIdentity := authority.Identity()
	if strings.TrimSpace(stmt.Address) == "" {
		stmt.Address = signingIdentity.Address
	}
	if strings.TrimSpace(stmt.Name) == "" {
		stmt.Name = signingIdentity.Name
	}
	stmt.Signature = ""
	normalized, err := NormalizeStatement(stmt)
	if err != nil {
		return Statement{}, err
	}
	if signingIdentity.Address != "" && !strings.EqualFold(strings.TrimSpace(signingIdentity.Address), normalized.Address) {
		return Statement{}, errStatementMismatch
	}
	canonical, err := canonicalStatementBytes(normalized)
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

// VerifyStatement verifies stmt's signature, recovered secp256k1 address, and validity window.
func VerifyStatement(stmt Statement, now time.Time) (Statement, error) {
	rawSig := strings.TrimSpace(stmt.Signature)
	if rawSig == "" {
		return Statement{}, errStatementUnsigned
	}
	normalized, err := NormalizeStatement(stmt)
	if err != nil {
		return Statement{}, err
	}
	if !now.IsZero() {
		nowUTC := now.UTC()
		if nowUTC.After(normalized.ExpiresAt) {
			return Statement{}, errStatementExpired
		}
		if nowUTC.Add(statementClockSkew).Before(normalized.IssuedAt) {
			return Statement{}, errStatementNotYet
		}
	}
	sigBytes, err := base64.StdEncoding.DecodeString(rawSig)
	if err != nil {
		return Statement{}, fmt.Errorf("%w: decode signature: %w", errInvalidStatement, err)
	}
	canonical, err := canonicalStatementBytes(normalized)
	if err != nil {
		return Statement{}, err
	}
	pubKey, err := identity.RecoverSHA256Secp256k1Compact(canonical, sigBytes)
	if err != nil {
		return Statement{}, fmt.Errorf("%w: recover signature: %w", errInvalidStatement, err)
	}
	derivedAddr, err := identity.AddressFromCompressedPublicKeyHex(hex.EncodeToString(pubKey.SerializeCompressed()))
	if err != nil {
		return Statement{}, fmt.Errorf("%w: derive address: %w", errInvalidStatement, err)
	}
	if !strings.EqualFold(derivedAddr, normalized.Address) {
		return Statement{}, errStatementMismatch
	}
	normalized.Signature = rawSig
	return normalized, nil
}

// EncodeStatement serializes a signed statement into a compact single-line token.
func EncodeStatement(stmt Statement) (string, error) {
	verified, err := VerifyStatement(stmt, time.Time{})
	if err != nil {
		return "", err
	}
	raw, err := json.Marshal(verified)
	if err != nil {
		return "", err
	}
	return StatementTokenPrefix + base64.RawURLEncoding.EncodeToString(raw), nil
}

// DecodeStatement parses either a compact StatementTokenPrefix token or raw JSON.
func DecodeStatement(raw string) (Statement, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > maxStatementEncodedBytes {
		return Statement{}, errInvalidStatement
	}
	var payload []byte
	if encoded, ok := strings.CutPrefix(trimmed, StatementTokenPrefix); ok {
		decoded, err := base64.RawURLEncoding.DecodeString(encoded)
		if err != nil {
			return Statement{}, fmt.Errorf("%w: decode token: %w", errInvalidStatement, err)
		}
		payload = decoded
	} else if strings.HasPrefix(trimmed, "{") {
		payload = []byte(trimmed)
	} else {
		return Statement{}, errInvalidStatement
	}
	var stmt Statement
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&stmt); err != nil {
		return Statement{}, fmt.Errorf("%w: decode json: %w", errInvalidStatement, err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return Statement{}, fmt.Errorf("%w: trailing data", errInvalidStatement)
	}
	return stmt, nil
}

// ParseTarget resolves a signed DirectStatement token/JSON or a raw .b32.i2p[:port] address.
func ParseTarget(raw string, now time.Time) (Target, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return Target{}, errInvalidTarget
	}
	if strings.HasPrefix(trimmed, StatementTokenPrefix) || strings.HasPrefix(trimmed, "{") {
		stmt, err := DecodeStatement(trimmed)
		if err != nil {
			return Target{}, err
		}
		verified, err := VerifyStatement(stmt, now)
		if err != nil {
			return Target{}, err
		}
		return Target{
			Destination:     verified.IVNPDestination,
			StreamPort:      verified.StreamPort,
			PacketPort:      verified.PacketPort,
			RelayedOnly:     verified.RelayedOnly,
			ExpectedAddress: verified.Address,
			Name:            verified.Name,
			Statement:       &verified,
		}, nil
	}

	host := trimmed
	port := types.DirectConnectStreamPort
	if strings.Contains(trimmed, ":") {
		h, p, err := net.SplitHostPort(trimmed)
		if err != nil {
			return Target{}, fmt.Errorf("%w: %w", errInvalidTarget, err)
		}
		host = h
		port, err = normalizePort(p, types.DirectConnectStreamPort)
		if err != nil {
			return Target{}, fmt.Errorf("%w: %w", errInvalidTarget, err)
		}
	}
	dest, err := ivnpnet.ParseDestination(host)
	if err != nil {
		return Target{}, fmt.Errorf("%w: %w", errInvalidTarget, err)
	}
	return Target{
		Destination: dest,
		StreamPort:  port,
	}, nil
}

func normalizePort(raw, defaultPort string) (string, error) {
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

func canonicalStatementBytes(stmt Statement) ([]byte, error) {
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
		Domain:            statementSignDomain,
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
