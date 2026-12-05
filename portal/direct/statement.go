package direct

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/gosuda/portal-tunnel/v2/portal/identity"
	"github.com/gosuda/portal-tunnel/v2/portal/internal/directstatement"
	"github.com/gosuda/portal-tunnel/v2/portal/ivnpnet"
	"github.com/gosuda/portal-tunnel/v2/types"
)

const (
	// StatementVersion identifies the signed Direct Connect statement format.
	StatementVersion = directstatement.Version
	// StatementTokenPrefix prefixes compact URL-safe encoded statement tokens.
	StatementTokenPrefix = directstatement.TokenPrefix
	// DefaultStatementTTL is the default validity window of a signed statement.
	DefaultStatementTTL = directstatement.DefaultTTL
)

var (
	errAuthorityRequired = directstatement.ErrAuthorityRequired
	errStatementExpired  = directstatement.ErrStatementExpired
	errStatementMismatch = directstatement.ErrStatementMismatch
	errInvalidTarget     = errors.New("direct: invalid target (expected signed statement or .b32.i2p address)")
)

// Statement cryptographically binds a Portal secp256k1 service identity to an
// IVNP .b32.i2p destination for Direct Connect (preventing destination spoofing).
type Statement = directstatement.Statement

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
	return directstatement.Normalize(stmt)
}

// SignStatement returns stmt signed by authority's secp256k1 identity key.
func SignStatement(stmt Statement, authority identity.Authority) (Statement, error) {
	return directstatement.Sign(stmt, authority)
}

// VerifyStatement verifies stmt's signature, recovered secp256k1 address, and validity window.
func VerifyStatement(stmt Statement, now time.Time) (Statement, error) {
	return directstatement.Verify(stmt, now)
}

// EncodeStatement serializes a signed statement into a compact single-line token.
func EncodeStatement(stmt Statement) (string, error) {
	return directstatement.Encode(stmt)
}

// DecodeStatement parses either a compact StatementTokenPrefix token or raw JSON.
func DecodeStatement(raw string) (Statement, error) {
	return directstatement.Decode(raw)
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
	return directstatement.NormalizePort(raw, defaultPort)
}
