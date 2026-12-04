package direct

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gosuda/portal-tunnel/v2/portal/identity"
	"github.com/gosuda/portal-tunnel/v2/portal/namespace"
	"github.com/gosuda/portal-tunnel/v2/types"
)

func mustSignDirectToken(t *testing.T, id types.Identity, dest string, relayedOnly bool, now time.Time) string {
	t.Helper()
	stmt, err := SignStatement(Statement{
		Version:         StatementVersion,
		Address:         id.Address,
		Name:            id.Name,
		IVNPDestination: dest,
		StreamPort:      types.DirectConnectStreamPort,
		RelayedOnly:     relayedOnly,
		IssuedAt:        now.Add(-time.Minute),
		ExpiresAt:       now.Add(time.Hour),
	}, identity.NewLocalAuthority(id))
	if err != nil {
		t.Fatalf("SignStatement(): %v", err)
	}
	token, err := EncodeStatement(stmt)
	if err != nil {
		t.Fatalf("EncodeStatement(): %v", err)
	}
	return token
}

func TestResolveTargetPortalURLsIdentitiesAndAntiSpoofing(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	const (
		destApp      = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.b32.i2p"
		destOther    = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbba.b32.i2p"
		destAttacker = "ccccccccccccccccccccccccccccccccccccccccccccccccccca.b32.i2p"
	)

	appID, err := identity.Generate("demo-app")
	if err != nil {
		t.Fatal(err)
	}
	secondAppID := appID
	secondAppID.Name = "second-app"
	noDirectID, err := identity.Generate("plain-http")
	if err != nil {
		t.Fatal(err)
	}
	spoofedTargetID, err := identity.Generate("victim")
	if err != nil {
		t.Fatal(err)
	}
	attackerID, err := identity.Generate("victim")
	if err != nil {
		t.Fatal(err)
	}

	appToken := mustSignDirectToken(t, appID, destApp, false, now)
	secondToken := mustSignDirectToken(t, secondAppID, destOther, true, now)
	attackerToken := mustSignDirectToken(t, attackerID, destAttacker, false, now)

	var srvURL string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		parsed, _ := url.Parse(srvURL)
		port := parsed.Port()
		canonicalApp, _ := namespace.LocalTLSHostname(appID.Name, appID.Address, "127.0.0.1")
		canonicalVictim, _ := namespace.LocalTLSHostname(spoofedTargetID.Name, spoofedTargetID.Address, "127.0.0.1")
		switch r.URL.Path {
		case types.PathServices:
			resp := types.APIEnvelope[types.ServiceDiscoveryResponse]{
				OK: true,
				Data: types.ServiceDiscoveryResponse{
					Services: []types.DiscoveredService{
						{
							Name:     appID.Name,
							Address:  appID.Address,
							Metadata: types.LeaseMetadata{DirectStatement: appToken},
							Locations: []types.ServiceLocation{{
								RelayURL:     srvURL,
								URL:          "https://" + canonicalApp + ":" + port,
								CanonicalURL: "https://" + canonicalApp + ":" + port,
								AliasURL:     "https://demo-app.localhost:" + port,
							}},
						},
						{
							Name:     secondAppID.Name,
							Address:  secondAppID.Address,
							Metadata: types.LeaseMetadata{DirectStatement: secondToken},
							Locations: []types.ServiceLocation{{
								RelayURL: srvURL,
								AliasURL: "https://second-app.localhost:" + port,
							}},
						},
						{
							Name:     noDirectID.Name,
							Address:  noDirectID.Address,
							Metadata: types.LeaseMetadata{},
							Locations: []types.ServiceLocation{{
								RelayURL: srvURL,
								AliasURL: "https://plain-http.localhost:" + port,
							}},
						},
						{
							// Malicious relay tries to attach attacker-signed DirectStatement to victim's canonical address.
							Name:     spoofedTargetID.Name,
							Address:  spoofedTargetID.Address,
							Metadata: types.LeaseMetadata{DirectStatement: attackerToken},
							Locations: []types.ServiceLocation{{
								RelayURL:     srvURL,
								CanonicalURL: "https://" + canonicalVictim + ":" + port,
								AliasURL:     "https://victim.localhost:" + port,
							}},
						},
					},
				},
			}
			_ = json.NewEncoder(w).Encode(resp)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	srvURL = srv.URL
	parsedSrv, err := url.Parse(srvURL)
	if err != nil {
		t.Fatal(err)
	}
	port := parsedSrv.Port()

	// 1. Canonical Portal URL (`https://demo-app.<40-hex>.localhost:<port>`).
	canonicalHost, err := namespace.LocalTLSHostname(appID.Name, appID.Address, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	gotCanonical, err := ResolveTarget(t.Context(), "https://"+canonicalHost+":"+port, ResolveOptions{Now: now})
	if err != nil {
		t.Fatalf("ResolveTarget(canonical URL) error = %v", err)
	}
	if gotCanonical.Destination != destApp || !strings.EqualFold(gotCanonical.ExpectedAddress, appID.Address) || gotCanonical.ResolvedFromRelay == "" {
		t.Fatalf("canonical target mismatch: %+v", gotCanonical)
	}

	// 2. Friendly alias Portal URL (`https://demo-app.localhost:<port>`).
	gotAlias, err := ResolveTarget(t.Context(), "https://demo-app.localhost:"+port, ResolveOptions{Now: now})
	if err != nil {
		t.Fatalf("ResolveTarget(alias URL) error = %v", err)
	}
	if gotAlias.Destination != destApp || !strings.EqualFold(gotAlias.ExpectedAddress, appID.Address) {
		t.Fatalf("alias target mismatch: %+v", gotAlias)
	}

	// 3. Service identity `name:0x...` lookup via --relays.
	gotIdentity, err := ResolveTarget(t.Context(), "second-app:"+secondAppID.Address, ResolveOptions{
		Relays: []string{srvURL},
		Now:    now,
	})
	if err != nil {
		t.Fatalf("ResolveTarget(name:address) error = %v", err)
	}
	if gotIdentity.Destination != destOther || !gotIdentity.RelayedOnly {
		t.Fatalf("identity target mismatch: %+v", gotIdentity)
	}

	// 4. Bare `0x...` with two services under the same identity fails with ambiguity error.
	if _, err := ResolveTarget(t.Context(), appID.Address, ResolveOptions{
		Relays: []string{srvURL},
		Now:    now,
	}); !errors.Is(err, errAmbiguousServiceAddress) {
		t.Fatalf("ResolveTarget(ambiguous 0x...) error = %v, want %v", err, errAmbiguousServiceAddress)
	}

	// 5. Service without Direct Connect metadata returns clear error.
	if _, err := ResolveTarget(t.Context(), "https://plain-http.localhost:"+port, ResolveOptions{Now: now}); !errors.Is(err, errNoDirectConnectMetadata) {
		t.Fatalf("ResolveTarget(no direct metadata) error = %v, want %v", err, errNoDirectConnectMetadata)
	}

	// 6. Evil relay spoofing victim's DirectStatement with attacker key is rejected!
	victimCanonical, err := namespace.LocalTLSHostname(spoofedTargetID.Name, spoofedTargetID.Address, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveTarget(t.Context(), "https://"+victimCanonical+":"+port, ResolveOptions{Now: now}); err == nil {
		t.Fatal("spoofed DirectStatement on canonical URL unexpectedly passed")
	}
	if _, err := ResolveTarget(t.Context(), "https://victim.localhost:"+port, ResolveOptions{Now: now}); err == nil {
		t.Fatal("spoofed DirectStatement on alias URL unexpectedly passed")
	}

	// 7. Offline --expected-address pinning enforcement.
	if _, err := ResolveTarget(t.Context(), appToken, ResolveOptions{ExpectedAddress: appID.Address, Now: now}); err != nil {
		t.Fatalf("ResolveTarget(token with matching expected address) error = %v", err)
	}
	if _, err := ResolveTarget(t.Context(), appToken, ResolveOptions{ExpectedAddress: attackerID.Address, Now: now}); !errors.Is(err, errExpectedAddressMismatch) {
		t.Fatalf("ResolveTarget(token with wrong expected address) error = %v, want %v", err, errExpectedAddressMismatch)
	}
	if _, err := ResolveTarget(t.Context(), destApp, ResolveOptions{ExpectedAddress: appID.Address, Now: now}); !errors.Is(err, errExpectedAddressUnproven) {
		t.Fatalf("ResolveTarget(bare b32 with expected address) error = %v, want %v", err, errExpectedAddressUnproven)
	}
}

func TestResolveTargetFallsBackToPublicStateEndpoint(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	const dest = "ddddddddddddddddddddddddddddddddddddddddddddddddddda.b32.i2p"

	id, err := identity.Generate("state-only")
	if err != nil {
		t.Fatal(err)
	}
	token := mustSignDirectToken(t, id, dest, false, now)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != types.PathState {
			http.NotFound(w, r)
			return
		}
		resp := types.APIEnvelope[types.PublicStateResponse]{
			OK: true,
			Data: types.PublicStateResponse{
				Leases: []types.Lease{{
					Name:      id.Name,
					Address:   id.Address,
					Hostname:  "state-only.localhost",
					ExpiresAt: now.Add(time.Hour),
					Metadata:  types.LeaseMetadata{DirectStatement: token},
				}},
			},
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()
	parsed, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}

	got, err := ResolveTarget(t.Context(), "https://state-only.localhost:"+parsed.Port(), ResolveOptions{Now: now})
	if err != nil {
		t.Fatalf("ResolveTarget(/api/state fallback) error = %v", err)
	}
	if got.Destination != dest || !strings.EqualFold(got.ExpectedAddress, id.Address) {
		t.Fatalf("state fallback target mismatch: %+v", got)
	}
}
