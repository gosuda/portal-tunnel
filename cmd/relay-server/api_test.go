package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gosuda/portal-tunnel/v2/cmd/portal-tunnel/installer"
	"github.com/gosuda/portal-tunnel/v2/cmd/relay-server/policy"
	"github.com/gosuda/portal-tunnel/v2/portal"
	"github.com/gosuda/portal-tunnel/v2/types"
)

func postReputationVote(t *testing.T, api *RelayAPI, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, types.PathReputationVote, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "203.0.113.11:2000"
	rec := httptest.NewRecorder()
	api.Handler().ServeHTTP(rec, req)
	return rec
}

func TestReputationHTTPValidationAndRateLimit(t *testing.T) {
	api, _, err := newTestRelayAPI(t, "")
	if err != nil {
		t.Fatal(err)
	}
	if got := postReputationVote(t, api, `{"hostname":"demo.example.com","vote":"invalid"}`).Code; got != http.StatusBadRequest {
		t.Fatalf("invalid vote status = %d", got)
	}
	if got := postReputationVote(t, api, `{"hostname":"fake.example.com","vote":"up"}`).Code; got != http.StatusNotFound {
		t.Fatalf("unknown hostname status = %d", got)
	}
	var limited bool
	for range 22 {
		rec := postReputationVote(t, api, `{"hostname":"fake.example.com","vote":"up"}`)
		if rec.Code == http.StatusTooManyRequests {
			limited = rec.Header().Get("Retry-After") != ""
			break
		}
	}
	if !limited {
		t.Fatal("vote source limit was not enforced")
	}

	for _, id := range []string{"", "  "} {
		req := httptest.NewRequest(http.MethodPost, types.PathCommentsVote, strings.NewReader(`{"hostname":"demo.example.com","id":"`+id+`","vote":"up"}`))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = "203.0.113.11:2000"
		rec := httptest.NewRecorder()
		api.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("missing comment ID: status=%d body=%s", rec.Code, rec.Body.String())
		}
	}

	read := httptest.NewRecorder()
	api.Handler().ServeHTTP(read, httptest.NewRequest(http.MethodGet, types.PathState, nil))
	var response types.APIEnvelope[publicStateResponse]
	if read.Code != http.StatusOK || json.Unmarshal(read.Body.Bytes(), &response) != nil || len(response.Data.Reputation) != 0 {
		t.Fatalf("directory response: status=%d body=%s", read.Code, read.Body.String())
	}
}

func TestPublicIdentityLeasesUsesServiceIdentity(t *testing.T) {
	const owner = "0x1111111111111111111111111111111111111111"
	first := types.Lease{Name: "first", Address: owner, Hostname: "first.example.com"}
	second := types.Lease{Name: "second", Address: owner, Hostname: "second.example.com"}
	canonical := types.Lease{Address: owner, Namespace: types.LocalTLSNamespaceV1, CanonicalHostname: "default." + owner[2:] + ".example.com"}
	hidden := first
	hidden.Address = "0x2222222222222222222222222222222222222222"
	hidden.Metadata.Hide = true
	policies := make([]types.PolicyLease, 0)
	for _, lease := range []types.Lease{hidden, first, first, second, canonical} {
		policies = append(policies, types.PolicyLease{
			Lease:       lease,
			IdentityKey: types.NewServiceIdentityKey(lease.Name, lease.Address).String(),
		})
	}
	leases := publicIdentityLeases([]types.Lease{first, second, canonical}, policies)
	got := make([]string, 0, len(leases))
	for _, lease := range leases {
		got = append(got, lease.IdentityKey)
	}
	want := []string{
		types.NewServiceIdentityKey(first.Name, owner).String(),
		types.NewServiceIdentityKey(second.Name, owner).String(),
		types.NewServiceIdentityKey(canonical.Name, owner).String(),
	}
	if !slices.Equal(got, want) {
		t.Fatalf("public identities = %v, want %v", got, want)
	}
}

func newTestRelayAPI(t *testing.T, policyJSON string) (*RelayAPI, *portal.Server, error) {
	t.Helper()
	dir := t.TempDir()
	server, err := portal.NewServer(portal.ServerConfig{PortalURL: "https://localhost", StateDir: dir})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	path := filepath.Join(dir, types.RelayPolicyFilename)
	if policyJSON != "" {
		if err := os.WriteFile(path, []byte(policyJSON), 0600); err != nil {
			t.Fatal(err)
		}
	}
	frontend := t.TempDir()
	if err := os.WriteFile(filepath.Join(frontend, "index.html"), []byte("portal"), 0600); err != nil {
		t.Fatal(err)
	}
	api, err := NewRelayAPI(server, policy.NewStore(), nil, path, "admin-test", frontend, types.PolicySettings{})
	if err == nil {
		t.Cleanup(func() { _ = api.close() })
	}
	return api, server, err
}

func checkMigratedIdentitySnapshot(t *testing.T, api *RelayAPI) {
	t.Helper()
	if !api.policies.Snapshot().IsBanned(types.NewServiceIdentityKey("blocked", "addr")) || api.policies.Snapshot().Access(types.NewServiceIdentityKey("allowed", "addr")) != types.LeaseRoutable {
		t.Fatal("identity policy lost during migration")
	}
}

func checkMigratedPolicyFile(t *testing.T, path string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		t.Fatal(err)
	}
	if _, ok := fields["banned_ips"]; ok {
		t.Fatal("legacy bans remain persisted")
	}
}

func checkRemovedIPEndpoints(t *testing.T, api *RelayAPI) {
	t.Helper()
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		req := httptest.NewRequest(method, "/api/policy/ips", nil)
		req.Header.Set("Authorization", "Bearer admin-test")
		response := httptest.NewRecorder()
		api.Handler().ServeHTTP(response, req)
		if response.Code != http.StatusNotFound {
			t.Fatalf("removed IP policy endpoint: %d", response.Code)
		}
		var envelope types.APIEnvelope[any]
		if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil || envelope.OK || envelope.Error == nil || envelope.Error.Code != types.APIErrorCodeNotFound {
			t.Fatalf("removed IP policy endpoint envelope = %+v (err=%v, body=%s)", envelope, err, response.Body.String())
		}
	}
}

func TestLegacyIPBanMigrationPreservesIdentityPolicy(t *testing.T) {
	api, server, err := newTestRelayAPI(t, `{"approval_mode":"manual","banned_ips":["127.0.0.1"],"banned_identity_keys":["blocked:addr"],"approved_identity_keys":["allowed:addr"]}`)
	if err != nil {
		t.Fatal(err)
	}
	checkMigratedIdentitySnapshot(t, api)
	checkMigratedPolicyFile(t, api.policyStatePath)
	restarted, err := NewRelayAPI(server, policy.NewStore(), nil, api.policyStatePath, "admin-test", api.frontendRoot.Name(), types.PolicySettings{})
	if err != nil {
		t.Fatalf("restart: %v", err)
	}
	t.Cleanup(func() { _ = restarted.close() })
	checkMigratedIdentitySnapshot(t, restarted)
	checkRemovedIPEndpoints(t, restarted)
}

func TestPolicyLoadNormalizesUnnormalizedIdentityKeys(t *testing.T) {
	api, server, err := newTestRelayAPI(t, `{"approval_mode":"manual","banned_identity_keys":["  Blocked : ADDR "],"approved_identity_keys":[" ALLOWED : addr "],"denied_identity_keys":["  DENIED : Key "],"identity_bps":{" Floody : Key ":1500,"floody:key":1500}}`)
	if err != nil {
		t.Fatal(err)
	}
	if !api.policies.Snapshot().IsBanned(types.NewServiceIdentityKey("blocked", "addr")) {
		t.Fatal("unnormalized ban not applied to canonical key")
	}
	if api.policies.Snapshot().Access(types.NewServiceIdentityKey("allowed", "addr")) != types.LeaseRoutable {
		t.Fatal("unnormalized approval not effective for canonical key")
	}
	if !api.policies.Snapshot().IsDenied(types.NewServiceIdentityKey("denied", "key")) {
		t.Fatal("unnormalized denial not applied to canonical key")
	}
	key := types.NewServiceIdentityKey("floody", "key")
	limits := api.policies.Snapshot().IdentityBPS
	if len(limits) != 1 || limits[key] != 1500 || server.BPSManager().IdentityBPS(key) != 1500 {
		t.Fatalf("identity_bps not normalized to canonical keys: %v", limits)
	}
}

func TestPolicyLoadRejectsMalformedIdentityKey(t *testing.T) {
	_, _, err := newTestRelayAPI(t, `{"identity_bps":{"no-separator":100}}`)
	if err == nil {
		t.Fatal("malformed identity key accepted at load")
	}
	if !strings.Contains(err.Error(), "identity_bps") || !strings.Contains(err.Error(), "no-separator") {
		t.Fatalf("load error %q must name the section and the offending key", err)
	}
}

func TestPolicyLoadRejectsConflictingIdentityBPSLimits(t *testing.T) {
	_, _, err := newTestRelayAPI(t, `{"identity_bps":{" Floody : Key ":1500,"floody:key":2000}}`)
	if err == nil {
		t.Fatal("conflicting canonical identity_bps limits accepted at load")
	}
	// Either raw spelling may surface as the conflicting entry depending on
	// map iteration order; the canonical key is named either way.
	if !strings.Contains(err.Error(), "identity_bps") || !strings.Contains(err.Error(), "floody:key") {
		t.Fatalf("load error %q must name the section and the canonical key", err)
	}
}

func TestAdminMutationRejectsMalformedIdentityKey(t *testing.T) {
	api, _, err := newTestRelayAPI(t, "")
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, types.PathPolicyLeases, strings.NewReader(`{"identity_key":"no-separator","is_banned":true}`))
	req.Header.Set("Authorization", "Bearer admin-test")
	response := httptest.NewRecorder()
	api.Handler().ServeHTTP(response, req)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("malformed identity key mutation: %d, want 400", response.Code)
	}
}

func TestServeLLMs(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/llms.txt", nil)
	rec := httptest.NewRecorder()

	serveLLMs(rec, req, "https://relay.example.com")

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", rec.Code)
	}
	body := rec.Body.String()
	for _, file := range []string{"install.sh", "install.ps1"} {
		if !strings.Contains(body, types.OfficialReleaseBaseURL+"/latest/download/"+file) ||
			strings.Contains(body, "https://relay.example.com/api/"+file) {
			t.Errorf("quick start must install %s from the publisher", file)
		}
	}
	if !strings.Contains(body, "--relays https://relay.example.com") {
		t.Error("quick start must expose through the selected relay")
	}
}

func TestUnknownInstallAssetReturnsJSONNotFound(t *testing.T) {
	api, _, err := newTestRelayAPI(t, "")
	if err != nil {
		t.Fatal(err)
	}
	handler := api.Handler()
	for _, slug := range []string{"unknown", "unknown.sha256"} {
		req := httptest.NewRequest(http.MethodGet, types.PathInstallBinPrefix+slug, nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound || !strings.HasPrefix(rec.Header().Get("Content-Type"), "application/json") {
			t.Fatalf("%s: status %d, headers %v", slug, rec.Code, rec.Header())
		}
		var envelope types.APIEnvelope[any]
		if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil || envelope.OK || envelope.Error == nil || envelope.Error.Code != types.APIErrorCodeNotFound {
			t.Fatalf("%s: expected not_found envelope, got %s (err=%v)", slug, rec.Body, err)
		}
	}
}

func TestServeInstallScript(t *testing.T) {
	for _, windows := range []bool{false, true} {
		releaseScript, name, contentType := installer.Script(windows)
		for _, method := range []string{http.MethodGet, http.MethodHead} {
			req := httptest.NewRequest(method, "/api/"+name+"?version="+types.ReleaseVersion, nil)
			rec := httptest.NewRecorder()
			serveInstallScript(rec, req, windows)
			if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != contentType {
				t.Fatalf("%s %s: status %d, headers %v", method, name, rec.Code, rec.Header())
			}
			expected := releaseScript
			if method == http.MethodHead {
				expected = ""
			}
			if rec.Body.String() != expected {
				t.Fatalf("%s %s returned different bytes from the release", method, name)
			}
			if !windows && strings.Contains(rec.Body.String(), "\r") {
				t.Errorf("install.sh output contains carriage returns (\\r)")
			}
		}
		req := httptest.NewRequest(http.MethodGet, "/api/"+name+"?version=v0.0.0", nil)
		rec := httptest.NewRecorder()
		serveInstallScript(rec, req, windows)
		if rec.Code != http.StatusConflict {
			t.Errorf("%s mismatched tag: status %d", name, rec.Code)
		}
	}
}

func TestAdminLoginRateLimitsBruteForceAttempts(t *testing.T) {
	api, _, err := newTestRelayAPI(t, "")
	if err != nil {
		t.Fatal(err)
	}
	handler := api.Handler()
	var limited bool
	for range 15 {
		req := httptest.NewRequest(http.MethodPost, types.PathAdminAuthLogin, strings.NewReader(`{"token":"wrong"}`))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = "203.0.113.44:5000"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code == http.StatusTooManyRequests {
			limited = rec.Header().Get("Retry-After") != ""
			break
		}
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("unexpected status = %d, body = %s", rec.Code, rec.Body.String())
		}
	}
	if !limited {
		t.Fatal("admin login source limit was not enforced")
	}
}

func TestAdminBearerEndpointsRateLimitFailedGuessesWithoutThrottlingValidPolls(t *testing.T) {
	for _, tc := range []struct {
		name   string
		path   string
		status int
	}{
		{name: "auth status", path: types.PathAdminAuthStatus, status: http.StatusOK},
		{name: "policy", path: types.PathPolicy, status: http.StatusUnauthorized},
		{name: "metrics", path: types.PathAdmin + "/metrics", status: http.StatusUnauthorized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api, _, err := newTestRelayAPI(t, "")
			if err != nil {
				t.Fatal(err)
			}
			handler := api.Handler()

			// Anonymous status probes and valid admin Bearer polling must not spend budget.
			for range 25 {
				anon := httptest.NewRequest(http.MethodGet, types.PathAdminAuthStatus, nil)
				anon.RemoteAddr = "203.0.113.10:5000"
				anonRec := httptest.NewRecorder()
				handler.ServeHTTP(anonRec, anon)
				if anonRec.Code != http.StatusOK {
					t.Fatalf("anonymous auth status = %d, body = %s", anonRec.Code, anonRec.Body.String())
				}

				valid := httptest.NewRequest(http.MethodGet, tc.path, nil)
				valid.Header.Set("Authorization", "Bearer admin-test")
				valid.RemoteAddr = "203.0.113.10:5000"
				validRec := httptest.NewRecorder()
				handler.ServeHTTP(validRec, valid)
				if validRec.Code != http.StatusOK {
					t.Fatalf("valid admin bearer poll on %s = %d, body = %s", tc.path, validRec.Code, validRec.Body.String())
				}
			}

			var limited bool
			for range 15 {
				req := httptest.NewRequest(http.MethodGet, tc.path, nil)
				req.Header.Set("Authorization", "Bearer wrong-token")
				req.RemoteAddr = "203.0.113.55:5000"
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, req)
				if rec.Code == http.StatusTooManyRequests {
					limited = rec.Header().Get("Retry-After") != ""
					break
				}
				if rec.Code != tc.status {
					t.Fatalf("unexpected status = %d, want %d (body = %s)", rec.Code, tc.status, rec.Body.String())
				}
			}
			if !limited {
				t.Fatalf("%s did not rate-limit repeated failed Bearer guesses", tc.path)
			}

			// A throttled source must stay blocked during cooldown even if a subsequent
			// guess carries the valid token, preventing an unlimited guessing oracle.
			probe := httptest.NewRequest(http.MethodGet, tc.path, nil)
			probe.Header.Set("Authorization", "Bearer admin-test")
			probe.RemoteAddr = "203.0.113.55:5000"
			probeRec := httptest.NewRecorder()
			handler.ServeHTTP(probeRec, probe)
			if probeRec.Code != http.StatusTooManyRequests {
				t.Fatalf("%s allowed valid token from throttled source during cooldown: status=%d", tc.path, probeRec.Code)
			}
		})
	}

	// Global failed-guess saturation across attacker IPs must still accumulate
	// per-source lockout while allowing a clean admin IP to use its valid token.
	t.Run("global saturation preserves clean admin and locks out third attacker", func(t *testing.T) {
		api, _, err := newTestRelayAPI(t, "")
		if err != nil {
			t.Fatal(err)
		}
		handler := api.Handler()
		for _, attacker := range []string{"203.0.113.61:5000", "203.0.113.62:5000"} {
			for range 10 {
				req := httptest.NewRequest(http.MethodGet, types.PathPolicy, nil)
				req.Header.Set("Authorization", "Bearer wrong-token")
				req.RemoteAddr = attacker
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, req)
			}
		}

		// Clean admin IP still authenticates despite global login saturation.
		adminReq := httptest.NewRequest(http.MethodGet, types.PathPolicy, nil)
		adminReq.Header.Set("Authorization", "Bearer admin-test")
		adminReq.RemoteAddr = "203.0.113.10:5000"
		adminRec := httptest.NewRecorder()
		handler.ServeHTTP(adminRec, adminReq)
		if adminRec.Code != http.StatusOK {
			t.Fatalf("clean admin DoS'd by external failed-auth flood: status=%d", adminRec.Code)
		}

		// Third attacker gets 429 on wrong guesses immediately and cannot probe valid tokens after 10 failures.
		for range 11 {
			req := httptest.NewRequest(http.MethodGet, types.PathPolicy, nil)
			req.Header.Set("Authorization", "Bearer wrong-token")
			req.RemoteAddr = "203.0.113.63:5000"
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusTooManyRequests {
				t.Fatalf("third attacker during global saturation got %d, want 429", rec.Code)
			}
		}
		oracle := httptest.NewRequest(http.MethodGet, types.PathPolicy, nil)
		oracle.Header.Set("Authorization", "Bearer admin-test")
		oracle.RemoteAddr = "203.0.113.63:5000"
		oracleRec := httptest.NewRecorder()
		handler.ServeHTTP(oracleRec, oracle)
		if oracleRec.Code != http.StatusTooManyRequests {
			t.Fatalf("third attacker bypassed per-source lockout under global saturation: status=%d", oracleRec.Code)
		}
	})
}

func TestAdminTokenSurvivesGuessesOfOthers(t *testing.T) {
	const proxy, token = "172.31.240.2:5000", "0123456789abcdef0123456789abcdef"
	request := func(h http.Handler, method, path, bearer, body, source string) int {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if bearer != "" {
			req.Header.Set("Authorization", bearer)
		}
		req.RemoteAddr = source
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	newHandler := func(t *testing.T) http.Handler {
		api, _, err := newTestRelayAPI(t, "")
		if err != nil {
			t.Fatal(err)
		}
		api.adminToken = token
		return api.Handler()
	}

	// Behind a TCP proxy, every visitor and the admin share one address.
	t.Run("shared address", func(t *testing.T) {
		h := newHandler(t)
		for range 50 {
			request(h, http.MethodGet, types.PathPolicy, "Bearer wrong", "", proxy)
			request(h, http.MethodPost, types.PathAdminAuthLogin, "", `{"token":"wrong"}`, proxy)
		}
		if code := request(h, http.MethodGet, types.PathPolicy, "Bearer wrong", "", proxy); code != http.StatusTooManyRequests {
			t.Fatalf("wrong token after 100 guesses = %d, want 429", code)
		}
		if code := request(h, http.MethodGet, types.PathPolicy, "Bearer "+token, "", proxy); code != http.StatusOK {
			t.Fatalf("valid bearer token = %d, want 200", code)
		}
		if code := request(h, http.MethodPost, types.PathAdminAuthLogin, "", `{"token":"`+token+`"}`, proxy); code != http.StatusOK {
			t.Fatalf("valid login = %d, want 200", code)
		}
	})
	t.Run("credentials that are not admin tokens", func(t *testing.T) {
		h := newHandler(t)
		for range 50 {
			if code := request(h, http.MethodGet, types.PathAdminAuthStatus, "Basic eDp5", "", proxy); code != http.StatusOK {
				t.Fatalf("auth status with Basic credentials = %d, want 200", code)
			}
		}
	})
	// A short token can be guessed, so its source stays blocked, but guesses
	// from other addresses must not block a login from a clean one.
	t.Run("login during global saturation", func(t *testing.T) {
		api, _, err := newTestRelayAPI(t, "")
		if err != nil {
			t.Fatal(err)
		}
		h := api.Handler()
		for i := range 60 {
			request(h, http.MethodPost, types.PathAdminAuthLogin, "", `{"token":"wrong"}`, fmt.Sprintf("203.0.113.%d:5000", i%6+1))
		}
		if code := request(h, http.MethodPost, types.PathAdminAuthLogin, "", `{"token":"admin-test"}`, "198.51.100.7:5000"); code != http.StatusOK {
			t.Fatalf("login from a clean address = %d, want 200", code)
		}
		if code := request(h, http.MethodPost, types.PathAdminAuthLogin, "", `{"token":"admin-test"}`, "203.0.113.1:5000"); code != http.StatusTooManyRequests {
			t.Fatalf("short token from a throttled address = %d, want 429", code)
		}
	})
}
