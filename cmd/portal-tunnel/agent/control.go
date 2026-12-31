package agent

import (
	"cmp"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/gosuda/portal-tunnel/v2/cmd/portal-tunnel/gateway"
	"github.com/gosuda/portal-tunnel/v2/portal/identity"
	"github.com/gosuda/portal-tunnel/v2/sdk/appauth"
	"github.com/gosuda/portal-tunnel/v2/types"
	"github.com/gosuda/portal-tunnel/v2/utils"
)

var (
	errStateDirIsRequired             = errors.New("state dir is required")
	errAgentEndpointStateIsIncomplete = errors.New("agent endpoint state is incomplete")
)

const (
	controlRequestBodyLimit = 8 << 10
	endpointFilename        = "agent-endpoint.json"
	agentCookieName         = "portal_agent"
)

var (
	ErrNotRunning     = errors.New("portal agent is not running")
	controlHTTPClient = utils.NewHTTPClient(utils.WithHTTPTimeout(5 * time.Second))
)

type endpoint struct {
	ControlAddr string `json:"control_addr"`
	Token       string `json:"token"`
}

type controlHandler struct {
	manager            *manager
	token              string
	auth               *walletAuthenticator
	shutdown           func()
	authority          string
	localhostAuthority string
}

func (s *controlHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !s.trustedLocalRequest(r) {
		utils.WriteAPIError(w, http.StatusForbidden, types.APIErrorCodeUnauthorized, "untrusted agent request origin")
		return
	}
	if s.serveWalletAuth(w, r) {
		return
	}
	creds := s.controlCredentials(r)
	if !creds.bearer && (!creds.walletOK || r.URL.Path != types.PathAgentStatus) {
		utils.WriteAPIError(w, http.StatusUnauthorized, types.APIErrorCodeUnauthorized, "unauthorized")
		return
	}
	switch {
	case r.URL.Path == types.PathAgentStatus:
		s.serveStatus(w, r, creds)
	case r.URL.Path == types.PathAgentShutdown:
		s.serveShutdown(w, r)
	case r.URL.Path == types.PathAgentTunnels:
		s.serveAddTunnel(w, r)
	case strings.HasPrefix(r.URL.Path, types.PathAgentTunnelsPrefix):
		s.serveTunnel(w, r)
	default:
		utils.WriteAPIError(w, http.StatusNotFound, types.APIErrorCodeNotFound, "not found")
	}
}

type controlCredentials struct {
	bearer   bool
	wallet   string
	walletOK bool
}

func (s *controlHandler) controlCredentials(r *http.Request) controlCredentials {
	bearerAuthenticated := bearerTokenAllowed(r.Header.Get("Authorization"), s.token)
	walletAddress, walletAuthenticated := s.authenticatedWallet(r)
	return controlCredentials{
		bearer:   bearerAuthenticated,
		wallet:   walletAddress,
		walletOK: walletAuthenticated,
	}
}

func bearerTokenAllowed(header, expected string) bool {
	parts := strings.Fields(header)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return false
	}
	token := strings.TrimSpace(parts[1])
	expected = strings.TrimSpace(expected)
	if token == "" || expected == "" || len(token) != len(expected) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(token), []byte(expected)) == 1
}

func (s *controlHandler) trustedLocalRequest(r *http.Request) bool {
	if s.authority == "" || r.Host == "" {
		return false
	}
	if r.Host != s.authority && r.Host != s.localhostAuthority {
		return false
	}
	origins := r.Header.Values("Origin")
	if len(origins) == 0 {
		return true
	}
	if len(origins) != 1 {
		return false
	}
	scheme := "http://"
	if r.TLS != nil {
		scheme = "https://"
	}
	return origins[0] == scheme+r.Host
}

func (s *controlHandler) serveWalletAuth(w http.ResponseWriter, r *http.Request) bool {
	switch r.URL.Path {
	case types.PathAgentAuthChallenge:
		s.serveAuthChallenge(w, r)
	case types.PathAgentAuthLogin:
		s.serveAuthLogin(w, r)
	case types.PathAgentAuthLogout:
		s.serveAuthLogout(w, r)
	case types.PathAgentAuthStatus:
		s.serveAuthStatus(w, r)
	default:
		return false
	}
	return true
}

func (s *controlHandler) authenticatedWallet(r *http.Request) (string, bool) {
	if s == nil || s.auth == nil {
		return "", false
	}
	cookie, err := r.Cookie(agentCookieName)
	if err != nil {
		return "", false
	}
	return s.auth.validateSession(cookie.Value)
}

func agentAuthDomain(r *http.Request) string {
	domain := strings.TrimSpace(r.Host)
	if domain != "" {
		return domain
	}
	return "localhost"
}

func agentAuthURI(r *http.Request, endpointPath string) string {
	scheme := "https"
	if r.TLS == nil {
		scheme = "http"
	}
	return (&url.URL{
		Scheme: scheme,
		Host:   agentAuthDomain(r),
		Path:   endpointPath,
	}).String()
}

func Status(ctx context.Context, stateDir string) (AgentStatusResponse, error) {
	var status AgentStatusResponse
	err := controlRequest(ctx, stateDir, http.MethodGet, types.PathAgentStatus, nil, &status)
	return status, err
}

func Shutdown(ctx context.Context, stateDir string) error {
	return controlRequest(ctx, stateDir, http.MethodPost, types.PathAgentShutdown, nil, nil)
}

func AddTunnel(ctx context.Context, stateDir string, req AgentTunnelRequest) error {
	req.X402FacilitatorToken = cmp.Or(strings.TrimSpace(req.X402FacilitatorToken), strings.TrimSpace(req.FacilitatorToken))
	return controlRequest(ctx, stateDir, http.MethodPost, types.PathAgentTunnels, req, nil)
}

func DeleteTunnel(ctx context.Context, stateDir, tunnelID string) error {
	path := types.PathAgentTunnelsPrefix + url.PathEscape(tunnelID)
	return controlRequest(ctx, stateDir, http.MethodDelete, path, nil, nil)
}

func ConnectRelay(ctx context.Context, stateDir, tunnelID, relayURL string) error {
	path := types.PathAgentTunnelsPrefix + url.PathEscape(tunnelID) + "/relays"
	return controlRequest(ctx, stateDir, http.MethodPost, path, AgentRelayRequest{RelayURL: relayURL}, nil)
}

func DisconnectRelay(ctx context.Context, stateDir, tunnelID, relayURL string) error {
	path := types.PathAgentTunnelsPrefix + url.PathEscape(tunnelID) + "/relays"
	return controlRequest(ctx, stateDir, http.MethodDelete, path, AgentRelayRequest{RelayURL: relayURL}, nil)
}

func UpdateTunnel(ctx context.Context, stateDir, tunnelID string, req AgentTunnelUpdateRequest) error {
	path := types.PathAgentTunnelsPrefix + url.PathEscape(tunnelID)
	return controlRequest(ctx, stateDir, http.MethodPatch, path, req, nil)
}

func controlRequest(ctx context.Context, stateDir, method, path string, payload any, out any) error {
	stateDir = strings.TrimSpace(stateDir)
	if stateDir == "" {
		return errStateDirIsRequired
	}
	var endpoint endpoint
	if err := utils.ReadJSONFile(filepath.Join(stateDir, endpointFilename), &endpoint); err != nil {
		if os.IsNotExist(err) {
			return ErrNotRunning
		}
		if runtime.GOOS == "windows" && os.IsPermission(err) {
			return fmt.Errorf("read agent endpoint: %w; run the CLI from an elevated terminal to control a Windows service", err)
		}
		return err
	}
	if strings.TrimSpace(endpoint.ControlAddr) == "" || strings.TrimSpace(endpoint.Token) == "" {
		return errAgentEndpointStateIsIncomplete
	}
	baseURL, err := url.Parse("http://" + endpoint.ControlAddr)
	if err != nil {
		return err
	}
	headers := http.Header{"Authorization": []string{"Bearer " + endpoint.Token}}
	err = utils.HTTPDoAPIPath(ctx, controlHTTPClient, baseURL, method, path, payload, headers, out)
	if controlDialError(err) {
		return ErrNotRunning
	}
	return err
}

func controlDialError(err error) bool {
	var opErr *net.OpError
	return errors.As(err, &opErr) && opErr.Op == "dial"
}

func (s *controlHandler) serveStatus(w http.ResponseWriter, r *http.Request, creds controlCredentials) {
	if !utils.RequireMethod(w, r, http.MethodGet) {
		return
	}
	status := s.manager.Snapshot()
	if creds.walletOK {
		status.WalletAddress = creds.wallet
	}
	if !creds.bearer {
		status.ConfigPath = ""
		for i := range status.Tunnels {
			tunnel := &status.Tunnels[i]
			tunnel.Serve = ""
			tunnel.InspectorURL = ""
			tunnel.Allow, tunnel.EmailList = nil, nil
			tunnel.OIDCConfig, tunnel.AuthOIDCClientSecretSet = appauth.OIDCConfig{}, false
			tunnel.SAMLConfig = appauth.SAMLConfig{}
			tunnel.EmailConfig, tunnel.AuthSMTPPasswordSet = appauth.EmailConfig{}, false
			tunnel.X402Config, tunnel.X402FacilitatorTokenSet = gateway.X402Config{}, false
			if tunnel.Provider == appauth.ProviderEmail && tunnel.AuthProviderError != "" {
				tunnel.AuthProviderError = "smtp server check failed"
			}
		}
	}
	utils.WriteAPIData(w, http.StatusOK, status)
}

func (s *controlHandler) serveShutdown(w http.ResponseWriter, r *http.Request) {
	if !utils.RequireMethod(w, r, http.MethodPost) {
		return
	}
	utils.WriteAPIData(w, http.StatusAccepted, map[string]bool{"accepted": true})
	if s.shutdown != nil {
		go s.shutdown()
	}
}

func (s *controlHandler) serveAddTunnel(w http.ResponseWriter, r *http.Request) {
	if !utils.RequireMethod(w, r, http.MethodPost) {
		return
	}
	req, ok := utils.DecodeJSONRequest[AgentTunnelRequest](w, r, controlRequestBodyLimit)
	if !ok {
		return
	}
	if err := s.manager.AddTunnel(req); err != nil {
		utils.WriteAPIError(w, http.StatusBadRequest, types.APIErrorCodeInvalidRequest, err.Error())
		return
	}
	utils.WriteAPIData(w, http.StatusAccepted, map[string]bool{"accepted": true})
}

func (s *controlHandler) serveTunnel(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, types.PathAgentTunnelsPrefix)
	tunnelID, action, ok := strings.Cut(rest, "/")
	tunnelID, err := url.PathUnescape(tunnelID)
	if err != nil || strings.TrimSpace(tunnelID) == "" {
		utils.WriteAPIError(w, http.StatusBadRequest, types.APIErrorCodeInvalidRequest, "invalid tunnel id")
		return
	}
	if !ok {
		s.serveTunnelConfig(w, r, tunnelID)
		return
	}
	if action != "relays" {
		utils.WriteAPIError(w, http.StatusNotFound, types.APIErrorCodeNotFound, "not found")
		return
	}
	s.serveTunnelRelays(w, r, tunnelID)
}

func (s *controlHandler) serveTunnelRelays(w http.ResponseWriter, r *http.Request, tunnelID string) {
	if r.Method != http.MethodPost && r.Method != http.MethodDelete {
		utils.MethodNotAllowedError().Write(w)
		return
	}
	req, ok := utils.DecodeJSONRequest[AgentRelayRequest](w, r, controlRequestBodyLimit)
	if !ok {
		return
	}
	var err error
	if r.Method == http.MethodPost {
		err = s.manager.ConnectRelay(tunnelID, req.RelayURL)
	} else {
		err = s.manager.DisconnectRelay(tunnelID, req.RelayURL)
	}
	if err != nil {
		utils.WriteAPIError(w, http.StatusBadRequest, types.APIErrorCodeInvalidRequest, err.Error())
		return
	}
	utils.WriteAPIData(w, http.StatusAccepted, map[string]bool{"accepted": true})
}

func (s *controlHandler) serveTunnelConfig(w http.ResponseWriter, r *http.Request, tunnelID string) {
	switch r.Method {
	case http.MethodDelete:
		if err := s.manager.DeleteTunnel(tunnelID); err != nil {
			utils.WriteAPIError(w, http.StatusBadRequest, types.APIErrorCodeInvalidRequest, err.Error())
			return
		}
	case http.MethodPatch:
		req, ok := utils.DecodeJSONRequest[AgentTunnelUpdateRequest](w, r, controlRequestBodyLimit)
		if !ok {
			return
		}
		if err := s.manager.UpdateTunnel(tunnelID, req); err != nil {
			utils.WriteAPIError(w, http.StatusBadRequest, types.APIErrorCodeInvalidRequest, err.Error())
			return
		}
	default:
		utils.MethodNotAllowedError().Write(w)
		return
	}
	utils.WriteAPIData(w, http.StatusAccepted, map[string]bool{"accepted": true})
}

func (s *controlHandler) serveAuthChallenge(w http.ResponseWriter, r *http.Request) {
	if !utils.RequireMethod(w, r, http.MethodPost) {
		return
	}
	req, ok := utils.DecodeJSONRequest[types.WalletAuthChallengeRequest](w, r, controlRequestBodyLimit)
	if !ok {
		return
	}
	resp, err := s.auth.issueChallenge(req, agentAuthDomain(r), agentAuthURI(r, types.PathAgentAuthLogin), time.Now().UTC())
	if err != nil {
		writeAgentWalletAuthError(w, err)
		return
	}
	utils.WriteAPIData(w, http.StatusCreated, resp)
}

func (s *controlHandler) serveAuthLogin(w http.ResponseWriter, r *http.Request) {
	if !utils.RequireMethod(w, r, http.MethodPost) {
		return
	}
	req, ok := utils.DecodeJSONRequest[types.WalletAuthLoginRequest](w, r, controlRequestBodyLimit)
	if !ok {
		return
	}
	token, walletAddress, err := s.auth.login(req, agentAuthDomain(r), time.Now().UTC())
	if err != nil {
		writeAgentWalletAuthError(w, err)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     agentCookieName,
		Value:    token,
		Path:     types.PathAgentPrefix,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   86400,
	})
	utils.WriteAPIData(w, http.StatusOK, types.WalletAuthLoginResponse{WalletAddress: walletAddress})
}

func (s *controlHandler) serveAuthLogout(w http.ResponseWriter, r *http.Request) {
	if !utils.RequireMethod(w, r, http.MethodPost) {
		return
	}
	if cookie, err := r.Cookie(agentCookieName); err == nil && cookie.Value != "" {
		s.auth.deleteSession(cookie.Value)
	}
	http.SetCookie(w, &http.Cookie{
		Name:     agentCookieName,
		Value:    "",
		Path:     types.PathAgentPrefix,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
	utils.WriteAPIData(w, http.StatusOK, map[string]any{})
}

func (s *controlHandler) serveAuthStatus(w http.ResponseWriter, r *http.Request) {
	if !utils.RequireMethod(w, r, http.MethodGet) {
		return
	}
	walletAddress, authenticated := s.authenticatedWallet(r)
	utils.WriteAPIData(w, http.StatusOK, types.WalletAuthStatusResponse{
		Authenticated: authenticated,
		WalletAddress: walletAddress,
	})
}

func writeAgentWalletAuthError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, identity.ErrSIWEUnauthorized):
		utils.WriteAPIError(w, http.StatusForbidden, types.APIErrorCodeUnauthorized, err.Error())
	case errors.Is(err, identity.ErrSIWEChallengeNotFound), errors.Is(err, identity.ErrSIWEChallengeExpired), errors.Is(err, identity.ErrSIWEChallengeInvalid), errors.Is(err, identity.ErrSIWEInvalidSignature):
		utils.WriteAPIError(w, http.StatusUnauthorized, types.APIErrorCodeUnauthorized, err.Error())
	default:
		utils.WriteAPIError(w, http.StatusBadRequest, types.APIErrorCodeInvalidRequest, err.Error())
	}
}
