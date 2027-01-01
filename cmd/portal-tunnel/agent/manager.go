package agent

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog/log"
	"golang.org/x/sync/errgroup"

	"github.com/gosuda/portal-tunnel/v2/cmd/portal-tunnel/tunnel"
	"github.com/gosuda/portal-tunnel/v2/sdk"
	"github.com/gosuda/portal-tunnel/v2/sdk/appauth"
	"github.com/gosuda/portal-tunnel/v2/utils"
)

var (
	errTunnelUpdateRequiresLeastOneField  = errors.New("tunnel update requires at least one field")
	errMaxActiveRelaysMustPositiveInteger = errors.New("max_active_relays must be a positive integer")
	errAuthEmptyWhichTurnsSignOff         = errors.New("auth is empty, which turns sign-in off: leave out the other auth fields")
	errTunnelNameIsRequired               = errors.New("tunnel name is required")
	errTunnelIsNotRunning                 = errors.New("tunnel is not running")
)

type manager struct {
	controlAddr string

	configMu sync.Mutex

	mu      sync.RWMutex
	cfg     Config
	tunnels map[string]*managedTunnel
	rootCtx context.Context
}

func newManager(cfg Config, controlAddr string) *manager {
	manager := &manager{
		controlAddr: controlAddr,
		cfg:         cfg,
		tunnels:     make(map[string]*managedTunnel, len(cfg.Tunnels)),
		rootCtx:     context.Background(),
	}
	for _, tunnelCfg := range cfg.Tunnels {
		manager.tunnels[tunnelCfg.ID] = &managedTunnel{cfg: tunnelCfg}
	}
	return manager
}

func (m *manager) Start(ctx context.Context) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.rootCtx = ctx
	for _, tunnel := range m.tunnels {
		tunnel.Start(ctx)
	}
}

func (m *manager) Stop(ctx context.Context) error {
	m.mu.RLock()
	tunnels := slices.Collect(maps.Values(m.tunnels))
	m.mu.RUnlock()
	return stopTunnels(ctx, tunnels)
}

func stopTunnels(ctx context.Context, tunnels []*managedTunnel) error {
	var stops errgroup.Group
	for _, tunnel := range tunnels {
		stops.Go(func() error { return tunnel.Stop(ctx) })
	}
	return stops.Wait()
}

func (m *manager) ConnectRelay(id, relayURL string) error {
	id = strings.TrimSpace(id)
	if err := validateAgentPathComponent("tunnel id", id); err != nil {
		return err
	}

	m.mu.RLock()
	tunnel := m.tunnels[id]
	m.mu.RUnlock()
	if tunnel == nil {
		return fmt.Errorf("tunnel %q not found", id)
	}
	return tunnel.ConnectRelay(relayURL)
}

func (m *manager) DisconnectRelay(id, relayURL string) error {
	id = strings.TrimSpace(id)
	if err := validateAgentPathComponent("tunnel id", id); err != nil {
		return err
	}

	m.mu.RLock()
	tunnel := m.tunnels[id]
	m.mu.RUnlock()
	if tunnel == nil {
		return fmt.Errorf("tunnel %q not found", id)
	}
	return tunnel.DisconnectRelay(relayURL)
}

func (m *manager) UpdateTunnel(id string, req AgentTunnelUpdateRequest) error {
	if req.Empty() {
		return errTunnelUpdateRequiresLeastOneField
	}
	return m.updateTunnelConfig(id, func(tunnel *TunnelConfig) error {
		if err := applyTunnelMaxRelays(tunnel, req.MaxActiveRelays); err != nil {
			return err
		}
		if err := applyTunnelMetadata(tunnel, req.Metadata); err != nil {
			return err
		}
		if req.X402FacilitatorToken != nil {
			tunnel.FacilitatorToken = strings.TrimSpace(*req.X402FacilitatorToken)
		}
		return req.applyAuth(&tunnel.AuthConfig)
	})
}

func applyTunnelMaxRelays(tunnel *TunnelConfig, maxRelays *int) error {
	if maxRelays == nil {
		return nil
	}
	if *maxRelays <= 0 {
		return errMaxActiveRelaysMustPositiveInteger
	}
	tunnel.MaxActiveRelays = *maxRelays
	return nil
}

func applyTunnelMetadata(tunnel *TunnelConfig, metadata *AgentMetadataRequest) error {
	if metadata == nil {
		return nil
	}
	if metadata.Description != nil {
		tunnel.Description = *metadata.Description
	}
	if metadata.Owner != nil {
		tunnel.Owner = *metadata.Owner
	}
	if metadata.Thumbnail != nil {
		tunnel.Thumbnail = *metadata.Thumbnail
	}
	if metadata.Tags != nil {
		tunnel.Tags = *metadata.Tags
	}
	if metadata.Hide != nil {
		tunnel.Hide = *metadata.Hide
	}
	return nil
}

func (m *manager) AddTunnel(req AgentTunnelRequest) error {
	m.configMu.Lock()
	defer m.configMu.Unlock()

	cfg, path, mode, err := m.loadConfigDocument()
	if err != nil {
		return err
	}
	tunnelCfg, err := newTunnelConfig(req)
	if err != nil {
		return err
	}
	if slices.ContainsFunc(cfg.Tunnels, func(tunnel TunnelConfig) bool { return tunnel.ID == tunnelCfg.ID }) {
		return fmt.Errorf("tunnel %q already exists", tunnelCfg.ID)
	}
	cfg.Tunnels = append(cfg.Tunnels, tunnelCfg)
	if err := cfg.normalize(path); err != nil {
		return err
	}
	return m.writeConfigAndApply(path, mode, cfg)
}

func newTunnelConfig(req AgentTunnelRequest) (TunnelConfig, error) {
	id := strings.TrimSpace(req.ID)
	name := strings.TrimSpace(req.Name)
	id = cmp.Or(id, AgentTunnelID(name))
	if id == "" {
		return TunnelConfig{}, errTunnelNameIsRequired
	}
	if err := validateAgentPathComponent("tunnel id", id); err != nil {
		return TunnelConfig{}, err
	}
	target := strings.TrimSpace(req.TargetAddr)
	if target == "" && strings.TrimSpace(req.Serve) == "" && len(req.HTTPRoutes) == 0 {
		target = defaultTargetAddr
	}
	x402 := req.X402Config
	x402.FacilitatorToken = cmp.Or(strings.TrimSpace(req.X402FacilitatorToken), strings.TrimSpace(x402.FacilitatorToken))
	return TunnelConfig{ID: id, Config: tunnel.Config{
		Name:                cmp.Or(name, id),
		TargetAddr:          target,
		Serve:               req.Serve,
		HTTPRoutes:          req.HTTPRoutes,
		StripRequestHeaders: req.StripRequestHeaders,
		Inspect:             req.Inspect,
		InspectBodies:       req.InspectBodies,
		RelayURLs:           req.RelayURLs,
		Discovery:           req.Discovery,
		Overlay:             req.Overlay,
		OverlayRequire:      req.OverlayRequire,
		Direct:              req.Direct,
		DirectRelayedOnly:   req.DirectRelayedOnly,
		Replica:             req.Replica,
		MaxActiveRelays:     req.MaxActiveRelays,
		AuthConfig:          req.AuthConfig,
		X402Config:          x402,
	}}, nil
}

func AgentTunnelID(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	var out strings.Builder
	dash := false
	for _, r := range name {
		if invalidAgentPathComponentRune(r) {
			if out.Len() > 0 && !dash {
				out.WriteByte('-')
				dash = true
			}
			continue
		}
		out.WriteRune(r)
		dash = false
	}
	return strings.Trim(out.String(), "-")
}

func (m *manager) updateTunnelConfig(id string, update func(*TunnelConfig) error) error {
	id = strings.TrimSpace(id)
	if err := validateAgentPathComponent("tunnel id", id); err != nil {
		return err
	}

	m.configMu.Lock()
	defer m.configMu.Unlock()

	cfg, path, mode, err := m.loadConfigDocument()
	if err != nil {
		return err
	}
	index := slices.IndexFunc(cfg.Tunnels, func(tunnel TunnelConfig) bool { return tunnel.ID == id })
	if index < 0 {
		return fmt.Errorf("tunnel %q not found", id)
	}
	before := cfg.Tunnels[index]
	if err := update(&cfg.Tunnels[index]); err != nil {
		return err
	}
	if err := cfg.normalize(path); err != nil {
		return err
	}
	if reflect.DeepEqual(before, cfg.Tunnels[index]) {
		// An idempotent PATCH is not a reload of other edits on disk. Only a
		// pending stop of this tunnel requires us to finish the transition.
		m.mu.RLock()
		tunnel := m.tunnels[id]
		m.mu.RUnlock()
		if tunnel == nil {
			return nil
		}
		if _, stopping := tunnel.configForUpdate(); !stopping {
			return nil
		}
	}
	return m.writeConfigAndApply(path, mode, cfg)
}

func (m *manager) DeleteTunnel(id string) error {
	id = strings.TrimSpace(id)
	if err := validateAgentPathComponent("tunnel id", id); err != nil {
		return err
	}

	m.configMu.Lock()
	defer m.configMu.Unlock()

	cfg, path, mode, err := m.loadConfigDocument()
	if err != nil {
		return err
	}

	index := slices.IndexFunc(cfg.Tunnels, func(tunnel TunnelConfig) bool { return tunnel.ID == id })
	if index < 0 {
		return fmt.Errorf("tunnel %q not found", id)
	}
	cfg.Tunnels = slices.Delete(cfg.Tunnels, index, index+1)
	return m.writeConfigAndApply(path, mode, cfg)
}

func (m *manager) loadConfigDocument() (Config, string, os.FileMode, error) {
	m.mu.RLock()
	configPath := m.cfg.sourcePath
	m.mu.RUnlock()
	return loadConfigDocument(configPath)
}

func (m *manager) writeConfigAndApply(path string, mode os.FileMode, cfg Config) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	next := make(map[string]TunnelConfig, len(cfg.Tunnels))
	for _, tunnelCfg := range cfg.Tunnels {
		next[tunnelCfg.ID] = tunnelCfg
	}

	// Keep the old handles and settings visible until every retiring runtime
	// has joined. A retry must join even if it restores the original settings.
	var toStop, toUpdate []*managedTunnel
	m.mu.RLock()
	root := m.rootCtx
	if err := root.Err(); err != nil {
		m.mu.RUnlock()
		return err
	}
	for id, tunnel := range m.tunnels {
		desired, keep := next[id]
		current, stopping := tunnel.configForUpdate()
		if !keep || stopping {
			toStop = append(toStop, tunnel)
			continue
		}
		if reflect.DeepEqual(current, desired) {
			delete(next, id)
			continue
		}
		current.LeaseMetadata = desired.LeaseMetadata
		current.MaxActiveRelays = desired.MaxActiveRelays
		if reflect.DeepEqual(current, desired) {
			toUpdate = append(toUpdate, tunnel)
		} else {
			toStop = append(toStop, tunnel)
		}
	}
	m.mu.RUnlock()

	// Publish beside the actual file without replacing a config symlink.
	// Relative settings still resolve against the configured source path.
	target, err := filepath.EvalSymlinks(path)
	if err != nil {
		return err
	}
	staged, err := stageConfigDocument(target, mode, cfg)
	if err != nil {
		return err
	}
	defer os.Remove(staged)

	if len(toStop) > 0 {
		ctx, cancel := context.WithTimeout(root, 15*time.Second)
		err := stopTunnels(ctx, toStop)
		cancel()
		if err != nil {
			return err
		}
	}

	// A failed join must not commit a change the caller can no longer retry.
	if err := root.Err(); err != nil {
		return err
	}
	if err := os.Rename(staged, target); err != nil {
		for _, tunnel := range toStop {
			tunnel.Start(root)
		}
		return err
	}

	// Persistence commits the request. Publish it even if shutdown raced
	// the write; Start refuses a canceled parent.
	m.mu.Lock()
	m.cfg = cfg
	for _, tunnel := range toStop {
		delete(m.tunnels, tunnel.cfg.ID)
	}
	for _, tunnel := range toUpdate {
		tunnel.mu.Lock()
		id := tunnel.cfg.ID
		tunnel.cfg = next[id]
		delete(next, id)
		tunnel.mu.Unlock()
	}
	for id, tunnelCfg := range next {
		tunnel := &managedTunnel{cfg: tunnelCfg}
		m.tunnels[id] = tunnel
		tunnel.Start(m.rootCtx)
	}
	m.mu.Unlock()

	for _, tunnel := range toUpdate {
		err = errors.Join(err, tunnel.updateSettings())
	}
	return err
}

func (m *manager) Snapshot() AgentStatusResponse {
	m.mu.RLock()
	configPath := m.cfg.sourcePath
	tunnels := slices.Collect(maps.Values(m.tunnels))
	m.mu.RUnlock()

	statuses := make([]AgentTunnelStatus, 0, len(tunnels))
	for _, tunnel := range tunnels {
		statuses = append(statuses, tunnel.Snapshot())
	}
	slices.SortFunc(statuses, func(a, b AgentTunnelStatus) int {
		return strings.Compare(a.ID, b.ID)
	})

	return AgentStatusResponse{
		ConfigPath:  configPath,
		ControlAddr: m.controlAddr,
		Tunnels:     statuses,
	}
}

const managedTunnelRetryInterval = 30 * time.Second

type managedTunnel struct {
	mu  sync.RWMutex
	cfg TunnelConfig

	cancel    context.CancelFunc
	done      chan struct{}
	runtime   *tunnel.Runtime
	lastError string
	address   string
}

func (t *managedTunnel) configForUpdate() (cfg TunnelConfig, stopping bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.cfg, t.done != nil && t.cancel == nil
}

func (t *managedTunnel) Start(parent context.Context) {
	if parent.Err() != nil {
		return
	}
	t.mu.Lock()
	if t.done != nil {
		select {
		case <-t.done:
		default:
			t.mu.Unlock()
			return
		}
	}
	ctx, cancel := context.WithCancel(parent)
	t.cancel = cancel
	t.done = make(chan struct{})
	done := t.done
	t.mu.Unlock()

	go func() {
		defer close(done)
		t.runLoop(ctx)
	}()
}

func (t *managedTunnel) Stop(ctx context.Context) error {
	t.mu.Lock()
	done := t.done
	id := t.cfg.ID
	if t.cancel != nil {
		t.cancel()
		t.cancel = nil
	}
	t.mu.Unlock()

	// A timeout ends this wait, not the runtime. Keep done for later joins.
	if done == nil {
		return nil
	}
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("stop tunnel %q: %w", id, ctx.Err())
	}
}

func (t *managedTunnel) ConnectRelay(relayURL string) error {
	t.mu.RLock()
	runtime := t.runtime
	t.mu.RUnlock()
	if runtime == nil {
		return errTunnelIsNotRunning
	}
	if runtime.Exposure == nil {
		return errors.New("tunnel is running in direct-only mode without a relay exposure")
	}
	return runtime.Exposure.AddRelay(relayURL)
}

func (t *managedTunnel) DisconnectRelay(relayURL string) error {
	t.mu.RLock()
	runtime := t.runtime
	t.mu.RUnlock()
	if runtime == nil {
		return errTunnelIsNotRunning
	}
	if runtime.Exposure == nil {
		return errors.New("tunnel is running in direct-only mode without a relay exposure")
	}
	return runtime.Exposure.RemoveRelay(relayURL)
}

func (t *managedTunnel) updateSettings() error {
	t.mu.RLock()
	runtime := t.runtime
	cfg := t.cfg
	t.mu.RUnlock()
	if runtime == nil {
		return nil
	}
	var errs []error
	errs = append(errs, runtime.UpdateMetadata(cfg.LeaseMetadata))
	if runtime.Exposure != nil {
		errs = append(errs, runtime.Exposure.SetMaxActiveRelays(cfg.RelayLimit()))
	}
	return errors.Join(errs...)
}

func (t *managedTunnel) Snapshot() AgentTunnelStatus {
	t.mu.RLock()
	cfg := t.cfg
	lastError := t.lastError
	runtime := t.runtime
	done := t.done
	address := t.address
	t.mu.RUnlock()
	return cfg.renderTunnelStatus(runtime, done, address, lastError)
}

func (cfg *TunnelConfig) effectiveFacilitatorToken() string {
	if token := strings.TrimSpace(cfg.FacilitatorToken); token != "" {
		return token
	}
	return strings.TrimSpace(os.Getenv("CSPR_CLOUD_API_KEY"))
}

func (cfg TunnelConfig) renderTunnelStatus(runtime *tunnel.Runtime, done chan struct{}, address, lastError string) AgentTunnelStatus {
	running := false
	if done != nil {
		select {
		case <-done:
		default:
			running = true
		}
	}

	state := "stopped"
	switch {
	case lastError != "":
		state = "error"
	case runtime != nil:
		state = "running"
	case running:
		state = "starting"
	}

	auth := cfg.AuthConfig
	status := AgentTunnelStatus{
		Address:                 address,
		ID:                      cfg.ID,
		Name:                    cfg.Name,
		State:                   state,
		TargetAddr:              cfg.TargetAddr,
		LastError:               lastError,
		Serve:                   cfg.Serve,
		Inspect:                 cfg.Inspect,
		InspectBodies:           cfg.InspectBodies,
		Discovery:               cfg.DiscoveryEnabled(),
		Overlay:                 cfg.Overlay,
		OverlayRequire:          cfg.OverlayRequire,
		Direct:                  cfg.Direct,
		DirectRelayedOnly:       cfg.DirectRelayedOnly,
		Replica:                 cfg.Replica,
		MaxActiveRelays:         cfg.RelayLimit(),
		Metadata:                cfg.Copy(),
		AuthConfig:              auth.Public(),
		AuthOIDCClientSecretSet: auth.OIDCClientSecret != "",
		AuthSMTPPasswordSet:     auth.SMTPPassword != "",
		X402Config:              cfg.X402Config,
		X402FacilitatorTokenSet: cfg.effectiveFacilitatorToken() != "",
	}
	status.Endpoints = slices.Clone(status.Endpoints)
	status.Options = maps.Clone(status.Options)
	status.HTTPRoutes = slices.Clone(cfg.HTTPRoutes)
	for i := range status.HTTPRoutes {
		status.HTTPRoutes[i].Methods = slices.Clone(status.HTTPRoutes[i].Methods)
	}
	attachTunnelLiveStatus(&status, cfg.Provider, cfg.RelayURLs, runtime)
	return status
}

func attachTunnelLiveStatus(status *AgentTunnelStatus, provider string, configured []string, runtime *tunnel.Runtime) {
	hasProviderCheck := provider == appauth.ProviderOIDC || provider == appauth.ProviderSAML || provider == appauth.ProviderEmail
	if runtime != nil && hasProviderCheck {
		checked, err := runtime.AuthProviderCheck()
		status.AuthProviderChecked = checked
		if err != nil {
			status.AuthProviderError = err.Error()
		}
	}
	if runtime != nil {
		status.InspectorURL = runtime.InspectorURL
		if runtime.Exposure != nil {
			status.Relays = agentRelayStatuses(runtime.Exposure.Relays(), configured)
		}
		if runtime.Direct != nil {
			status.DirectDestination = runtime.Direct.Destination()
			status.DirectStatement = runtime.CurrentDirectStatement()
		}
	}
}

// agentRelayStatuses reports the relays that the running tunnel uses, then
// the configured relays that it does not use because they were disconnected,
// so that a front end can connect them again.
func agentRelayStatuses(relays []sdk.RelayStatus, configured []string) []AgentRelayStatus {
	statuses := make([]AgentRelayStatus, 0, max(len(relays), len(configured)))
	for _, relay := range relays {
		aliasURL := ""
		if relay.State == sdk.RelayReady && !relay.Deselected {
			aliasURL = relay.AliasURL
		}
		var certificateError string
		if relay.CertificateError != nil {
			certificateError = relay.CertificateError.Error()
		}
		statuses = append(statuses, AgentRelayStatus{
			CertificateError: certificateError,
			RelayURL:         relay.RelayURL,
			PublicURL:        relay.PublicURL,
			AliasURL:         aliasURL,
			TCPAddr:          relay.TCPAddr,
			Version:          relay.Version,
			State:            relay.State,
			Failure:          relay.Failure,
			Approval:         relay.Approval,
		})
	}
	for _, relayURL := range configured {
		if !slices.ContainsFunc(relays, func(relay sdk.RelayStatus) bool { return relay.RelayURL == relayURL }) {
			statuses = append(statuses, AgentRelayStatus{RelayURL: relayURL, State: RelayDisconnected})
		}
	}
	return statuses
}

func (t *managedTunnel) runLoop(ctx context.Context) {
	for {
		err := t.runOnce(ctx)
		t.mu.Lock()
		t.runtime = nil
		if ctx.Err() != nil || errors.Is(err, context.Canceled) || err == nil {
			t.lastError = ""
		} else {
			t.lastError = err.Error()
		}
		t.mu.Unlock()

		if ctx.Err() != nil || errors.Is(err, context.Canceled) || err == nil {
			return
		}
		log.Warn().Err(err).Msg("managed tunnel stopped with error; retrying")
		if !utils.SleepOrDone(ctx, managedTunnelRetryInterval) {
			return
		}
	}
}

func (t *managedTunnel) runOnce(ctx context.Context) error {
	t.mu.Lock()
	cfg := t.cfg
	t.lastError = ""
	t.mu.Unlock()

	cfg.FacilitatorToken = cfg.effectiveFacilitatorToken()
	runtime, err := tunnel.Start(ctx, cfg.Config)
	if err != nil {
		return err
	}
	t.mu.Lock()
	t.runtime = runtime
	t.address = runtime.Identity.Address
	t.lastError = ""
	t.mu.Unlock()

	defer runtime.Close()
	err = runtime.Run(ctx)
	if ctx.Err() != nil || errors.Is(err, context.Canceled) {
		return ctx.Err()
	}
	return err
}
