package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/ironpark/ggui"
	"github.com/ironpark/ggui/platform"

	"github.com/gosuda/portal-tunnel/v2/cmd/portal-tunnel/agent"
	"github.com/gosuda/portal-tunnel/v2/cmd/portal-tunnel/gateway"
	"github.com/gosuda/portal-tunnel/v2/cmd/portal-tunnel/tunnel"
	"github.com/gosuda/portal-tunnel/v2/sdk"
	"github.com/gosuda/portal-tunnel/v2/sdk/appauth"
	"github.com/gosuda/portal-tunnel/v2/utils"
)

const (
	pollInterval   = 2 * time.Second
	requestTimeout = 15 * time.Second
	// setupTimeout covers portal agent run, which waits up to 30 s for the
	// agent that it starts to answer.
	setupTimeout = 45 * time.Second
	// portal agent stop allows 45 s for shutdown and service cleanup.
	stopTimeout  = 50 * time.Second
	startCommand = "portal agent run"
	// hiddenStartWait is how long the agent has to answer a desktop that
	// opened at login before the desktop notifies that it did not.
	hiddenStartWait = time.Minute
)

// openAtLoginOffered is whether the desktop offers to open at login. An app
// that Windows opens at login has no administrator rights, so it cannot read
// the agent service there.
const openAtLoginOffered = runtime.GOOS != "windows"

// connection is what the desktop knows of the agent.
type connection int

const (
	connecting connection = iota
	connected
	unreachable
	stopping
	stopped
)

// model is the desktop's state. The agent owns every tunnel: the model only
// keeps its last answer and the drafts of what the user asks of it. Its
// signals belong to the UI thread; agent calls run on goroutines and post
// their results back.
type model struct {
	stateDir string
	// configPath is the agent config that the setup creates when it is
	// missing and gives to portal agent run. It is "" when --state-dir names
	// an agent that the config does not describe, which the desktop cannot
	// set up.
	configPath string
	// cli is the portal CLI that starts and stops the agent, or "" when the desktop
	// found none.
	cli string
	// answered is whether the agent answered once, so that the window has a
	// last state to show while the agent is away. The UI thread owns it.
	answered bool
	// The UI drops polls that predate the last request's own status read.
	lastRequest   time.Time
	cancelRequest context.CancelFunc
	// agentArgs name the agent of this launch to the desktop that opens at
	// login.
	agentArgs []string
	// noticeAfter is when a desktop that opened at login notifies that the
	// agent did not answer, or zero. The UI thread owns it.
	noticeAfter time.Time

	Status     *ggui.StateValue[agent.AgentStatusResponse]
	Connection *ggui.StateValue[connection]
	AgentError *ggui.StateValue[string]
	Busy       *ggui.StateValue[bool]
	Problem    *ggui.StateValue[string]

	SettingUp *ggui.StateValue[bool]
	// SetupOpenAtLogin is whether the setup also has the desktop open at
	// login.
	SetupOpenAtLogin *ggui.StateValue[bool]
	OpenAtLogin      *ggui.StateValue[bool]
	// OtherConfig is the config or state directory that a later launch
	// named, which this window does not show.
	OtherConfig *ggui.StateValue[string]

	Adding      *ggui.StateValue[bool]
	AddAdvanced *ggui.StateValue[bool]
	Draft       *ggui.StateValue[tunnelDraft]
	FormError   *ggui.StateValue[string]

	Editing   *ggui.StateValue[string]
	Settings  *ggui.StateValue[settingsDraft]
	SigningIn *ggui.StateValue[string]
	SignIn    *ggui.StateValue[signInDraft]
}

func newModel(stateDir, configPath, cli string) *model {
	openAtLogin, _ := platform.OpenAtLogin(appID)
	return &model{
		stateDir:   stateDir,
		configPath: configPath,
		cli:        cli,
		// Polls repeat the same answer; only a different one repaints.
		Status:           ggui.State(agent.AgentStatusResponse{}).WithEqual(sameStatus),
		Connection:       ggui.State(connecting),
		AgentError:       ggui.State(""),
		Busy:             ggui.State(false),
		Problem:          ggui.State(""),
		SettingUp:        ggui.State(false),
		OtherConfig:      ggui.State(""),
		SetupOpenAtLogin: ggui.State(openAtLoginOffered),
		OpenAtLogin:      ggui.State(openAtLogin),
		Adding:           ggui.State(false),
		AddAdvanced:      ggui.State(false),
		Draft:            ggui.State(newTunnelDraft()),
		FormError:        ggui.State(""),
		Editing:          ggui.State(""),
		Settings:         ggui.State(settingsDraft{}),
		SigningIn:        ggui.State(""),
		SignIn:           ggui.State(signInDraft{}),
	}
}

func sameStatus(a, b agent.AgentStatusResponse) bool { return reflect.DeepEqual(a, b) }

// poll asks the agent for its status until port closes with the app. The
// agent may stop, start or restart at any time; each answer, or its absence,
// replaces what the window shows.
func (m *model) poll(port ggui.Port) {
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()
	for {
		started := time.Now()
		status, err := agent.Status(context.Background(), m.stateDir)
		if !port.Post(func(u ggui.UI) {
			if !u.Peek(m.Busy) && started.After(m.lastRequest) {
				m.apply(u, status, err)
			}
		}) {
			return
		}
		<-ticker.C
	}
}

// apply takes an answer of the agent, or the error of asking it. Without an
// answer the last status stays on screen, marked as out of date, so the user
// keeps their place and drafts until the agent is back.
func (m *model) apply(u ggui.UI, status agent.AgentStatusResponse, err error) {
	previous := u.Peek(m.Connection)
	if err != nil {
		if (previous == stopping || previous == stopped) && errors.Is(err, agent.ErrNotRunning) {
			u.Set(m.Connection, stopped)
			u.Set(m.AgentError, stoppedText)
			return
		}
		u.Set(m.Connection, unreachable)
		u.Set(m.AgentError, agentErrorText(err))
		// After a start at login the agent was never connected, so the wait
		// decides. The desktop cannot tell a stop on purpose from a failure,
		// so it notifies once.
		late := !m.noticeAfter.IsZero() && time.Now().After(m.noticeAfter)
		if previous == connected || late {
			m.noticeAfter = time.Time{}
			notify(ggui.Notification{ID: "agent", Title: "Portal agent unavailable", Body: agentErrorText(err)})
		}
		return
	}
	last := u.Peek(m.Status)
	m.answered = true
	hidden := !m.noticeAfter.IsZero()
	m.noticeAfter = time.Time{}
	u.Set(m.Connection, connected)
	u.Set(m.SettingUp, false)
	u.Set(m.AgentError, "")
	u.Set(m.Status, status)
	if previous == stopping {
		u.Set(m.Problem, "The agent is still running after portal agent stop. Check the service manager.")
	}
	// The first answer after launch is the baseline, because the window
	// shows it. After a start at login no window shows it, so it notifies
	// what already failed. A requested stop suppresses only the outage: on
	// return the first status may already contain a new tunnel failure.
	if previous == connecting && !hidden {
		return
	}
	if previous == unreachable {
		ggui.CurrentHost().RemoveNotification("agent")
	}
	for _, n := range statusNotifications(last, status) {
		notify(n)
	}
}

// notify shows n where the platform has notifications; elsewhere the window
// already shows the same state.
func notify(n ggui.Notification) {
	if err := ggui.CurrentHost().Notify(n); err != nil && !errors.Is(err, ggui.ErrNotificationsUnavailable) && !errors.Is(err, ggui.ErrNotificationsDenied) {
		log.Printf("notification: %s", diagnostic(err.Error()))
	}
}

func agentErrorText(err error) string {
	if errors.Is(err, agent.ErrNotRunning) {
		return notRunningText
	}
	if runtime.GOOS == "windows" && errors.Is(err, fs.ErrPermission) {
		return adminText
	}
	return diagnostic(err.Error())
}

// statusNotifications are the changes between two answers of the agent that
// are worth a notification: a tunnel that failed or recovered, and a relay
// that asks for approval or refused it. A later notification about the same
// tunnel or relay replaces the earlier one.
func statusNotifications(before, after agent.AgentStatusResponse) []ggui.Notification {
	var out []ggui.Notification
	for _, tunnel := range after.Tunnels {
		old, known := findTunnel(before, tunnel.ID)
		label := tunnel.Label()
		switch {
		case tunnel.State == "error" && (!known || old.State != "error"):
			out = append(out, ggui.Notification{ID: "tunnel/" + tunnel.ID, Title: label + " stopped", Body: diagnostic(tunnel.LastError), Data: tunnel.ID})
		case known && old.State == "error" && tunnel.State == "running":
			out = append(out, ggui.Notification{ID: "tunnel/" + tunnel.ID, Title: label + " is running again", Data: tunnel.ID})
		}
		for _, relay := range tunnel.Relays {
			oldRelay, _ := findRelay(old, relay.RelayURL)
			if relay.Approval == oldRelay.Approval {
				continue
			}
			address := displayAddress(relay.RelayURL)
			id := "relay/" + tunnel.ID + "/" + address
			switch relay.Approval {
			case sdk.RelayApprovalPending:
				out = append(out, ggui.Notification{ID: id, Title: label + " waits for approval", Body: address + " carries the tunnel once its operator approves it.", Data: tunnel.ID})
			case sdk.RelayApprovalRefused:
				out = append(out, ggui.Notification{ID: id, Title: address + " refused " + label, Data: tunnel.ID})
			}
		}
	}
	return out
}

func findTunnel(status agent.AgentStatusResponse, id string) (agent.AgentTunnelStatus, bool) {
	for _, tunnel := range status.Tunnels {
		if tunnel.ID == id {
			return tunnel, true
		}
	}
	return agent.AgentTunnelStatus{}, false
}

func findRelay(tunnel agent.AgentTunnelStatus, relayURL string) (agent.AgentRelayStatus, bool) {
	for _, relay := range tunnel.Relays {
		if relay.RelayURL == relayURL {
			return relay, true
		}
	}
	return agent.AgentRelayStatus{}, false
}

// request runs call against the agent off the UI thread and then reads the
// status again, so the window shows what the call changed, all within
// timeout. A refused call goes to failed; done runs once the agent accepted
// it. The answer comes back through port, which lives as long as the window:
// u.Async would drop it when a poll rebuilds the card of the button that
// asked, or when the dialog that asked closes.
func (m *model) request(u ggui.UI, port ggui.Port, timeout time.Duration, call func(context.Context) error, failed func(ggui.UI, error), done ggui.Action) {
	if u.Peek(m.Busy) {
		return
	}
	u.Set(m.Busy, true)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	m.cancelRequest = cancel
	go func() {
		defer cancel()
		err := call(ctx)
		var status agent.AgentStatusResponse
		var statusErr error
		if err == nil {
			status, statusErr = agent.Status(ctx, m.stateDir)
		}
		port.Post(func(u ggui.UI) {
			m.cancelRequest = nil
			m.lastRequest = time.Now()
			u.Set(m.Busy, false)
			if err != nil {
				failed(u, err)
				return
			}
			m.apply(u, status, statusErr)
			if done != nil {
				done(u)
			}
		})
	}()
}

func (m *model) fail(action string) func(ggui.UI, error) {
	return func(u ggui.UI, err error) { u.Set(m.Problem, action+": "+agentErrorText(err)) }
}

func (m *model) failForm(u ggui.UI, err error) { u.Set(m.FormError, agentErrorText(err)) }

func (m *model) openSetup(u ggui.UI) {
	u.Set(m.FormError, "")
	// The setup already asks to start the agent at login.
	u.Set(m.SetupOpenAtLogin, openAtLoginOffered)
	u.Set(m.SettingUp, true)
}

// setOpenAtLogin registers or removes the desktop as a login item. The agent
// has a service of its own, which this does not change.
func (m *model) setOpenAtLogin(u ggui.UI, enabled bool) {
	if err := platform.SetOpenAtLogin(appID, enabled, append([]string{"--hidden"}, m.agentArgs...)...); err != nil {
		u.Set(m.Problem, "Could not change Open at login: "+diagnostic(err.Error()))
		return
	}
	u.Set(m.OpenAtLogin, enabled)
}

// startAgent sets up and starts the agent after the user agreed to it in the
// setup sheet. It creates the config when there is none, then runs
// portal agent run, which installs the agent as a service of the OS and waits
// until it answers. The service runs the agent, so the agent and its tunnels
// outlive the desktop.
func (m *model) startAgent(u ggui.UI, port ggui.Port) {
	if !u.Peek(m.SettingUp) || m.cli == "" || m.configPath == "" {
		return
	}
	u.Set(m.FormError, "")
	u.Set(m.Problem, "")
	m.request(u, port, setupTimeout, func(ctx context.Context) error {
		// A service can come back between the last poll and confirmation.
		// Only a missing agent calls for installation.
		if _, err := agent.Status(ctx, m.stateDir); !errors.Is(err, agent.ErrNotRunning) {
			return err
		}
		if err := agent.CreateConfig(m.configPath); err != nil {
			return fmt.Errorf("create the agent config: %w", err)
		}
		if _, err := m.cliConfig(); err != nil {
			return err
		}
		return m.runCLI(ctx, "run", "")
	}, m.failForm, func(u ggui.UI) {
		if u.Peek(m.Connection) != connected {
			u.Set(m.FormError, "The agent did not answer after startup. Check the service and try again.")
			return
		}
		// The switch of the setup decides, so turning it off also removes
		// the login item of an earlier setup.
		if want := u.Peek(m.SetupOpenAtLogin); want || u.Peek(m.OpenAtLogin) {
			m.setOpenAtLogin(u, want)
		}
	})
}

// A state directory alone does not identify a service. Use only the local
// config selected at launch, never a CLI argument supplied by the agent.
func (m *model) canStop(status agent.AgentStatusResponse) bool {
	return m.cli != "" && filepath.IsAbs(m.configPath) && filepath.IsAbs(status.ConfigPath) &&
		filepath.Clean(status.ConfigPath) == filepath.Clean(m.configPath)
}

var errServiceCleanup = errors.New("the service manager could not disable automatic startup")

func (m *model) sameAgent(u ggui.UI, controlAddr string) bool {
	current := u.Peek(m.Status)
	return u.Peek(m.Connection) == connected && m.canStop(current) && current.ControlAddr == controlAddr
}

func (m *model) stopAgent(u ggui.UI, port ggui.Port, controlAddr, target string) {
	if u.Peek(m.Busy) {
		return
	}
	if !m.sameAgent(u, controlAddr) {
		u.Set(m.Problem, agent.ErrStopTargetChanged.Error())
		return
	}
	u.Set(m.Problem, "")
	u.Set(m.Connection, stopping)
	var warning bool
	m.request(u, port, stopTimeout, func(ctx context.Context) error {
		// The endpoint or config may have changed during confirmation.
		cfg, err := m.cliConfig()
		if err != nil {
			return err
		}
		if err := cfg.CheckStopTarget(ctx, target); err != nil {
			return err
		}
		err = m.runCLI(ctx, "stop", target)
		if errors.Is(err, errServiceCleanup) {
			warning = true
			return nil
		}
		return err
	}, func(u ggui.UI, err error) {
		u.Set(m.Connection, connected)
		u.Set(m.Problem, "Could not stop the agent: "+agentErrorText(err))
	}, func(u ggui.UI) {
		if warning {
			u.Set(m.Problem, "Check the agent service: "+errServiceCleanup.Error()+".")
		}
	})
}

func (m *model) cliConfig() (agent.Config, error) {
	cfg, err := agent.LoadExistingConfig(m.configPath)
	if err != nil {
		return agent.Config{}, fmt.Errorf("read the agent config: %w", err)
	}
	if filepath.Clean(cfg.Agent.StateDir) != filepath.Clean(m.stateDir) {
		return agent.Config{}, errors.New("the config now names another state directory. Quit and reopen Portal Desktop")
	}
	return cfg, nil
}

func (m *model) runCLI(ctx context.Context, action, target string) error {
	args := []string{"agent", action, "--config", m.configPath}
	if action == "stop" {
		if target == "" {
			return agent.ErrStopTargetChanged
		}
		args = append(args, "--if-target", target)
	}
	cmd := exec.CommandContext(ctx, m.cli, args...)
	hideConsole(cmd)
	cmd.WaitDelay = 2 * time.Second
	var stderr strings.Builder
	cmd.Stderr = &stderr
	err := cmd.Run()
	if ctx.Err() != nil {
		return fmt.Errorf("portal agent %s: %w", action, ctx.Err())
	}
	if action == "stop" {
		if err != nil {
			// Never retry against an older CLI without the target check.
			if strings.Contains(stderr.String(), "flag provided but not defined: -if-target") {
				return errors.New("this portal CLI cannot verify the stop target. Update the CLI and Portal Desktop together")
			}
			for _, reason := range []error{agent.ErrStopTargetChanged, agent.ErrStopTargetUnknown} {
				if strings.Contains(stderr.String(), reason.Error()) {
					return reason
				}
			}
			return fmt.Errorf("portal agent stop failed: %w", err)
		}
		// The CLI exits successfully when the agent stopped but disabling
		// the service failed. Never echo command output into the window.
		if strings.Contains(stderr.String(), "Warning:") {
			return errServiceCleanup
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("%s failed: %s. The agent config stays at %s. If %s wrote a service file before it failed, that file stays too. The next try uses both",
			startCommand, strings.TrimSuffix(cmp.Or(cliError(stderr.String()), err.Error()), "."), m.configPath, startCommand)
	}
	return nil
}

// cliError extracts just the final structured error, never the command log.
func cliError(out string) string {
	out = strings.TrimSpace(out)
	last := out[strings.LastIndexByte(out, '\n')+1:]
	_, value, ok := strings.Cut(last, " error=")
	if !ok {
		return ""
	}
	if msg, err := strconv.Unquote(value); err == nil {
		return msg
	}
	return value
}

func (m *model) openAdd(u ggui.UI) {
	u.Set(m.FormError, "")
	u.Set(m.Adding, true)
}

func (m *model) addTunnel(u ggui.UI, port ggui.Port) {
	req, err := u.Peek(m.Draft).request()
	if err != nil {
		u.Set(m.FormError, err.Error())
		return
	}
	u.Set(m.FormError, "")
	m.request(u, port, requestTimeout, func(ctx context.Context) error { return agent.AddTunnel(ctx, m.stateDir, req) }, m.failForm, func(u ggui.UI) {
		u.Set(m.Adding, false)
		u.Set(m.Draft, newTunnelDraft())
	})
}

func (m *model) openSettings(u ggui.UI, tunnel agent.AgentTunnelStatus) {
	u.Set(m.FormError, "")
	u.Set(m.SigningIn, "")
	u.Set(m.Settings, settingsOf(tunnel))
	u.Set(m.Editing, tunnel.ID)
}

func (m *model) saveSettings(u ggui.UI, port ggui.Port) {
	id := u.Peek(m.Editing)
	req, err := u.Peek(m.Settings).request()
	if err != nil {
		u.Set(m.FormError, err.Error())
		return
	}
	u.Set(m.FormError, "")
	m.request(u, port, requestTimeout, func(ctx context.Context) error { return agent.UpdateTunnel(ctx, m.stateDir, id, req) }, m.failForm, ggui.SetTo(m.Editing, ""))
}

func (m *model) openSignIn(u ggui.UI, tunnel agent.AgentTunnelStatus) {
	u.Set(m.FormError, "")
	u.Set(m.Editing, "")
	u.Set(m.SignIn, signInOf(tunnel))
	u.Set(m.SigningIn, tunnel.ID)
}

func (m *model) saveSignIn(u ggui.UI, port ggui.Port) {
	id := u.Peek(m.SigningIn)
	tunnel, ok := findTunnel(u.Peek(m.Status), id)
	if !ok {
		u.Set(m.FormError, "The tunnel is no longer running.")
		return
	}
	req := u.Peek(m.SignIn).request(tunnel)
	u.Set(m.FormError, "")
	if req.Empty() {
		u.Set(m.SigningIn, "")
		return
	}
	m.request(u, port, requestTimeout, func(ctx context.Context) error { return agent.UpdateTunnel(ctx, m.stateDir, id, req) }, m.failForm, ggui.SetTo(m.SigningIn, ""))
}

func (m *model) deleteTunnel(u ggui.UI, port ggui.Port, tunnel agent.AgentTunnelStatus) {
	m.request(u, port, requestTimeout, func(ctx context.Context) error { return agent.DeleteTunnel(ctx, m.stateDir, tunnel.ID) }, m.fail("Could not delete "+tunnel.Label()), nil)
}

func (m *model) connectRelay(u ggui.UI, port ggui.Port, id, relayURL string) {
	m.request(u, port, requestTimeout, func(ctx context.Context) error { return agent.ConnectRelay(ctx, m.stateDir, id, relayURL) }, m.fail("Could not connect "+displayAddress(relayURL)), nil)
}

func (m *model) disconnectRelay(u ggui.UI, port ggui.Port, id, relayURL string) {
	m.request(u, port, requestTimeout, func(ctx context.Context) error { return agent.DisconnectRelay(ctx, m.stateDir, id, relayURL) }, m.fail("Could not disconnect "+displayAddress(relayURL)), nil)
}

const (
	publishService = "service"
	publishFolder  = "folder"
	publishRoutes  = "routes"
)

// tunnelDraft is the form that exposes a local service, folder, or route list.
type tunnelDraft struct {
	Name              string
	Publish           string
	Target            string
	Serve             string
	Routes            string
	Relays            string
	Discovery         bool
	MaxRelays         string
	X402PayTo         string
	X402Testnet       bool
	X402Network       string
	X402Asset         string
	X402Endpoints     string
	Overlay           bool
	OverlayRequire    bool
	Replica           bool
	Inspect           bool
	InspectBodies     bool
	Direct            bool
	DirectRelayedOnly bool
}

func newTunnelDraft() tunnelDraft { return tunnelDraft{Publish: publishService, Discovery: true} }

// request is the draft as the agent takes it. A service target is read as
// the CLI reads it, a bare port being a port on this machine; the agent
// checks the rest.
func (d tunnelDraft) request() (agent.AgentTunnelRequest, error) {
	target, serve, routes, err := d.publication()
	if err != nil {
		return agent.AgentTunnelRequest{}, err
	}
	x402, err := d.x402Config(routes)
	if err != nil {
		return agent.AgentTunnelRequest{}, err
	}
	maxRelays, err := parseMaxRelays(d.MaxRelays)
	if err != nil {
		return agent.AgentTunnelRequest{}, err
	}
	discovery := d.Discovery
	return agent.AgentTunnelRequest{
		Name:              strings.TrimSpace(d.Name),
		TargetAddr:        target,
		Serve:             serve,
		HTTPRoutes:        routes,
		RelayURLs:         utils.SplitCSV(d.Relays),
		Discovery:         &discovery,
		MaxActiveRelays:   maxRelays,
		X402Config:        x402,
		Overlay:           d.Overlay,
		OverlayRequire:    d.OverlayRequire,
		Replica:           d.Replica,
		Inspect:           d.Inspect,
		InspectBodies:     d.InspectBodies,
		Direct:            d.Direct,
		DirectRelayedOnly: d.DirectRelayedOnly,
	}, nil
}

func (d tunnelDraft) publication() (string, string, []tunnel.HTTPRoute, error) {
	switch d.Publish {
	case publishService, "":
		target, err := utils.NormalizeLoopbackTarget(d.Target)
		if err != nil || target == "" {
			return "", "", nil, fmt.Errorf("enter a local port, such as 3000, or a host:port")
		}
		return target, "", nil, nil
	case publishFolder:
		folder := strings.TrimSpace(d.Serve)
		if folder == "" {
			return "", "", nil, fmt.Errorf("enter the folder to publish")
		}
		full, err := filepath.Abs(folder)
		if err != nil {
			return "", "", nil, fmt.Errorf("folder: %w", err)
		}
		return "", full, nil, nil
	case publishRoutes:
		routes, err := parseHTTPRoutes(d.Routes)
		if err != nil {
			return "", "", nil, err
		}
		return "", "", routes, nil
	default:
		return "", "", nil, fmt.Errorf("choose what to publish")
	}
}

// parseHTTPRoutes reads one portal expose --http-route entry per line.
func parseHTTPRoutes(value string) ([]tunnel.HTTPRoute, error) {
	var entries []string
	for line := range strings.Lines(value) {
		entries = append(entries, line)
	}
	return tunnel.ParseHTTPRouteList(entries)
}

func (d tunnelDraft) x402Config(routes []tunnel.HTTPRoute) (gateway.X402Config, error) {
	if len(routes) == 0 {
		return gateway.X402Config{}, nil
	}
	return tunnel.X402ForRoutes(routes, gateway.X402Config{
		PayTo:     d.X402PayTo,
		Testnet:   d.X402Testnet,
		Network:   d.X402Network,
		Asset:     d.X402Asset,
		Endpoints: utils.SplitCSV(d.X402Endpoints),
	})
}

// signInDraft is the sign-in form of one tunnel. Provider secrets are
// write-only: an empty secret field means keep the stored secret, not clear
// it, unless ClearSecret is also set.
type signInDraft struct {
	Provider          string
	Allowed           string
	IdentityHeaders   bool
	OIDCIssuer        string
	OIDCClientID      string
	OIDCSecret        string
	ClearOIDCSecret   bool
	SAMLMetadataURL   string
	SAMLMetadataFile  string
	SAMLEntityID      string
	SAMLSubject       string
	SMTPAddr          string
	SMTPUsername      string
	SMTPPassword      string
	ClearSMTPPassword bool
	SMTPFrom          string
}

func signInOf(tunnel agent.AgentTunnelStatus) signInDraft {
	draft := signInDraft{
		Provider:        tunnel.Provider,
		Allowed:         strings.Join(tunnel.Allowed(), "\n"),
		IdentityHeaders: tunnel.IdentityHeaders,
	}
	switch tunnel.Provider {
	case appauth.ProviderOIDC:
		draft.OIDCIssuer, draft.OIDCClientID = tunnel.OIDCIssuerURL, tunnel.OIDCClientID
	case appauth.ProviderSAML:
		draft.SAMLMetadataURL, draft.SAMLMetadataFile = tunnel.SAMLMetadataURL, tunnel.SAMLMetadataFile
		draft.SAMLEntityID, draft.SAMLSubject = tunnel.SAMLEntityID, tunnel.SAMLSubjectAttribute
	case appauth.ProviderEmail:
		draft.SMTPAddr, draft.SMTPUsername, draft.SMTPFrom = tunnel.SMTPAddr, tunnel.SMTPUsername, tunnel.SMTPFrom
	}
	return draft
}

func (d signInDraft) request(stored agent.AgentTunnelStatus) agent.AgentTunnelUpdateRequest {
	if d.Provider == "" {
		if stored.Provider == "" {
			return agent.AgentTunnelUpdateRequest{}
		}
		return agent.AgentTunnelUpdateRequest{Auth: map[string]json.RawMessage{"auth": json.RawMessage(`""`)}}
	}
	req := agent.AgentTunnelUpdateRequest{Auth: agent.AuthChanges(stored.AuthConfig, d.config())}
	for key, value := range d.secretChanges(stored) {
		if req.Auth == nil {
			req.Auth = make(map[string]json.RawMessage)
		}
		req.Auth[key] = value
	}
	return req
}

func (d signInDraft) config() appauth.Config {
	allowed := splitEntries(d.Allowed)
	cfg := appauth.Config{Provider: d.Provider, IdentityHeaders: d.IdentityHeaders}
	if appauth.ProviderTakesEmailList(d.Provider) {
		cfg.EmailList = allowed
	} else {
		cfg.Allow = allowed
	}
	switch d.Provider {
	case appauth.ProviderOIDC:
		cfg.OIDCConfig = appauth.OIDCConfig{
			OIDCIssuerURL: strings.TrimSpace(d.OIDCIssuer),
			OIDCClientID:  strings.TrimSpace(d.OIDCClientID),
		}
	case appauth.ProviderSAML:
		cfg.SAMLConfig = appauth.SAMLConfig{
			SAMLMetadataURL:      strings.TrimSpace(d.SAMLMetadataURL),
			SAMLMetadataFile:     strings.TrimSpace(d.SAMLMetadataFile),
			SAMLEntityID:         strings.TrimSpace(d.SAMLEntityID),
			SAMLSubjectAttribute: strings.TrimSpace(d.SAMLSubject),
		}
	case appauth.ProviderEmail:
		cfg.EmailConfig = appauth.EmailConfig{
			SMTPAddr:     strings.TrimSpace(d.SMTPAddr),
			SMTPUsername: strings.TrimSpace(d.SMTPUsername),
			SMTPFrom:     strings.TrimSpace(d.SMTPFrom),
		}
	}
	return cfg
}

func (d signInDraft) secretChanges(stored agent.AgentTunnelStatus) map[string]json.RawMessage {
	return agent.AgentAuthSecretDraft{
		OIDCClientSecret:      d.OIDCSecret,
		ClearOIDCClientSecret: d.ClearOIDCSecret,
		SMTPPassword:          d.SMTPPassword,
		ClearSMTPPassword:     d.ClearSMTPPassword,
	}.Changes(d.Provider, stored)
}

func splitEntries(raw string) []string {
	var entries []string
	for line := range strings.Lines(raw) {
		entries = append(entries, utils.SplitCSV(line)...)
	}
	return entries
}

// settingsDraft is the form of the settings a tunnel keeps while it runs.
type settingsDraft struct {
	MaxRelays   string
	Description string
	Owner       string
	Thumbnail   string
	Tags        string
	Hide        bool
	// Omit unchanged fields so a save keeps an implicit relay limit and
	// never replaces a stored URL with its display form.
	maxRelaysWas, ownerWas, thumbnailWas string
}

func settingsOf(tunnel agent.AgentTunnelStatus) settingsDraft {
	draft := settingsDraft{
		Description: tunnel.Metadata.Description,
		Owner:       tunnel.Metadata.Owner,
		Thumbnail:   displayAddress(tunnel.Metadata.Thumbnail),
		Tags:        strings.Join(tunnel.Metadata.Tags, ", "),
		Hide:        tunnel.Metadata.Hide,
	}
	if tunnel.MaxActiveRelays > 0 {
		draft.MaxRelays = strconv.Itoa(tunnel.MaxActiveRelays)
	}
	draft.maxRelaysWas = draft.MaxRelays
	draft.ownerWas, draft.thumbnailWas = draft.Owner, draft.Thumbnail
	return draft
}

// An empty owner or thumbnail clears it. The agent cannot reset the relay
// count to its default, so an emptied count is refused.
func (d settingsDraft) request() (agent.AgentTunnelUpdateRequest, error) {
	var maxRelays *int
	if raw := strings.TrimSpace(d.MaxRelays); raw != d.maxRelaysWas {
		n, err := parseMaxRelays(raw)
		if err != nil {
			return agent.AgentTunnelUpdateRequest{}, err
		}
		if n == 0 {
			return agent.AgentTunnelUpdateRequest{}, errMaxRelays
		}
		maxRelays = &n
	}
	description := strings.TrimSpace(d.Description)
	// An empty list, not nil: the agent reads a missing list as "keep the
	// tags", so clearing the field must send [] to clear them.
	tags := utils.SplitCSV(d.Tags)
	if tags == nil {
		tags = []string{}
	}
	metadata := &agent.AgentMetadataRequest{Description: &description, Tags: &tags, Hide: &d.Hide}
	if owner := strings.TrimSpace(d.Owner); owner != d.ownerWas {
		metadata.Owner = &owner
	}
	if thumbnail := strings.TrimSpace(d.Thumbnail); thumbnail != d.thumbnailWas {
		metadata.Thumbnail = &thumbnail
	}
	return agent.AgentTunnelUpdateRequest{
		MaxActiveRelays: maxRelays,
		Metadata:        metadata,
	}, nil
}

var errMaxRelays = errors.New("max relays must be a positive number")

// parseMaxRelays reads a relay count; empty leaves the agent's default.
func parseMaxRelays(raw string) (int, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return 0, errMaxRelays
	}
	return n, nil
}
