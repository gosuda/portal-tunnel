package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os/exec"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/ironpark/ggui"

	"github.com/gosuda/portal-tunnel/v2/cmd/portal-tunnel/agent"
	"github.com/gosuda/portal-tunnel/v2/sdk"
	"github.com/gosuda/portal-tunnel/v2/utils"
)

const (
	pollInterval   = 2 * time.Second
	requestTimeout = 15 * time.Second
	// setupTimeout covers portal agent run, which waits up to 30 s for the
	// agent that it starts to answer.
	setupTimeout = 45 * time.Second
	startCommand = "portal agent run"
)

// connection is what the desktop knows of the agent.
type connection int

const (
	connecting connection = iota
	connected
	unreachable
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
	// cli is the portal CLI that starts the agent, or "" when the desktop
	// found none.
	cli string
	// answered is whether the agent answered once, so that the window has a
	// last state to show while the agent is away. The UI thread owns it.
	answered bool

	Status     *ggui.StateValue[agent.AgentStatusResponse]
	Connection *ggui.StateValue[connection]
	AgentError *ggui.StateValue[string]
	Busy       *ggui.StateValue[bool]
	Problem    *ggui.StateValue[string]

	SettingUp *ggui.StateValue[bool]
	// OtherConfig is the config or state directory that a later launch
	// named, which this window does not show.
	OtherConfig *ggui.StateValue[string]

	Adding    *ggui.StateValue[bool]
	Draft     *ggui.StateValue[tunnelDraft]
	FormError *ggui.StateValue[string]

	Editing  *ggui.StateValue[string]
	Settings *ggui.StateValue[settingsDraft]
}

func newModel(stateDir, configPath, cli string) *model {
	return &model{
		stateDir:   stateDir,
		configPath: configPath,
		cli:        cli,
		// Polls repeat the same answer; only a different one repaints.
		Status:      ggui.State(agent.AgentStatusResponse{}).WithEqual(sameStatus),
		Connection:  ggui.State(connecting),
		AgentError:  ggui.State(""),
		Busy:        ggui.State(false),
		Problem:     ggui.State(""),
		SettingUp:   ggui.State(false),
		OtherConfig: ggui.State(""),
		Adding:      ggui.State(false),
		Draft:       ggui.State(newTunnelDraft()),
		FormError:   ggui.State(""),
		Editing:     ggui.State(""),
		Settings:    ggui.State(settingsDraft{}),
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
		status, err := agent.Status(context.Background(), m.stateDir)
		if !port.Post(func(u ggui.UI) { m.apply(u, status, err) }) {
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
		u.Set(m.Connection, unreachable)
		u.Set(m.AgentError, agentErrorText(err))
		if previous == connected {
			notify(ggui.Notification{ID: "agent", Title: "Portal agent unavailable", Body: agentErrorText(err)})
		}
		return
	}
	last := u.Peek(m.Status)
	m.answered = true
	u.Set(m.Connection, connected)
	u.Set(m.AgentError, "")
	u.Set(m.Status, status)
	if previous == connecting {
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
		log.Printf("notification %q: %v", n.ID, err)
	}
}

func agentErrorText(err error) string {
	if errors.Is(err, agent.ErrNotRunning) {
		return notRunningText
	}
	if runtime.GOOS == "windows" && errors.Is(err, fs.ErrPermission) {
		return adminText
	}
	return err.Error()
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
			out = append(out, ggui.Notification{ID: "tunnel/" + tunnel.ID, Title: label + " stopped", Body: tunnel.LastError, Data: tunnel.ID})
		case known && old.State == "error" && tunnel.State == "running":
			out = append(out, ggui.Notification{ID: "tunnel/" + tunnel.ID, Title: label + " is running again", Data: tunnel.ID})
		}
		for _, relay := range tunnel.Relays {
			oldRelay, _ := findRelay(old, relay.RelayURL)
			if relay.Approval == oldRelay.Approval {
				continue
			}
			id := "relay/" + tunnel.ID + "/" + relay.RelayURL
			switch relay.Approval {
			case sdk.RelayApprovalPending:
				out = append(out, ggui.Notification{ID: id, Title: label + " waits for approval", Body: relay.RelayURL + " carries the tunnel once its operator approves it.", Data: tunnel.ID})
			case sdk.RelayApprovalRefused:
				out = append(out, ggui.Notification{ID: id, Title: relay.RelayURL + " refused " + label, Data: tunnel.ID})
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
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		err := call(ctx)
		var status agent.AgentStatusResponse
		var statusErr error
		if err == nil {
			status, statusErr = agent.Status(ctx, m.stateDir)
		}
		port.Post(func(u ggui.UI) {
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
	u.Set(m.SettingUp, true)
}

// startAgent sets up and starts the agent after the user agreed to it in the
// setup sheet. It creates the config when there is none, then runs
// portal agent run, which installs the agent as a service of the OS and waits
// until it answers. The service runs the agent, so the agent and its tunnels
// outlive the desktop.
func (m *model) startAgent(u ggui.UI, port ggui.Port) {
	u.Set(m.FormError, "")
	m.request(u, port, setupTimeout, func(ctx context.Context) error {
		if err := agent.CreateConfig(m.configPath); err != nil {
			return fmt.Errorf("create the agent config: %w", err)
		}
		cmd := exec.CommandContext(ctx, m.cli, "agent", "run", "--config", m.configPath)
		hideConsole(cmd)
		out, err := cmd.CombinedOutput()
		switch {
		case err == nil:
			return nil
		case ctx.Err() != nil:
			return fmt.Errorf("%s did not finish within %s", startCommand, setupTimeout)
		}
		return fmt.Errorf("%s failed: %s. The agent config stays at %s. If %s wrote a service file before it failed, that file stays too. The next try uses both",
			startCommand, strings.TrimSuffix(cmp.Or(cliError(string(out)), err.Error()), "."), m.configPath, startCommand)
	}, m.failForm, ggui.SetTo(m.SettingUp, false))
}

// cliError is the error that the portal CLI logged last in out, without the
// time and the level of its log line, or all of out when the last line holds
// no error field.
func cliError(out string) string {
	out = strings.TrimSpace(out)
	last := out[strings.LastIndexByte(out, '\n')+1:]
	_, value, ok := strings.Cut(last, " error=")
	if !ok {
		return out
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

func (m *model) deleteTunnel(u ggui.UI, port ggui.Port, tunnel agent.AgentTunnelStatus) {
	m.request(u, port, requestTimeout, func(ctx context.Context) error { return agent.DeleteTunnel(ctx, m.stateDir, tunnel.ID) }, m.fail("Could not delete "+tunnel.Label()), nil)
}

func (m *model) connectRelay(u ggui.UI, port ggui.Port, id, relayURL string) {
	m.request(u, port, requestTimeout, func(ctx context.Context) error { return agent.ConnectRelay(ctx, m.stateDir, id, relayURL) }, m.fail("Could not connect "+relayURL), nil)
}

func (m *model) disconnectRelay(u ggui.UI, port ggui.Port, id, relayURL string) {
	m.request(u, port, requestTimeout, func(ctx context.Context) error { return agent.DisconnectRelay(ctx, m.stateDir, id, relayURL) }, m.fail("Could not disconnect "+relayURL), nil)
}

// tunnelDraft is the form that exposes a local service.
type tunnelDraft struct {
	Name      string
	Target    string
	Relays    string
	Discovery bool
	MaxRelays string
}

func newTunnelDraft() tunnelDraft { return tunnelDraft{Discovery: true} }

// request is the draft as the agent takes it. The target is read as the CLI
// reads it, a bare port being a port on this machine; the agent checks the
// rest.
func (d tunnelDraft) request() (agent.AgentTunnelRequest, error) {
	target, err := utils.NormalizeLoopbackTarget(d.Target)
	if err != nil || target == "" {
		return agent.AgentTunnelRequest{}, fmt.Errorf("enter a local port, such as 3000, or a host:port")
	}
	maxRelays, err := parseMaxRelays(d.MaxRelays)
	if err != nil {
		return agent.AgentTunnelRequest{}, err
	}
	discovery := d.Discovery
	return agent.AgentTunnelRequest{
		Name:            strings.TrimSpace(d.Name),
		TargetAddr:      target,
		RelayURLs:       utils.SplitCSV(d.Relays),
		Discovery:       &discovery,
		MaxActiveRelays: maxRelays,
	}, nil
}

// settingsDraft is the form of the settings a tunnel keeps while it runs.
type settingsDraft struct {
	MaxRelays   string
	Description string
	Tags        string
	Hide        bool
	// maxRelaysWas is MaxRelays as the form opened with it, so that a save
	// sends the relay count only when the user changed it.
	maxRelaysWas string
}

func settingsOf(tunnel agent.AgentTunnelStatus) settingsDraft {
	draft := settingsDraft{
		Description: tunnel.Metadata.Description,
		Tags:        strings.Join(tunnel.Metadata.Tags, ", "),
		Hide:        tunnel.Metadata.Hide,
	}
	if tunnel.MaxActiveRelays > 0 {
		draft.MaxRelays = strconv.Itoa(tunnel.MaxActiveRelays)
	}
	draft.maxRelaysWas = draft.MaxRelays
	return draft
}

// request changes the fields the form shows and leaves the others, such as
// the owner and the thumbnail, as the agent has them. It sends the relay
// count only when the user changed it, so that a save does not write the
// agent's default into the config. The agent cannot go back to its default,
// so an emptied count is refused.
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
	hide := d.Hide
	return agent.AgentTunnelUpdateRequest{
		MaxActiveRelays: maxRelays,
		Metadata:        &agent.AgentMetadataRequest{Description: &description, Tags: &tags, Hide: &hide},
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
