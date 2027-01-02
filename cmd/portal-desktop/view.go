package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"

	"github.com/ironpark/ggui"
	"github.com/ironpark/ggui/platform"
	"github.com/ironpark/ggui/ui"
	uitheme "github.com/ironpark/ggui/ui/theme"
	"github.com/ironpark/ggui/widget"

	"github.com/gosuda/portal-tunnel/v2/cmd/portal-tunnel/agent"
	"github.com/gosuda/portal-tunnel/v2/sdk"
	"github.com/gosuda/portal-tunnel/v2/sdk/appauth"
)

const (
	notRunningText = "The Portal agent is not running."
	stoppedText    = "The Portal agent and its tunnels have stopped."
	// adminText is why a desktop that is not elevated cannot read the control
	// endpoint of an agent that runs as a Windows service.
	adminText     = "Only administrators can connect to the Portal agent when it runs as a Windows service. Run Portal Desktop as an administrator."
	agentGuideURL = "https://gosuda.github.io/portal-tunnel/portal-agent"
	// openAtLoginLabel names the switches in the window and in the setup.
	openAtLoginLabel = "Open Portal Desktop at login"
)

// view builds the window from the model. The forms live in sheets above the
// tunnel list, so the list can follow every answer of the agent without
// taking a draft or the focus from the user. A sheet is as tall as the
// window and scrolls its form above its actions, so the actions stay in
// view at the smallest window size.
type view struct {
	m *model
	// port brings the answers of the agent back to the UI thread.
	port ggui.Port
	// blocked holds back what asks the agent for something while it is out
	// of reach or still answering an earlier request.
	blocked ggui.Readable[bool]
}

func build(b ggui.Build, m *model) ggui.Widget {
	v := &view{m: m, port: b.Port()}
	b.OnCleanup(func() {
		if m.cancelRequest != nil {
			m.cancelRequest()
		}
	})
	v.blocked = ggui.Derived(func(r ggui.Read) bool { return r.Get(m.Connection) != connected || r.Get(m.Busy) })
	v.presentSetup(b)
	v.presentAdd(b)
	v.presentSettings(b)
	v.presentSignIn(b)
	// A failed action or an agent outage must stay visible even when the
	// user has scrolled down to a later tunnel. Let long notices scroll
	// separately and leave room for the list at the minimum window size.
	notices := widget.Column(
		ggui.View(m.AgentError, v.agentNotice),
		ggui.View(m.Problem, v.problemNotice),
		ggui.View(m.OtherConfig, v.otherConfigNotice),
	).Space(1).Stretch()
	var noticeScroll widget.ScrollController
	reveal := func(ggui.UI, string) ggui.Cleanup {
		noticeScroll.JumpTo(0)
		return nil
	}
	b.Watch(m.AgentError, reveal)
	b.Watch(m.Problem, reveal)
	b.Watch(m.OtherConfig, reveal)
	page := widget.Column(
		v.header(),
		widget.Box(scroll(notices).Controller(&noticeScroll)).MaxHeight(244),
		widget.Expanded(scroll(ggui.View(m.Status, v.tunnels))),
	).Space(1.5).Stretch()
	return widget.Box(page).Pad(24)
}

func (v *view) header() ggui.Widget {
	return widget.Row(
		ui.Title("Portal"),
		ggui.View(v.m.Connection, connectionBadge),
		widget.Spacer(),
		ui.Button("Expose a service", v.m.openAdd),
	).Space(1).Align(widget.AlignCenter)
}

func connectionBadge(c connection) ggui.Widget {
	switch c {
	case connected:
		return ui.Badge("Agent connected")
	case stopping:
		return ui.Badge("Stopping agent…").Secondary()
	case stopped:
		return ui.Badge("Agent stopped").Secondary()
	case unreachable:
		return ui.Badge("Agent unavailable").Destructive()
	default:
		return ui.Badge("Connecting…").Secondary()
	}
}

func (v *view) agentNotice(msg string) ggui.Widget {
	if msg == "" {
		return widget.EmptyBox()
	}
	text := msg
	if v.m.answered {
		text += " The list shows the last state the agent reported."
	}
	alert := ui.Alert("Portal agent unavailable", text).Destructive()
	if msg == stoppedText {
		alert = ui.Alert("Portal agent stopped", text)
	} else if msg != notRunningText {
		return alert
	}
	var actions []ggui.Widget
	command := startCommand
	hint := "Portal Desktop did not find the portal CLI. Start the agent in a terminal:"
	switch {
	case v.m.configPath == "":
		command += " --config config.toml"
		hint = "The agent config of Portal Desktop names another state directory, so Portal Desktop cannot set up the agent of " +
			v.m.stateDir + ". Start it in a terminal with its own config:"
	case v.m.cli != "":
		actions = append(actions, ui.Button("Set up and start", v.m.openSetup).Size(ui.ButtonSmall).BindDisabled(v.m.Busy))
		hint = "Or start it in a terminal:"
	}
	actions = append(actions,
		ui.Caption(hint),
		ui.Mono(command),
		ui.Button("Copy command", copyText(command)).Outline().Size(ui.ButtonSmall),
		ui.Button("Agent guide", openURL(agentGuideURL)).Ghost().Size(ui.ButtonSmall),
	)
	// The actions flow onto more lines in a narrow window instead of
	// squeezing a button narrower than its label.
	return widget.Column(alert, widget.Wrap(actions...).Space(1).Align(widget.AlignCenter)).Space(0.75).Stretch()
}

// sheetSize is the width of the sheets, which shrink to fit a smaller window.
const sheetSize = 440

// barGutter is the room at the right of scrolled content for the scroll
// bar, which the theme draws 8 px wide over the right edge of a scroll.
const barGutter = 12

// scroll scrolls content with the scroll bar beside it, not over the right
// edge of a field or a card.
func scroll(content ggui.Widget) *widget.ScrollWidget {
	return widget.Scroll(widget.Box(content).Pad(0, barGutter, 0, 0))
}

// presentSetup asks before the desktop creates the agent config or installs
// the agent as a service of the OS.
func (v *view) presentSetup(b ggui.Build) {
	b.Present(v.m.SettingUp, ui.Sheet(ui.SheetRight, scroll(ggui.View(v.m.SettingUp, v.setupSteps))).
		Title("Set up the Portal agent").
		Footer(
			ui.Button("Install and start", func(u ggui.UI) { v.m.startAgent(u, v.port) }).BindDisabled(v.m.Busy),
			ui.Button("Cancel", ggui.SetTo(v.m.SettingUp, false)).Outline(),
		).
		Extent(sheetSize))
}

// setupSteps says what each step of the setup does. It looks for the config
// each time the sheet opens.
func (v *view) setupSteps(open bool) ggui.Widget {
	if !open {
		return widget.EmptyBox()
	}
	config := "Portal Desktop uses the agent config at " + v.m.configPath + "."
	if _, err := os.Stat(v.m.configPath); errors.Is(err, os.ErrNotExist) {
		config = "Portal Desktop creates an agent config without tunnels at " + v.m.configPath + ". The agent keeps the tunnels that you add there."
	}
	steps := []ggui.Widget{
		widget.Text(config),
		widget.Text("Then Portal Desktop runs " + startCommand + ". " + serviceScope()),
		widget.Text("The agent and its tunnels keep running after you quit Portal Desktop. Choose Stop agent to end all tunnels and turn off automatic startup."),
	}
	if openAtLoginOffered {
		steps = append(steps, ui.Switch(v.m.SetupOpenAtLogin, openAtLoginLabel))
	}
	steps = append(steps, ggui.View(v.m.FormError, formError))
	return widget.Column(steps...).Space(1).Stretch()
}

// serviceScope is what portal agent run installs on this OS, and the rights
// that it needs.
func serviceScope() string {
	switch runtime.GOOS {
	case "darwin":
		return "It installs the agent as a launchd agent of your user, which starts when you log in and restarts the agent if it stops."
	case "windows":
		return "It installs the agent as a Windows service, which starts with Windows. This needs administrator rights. " + adminText
	default:
		return "It installs the agent as a systemd service of your user, which starts when you log in and stops when you log out. As root, it installs a system service."
	}
}

// otherConfigNotice says that a later launch asked for an agent that this
// window does not show, because only one Portal Desktop runs at a time.
func (v *view) otherConfigNotice(path string) ggui.Widget {
	if path == "" {
		return widget.EmptyBox()
	}
	dismiss := ui.Button("Dismiss", ggui.SetTo(v.m.OtherConfig, "")).Outline().Size(ui.ButtonSmall)
	text := "This window shows the agent of " + cmp.Or(v.m.configPath, v.m.stateDir) + ". To open " + path + ", quit Portal Desktop and open it again."
	return ui.Alert("Portal Desktop is already open", text).Action(dismiss)
}

func (v *view) problemNotice(msg string) ggui.Widget {
	if msg == "" {
		return widget.EmptyBox()
	}
	dismiss := ui.Button("Dismiss", ggui.SetTo(v.m.Problem, "")).Outline().Size(ui.ButtonSmall)
	return ui.Alert("Agent action failed", msg).Destructive().Action(dismiss)
}

func (v *view) tunnels(status agent.AgentStatusResponse) ggui.Widget {
	cards := make([]ggui.Widget, 0, len(status.Tunnels)+2)
	if status.ConfigPath != "" {
		config := ui.Caption("Agent config: " + status.ConfigPath).Selectable()
		cards = append(cards, widget.Row(widget.Expanded(config), ggui.View(v.m.Connection, func(c connection) ggui.Widget {
			if c != connected || !v.m.canStop(status) {
				return widget.EmptyBox()
			}
			return ui.Button("Stop agent", func(u ggui.UI) {
				v.confirmStop(u, status.ControlAddr)
			}).Outline().Size(ui.ButtonSmall).BindDisabled(v.m.Busy)
		})).Space(1).Align(widget.AlignCenter))
	}
	if openAtLoginOffered {
		cards = append(cards, ui.Switch(ggui.Bind(
			func(r ggui.Read) bool { return r.Get(v.m.OpenAtLogin) },
			v.m.setOpenAtLogin,
		), openAtLoginLabel))
	}
	if len(status.Tunnels) == 0 {
		cards = append(cards, ui.EmptyState("No tunnels", "Expose a local service to publish it through Portal relays."))
	}
	for _, tunnel := range status.Tunnels {
		cards = append(cards, v.tunnelCard(tunnel))
	}
	return widget.Column(cards...).Space(2).Stretch()
}

// Read the service before asking. Keep only the name and the expected
// target in the dialog, never the config's credentials.
func (v *view) confirmStop(u ggui.UI, controlAddr string) {
	var name, target string
	v.m.request(u, v.port, requestTimeout, func(context.Context) error {
		cfg, err := v.m.cliConfig()
		if err != nil {
			return err
		}
		name, target = cfg.Agent.ServiceName, cfg.StopTarget(controlAddr)
		return nil
	}, v.m.fail("Could not check the agent service"), func(u ggui.UI) {
		if !v.m.sameAgent(u, controlAddr) {
			u.Set(v.m.Problem, agent.ErrStopTargetChanged.Error())
			return
		}
		text := fmt.Sprintf("This ends all its tunnels and turns off automatic startup for %q. Your config is kept. Choose Set up and start to run it again.", name)
		u.Present(ui.AlertDialog("Stop the Portal agent?", text).
			Confirm("Stop and disable", func(u ggui.UI) { v.m.stopAgent(u, v.port, controlAddr, target) }).Destructive())
	})
}

func (v *view) tunnelCard(tunnel agent.AgentTunnelStatus) ggui.Widget {
	label := tunnel.Label()
	settings := ui.Button("Settings", func(u ggui.UI) { v.m.openSettings(u, tunnel) }).Outline().Size(ui.ButtonSmall).Name("Settings for " + label).BindDisabled(v.blocked)
	signIn := ui.Button("Sign-in", func(u ggui.UI) { v.m.openSignIn(u, tunnel) }).Outline().Size(ui.ButtonSmall).Name("Sign-in for " + label).BindDisabled(v.blocked)
	remove := ui.Button("Delete", func(u ggui.UI) { v.confirmDelete(u, tunnel) }).Outline().Size(ui.ButtonSmall).Name("Delete " + label).BindDisabled(v.blocked)
	rows := []ggui.Widget{
		widget.Row(
			// The name gives way to the buttons: a long one is cut to one
			// line ending in an ellipsis instead of pushing Settings and
			// Delete out of the card.
			widget.Expanded(widget.Row(widget.Flexible(ui.Heading(label).MaxLines(1)), stateBadge(tunnel.State)).Space(1).Align(widget.AlignCenter)),
			settings, signIn, remove,
		).Space(1).Align(widget.AlignCenter),
		ui.Caption(tunnelDetails(tunnel)),
	}
	for _, line := range tunnelSettings(tunnel) {
		rows = append(rows, ui.Caption(line).Selectable())
	}
	if inspector := inspectorURL(tunnel.InspectorURL); inspector != "" {
		rows = append(rows, addressRow("Inspector", inspector, true))
	}
	if tunnel.DirectDestination != "" {
		rows = append(rows, addressRow("Direct destination", tunnel.DirectDestination, false))
	}
	if tunnel.DirectStatement != "" {
		// Keep the signed token out of visible text, action names and toasts.
		rows = append(rows, widget.Row(
			widget.Expanded(ui.Caption("Direct statement")),
			ui.Button("Copy", copyText(tunnel.DirectStatement)).Ghost().Size(ui.ButtonSmall).Name("Copy Direct statement for "+label),
		).Space(1).Align(widget.AlignCenter))
	}
	if tunnel.LastError != "" {
		rows = append(rows, ui.Caption("Tunnel error: "+diagnostic(tunnel.LastError)).Color(uitheme.Destructive))
	}
	if tunnel.AuthProviderError != "" {
		rows = append(rows, ui.Caption("Sign-in provider check failed: "+diagnostic(tunnel.AuthProviderError)).Color(uitheme.Destructive))
	}
	if len(tunnel.Relays) == 0 {
		rows = append(rows, ui.Caption("No relay carries this tunnel yet."))
	}
	for _, relay := range tunnel.Relays {
		rows = append(rows, ui.Divider(), v.relayRow(tunnel, relay))
	}
	return ui.Card(widget.Column(rows...).Space(1).Stretch()).Pad(16)
}

func tunnelDetails(tunnel agent.AgentTunnelStatus) string {
	discovery := "discovery off"
	if tunnel.Discovery {
		discovery = "discovery on"
	}
	target := "Forwards to " + displayAddress(tunnel.TargetSummary())
	if tunnel.Serve != "" {
		target = "Serves " + tunnel.Serve
	}
	details := target + " · " + discovery
	if tunnel.MaxActiveRelays > 0 {
		details += fmt.Sprintf(" · up to %d relays", tunnel.MaxActiveRelays)
	}
	return details
}

func stateBadge(state string) ggui.Widget {
	switch state {
	case "running":
		return ui.Badge("running")
	case "starting":
		return ui.Badge("starting").Secondary()
	case "error":
		return ui.Badge("error").Destructive()
	default:
		return ui.Badge(state).Outline()
	}
}

func modeBadge(relay agent.AgentRelayStatus) ggui.Widget {
	mode := relay.Mode()
	switch mode {
	case "direct":
		return ui.Badge(mode)
	case "waiting", "connecting...", "legacy TLS":
		return ui.Badge(mode).Secondary()
	case "refused", "failed":
		return ui.Badge(mode).Destructive()
	default:
		return ui.Badge(mode).Outline()
	}
}

// relayRow shows one relay of a tunnel: how it carries the tunnel, where
// clients reach it, and why it does not when it does not. An HTTP endpoint
// can be opened in a browser; a TCP one is an address to connect to.
func (v *view) relayRow(tunnel agent.AgentTunnelStatus, relay agent.AgentRelayStatus) ggui.Widget {
	running := tunnel.State == "running"
	address := displayAddress(relay.RelayURL)
	connect := ui.Button("Connect", func(u ggui.UI) { v.m.connectRelay(u, v.port, tunnel.ID, relay.RelayURL) }).
		Outline().Size(ui.ButtonSmall).Name("Connect " + address)
	v.allowWhen(connect, running && relay.State != sdk.RelayReady && relay.State != sdk.RelayConnecting)
	disconnect := ui.Button("Disconnect", func(u ggui.UI) { v.m.disconnectRelay(u, v.port, tunnel.ID, relay.RelayURL) }).
		Outline().Size(ui.ButtonSmall).Name("Disconnect " + address)
	v.allowWhen(disconnect, running && relay.State != agent.RelayDisconnected)
	rows := []ggui.Widget{
		widget.Row(modeBadge(relay), widget.Expanded(ui.Mono(address).Ellipsis()), connect, disconnect).Space(1).Align(widget.AlignCenter),
	}
	if relay.Version != "" {
		rows = append(rows, ui.Caption("Relay version "+relay.Version))
	}
	if relay.State == sdk.RelayReady {
		preferred := relay.URL()
		if preferred != "" {
			rows = append(rows, addressRow("", preferred, true))
		}
		if public := (agent.AgentRelayStatus{PublicURL: relay.PublicURL}).URL(); public != "" && public != preferred {
			rows = append(rows, addressRow("Identity URL", public, true))
		}
		if relay.TCPAddr != "" {
			rows = append(rows, addressRow("TCP", relay.TCPAddr, false))
		}
	}
	for _, note := range relayNotes(relay) {
		rows = append(rows, ui.Caption(note))
	}
	return widget.Column(rows...).Space(1).Stretch()
}

// Only validated HTTP(S) links get an Open action.
func addressRow(label, address string, canOpen bool) ggui.Widget {
	var row []ggui.Widget
	if label != "" {
		row = append(row, ui.Caption(label))
	}
	row = append(row, widget.Expanded(ui.Mono(address).Selectable()),
		ui.Button("Copy", copyText(address)).Ghost().Size(ui.ButtonSmall).Name("Copy "+address))
	if canOpen {
		row = append(row, ui.Button("Open", openURL(address)).Ghost().Size(ui.ButtonSmall).Name("Open "+address))
	}
	return widget.Row(row...).Space(1).Align(widget.AlignCenter)
}

// relayNotes say why a relay does not carry the tunnel, in the agent's own
// words where it has them.
func relayNotes(relay agent.AgentRelayStatus) []string {
	var notes []string
	switch relay.Approval {
	case sdk.RelayApprovalPending:
		notes = append(notes, "Waiting for the relay operator to approve this tunnel.")
	case sdk.RelayApprovalRefused:
		notes = append(notes, "The relay operator refused this tunnel.")
	}
	if relay.Failure != sdk.RelayFailureNone {
		notes = append(notes, "Relay failure: "+string(relay.Failure))
	}
	if relay.CertificateError != "" {
		notes = append(notes, "Certificate: "+diagnostic(relay.CertificateError))
	}
	return notes
}

// allowWhen leaves button to what blocked says while the relay's state
// allows its action, as the terminal dashboard does, and disables it
// otherwise.
func (v *view) allowWhen(button *ui.ButtonWidget, allowed bool) {
	if allowed {
		button.BindDisabled(v.blocked)
	} else {
		button.Disabled(true)
	}
}

func copyText(text string) ggui.Action {
	return func(u ggui.UI) {
		ggui.CurrentHost().Clipboard().Write(text)
		ui.Toast("Copied", "").Success().Show(u)
	}
}

// openURL hands a validated HTTP(S) URL to the system browser.
func openURL(publicURL string) ggui.Action {
	return func(u ggui.UI) {
		if err := platform.OpenURL(publicURL); err != nil {
			ui.Toast("Could not open the browser", err.Error()).Error().Show(u)
		}
	}
}

func publishLabel(source string) string {
	switch source {
	case publishFolder:
		return "A folder"
	case publishRoutes:
		return "HTTP routes"
	default:
		return "One local service"
	}
}

func (v *view) publishFields(source string) ggui.Widget {
	d := v.m.Draft
	switch source {
	case publishFolder:
		serve := d.Field(func(t *tunnelDraft) *string { return &t.Serve })
		return ui.Field("Folder", ui.TextField(serve).Placeholder("/srv/site").Name("Folder")).
			Help("A folder on this machine with index.html. The full path goes into the agent config.")
	case publishRoutes:
		routes := d.Field(func(t *tunnelDraft) *string { return &t.Routes })
		payTo := d.Field(func(t *tunnelDraft) *string { return &t.X402PayTo })
		testnet := d.Field(func(t *tunnelDraft) *bool { return &t.X402Testnet })
		network := d.Field(func(t *tunnelDraft) *string { return &t.X402Network })
		asset := d.Field(func(t *tunnelDraft) *string { return &t.X402Asset })
		endpoints := d.Field(func(t *tunnelDraft) *string { return &t.X402Endpoints })
		return widget.Column(
			ui.Field("Routes", ui.TextArea(routes).Lines(5).Placeholder("/api=3001\n/=5173").Name("Routes")).
				Help("One portal expose --http-route entry per line."),
			ui.Field("Payment wallet", ui.TextField(payTo).Placeholder("0x...").Name("Payment wallet")).
				Help("Required when a route ends in a payment amount."),
			ui.Switch(testnet, "Use a testnet payment network"),
			ui.Field("Payment network", ui.TextField(network).Placeholder("casper:casper-test").Name("Payment network")),
			ui.Field("Payment asset", ui.TextField(asset).Placeholder("hash-...").Name("Payment asset")),
			ui.Field("Payment endpoints", ui.TextField(endpoints).Placeholder("https://x402-facilitator.cspr.cloud").Name("Payment endpoints")).
				Help("Facilitator URLs, separated by commas."),
		).Space(1.25).Stretch()
	default:
		target := d.Field(func(t *tunnelDraft) *string { return &t.Target })
		return ui.Field("Local service", ui.TextField(target).Placeholder("3000 or 127.0.0.1:8080").Name("Local service")).
			Help("A port on this machine, or a host:port the agent can reach.")
	}
}

func (v *view) presentAdd(b ggui.Build) {
	d := v.m.Draft
	publish := d.Field(func(t *tunnelDraft) *string { return &t.Publish })
	name := d.Field(func(t *tunnelDraft) *string { return &t.Name })
	relays := d.Field(func(t *tunnelDraft) *string { return &t.Relays })
	discovery := d.Field(func(t *tunnelDraft) *bool { return &t.Discovery })
	maxRelays := d.Field(func(t *tunnelDraft) *string { return &t.MaxRelays })
	overlay := d.Field(func(t *tunnelDraft) *bool { return &t.Overlay })
	overlayRequire := d.Field(func(t *tunnelDraft) *bool { return &t.OverlayRequire })
	replica := d.Field(func(t *tunnelDraft) *bool { return &t.Replica })
	inspect := d.Field(func(t *tunnelDraft) *bool { return &t.Inspect })
	inspectBodies := d.Field(func(t *tunnelDraft) *bool { return &t.InspectBodies })
	direct := d.Field(func(t *tunnelDraft) *bool { return &t.Direct })
	directRelayedOnly := d.Field(func(t *tunnelDraft) *bool { return &t.DirectRelayedOnly })
	advanced := widget.Column(
		ui.Switch(overlay, "Use the relay overlay"),
		ui.Switch(overlayRequire, "Only through the overlay"),
		ui.Switch(replica, "Share the name with other replicas"),
		ui.Switch(inspect, "Inspect requests"),
		ui.Switch(inspectBodies, "Keep request bodies, which can include passwords and tokens"),
		ui.Switch(direct, "Direct Connect"),
		ui.Switch(directRelayedOnly, "Direct Connect through relays only"),
		ui.Caption("These choices apply only when the tunnel is added. Changing one later requires deleting and re-adding the tunnel."),
	).Space(1)
	form := widget.Column(
		ui.Field("Publish", ui.Select(publish).Options([]string{publishService, publishFolder, publishRoutes}).Format(publishLabel).Name("Publish")),
		ggui.View(publish, v.publishFields),
		ui.Field("Name", ui.TextField(name).Placeholder("my-app").Name("Name")).
			Help("Names the tunnel and its public address."),
		ui.Field("Relays", ui.TextField(relays).Placeholder("https://relay.example.com").Name("Relays")).
			Help("Relay URLs to use, separated by commas."),
		ui.Switch(discovery, "Discover more relays"),
		ui.Field("Max relays", ui.TextField(maxRelays).Placeholder("agent default").Name("Max relays")).
			Help("How many relays carry the tunnel at once."),
		ui.Collapsible(v.m.AddAdvanced, "Advanced", advanced),
		ggui.View(v.m.FormError, formError),
	).Space(1.25).Stretch()
	b.Present(v.m.Adding, ui.Sheet(ui.SheetRight, scroll(form)).
		Title("Expose a local service").
		Description("The agent keeps the tunnel running after this window closes.").
		Footer(
			ui.Button("Expose", func(u ggui.UI) { v.m.addTunnel(u, v.port) }).BindDisabled(v.blocked),
			ui.Button("Cancel", ggui.SetTo(v.m.Adding, false)).Outline(),
		).
		Extent(sheetSize))
}

func (v *view) presentSettings(b ggui.Build) {
	s := v.m.Settings
	maxRelays := s.Field(func(d *settingsDraft) *string { return &d.MaxRelays })
	description := s.Field(func(d *settingsDraft) *string { return &d.Description })
	owner := s.Field(func(d *settingsDraft) *string { return &d.Owner })
	thumbnail := s.Field(func(d *settingsDraft) *string { return &d.Thumbnail })
	tags := s.Field(func(d *settingsDraft) *string { return &d.Tags })
	hide := s.Field(func(d *settingsDraft) *bool { return &d.Hide })
	open := ggui.Bind(func(r ggui.Read) bool { return r.Get(v.m.Editing) != "" }, func(u ggui.UI, open bool) {
		if !open {
			u.Set(v.m.Editing, "")
		}
	})
	form := widget.Column(
		ui.Field("Max relays", ui.TextField(maxRelays).Name("Max relays")).
			Help("How many relays carry the tunnel at once."),
		ui.Field("Description", ui.TextField(description).Name("Description")).
			Help("Shown in the relay's service list."),
		ui.Field("Owner", ui.TextField(owner).Name("Owner")),
		ui.Field("Thumbnail", ui.TextField(thumbnail).Placeholder("https://example.com/logo.png").Name("Thumbnail")).
			Help("Public image URL for the relay's service list."),
		ui.Field("Tags", ui.TextField(tags).Name("Tags")).
			Help("Separated by commas."),
		ui.Switch(hide, "Hide from relay service lists"),
		ggui.View(v.m.FormError, formError),
	).Space(1.25).Stretch()
	b.Present(open, ui.Sheet(ui.SheetRight, scroll(form)).
		Title("Tunnel settings").
		Description("The agent applies these to the running tunnel and keeps them in its config.").
		Footer(
			ui.Button("Save", func(u ggui.UI) { v.m.saveSettings(u, v.port) }).BindDisabled(v.blocked),
			ui.Button("Cancel", ggui.SetTo(v.m.Editing, "")).Outline(),
		).
		Extent(sheetSize))
}

func signInProviderLabel(provider string) string {
	switch provider {
	case appauth.ProviderCredential:
		return "Credential"
	case appauth.ProviderSIWE:
		return "Ethereum wallet"
	case appauth.ProviderOIDC:
		return "OIDC"
	case appauth.ProviderSAML:
		return "SAML"
	case appauth.ProviderEmail:
		return "Email link"
	default:
		return "Off"
	}
}

func (v *view) signInProviderFields(provider string) ggui.Widget {
	d := v.m.SignIn
	switch provider {
	case appauth.ProviderOIDC:
		issuer := d.Field(func(s *signInDraft) *string { return &s.OIDCIssuer })
		clientID := d.Field(func(s *signInDraft) *string { return &s.OIDCClientID })
		secret := d.Field(func(s *signInDraft) *string { return &s.OIDCSecret })
		clearSecret := d.Field(func(s *signInDraft) *bool { return &s.ClearOIDCSecret })
		return widget.Column(
			ui.Field("Issuer URL", ui.TextField(issuer).Placeholder("https://issuer.example").Name("Issuer URL")),
			ui.Field("Client ID", ui.TextField(clientID).Name("Client ID")),
			ui.Field("Client secret", ui.TextField(secret).Password().Name("Client secret")).
				Help("Leave it empty to keep the stored one."),
			ui.Switch(clearSecret, "Clear the stored client secret"),
		).Space(1.25).Stretch()
	case appauth.ProviderSAML:
		metadataURL := d.Field(func(s *signInDraft) *string { return &s.SAMLMetadataURL })
		metadataFile := d.Field(func(s *signInDraft) *string { return &s.SAMLMetadataFile })
		entityID := d.Field(func(s *signInDraft) *string { return &s.SAMLEntityID })
		subject := d.Field(func(s *signInDraft) *string { return &s.SAMLSubject })
		return widget.Column(
			ui.Field("Metadata URL", ui.TextField(metadataURL).Placeholder("https://idp.example/metadata").Name("Metadata URL")),
			ui.Field("Metadata file", ui.TextField(metadataFile).Placeholder("/srv/saml/metadata.xml").Name("Metadata file")),
			ui.Field("Entity ID", ui.TextField(entityID).Name("Entity ID")),
			ui.Field("Subject attribute", ui.TextField(subject).Name("Subject attribute")),
		).Space(1.25).Stretch()
	case appauth.ProviderEmail:
		addr := d.Field(func(s *signInDraft) *string { return &s.SMTPAddr })
		username := d.Field(func(s *signInDraft) *string { return &s.SMTPUsername })
		password := d.Field(func(s *signInDraft) *string { return &s.SMTPPassword })
		clearPassword := d.Field(func(s *signInDraft) *bool { return &s.ClearSMTPPassword })
		from := d.Field(func(s *signInDraft) *string { return &s.SMTPFrom })
		return widget.Column(
			ui.Field("SMTP server", ui.TextField(addr).Placeholder("smtp.example.com:587").Name("SMTP server")),
			ui.Field("SMTP username", ui.TextField(username).Name("SMTP username")),
			ui.Field("SMTP password", ui.TextField(password).Password().Name("SMTP password")).
				Help("Leave it empty to keep the stored one."),
			ui.Switch(clearPassword, "Clear the stored SMTP password"),
			ui.Field("Sender", ui.TextField(from).Placeholder("Portal <login@example.com>").Name("Sender")),
		).Space(1.25).Stretch()
	default:
		return widget.EmptyBox()
	}
}

func (v *view) presentSignIn(b ggui.Build) {
	d := v.m.SignIn
	provider := d.Field(func(s *signInDraft) *string { return &s.Provider })
	allowed := d.Field(func(s *signInDraft) *string { return &s.Allowed })
	headers := d.Field(func(s *signInDraft) *bool { return &s.IdentityHeaders })
	open := ggui.Bind(func(r ggui.Read) bool { return r.Get(v.m.SigningIn) != "" }, func(u ggui.UI, open bool) {
		if !open {
			u.Set(v.m.SigningIn, "")
		}
	})
	form := widget.Column(
		ui.Field("Provider", ui.Select(provider).Options([]string{"", appauth.ProviderCredential, appauth.ProviderSIWE, appauth.ProviderOIDC, appauth.ProviderSAML, appauth.ProviderEmail}).Format(signInProviderLabel).Name("Provider")),
		ui.Field("Allowed visitors", ui.TextArea(allowed).Lines(4).Placeholder("one entry per line").Name("Allowed visitors")).
			Help("Emails for OIDC, SAML, and email sign-in; credentials or wallets for the other providers."),
		ui.Switch(headers, "Send identity headers to the service"),
		ggui.View(provider, v.signInProviderFields),
		ggui.View(v.m.FormError, formError),
	).Space(1.25).Stretch()
	b.Present(open, ui.Sheet(ui.SheetRight, scroll(form)).
		Title("Tunnel sign-in").
		Description("Saving restarts the tunnel and signs visitors out.").
		Footer(
			ui.Button("Save", func(u ggui.UI) { v.m.saveSignIn(u, v.port) }).BindDisabled(v.blocked),
			ui.Button("Cancel", ggui.SetTo(v.m.SigningIn, "")).Outline(),
		).
		Extent(sheetSize))
}

func formError(msg string) ggui.Widget {
	if msg == "" {
		return widget.EmptyBox()
	}
	return ui.Alert("Not done", msg).Destructive()
}

func (v *view) confirmDelete(u ggui.UI, tunnel agent.AgentTunnelStatus) {
	u.Present(ui.AlertDialog("Delete "+tunnel.Label()+"?", "The agent stops the tunnel and removes it from its config. Its public address stops answering.").
		Confirm("Delete", func(u ggui.UI) { v.m.deleteTunnel(u, v.port, tunnel) }).
		Destructive())
}
