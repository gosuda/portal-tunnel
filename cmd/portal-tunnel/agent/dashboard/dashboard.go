package dashboard

import (
	"context"
	"errors"
	"io"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"

	"github.com/gosuda/portal-tunnel/v2/cmd/portal-tunnel/agent"
	"github.com/gosuda/portal-tunnel/v2/portal/discovery"
)

const agentDashboardPollInterval = 2 * time.Second

type agentDashboardAction int

const (
	agentDashboardActionSelectTunnel agentDashboardAction = iota + 1
	agentDashboardActionSelectPane
	agentDashboardActionAddTunnel
	agentDashboardActionCancelAddTunnel
	agentDashboardActionDeleteTunnel
	agentDashboardActionConnectRelay
	agentDashboardActionDisconnectRelay
	agentDashboardActionApplySettings
	agentDashboardActionFocusSettingsField
	agentDashboardActionFocusAddTunnelField
	agentDashboardActionOpenTunnelURL
	agentDashboardActionAnswerYes
	agentDashboardActionAnswerNo
	agentDashboardActionOpenAccess
	agentDashboardActionApplyAccess
	agentDashboardActionCancelAccess
	agentDashboardActionFocusAccessField
)

type agentDashboardPane int

const (
	agentDashboardPaneTunnels agentDashboardPane = iota
	agentDashboardPaneSettings
	agentDashboardPaneRelays
	agentDashboardPaneCount
)

type agentDashboardModel struct {
	configPath string
	stateDir   string
	theme      agentDashboardTheme

	status  agent.AgentStatusResponse
	err     error
	pollErr error

	width  int
	height int

	sidebarScrollX  int
	sidebarDragX    int
	sidebarDragging bool

	selectedTunnelID string
	selectedRelayURL string
	activePane       agentDashboardPane
	confirmDelete    string
	confirmStop      bool
	stopsAgent       bool

	addingTunnel     bool
	addFocus         int
	addName          textinput.Model
	addTarget        textinput.Model
	addHTTPRoutes    textinput.Model
	addX402PayTo     textinput.Model
	addX402Testnet   textinput.Model
	addX402Network   textinput.Model
	addX402Asset     textinput.Model
	addX402Endpoints textinput.Model
	addRelays        textinput.Model
	addDiscovery     textinput.Model
	addMaxRelays     textinput.Model

	settingsEditTunnelID string
	settingsFocus        int
	settingsMaxRelays    textinput.Model
	metadataDescription  textinput.Model
	metadataTags         textinput.Model
	metadataOwner        textinput.Model
	metadataThumbnail    textinput.Model
	metadataHide         textinput.Model

	access agentDashboardAccess
}

type agentDashboardStatusMsg struct {
	status agent.AgentStatusResponse
	err    error
}

type agentDashboardActionMsg struct {
	err error
}

type agentDashboardTickMsg struct{}

// RunDashboard runs the terminal dashboard until the user quits. themeName is a
// palette name the caller has already checked with ValidateDashboardTheme.
// stopsAgent says the caller stops the agent when the dashboard closes; F10 and
// q then ask before closing it.
func RunDashboard(configPath, stateDir, themeName string, stopsAgent bool) error {
	theme := newAgentDashboardTheme(themeName, detectAgentDashboardTerminal())
	model := newAgentDashboardModel(configPath, stateDir, theme)
	model.stopsAgent = stopsAgent
	_, err := tea.NewProgram(model, tea.WithAltScreen(), tea.WithMouseCellMotion()).Run()
	return err
}

// RunForeground starts the Portal agent in-process with terminal logs suppressed,
// opens the interactive dashboard once the Control API is ready, and shuts the agent
// down when the dashboard exits.
func RunForeground(ctx context.Context, configPath string, cfg agent.Config, themeName string) error {
	resolvedConfigPath, err := filepath.Abs(strings.TrimSpace(configPath))
	if err != nil {
		return err
	}
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	prevLogger := log.Logger
	log.Logger = zerolog.New(io.Discard)
	defer func() {
		log.Logger = prevLogger
	}()

	errCh := make(chan error, 1)
	go func() {
		errCh <- agent.Run(runCtx, cfg)
	}()

	readyCtx, readyCancel := context.WithTimeout(runCtx, 15*time.Second)
	_, readyErr := agent.WaitStatus(readyCtx, cfg.Agent.StateDir, errCh)
	readyCancel()
	if readyErr != nil {
		cancel()
		runErr := <-errCh
		if errors.Is(runErr, context.Canceled) {
			runErr = nil
		}
		return errors.Join(readyErr, runErr)
	}

	dashboardErr := RunDashboard(resolvedConfigPath, cfg.Agent.StateDir, themeName, true)
	cancel()
	runErr := <-errCh
	if errors.Is(runErr, context.Canceled) {
		runErr = nil
	}
	if dashboardErr != nil {
		return dashboardErr
	}
	return runErr
}

func newAgentDashboardModel(configPath, stateDir string, theme agentDashboardTheme) agentDashboardModel {
	model := agentDashboardModel{
		configPath: configPath,
		stateDir:   stateDir,
		theme:      theme,
		access:     newAgentDashboardAccess(theme),
	}
	model.setDashboardInputs(theme)
	model.resetAddTunnelForm()
	model.resizeInputs(0)
	return model
}

func (m *agentDashboardModel) setDashboardInputs(theme agentDashboardTheme) {
	m.addName = theme.newInput("myapp")
	m.addTarget = theme.newInput("3000")
	m.addHTTPRoutes = theme.newInput("/paid=3001 GET:0.01; /=5173")
	m.addX402PayTo = theme.newInput("0x...")
	m.addX402Testnet = theme.newInput("false")
	m.addX402Network = theme.newInput("casper:casper-test")
	m.addX402Asset = theme.newInput("hash-...")
	m.addX402Endpoints = theme.newInput("https://x402-facilitator.cspr.cloud")
	m.addRelays = theme.newInput("https://portal.example.com")
	m.addDiscovery = theme.newInput("true")
	defaultMaxRelays := strconv.Itoa(discovery.DefaultMaxActiveRelays)
	m.addMaxRelays = theme.newInput(defaultMaxRelays)
	m.settingsMaxRelays = theme.newInput(defaultMaxRelays)
	m.metadataDescription = theme.newInput("description")
	m.metadataTags = theme.newInput("api,staging")
	m.metadataOwner = theme.newInput("owner")
	m.metadataThumbnail = theme.newInput("https://...")
	m.metadataHide = theme.newInput("true or false")
}

func (m agentDashboardModel) Init() tea.Cmd {
	return tea.Batch(agentDashboardFetchStatus(m.stateDir), agentDashboardTick(), textinput.Blink)
}

func (m agentDashboardModel) shownErr() error {
	if m.pollErr != nil {
		return m.pollErr
	}
	return m.err
}

func (m agentDashboardModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
		m.resizeInputs(msg.Width)
		m.clampSidebarScroll()
		return m, nil
	case agentDashboardTickMsg:
		return m, tea.Batch(agentDashboardFetchStatus(m.stateDir), agentDashboardTick())
	case agentDashboardStatusMsg:
		m.pollErr = msg.err
		if msg.err == nil {
			m.status = msg.status
			if strings.TrimSpace(msg.status.ConfigPath) != "" {
				m.configPath = msg.status.ConfigPath
			}
			m.clampSelection()
			m.syncAccess()
			m.ensureSelectedSettingsDraft()
			m.clampSidebarScroll()
		}
		return m, nil
	case agentDashboardActionMsg:
		m.err = msg.err
		return m, agentDashboardFetchStatus(m.stateDir)
	case agentDashboardAccessMsg:
		m.answerAccess(msg)
		return m, agentDashboardFetchStatus(m.stateDir)
	case tea.KeyMsg:
		return m.updateKeys(msg)
	case tea.MouseMsg:
		return m.updateMouse(msg)
	default:
		return m, nil
	}
}

func (m agentDashboardModel) updateMouse(msg tea.MouseMsg) (tea.Model, tea.Cmd) {
	event := tea.MouseEvent(msg)
	switch event.Button {
	case tea.MouseButtonWheelUp:
		return m.scrollActivePane(-1)
	case tea.MouseButtonWheelDown:
		return m.scrollActivePane(1)
	}
	if m.sidebarDragging {
		switch event.Action {
		case tea.MouseActionMotion:
			m.sidebarScrollX += m.sidebarDragX - event.X
			m.sidebarDragX = event.X
			m.clampSidebarScroll()
			return m, nil
		case tea.MouseActionRelease:
			m.sidebarDragging = false
			return m, nil
		}
	}
	if event.Action != tea.MouseActionPress || event.Button != tea.MouseButtonLeft {
		return m, nil
	}
	if m.mouseInSidebar(event) {
		m.sidebarDragging = true
		m.sidebarDragX = event.X
		return m, nil
	}
	for _, region := range m.layout().regions {
		if event.Y == region.y && event.X >= region.x0 && event.X < region.x1 {
			model, cmd := m.activateLayoutRegion(region)
			return model, cmd
		}
	}
	return m, nil
}

func (m agentDashboardModel) activateLayoutRegion(region agentDashboardRegion) (tea.Model, tea.Cmd) {
	if m.confirming() && region.action != agentDashboardActionAnswerYes && region.action != agentDashboardActionAnswerNo {
		return m, nil
	}
	if region.action == agentDashboardActionSelectPane {
		m.setActivePane(region.pane)
		return m, nil
	}
	if region.action == agentDashboardActionFocusSettingsField {
		m.setActivePane(agentDashboardPaneSettings)
		m.focusSettingsField(region.field)
		return m, nil
	}
	if region.action == agentDashboardActionFocusAccessField {
		m.access.moveFocus(region.field)
		return m, nil
	}
	if region.action == agentDashboardActionFocusAddTunnelField {
		m.setActivePane(agentDashboardPaneTunnels)
		if !m.addingTunnel {
			m.addingTunnel = true
			m.resetAddTunnelForm()
		}
		m.focusAddTunnelField(region.field)
		return m, nil
	}
	return m.runAction(region.action, region.tunnel, region.relay)
}

func (m agentDashboardModel) runAction(action agentDashboardAction, tunnelID, relayURL string) (tea.Model, tea.Cmd) {
	switch action {
	case agentDashboardActionSelectTunnel:
		if tunnelID != "" {
			m.selectTunnel(tunnelID)
		}
	case agentDashboardActionAddTunnel:
		return m.startOrAddTunnel()
	case agentDashboardActionCancelAddTunnel:
		m.cancelTunnelInput()
	case agentDashboardActionDeleteTunnel:
		return m.askDeleteTunnel(tunnelID)
	case agentDashboardActionAnswerYes:
		return m.answerYes()
	case agentDashboardActionAnswerNo:
		return m.answerNo()
	case agentDashboardActionConnectRelay:
		return m.connectSelectedRelay()
	case agentDashboardActionDisconnectRelay:
		return m.disconnectSelectedRelay()
	case agentDashboardActionApplySettings:
		return m.applySettingsEdit()
	case agentDashboardActionOpenAccess:
		return m.openAccess()
	case agentDashboardActionApplyAccess:
		return m.applyAccess()
	case agentDashboardActionCancelAccess:
		m.closeAccess()
	case agentDashboardActionOpenTunnelURL:
		return m.openRelayTunnelURL(tunnelID, relayURL)
	}
	return m, nil
}

func (m agentDashboardModel) answerYes() (tea.Model, tea.Cmd) {
	if m.confirmStop {
		return m, tea.Quit
	}
	tunnelID := m.confirmDelete
	m.confirmDelete = ""
	return m.deleteTunnel(tunnelID)
}

func (m agentDashboardModel) answerNo() (tea.Model, tea.Cmd) {
	m.confirmDelete = ""
	m.confirmStop = false
	return m, nil
}

func (m agentDashboardModel) View() string {
	layout := m.layout()
	lines := layout.lines
	if m.height > 0 {
		if len(lines) > m.height {
			lines = lines[:m.height]
		}
		for len(lines) < m.height {
			lines = append(lines, "")
		}
	}
	return strings.Join(lines, "\n")
}

func (m agentDashboardModel) selectedTunnelIndex() int {
	if len(m.status.Tunnels) == 0 {
		return -1
	}
	for i, tunnel := range m.status.Tunnels {
		if tunnel.ID == m.selectedTunnelID {
			return i
		}
	}
	return 0
}

func (m *agentDashboardModel) selectTunnel(id string) {
	for i, tunnel := range m.status.Tunnels {
		if tunnel.ID == id {
			m.selectTunnelIndex(i)
			return
		}
	}
}

func (m *agentDashboardModel) selectTunnelIndex(index int) {
	if index < 0 || index >= len(m.status.Tunnels) {
		return
	}
	tunnelID := m.status.Tunnels[index].ID
	m.selectedTunnelID = tunnelID
	m.selectedRelayURL = ""
	if len(m.status.Tunnels[index].Relays) > 0 {
		m.selectedRelayURL = m.status.Tunnels[index].Relays[0].RelayURL
	}
	m.loadSettingsDraft(m.status.Tunnels[index])
}

func (m *agentDashboardModel) selectTunnelOffset(delta int) {
	index := m.selectedTunnelIndex()
	next := index + delta
	if next >= 0 && next < len(m.status.Tunnels) {
		m.selectTunnelIndex(next)
	}
}

func (m *agentDashboardModel) selectRelay(relayURL string) {
	m.selectedRelayURL = relayURL
}

func (m *agentDashboardModel) selectRelayOffset(delta int) {
	tunnel, ok := m.selectedTunnelStatus()
	index := m.selectedRelayIndex(tunnel)
	next := index + delta
	if !ok || next < 0 || next >= len(tunnel.Relays) {
		return
	}
	m.selectRelay(tunnel.Relays[next].RelayURL)
}

func (m *agentDashboardModel) setActivePane(pane agentDashboardPane) {
	if pane < 0 {
		pane = agentDashboardPaneCount - 1
	}
	if pane >= agentDashboardPaneCount {
		pane = 0
	}
	m.activePane = pane
	m.blurAddTunnelInputs()
	m.blurSettingsInputs()
	switch pane {
	case agentDashboardPaneTunnels:
		if m.addingTunnel {
			m.focusAddTunnelField(m.addFocus)
		}
	case agentDashboardPaneSettings:
		m.ensureSelectedSettingsDraft()
		if input := m.focusedSettingsInput(); input != nil {
			_ = input.Focus()
		}
	}
}

func (m agentDashboardModel) scrollActivePane(delta int) (tea.Model, tea.Cmd) {
	if !m.accessing() {
		m.selectRelayOffset(delta)
	}
	return m, nil
}

func (m *agentDashboardModel) clampSelection() {
	if !slices.ContainsFunc(m.status.Tunnels, func(tunnel agent.AgentTunnelStatus) bool { return tunnel.ID == m.confirmDelete }) {
		m.confirmDelete = ""
	}
	if _, ok := m.accessTunnel(); m.accessing() && !ok {
		m.closeAccess()
	}
	if len(m.status.Tunnels) == 0 {
		m.selectedTunnelID = ""
		m.selectedRelayURL = ""
		m.clearSettingsDraft()
		return
	}

	tunnelIndex := m.selectedTunnelIndex()
	tunnelID := m.status.Tunnels[tunnelIndex].ID
	m.selectedTunnelID = tunnelID
	m.ensureSettingsDraft(m.status.Tunnels[tunnelIndex])

	relays := m.status.Tunnels[tunnelIndex].Relays
	if len(relays) == 0 {
		m.selectedRelayURL = ""
		return
	}
	if m.selectedRelayURL != "" {
		for _, relay := range relays {
			if relay.RelayURL == m.selectedRelayURL {
				return
			}
		}
	}
	m.selectedRelayURL = relays[0].RelayURL
}

func (m agentDashboardModel) selectedTunnelStatus() (agent.AgentTunnelStatus, bool) {
	index := m.selectedTunnelIndex()
	if index < 0 {
		return agent.AgentTunnelStatus{}, false
	}
	return m.status.Tunnels[index], true
}

func (m agentDashboardModel) selectedRelayIndex(tunnel agent.AgentTunnelStatus) int {
	if len(tunnel.Relays) == 0 {
		return -1
	}
	for i, relay := range tunnel.Relays {
		if relay.RelayURL == m.selectedRelayURL {
			return i
		}
	}
	return 0
}

func (m agentDashboardModel) selectedRelayStatus() (agent.AgentRelayStatus, bool) {
	tunnel, ok := m.selectedTunnelStatus()
	index := m.selectedRelayIndex(tunnel)
	if !ok || index < 0 {
		return agent.AgentRelayStatus{}, false
	}
	return tunnel.Relays[index], true
}

func (m agentDashboardModel) selectedTunnelRelay() (agent.AgentTunnelStatus, agent.AgentRelayStatus, bool) {
	tunnel, ok := m.selectedTunnelStatus()
	if !ok {
		return agent.AgentTunnelStatus{}, agent.AgentRelayStatus{}, false
	}
	relay, ok := m.selectedRelayStatus()
	if !ok {
		return agent.AgentTunnelStatus{}, agent.AgentRelayStatus{}, false
	}
	return tunnel, relay, true
}

func (m *agentDashboardModel) resizeInputs(width int) {
	if width <= 0 {
		width = 88
	}
	mainWidth, _, _ := agentDashboardColumnWidths(width)
	settingsWidth := max(1, min(agentDashboardTunnelInputMaxWidth, mainWidth-agentDashboardFrameWidth-agentDashboardInputChrome))
	for _, input := range []*textinput.Model{
		&m.addName,
		&m.addTarget,
		&m.addHTTPRoutes,
		&m.addX402PayTo,
		&m.addX402Testnet,
		&m.addX402Network,
		&m.addX402Asset,
		&m.addX402Endpoints,
		&m.addRelays,
		&m.addDiscovery,
		&m.addMaxRelays,
		&m.settingsMaxRelays,
		&m.metadataDescription,
		&m.metadataTags,
		&m.metadataOwner,
		&m.metadataThumbnail,
		&m.metadataHide,
		&m.access.add,
		&m.access.issuer,
		&m.access.clientID,
		&m.access.secret,
		&m.access.metadataURL,
		&m.access.metadataFile,
		&m.access.entityID,
		&m.access.subjectAttribute,
		&m.access.smtpAddr,
		&m.access.smtpUsername,
		&m.access.from,
	} {
		input.Width = settingsWidth
		pos := input.Position()
		input.CursorEnd()
		input.SetCursor(pos)
	}
}

func agentDashboardFetchStatus(stateDir string) tea.Cmd {
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		status, err := agent.Status(ctx, stateDir)
		return agentDashboardStatusMsg{status: status, err: err}
	}
}

func agentDashboardTick() tea.Cmd {
	return tea.Tick(agentDashboardPollInterval, func(t time.Time) tea.Msg {
		return agentDashboardTickMsg{}
	})
}

func agentDashboardRun(run func(context.Context) error) tea.Cmd {
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		return agentDashboardActionMsg{err: run(ctx)}
	}
}
