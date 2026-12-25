package dashboard

import (
	"cmp"
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"

	"github.com/gosuda/portal-tunnel/v2/cmd/portal-tunnel/agent"
	"github.com/gosuda/portal-tunnel/v2/cmd/portal-tunnel/gateway"
	"github.com/gosuda/portal-tunnel/v2/cmd/portal-tunnel/tunnel"
	"github.com/gosuda/portal-tunnel/v2/portal/discovery"
	"github.com/gosuda/portal-tunnel/v2/utils"
)

const (
	agentDashboardAddFieldName = iota
	agentDashboardAddFieldTarget
	agentDashboardAddFieldHTTPRoutes
	agentDashboardAddFieldX402PayTo
	agentDashboardAddFieldX402Testnet
	agentDashboardAddFieldX402Network
	agentDashboardAddFieldX402Asset
	agentDashboardAddFieldX402Endpoints
	agentDashboardAddFieldRelays
	agentDashboardAddFieldDiscovery
	agentDashboardAddFieldMaxRelays
	agentDashboardAddFieldCount
)

func (m *agentDashboardModel) focusAddTunnelField(field int) {
	fieldCount := agentDashboardAddFieldCount
	if field < 0 {
		field = fieldCount - 1
	}
	if field >= fieldCount {
		field = 0
	}
	m.blurSettingsInputs()
	m.addFocus = field
	m.blurAddTunnelInputs()
	if input := m.focusedAddTunnelInput(); input != nil {
		_ = input.Focus()
	}
}

func (m *agentDashboardModel) focusedAddTunnelInput() *textinput.Model {
	switch m.addFocus {
	case agentDashboardAddFieldName:
		return &m.addName
	case agentDashboardAddFieldTarget:
		return &m.addTarget
	case agentDashboardAddFieldHTTPRoutes:
		return &m.addHTTPRoutes
	case agentDashboardAddFieldX402PayTo:
		return &m.addX402PayTo
	case agentDashboardAddFieldX402Testnet:
		return &m.addX402Testnet
	case agentDashboardAddFieldX402Network:
		return &m.addX402Network
	case agentDashboardAddFieldX402Asset:
		return &m.addX402Asset
	case agentDashboardAddFieldX402Endpoints:
		return &m.addX402Endpoints
	case agentDashboardAddFieldRelays:
		return &m.addRelays
	case agentDashboardAddFieldDiscovery:
		return &m.addDiscovery
	case agentDashboardAddFieldMaxRelays:
		return &m.addMaxRelays
	default:
		return nil
	}
}

func (m *agentDashboardModel) blurAddTunnelInputs() {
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
	} {
		input.Blur()
	}
}

func (m *agentDashboardModel) resetAddTunnelForm() {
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
	} {
		input.Reset()
	}
	m.addX402Testnet.SetValue("false")
	m.addDiscovery.SetValue("true")
	m.addMaxRelays.SetValue(strconv.Itoa(discovery.DefaultMaxActiveRelays))
	m.addX402Testnet.CursorEnd()
	m.addDiscovery.CursorEnd()
	m.addMaxRelays.CursorEnd()
	m.addFocus = agentDashboardAddFieldName
	m.blurAddTunnelInputs()
}

func (m agentDashboardModel) addTunnelFromInput() (tea.Model, tea.Cmd) {
	req, err := m.addTunnelRequest()
	if err != nil {
		m.err = err
		return m, nil
	}

	m.err = nil
	m.addingTunnel = false
	m.resetAddTunnelForm()
	return m, agentDashboardRun(func(ctx context.Context) error {
		return agent.AddTunnel(ctx, m.stateDir, req)
	})
}

func (m agentDashboardModel) addTunnelRequest() (agent.AgentTunnelRequest, error) {
	name := strings.TrimSpace(m.addName.Value())
	if agent.AgentTunnelID(name) == "" {
		return agent.AgentTunnelRequest{}, fmt.Errorf("tunnel name is required")
	}
	target := strings.TrimSpace(m.addTarget.Value())
	routes, err := agentDashboardParseAddHTTPRoutes(m.addHTTPRoutes.Value())
	if err != nil {
		return agent.AgentTunnelRequest{}, err
	}
	x402, err := m.addTunnelX402Config()
	if err != nil {
		return agent.AgentTunnelRequest{}, err
	}
	discoveryOn, maxRelays, err := m.addTunnelRunSettings()
	if err != nil {
		return agent.AgentTunnelRequest{}, err
	}
	relays := utils.SplitCSV(m.addRelays.Value())
	resolvedTarget := target
	if resolvedTarget == "" && len(routes) == 0 {
		resolvedTarget = "127.0.0.1:3000"
	}
	if _, err := (tunnel.Config{
		Name:            name,
		TargetAddr:      resolvedTarget,
		HTTPRoutes:      routes,
		RelayURLs:       relays,
		Discovery:       &discoveryOn,
		MaxActiveRelays: maxRelays,
		X402Config:      x402,
	}).Resolve(); err != nil {
		return agent.AgentTunnelRequest{}, err
	}
	return agent.AgentTunnelRequest{
		Name:            name,
		TargetAddr:      target,
		HTTPRoutes:      routes,
		RelayURLs:       relays,
		Discovery:       &discoveryOn,
		MaxActiveRelays: maxRelays,
		X402Config:      x402,
	}, nil
}

func (m agentDashboardModel) addTunnelX402Config() (gateway.X402Config, error) {
	x402TestnetRaw := cmp.Or(strings.TrimSpace(m.addX402Testnet.Value()), "false")
	x402Testnet, err := strconv.ParseBool(x402TestnetRaw)
	if err != nil {
		return gateway.X402Config{}, fmt.Errorf("X402 Testnet must be true or false")
	}
	return gateway.X402Config{
		PayTo:     strings.TrimSpace(m.addX402PayTo.Value()),
		Testnet:   x402Testnet,
		Network:   strings.ToLower(strings.TrimSpace(m.addX402Network.Value())),
		Asset:     strings.TrimSpace(m.addX402Asset.Value()),
		Endpoints: utils.SplitCSV(m.addX402Endpoints.Value()),
	}, nil
}

func (m agentDashboardModel) addTunnelRunSettings() (bool, int, error) {
	discoveryRaw := cmp.Or(strings.TrimSpace(m.addDiscovery.Value()), "true")
	discoveryOn, err := strconv.ParseBool(discoveryRaw)
	if err != nil {
		return false, 0, fmt.Errorf("discovery must be true or false")
	}
	maxRelaysRaw := cmp.Or(strings.TrimSpace(m.addMaxRelays.Value()), strconv.Itoa(discovery.DefaultMaxActiveRelays))
	maxRelays, err := strconv.Atoi(maxRelaysRaw)
	if err != nil || maxRelays <= 0 {
		return false, 0, fmt.Errorf("max relays must be a positive integer")
	}
	return discoveryOn, maxRelays, nil
}

func agentDashboardParseAddHTTPRoutes(value string) ([]tunnel.HTTPRoute, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil, nil
	}
	var routes []tunnel.HTTPRoute
	seen := make(map[string]struct{})

	for rawSegment := range strings.SplitSeq(value, ";") {
		segment := strings.TrimSpace(rawSegment)
		if segment == "" {
			continue
		}
		route, err := tunnel.ParseHTTPRoute(segment)
		if err != nil {
			return nil, fmt.Errorf("invalid http route %q: %w", segment, err)
		}
		if _, ok := seen[route.Prefix]; ok {
			return nil, fmt.Errorf("duplicate route path %q", route.Prefix)
		}
		seen[route.Prefix] = struct{}{}
		routes = append(routes, route)
	}

	if len(routes) == 0 {
		return nil, fmt.Errorf("at least one http route is required")
	}
	return routes, nil
}

func (m agentDashboardModel) startOrAddTunnel() (tea.Model, tea.Cmd) {
	if !m.addingTunnel {
		m.addingTunnel = true
		m.resetAddTunnelForm()
		m.setActivePane(agentDashboardPaneTunnels)
		m.focusAddTunnelField(agentDashboardAddFieldName)
		return m, nil
	}
	return m.addTunnelFromInput()
}

func (m *agentDashboardModel) cancelTunnelInput() {
	m.addingTunnel = false
	m.resetAddTunnelForm()
}

func (m agentDashboardModel) renderAddTunnelForm(pane *agentDashboardView, width int) {
	rows := []struct {
		label string
		input textinput.Model
		field int
	}{
		{label: "Name", input: m.addName, field: agentDashboardAddFieldName},
		{label: "Target", input: m.addTarget, field: agentDashboardAddFieldTarget},
		{label: "Routes", input: m.addHTTPRoutes, field: agentDashboardAddFieldHTTPRoutes},
		{label: "X402 Pay To", input: m.addX402PayTo, field: agentDashboardAddFieldX402PayTo},
		{label: "X402 Testnet", input: m.addX402Testnet, field: agentDashboardAddFieldX402Testnet},
		{label: "X402 Network", input: m.addX402Network, field: agentDashboardAddFieldX402Network},
		{label: "X402 Asset", input: m.addX402Asset, field: agentDashboardAddFieldX402Asset},
		{label: "X402 Endpoints", input: m.addX402Endpoints, field: agentDashboardAddFieldX402Endpoints},
		{label: "Relays", input: m.addRelays, field: agentDashboardAddFieldRelays},
		{label: "Discovery", input: m.addDiscovery, field: agentDashboardAddFieldDiscovery},
		{label: "Max Relays", input: m.addMaxRelays, field: agentDashboardAddFieldMaxRelays},
	}
	for _, row := range rows {
		focused := m.activePane == agentDashboardPaneTunnels && m.addFocus == row.field
		pane.addInputRow(&m.theme, width, row.label, row.input, agentDashboardActionFocusAddTunnelField, row.field, focused)
	}
}
