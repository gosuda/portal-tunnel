package main

import (
	"net/http"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/gosuda/portal-tunnel/v2/portal"
)

type relayMetrics struct {
	handler  http.Handler
	requests *prometheus.CounterVec
	duration *prometheus.HistogramVec
}

func registerRelayGauges(registry *prometheus.Registry, server *portal.Server) {
	registry.MustRegister(
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Name: "portal_relay_active_leases",
			Help: "Current non-expired relay lease registrations, counted once per lease.",
		}, func() float64 { return float64(server.Stats().ActiveLeases) }),
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Name: "portal_relay_active_connections",
			Help: "Current bridged HTTP/SNI and raw TCP stream connections, including overlay streams.",
		}, func() float64 { return float64(server.Stats().ActiveConnections) }),
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Name: "portal_relay_active_udp_flows",
			Help: "Current tracked UDP flows on active leases, including idle flows until expiry.",
		}, func() float64 { return float64(server.Stats().ActiveUDPFlows) }),
		prometheus.NewCounterFunc(prometheus.CounterOpts{
			Name: "portal_relay_forwarded_stream_bytes_total",
			Help: "Cumulative successful HTTP/SNI and raw TCP stream bytes written in both directions, excluding UDP; resets with the Server instance.",
		}, func() float64 { return float64(server.Stats().ForwardedBytes) }),
		newOverlayCollector(server),
	)
}

type overlayCollector struct {
	server               *portal.Server
	readyDesc            *prometheus.Desc
	floodfillDesc        *prometheus.Desc
	reachableDesc        *prometheus.Desc
	drainingDesc         *prometheus.Desc
	netdbRoutersDesc     *prometheus.Desc
	netdbFloodfillsDesc  *prometheus.Desc
	sessionsDesc         *prometheus.Desc
	activeTunnelsDesc    *prometheus.Desc
	participatingDesc    *prometheus.Desc
	forwardedTunnelsDesc *prometheus.Desc
	transportBytesDesc   *prometheus.Desc
}

func newOverlayCollector(server *portal.Server) *overlayCollector {
	return &overlayCollector{
		server: server,
		readyDesc: prometheus.NewDesc(
			"portal_overlay_ready",
			"1 when the relay IVNP overlay runtime has converged and is accepting reverse streams.",
			nil, nil,
		),
		floodfillDesc: prometheus.NewDesc(
			"portal_overlay_floodfill",
			"1 when the relay IVNP overlay is configured for NetDB floodfill participation.",
			nil, nil,
		),
		reachableDesc: prometheus.NewDesc(
			"portal_overlay_network_reachable",
			"1 when the IVNP router reports external reachability on the named network.",
			[]string{"network"}, nil,
		),
		drainingDesc: prometheus.NewDesc(
			"portal_overlay_network_draining",
			"1 while the IVNP router is gracefully draining transit tunnels on the named network.",
			[]string{"network"}, nil,
		),
		netdbRoutersDesc: prometheus.NewDesc(
			"portal_overlay_netdb_routers",
			"Current known routers in the local IVNP NetDB for the named network.",
			[]string{"network"}, nil,
		),
		netdbFloodfillsDesc: prometheus.NewDesc(
			"portal_overlay_netdb_floodfills",
			"Current known floodfills in the local IVNP NetDB for the named network.",
			[]string{"network"}, nil,
		),
		sessionsDesc: prometheus.NewDesc(
			"portal_overlay_sessions",
			"Current active IVNP transport sessions by network and transport protocol.",
			[]string{"network", "transport"}, nil,
		),
		activeTunnelsDesc: prometheus.NewDesc(
			"portal_overlay_active_tunnels",
			"Current active local exploratory and client tunnels on the named IVNP network.",
			[]string{"network"}, nil,
		),
		participatingDesc: prometheus.NewDesc(
			"portal_overlay_participating_tunnels",
			"Current active transit tunnels carried for peer routers on the named IVNP network.",
			[]string{"network"}, nil,
		),
		forwardedTunnelsDesc: prometheus.NewDesc(
			"portal_overlay_participating_forwarded_total",
			"Cumulative transit tunnel frames forwarded for peer routers on the named IVNP network.",
			[]string{"network"}, nil,
		),
		transportBytesDesc: prometheus.NewDesc(
			"portal_overlay_transport_bytes_total",
			"Cumulative IVNP transport bytes sent or received on the named network.",
			[]string{"network", "direction"}, nil,
		),
	}
}

func (c *overlayCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- c.readyDesc
	ch <- c.floodfillDesc
	ch <- c.reachableDesc
	ch <- c.drainingDesc
	ch <- c.netdbRoutersDesc
	ch <- c.netdbFloodfillsDesc
	ch <- c.sessionsDesc
	ch <- c.activeTunnelsDesc
	ch <- c.participatingDesc
	ch <- c.forwardedTunnelsDesc
	ch <- c.transportBytesDesc
}

func (c *overlayCollector) Collect(ch chan<- prometheus.Metric) {
	stats := c.server.OverlayStats()
	ch <- prometheus.MustNewConstMetric(c.readyDesc, prometheus.GaugeValue, boolFloat(stats.Ready))
	ch <- prometheus.MustNewConstMetric(c.floodfillDesc, prometheus.GaugeValue, boolFloat(stats.Floodfill))
	for _, net := range stats.Networks {
		ch <- prometheus.MustNewConstMetric(c.reachableDesc, prometheus.GaugeValue, boolFloat(net.Reachable), net.Network)
		ch <- prometheus.MustNewConstMetric(c.drainingDesc, prometheus.GaugeValue, boolFloat(net.Draining), net.Network)
		ch <- prometheus.MustNewConstMetric(c.netdbRoutersDesc, prometheus.GaugeValue, float64(net.NetDBRouters), net.Network)
		ch <- prometheus.MustNewConstMetric(c.netdbFloodfillsDesc, prometheus.GaugeValue, float64(net.NetDBFloodfills), net.Network)
		ch <- prometheus.MustNewConstMetric(c.sessionsDesc, prometheus.GaugeValue, float64(net.VQUICSessions), net.Network, "vquic")
		ch <- prometheus.MustNewConstMetric(c.sessionsDesc, prometheus.GaugeValue, float64(net.VTLSSessions), net.Network, "vtls")
		ch <- prometheus.MustNewConstMetric(c.sessionsDesc, prometheus.GaugeValue, float64(net.NTCP2Sessions), net.Network, "ntcp2")
		ch <- prometheus.MustNewConstMetric(c.sessionsDesc, prometheus.GaugeValue, float64(net.SSU2Sessions), net.Network, "ssu2")
		ch <- prometheus.MustNewConstMetric(c.activeTunnelsDesc, prometheus.GaugeValue, float64(net.ActiveTunnels), net.Network)
		ch <- prometheus.MustNewConstMetric(c.participatingDesc, prometheus.GaugeValue, float64(net.ParticipatingTunnels), net.Network)
		ch <- prometheus.MustNewConstMetric(c.forwardedTunnelsDesc, prometheus.CounterValue, float64(net.ParticipatingForwarded), net.Network)
		ch <- prometheus.MustNewConstMetric(c.transportBytesDesc, prometheus.CounterValue, float64(net.SentBytes), net.Network, "sent")
		ch <- prometheus.MustNewConstMetric(c.transportBytesDesc, prometheus.CounterValue, float64(net.ReceivedBytes), net.Network, "received")
	}
}

func boolFloat(v bool) float64 {
	if v {
		return 1
	}
	return 0
}

func newRelayHTTPVectors() (*prometheus.CounterVec, *prometheus.HistogramVec) {
	requests := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "portal_relay_http_requests_total",
		Help: "HTTP requests handled by the relay, by normalized method and response status.",
	}, []string{"method", "code"})
	duration := prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "portal_relay_http_request_duration_seconds",
		Help:    "HTTP request handling duration in seconds, by response status.",
		Buckets: prometheus.DefBuckets,
	}, []string{"code"})
	return requests, duration
}

func newRelayMetrics(server *portal.Server) *relayMetrics {
	registry := prometheus.NewRegistry()
	registry.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	registerRelayGauges(registry, server)
	requests, duration := newRelayHTTPVectors()
	registry.MustRegister(requests, duration)
	return &relayMetrics{
		handler:  promhttp.HandlerFor(registry, promhttp.HandlerOpts{}),
		requests: requests,
		duration: duration,
	}
}

func (m *relayMetrics) instrument(next http.Handler) http.Handler {
	return promhttp.InstrumentHandlerCounter(m.requests,
		promhttp.InstrumentHandlerDuration(m.duration, next))
}
