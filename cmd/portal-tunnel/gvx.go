package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gosuda/portal-tunnel/v2/cmd/internal/cli"
	"github.com/gosuda/portal-tunnel/v2/cmd/portal-tunnel/tunnel"
	"github.com/gosuda/portal-tunnel/v2/utils"
)

const (
	gvxRuntimeBin          = "rungvx"
	gvxEgressNAT           = "nat"
	gvxEgressDeny          = "deny"
	gvxInfoTimeout         = 15 * time.Second
	gvxStartupReadyTimeout = 30 * time.Second
	gvxProbeRequestTimeout = 2 * time.Second
	gvxProbeInterval       = 100 * time.Millisecond
	gvxShutdownGrace       = 3 * time.Second
	gvxMaxStderrTailLines  = 16
	gvxMaxStderrLineBytes  = 512
)

var (
	errGvxEgressRequiresGvx         = errors.New("--gvx-egress requires --gvx")
	errGvxGuestArgsRequireGvx       = errors.New("guest command arguments after -- require --gvx")
	errGvxGuestCommandEmpty         = errors.New("expected a guest command after --")
	errGvxTargetRequired            = errors.New("--gvx requires an image reference or Linux ELF64 path")
	errGvxIncompatibleWithServe     = errors.New("--gvx cannot be combined with --serve")
	errGvxIncompatibleWithHTTPRoute = errors.New("--gvx cannot be combined with --http-route")
	errGvxIncompatibleWithCache     = errors.New("--gvx cannot be combined with --cache")
	errGvxIncompatibleWithRaw       = errors.New("--gvx cannot be combined with --tcp, --udp, or --udp-addr")
	errGvxPortRange                 = errors.New("--gvx requires a guest port between 1 and 65535 (for example: portal expose 80 --gvx nginx:alpine)")
	errGvxWorkloadExitedCleanly     = errors.New("gvx workload exited")
)

type gvxConfig struct {
	target    string
	egress    string
	guestPort uint16
	guestArgs []string
}

type gvxSystemInfo struct {
	OS                string            `json:"OS"`
	DefaultBackend    string            `json:"DefaultBackend"`
	AvailableBackends []string          `json:"AvailableBackends"`
	BackendWarnings   []string          `json:"BackendWarnings"`
	HostLockdown      string            `json:"HostLockdown"`
	BackendDetails    map[string]string `json:"BackendDetails"`
}

type gvxNATPolicy struct {
	Egress  gvxNATPolicyDirection `json:"egress"`
	Ingress gvxNATPolicyDirection `json:"ingress"`
}

type gvxNATPolicyDirection struct {
	Default string             `json:"default"`
	Rules   []gvxNATPolicyRule `json:"rules,omitempty"`
}

type gvxNATPolicyRule struct {
	Action   string `json:"action"`
	CIDR     string `json:"cidr,omitempty"`
	Protocol string `json:"protocol,omitempty"`
	Ports    string `json:"ports,omitempty"`
}

func splitArgsAtDashDash(args []string) (before, after []string, found bool) {
	for i, arg := range args {
		if arg == "--" {
			return args[:i], args[i+1:], true
		}
	}
	return args, nil, false
}

func parseGvxGuestPort(raw string) (uint16, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, errGvxPortRange
	}
	for i := range len(raw) {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, errGvxPortRange
		}
	}
	port, err := strconv.ParseUint(raw, 10, 16)
	if err != nil || port == 0 {
		return 0, errGvxPortRange
	}
	return uint16(port), nil
}

func resolveExposeGvx(fs *flag.FlagSet, cfg *tunnel.Config, flags exposeFlags, posArgs, guestArgs []string, hasDashDash bool) (*gvxConfig, error) {
	var gvxVisited, gvxEgressVisited bool
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "gvx":
			gvxVisited = true
		case "gvx-egress":
			gvxEgressVisited = true
		}
	})
	if !gvxVisited {
		if gvxEgressVisited {
			return nil, errGvxEgressRequiresGvx
		}
		if hasDashDash {
			return nil, errGvxGuestArgsRequireGvx
		}
		var err error
		cfg.TargetAddr, err = cli.OptionalSingleArg(posArgs, "target")
		return nil, err
	}

	target := strings.TrimSpace(flags.gvx)
	if target == "" || strings.HasPrefix(target, "-") {
		return nil, errGvxTargetRequired
	}
	if hasDashDash && len(guestArgs) == 0 {
		return nil, errGvxGuestCommandEmpty
	}
	if strings.TrimSpace(cfg.Serve) != "" {
		return nil, errGvxIncompatibleWithServe
	}
	if len(flags.httpRoutes) > 0 {
		return nil, errGvxIncompatibleWithHTTPRoute
	}
	if flags.cache || flags.cacheTTL != 0 {
		return nil, errGvxIncompatibleWithCache
	}
	if cfg.TCPEnabled || cfg.UDPEnabled || strings.TrimSpace(cfg.UDPAddr) != "" {
		return nil, errGvxIncompatibleWithRaw
	}

	rawPort, err := cli.OptionalSingleArg(posArgs, "port")
	if err != nil {
		return nil, err
	}
	guestPort, err := parseGvxGuestPort(rawPort)
	if err != nil {
		return nil, err
	}

	egress := strings.ToLower(strings.TrimSpace(flags.gvxEgress))
	if !gvxEgressVisited && egress == "" {
		egress = gvxEgressNAT
	}
	switch egress {
	case gvxEgressNAT, gvxEgressDeny:
	default:
		return nil, fmt.Errorf("--gvx-egress %q: supported values are %s and %s", flags.gvxEgress, gvxEgressNAT, gvxEgressDeny)
	}

	// Select HTTP gateway validation before launching rungvx; replaced with the
	// actual loopback forward once the sandbox publishes its host port.
	cfg.TargetAddr = "http://127.0.0.1:1"
	return &gvxConfig{
		target:    target,
		egress:    egress,
		guestPort: guestPort,
		guestArgs: slices.Clone(guestArgs),
	}, nil
}

// scrubGvxEnviron keeps only host OS, TLS/proxy, registry auth, and gvx cache
// variables so Portal identity keys, visitor-auth secrets, payment tokens, and
// isolation-weakening overrides (such as GVX_ALLOW_NO_HYPERVISOR) never enter
// the rungvx process environment.
func scrubGvxEnviron(environ []string) []string {
	out := make([]string, 0, len(environ))
	for _, entry := range environ {
		key, _, ok := strings.Cut(entry, "=")
		if !ok || !allowGvxEnvKey(key) {
			continue
		}
		out = append(out, entry)
	}
	return out
}

func allowGvxEnvKey(key string) bool {
	switch strings.ToUpper(strings.TrimSpace(key)) {
	case "PATH", "PATHEXT", "SYSTEMROOT", "WINDIR", "SYSTEMDRIVE", "COMSPEC",
		"TEMP", "TMP", "TMPDIR",
		"HOME", "USERPROFILE", "HOMEDRIVE", "HOMEPATH",
		"LOCALAPPDATA", "APPDATA", "PROGRAMDATA",
		"PROGRAMFILES", "PROGRAMFILES(X86)", "COMMONPROGRAMFILES", "COMMONPROGRAMFILES(X86)",
		"USER", "USERNAME", "LOGNAME",
		"LANG", "LC_ALL", "LC_CTYPE", "TZ",
		"NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE",
		"XDG_CACHE_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_RUNTIME_DIR",
		"SSL_CERT_FILE", "SSL_CERT_DIR",
		"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY",
		"DOCKER_CONFIG",
		"GVX_CACHE_DIR", "GVX_VOLUME_DIR", "GVX_KEEP_BLOBS":
		return true
	default:
		return false
	}
}

func lookupGvxBinary() (string, error) {
	binPath, err := exec.LookPath(gvxRuntimeBin)
	if err != nil {
		return "", fmt.Errorf("%s not found in PATH; install gvx (https://github.com/gfire-sigs/gvx) to use --gvx: %w", gvxRuntimeBin, err)
	}
	return binPath, nil
}

func verifyGvxRuntime(ctx context.Context, binPath string, env []string) error {
	infoCtx, cancel := context.WithTimeout(ctx, gvxInfoTimeout)
	defer cancel()

	cmd := exec.CommandContext(infoCtx, binPath, "system", "info", "--format", "json")
	cmd.Env = env
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		detail := strings.TrimSpace(stderr.String())
		if detail != "" {
			return fmt.Errorf("probe gvx runtime (%s system info): %w: %s", gvxRuntimeBin, err, detail)
		}
		return fmt.Errorf("probe gvx runtime (%s system info): %w", gvxRuntimeBin, err)
	}

	var info gvxSystemInfo
	if err := json.Unmarshal(stdout.Bytes(), &info); err != nil {
		return fmt.Errorf("decode %s system info JSON: %w", gvxRuntimeBin, err)
	}
	return validateGvxSystemInfo(runtime.GOOS, info)
}

func validateGvxSystemInfo(hostOS string, info gvxSystemInfo) error {
	defaultBackend := strings.ToLower(strings.TrimSpace(info.DefaultBackend))
	if defaultBackend == "" || defaultBackend == "unavailable" || len(info.AvailableBackends) == 0 {
		if warnings := strings.TrimSpace(strings.Join(info.BackendWarnings, "; ")); warnings != "" {
			return fmt.Errorf("gvx isolation backend is unavailable: %s", warnings)
		}
		return errors.New("gvx isolation backend is unavailable on this host")
	}

	lockdown := strings.ToLower(strings.TrimSpace(info.HostLockdown))
	if lockdown == "" || lockdown == "none" {
		return fmt.Errorf("gvx host self-lockdown is unavailable (%q)", info.HostLockdown)
	}

	effectiveOS := strings.ToLower(strings.TrimSpace(info.OS))
	if effectiveOS == "" {
		effectiveOS = strings.ToLower(strings.TrimSpace(hostOS))
	}
	switch effectiveOS {
	case "windows":
		if defaultBackend != "whpx" || !hasGvxBackend(info.AvailableBackends, "whpx") {
			detail := strings.TrimSpace(strings.Join(info.BackendWarnings, "; "))
			if detail == "" && info.BackendDetails != nil {
				detail = strings.TrimSpace(info.BackendDetails["whpx"])
			}
			if detail != "" {
				return fmt.Errorf("gvx on Windows requires the whpx hypervisor backend for isolated workloads (refusing unconfined systrap fallback): %s", detail)
			}
			return errors.New("gvx on Windows requires the whpx hypervisor backend for isolated workloads (refusing unconfined systrap fallback)")
		}
	case "darwin":
		if !hasGvxBackend(info.AvailableBackends, "hvf") {
			return errors.New("gvx on macOS requires the Hypervisor.framework (hvf) backend")
		}
	case "linux":
		if !hasGvxBackend(info.AvailableBackends, "systrap") && !hasGvxBackend(info.AvailableBackends, "kvm") {
			return fmt.Errorf("gvx on Linux requires systrap or kvm backend, got %v", info.AvailableBackends)
		}
		if !strings.Contains(lockdown, "seccomp") {
			return fmt.Errorf("gvx on Linux requires seccomp host lockdown, got %q", info.HostLockdown)
		}
	}
	return nil
}

func hasGvxBackend(backends []string, want string) bool {
	for _, b := range backends {
		if strings.EqualFold(strings.TrimSpace(b), want) {
			return true
		}
	}
	return false
}

func writeGvxDenyPolicy(guestPort uint16) (tempDir, policyPath string, err error) {
	tempDir, err = os.MkdirTemp("", "portal-gvx-*")
	if err != nil {
		return "", "", fmt.Errorf("create gvx policy directory: %w", err)
	}
	cleanup := func() { _ = os.RemoveAll(tempDir) }
	if err := utils.EnsurePrivateDir(tempDir); err != nil {
		cleanup()
		return "", "", fmt.Errorf("secure gvx policy directory: %w", err)
	}
	policyPath = filepath.Join(tempDir, "nat-policy.json")
	if strings.Contains(policyPath, ",") {
		cleanup()
		return "", "", fmt.Errorf("temporary policy path %q contains ',', which rungvx -net cannot parse", policyPath)
	}
	policy := gvxNATPolicy{
		Egress: gvxNATPolicyDirection{
			Default: "deny",
		},
		Ingress: gvxNATPolicyDirection{
			Default: "deny",
			Rules: []gvxNATPolicyRule{
				{
					Action:   "allow",
					CIDR:     "127.0.0.1/32",
					Protocol: "tcp",
					Ports:    strconv.Itoa(int(guestPort)),
				},
			},
		},
	}
	if err := utils.WriteJSONFile(policyPath, policy, 0o600); err != nil {
		cleanup()
		return "", "", fmt.Errorf("write gvx NAT policy: %w", err)
	}
	return tempDir, policyPath, nil
}

func buildGvxRunArgs(cfg gvxConfig, policyPath string) ([]string, error) {
	netSpec := "nat,isolate-lan"
	switch cfg.egress {
	case gvxEgressNAT:
	case gvxEgressDeny:
		if strings.TrimSpace(policyPath) == "" {
			return nil, errors.New("gvx deny egress policy requires a NAT policy file")
		}
		netSpec += ",policy=" + policyPath
	default:
		return nil, fmt.Errorf("unsupported gvx egress mode %q", cfg.egress)
	}
	args := make([]string, 0, 7+len(cfg.guestArgs))
	args = append(args,
		"run",
		"--backend=auto",
		"--privileged=false",
		"-net="+netSpec,
		fmt.Sprintf("-p=127.0.0.1:0:%d/tcp", cfg.guestPort),
		"--",
		cfg.target,
	)
	args = append(args, cfg.guestArgs...)
	return args, nil
}

func parseGvxPublishedAddr(line string, guestPort uint16) (hostAddr string, matched bool, err error) {
	const prefix = "rungvx: publishing "
	trimmed := strings.TrimSpace(line)
	if !strings.HasPrefix(trimmed, prefix) {
		return "", false, nil
	}
	rest := strings.TrimPrefix(trimmed, prefix)
	rawHost, rawGuest, ok := strings.Cut(rest, " -> ")
	if !ok {
		return "", true, fmt.Errorf("unexpected rungvx publish output %q", trimmed)
	}
	wantGuest := fmt.Sprintf("%d/tcp", guestPort)
	if strings.TrimSpace(rawGuest) != wantGuest {
		return "", true, fmt.Errorf("unexpected rungvx published guest target %q, want %q", strings.TrimSpace(rawGuest), wantGuest)
	}
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(rawHost))
	if err != nil {
		return "", true, fmt.Errorf("parse rungvx published host address %q: %w", rawHost, err)
	}
	if host != "127.0.0.1" {
		return "", true, fmt.Errorf("rungvx published non-loopback host %q; refusing exposure", host)
	}
	if _, err := parseGvxGuestPort(portStr); err != nil {
		return "", true, fmt.Errorf("invalid rungvx published host port %q", portStr)
	}
	return net.JoinHostPort("127.0.0.1", portStr), true, nil
}

type gvxPublishResult struct {
	hostAddr string
	err      error
}

type gvxStderrTail struct {
	mu    sync.Mutex
	lines []string
}

func (t *gvxStderrTail) add(line string) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return
	}
	if len(trimmed) > gvxMaxStderrLineBytes {
		trimmed = trimmed[:gvxMaxStderrLineBytes] + "..."
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.lines) == gvxMaxStderrTailLines {
		copy(t.lines, t.lines[1:])
		t.lines[len(t.lines)-1] = trimmed
		return
	}
	t.lines = append(t.lines, trimmed)
}

func (t *gvxStderrTail) summary() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return strings.Join(t.lines, " | ")
}

type gvxWorkload struct {
	hostAddr   string
	tempDir    string
	cmd        *exec.Cmd
	procCancel context.CancelFunc
	tree       *gvxProcessTree
	tail       *gvxStderrTail
	done       chan struct{}
	waitErr    error
	closeOnce  sync.Once
	closeErr   error
}

func startGvxWorkload(ctx context.Context, cfg gvxConfig) (*gvxWorkload, error) {
	binPath, err := lookupGvxBinary()
	if err != nil {
		return nil, err
	}
	env := scrubGvxEnviron(os.Environ())
	if err := verifyGvxRuntime(ctx, binPath, env); err != nil {
		return nil, err
	}

	var tempDir, policyPath string
	if cfg.egress == gvxEgressDeny {
		tempDir, policyPath, err = writeGvxDenyPolicy(cfg.guestPort)
		if err != nil {
			return nil, err
		}
	}
	runArgs, err := buildGvxRunArgs(cfg, policyPath)
	if err != nil {
		if tempDir != "" {
			_ = os.RemoveAll(tempDir)
		}
		return nil, err
	}

	// Workload shutdown runs through Close() after tunnel lease unregistration,
	// so bind CommandContext to an independent cancelable context rather than ctx.
	procCtx, procCancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(procCtx, binPath, runArgs...)
	cmd.Env = env
	// Keep stdout untouched so `--log-format json` emits only structured records on stdout.
	cmd.Stdout = os.Stderr
	cmd.SysProcAttr = gvxSysProcAttr()
	stderrPipe, err := cmd.StderrPipe()
	if err != nil {
		procCancel()
		if tempDir != "" {
			_ = os.RemoveAll(tempDir)
		}
		return nil, fmt.Errorf("open rungvx stderr pipe: %w", err)
	}

	if err := cmd.Start(); err != nil {
		procCancel()
		if tempDir != "" {
			_ = os.RemoveAll(tempDir)
		}
		return nil, fmt.Errorf("start rungvx: %w", err)
	}

	tree, err := newGvxProcessTree(cmd)
	if err != nil {
		procCancel()
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if tempDir != "" {
			_ = os.RemoveAll(tempDir)
		}
		return nil, fmt.Errorf("confine rungvx process tree: %w", err)
	}

	workload := &gvxWorkload{
		tempDir:    tempDir,
		cmd:        cmd,
		procCancel: procCancel,
		tree:       tree,
		tail:       &gvxStderrTail{},
		done:       make(chan struct{}),
	}

	publishCh := make(chan gvxPublishResult, 1)
	var pipeWG sync.WaitGroup
	pipeWG.Go(func() {
		consumeGvxStderr(stderrPipe, os.Stderr, cfg.guestPort, workload.tail, publishCh)
	})
	go func() {
		pipeWG.Wait()
		workload.waitErr = cmd.Wait()
		close(workload.done)
	}()

	hostAddr, err := workload.awaitPublishedAddr(ctx, publishCh)
	if err != nil {
		_ = workload.Close()
		return nil, err
	}
	workload.hostAddr = hostAddr

	if err := workload.waitHTTPReady(ctx, gvxStartupReadyTimeout); err != nil {
		_ = workload.Close()
		return nil, err
	}
	return workload, nil
}

func consumeGvxStderr(r io.Reader, forward io.Writer, guestPort uint16, tail *gvxStderrTail, publishCh chan<- gvxPublishResult) {
	reader := bufio.NewReader(r)
	sentPublish := false
	for {
		line, err := reader.ReadString('\n')
		if len(line) > 0 {
			if forward != nil {
				_, _ = io.WriteString(forward, line)
			}
			tail.add(line)
			if !sentPublish {
				if hostAddr, matched, parseErr := parseGvxPublishedAddr(line, guestPort); matched {
					sentPublish = true
					publishCh <- gvxPublishResult{hostAddr: hostAddr, err: parseErr}
				}
			}
		}
		if err != nil {
			return
		}
	}
}

func (w *gvxWorkload) awaitPublishedAddr(ctx context.Context, publishCh <-chan gvxPublishResult) (string, error) {
	select {
	case res := <-publishCh:
		return res.hostAddr, res.err
	case <-w.done:
		select {
		case res := <-publishCh:
			if res.err != nil {
				return "", res.err
			}
		default:
		}
		return "", w.startupExitError("exited before publishing loopback forward")
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

func (w *gvxWorkload) waitHTTPReady(ctx context.Context, timeout time.Duration) error {
	readyCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	client := &http.Client{
		Transport: &http.Transport{
			DisableKeepAlives: true,
			Proxy:             nil,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	targetURL := "http://" + w.hostAddr + "/"
	timer := time.NewTimer(gvxProbeInterval)
	defer timer.Stop()

	var lastProbeErr error
	for {
		probeCtx, probeCancel := context.WithTimeout(readyCtx, gvxProbeRequestTimeout)
		req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, targetURL, nil)
		if err != nil {
			probeCancel()
			return err
		}
		resp, err := client.Do(req)
		if err == nil {
			_ = resp.Body.Close()
			probeCancel()
			return nil
		}
		probeCancel()
		lastProbeErr = err

		select {
		case <-w.done:
			return w.startupExitError("exited before guest HTTP service became reachable")
		case <-ctx.Done():
			return ctx.Err()
		case <-readyCtx.Done():
			if summary := w.tail.summary(); summary != "" {
				return fmt.Errorf("guest HTTP service on %s did not become reachable within %s (%w): %s", w.hostAddr, timeout, lastProbeErr, summary)
			}
			return fmt.Errorf("guest HTTP service on %s did not become reachable within %s: %w", w.hostAddr, timeout, lastProbeErr)
		default:
		}

		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(gvxProbeInterval)
		select {
		case <-w.done:
			return w.startupExitError("exited before guest HTTP service became reachable")
		case <-ctx.Done():
			return ctx.Err()
		case <-readyCtx.Done():
			return fmt.Errorf("guest HTTP service on %s did not become reachable within %s: %w", w.hostAddr, timeout, lastProbeErr)
		case <-timer.C:
		}
	}
}

func (w *gvxWorkload) startupExitError(reason string) error {
	summary := w.tail.summary()
	if w.waitErr != nil {
		if summary != "" {
			return fmt.Errorf("gvx workload %s (%w): %s", reason, w.waitErr, summary)
		}
		return fmt.Errorf("gvx workload %s: %w", reason, w.waitErr)
	}
	if summary != "" {
		return fmt.Errorf("gvx workload %s: %s", reason, summary)
	}
	return fmt.Errorf("gvx workload %s", reason)
}

func (w *gvxWorkload) Done() <-chan struct{} {
	return w.done
}

func (w *gvxWorkload) exitCause() error {
	<-w.done
	if w.waitErr == nil {
		return errGvxWorkloadExitedCleanly
	}
	if summary := w.tail.summary(); summary != "" {
		return fmt.Errorf("gvx workload exited (%w): %s", w.waitErr, summary)
	}
	return fmt.Errorf("gvx workload exited: %w", w.waitErr)
}

func (w *gvxWorkload) Close() error {
	if w == nil {
		return nil
	}
	w.closeOnce.Do(func() {
		defer func() {
			if w.procCancel != nil {
				w.procCancel()
			}
			if w.tempDir != "" {
				_ = os.RemoveAll(w.tempDir)
			}
		}()

		select {
		case <-w.done:
			_ = w.tree.close()
			return
		default:
		}

		_ = w.tree.interrupt()
		grace := time.NewTimer(gvxShutdownGrace)
		select {
		case <-w.done:
			grace.Stop()
			_ = w.tree.close()
			return
		case <-grace.C:
		}

		if w.procCancel != nil {
			w.procCancel()
		}
		killErr := w.tree.kill()
		if w.cmd != nil && w.cmd.Process != nil {
			_ = w.cmd.Process.Kill()
		}
		<-w.done
		w.closeErr = errors.Join(killErr, w.tree.close())
	})
	return w.closeErr
}
