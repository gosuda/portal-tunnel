package gvx

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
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

	"github.com/gosuda/portal-tunnel/v2/utils"
)

const (
	EgressNAT  = "nat"
	EgressDeny = "deny"

	runtimeBin          = "rungvx"
	infoTimeout         = 15 * time.Second
	startupReadyTimeout = 30 * time.Second
	probeRequestTimeout = 2 * time.Second
	probeInterval       = 100 * time.Millisecond
	shutdownGrace       = 3 * time.Second
	maxStderrTailLines  = 16
	maxStderrLineBytes  = 512
)

var (
	errGuestCommandEmpty = errors.New("expected a guest command after --")
	errTargetRequired    = errors.New("--gvx requires an image reference or Linux ELF64 path")
	errPortRange         = errors.New("expected a decimal guest port between 1 and 65535")
)

// Config selects a new rungvx workload or a forward into a running CohotFS workspace.
type Config struct {
	CohotFS   bool
	Target    string
	Egress    string
	GuestPort uint16
	GuestArgs []string
}

type systemInfo struct {
	OS                string            `json:"OS"`
	DefaultBackend    string            `json:"DefaultBackend"`
	AvailableBackends []string          `json:"AvailableBackends"`
	BackendWarnings   []string          `json:"BackendWarnings"`
	HostLockdown      string            `json:"HostLockdown"`
	BackendDetails    map[string]string `json:"BackendDetails"`
}

type natPolicy struct {
	Egress  natPolicyDirection `json:"egress"`
	Ingress natPolicyDirection `json:"ingress"`
}

type natPolicyDirection struct {
	Default string          `json:"default"`
	Rules   []natPolicyRule `json:"rules,omitempty"`
}

type natPolicyRule struct {
	Action   string `json:"action"`
	CIDR     string `json:"cidr,omitempty"`
	Protocol string `json:"protocol,omitempty"`
	Ports    string `json:"ports,omitempty"`
}

// SplitArgs splits CLI arguments around the first "--" guest command separator.
func SplitArgs(args []string) (before, after []string, found bool) {
	for i, arg := range args {
		if arg == "--" {
			return args[:i], args[i+1:], true
		}
	}
	return args, nil, false
}

// Normalize trims fields, defaults Egress to EgressNAT when unset, and clones
// GuestArgs so callers retain ownership of their slice.
func (c Config) Normalize() Config {
	c.Target = strings.TrimSpace(c.Target)
	if !c.CohotFS {
		c.Egress = cmp.Or(strings.ToLower(strings.TrimSpace(c.Egress)), EgressNAT)
	}
	c.GuestArgs = slices.Clone(c.GuestArgs)
	return c
}

// Validate checks the workload target, guest port, and egress policy.
func (c Config) Validate() error {
	target := strings.TrimSpace(c.Target)
	if c.GuestPort == 0 {
		return errPortRange
	}
	if c.CohotFS {
		if target == "" || strings.HasPrefix(target, "-") {
			return errors.New("--cohotfs requires a workspace name")
		}
		if c.Egress != "" || len(c.GuestArgs) != 0 {
			return errors.New("--cohotfs cannot configure an existing workspace's command or egress")
		}
		return nil
	}
	if target == "" || strings.HasPrefix(target, "-") {
		return errTargetRequired
	}
	switch cmp.Or(strings.ToLower(strings.TrimSpace(c.Egress)), EgressNAT) {
	case EgressNAT, EgressDeny:
		return nil
	default:
		return fmt.Errorf("--gvx-egress %q: supported values are %s and %s", c.Egress, EgressNAT, EgressDeny)
	}
}

// ParseConfig validates the guest port, workload target, egress mode, and
// optional guest command arguments for `portal expose <port> --gvx <target>`.
func ParseConfig(rawTarget, rawEgress, rawPort string, egressExplicit bool, guestArgs []string, hasDashDash bool) (Config, error) {
	if hasDashDash && len(guestArgs) == 0 {
		return Config{}, errGuestCommandEmpty
	}
	if egressExplicit && strings.TrimSpace(rawEgress) == "" {
		return Config{}, fmt.Errorf("--gvx-egress %q: supported values are %s and %s", rawEgress, EgressNAT, EgressDeny)
	}
	guestPort, err := parseGuestPort(rawPort)
	if err != nil {
		return Config{}, err
	}
	cfg := Config{
		Target:    rawTarget,
		Egress:    rawEgress,
		GuestPort: guestPort,
		GuestArgs: guestArgs,
	}.Normalize()
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// ParseWorkspace selects a forward without requesting any guest changes.
func ParseWorkspace(name, rawPort string) (Config, error) {
	port, err := parseGuestPort(rawPort)
	if err != nil {
		return Config{}, err
	}
	cfg := Config{CohotFS: true, Target: strings.TrimSpace(name), GuestPort: port}
	return cfg, cfg.Validate()
}

func readWorkspaceAddr(r io.Reader, guestPort uint16) (string, error) {
	var endpoint struct {
		Host      string `json:"host"`
		Port      uint16 `json:"port"`
		GuestPort uint16 `json:"guest_port"`
	}
	line, err := bufio.NewReader(r).ReadSlice('\n')
	if err != nil {
		return "", fmt.Errorf("read cohotfs port-forward readiness (requires --json support): %w", err)
	}
	if err := json.Unmarshal(line, &endpoint); err != nil {
		return "", fmt.Errorf("decode cohotfs port-forward readiness: %w", err)
	}
	if endpoint.Host != "127.0.0.1" || endpoint.Port == 0 || endpoint.GuestPort != guestPort {
		return "", errors.New("cohotfs returned an unexpected loopback binding or guest port")
	}
	return net.JoinHostPort(endpoint.Host, strconv.Itoa(int(endpoint.Port))), nil
}

func parseGuestPort(raw string) (uint16, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, errPortRange
	}
	for i := range len(raw) {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, errPortRange
		}
	}
	port, err := strconv.ParseUint(raw, 10, 16)
	if err != nil || port == 0 {
		return 0, errPortRange
	}
	return uint16(port), nil
}

// scrubEnviron keeps only host OS, TLS/proxy, registry auth, and gvx cache
// variables so Portal identity keys, visitor-auth secrets, payment tokens, and
// isolation-weakening overrides (such as GVX_ALLOW_NO_HYPERVISOR) never enter
// the rungvx process environment.
func scrubEnviron(environ []string) []string {
	out := make([]string, 0, len(environ))
	for _, entry := range environ {
		key, _, ok := strings.Cut(entry, "=")
		if !ok || !allowEnvKey(key) {
			continue
		}
		out = append(out, entry)
	}
	return out
}

func allowEnvKey(key string) bool {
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

func lookupBinary() (string, error) {
	binPath, err := exec.LookPath(runtimeBin)
	if err != nil {
		return "", fmt.Errorf("%s not found in PATH; install gvx (https://github.com/gfire-sigs/gvx) to use --gvx: %w", runtimeBin, err)
	}
	return binPath, nil
}

func verifyRuntime(ctx context.Context, binPath string, env []string) error {
	infoCtx, cancel := context.WithTimeout(ctx, infoTimeout)
	defer cancel()

	cmd := exec.CommandContext(infoCtx, binPath, "system", "info", "--format", "json")
	cmd.Env = env
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		detail := strings.TrimSpace(stderr.String())
		if detail != "" {
			return fmt.Errorf("probe gvx runtime (%s system info): %w: %s", runtimeBin, err, detail)
		}
		return fmt.Errorf("probe gvx runtime (%s system info): %w", runtimeBin, err)
	}

	var info systemInfo
	if err := json.Unmarshal(stdout.Bytes(), &info); err != nil {
		return fmt.Errorf("decode %s system info JSON: %w", runtimeBin, err)
	}
	return validateSystemInfo(runtime.GOOS, info)
}

func validateSystemInfo(hostOS string, info systemInfo) error {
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
		if defaultBackend != "whpx" || !hasBackend(info.AvailableBackends, "whpx") {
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
		if !hasBackend(info.AvailableBackends, "hvf") {
			return errors.New("gvx on macOS requires the Hypervisor.framework (hvf) backend")
		}
	case "linux":
		if !hasBackend(info.AvailableBackends, "systrap") && !hasBackend(info.AvailableBackends, "kvm") {
			return fmt.Errorf("gvx on Linux requires systrap or kvm backend, got %v", info.AvailableBackends)
		}
		if !strings.Contains(lockdown, "seccomp") {
			return fmt.Errorf("gvx on Linux requires seccomp host lockdown, got %q", info.HostLockdown)
		}
	}
	return nil
}

func hasBackend(backends []string, want string) bool {
	for _, b := range backends {
		if strings.EqualFold(strings.TrimSpace(b), want) {
			return true
		}
	}
	return false
}

func writeDenyPolicy(guestPort uint16) (tempDir, policyPath string, err error) {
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
	policy := natPolicy{
		Egress: natPolicyDirection{
			Default: "deny",
		},
		Ingress: natPolicyDirection{
			Default: "deny",
			Rules: []natPolicyRule{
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

func buildRunArgs(cfg Config, policyPath string) ([]string, error) {
	netSpec := "nat,isolate-lan"
	switch cfg.Egress {
	case EgressNAT:
	case EgressDeny:
		if strings.TrimSpace(policyPath) == "" {
			return nil, errors.New("gvx deny egress policy requires a NAT policy file")
		}
		netSpec += ",policy=" + policyPath
	default:
		return nil, fmt.Errorf("unsupported gvx egress mode %q", cfg.Egress)
	}
	args := make([]string, 0, 7+len(cfg.GuestArgs))
	args = append(args,
		"run",
		"--backend=auto",
		"--privileged=false",
		"-net="+netSpec,
		fmt.Sprintf("-p=127.0.0.1:0:%d/tcp", cfg.GuestPort),
		"--",
		cfg.Target,
	)
	args = append(args, cfg.GuestArgs...)
	return args, nil
}

func parsePublishedAddr(line string, guestPort uint16) (hostAddr string, matched bool, err error) {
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
	if _, err := parseGuestPort(portStr); err != nil {
		return "", true, fmt.Errorf("invalid rungvx published host port %q", portStr)
	}
	return net.JoinHostPort("127.0.0.1", portStr), true, nil
}

type publishResult struct {
	hostAddr string
	err      error
}

type stderrTail struct {
	mu    sync.Mutex
	lines []string
}

func (t *stderrTail) add(line string) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return
	}
	if len(trimmed) > maxStderrLineBytes {
		trimmed = trimmed[:maxStderrLineBytes] + "..."
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.lines) == maxStderrTailLines {
		copy(t.lines, t.lines[1:])
		t.lines[len(t.lines)-1] = trimmed
		return
	}
	t.lines = append(t.lines, trimmed)
}

func (t *stderrTail) summary() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return strings.Join(t.lines, " | ")
}

// Workload owns one running rungvx child process tree, its loopback forward,
// and any temporary host-NAT firewall policy file.
type Workload struct {
	hostAddr   string
	tempDir    string
	cmd        *exec.Cmd
	procCancel context.CancelFunc
	tree       *processTree
	tail       *stderrTail
	done       chan struct{}
	waitErr    error
	closeOnce  sync.Once
	closeErr   error
}

// Start owns only the forward for an existing workspace, never its worker.
func Start(ctx context.Context, cfg Config) (*Workload, error) {
	env := scrubEnviron(os.Environ())
	if cfg.CohotFS {
		if sock := os.Getenv("SSH_AUTH_SOCK"); sock != "" {
			env = append(env, "SSH_AUTH_SOCK="+sock)
		}
		args := []string{"port-forward", cfg.Target, fmt.Sprintf("127.0.0.1:0:%d", cfg.GuestPort), "--json"}
		return supervise(ctx, cfg, "cohotfs", args, env, "")
	}
	binPath, err := lookupBinary()
	if err != nil {
		return nil, err
	}
	if err := verifyRuntime(ctx, binPath, env); err != nil {
		return nil, err
	}

	var tempDir, policyPath string
	if cfg.Egress == EgressDeny {
		tempDir, policyPath, err = writeDenyPolicy(cfg.GuestPort)
		if err != nil {
			return nil, err
		}
	}
	runArgs, err := buildRunArgs(cfg, policyPath)
	if err != nil {
		if tempDir != "" {
			_ = os.RemoveAll(tempDir)
		}
		return nil, err
	}

	return supervise(ctx, cfg, binPath, runArgs, env, tempDir)
}

func supervise(ctx context.Context, cfg Config, binPath string, runArgs, env []string, tempDir string) (*Workload, error) {
	// Workload shutdown runs through Close() after tunnel lease unregistration,
	// so bind CommandContext to an independent cancelable context rather than ctx.
	procCtx, procCancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(procCtx, binPath, runArgs...)
	cmd.Env = env
	// Keep stdout untouched so `--log-format json` emits only structured records on stdout.
	cmd.SysProcAttr = sysProcAttr()
	var pipe io.ReadCloser
	var err error
	if cfg.CohotFS {
		cmd.Stderr = os.Stderr
		pipe, err = cmd.StdoutPipe()
	} else {
		cmd.Stdout = os.Stderr
		pipe, err = cmd.StderrPipe()
	}
	if err != nil {
		procCancel()
		if tempDir != "" {
			_ = os.RemoveAll(tempDir)
		}
		return nil, fmt.Errorf("open %s readiness pipe: %w", cmd.Path, err)
	}

	if err := cmd.Start(); err != nil {
		procCancel()
		if tempDir != "" {
			_ = os.RemoveAll(tempDir)
		}
		return nil, fmt.Errorf("start %s: %w", cmd.Path, err)
	}

	tree, err := newProcessTree(cmd)
	if err != nil {
		procCancel()
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if tempDir != "" {
			_ = os.RemoveAll(tempDir)
		}
		return nil, fmt.Errorf("confine %s process tree: %w", cmd.Path, err)
	}

	workload := &Workload{
		tempDir:    tempDir,
		cmd:        cmd,
		procCancel: procCancel,
		tree:       tree,
		tail:       &stderrTail{},
		done:       make(chan struct{}),
	}

	publishCh := make(chan publishResult, 1)
	var pipeWG sync.WaitGroup
	pipeWG.Go(func() {
		if cfg.CohotFS {
			addr, err := readWorkspaceAddr(pipe, cfg.GuestPort)
			publishCh <- publishResult{hostAddr: addr, err: err}
			_, _ = io.Copy(io.Discard, pipe)
			return
		}
		consumeStderr(pipe, os.Stderr, cfg.GuestPort, workload.tail, publishCh)
	})
	go func() {
		pipeWG.Wait()
		workload.waitErr = cmd.Wait()
		close(workload.done)
	}()

	if cfg.CohotFS {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, startupReadyTimeout)
		defer cancel()
	}
	hostAddr, err := workload.awaitPublishedAddr(ctx, publishCh)
	if err != nil {
		_ = workload.Close()
		return nil, err
	}
	workload.hostAddr = hostAddr

	if err := workload.waitHTTPReady(ctx, startupReadyTimeout); err != nil {
		_ = workload.Close()
		return nil, err
	}
	return workload, nil
}

func consumeStderr(r io.Reader, forward io.Writer, guestPort uint16, tail *stderrTail, publishCh chan<- publishResult) {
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
				if hostAddr, matched, parseErr := parsePublishedAddr(line, guestPort); matched {
					sentPublish = true
					publishCh <- publishResult{hostAddr: hostAddr, err: parseErr}
				}
			}
		}
		if err != nil {
			return
		}
	}
}

func (w *Workload) awaitPublishedAddr(ctx context.Context, publishCh <-chan publishResult) (string, error) {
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

func (w *Workload) waitHTTPReady(ctx context.Context, timeout time.Duration) error {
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
	timer := time.NewTimer(probeInterval)
	defer timer.Stop()

	var lastProbeErr error
	for {
		probeCtx, probeCancel := context.WithTimeout(readyCtx, probeRequestTimeout)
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
		timer.Reset(probeInterval)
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

func (w *Workload) startupExitError(reason string) error {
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

// UpstreamURL returns the host loopback HTTP URL forwarded to the guest service.
func (w *Workload) UpstreamURL() string {
	return "http://" + w.hostAddr
}

// Done closes when the rungvx process exits.
func (w *Workload) Done() <-chan struct{} {
	return w.done
}

// ExitErr returns nil after a clean guest exit (status 0) or a descriptive error
// when the workload exited with a nonzero status.
func (w *Workload) ExitErr() error {
	<-w.done
	if w.waitErr == nil {
		return nil
	}
	if summary := w.tail.summary(); summary != "" {
		return fmt.Errorf("gvx workload exited (%w): %s", w.waitErr, summary)
	}
	return fmt.Errorf("gvx workload exited: %w", w.waitErr)
}

// Close stops the rungvx process tree and deletes any temporary policy files.
func (w *Workload) Close() error {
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
		grace := time.NewTimer(shutdownGrace)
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
