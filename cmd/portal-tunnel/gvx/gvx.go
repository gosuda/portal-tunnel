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
	errPortRange         = errors.New("--gvx requires a guest port between 1 and 65535 (for example: portal expose 80 --gvx nginx:alpine)")
)

// Config describes one isolated workload supervised through rungvx.
type Config struct {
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
	if i := slices.Index(args, "--"); i >= 0 {
		return args[:i], args[i+1:], true
	}
	return args, nil, false
}

// ParseConfig validates the guest port, workload target, egress mode, and
// optional guest command arguments for `portal expose <port> --gvx <target>`.
func ParseConfig(rawTarget, rawEgress, rawPort string, egressExplicit bool, guestArgs []string, hasDashDash bool) (Config, error) {
	target := strings.TrimSpace(rawTarget)
	if target == "" || strings.HasPrefix(target, "-") {
		return Config{}, errTargetRequired
	}
	if hasDashDash && len(guestArgs) == 0 {
		return Config{}, errGuestCommandEmpty
	}
	guestPort, err := parseGuestPort(rawPort)
	if err != nil {
		return Config{}, err
	}
	egress := strings.ToLower(strings.TrimSpace(rawEgress))
	if !egressExplicit && egress == "" {
		egress = EgressNAT
	}
	if egress != EgressNAT && egress != EgressDeny {
		return Config{}, fmt.Errorf("--gvx-egress %q: supported values are %s and %s", rawEgress, EgressNAT, EgressDeny)
	}
	return Config{
		Target:    target,
		Egress:    egress,
		GuestPort: guestPort,
		GuestArgs: slices.Clone(guestArgs),
	}, nil
}

func parseGuestPort(raw string) (uint16, error) {
	port, err := strconv.ParseUint(strings.TrimSpace(raw), 10, 16)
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
		if key, _, ok := strings.Cut(entry, "="); ok && allowEnvKey(key) {
			out = append(out, entry)
		}
	}
	return out
}

func allowEnvKey(key string) bool {
	switch strings.ToUpper(strings.TrimSpace(key)) {
	case "PATH", "PATHEXT", "SYSTEMROOT", "WINDIR", "SYSTEMDRIVE", "COMSPEC",
		"TEMP", "TMP", "TMPDIR", "HOME", "USERPROFILE", "HOMEDRIVE", "HOMEPATH",
		"LOCALAPPDATA", "APPDATA", "PROGRAMDATA", "PROGRAMFILES", "PROGRAMFILES(X86)",
		"COMMONPROGRAMFILES", "COMMONPROGRAMFILES(X86)", "USER", "USERNAME", "LOGNAME",
		"LANG", "LC_ALL", "LC_CTYPE", "TZ", "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE",
		"XDG_CACHE_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_RUNTIME_DIR",
		"SSL_CERT_FILE", "SSL_CERT_DIR", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY",
		"DOCKER_CONFIG", "GVX_CACHE_DIR", "GVX_VOLUME_DIR", "GVX_KEEP_BLOBS":
		return true
	default:
		return false
	}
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
		if detail := strings.TrimSpace(stderr.String()); detail != "" {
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
	hasBackend := func(want string) bool {
		return slices.ContainsFunc(info.AvailableBackends, func(b string) bool {
			return strings.EqualFold(strings.TrimSpace(b), want)
		})
	}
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

	switch strings.ToLower(strings.TrimSpace(cmp.Or(info.OS, hostOS))) {
	case "windows":
		if defaultBackend != "whpx" || !hasBackend("whpx") {
			if detail := cmp.Or(strings.TrimSpace(strings.Join(info.BackendWarnings, "; ")), strings.TrimSpace(info.BackendDetails["whpx"])); detail != "" {
				return fmt.Errorf("gvx on Windows requires the whpx hypervisor backend for isolated workloads (refusing unconfined systrap fallback): %s", detail)
			}
			return errors.New("gvx on Windows requires the whpx hypervisor backend for isolated workloads (refusing unconfined systrap fallback)")
		}
	case "darwin":
		if !hasBackend("hvf") {
			return errors.New("gvx on macOS requires the Hypervisor.framework (hvf) backend")
		}
	case "linux":
		if !hasBackend("systrap") && !hasBackend("kvm") {
			return fmt.Errorf("gvx on Linux requires systrap or kvm backend, got %v", info.AvailableBackends)
		}
		if !strings.Contains(lockdown, "seccomp") {
			return fmt.Errorf("gvx on Linux requires seccomp host lockdown, got %q", info.HostLockdown)
		}
	}
	return nil
}

func writeDenyPolicy(guestPort uint16) (tempDir, policyPath string, err error) {
	tempDir, err = os.MkdirTemp("", "portal-gvx-*")
	if err != nil {
		return "", "", fmt.Errorf("create gvx policy directory: %w", err)
	}
	policyPath = filepath.Join(tempDir, "nat-policy.json")
	if err := utils.EnsurePrivateDir(tempDir); err != nil {
		_ = os.RemoveAll(tempDir)
		return "", "", fmt.Errorf("secure gvx policy directory: %w", err)
	}
	if strings.Contains(policyPath, ",") {
		_ = os.RemoveAll(tempDir)
		return "", "", fmt.Errorf("temporary policy path %q contains ',', which rungvx -net cannot parse", policyPath)
	}
	policy := natPolicy{
		Egress: natPolicyDirection{Default: "deny"},
		Ingress: natPolicyDirection{
			Default: "deny",
			Rules:   []natPolicyRule{{Action: "allow", CIDR: "127.0.0.1/32", Protocol: "tcp", Ports: strconv.Itoa(int(guestPort))}},
		},
	}
	if err := utils.WriteJSONFile(policyPath, policy, 0o600); err != nil {
		_ = os.RemoveAll(tempDir)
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
	return append([]string{
		"run", "--backend=auto", "--privileged=false",
		"-net=" + netSpec,
		fmt.Sprintf("-p=127.0.0.1:0:%d/tcp", cfg.GuestPort),
		"--", cfg.Target,
	}, cfg.GuestArgs...), nil
}

func parsePublishedAddr(line string, guestPort uint16) (hostAddr string, matched bool, err error) {
	rest, ok := strings.CutPrefix(strings.TrimSpace(line), "rungvx: publishing ")
	if !ok {
		return "", false, nil
	}
	rawHost, rawGuest, ok := strings.Cut(rest, " -> ")
	if !ok {
		return "", true, fmt.Errorf("unexpected rungvx publish output %q", strings.TrimSpace(line))
	}
	if wantGuest := fmt.Sprintf("%d/tcp", guestPort); strings.TrimSpace(rawGuest) != wantGuest {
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

// Workload owns one running rungvx child process tree, its loopback forward,
// and any temporary host-NAT firewall policy file.
type Workload struct {
	hostAddr   string
	tempDir    string
	cmd        *exec.Cmd
	procCancel context.CancelFunc
	tree       *processTree
	done       chan struct{}
	waitErr    error

	tailMu    sync.Mutex
	tailLines []string

	closeOnce sync.Once
	closeErr  error
}

// Start verifies rungvx isolation capabilities, boots the confined workload,
// and returns once its host loopback HTTP forward answers requests.
func Start(ctx context.Context, cfg Config) (_ *Workload, err error) {
	binPath, err := exec.LookPath(runtimeBin)
	if err != nil {
		return nil, fmt.Errorf("%s not found in PATH; install gvx (https://github.com/gfire-sigs/gvx) to use --gvx: %w", runtimeBin, err)
	}
	env := scrubEnviron(os.Environ())
	if err := verifyRuntime(ctx, binPath, env); err != nil {
		return nil, err
	}

	w := &Workload{}
	defer func() {
		if err != nil {
			_ = w.Close()
		}
	}()

	var policyPath string
	if cfg.Egress == EgressDeny {
		if w.tempDir, policyPath, err = writeDenyPolicy(cfg.GuestPort); err != nil {
			return nil, err
		}
	}
	runArgs, err := buildRunArgs(cfg, policyPath)
	if err != nil {
		return nil, err
	}

	// Workload shutdown runs through Close() after tunnel lease unregistration,
	// so bind CommandContext to an independent cancelable context rather than ctx.
	var procCtx context.Context
	procCtx, w.procCancel = context.WithCancel(context.Background())
	w.cmd = exec.CommandContext(procCtx, binPath, runArgs...)
	w.cmd.Env = env
	// Keep stdout untouched so `--log-format json` emits only structured records on stdout.
	w.cmd.Stdout = os.Stderr
	w.cmd.SysProcAttr = sysProcAttr()
	stderrPipe, err := w.cmd.StderrPipe()
	if err != nil {
		return nil, fmt.Errorf("open rungvx stderr pipe: %w", err)
	}
	if err := w.cmd.Start(); err != nil {
		return nil, fmt.Errorf("start rungvx: %w", err)
	}
	w.done = make(chan struct{})
	publishCh := make(chan publishResult, 1)
	var pipeWG sync.WaitGroup
	pipeWG.Go(func() {
		w.consumeStderr(stderrPipe, cfg.GuestPort, publishCh)
	})
	go func() {
		pipeWG.Wait()
		w.waitErr = w.cmd.Wait()
		close(w.done)
	}()

	if w.tree, err = newProcessTree(w.cmd); err != nil {
		_ = w.cmd.Process.Kill()
		return nil, fmt.Errorf("confine rungvx process tree: %w", err)
	}
	if w.hostAddr, err = w.awaitPublishedAddr(ctx, publishCh); err != nil {
		return nil, err
	}
	if err := w.waitHTTPReady(ctx); err != nil {
		return nil, err
	}
	return w, nil
}

func (w *Workload) recordStderr(line string) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return
	}
	if len(trimmed) > maxStderrLineBytes {
		trimmed = trimmed[:maxStderrLineBytes] + "..."
	}
	w.tailMu.Lock()
	defer w.tailMu.Unlock()
	if len(w.tailLines) == maxStderrTailLines {
		copy(w.tailLines, w.tailLines[1:])
		w.tailLines[len(w.tailLines)-1] = trimmed
		return
	}
	w.tailLines = append(w.tailLines, trimmed)
}

func (w *Workload) stderrSummary() string {
	w.tailMu.Lock()
	defer w.tailMu.Unlock()
	return strings.Join(w.tailLines, " | ")
}

func (w *Workload) consumeStderr(r io.Reader, guestPort uint16, publishCh chan<- publishResult) {
	reader := bufio.NewReader(r)
	sentPublish := false
	for {
		line, err := reader.ReadString('\n')
		if len(line) > 0 {
			_, _ = io.WriteString(os.Stderr, line)
			w.recordStderr(line)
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
		return "", w.formatExitErr("exited before publishing loopback forward")
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

func (w *Workload) waitHTTPReady(ctx context.Context) error {
	readyCtx, cancel := context.WithTimeout(ctx, startupReadyTimeout)
	defer cancel()

	client := &http.Client{
		Transport:     &http.Transport{DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	ticker := time.NewTicker(probeInterval)
	defer ticker.Stop()
	targetURL := w.UpstreamURL() + "/"

	for {
		probeCtx, probeCancel := context.WithTimeout(readyCtx, probeRequestTimeout)
		req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, targetURL, nil)
		if err == nil {
			var resp *http.Response
			resp, err = client.Do(req)
			if err == nil {
				_ = resp.Body.Close()
				probeCancel()
				return nil
			}
		}
		probeCancel()

		select {
		case <-w.done:
			return w.formatExitErr("exited before guest HTTP service became reachable")
		case <-ctx.Done():
			return ctx.Err()
		case <-readyCtx.Done():
			if summary := w.stderrSummary(); summary != "" {
				return fmt.Errorf("guest HTTP service on %s did not become reachable within %s (%w): %s", w.hostAddr, startupReadyTimeout, err, summary)
			}
			return fmt.Errorf("guest HTTP service on %s did not become reachable within %s: %w", w.hostAddr, startupReadyTimeout, err)
		case <-ticker.C:
		}
	}
}

func (w *Workload) formatExitErr(reason string) error {
	summary := w.stderrSummary()
	if w.waitErr != nil && summary != "" {
		return fmt.Errorf("gvx workload %s (%w): %s", reason, w.waitErr, summary)
	}
	if w.waitErr != nil {
		return fmt.Errorf("gvx workload %s: %w", reason, w.waitErr)
	}
	if summary != "" {
		return fmt.Errorf("gvx workload %s: %s", reason, summary)
	}
	return fmt.Errorf("gvx workload %s", reason)
}

// UpstreamURL returns the host loopback HTTP URL forwarded to the guest service.
func (w *Workload) UpstreamURL() string { return "http://" + w.hostAddr }

// Done closes when the rungvx process exits.
func (w *Workload) Done() <-chan struct{} { return w.done }

// ExitErr returns nil after a clean guest exit (status 0) or a descriptive error
// when the workload exited with a nonzero status.
func (w *Workload) ExitErr() error {
	<-w.done
	if w.waitErr == nil {
		return nil
	}
	return w.formatExitErr("exited")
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
			_ = os.RemoveAll(w.tempDir)
		}()
		if w.done == nil {
			return
		}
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
