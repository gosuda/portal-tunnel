package gvx

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/gosuda/portal-tunnel/v2/utils"
)

func TestWorkspaceRejectsUnexpectedBindings(t *testing.T) {
	for _, line := range []string{
		`{"host":"0.0.0.0","port":1234,"guest_port":80}`,
		`{"host":"127.0.0.1","port":1234,"guest_port":81}`,
		`{"host":"127.0.0.1","port":0,"guest_port":80}`,
		`{"host":"127.0.0.1","port":65536,"guest_port":80}`,
		`Forwarding 127.0.0.1:1234 -> 80`,
		strings.Repeat(" ", 4096),
	} {
		if _, err := readWorkspaceAddr(strings.NewReader(line+"\n"), 80); err == nil {
			t.Errorf("accepted unexpected binding %q", line)
		}
	}
}

func TestParseConfigAndSplitArgs(t *testing.T) {
	before, after, found := SplitArgs([]string{"8000", "--gvx", "python:3.12-alpine", "--", "python3", "-m", "http.server", "8000"})
	if !found || !reflect.DeepEqual(before, []string{"8000", "--gvx", "python:3.12-alpine"}) || !reflect.DeepEqual(after, []string{"python3", "-m", "http.server", "8000"}) {
		t.Fatalf("SplitArgs() = (%v, %v, %v)", before, after, found)
	}

	cfg, err := ParseConfig("nginx:alpine", "", "80", false, nil, false)
	if err != nil {
		t.Fatalf("ParseConfig(default) failed: %v", err)
	}
	if cfg.Target != "nginx:alpine" || cfg.GuestPort != 80 || cfg.Egress != EgressNAT || len(cfg.GuestArgs) != 0 {
		t.Fatalf("unexpected Config: %+v", cfg)
	}

	withCmd, err := ParseConfig("python:3.12-alpine", "DENY", "8000", true, after, true)
	if err != nil {
		t.Fatalf("ParseConfig(deny + cmd) failed: %v", err)
	}
	if withCmd.Egress != EgressDeny || withCmd.GuestPort != 8000 || !reflect.DeepEqual(withCmd.GuestArgs, after) {
		t.Fatalf("unexpected Config with guest command: %+v", withCmd)
	}

	invalid := []struct {
		target         string
		egress         string
		port           string
		egressExplicit bool
		guestArgs      []string
		hasDashDash    bool
	}{
		{"", "nat", "80", false, nil, false},
		{"   ", "nat", "80", false, nil, false},
		{"-lockdown=false", "nat", "80", false, nil, false},
		{"--privileged", "nat", "80", false, nil, false},
		{"nginx:alpine", "nat", "", false, nil, false},
		{"nginx:alpine", "nat", "0", false, nil, false},
		{"nginx:alpine", "nat", "65536", false, nil, false},
		{"nginx:alpine", "nat", "-80", false, nil, false},
		{"nginx:alpine", "nat", "+80", false, nil, false},
		{"nginx:alpine", "nat", "localhost:80", false, nil, false},
		{"nginx:alpine", "nat", "http://127.0.0.1:80", false, nil, false},
		{"nginx:alpine", "allow-all", "80", true, nil, false},
		{"nginx:alpine", "", "80", true, nil, false},
		{"nginx:alpine", "nat", "80", false, nil, true},
	}
	for _, tc := range invalid {
		if _, err := ParseConfig(tc.target, tc.egress, tc.port, tc.egressExplicit, tc.guestArgs, tc.hasDashDash); err == nil {
			t.Errorf("ParseConfig(%+v) succeeded; want validation error", tc)
		}
	}
}

func TestScrubEnviron(t *testing.T) {
	input := []string{
		"PATH=/usr/local/bin:/usr/bin",
		"HOME=/home/alice",
		"SystemRoot=C:\\Windows",
		"LOCALAPPDATA=C:\\Users\\alice\\AppData\\Local",
		"SSL_CERT_FILE=/etc/ssl/cert.pem",
		"DOCKER_CONFIG=/home/alice/.docker",
		"GVX_CACHE_DIR=/tmp/gvx-cache",
		"IDENTITY_JSON={\"private_key\":\"secret\"}",
		"IDENTITY_PATH=/secret/identity.json",
		"AUTH_OIDC_CLIENT_SECRET=oidc-secret",
		"AUTH_SMTP_PASSWORD=smtp-secret",
		"AUTH_IDENTITY_PROOF=proof-0123456789abcdef",
		"CSPR_CLOUD_API_KEY=cspr-secret",
		"GVX_ALLOW_NO_HYPERVISOR=1",
		"GVX_GPU_ALLOW_LANDLOCK_V4=1",
		"GITHUB_TOKEN=ghs_secret",
		"OPENAI_API_KEY=sk-secret",
	}
	got := scrubEnviron(input)
	for _, entry := range got {
		key, _, _ := strings.Cut(entry, "=")
		switch key {
		case "IDENTITY_JSON", "IDENTITY_PATH", "AUTH_OIDC_CLIENT_SECRET", "AUTH_SMTP_PASSWORD",
			"AUTH_IDENTITY_PROOF", "CSPR_CLOUD_API_KEY", "GVX_ALLOW_NO_HYPERVISOR",
			"GVX_GPU_ALLOW_LANDLOCK_V4", "GITHUB_TOKEN", "OPENAI_API_KEY":
			t.Fatalf("scrubEnviron retained sensitive or isolation-weakening variable %q", entry)
		}
	}
	for _, want := range []string{
		"PATH=/usr/local/bin:/usr/bin",
		"HOME=/home/alice",
		"SystemRoot=C:\\Windows",
		"LOCALAPPDATA=C:\\Users\\alice\\AppData\\Local",
		"SSL_CERT_FILE=/etc/ssl/cert.pem",
		"DOCKER_CONFIG=/home/alice/.docker",
		"GVX_CACHE_DIR=/tmp/gvx-cache",
	} {
		if !slices.Contains(got, want) {
			t.Errorf("scrubEnviron dropped allowed runtime variable %q; got %v", want, got)
		}
	}
}

func TestValidateSystemInfo(t *testing.T) {
	cases := []struct {
		name    string
		hostOS  string
		info    systemInfo
		wantErr bool
	}{
		{
			name:   "windows whpx with lockdown",
			hostOS: "windows",
			info: systemInfo{
				OS:                "windows",
				DefaultBackend:    "whpx",
				AvailableBackends: []string{"whpx", "systrap"},
				HostLockdown:      "restricted-token+job-object+file-broker",
			},
		},
		{
			name:   "windows systrap only rejected",
			hostOS: "windows",
			info: systemInfo{
				OS:                "windows",
				DefaultBackend:    "systrap",
				AvailableBackends: []string{"systrap"},
				HostLockdown:      "restricted-token+job-object+file-broker",
			},
			wantErr: true,
		},
		{
			name:   "darwin hvf with seatbelt",
			hostOS: "darwin",
			info: systemInfo{
				OS:                "darwin",
				DefaultBackend:    "hvf",
				AvailableBackends: []string{"hvf"},
				HostLockdown:      "seatbelt",
			},
		},
		{
			name:   "linux systrap with seccomp",
			hostOS: "linux",
			info: systemInfo{
				OS:                "linux",
				DefaultBackend:    "systrap",
				AvailableBackends: []string{"systrap"},
				HostLockdown:      "landlock (ABI 4) + seccomp",
			},
		},
		{
			name:   "linux seccomp without landlock still isolated",
			hostOS: "linux",
			info: systemInfo{
				OS:                "linux",
				DefaultBackend:    "systrap",
				AvailableBackends: []string{"systrap"},
				HostLockdown:      "seccomp (Landlock unavailable)",
			},
		},
		{
			name:   "unavailable backend rejected",
			hostOS: "linux",
			info: systemInfo{
				OS:             "linux",
				DefaultBackend: "unavailable",
				HostLockdown:   "seccomp",
			},
			wantErr: true,
		},
		{
			name:   "missing host lockdown rejected",
			hostOS: "linux",
			info: systemInfo{
				OS:                "linux",
				DefaultBackend:    "systrap",
				AvailableBackends: []string{"systrap"},
				HostLockdown:      "none",
			},
			wantErr: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateSystemInfo(tc.hostOS, tc.info)
			if (err != nil) != tc.wantErr {
				t.Fatalf("validateSystemInfo() error = %v, wantErr = %v", err, tc.wantErr)
			}
		})
	}
}

func TestBuildRunArgsAndDenyPolicy(t *testing.T) {
	natArgs, err := buildRunArgs(Config{
		Target:    "nginx:alpine",
		Egress:    EgressNAT,
		GuestPort: 80,
		GuestArgs: []string{"nginx", "-g", "daemon off;"},
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	wantNAT := []string{
		"run",
		"--backend=auto",
		"--privileged=false",
		"-net=nat,isolate-lan",
		"-p=127.0.0.1:0:80/tcp",
		"--",
		"nginx:alpine",
		"nginx", "-g", "daemon off;",
	}
	if !reflect.DeepEqual(natArgs, wantNAT) {
		t.Fatalf("buildRunArgs(nat) = %v, want %v", natArgs, wantNAT)
	}

	tempDir, policyPath, err := writeDenyPolicy(8080)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tempDir) })

	var policy natPolicy
	if err := utils.ReadJSONFile(policyPath, &policy); err != nil {
		t.Fatalf("read written NAT policy: %v", err)
	}
	if policy.Egress.Default != "deny" || len(policy.Egress.Rules) != 0 {
		t.Fatalf("unexpected egress policy: %+v", policy.Egress)
	}
	wantIngress := []natPolicyRule{{
		Action:   "allow",
		CIDR:     "127.0.0.1/32",
		Protocol: "tcp",
		Ports:    "8080",
	}}
	if policy.Ingress.Default != "deny" || !reflect.DeepEqual(policy.Ingress.Rules, wantIngress) {
		t.Fatalf("unexpected ingress policy: %+v", policy.Ingress)
	}

	denyArgs, err := buildRunArgs(Config{
		Target:    "app:latest",
		Egress:    EgressDeny,
		GuestPort: 8080,
	}, policyPath)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(denyArgs, "-net=nat,isolate-lan,policy="+policyPath) {
		t.Fatalf("deny args missing policy path: %v", denyArgs)
	}
}

func TestParsePublishedAddr(t *testing.T) {
	addr, matched, err := parsePublishedAddr("rungvx: publishing 127.0.0.1:49493 -> 80/tcp\n", 80)
	if err != nil || !matched || addr != "127.0.0.1:49493" {
		t.Fatalf("parsePublishedAddr(valid) = (%q, %v, %v)", addr, matched, err)
	}
	if _, matched, err := parsePublishedAddr("rungvx: platform=whpx\n", 80); matched || err != nil {
		t.Fatalf("non-publish line matched = %v, err = %v", matched, err)
	}
	for _, bad := range []string{
		"rungvx: publishing 0.0.0.0:49493 -> 80/tcp",
		"rungvx: publishing [::1]:49493 -> 80/tcp",
		"rungvx: publishing 127.0.0.1:49493 -> 81/tcp",
		"rungvx: publishing 127.0.0.1:49493 -> 80/udp",
		"rungvx: publishing 127.0.0.1:0 -> 80/tcp",
		"rungvx: publishing malformed",
	} {
		if _, matched, err := parsePublishedAddr(bad, 80); !matched || err == nil {
			t.Errorf("parsePublishedAddr(%q) = (matched=%v, err=%v), want matched error", bad, matched, err)
		}
	}
}

func TestStartFailsClosedWhenMissing(t *testing.T) {
	t.Setenv("PATH", filepath.Join(t.TempDir(), "empty-bin"))
	_, err := Start(context.Background(), Config{
		Target:    "nginx:alpine",
		Egress:    EgressNAT,
		GuestPort: 80,
	})
	if err == nil || !strings.Contains(err.Error(), "rungvx not found in PATH") {
		t.Fatalf("Start without rungvx = %v, want clear missing-runtime error", err)
	}
}
