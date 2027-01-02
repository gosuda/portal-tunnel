package main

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

func TestExposeGvxFlagValidation(t *testing.T) {
	cfg, _, gvxCfg, err := parseExposeCommand([]string{
		"80", "--gvx", "nginx:alpine", "--name", "preview",
		"--auth", "credential", "--hide", "--strip-request-header", "X-Custom", "--inspect",
	})
	if err != nil {
		t.Fatalf("valid --gvx flags rejected: %v", err)
	}
	if gvxCfg == nil || gvxCfg.target != "nginx:alpine" || gvxCfg.guestPort != 80 || gvxCfg.egress != gvxEgressNAT || len(gvxCfg.guestArgs) != 0 {
		t.Fatalf("unexpected gvxConfig: %+v", gvxCfg)
	}
	if cfg.Name != "preview" || !cfg.Hide || !cfg.Inspect {
		t.Fatalf("tunnel config did not preserve flags: %+v", cfg)
	}

	_, _, withCmd, err := parseExposeCommand([]string{
		"8000", "--gvx", "python:3.12-alpine", "--gvx-egress", "deny",
		"--", "python3", "-m", "http.server", "8000",
	})
	if err != nil {
		t.Fatalf("valid --gvx with guest command rejected: %v", err)
	}
	wantGuestArgs := []string{"python3", "-m", "http.server", "8000"}
	if withCmd == nil || withCmd.egress != gvxEgressDeny || withCmd.guestPort != 8000 || !reflect.DeepEqual(withCmd.guestArgs, wantGuestArgs) {
		t.Fatalf("unexpected gvxConfig with guest command: %+v", withCmd)
	}

	invalidCases := [][]string{
		{"--gvx", "nginx:alpine"},
		{"0", "--gvx", "nginx:alpine"},
		{"65536", "--gvx", "nginx:alpine"},
		{"-80", "--gvx", "nginx:alpine"},
		{"+80", "--gvx", "nginx:alpine"},
		{"localhost:80", "--gvx", "nginx:alpine"},
		{"127.0.0.1:80", "--gvx", "nginx:alpine"},
		{"http://127.0.0.1:80", "--gvx", "nginx:alpine"},
		{"80", "81", "--gvx", "nginx:alpine"},
		{"80", "--gvx", ""},
		{"80", "--gvx", "   "},
		{"80", "--gvx", "-lockdown=false"},
		{"80", "--gvx", "--privileged"},
		{"80", "--gvx", "nginx:alpine", "--serve", "."},
		{"80", "--gvx", "nginx:alpine", "--http-route", "/=3000"},
		{"80", "--gvx", "nginx:alpine", "--cache"},
		{"80", "--gvx", "nginx:alpine", "--cache-ttl", "1m"},
		{"80", "--gvx", "nginx:alpine", "--tcp"},
		{"80", "--gvx", "nginx:alpine", "--udp"},
		{"80", "--gvx", "nginx:alpine", "--udp-addr", "127.0.0.1:5353"},
		{"80", "--gvx", "nginx:alpine", "--gvx-egress", "allow-all"},
		{"80", "--gvx", "nginx:alpine", "--gvx-egress", ""},
		{"3000", "--gvx-egress", "deny"},
		{"3000", "--", "echo", "hi"},
		{"80", "--gvx", "nginx:alpine", "--"},
		{"80", "--gvx", "nginx:alpine", "--auth", "email"},
	}
	for _, args := range invalidCases {
		if _, _, _, err := parseExposeCommand(args); err == nil {
			t.Errorf("parseExposeCommand(%v) succeeded; want validation failure before starting rungvx", args)
		}
	}
}

func TestScrubGvxEnviron(t *testing.T) {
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
	got := scrubGvxEnviron(input)
	for _, entry := range got {
		key, _, _ := strings.Cut(entry, "=")
		switch key {
		case "IDENTITY_JSON", "IDENTITY_PATH", "AUTH_OIDC_CLIENT_SECRET", "AUTH_SMTP_PASSWORD",
			"AUTH_IDENTITY_PROOF", "CSPR_CLOUD_API_KEY", "GVX_ALLOW_NO_HYPERVISOR",
			"GVX_GPU_ALLOW_LANDLOCK_V4", "GITHUB_TOKEN", "OPENAI_API_KEY":
			t.Fatalf("scrubGvxEnviron retained sensitive or isolation-weakening variable %q", entry)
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
			t.Errorf("scrubGvxEnviron dropped allowed runtime variable %q; got %v", want, got)
		}
	}
}

func TestValidateGvxSystemInfo(t *testing.T) {
	cases := []struct {
		name    string
		hostOS  string
		info    gvxSystemInfo
		wantErr bool
	}{
		{
			name:   "windows whpx with lockdown",
			hostOS: "windows",
			info: gvxSystemInfo{
				OS:                "windows",
				DefaultBackend:    "whpx",
				AvailableBackends: []string{"whpx", "systrap"},
				HostLockdown:      "restricted-token+job-object+file-broker",
			},
		},
		{
			name:   "windows systrap only rejected",
			hostOS: "windows",
			info: gvxSystemInfo{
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
			info: gvxSystemInfo{
				OS:                "darwin",
				DefaultBackend:    "hvf",
				AvailableBackends: []string{"hvf"},
				HostLockdown:      "seatbelt",
			},
		},
		{
			name:   "linux systrap with seccomp",
			hostOS: "linux",
			info: gvxSystemInfo{
				OS:                "linux",
				DefaultBackend:    "systrap",
				AvailableBackends: []string{"systrap"},
				HostLockdown:      "landlock (ABI 4) + seccomp",
			},
		},
		{
			name:   "linux seccomp without landlock still isolated",
			hostOS: "linux",
			info: gvxSystemInfo{
				OS:                "linux",
				DefaultBackend:    "systrap",
				AvailableBackends: []string{"systrap"},
				HostLockdown:      "seccomp (Landlock unavailable)",
			},
		},
		{
			name:   "unavailable backend rejected",
			hostOS: "linux",
			info: gvxSystemInfo{
				OS:             "linux",
				DefaultBackend: "unavailable",
				HostLockdown:   "seccomp",
			},
			wantErr: true,
		},
		{
			name:   "missing host lockdown rejected",
			hostOS: "linux",
			info: gvxSystemInfo{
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
			err := validateGvxSystemInfo(tc.hostOS, tc.info)
			if (err != nil) != tc.wantErr {
				t.Fatalf("validateGvxSystemInfo() error = %v, wantErr = %v", err, tc.wantErr)
			}
		})
	}
}

func TestBuildGvxRunArgsAndDenyPolicy(t *testing.T) {
	natArgs, err := buildGvxRunArgs(gvxConfig{
		target:    "nginx:alpine",
		egress:    gvxEgressNAT,
		guestPort: 80,
		guestArgs: []string{"nginx", "-g", "daemon off;"},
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
		t.Fatalf("buildGvxRunArgs(nat) = %v, want %v", natArgs, wantNAT)
	}

	tempDir, policyPath, err := writeGvxDenyPolicy(8080)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tempDir) })

	var policy gvxNATPolicy
	if err := utils.ReadJSONFile(policyPath, &policy); err != nil {
		t.Fatalf("read written NAT policy: %v", err)
	}
	if policy.Egress.Default != "deny" || len(policy.Egress.Rules) != 0 {
		t.Fatalf("unexpected egress policy: %+v", policy.Egress)
	}
	wantIngress := []gvxNATPolicyRule{{
		Action:   "allow",
		CIDR:     "127.0.0.1/32",
		Protocol: "tcp",
		Ports:    "8080",
	}}
	if policy.Ingress.Default != "deny" || !reflect.DeepEqual(policy.Ingress.Rules, wantIngress) {
		t.Fatalf("unexpected ingress policy: %+v", policy.Ingress)
	}

	denyArgs, err := buildGvxRunArgs(gvxConfig{
		target:    "app:latest",
		egress:    gvxEgressDeny,
		guestPort: 8080,
	}, policyPath)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(denyArgs, "-net=nat,isolate-lan,policy="+policyPath) {
		t.Fatalf("deny args missing policy path: %v", denyArgs)
	}
}

func TestParseGvxPublishedAddr(t *testing.T) {
	addr, matched, err := parseGvxPublishedAddr("rungvx: publishing 127.0.0.1:49493 -> 80/tcp\n", 80)
	if err != nil || !matched || addr != "127.0.0.1:49493" {
		t.Fatalf("parseGvxPublishedAddr(valid) = (%q, %v, %v)", addr, matched, err)
	}
	if _, matched, err := parseGvxPublishedAddr("rungvx: platform=whpx\n", 80); matched || err != nil {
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
		if _, matched, err := parseGvxPublishedAddr(bad, 80); !matched || err == nil {
			t.Errorf("parseGvxPublishedAddr(%q) = (matched=%v, err=%v), want matched error", bad, matched, err)
		}
	}
}

func TestStartGvxWorkloadFailsClosedWhenMissing(t *testing.T) {
	t.Setenv("PATH", filepath.Join(t.TempDir(), "empty-bin"))
	_, err := startGvxWorkload(context.Background(), gvxConfig{
		target:    "nginx:alpine",
		egress:    gvxEgressNAT,
		guestPort: 80,
	})
	if err == nil || !strings.Contains(err.Error(), "rungvx not found in PATH") {
		t.Fatalf("startGvxWorkload without rungvx = %v, want clear missing-runtime error", err)
	}
}
