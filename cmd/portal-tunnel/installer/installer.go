package installer

import (
	_ "embed"
	"strings"

	"github.com/gosuda/portal-tunnel/v2/types"
)

//go:embed install.sh
var installShellScript string

//go:embed install.ps1
var installPowerShellScript string

func Script(isWindows bool) (script, filename, contentType string) {
	script, filename, contentType = installShellScript, "install.sh", "text/x-shellscript"
	if isWindows {
		script, filename, contentType = installPowerShellScript, "install.ps1", "text/plain; charset=utf-8"
	}
	script = strings.NewReplacer(
		"@PORTAL_VERSION@", types.ReleaseVersion,
		"@PORTAL_RELEASE_BASE_URL@", types.OfficialReleaseBaseURL,
	).Replace(script)
	return script, filename, contentType
}

func AssetFilename(slug string) (string, bool) {
	switch strings.TrimSpace(slug) {
	case "linux-amd64", "linux-arm64", "darwin-amd64", "darwin-arm64":
		return "portal-" + slug, true
	case "windows-amd64", "windows-arm64":
		return "portal-" + slug + ".exe", true
	case "js-wasm":
		return "portal-js-wasm.wasm", true
	case "wasm-exec":
		return "wasm_exec.js", true
	default:
		return "", false
	}
}
