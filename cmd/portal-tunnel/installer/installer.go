package installer

import (
	_ "embed"
	"errors"
	"strings"

	"github.com/gosuda/portal-tunnel/v2/types"
)

var errPortalURLIsRequired = errors.New("portal url is required")

//go:embed install.sh
var installShellScript string

//go:embed install.ps1
var installPowerShellScript string

func RelayScript(portalURL string, isWindows bool) (script, filename, contentType string, err error) {
	portalURL = strings.TrimSpace(portalURL)
	if portalURL == "" {
		return "", "", "", errPortalURLIsRequired
	}

	script, filename, contentType = scriptFor(isWindows)
	if isWindows {
		return relayPowerShellScript(portalURL, script), filename, contentType, nil
	}
	return relayShellScript(portalURL, script), filename, contentType, nil
}

func scriptFor(isWindows bool) (script, filename, contentType string) {
	if isWindows {
		return installPowerShellScript, "install.ps1", "text/plain; charset=utf-8"
	}
	return installShellScript, "install.sh", "text/x-shellscript"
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

func relayShellScript(portalURL, script string) string {
	script = strings.ReplaceAll(script, "\r\n", "\n")
	script = strings.ReplaceAll(script, "\r", "\n")
	overrides := strings.Join([]string{
		"BASE_URL=" + quoteShellValue(portalURL),
		"RELAY_URL=" + quoteShellValue(portalURL),
		"BIN_PATH_PREFIX=" + quoteShellValue(strings.Trim(types.PathInstallBinPrefix, "/")),
		"",
	}, "\n")
	return insertAfterShebang(script, overrides)
}

// relayPowerShellScript names the relay through script variables, never the
// environment: a program of the user that seeds BASE_URL or BIN_PATH_PREFIX
// before an administrator runs the served installer would otherwise choose
// the bytes that land in Program Files.
func relayPowerShellScript(portalURL, script string) string {
	overrides := strings.Join([]string{
		"$RelayBaseUrl = " + quotePowerShellValue(portalURL),
		"$RelayRelayUrl = " + quotePowerShellValue(portalURL),
		"$RelayBinPathPrefix = " + quotePowerShellValue(strings.Trim(types.PathInstallBinPrefix, "/")),
		"",
	}, "\n")
	return overrides + script
}

func insertAfterShebang(script, prefix string) string {
	if strings.HasPrefix(script, "#!") {
		if newline := strings.IndexByte(script, '\n'); newline >= 0 {
			return script[:newline+1] + prefix + script[newline+1:]
		}
	}
	return prefix + script
}

func quoteShellValue(value string) string {
	return "'" + strings.ReplaceAll(value, "'", `'\"'\"'`) + "'"
}

func quotePowerShellValue(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "''") + "'"
}
