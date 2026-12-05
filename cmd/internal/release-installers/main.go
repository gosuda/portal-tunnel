// Command release-installers writes the exact installer bytes served by this relay build.
package main

import (
	"log"
	"os"
	"path/filepath"

	"github.com/gosuda/portal-tunnel/v2/cmd/portal-tunnel/installer"
	"github.com/gosuda/portal-tunnel/v2/types"
)

func main() {
	if len(os.Args) != 2 && len(os.Args) != 3 {
		log.Fatal("usage: release-installers OUTPUT_DIR [RELEASE_TAG]")
	}
	if len(os.Args) == 3 && os.Args[2] != types.ReleaseVersion {
		log.Fatalf("release tag %q does not match config.toml version %q", os.Args[2], types.ReleaseVersion)
	}
	for _, windows := range []bool{false, true} {
		script, name, _ := installer.Script(windows)
		if err := os.WriteFile(filepath.Join(os.Args[1], name), []byte(script), 0644); err != nil {
			log.Fatal(err)
		}
	}
}
