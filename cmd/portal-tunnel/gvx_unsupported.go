//go:build !(((linux || windows) && (amd64 || arm64)) || (darwin && arm64))

package main

import (
	"fmt"
	"os"
	"runtime"
)

func runGVX([]string) int {
	fmt.Fprintf(os.Stderr, "embedded gvx is unavailable on %s/%s\n", runtime.GOOS, runtime.GOARCH)
	return 1
}
