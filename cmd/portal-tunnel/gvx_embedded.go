//go:build ((linux || windows) && (amd64 || arm64)) || (darwin && arm64)

package main

import "z.gfire.dev/gvx/pkg/rungvx"

func runGVX(args []string) int {
	return rungvx.Main(args)
}
