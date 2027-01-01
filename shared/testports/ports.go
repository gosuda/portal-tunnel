// Package testports assigns disjoint port bands to independent test processes.
package testports

import (
	"os"
	"strconv"
	"strings"
)

func Portal() (int, int) {
	start, split, _ := bounds(ephemeralRange())
	return start, split - 1
}

func E2E() (int, int) {
	_, split, end := bounds(ephemeralRange())
	return split, end
}

// bounds returns the first portal port, first E2E port and last E2E port.
func bounds(lo, hi int) (int, int, int) {
	if hi < 28000 || lo > 32100 {
		return 28000, 31000, 32100
	}
	// Split the larger remaining unprivileged band, even if it is narrow.
	start, end := hi+1, 65535
	if lo-1024 > 65535-hi {
		start, end = 1024, lo-1
	}
	split := start + (end-start+1)/2
	return max(start, split-3000), split, min(end, split+1100)
}

func ephemeralRange() (lo, hi int) {
	data, err := os.ReadFile("/proc/sys/net/ipv4/ip_local_port_range")
	if err != nil {
		return 49152, 65535
	}
	fields := strings.Fields(string(data))
	if len(fields) != 2 {
		return 49152, 65535
	}
	parsedLo, loErr := strconv.Atoi(fields[0])
	parsedHi, hiErr := strconv.Atoi(fields[1])
	if loErr != nil || hiErr != nil {
		return 49152, 65535
	}
	return parsedLo, parsedHi
}
