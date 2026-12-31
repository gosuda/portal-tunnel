package utils

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"strings"
	"time"
)

func SplitCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	return CompactStrings(strings.Split(raw, ","))
}

// CompactStrings returns values without surrounding spaces and without the
// empty ones, in a new slice; nil when none is left.
func CompactStrings(values []string) []string {
	var out []string
	for _, value := range values {
		if value = strings.TrimSpace(value); value != "" {
			out = append(out, value)
		}
	}
	return out
}

func TrimHexPrefix(raw string) string {
	if len(raw) < 2 || raw[0] != '0' {
		return raw
	}
	if raw[1] == 'x' || raw[1] == 'X' {
		return raw[2:]
	}
	return raw
}

func SleepOrDone(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func RandomID(prefix string) string {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		panic(err)
	}
	return prefix + hex.EncodeToString(buf)
}
