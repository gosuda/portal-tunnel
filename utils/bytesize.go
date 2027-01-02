package utils

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
)

var errInvalidByteSize = errors.New("invalid byte size")

// ParseByteSize parses a non-negative byte count with an optional SI (KB, MB,
// GB, TB) or IEC (KiB, MiB, GiB, TiB, B) suffix.
func ParseByteSize(raw string) (int64, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, fmt.Errorf("%w: value is empty", errInvalidByteSize)
	}
	if s[0] == '-' {
		return 0, fmt.Errorf("%w: %q must not be negative", errInvalidByteSize, raw)
	}
	split := 0
	for split < len(s) && ((s[split] >= '0' && s[split] <= '9') || s[split] == '+') {
		if s[split] == '+' && split > 0 {
			return 0, fmt.Errorf("%w: %q", errInvalidByteSize, raw)
		}
		split++
	}
	numPart := strings.TrimSpace(s[:split])
	unitPart := strings.ToUpper(strings.TrimSpace(s[split:]))
	if numPart == "" || numPart == "+" {
		return 0, fmt.Errorf("%w: %q", errInvalidByteSize, raw)
	}
	n, err := strconv.ParseInt(numPart, 10, 64)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("%w: %q", errInvalidByteSize, raw)
	}

	var mult int64
	switch unitPart {
	case "", "B":
		mult = 1
	case "KB":
		mult = 1000
	case "MB":
		mult = 1000 * 1000
	case "GB":
		mult = 1000 * 1000 * 1000
	case "TB":
		mult = 1000 * 1000 * 1000 * 1000
	case "KIB":
		mult = 1 << 10
	case "MIB":
		mult = 1 << 20
	case "GIB":
		mult = 1 << 30
	case "TIB":
		mult = 1 << 40
	default:
		return 0, fmt.Errorf("%w: unsupported unit in %q", errInvalidByteSize, raw)
	}
	if n > math.MaxInt64/mult {
		return 0, fmt.Errorf("%w: %q overflows int64", errInvalidByteSize, raw)
	}
	return n * mult, nil
}
