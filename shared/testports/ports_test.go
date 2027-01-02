package testports

import "testing"

func TestDisjointPortBands(t *testing.T) {
	for _, band := range [][2]int{
		{32768, 60999}, {49152, 65535}, {20000, 65535}, {1024, 32000},
		{1024, 30999}, {31000, 65535}, {1024, 65000}, {2048, 65535},
	} {
		lo, hi := band[0], band[1]
		start, split, end := bounds(lo, hi)
		if start < 1024 || end > 65535 || split-start < 48 || split > end || (start <= hi && end >= lo) {
			t.Fatalf("unusable portal [%d,%d] and E2E [%d,%d] for ephemeral [%d,%d]", start, split-1, split, end, lo, hi)
		}
	}
}
