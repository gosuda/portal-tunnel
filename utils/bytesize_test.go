package utils

import "testing"

func TestParseByteSize(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		raw  string
		want int64
	}{
		{"0", 0},
		{"0B", 0},
		{"1024", 1024},
		{"512B", 512},
		{"8KiB", 8 << 10},
		{"8 MiB", 8 << 20},
		{"8mib", 8 << 20},
		{"2GiB", 2 << 30},
		{"1TiB", 1 << 40},
		{"10KB", 10_000},
		{"10MB", 10_000_000},
		{"2GB", 2_000_000_000},
	} {
		got, err := ParseByteSize(tc.raw)
		if err != nil || got != tc.want {
			t.Fatalf("ParseByteSize(%q) = %d, %v; want %d, nil", tc.raw, got, err, tc.want)
		}
	}

	for _, invalid := range []string{"", " ", "-1", "-8MiB", "MiB", "1.5MiB", "8XiB", "99999999999999999999GiB"} {
		if got, err := ParseByteSize(invalid); err == nil {
			t.Fatalf("ParseByteSize(%q) = %d, nil; want error", invalid, got)
		}
	}
}
