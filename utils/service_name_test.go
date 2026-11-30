package utils_test

import (
	"encoding/base32"
	"strings"
	"testing"

	"github.com/gosuda/portal-tunnel/v2/portal/namespace"
	"github.com/gosuda/portal-tunnel/v2/utils"
)

func TestRandomServiceName(t *testing.T) {
	t.Parallel()
	name := utils.RandomServiceName()
	if normalized, err := namespace.NormalizeServiceName(name); err != nil || normalized != name || len(name) > 40 {
		t.Fatalf("random name %q is not a short ordinary service name: %v", name, err)
	}
	words := strings.Split(name, "-")
	if len(words) != 3 || words[0] == "" || words[1] == "" || len(words[2]) != 16 {
		t.Fatalf("random name %q must contain two words and a 16-character suffix", name)
	}
	entropy, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(words[2]))
	if err != nil || len(entropy) != 10 {
		t.Fatalf("random name suffix %q must encode 80 bits: %v", words[2], err)
	}
}
