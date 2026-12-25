package tunnel_test

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/gosuda/portal-tunnel/v2/portal/namespace"
	"github.com/gosuda/portal-tunnel/v2/utils"
)

type tunnelInputVectors struct {
	ExposeName []struct {
		Input    string `json:"input"`
		Expected string `json:"expected"`
	} `json:"exposeName"`
	RelayURL []struct {
		Input    string `json:"input"`
		Expected string `json:"expected"`
		Valid    bool   `json:"valid"`
	} `json:"relayURL"`
}

func TestSharedVectorsMatchGoOwners(t *testing.T) {
	data, err := os.ReadFile("vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors tunnelInputVectors
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	for _, row := range vectors.ExposeName {
		got, err := namespace.NormalizeServiceName(row.Input)
		if row.Expected == "" {
			if err == nil {
				t.Errorf("NormalizeServiceName(%q) = %q; want error", row.Input, got)
			}
			continue
		}
		if err != nil || got != row.Expected {
			t.Errorf("NormalizeServiceName(%q) = %q, %v; want %q", row.Input, got, err, row.Expected)
		}
	}
	for _, row := range vectors.RelayURL {
		got, err := utils.NormalizeRelayURL(row.Input)
		if !row.Valid {
			if err == nil {
				t.Errorf("NormalizeRelayURL(%q) = %q; want error", row.Input, got)
			}
			continue
		}
		if err != nil || got != row.Expected {
			t.Errorf("NormalizeRelayURL(%q) = %q, %v; want %q", row.Input, got, err, row.Expected)
		}
	}
}
