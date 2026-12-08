package tests

import "testing"

func TestTSASetURL(t *testing.T) {
	requireIntegration(t)

	if err := mod.TSASetURL(mod.Options().TSP); err != nil {
		t.Fatalf("TSASetURL valid URL failed: %v", err)
	}

	invalid := []string{"", "tsp.pki.gov.kz", "://invalid-url"}
	for _, raw := range invalid {
		if err := mod.TSASetURL(raw); err == nil {
			t.Fatalf("expected error for invalid TSA URL %q", raw)
		}
	}
}
