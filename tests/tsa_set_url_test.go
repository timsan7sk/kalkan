package tests

import "testing"

func TestTSASetURL(t *testing.T) {
	requireIntegration(t)

	if err := mod.TSASetURL(mod.Options().TSP); err != nil {
		t.Fatalf("TSASetURL valid URL failed: %v", err)
	}
	if err := mod.TSASetURL("://invalid-url"); err == nil {
		t.Fatal("expected error for malformed TSA URL")
	}
}
