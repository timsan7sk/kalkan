package tests

import "testing"

func TestGetCertList(t *testing.T) {
	requireIntegration(t)

	list, count, err := mod.GetCertList()
	if err != nil {
		t.Fatalf("GetCertList failed: %v", err)
	}
	if count < 0 {
		t.Fatalf("unexpected negative cert count: %d", count)
	}
	if count > 0 && list == "" {
		t.Fatalf("expected non-empty certificate list for count=%d", count)
	}
}
