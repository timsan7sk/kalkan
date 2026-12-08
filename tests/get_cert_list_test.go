package tests

import (
	"strings"
	"testing"

	"pki.gov.kz/go/kalkan"
)

func TestGetCertList(t *testing.T) {
	requireIntegration(t)

	list, count, err := mod.GetCertList()
	if err != nil {
		code, ok := kalkan.GetErrorCode(err)
		if ok && (code == kalkan.ErrorCodeNoTokenFound || code == kalkan.ErrorCodeReaderNotFound) {
			t.Skipf("KC_GetCertificatesList requires a hardware token: %v", err)
		}
		t.Fatalf("GetCertList failed: %v", err)
	}
	if count < 0 {
		t.Fatalf("unexpected negative cert count: %d", count)
	}
	if count > 0 && strings.TrimSpace(list) == "" {
		t.Fatalf("expected non-empty certificate list for count=%d", count)
	}
	if count == 0 && strings.TrimSpace(list) != "" {
		t.Fatalf("expected empty list for count=0, got %q", list)
	}
}
