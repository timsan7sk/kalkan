package tests

import (
	"strings"
	"testing"

	"pki.gov.kz/go/kalkan"
)

func TestGetSignAlgorithmFromXML(t *testing.T) {
	requireIntegration(t)

	sXML := testSignXML(t)
	alg, err := mod.GetSignAlgorithmFromXML(sXML)
	if err != nil {
		t.Fatal(err)
	}
	alg = strings.TrimSpace(alg)
	val := strings.TrimSpace(kalkan.TrimAtEqual(alg))
	if val == "" {
		t.Fatalf("expected non-empty signature algorithm, got %q", alg)
	}
	isExpectedFormat := strings.HasPrefix(alg, "signatureAlgorithm=") ||
		strings.HasPrefix(alg, "http://") ||
		strings.HasPrefix(alg, "urn:")
	if !isExpectedFormat {
		t.Fatalf("unexpected signature algorithm format: %q", alg)
	}

	if _, err := mod.GetSignAlgorithmFromXML("<unsigned><node/></unsigned>"); err == nil {
		t.Fatal("expected error when extracting algorithm from unsigned XML")
	}
}
