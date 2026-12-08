package tests

import (
	"strings"
	"testing"
)

func TestGetSignAlgorithmFromXML(t *testing.T) {
	requireIntegration(t)

	sXML := testSignXML(t)
	alg, err := mod.GetSignAlgorithmFromXML(sXML)
	if err != nil {
		t.Fatal(err)
	}
	alg = strings.TrimSpace(alg)
	if alg == "" || (!strings.HasPrefix(alg, "http://") && !strings.HasPrefix(alg, "urn:")) {
		t.Fatalf("unexpected signature algorithm URI: %q", alg)
	}

	if _, err := mod.GetSignAlgorithmFromXML("<unsigned><node/></unsigned>"); err == nil {
		t.Fatal("expected error when extracting algorithm from unsigned XML")
	}
}
