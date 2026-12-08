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
	if strings.TrimSpace(alg) == "" {
		t.Fatal("expected non-empty signature algorithm URI")
	}
}
