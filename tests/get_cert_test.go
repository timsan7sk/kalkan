package tests

import (
	"strings"
	"testing"
)

func testGetCertFromXML(t *testing.T) string {
	t.Helper()
	sData := testSignXML(t)
	c, err := mod.GetCertFromXML(sData, 1)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(c) == "" {
		t.Fatal("expected non-empty certificate from XML")
	}
	return c
}

func TestGetCertFromXML(t *testing.T) {
	requireIntegration(t)
	_ = testGetCertFromXML(t)
}
