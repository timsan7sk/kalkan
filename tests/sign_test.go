package tests

import (
	"strings"
	"testing"

	"pki.gov.kz/go/kalkan"
)

const defaultCMSSignFlags = kalkan.FlagSignCMS | kalkan.FlagInBase64 | kalkan.FlagOutBase64

func TestSignData(t *testing.T) {
	requireIntegration(t)

	signed := testSignData(t, defaultCMSSignFlags)
	if strings.TrimSpace(signed) == "" {
		t.Fatal("expected non-empty CMS signature")
	}
}

func TestSignHash(t *testing.T) {
	requireIntegration(t)

	h := testHashData(t)
	flags := defaultCMSSignFlags | kalkan.FlagHashGOST15_512
	sig, err := mod.SignHash("", h, flags)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(sig) == "" {
		t.Fatal("expected non-empty hash signature")
	}
}

func TestSignXML(t *testing.T) {
	requireIntegration(t)

	signed := testSignXML(t)
	if !strings.Contains(signed, "Signature") {
		t.Fatalf("expected XMLDSig Signature element, got: %s", signed)
	}
}

func TestSignWSSE(t *testing.T) {
	requireIntegration(t)

	data, err := kalkan.WrapSOAP("<test>data</test>", "id-ASDASDAS7786SA9S6D78A6SD9876ASD6")
	if err != nil {
		t.Fatal(err)
	}
	signed, err := mod.SignWSSE("", data, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(signed, "Signature") {
		t.Fatalf("expected WSSE Signature element, got: %s", signed)
	}
}

func testSignData(t *testing.T, flags kalkan.Flag) string {
	t.Helper()
	data := "dGVzdA=="
	sData, err := mod.SignData("", data, "", flags)
	if err != nil {
		t.Fatal(err)
	}
	return sData
}

func testSignXML(t *testing.T) string {
	t.Helper()
	sData, err := mod.SignXML("<test>data</test>", "", 0, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	return sData
}
