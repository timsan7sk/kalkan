package tests

import (
	"encoding/base64"
	"strings"
	"testing"

	"pki.gov.kz/go/kalkan"
)

const defaultCMSSignFlags = kalkan.FlagSignCMS | kalkan.FlagInBase64 | kalkan.FlagOutBase64

func TestSignData(t *testing.T) {
	requireIntegration(t)

	signed := testSignData(t, defaultCMSSignFlags)
	if _, err := base64.StdEncoding.DecodeString(strings.TrimSpace(signed)); err != nil {
		t.Fatalf("CMS signature is not valid Base64: %v", err)
	}

	derSig, err := mod.SignData("", "dGVzdA==", "", kalkan.FlagSignCMS|kalkan.FlagInBase64|kalkan.FlagOutDER)
	if err != nil {
		t.Fatalf("SignData DER failed: %v", err)
	}
	if len(derSig) < 16 || derSig[0] != 0x30 {
		t.Fatalf("expected ASN.1 SEQUENCE (0x30) DER CMS, got len=%d first=0x%x", len(derSig), firstByte(derSig))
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
	if _, err := base64.StdEncoding.DecodeString(strings.TrimSpace(sig)); err != nil {
		t.Fatalf("SignHash output is not valid Base64: %v", err)
	}
	cert, err := mod.GetCertFromCMS(sig, 1, kalkan.FlagInBase64)
	if err != nil {
		t.Fatalf("GetCertFromCMS on SignHash CMS failed: %v", err)
	}
	if strings.TrimSpace(cert) == "" {
		t.Fatal("expected non-empty cert inside SignHash CMS")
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

	const nodeID = "id-ASDASDAS7786SA9S6D78A6SD9876ASD6"
	data, err := kalkan.WrapSOAP("<test>data</test>", nodeID)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := mod.SignWSSE("", data, nodeID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(signed, "Signature") {
		t.Fatalf("expected WSSE Signature element, got: %s", signed)
	}
	if _, err := mod.VerifyXML("", signed, 0); err != nil {
		t.Fatalf("VerifyXML on SignWSSE output failed: %v", err)
	}
}

func testSignData(t *testing.T, flags kalkan.Flag) string {
	t.Helper()
	sData, err := mod.SignData("", "dGVzdA==", "", flags)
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

func firstByte(s string) byte {
	if len(s) == 0 {
		return 0
	}
	return s[0]
}
