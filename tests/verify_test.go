package tests

import (
	"bytes"
	"strings"
	"testing"

	"pki.gov.kz/go/kalkan"
)

func TestVerifyData(t *testing.T) {
	requireIntegration(t)

	inSign := testSignData(t, defaultCMSSignFlags)
	verifyFlags := kalkan.FlagSignCMS | kalkan.FlagInBase64
	res, err := mod.VerifyData(inSign, "", "", verifyFlags)
	if err != nil {
		t.Fatal(err)
	}
	if res == nil {
		t.Fatal("expected non-nil VerifiedData")
	}
	if !bytes.Equal(res.Data, []byte("test")) {
		t.Fatalf("unexpected verified payload: got %q, want %q", res.Data, "test")
	}
	if len(res.Cert) == 0 {
		t.Fatal("expected non-empty signer certificate")
	}
	if len(res.Info) == 0 {
		t.Fatal("expected non-empty verification info")
	}
}

func TestVerifyXML(t *testing.T) {
	requireIntegration(t)

	sData := testSignXML(t)
	info, err := mod.VerifyXML("", sData, 0)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(info) == "" {
		t.Fatal("expected non-empty XML verification report")
	}
}
