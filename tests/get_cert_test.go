package tests

import (
	"bytes"
	"encoding/base64"
	"encoding/pem"
	"strings"
	"testing"

	"pki.gov.kz/go/kalkan"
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

	sData := testSignXML(t)
	cert, err := mod.GetCertFromXML(sData, 1)
	if err != nil {
		t.Fatalf("GetCertFromXML failed: %v", err)
	}
	assertSameCertDER(t, cert, testCertPEM)

	if _, err := mod.GetCertFromXML(sData, 99); err == nil {
		t.Fatal("expected error for out-of-range XML signID")
	}
}

func TestGetCertFromCMS(t *testing.T) {
	requireIntegration(t)

	cms := testSignData(t, defaultCMSSignFlags)
	certPEM, err := mod.GetCertFromCMS(cms, 1, kalkan.FlagInBase64)
	if err != nil {
		t.Fatalf("GetCertFromCMS(PEM) failed: %v", err)
	}
	assertSameCertDER(t, certPEM, testCertPEM)

	certDER, err := mod.GetCertFromCMS(cms, 1, kalkan.FlagInBase64|kalkan.FlagOutDER)
	if err != nil {
		t.Fatalf("GetCertFromCMS(DER) failed: %v", err)
	}
	wantBlock, _ := pem.Decode([]byte(testCertPEM))
	if wantBlock == nil || !bytes.Equal([]byte(certDER), wantBlock.Bytes) {
		t.Fatal("DER certificate from CMS does not match keystore certificate")
	}

	if _, err := mod.GetCertFromCMS(cms, 99, kalkan.FlagInBase64); err == nil {
		t.Fatal("expected error for out-of-range CMS signID")
	}
}

func assertSameCertDER(t *testing.T, gotCert, wantPEM string) {
	t.Helper()
	wantBlock, _ := pem.Decode([]byte(wantPEM))
	if wantBlock == nil {
		t.Fatal("wantPEM is not valid PEM")
	}

	var gotDER []byte
	if blk, _ := pem.Decode([]byte(gotCert)); blk != nil {
		gotDER = blk.Bytes
	} else {
		clean := strings.Map(func(r rune) rune {
			if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
				return -1
			}
			return r
		}, gotCert)
		decoded, err := base64.StdEncoding.DecodeString(clean)
		if err != nil {
			t.Fatalf("cannot decode extracted cert as PEM or Base64: %v", err)
		}
		gotDER = decoded
	}

	if !bytes.Equal(gotDER, wantBlock.Bytes) {
		t.Fatal("extracted certificate DER does not match keystore certificate")
	}
}
