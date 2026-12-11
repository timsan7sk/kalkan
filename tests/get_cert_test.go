package tests

import (
	"bytes"
	"encoding/base64"
	"encoding/pem"
	"fmt"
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

// extractCertPEMFromSignature signs a probe payload with the currently loaded
// keystore and extracts the signer certificate in canonical PEM format from
// CMS (primary) or XML (fallback). This avoids relying on system openssl to
// export Kazakh GOST/ST RK certificates from PKCS#12.
func extractCertPEMFromSignature(m *kalkan.Module) (string, error) {
	var cmsErr error
	cms, err := m.SignData("", "dGVzdA==", "", defaultCMSSignFlags)
	if err != nil {
		cmsErr = fmt.Errorf("SignData: %w", err)
	} else {
		rawCert, cerr := m.GetCertFromCMS(cms, 1, kalkan.FlagInBase64)
		if cerr != nil {
			cmsErr = fmt.Errorf("GetCertFromCMS: %w", cerr)
		} else if pemCert, perr := normalizeCertToPEM(rawCert); perr == nil {
			return pemCert, nil
		} else {
			cmsErr = fmt.Errorf("normalize CMS cert: %w", perr)
		}
	}

	signedXML, err := m.SignXML("<test>data</test>", "", 0, "", "", "")
	if err != nil {
		return "", fmt.Errorf("extract cert from signature failed: CMS (%v); XML SignXML (%w)", cmsErr, err)
	}
	rawCert, err := m.GetCertFromXML(signedXML, 1)
	if err != nil {
		return "", fmt.Errorf("extract cert from signature failed: CMS (%v); XML GetCertFromXML (%w)", cmsErr, err)
	}
	pemCert, err := normalizeCertToPEM(rawCert)
	if err != nil {
		return "", fmt.Errorf("extract cert from signature failed: CMS (%v); normalize XML cert (%w)", cmsErr, err)
	}
	return pemCert, nil
}

func decodeCertDER(raw string) ([]byte, error) {
	if blk, _ := pem.Decode([]byte(raw)); blk != nil && len(blk.Bytes) > 0 {
		return blk.Bytes, nil
	}
	clean := strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, raw)
	if clean == "" {
		return nil, fmt.Errorf("empty certificate data")
	}
	der, err := base64.StdEncoding.DecodeString(clean)
	if err != nil {
		return nil, fmt.Errorf("cannot decode cert as PEM or Base64: %w", err)
	}
	if len(der) == 0 {
		return nil, fmt.Errorf("decoded empty DER certificate")
	}
	return der, nil
}

func normalizeCertToPEM(raw string) (string, error) {
	der, err := decodeCertDER(raw)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: der,
	})), nil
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
	wantDER, err := decodeCertDER(wantPEM)
	if err != nil {
		t.Fatalf("wantPEM is not valid certificate: %v", err)
	}
	gotDER, err := decodeCertDER(gotCert)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotDER, wantDER) {
		t.Fatal("extracted certificate DER does not match keystore certificate")
	}
}
