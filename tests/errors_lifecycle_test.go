package tests

import (
	"testing"

	"pki.gov.kz/go/kalkan"
)

func TestOpenInvalidLibraryReturnsError(t *testing.T) {
	if _, err := kalkan.Open("libkalkancryptwr-nonexistent-999.so"); err == nil {
		t.Fatal("expected dlOpen error for non-existent shared library")
	}
}

func TestLastErrorAndXMLFinalizeIdempotency(t *testing.T) {
	requireIntegration(t)

	_, err := mod.X509CertificateGetInfo("invalid-certificate-data", kalkan.CertPropSubjectDN)
	if err == nil {
		t.Fatal("expected error for invalid certificate input")
	}
	code, ok := kalkan.GetErrorCode(err)
	if !ok || code == kalkan.ErrorCodeOK {
		t.Fatalf("expected non-zero Kalkan ErrorCode, got code=%v ok=%v err=%v", code, ok, err)
	}

	if lastCode := mod.GetLastError(); lastCode == kalkan.ErrorCodeOK {
		t.Fatalf("expected non-zero GetLastError after failed call, got %v", lastCode)
	}
	errCode, errStr := mod.GetLastErrorString()
	if errCode == kalkan.ErrorCodeOK {
		t.Fatalf("expected non-zero GetLastErrorString code, got %v (str=%q)", errCode, errStr)
	}

	// XMLFinalize should be safe to call repeatedly and still allow subsequent XML signing.
	mod.XMLFinalize()
	mod.XMLFinalize()

	signed := testSignXML(t)
	if _, err := mod.VerifyXML("", signed, 0); err != nil {
		t.Fatalf("VerifyXML failed after XMLFinalize: %v", err)
	}
}
