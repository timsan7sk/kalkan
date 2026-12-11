package tests

import (
	"encoding/base64"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pki.gov.kz/go/kalkan"
)

func TestX509ExportCertificateFromStore(t *testing.T) {
	requireIntegration(t)

	pemCert, err := mod.X509ExportCertificateFromStore("")
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode([]byte(pemCert))
	if block == nil || len(block.Bytes) == 0 {
		t.Fatalf("exported cert is not valid PEM: %q", pemCert)
	}

	derCert, err := mod.X509ExportCertificateFromStoreWithFlags("", kalkan.FlagOutDER)
	if err != nil {
		t.Fatalf("X509ExportCertificateFromStoreWithFlags(DER) failed: %v", err)
	}
	if len(derCert) == 0 || derCert[0] != 0x30 {
		t.Fatalf("expected ASN.1 DER certificate, got len=%d", len(derCert))
	}
}

func TestX509LoadCertificateFromBufferAllEncodings(t *testing.T) {
	requireIntegration(t)

	block, _ := pem.Decode([]byte(testCertPEM))
	if block == nil {
		t.Fatal("testCertPEM is not valid PEM")
	}

	t.Run("PEM", func(t *testing.T) {
		if err := mod.X509LoadCertificateFromBuffer(testCertPEM, kalkan.CertEncodingTypePEM); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("Base64", func(t *testing.T) {
		b64 := base64.StdEncoding.EncodeToString(block.Bytes)
		if err := mod.X509LoadCertificateFromBuffer(b64, kalkan.CertEncodingTypeB64); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("DER", func(t *testing.T) {
		if err := mod.X509LoadCertificateFromBuffer(string(block.Bytes), kalkan.CertEncodingTypeDER); err != nil {
			t.Fatal(err)
		}
	})
}

func TestX509LoadCertificateFromFile(t *testing.T) {
	requireIntegration(t)

	certPath := strings.TrimSpace(cfg.CertFile)
	if certPath != "" {
		if _, err := os.Stat(certPath); err != nil {
			t.Logf("cert_file %q not accessible (%v); extracting cert from CMS/XML signature", certPath, err)
			certPath = ""
		}
	}

	if certPath == "" {
		certPEM, err := extractCertPEMFromSignature(mod)
		if err != nil {
			t.Fatalf("extract certificate from CMS/XML signature failed: %v", err)
		}
		certPath = filepath.Join(t.TempDir(), "extracted_signer.pem")
		if err := os.WriteFile(certPath, []byte(certPEM), 0o600); err != nil {
			t.Fatalf("write temporary cert file failed: %v", err)
		}
	}

	if err := mod.X509LoadCertificateFromFile(certPath, kalkan.CertTypeUser); err != nil {
		t.Fatal(err)
	}
}

func TestX509CertificateGetSummary(t *testing.T) {
	requireIntegration(t)

	summary, err := mod.X509CertificateGetSummary(testCertPEM)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(summary.CertSubject.DN, "=") {
		t.Fatalf("Subject DN looks corrupted (missing '='): %q", summary.CertSubject.DN)
	}
	if !strings.Contains(summary.CertIssuer.DN, "=") {
		t.Fatalf("Issuer DN looks corrupted (missing '='): %q", summary.CertIssuer.DN)
	}
	if summary.Owner != kalkan.OwnerIndividual && summary.Owner != kalkan.OwnerOrganization {
		t.Fatalf("unexpected owner type: %q", summary.Owner)
	}
	if summary.NotBefore == "" || summary.NotAfter == "" {
		t.Fatalf("expected NotBefore and NotAfter to be populated, got %q..%q", summary.NotBefore, summary.NotAfter)
	}
	if summary.SerialNumber == "" || summary.PublicKey == "" {
		t.Fatal("expected SerialNumber and PublicKey to be populated")
	}
	if summary.Owner == kalkan.OwnerOrganization && summary.CertOrganization.BIN == "" && summary.Role == kalkan.CertSubjectRoleUndefined {
		t.Fatalf("organization cert has neither BIN nor role: %+v", summary)
	}

	if _, err := mod.X509CertificateGetSummary("not-a-certificate"); err == nil {
		t.Fatal("expected error for invalid certificate in X509CertificateGetSummary")
	}
}

func TestX509CertificateGetInfo(t *testing.T) {
	requireIntegration(t)

	c := testGetCertFromXML(t)
	notAfter, err := mod.X509CertificateGetInfo(c, kalkan.CertPropNotAfter)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(notAfter) == "" {
		t.Fatal("expected non-empty NotAfter property")
	}

	// Invalid property ID must fail before CGO call.
	if _, err := mod.X509CertificateGetInfo(c, kalkan.CertProp(0xDEADBEEF)); err == nil {
		t.Fatal("expected error for unsupported CertProp")
	}
}

func TestValidateCert(t *testing.T) {
	requireIntegration(t)

	t.Run("offline chain check", func(t *testing.T) {
		info, _, err := mod.X509ValidateCertificateEx(
			testCertPEM,
			kalkan.ValidateTypeNothing,
			"",
			time.Now().Unix(),
			0,
		)
		if err != nil {
			t.Logf("offline ValidateTypeNothing returned error (check CA certs in testdata): %v", err)
		}
		if strings.ContainsRune(info, '\x00') || strings.ContainsRune(info, '\r') {
			t.Fatalf("validation info contains raw NUL or CR bytes: %q", info)
		}
	})

	t.Run("live OCSP with raw response", func(t *testing.T) {
		if !cfg.Network {
			t.Skip("pass -network flag or set network:true in config to run live OCSP validation")
		}
		info, ocspResp, err := mod.X509ValidateCertificateEx(
			testCertPEM,
			kalkan.ValidateTypeOCSP,
			mod.Options().OCSP,
			0,
			kalkan.FlagGetOCSPResponse,
		)
		if err != nil {
			if strings.Contains(info, "OCSP: check certificate status: revoked") {
				t.Logf("OCSP reachable; test certificate is revoked: %s", strings.TrimSpace(info))
			} else {
				t.Fatalf("OCSP validation failed (info=%q): %v", info, err)
			}
		}
		if strings.TrimSpace(info) == "" {
			t.Fatal("expected non-empty OCSP validation info")
		}
		if len(ocspResp) == 0 {
			t.Fatal("expected non-empty raw OCSP response bytes")
		}
	})
}
