package tests

import (
	"strings"
	"testing"

	"pki.gov.kz/go/kalkan"
)

func TestX509ExportCertificateFromStore(t *testing.T) {
	requireIntegration(t)

	cert, err := mod.X509ExportCertificateFromStore("")
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(cert) == "" {
		t.Fatal("expected non-empty exported certificate")
	}
}

func TestX509LoadCertificateFromBuffer(t *testing.T) {
	requireIntegration(t)
	if testCertB64 == "" {
		t.Skip("no exported certificate available")
	}

	if err := mod.X509LoadCertificateFromBuffer(testCertB64, kalkan.CertEncodingTypePEM); err != nil {
		t.Fatal(err)
	}
}

func TestX509LoadCertificateFromFile(t *testing.T) {
	requireIntegration(t)
	if cfg.CertFile == "" {
		t.Skip("set cert_file in config or -cert flag to run file loading test")
	}

	if err := mod.X509LoadCertificateFromFile(cfg.CertFile, kalkan.CertTypeUser); err != nil {
		t.Fatal(err)
	}
}

func TestX509CertificateGetSummary(t *testing.T) {
	requireIntegration(t)
	if testCertB64 == "" {
		t.Skip("no exported certificate available")
	}

	summary, err := mod.X509CertificateGetSummary(testCertB64)
	if err != nil {
		t.Fatal(err)
	}
	if summary.CertSubject.DN == "" {
		t.Fatal("expected non-empty Subject DN in Summary")
	}
	if summary.Owner != kalkan.OwnerIndividual && summary.Owner != kalkan.OwnerOrganization {
		t.Fatalf("unexpected owner type: %q", summary.Owner)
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
}

func TestValidateCert(t *testing.T) {
	requireIntegration(t)
	if !cfg.Network {
		t.Skip("pass -network flag or set network:true in config to run live OCSP validation")
	}
	if testCertB64 == "" {
		t.Skip("no exported certificate available")
	}

	info, err := mod.X509ValidateCertificate(testCertB64, kalkan.ValidateTypeOCSP, mod.Options().OCSP)
	if err != nil {
		t.Fatalf("OCSP validation failed (info=%q): %v", info, err)
	}
	if strings.TrimSpace(info) == "" {
		t.Fatal("expected non-empty validation info")
	}
}
