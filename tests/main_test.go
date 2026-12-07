package tests

import (
	"log"
	"os"
	"strings"
	"testing"

	"pki.gov.kz/go/kalkan"
)

const (
	defaultLibName = "libkalkancryptwr-64.so.2"
)

var (
	mod           *kalkan.Module
	testCertB64   string
	testCertFile  string
	integrationOK bool
	skipReason    string
)

func TestMain(m *testing.M) {
	code := runTests(m)
	os.Exit(code)
}

func runTests(m *testing.M) int {
	libName := envOrDefault("KALKAN_LIB", defaultLibName)
	p12Path := os.Getenv("KALKAN_P12_PATH")
	p12Pass := strings.TrimRight(os.Getenv("KALKAN_P12_PASSWORD"), "\r\n")
	testCertFile = os.Getenv("KALKAN_CERT_FILE")

	if p12Path == "" || p12Pass == "" {
		skipReason = "set KALKAN_P12_PATH and KALKAN_P12_PASSWORD to run KalkanCrypt integration tests"
		return m.Run()
	}

	opts := kalkan.TestOpts
	if os.Getenv("KALKAN_USE_PROD") == "1" {
		opts = kalkan.ProdOpts
	}

	var err error
	mod, err = kalkan.Open(libName, opts...)
	if err != nil {
		skipReason = "failed to open KalkanCrypt library: " + err.Error()
		return m.Run()
	}
	defer func() {
		if closeErr := mod.Close(); closeErr != nil {
			log.Printf("module close error: %v", closeErr)
		}
	}()

	if err = mod.Init(); err != nil {
		log.Printf("module init error: %v", err)
		return 1
	}

	if err = mod.LoadKeyStore(p12Path, p12Pass, "", kalkan.StoreTypePKCS12); err != nil {
		log.Printf("load keystore error: %v", err)
		return 1
	}

	if cert, err := mod.X509ExportCertificateFromStore(""); err == nil {
		testCertB64 = cert
	}

	integrationOK = true
	return m.Run()
}

func requireIntegration(t *testing.T) {
	t.Helper()
	if !integrationOK || mod == nil {
		t.Skip(skipReason)
	}
}

func requireIntegrationBench(b *testing.B) {
	b.Helper()
	if !integrationOK || mod == nil {
		b.Skip(skipReason)
	}
}

func envOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
