package tests

import (
	"encoding/json"
	"errors"
	"flag"
	"log"
	"os"
	"strings"
	"testing"

	"pki.gov.kz/go/kalkan"
)

const (
	defaultLibName    = "libkalkancryptwr-64.so.2"
	defaultConfigPath = "testdata/config.local.json"
)

type testConfig struct {
	LibName      string `json:"lib_name"`
	P12Path      string `json:"p12_path"`
	PasswordFile string `json:"password_file"`
	CertFile     string `json:"cert_file"`
	UseProd      bool   `json:"use_prod"`
	Network      bool   `json:"network"`
	Stress       bool   `json:"stress"`
	HWToken      bool   `json:"hw_token"`
}

var (
	flagConfig   = flag.String("config", defaultConfigPath, "path to local JSON test config")
	flagLib      = flag.String("lib", "", "path or soname of libkalkancryptwr")
	flagP12      = flag.String("p12", "", "path to PKCS#12 keystore file")
	flagPassFile = flag.String("pass-file", "", "path to file containing PKCS#12 password")
	flagCertFile = flag.String("cert", "", "path to test X.509 certificate file")
	flagProd     = flag.Bool("prod", false, "use production OCSP/TSP endpoints")
	flagNetwork  = flag.Bool("network", false, "enable live OCSP/TSA network tests")
	flagStress   = flag.Bool("stress", false, "enable memory leak stress test")
	flagHWToken  = flag.Bool("hw-token", false, "enable hardware token tests")

	cfg           testConfig
	mod           *kalkan.Module
	testCertB64   string
	integrationOK bool
	skipReason    string
)

func TestMain(m *testing.M) {
	flag.Parse()
	os.Exit(runTests(m))
}

func runTests(m *testing.M) int {
	var err error
	cfg, err = loadTestConfig()
	if err != nil {
		log.Printf("failed to load test config: %v", err)
		return 1
	}

	if cfg.P12Path == "" || cfg.PasswordFile == "" {
		skipReason = "provide testdata/config.local.json or -p12 and -pass-file flags to run integration tests"
		return m.Run()
	}

	passBytes, err := os.ReadFile(cfg.PasswordFile)
	if err != nil {
		log.Printf("failed to read password file %q: %v", cfg.PasswordFile, err)
		return 1
	}
	password := strings.TrimRight(string(passBytes), "\r\n")

	opts := kalkan.TestOpts
	if cfg.UseProd {
		opts = kalkan.ProdOpts
	}

	mod, err = kalkan.Open(cfg.LibName, opts...)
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

	if err = mod.LoadKeyStore(cfg.P12Path, password, "", kalkan.StoreTypePKCS12); err != nil {
		log.Printf("load keystore error: %v", err)
		return 1
	}

	if cert, err := mod.X509ExportCertificateFromStore(""); err == nil {
		testCertB64 = cert
	}

	integrationOK = true
	return m.Run()
}

func loadTestConfig() (testConfig, error) {
	c := testConfig{LibName: defaultLibName}

	if *flagConfig != "" {
		raw, err := os.ReadFile(*flagConfig)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) || *flagConfig != defaultConfigPath {
				return c, err
			}
		} else if err := json.Unmarshal(raw, &c); err != nil {
			return c, err
		}
	}

	if c.LibName == "" {
		c.LibName = defaultLibName
	}
	if *flagLib != "" {
		c.LibName = *flagLib
	}
	if *flagP12 != "" {
		c.P12Path = *flagP12
	}
	if *flagPassFile != "" {
		c.PasswordFile = *flagPassFile
	}
	if *flagCertFile != "" {
		c.CertFile = *flagCertFile
	}
	if *flagProd {
		c.UseProd = true
	}
	if *flagNetwork {
		c.Network = true
	}
	if *flagStress {
		c.Stress = true
	}
	if *flagHWToken {
		c.HWToken = true
	}
	return c, nil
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
