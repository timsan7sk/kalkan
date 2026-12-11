package tests

import (
	"embed"
	"encoding/json"
	"errors"
	"flag"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"pki.gov.kz/go/kalkan"
)

const localConfigPath = "testdata/config.local.json"

// embeddedTestData встраивает каталог testdata целиком.
// testdata/config.example.json хранится в Git, поэтому сборка всегда проходит
// успешно даже при отсутствии игнорируемых *.txt / *.p12 / *.crt / *.cer файлов.
//
//go:embed testdata
var embeddedTestData embed.FS

type caCertEntry struct {
	Path string `json:"path"`
	Type string `json:"type"` // "ca" | "intermediate"
}

type testConfig struct {
	LibName       string        `json:"lib_name"`
	P12Path       string        `json:"p12_path"`
	PasswordFile  string        `json:"password_file"`
	CertFile      string        `json:"cert_file"`
	P12Path2      string        `json:"p12_path_2"`
	PasswordFile2 string        `json:"password_file_2"`
	CACerts       []caCertEntry `json:"ca_certs"`
	UseProd       bool          `json:"use_prod"`
	Network       bool          `json:"network"`
	Stress        bool          `json:"stress"`
	HWToken       bool          `json:"hw_token"`
}

var (
	flagConfig   = flag.String("config", localConfigPath, "path to local JSON test config")
	flagLib      = flag.String("lib", "", "path or soname of libkalkancryptwr")
	flagP12      = flag.String("p12", "", "path to PKCS#12 keystore file")
	flagPassFile = flag.String("pass-file", "", "path to file containing PKCS#12 password")
	flagCertFile = flag.String("cert", "", "path to test X.509 certificate file (optional; auto-extracted from CMS/XML signature when empty)")
	flagProd     = flag.Bool("prod", false, "use production OCSP/TSP endpoints")
	flagNetwork  = flag.Bool("network", false, "enable live OCSP/TSA network tests")
	flagStress   = flag.Bool("stress", false, "enable memory leak stress test")
	flagHWToken  = flag.Bool("hw-token", false, "enable hardware token tests")

	cfg           testConfig
	mod           *kalkan.Module
	testCertPEM   string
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

	explicitFlags := *flagLib != "" || *flagP12 != "" || *flagPassFile != ""

	missing := make([]string, 0, 3)
	if strings.TrimSpace(cfg.LibName) == "" {
		missing = append(missing, "lib_name (-lib)")
	}
	if strings.TrimSpace(cfg.P12Path) == "" {
		missing = append(missing, "p12_path (-p12)")
	}
	if strings.TrimSpace(cfg.PasswordFile) == "" {
		missing = append(missing, "password_file (-pass-file)")
	}
	if len(missing) > 0 {
		msg := "missing required integration test settings: " + strings.Join(missing, ", ")
		if explicitFlags {
			log.Print(msg)
			return 1
		}
		skipReason = msg + "; configure " + localConfigPath + " or pass CLI flags to run integration tests"
		return m.Run()
	}

	passBytes, err := readTestAsset(cfg.PasswordFile)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) && !explicitFlags {
			skipReason = "password file not found: " + cfg.PasswordFile
			return m.Run()
		}
		log.Printf("failed to read password file %q: %v", cfg.PasswordFile, err)
		return 1
	}
	password := strings.TrimRight(string(passBytes), "\r\n")

	if _, err := os.Stat(cfg.P12Path); err != nil {
		if errors.Is(err, os.ErrNotExist) && !explicitFlags {
			skipReason = "keystore file not found: " + cfg.P12Path
			return m.Run()
		}
		log.Printf("failed to stat keystore %q: %v", cfg.P12Path, err)
		return 1
	}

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

	loadedCA := 0
	for _, entry := range cfg.CACerts {
		if entry.Path == "" {
			continue
		}
		if _, statErr := os.Stat(entry.Path); statErr != nil {
			log.Printf("skip CA cert %q: %v", entry.Path, statErr)
			continue
		}
		certType := kalkan.CertTypeCA
		if strings.EqualFold(entry.Type, "intermediate") {
			certType = kalkan.CertTypeIntermediate
		}
		if err = mod.X509LoadCertificateFromFile(entry.Path, certType); err != nil {
			log.Printf("load CA cert %q error: %v", entry.Path, err)
			return 1
		}
		loadedCA++
	}
	if loadedCA == 0 {
		log.Printf("warning: no CA/intermediate certificates loaded; chain validation during signing may fail with 0x8f00042")
	}

	if err = mod.LoadKeyStore(cfg.P12Path, password, "", kalkan.StoreTypePKCS12); err != nil {
		log.Printf("load keystore error: %v", err)
		return 1
	}

	certPEM, err := mod.X509ExportCertificateFromStore("")
	if err != nil {
		log.Printf("export certificate from store failed (%v); falling back to CMS/XML signature extraction", err)
		certPEM, err = extractCertPEMFromSignature(mod)
		if err != nil {
			log.Printf("extract certificate from signature failed: %v", err)
			return 1
		}
	}
	testCertPEM = certPEM

	integrationOK = true
	return m.Run()
}

func loadTestConfig() (testConfig, error) {
	var c testConfig

	if *flagConfig != "" {
		raw, err := readTestAsset(*flagConfig)
		if err != nil {
			if !errors.Is(err, fs.ErrNotExist) || *flagConfig != localConfigPath {
				return c, err
			}
		} else if err := json.Unmarshal(raw, &c); err != nil {
			return c, err
		}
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

func readTestAsset(path string) ([]byte, error) {
	if path == "" {
		return nil, fs.ErrNotExist
	}
	clean := filepath.ToSlash(filepath.Clean(path))
	if data, err := fs.ReadFile(embeddedTestData, clean); err == nil {
		return data, nil
	}
	return os.ReadFile(path)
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
