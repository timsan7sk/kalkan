package kalkan

import (
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"time"
)

const certDownloadTimeout = 15 * time.Second

// Certs pairs a parsed X.509 certificate with its KalkanCrypt CertType.
type Certs struct {
	Cert *x509.Certificate
	Type CertType
}

// CertSource defines a remote CA or intermediate certificate endpoint.
type CertSource struct {
	URL      string
	CertType CertType
}

// CertSources is a list of remote certificates to download.
type CertSources []CertSource

var (
	DataForProdCerts = CertSources{
		{URL: "https://pki.gov.kz/cert/root_rsa_2020.cer", CertType: CertTypeCA},
		{URL: "https://pki.gov.kz/cert/root_gost_2022.cer", CertType: CertTypeCA},
		{URL: "https://pki.gov.kz/cert/nca_rsa_2022.cer", CertType: CertTypeIntermediate},
		{URL: "https://pki.gov.kz/cert/nca_gost_2022.cer", CertType: CertTypeIntermediate},
	}
	DataForTestCerts = CertSources{
		{URL: "https://test.pki.gov.kz/cert/root_gost_test.cer", CertType: CertTypeCA},
		{URL: "https://test.pki.gov.kz/cert/root_rsa_test.cer", CertType: CertTypeCA},
		{URL: "https://test.pki.gov.kz/cert/root_test_gost_2022.cer", CertType: CertTypeCA},
		{URL: "https://test.pki.gov.kz/cert/nca_gost_test.cer", CertType: CertTypeIntermediate},
		{URL: "https://test.pki.gov.kz/cert/nca_rsa_test.cer", CertType: CertTypeIntermediate},
		{URL: "https://test.pki.gov.kz/cert/nca_gost2022_test.cer", CertType: CertTypeIntermediate},
	}
)

var certHTTPClient = &http.Client{Timeout: certDownloadTimeout}

// LoadRemoteCerts downloads and parses CA certificates and appends them to module options.
func (m *Module) LoadRemoteCerts(data CertSources) error {
	loaded := make([]Certs, 0, len(data))
	for _, src := range data {
		raw, err := download(src.URL)
		if err != nil {
			return fmt.Errorf("download %s: %w", src.URL, err)
		}
		cert, err := x509.ParseCertificate(raw)
		if err != nil {
			return fmt.Errorf("parse %s: %w", src.URL, err)
		}
		loaded = append(loaded, Certs{Cert: cert, Type: src.CertType})
	}

	globalMu.Lock()
	m.o.Certs = append(m.o.Certs, loaded...)
	globalMu.Unlock()
	return nil
}

func download(rawURL string) ([]byte, error) {
	req, err := http.NewRequest(http.MethodGet, rawURL, http.NoBody)
	if err != nil {
		return nil, err
	}
	resp, err := certHTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil, fmt.Errorf("status: %s, code: %d", resp.Status, resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
}
