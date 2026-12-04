package kalkan

const (
	prodOCSP = "http://ocsp.pki.gov.kz"       // Production OCSP Service.
	prodTSP  = "http://tsp.pki.gov.kz"        // Production TSP Service.
	testOCSP = "http://test.pki.gov.kz/ocsp/" // Test OCSP Service.
	testTSP  = "http://test.pki.gov.kz/tsp/"  // Test TSP Service.
)

var (
	ProdOpts = []Option{
		WithOCSP(prodOCSP),
		WithTSP(prodTSP),
	}
	TestOpts = []Option{
		WithOCSP(testOCSP),
		WithTSP(testTSP),
	}
)

// Option configures Module behavior.
type Option func(o *Options)

type Options struct {
	OCSP      string  `json:"ocsp"`       // URL of the online service for checking the certificate status.
	TSP       string  `json:"tsp"`        // URL of the timestamp service.
	Certs     []Certs `json:"certs"`      // Root CA certificates and intermediate CA certificates.
	LoadCerts bool    `json:"load_certs"` // Do need to load root CA certificates and intermediate CA certificates.
}

// Gets module options.
func (m *Module) Options() Options {
	globalMu.Lock()
	defer globalMu.Unlock()

	cp := m.o
	if len(m.o.Certs) > 0 {
		cp.Certs = make([]Certs, len(m.o.Certs))
		copy(cp.Certs, m.o.Certs)
	}
	return cp
}

// Sets default options.
func (o *Options) setDefaults() {
	if o == nil {
		return
	}
	if o.TSP == "" {
		o.TSP = prodTSP
	}
	if o.OCSP == "" {
		o.OCSP = prodOCSP
	}
	o.LoadCerts = true
}

// WithTSP sets the TSA/TSP service URL.
func WithTSP(s string) Option {
	return func(o *Options) {
		o.TSP = s
	}
}

// WithOCSP sets the OCSP responder URL.
func WithOCSP(s string) Option {
	return func(o *Options) {
		o.OCSP = s
	}
}

// WithLoadCerts toggles loading configured CA certificates during Init.
func WithLoadCerts(enabled bool) Option {
	return func(o *Options) {
		o.LoadCerts = enabled
	}
}

// WithCerts sets CA and intermediate certificates to be loaded during Init.
func WithCerts(certs []Certs) Option {
	return func(o *Options) {
		o.Certs = append([]Certs(nil), certs...)
	}
}
