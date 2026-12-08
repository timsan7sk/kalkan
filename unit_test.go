package kalkan

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestWrapSOAPNamespacesAndReplaceSafety(t *testing.T) {
	got, err := WrapSOAP("<payload>ok</payload>", "replace-id-123")
	if err != nil {
		t.Fatalf("WrapSOAP failed: %v", err)
	}
	if !strings.Contains(got, `xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"`) {
		t.Fatalf("missing valid SOAP namespace: %s", got)
	}
	if !strings.Contains(got, `xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd"`) {
		t.Fatalf("missing valid WSU namespace: %s", got)
	}
	if !strings.Contains(got, `wsu:Id="replace-id-123"`) {
		t.Fatalf("wsu:Id was corrupted: %s", got)
	}
	if !strings.Contains(got, "<payload>ok</payload>") {
		t.Fatalf("payload was escaped or missing: %s", got)
	}
}

func TestCertInfoRolesAndUID2026(t *testing.T) {
	cases := []struct {
		name        string
		subjectDN   string
		orgUnit     string
		extKU       string
		wantOwner   string
		wantRole    CertSubjectRole
		wantRoleOID string
		wantBIN     string
		wantUID     string
	}{
		{
			name:        "individual user",
			subjectDN:   "CN=ИВАНОВ ИВАН,SERIALNUMBER=IIN012345678910,C=KZ",
			orgUnit:     "",
			extKU:       "1.3.6.1.5.5.7.3.4, 1.2.398.3.3.4.1.1",
			wantOwner:   OwnerIndividual,
			wantRole:    CertSubjectRoleIndividual,
			wantRoleOID: "",
			wantBIN:     "",
			wantUID:     "",
		},
		{
			name:        "individual digital system (RFC 2253 DN + prefix collision check)",
			subjectDN:   "CN=ИС Физлица,UID=1.2.398.3.3.99.10,SERIALNUMBER=IIN012345678910,C=KZ",
			orgUnit:     "",
			extKU:       "1.2.398.3.3.4.1.1, 1.2.398.3.3.4.1.1.1",
			wantOwner:   OwnerIndividual,
			wantRole:    CertSubjectRoleDigitalSystemInd,
			wantRoleOID: "",
			wantBIN:     "",
			wantUID:     "1.2.398.3.3.99.10",
		},
		{
			name:        "legal entity digital system (OpenSSL slash DN + quoted org)",
			subjectDN:   `/C=KZ/O="ТОО Рога/Копыта"/OU=BIN161140016747/UID=1.2.398.3.3.99.20/CN=ИС Юрлица`,
			orgUnit:     "OU=BIN161140016747",
			extKU:       "1.2.398.3.3.4.1.2, 1.2.398.3.3.4.1.2.6",
			wantOwner:   OwnerOrganization,
			wantRole:    CertSubjectRoleDigitalSystemOrg,
			wantRoleOID: "1.2.398.3.3.4.1.2.6",
			wantBIN:     "BIN161140016747",
			wantUID:     "1.2.398.3.3.99.20",
		},
		{
			name:        "digital system with numeric UID OID and escaped comma in O",
			subjectDN:   `O=ТОО Тест\, ЛТД, 0.9.2342.19200300.100.1.1=1.2.398.3.3.99.30, OU=BIN161140016747, C=KZ`,
			orgUnit:     "OU=BIN161140016747",
			extKU:       "1.2.398.3.3.4.1.2, 1.2.398.3.3.4.1.2.6",
			wantOwner:   OwnerOrganization,
			wantRole:    CertSubjectRoleDigitalSystemOrg,
			wantRoleOID: "1.2.398.3.3.4.1.2.6",
			wantBIN:     "BIN161140016747",
			wantUID:     "1.2.398.3.3.99.30",
		},
		{
			name:        "legal entity CEO",
			subjectDN:   "CN=ПЕТРОВ ПЕТР,OU=BIN161140016747,O=ТОО Тест,C=KZ",
			orgUnit:     "OU=BIN161140016747",
			extKU:       "1.3.6.1.5.5.7.3.4, 1.2.398.3.3.4.1.2, 1.2.398.3.3.4.1.2.1",
			wantOwner:   OwnerOrganization,
			wantRole:    CertSubjectRoleCEO,
			wantRoleOID: "1.2.398.3.3.4.1.2.1",
			wantBIN:     "BIN161140016747",
			wantUID:     "",
		},
		{
			name:        "legal entity authorized signer",
			subjectDN:   "CN=СИДОРОВ,OU=BIN161140016747,C=KZ",
			orgUnit:     "BIN161140016747",
			extKU:       "1.2.398.3.3.4.1.2, 1.2.398.3.3.4.1.2.2",
			wantOwner:   OwnerOrganization,
			wantRole:    CertSubjectRoleSign,
			wantRoleOID: "1.2.398.3.3.4.1.2.2",
			wantBIN:     "BIN161140016747",
			wantUID:     "",
		},
		{
			name:        "legal entity employee",
			subjectDN:   "CN=АХМЕТОВ,OU=BIN161140016747,C=KZ",
			orgUnit:     "OU=BIN161140016747",
			extKU:       "1.2.398.3.3.4.1.2, 1.2.398.3.3.4.1.2.5",
			wantOwner:   OwnerOrganization,
			wantRole:    CertSubjectRoleEmployee,
			wantRoleOID: "1.2.398.3.3.4.1.2.5",
			wantBIN:     "BIN161140016747",
			wantUID:     "",
		},
		{
			name:        "treasury client K2",
			subjectDN:   "CN=КАЗНАЧЕЙ,OU=BIN161140016747,C=KZ",
			orgUnit:     "OU=BIN161140016747",
			extKU:       "1.3.6.1.5.5.7.3.4, 1.2.398.3.3.4.1.2, 1.2.398.5.19.1.2.2.1",
			wantOwner:   OwnerOrganization,
			wantRole:    CertSubjectRoleTreasuryK2,
			wantRoleOID: "1.2.398.5.19.1.2.2.1",
			wantBIN:     "BIN161140016747",
			wantUID:     "",
		},
		{
			name:        "legal entity SSL without role OID",
			subjectDN:   "CN=example.kz,OU=BIN161140016747,C=KZ",
			orgUnit:     "OU=BIN161140016747",
			extKU:       "1.3.6.1.5.5.7.3.1, 1.3.6.1.5.5.7.3.2, 1.2.398.3.3.4.1.2",
			wantOwner:   OwnerOrganization,
			wantRole:    CertSubjectRoleUndefined,
			wantRoleOID: "",
			wantBIN:     "BIN161140016747",
			wantUID:     "",
		},
		{
			name:        "removed legacy HR/SignFinance OIDs map to undefined role",
			subjectDN:   "CN=OLD,OU=BIN161140016747,C=KZ",
			orgUnit:     "OU=BIN161140016747",
			extKU:       "1.2.398.3.3.4.1.2, 1.2.398.3.3.4.1.2.3, 1.2.398.3.3.4.1.2.4",
			wantOwner:   OwnerOrganization,
			wantRole:    CertSubjectRoleUndefined,
			wantRoleOID: "",
			wantBIN:     "BIN161140016747",
			wantUID:     "",
		},
		{
			name:        "non-BIN organizational unit does not mark individual as org",
			subjectDN:   "CN=ИВАНОВ,OU=IT Department,C=KZ",
			orgUnit:     "OU=IT Department",
			extKU:       "1.2.398.3.3.4.1.1",
			wantOwner:   OwnerIndividual,
			wantRole:    CertSubjectRoleIndividual,
			wantRoleOID: "",
			wantBIN:     "",
			wantUID:     "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bin := extractBIN(tc.orgUnit)
			if bin != tc.wantBIN {
				t.Fatalf("extractBIN(%q) = %q, want %q", tc.orgUnit, bin, tc.wantBIN)
			}
			s := &Summary{
				CertSubject:      CertSubject{DN: tc.subjectDN},
				CertOrganization: CertOrganization{BIN: bin},
				ExtKeyUsage:      tc.extKU,
			}
			s.Init()
			if s.Owner != tc.wantOwner {
				t.Fatalf("Owner = %q, want %q", s.Owner, tc.wantOwner)
			}
			if s.Role != tc.wantRole {
				t.Fatalf("Role = %v (%s), want %v (%s)", s.Role, s.Role.String(), tc.wantRole, tc.wantRole.String())
			}
			if s.CertOrganization.SubjectRole != tc.wantRoleOID {
				t.Fatalf("CertOrganization.SubjectRole = %q, want %q", s.CertOrganization.SubjectRole, tc.wantRoleOID)
			}
			if s.CertSubject.UID != tc.wantUID {
				t.Fatalf("CertSubject.UID = %q, want %q", s.CertSubject.UID, tc.wantUID)
			}
		})
	}
}

func TestCertPropDeltaCRLExists(t *testing.T) {
	if !CertPropGetDeltaCRL.IsExist() {
		t.Fatal("expected CertPropGetDeltaCRL to be present in AllProps")
	}
	if CertProp(0xDEADBEEF).IsExist() {
		t.Fatal("expected unknown CertProp not to exist")
	}
}

func TestBufferAndTextHelpers(t *testing.T) {
	if got := clampLen(-5, 100); got != 0 {
		t.Fatalf("clampLen negative = %d, want 0", got)
	}
	if got := clampLen(250, 100); got != 100 {
		t.Fatalf("clampLen overflow = %d, want 100", got)
	}
	if got := cTextFromBytes([]byte{'a', 'b', 0, 'c'}); got != "ab" {
		t.Fatalf("cTextFromBytes = %q, want %q", got, "ab")
	}
	if got := normalizeLineEndings("a\r\nb\rc\n"); got != "a\nb\nc\n" {
		t.Fatalf("normalizeLineEndings = %q, want %q", got, "a\nb\nc\n")
	}
	if got := TrimAtEqual("CN=IVANOV=TEST"); got != "IVANOV=TEST" {
		t.Fatalf("TrimAtEqual = %q, want %q", got, "IVANOV=TEST")
	}
}

func TestErrorCodeFormattingAndExtraction(t *testing.T) {
	err := &kalkanError{errorCode: ErrorCodeCertExpired, errorString: "expired"}
	code, ok := GetErrorCode(err)
	if !ok || code != ErrorCodeCertExpired {
		t.Fatalf("GetErrorCode = (%v, %v), want (%v, true)", code, ok, ErrorCodeCertExpired)
	}
	if !strings.Contains(err.Error(), "0x8f0000b") {
		t.Fatalf("unexpected error formatting: %s", err.Error())
	}

	ptrErr := &kalkanError{errorCode: ErrorCodeNoTSAToken}
	code, ok = GetErrorCode(ptrErr)
	if !ok || code != ErrorCodeNoTSAToken {
		t.Fatalf("GetErrorCode(ptr) = (%v, %v), want (%v, true)", code, ok, ErrorCodeNoTSAToken)
	}
}

func TestLoadRemoteCertsOfflineHTTP(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(42),
		Subject:               pkix.Name{CommonName: "Test Root CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/root.cer":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(der)
		case "/bad":
			w.WriteHeader(http.StatusInternalServerError)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	m := &Module{}
	if err := m.LoadRemoteCerts(CertSources{
		{URL: srv.URL + "/root.cer", CertType: CertTypeCA},
	}); err != nil {
		t.Fatalf("LoadRemoteCerts valid failed: %v", err)
	}

	got := m.Options().Certs
	if len(got) != 1 || got[0].Type != CertTypeCA || got[0].Cert.Subject.CommonName != "Test Root CA" {
		t.Fatalf("unexpected loaded certs: %+v", got)
	}

	if err := m.LoadRemoteCerts(CertSources{
		{URL: srv.URL + "/bad", CertType: CertTypeIntermediate},
	}); err == nil {
		t.Fatal("expected error for HTTP 500 cert endpoint")
	}
	if len(m.Options().Certs) != 1 {
		t.Fatalf("failed download must not mutate Options.Certs, got len=%d", len(m.Options().Certs))
	}
}
