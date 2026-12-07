package kalkan

import (
	"strings"
	"testing"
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

func TestCertInfoRolesAndTemplates2026(t *testing.T) {
	cases := []struct {
		name        string
		orgUnit     string
		extKU       string
		wantOwner   string
		wantRole    CertSubjectRole
		wantRoleOID string
		wantBIN     string
	}{
		{
			name:        "individual user",
			orgUnit:     "",
			extKU:       "1.3.6.1.5.5.7.3.4, 1.2.398.3.3.4.1.1",
			wantOwner:   OwnerIndividual,
			wantRole:    CertSubjectRoleUndefined,
			wantRoleOID: "",
			wantBIN:     "",
		},
		{
			name:        "individual digital system (prefix collision check)",
			orgUnit:     "",
			extKU:       "1.2.398.3.3.4.1.1, 1.2.398.3.3.4.1.1.1",
			wantOwner:   OwnerIndividual,
			wantRole:    CertSubjectRoleDigitalSystemInd,
			wantRoleOID: "1.2.398.3.3.4.1.1.1",
			wantBIN:     "",
		},
		{
			name:        "legal entity CEO",
			orgUnit:     "OU=BIN161140016747",
			extKU:       "1.3.6.1.5.5.7.3.4, 1.2.398.3.3.4.1.2, 1.2.398.3.3.4.1.2.1",
			wantOwner:   OwnerOrganization,
			wantRole:    CertSubjectRoleCEO,
			wantRoleOID: "1.2.398.3.3.4.1.2.1",
			wantBIN:     "BIN161140016747",
		},
		{
			name:        "legal entity authorized signer",
			orgUnit:     "BIN161140016747",
			extKU:       "1.2.398.3.3.4.1.2, 1.2.398.3.3.4.1.2.2",
			wantOwner:   OwnerOrganization,
			wantRole:    CertSubjectRoleSign,
			wantRoleOID: "1.2.398.3.3.4.1.2.2",
			wantBIN:     "BIN161140016747",
		},
		{
			name:        "legal entity employee",
			orgUnit:     "OU=BIN161140016747",
			extKU:       "1.2.398.3.3.4.1.2, 1.2.398.3.3.4.1.2.5",
			wantOwner:   OwnerOrganization,
			wantRole:    CertSubjectRoleEmployee,
			wantRoleOID: "1.2.398.3.3.4.1.2.5",
			wantBIN:     "BIN161140016747",
		},
		{
			name:        "legal entity digital system (no IIN)",
			orgUnit:     "OU=BIN161140016747",
			extKU:       "1.2.398.3.3.4.1.2, 1.2.398.3.3.4.1.2.6",
			wantOwner:   OwnerOrganization,
			wantRole:    CertSubjectRoleDigitalSystemOrg,
			wantRoleOID: "1.2.398.3.3.4.1.2.6",
			wantBIN:     "BIN161140016747",
		},
		{
			name:        "treasury client K2",
			orgUnit:     "OU=BIN161140016747",
			extKU:       "1.3.6.1.5.5.7.3.4, 1.2.398.3.3.4.1.2, 1.2.398.5.19.1.2.2.1",
			wantOwner:   OwnerOrganization,
			wantRole:    CertSubjectRoleTreasuryK2,
			wantRoleOID: "1.2.398.5.19.1.2.2.1",
			wantBIN:     "BIN161140016747",
		},
		{
			name:        "legal entity SSL without role OID",
			orgUnit:     "OU=BIN161140016747",
			extKU:       "1.3.6.1.5.5.7.3.1, 1.3.6.1.5.5.7.3.2, 1.2.398.3.3.4.1.2",
			wantOwner:   OwnerOrganization,
			wantRole:    CertSubjectRoleUndefined,
			wantRoleOID: "",
			wantBIN:     "BIN161140016747",
		},
		{
			name:        "removed legacy HR/SignFinance OIDs map to undefined role",
			orgUnit:     "OU=BIN161140016747",
			extKU:       "1.2.398.3.3.4.1.2, 1.2.398.3.3.4.1.2.3, 1.2.398.3.3.4.1.2.4",
			wantOwner:   OwnerOrganization,
			wantRole:    CertSubjectRoleUndefined,
			wantRoleOID: "",
			wantBIN:     "BIN161140016747",
		},
		{
			name:        "non-BIN organizational unit does not mark individual as org",
			orgUnit:     "OU=IT Department",
			extKU:       "1.2.398.3.3.4.1.1",
			wantOwner:   OwnerIndividual,
			wantRole:    CertSubjectRoleUndefined,
			wantRoleOID: "",
			wantBIN:     "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bin := extractBIN(tc.orgUnit)
			if bin != tc.wantBIN {
				t.Fatalf("extractBIN(%q) = %q, want %q", tc.orgUnit, bin, tc.wantBIN)
			}
			s := &Summary{
				CertOrganization: CertOrganization{BIN: bin},
				ExtKeyUsage:      tc.extKU,
			}
			s.Init()
			if s.Owner != tc.wantOwner {
				t.Fatalf("Owner = %q, want %q", s.Owner, tc.wantOwner)
			}
			if s.Role != tc.wantRole {
				t.Fatalf("Role = %v, want %v", s.Role, tc.wantRole)
			}
			if s.CertOrganization.SubjectRole != tc.wantRoleOID {
				t.Fatalf("SubjectRole OID = %q, want %q", s.CertOrganization.SubjectRole, tc.wantRoleOID)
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
