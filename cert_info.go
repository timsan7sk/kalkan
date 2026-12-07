package kalkan

import "strings"

const (
	OwnerIndividual   = "individual"   // Certificate of an individual.
	OwnerOrganization = "organization" // Certificate of a legal entity.
)

// NCA RK certificate role OIDs (Order No. 21440):
// https://adilet.zan.kz/rus/docs/V2000021440
const (
	oidSubjectIndividual      = "1.2.398.3.3.4.1.1"
	oidSubjectRoleCEO         = "1.2.398.3.3.4.1.2.1"
	oidSubjectRoleSign        = "1.2.398.3.3.4.1.2.2"
	oidSubjectRoleSignFinance = "1.2.398.3.3.4.1.2.3"
	oidSubjectRoleHR          = "1.2.398.3.3.4.1.2.4"
	oidSubjectRoleEmployee    = "1.2.398.3.3.4.1.2.5"
)

// CertSubjectRole identifies the legal entity signing role in NCA RK certificates.
type CertSubjectRole int

const (
	CertSubjectRoleUndefined CertSubjectRole = iota
	CertSubjectRoleCEO
	CertSubjectRoleSign
	CertSubjectRoleSignFinance
	CertSubjectRoleHR
	CertSubjectRoleEmployee
)

type (
	Summary struct {
		Owner string
		Role  CertSubjectRole
		CertSubject
		CertOrganization
		CertIssuer
		KeyUsage     string
		ExtKeyUsage  string
		NotBefore    string
		NotAfter     string
		PublicKey    string
		SerialNumber string
		OCSP         string
	}

	CertSubject struct {
		CommonName string
		GivenName  string
		LastName   string
		Country    string
		IIN        string
		DN         string
		Locality   string
		OrgName    string
		OrgUnit    string
		BC         string
		DC         string
		Email      string
	}

	CertOrganization struct {
		OrgName     string
		BIN         string
		SubjectRole string
	}

	CertIssuer struct {
		CommonName string
		Country    string
		Locality   string
		OrgName    string
		OrgUnit    string
		DN         string
	}
)

// Init derives Owner and Role from extracted NCA RK fields and OIDs.
func (s *Summary) Init() bool {
	s.Role = resolveSubjectRole(s.ExtKeyUsage, s.CertOrganization.SubjectRole)

	if s.CertOrganization.BIN != "" || s.Role != CertSubjectRoleUndefined {
		s.Owner = OwnerOrganization
	} else {
		s.Owner = OwnerIndividual
	}
	return true
}

func resolveSubjectRole(sources ...string) CertSubjectRole {
	for _, src := range sources {
		if src == "" {
			continue
		}
		switch {
		case strings.Contains(src, oidSubjectRoleCEO):
			return CertSubjectRoleCEO
		case strings.Contains(src, oidSubjectRoleSign):
			return CertSubjectRoleSign
		case strings.Contains(src, oidSubjectRoleSignFinance):
			return CertSubjectRoleSignFinance
		case strings.Contains(src, oidSubjectRoleHR):
			return CertSubjectRoleHR
		case strings.Contains(src, oidSubjectRoleEmployee):
			return CertSubjectRoleEmployee
		}
	}
	return CertSubjectRoleUndefined
}

func extractBIN(orgUnit string) string {
	val := strings.TrimSpace(TrimAtEqual(orgUnit))
	if strings.HasPrefix(strings.ToUpper(val), "BIN") && len(val) > 3 {
		return val
	}
	return ""
}

// TrimAtEqual extracts the value following the first '=' character.
func TrimAtEqual(s string) string {
	if idx := strings.IndexByte(s, '='); idx >= 0 {
		return s[idx+1:]
	}
	return s
}
