package kalkan

import "strings"

const (
	OwnerIndividual   = "individual"   // Физическое лицо.
	OwnerOrganization = "organization" // Юридическое лицо / совместное предпринимательство.
)

// Актуальные OID из Extended Key Usage (2.5.29.37) согласно Приложению 2
// к приказу № 522/НК от 28.08.2026.
const (
	oidSubjectIndividual       = "1.2.398.3.3.4.1.1"    // Физическое лицо.
	oidSubjectDigitalSystemInd = "1.2.398.3.3.4.1.1.1"  // Цифровая система физического лица.
	oidSubjectOrganization     = "1.2.398.3.3.4.1.2"    // Юридическое лицо / совместное предпринимательство.
	oidSubjectRoleCEO          = "1.2.398.3.3.4.1.2.1"  // Первый руководитель ЮЛ / СП.
	oidSubjectRoleSign         = "1.2.398.3.3.4.1.2.2"  // Лицо, наделённое правом подписи.
	oidSubjectRoleEmployee     = "1.2.398.3.3.4.1.2.5"  // Сотрудник организации.
	oidSubjectDigitalSystemOrg = "1.2.398.3.3.4.1.2.6"  // Цифровая система юридического лица.
	oidSubjectRoleTreasuryK2   = "1.2.398.5.19.1.2.2.1" // Цифровая система К2 (Казначейство-Клиент).

	oidSubjectUID = "0.9.2342.19200300.100.1.1" // UID цифровой системы в SubjectDN.
)

// CertSubjectRole определяет роль/тип субъекта сертификата НУЦ РК.
type CertSubjectRole int

const (
	CertSubjectRoleUndefined CertSubjectRole = iota
	CertSubjectRoleIndividual
	CertSubjectRoleDigitalSystemInd
	CertSubjectRoleCEO
	CertSubjectRoleSign
	CertSubjectRoleEmployee
	CertSubjectRoleDigitalSystemOrg
	CertSubjectRoleTreasuryK2
)

// String возвращает строковое имя роли.
func (r CertSubjectRole) String() string {
	switch r {
	case CertSubjectRoleIndividual:
		return "individual"
	case CertSubjectRoleDigitalSystemInd:
		return "digital_system_individual"
	case CertSubjectRoleCEO:
		return "ceo"
	case CertSubjectRoleSign:
		return "sign"
	case CertSubjectRoleEmployee:
		return "employee"
	case CertSubjectRoleDigitalSystemOrg:
		return "digital_system_organization"
	case CertSubjectRoleTreasuryK2:
		return "treasury_k2"
	default:
		return "undefined"
	}
}

// OID возвращает OID роли согласно шаблонам НУЦ РК.
func (r CertSubjectRole) OID() string {
	switch r {
	case CertSubjectRoleIndividual:
		return oidSubjectIndividual
	case CertSubjectRoleDigitalSystemInd:
		return oidSubjectDigitalSystemInd
	case CertSubjectRoleCEO:
		return oidSubjectRoleCEO
	case CertSubjectRoleSign:
		return oidSubjectRoleSign
	case CertSubjectRoleEmployee:
		return oidSubjectRoleEmployee
	case CertSubjectRoleDigitalSystemOrg:
		return oidSubjectDigitalSystemOrg
	case CertSubjectRoleTreasuryK2:
		return oidSubjectRoleTreasuryK2
	default:
		return ""
	}
}

type (
	Summary struct {
		Owner string
		Role  CertSubjectRole
		CertSubject
		CertOrganization
		CertIssuer
		KeyUsage     string
		ExtKeyUsage  string
		PolicyID     string
		NotBefore    string
		NotAfter     string
		PublicKey    string
		SerialNumber string
		OCSP         string
	}

	CertSubject struct {
		CommonName string
		GivenName  string // Отчество (G, 2.5.4.42).
		LastName   string // Фамилия (SN, 2.5.4.4).
		Country    string
		IIN        string
		UID        string // OID цифровой системы (UID, 0.9.2342.19200300.100.1.1).
		DN         string
		Locality   string
		OrgName    string
		OrgUnit    string
		BC         string // BUSINESSCATEGORY (например, KS01234 для Казначейство-Клиент).
		DC         string // DC (например, ROLE01 для Казначейство-Клиент).
		Email      string
	}

	CertOrganization struct {
		OrgName     string
		BIN         string
		SubjectRole string // OID роли юридического лица из Extended Key Usage.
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

// Init определяет Owner, Role и при необходимости извлекает UID из SubjectDN.
func (s *Summary) Init() bool {
	if s.CertSubject.UID == "" && s.CertSubject.DN != "" {
		s.CertSubject.UID = extractUID(s.CertSubject.DN)
	}

	oids := extractOIDs(s.ExtKeyUsage)
	s.Role = resolveSubjectRole(oids)

	if isOrganizationRole(s.Role) {
		s.CertOrganization.SubjectRole = s.Role.OID()
	} else {
		s.CertOrganization.SubjectRole = ""
	}

	_, hasOrgOID := oids[oidSubjectOrganization]
	_, hasIndOID := oids[oidSubjectIndividual]

	switch {
	case hasOrgOID || isOrganizationRole(s.Role) || s.CertOrganization.BIN != "":
		s.Owner = OwnerOrganization
	case hasIndOID || s.Role == CertSubjectRoleIndividual || s.Role == CertSubjectRoleDigitalSystemInd:
		s.Owner = OwnerIndividual
	default:
		s.Owner = OwnerIndividual
	}
	return true
}

func isOrganizationRole(role CertSubjectRole) bool {
	switch role {
	case CertSubjectRoleCEO,
		CertSubjectRoleSign,
		CertSubjectRoleEmployee,
		CertSubjectRoleDigitalSystemOrg,
		CertSubjectRoleTreasuryK2:
		return true
	default:
		return false
	}
}

func resolveSubjectRole(oids map[string]struct{}) CertSubjectRole {
	if len(oids) == 0 {
		return CertSubjectRoleUndefined
	}
	switch {
	case hasOID(oids, oidSubjectRoleCEO):
		return CertSubjectRoleCEO
	case hasOID(oids, oidSubjectRoleSign):
		return CertSubjectRoleSign
	case hasOID(oids, oidSubjectRoleEmployee):
		return CertSubjectRoleEmployee
	case hasOID(oids, oidSubjectDigitalSystemOrg):
		return CertSubjectRoleDigitalSystemOrg
	case hasOID(oids, oidSubjectRoleTreasuryK2):
		return CertSubjectRoleTreasuryK2
	case hasOID(oids, oidSubjectDigitalSystemInd):
		return CertSubjectRoleDigitalSystemInd
	case hasOID(oids, oidSubjectIndividual):
		return CertSubjectRoleIndividual
	default:
		return CertSubjectRoleUndefined
	}
}

func hasOID(oids map[string]struct{}, target string) bool {
	_, ok := oids[target]
	return ok
}

// extractOIDs извлекает точные точечно-числовые OID из строки EKU,
// исключая ложные префиксные совпадения (например, .1.1 vs .1.1.1).
func extractOIDs(src string) map[string]struct{} {
	if src == "" {
		return nil
	}
	out := make(map[string]struct{})
	n := len(src)
	i := 0
	for i < n {
		for i < n && (src[i] < '0' || src[i] > '9') {
			i++
		}
		start := i
		dots := 0
		valid := true
		prevDot := false
		for i < n && ((src[i] >= '0' && src[i] <= '9') || src[i] == '.') {
			if src[i] == '.' {
				if prevDot {
					valid = false
				}
				dots++
				prevDot = true
			} else {
				prevDot = false
			}
			i++
		}
		token := strings.TrimRight(src[start:i], ".")
		if valid && dots >= 2 && len(token) > 0 && strings.Count(token, ".") >= 2 {
			out[token] = struct{}{}
		}
	}
	return out
}

// extractUID извлекает значение атрибута UID (0.9.2342.19200300.100.1.1) из SubjectDN.
func extractUID(subjectDN string) string {
	return extractRDNValue(subjectDN, "UID", "USERID", oidSubjectUID)
}

func extractRDNValue(dn string, keys ...string) string {
	trimmed := strings.TrimSpace(dn)
	if trimmed == "" {
		return ""
	}

	var sep byte = ','
	if strings.HasPrefix(trimmed, "/") {
		sep = '/'
		trimmed = trimmed[1:]
	}

	for _, rdn := range splitDNUnescaped(trimmed, sep) {
		for _, ava := range splitDNUnescaped(rdn, '+') {
			eq := strings.IndexByte(ava, '=')
			if eq <= 0 {
				continue
			}
			attr := strings.TrimSpace(ava[:eq])
			for _, key := range keys {
				if strings.EqualFold(attr, key) {
					return unescapeDNValue(strings.TrimSpace(ava[eq+1:]))
				}
			}
		}
	}
	return ""
}

func splitDNUnescaped(s string, sep byte) []string {
	var parts []string
	var cur strings.Builder
	inQuotes := false
	escaped := false

	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			continue
		}
		if c == '\\' {
			cur.WriteByte(c)
			escaped = true
			continue
		}
		if c == '"' {
			inQuotes = !inQuotes
			cur.WriteByte(c)
			continue
		}
		if c == sep && !inQuotes {
			parts = append(parts, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteByte(c)
	}
	if cur.Len() > 0 {
		parts = append(parts, cur.String())
	}
	return parts
}

func unescapeDNValue(val string) string {
	if len(val) >= 2 && val[0] == '"' && val[len(val)-1] == '"' {
		val = val[1 : len(val)-1]
	}
	if !strings.ContainsRune(val, '\\') {
		return val
	}
	var b strings.Builder
	b.Grow(len(val))
	for i := 0; i < len(val); i++ {
		if val[i] == '\\' && i+1 < len(val) {
			i++
		}
		b.WriteByte(val[i])
	}
	return b.String()
}

func extractBIN(orgUnit string) string {
	val := strings.TrimSpace(TrimAtEqual(orgUnit))
	if strings.HasPrefix(strings.ToUpper(val), "BIN") && len(val) == 15 {
		for i := 3; i < 15; i++ {
			if val[i] < '0' || val[i] > '9' {
				return ""
			}
		}
		return val
	}
	return ""
}

// TrimAtEqual извлекает значение после первого знака '='.
func TrimAtEqual(s string) string {
	if idx := strings.IndexByte(s, '='); idx >= 0 {
		return s[idx+1:]
	}
	return s
}
