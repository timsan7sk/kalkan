package kalkan

/*
#include <stdlib.h>
#include "bridge.h"
*/
import "C"
import (
	"fmt"
	"unsafe"
)

// X509CertificateGetInfo extracts a single property from a certificate.
func (m *Module) X509CertificateGetInfo(inCert string, prop CertProp) (string, error) {
	if !prop.IsExist() {
		return "", fmt.Errorf("invalid or unsupported property ID: %d", prop)
	}

	globalMu.Lock()
	defer globalMu.Unlock()

	cInCert := C.CString(inCert)
	defer C.free(unsafe.Pointer(cInCert))

	return m.x509CertGetInfoLocked(cInCert, C.int(len(inCert)), prop)
}

func (m *Module) x509CertGetInfoLocked(cInCert *C.char, inCertLen C.int, prop CertProp) (string, error) {
	out, rc := callWithGrowingBuffer(32768, func(buf []byte, outLen *C.int) C.ulong {
		return C.kc_x509_cert_get_info(
			cInCert,
			inCertLen,
			C.int(prop),
			(*C.uchar)(unsafe.Pointer(&buf[0])),
			outLen,
		)
	})
	if err := m.wrapErrorLocked(rc); err != nil {
		return "", err
	}

	return cTextFromBytes(out), nil
}

// X509CertificateGetSummary extracts all standard NCA RK fields under a single lock.
func (m *Module) X509CertificateGetSummary(inCert string) (*Summary, error) {
	globalMu.Lock()
	defer globalMu.Unlock()

	cInCert := C.CString(inCert)
	defer C.free(unsafe.Pointer(cInCert))
	certLen := C.int(len(inCert))

	// Fail fast on uninitialized library or unparseable certificate.
	subjectDN, err := m.x509CertGetInfoLocked(cInCert, certLen, CertPropSubjectDN)
	if err != nil {
		return nil, err
	}

	getRaw := func(prop CertProp) string {
		v, err := m.x509CertGetInfoLocked(cInCert, certLen, prop)
		if err != nil {
			return ""
		}
		return v
	}
	getTrimmed := func(prop CertProp) string {
		return TrimAtEqual(getRaw(prop))
	}

	subjOrgName := getTrimmed(CertPropSubjectOrgName)
	subjOrgUnit := getTrimmed(CertPropSubjectOrgUnitName)

	s := &Summary{
		CertSubject: CertSubject{
			CommonName: getTrimmed(CertPropSubjectCommonName),
			GivenName:  getTrimmed(CertPropSubjectGivenName),
			LastName:   getTrimmed(CertPropSubjectSurname),
			Country:    getTrimmed(CertPropSubjectCountryName),
			IIN:        getTrimmed(CertPropSubjectSerialNumber),
			DN:         subjectDN,
			Locality:   getTrimmed(CertPropSubjectLocalityName),
			OrgName:    subjOrgName,
			OrgUnit:    subjOrgUnit,
			BC:         getTrimmed(CertPropSubjectBC),
			DC:         getTrimmed(CertPropSubjectDC),
			Email:      getTrimmed(CertPropSubjectEmail),
		},
		CertOrganization: CertOrganization{
			OrgName:     subjOrgName,
			BIN:         extractBIN(subjOrgUnit),
			SubjectRole: getRaw(CertPropPoliciesID),
		},
		CertIssuer: CertIssuer{
			CommonName: getTrimmed(CertPropIssuerCommonName),
			Country:    getTrimmed(CertPropIssuerCountryName),
			Locality:   getTrimmed(CertPropIssuerLocalityName),
			OrgName:    getTrimmed(CertPropIssuerOrgName),
			OrgUnit:    getTrimmed(CertPropIssuerOrgUnitName),
			DN:         getRaw(CertPropIssuerDN),
		},
		KeyUsage:     getTrimmed(CertPropKeyUsage),
		ExtKeyUsage:  getRaw(CertPropExtKeyUsage),
		NotBefore:    getTrimmed(CertPropNotBefore),
		NotAfter:     getTrimmed(CertPropNotAfter),
		PublicKey:    getRaw(CertPropPubKey),
		SerialNumber: getTrimmed(CertPropCertSN),
		OCSP:         getRaw(CertPropOCSP),
	}

	s.Init()
	return s, nil
}
