package kalkan

/*
#include <stdlib.h>
#include "bridge.h"
*/
import "C"
import "unsafe"

// X509LoadCertificateFromFile loads a certificate from a filesystem path.
func (m *Module) X509LoadCertificateFromFile(certPath string, certType CertType) error {
	globalMu.Lock()
	defer globalMu.Unlock()

	return m.x509LoadCertificateFromFileLocked(certPath, certType)
}

func (m *Module) x509LoadCertificateFromFileLocked(certPath string, certType CertType) error {
	cCertPath := C.CString(certPath)
	defer C.free(unsafe.Pointer(cCertPath))

	rc := C.kc_x509_load_cert_from_file(cCertPath, C.int(certType))
	return m.wrapErrorLocked(rc)
}
