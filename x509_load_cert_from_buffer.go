package kalkan

/*
#include <stdlib.h>
#include "bridge.h"
*/
import "C"
import "unsafe"

// X509LoadCertificateFromBuffer loads a certificate from an in-memory string/buffer.
func (m *Module) X509LoadCertificateFromBuffer(inCert string, flags CertEncodingType) error {
	globalMu.Lock()
	defer globalMu.Unlock()

	cInCert := C.CString(inCert)
	defer C.free(unsafe.Pointer(cInCert))

	rc := C.kc_x509_load_cert_from_buffer(
		(*C.uchar)(unsafe.Pointer(cInCert)),
		C.int(len(inCert)),
		C.int(flags),
	)
	return m.wrapErrorLocked(rc)
}
