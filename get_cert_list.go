package kalkan

/*
#include "bridge.h"
*/
import "C"
import "unsafe"

// GetCertList returns the list of available certificates and their count.
func (m *Module) GetCertList() (string, int, error) {
	globalMu.Lock()
	defer globalMu.Unlock()

	// KC_GetCertificatesList does not accept a buffer length parameter in C API;
	// allocate a generous zero-initialized buffer to mitigate overflow risk.
	buf := make([]byte, 65536)
	var count C.ulong

	rc := C.kc_get_certificates_list(
		(*C.char)(unsafe.Pointer(&buf[0])),
		&count,
	)
	if err := m.wrapErrorLocked(rc); err != nil {
		return "", 0, err
	}

	return cTextFromBytes(buf), int(count), nil
}
