package kalkan

/*
#include <stdlib.h>
#include "bridge.h"
*/
import "C"
import "unsafe"

// GetCertFromXML extracts a signer certificate from a signed XML document.
func (m *Module) GetCertFromXML(xml string, signID int) (string, error) {
	globalMu.Lock()
	defer globalMu.Unlock()

	cXML := C.CString(xml)
	defer C.free(unsafe.Pointer(cXML))

	out, rc := callWithGrowingBuffer(32768, func(buf []byte, outLen *C.int) C.ulong {
		return C.kc_get_cert_from_xml(
			cXML,
			C.int(len(xml)),
			C.int(signID),
			(*C.char)(unsafe.Pointer(&buf[0])),
			outLen,
		)
	})
	if err := m.wrapErrorLocked(rc); err != nil {
		return "", err
	}

	return cTextFromBytes(out), nil
}
