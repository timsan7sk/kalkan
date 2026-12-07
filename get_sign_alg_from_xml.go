package kalkan

/*
#include <stdlib.h>
#include "bridge.h"
*/
import "C"
import "unsafe"

// GetSignAlgorithmFromXML extracts the signature algorithm URI from signed XML.
func (m *Module) GetSignAlgorithmFromXML(xml string) (string, error) {
	globalMu.Lock()
	defer globalMu.Unlock()

	cXML := C.CString(xml)
	defer C.free(unsafe.Pointer(cXML))

	out, rc := callWithGrowingBuffer(1024, func(buf []byte, outLen *C.int) C.ulong {
		return C.kc_get_sig_alg_from_xml(
			cXML,
			C.int(len(xml)),
			(*C.char)(unsafe.Pointer(&buf[0])),
			outLen,
		)
	})
	if err := m.wrapErrorLocked(rc); err != nil {
		return "", err
	}

	return cTextFromBytes(out), nil
}
