package kalkan

/*
#include <stdlib.h>
#include "bridge.h"
*/
import "C"
import "unsafe"

// VerifyXML verifies an XMLDSig signature and returns verification details.
func (m *Module) VerifyXML(alias, inData string, flags Flag) (string, error) {
	globalMu.Lock()
	defer globalMu.Unlock()

	cAlias := C.CString(alias)
	defer C.free(unsafe.Pointer(cAlias))

	cInData := C.CString(inData)
	defer C.free(unsafe.Pointer(cInData))

	out, rc := callWithGrowingBuffer(65536, func(buf []byte, outLen *C.int) C.ulong {
		return C.kc_verify_xml(
			cAlias,
			C.int(flags),
			cInData,
			C.int(len(inData)),
			(*C.char)(unsafe.Pointer(&buf[0])),
			outLen,
		)
	})
	if err := m.wrapErrorLocked(rc); err != nil {
		return "", err
	}

	return cTextFromBytes(out), nil
}
