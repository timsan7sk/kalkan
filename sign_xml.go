package kalkan

/*
#include <stdlib.h>
#include "bridge.h"
*/
import "C"
import "unsafe"

// SignXML signs an XML document according to XMLDSig.
func (m *Module) SignXML(xml, alias string, flags Flag, signNodeID, parentSignNode, parentNameSpace string) (string, error) {
	globalMu.Lock()
	defer globalMu.Unlock()

	cAlias := C.CString(alias)
	defer C.free(unsafe.Pointer(cAlias))

	cInData := C.CString(xml)
	defer C.free(unsafe.Pointer(cInData))

	cSignNodeID := C.CString(signNodeID)
	defer C.free(unsafe.Pointer(cSignNodeID))

	cParentSignNode := C.CString(parentSignNode)
	defer C.free(unsafe.Pointer(cParentSignNode))

	cParentNameSpace := C.CString(parentNameSpace)
	defer C.free(unsafe.Pointer(cParentNameSpace))

	initialSize := 65536 + len(xml)
	out, rc := callWithGrowingBuffer(initialSize, func(buf []byte, outLen *C.int) C.ulong {
		return C.kc_sign_xml(
			cAlias,
			C.int(flags),
			cInData,
			C.int(len(xml)),
			(*C.uchar)(unsafe.Pointer(&buf[0])),
			outLen,
			cSignNodeID,
			cParentSignNode,
			cParentNameSpace,
		)
	})
	if err := m.wrapErrorLocked(rc); err != nil {
		return "", err
	}

	return cTextFromBytes(out), nil
}
