package kalkan

/*
#include <stdlib.h>
#include "bridge.h"
*/
import "C"
import "unsafe"

// SignData signs inData (or co-signs inSign) using the loaded keystore alias.
func (m *Module) SignData(inSign, inData, alias string, flag Flag) (string, error) {
	globalMu.Lock()
	defer globalMu.Unlock()

	cAlias := C.CString(alias)
	defer C.free(unsafe.Pointer(cAlias))

	cInData := C.CString(inData)
	defer C.free(unsafe.Pointer(cInData))

	cInSign := C.CString(inSign)
	defer C.free(unsafe.Pointer(cInSign))

	initialSize := 65536 + 2*len(inData) + 2*len(inSign)
	out, rc := callWithGrowingBuffer(initialSize, func(buf []byte, outLen *C.int) C.ulong {
		return C.kc_sign_data(
			cAlias,
			C.int(flag),
			cInData,
			C.int(len(inData)),
			(*C.uchar)(unsafe.Pointer(cInSign)),
			C.int(len(inSign)),
			(*C.uchar)(unsafe.Pointer(&buf[0])),
			outLen,
		)
	})
	if err := m.wrapErrorLocked(rc); err != nil {
		return "", err
	}

	if flag&FlagOutDER != 0 {
		return string(out), nil
	}
	return cTextFromBytes(out), nil
}
