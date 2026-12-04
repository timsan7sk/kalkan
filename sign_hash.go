package kalkan

/*
#include <stdlib.h>
#include "bridge.h"
*/
import "C"
import "unsafe"

// SignHash signs a precomputed hash value.
func (m *Module) SignHash(alias, inHash string, flags Flag) (string, error) {
	globalMu.Lock()
	defer globalMu.Unlock()

	cAlias := C.CString(alias)
	defer C.free(unsafe.Pointer(cAlias))

	cInHash := C.CString(inHash)
	defer C.free(unsafe.Pointer(cInHash))

	initialSize := 65536 + 2*len(inHash)
	out, rc := callWithGrowingBuffer(initialSize, func(buf []byte, outLen *C.int) C.ulong {
		return C.kc_sign_hash(
			cAlias,
			C.int(flags),
			cInHash,
			C.int(len(inHash)),
			(*C.uchar)(unsafe.Pointer(&buf[0])),
			outLen,
		)
	})
	if err := m.wrapErrorLocked(rc); err != nil {
		return "", err
	}

	if flags&FlagOutDER != 0 {
		return string(out), nil
	}
	return cTextFromBytes(out), nil
}
