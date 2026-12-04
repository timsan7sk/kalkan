package kalkan

/*
#include <stdlib.h>
#include "bridge.h"
*/
import "C"
import "unsafe"

// GetCertFromCMS extracts a signer certificate from a CMS signature.
func (m *Module) GetCertFromCMS(cms string, signID int, flag Flag) (string, error) {
	globalMu.Lock()
	defer globalMu.Unlock()

	cCMS := C.CString(cms)
	defer C.free(unsafe.Pointer(cCMS))

	out, rc := callWithGrowingBuffer(32768, func(buf []byte, outLen *C.int) C.ulong {
		return C.kc_get_cert_from_cms(
			cCMS,
			C.int(len(cms)),
			C.int(signID),
			C.int(flag),
			(*C.char)(unsafe.Pointer(&buf[0])),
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
