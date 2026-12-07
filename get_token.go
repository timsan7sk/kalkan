package kalkan

/*
#include "bridge.h"
*/
import "C"
import "unsafe"

// GetToken returns connected token identifiers for the given storage type.
func (m *Module) GetToken(store StoreType) (string, error) {
	globalMu.Lock()
	defer globalMu.Unlock()

	buf := make([]byte, 16384)
	var count C.ulong

	rc := C.kc_get_tokens(
		C.ulong(store),
		(*C.char)(unsafe.Pointer(&buf[0])),
		&count,
	)
	if err := m.wrapErrorLocked(rc); err != nil {
		return "", err
	}

	return cTextFromBytes(buf), nil
}
