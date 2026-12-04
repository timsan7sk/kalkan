package kalkan

/*
#include "bridge.h"
*/
import "C"
import "unsafe"

// GetLastErrorString returns the last error code and diagnostic text.
func (m *Module) GetLastErrorString() (ErrorCode, string) {
	globalMu.Lock()
	defer globalMu.Unlock()

	return m.getLastErrorStringLocked()
}

func (m *Module) getLastErrorStringLocked() (ErrorCode, string) {
	buf := make([]byte, 65534)
	errLen := C.int(len(buf))

	rc := C.kc_get_last_error_string(
		(*C.char)(unsafe.Pointer(&buf[0])),
		&errLen,
	)

	n := clampLen(int(errLen), len(buf))
	return ErrorCode(rc), cTextFromBytes(buf[:n])
}
