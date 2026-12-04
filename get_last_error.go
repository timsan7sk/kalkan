package kalkan

/*
#include "bridge.h"
*/
import "C"

// GetLastError returns the last KalkanCrypt error code.
func (m *Module) GetLastError() ErrorCode {
	globalMu.Lock()
	defer globalMu.Unlock()

	return ErrorCode(C.kc_get_last_error())
}
