package kalkan

/*
#include <stdlib.h>
#include "bridge.h"
*/
import "C"
import (
	"time"
	"unsafe"
)

// GetTimeFromSign extracts the timestamp from a signed CMS structure.
func (m *Module) GetTimeFromSign(cms string, sigID int, flag Flag) (time.Time, error) {
	globalMu.Lock()
	defer globalMu.Unlock()

	cCMS := C.CString(cms)
	defer C.free(unsafe.Pointer(cCMS))

	var outDateTime C.time_t
	rc := C.kc_get_time_from_sig(
		cCMS,
		C.int(len(cms)),
		C.int(flag),
		C.int(sigID),
		&outDateTime,
	)
	if err := m.wrapErrorLocked(rc); err != nil {
		return time.Time{}, err
	}

	return time.Unix(int64(outDateTime), 0).UTC(), nil
}
