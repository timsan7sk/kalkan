package kalkan

/*
#include <dlfcn.h>
#include "bridge.h"
*/
import "C"
import "fmt"

// Close finalizes KalkanCrypt if initialized, resets global function pointers,
// and unloads the shared library handle.
func (m *Module) Close() error {
	globalMu.Lock()
	defer globalMu.Unlock()

	if m.h == nil {
		return nil
	}

	if initialized {
		C.kc_xml_finalize()
		C.kc_finalize()
		initialized = false
	}
	C.kc_reset_function_list()

	C.dlerror()
	rc := C.dlclose(m.h)
	m.h = nil

	if rc != 0 {
		if errStr := C.dlerror(); errStr != nil {
			return fmt.Errorf("dlClose: %s", C.GoString(errStr))
		}
		return fmt.Errorf("dlClose: failed with code %d", int(rc))
	}
	return nil
}
