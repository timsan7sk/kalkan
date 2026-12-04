package kalkan

/*
#include <stdlib.h>
#include "bridge.h"
*/
import "C"
import "unsafe"

// LoadKeyStore loads keys and certificates from a storage container.
func (m *Module) LoadKeyStore(path, pwd, alias string, storeType StoreType) error {
	globalMu.Lock()
	defer globalMu.Unlock()

	cPwd := C.CString(pwd)
	defer func() {
		C.kc_secure_zero(unsafe.Pointer(cPwd), C.size_t(len(pwd)))
		C.free(unsafe.Pointer(cPwd))
	}()

	cPath := C.CString(path)
	defer C.free(unsafe.Pointer(cPath))

	cAlias := C.CString(alias)
	defer C.free(unsafe.Pointer(cAlias))

	rc := C.kc_load_key_store(
		C.int(storeType),
		cPwd,
		C.int(len(pwd)),
		cPath,
		C.int(len(path)),
		cAlias,
	)

	return m.wrapErrorLocked(rc)
}
