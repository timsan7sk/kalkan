package kalkan

/*
#cgo linux LDFLAGS: -ldl
#include <stdlib.h>
#include <dlfcn.h>
*/
import "C"
import (
	"fmt"
	"unsafe"
)

// dlOpen loads the KalkanCrypt shared library.
// RTLD_LAZY is required because vendor builds of libkalkancryptwr may reference
// optional OpenSSL symbols (such as SRP_Calc_A) absent from FreeBSD's libcrypto
// that are never invoked at runtime.
func dlOpen(libName string) (unsafe.Pointer, error) {
	cLibName := C.CString(libName)
	defer C.free(unsafe.Pointer(cLibName))

	C.dlerror()
	if p := C.dlopen(cLibName, C.RTLD_LAZY|C.RTLD_LOCAL); p != nil {
		return p, nil
	}

	if errStr := C.dlerror(); errStr != nil {
		return nil, fmt.Errorf("dlOpen: %s", C.GoString(errStr))
	}
	return nil, fmt.Errorf("dlOpen: failed to load %q", libName)
}
