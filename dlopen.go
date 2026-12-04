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

// dlOpen loads the KalkanCrypt shared library with eager symbol resolution.
func dlOpen(libName string) (unsafe.Pointer, error) {
	cLibName := C.CString(libName)
	defer C.free(unsafe.Pointer(cLibName))

	C.dlerror()
	if p := C.dlopen(cLibName, C.RTLD_NOW|C.RTLD_LOCAL); p != nil {
		return p, nil
	}

	if errStr := C.dlerror(); errStr != nil {
		return nil, fmt.Errorf("dlOpen: %s", C.GoString(errStr))
	}
	return nil, fmt.Errorf("dlOpen: failed to load %q", libName)
}
