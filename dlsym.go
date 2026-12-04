package kalkan

/*
#include <stdlib.h>
#include <dlfcn.h>
*/
import "C"
import (
	"errors"
	"fmt"
	"unsafe"
)

// dlSym resolves KC_GetFunctionList from the loaded shared library handle.
func dlSym(h unsafe.Pointer) (unsafe.Pointer, error) {
	if h == nil {
		return nil, errors.New("dlSym: library handle is nil")
	}

	cSym := C.CString("KC_GetFunctionList")
	defer C.free(unsafe.Pointer(cSym))

	C.dlerror()
	p := C.dlsym(h, cSym)
	if err := C.dlerror(); err != nil {
		return nil, fmt.Errorf("dlSym: %s", C.GoString(err))
	}
	if p == nil {
		return nil, errors.New("dlSym: symbol KC_GetFunctionList resolved to nil")
	}
	return p, nil
}
