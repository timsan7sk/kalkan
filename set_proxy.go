package kalkan

/*
#include <stdlib.h>
#include "bridge.h"
*/
import "C"
import (
	"errors"
	"net/url"
	"unsafe"
)

// SetProxy configures or disables proxy settings for OCSP/TSP network calls.
func (m *Module) SetProxy(flag Flag, proxyURL *url.URL) error {
	globalMu.Lock()
	defer globalMu.Unlock()

	var host, port, user, pass string
	if proxyURL == nil {
		if flag&FlagProxyOff == 0 {
			return errors.New("proxy URL must not be nil unless FlagProxyOff is set")
		}
	} else {
		host = proxyURL.Hostname()
		port = proxyURL.Port()
		if proxyURL.User != nil {
			user = proxyURL.User.Username()
			pass, _ = proxyURL.User.Password()
		}
	}

	cAddr := C.CString(host)
	defer C.free(unsafe.Pointer(cAddr))

	cPort := C.CString(port)
	defer C.free(unsafe.Pointer(cPort))

	cUser := C.CString(user)
	defer C.free(unsafe.Pointer(cUser))

	cPass := C.CString(pass)
	defer func() {
		C.kc_secure_zero(unsafe.Pointer(cPass), C.size_t(len(pass)))
		C.free(unsafe.Pointer(cPass))
	}()

	rc := C.kc_set_proxy(C.int(flag), cAddr, cPort, cUser, cPass)
	return m.wrapErrorLocked(rc)
}
