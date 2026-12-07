package kalkan

/*
#include <stdlib.h>
#include "bridge.h"
*/
import "C"
import (
	"net/url"
	"unsafe"
)

// TSASetURL configures the Time Stamping Authority (TSA) endpoint URL.
func (m *Module) TSASetURL(tsaURL string) error {
	globalMu.Lock()
	defer globalMu.Unlock()

	return m.tsaSetURLLocked(tsaURL)
}

func (m *Module) tsaSetURLLocked(tsaURL string) error {
	if _, err := url.ParseRequestURI(tsaURL); err != nil {
		return err
	}

	cURL := C.CString(tsaURL)
	defer C.free(unsafe.Pointer(cURL))

	C.kc_tsa_set_url(cURL)
	return nil
}
