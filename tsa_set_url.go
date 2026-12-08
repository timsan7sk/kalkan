package kalkan

/*
#include <stdlib.h>
#include "bridge.h"
*/
import "C"
import (
	"fmt"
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
	u, err := url.Parse(tsaURL)
	if err != nil {
		return err
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("invalid TSA URL %q: must have http/https scheme and non-empty host", tsaURL)
	}

	cURL := C.CString(tsaURL)
	defer C.free(unsafe.Pointer(cURL))

	C.kc_tsa_set_url(cURL)
	return nil
}
