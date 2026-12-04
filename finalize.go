package kalkan

/*
#include "bridge.h"
*/
import "C"

// Finalize frees resources of the KalkanCrypt crypto provider.
func (m *Module) Finalize() {
	globalMu.Lock()
	defer globalMu.Unlock()

	if !initialized {
		return
	}
	C.kc_finalize()
	initialized = false
}
