package kalkan

/*
#include "bridge.h"
*/
import "C"

// XMLFinalize frees memory allocated by XML parsing, signing, and verification modules.
func (m *Module) XMLFinalize() {
	globalMu.Lock()
	defer globalMu.Unlock()

	if !initialized {
		return
	}
	C.kc_xml_finalize()
}
