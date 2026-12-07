package kalkan

/*
#include <stdlib.h>
#include "bridge.h"
*/
import "C"
import "unsafe"

// X509ExportCertificateFromStore exports a certificate from the loaded keystore.
func (m *Module) X509ExportCertificateFromStore(alias string) (string, error) {
	return m.X509ExportCertificateFromStoreWithFlags(alias, 0)
}

// X509ExportCertificateFromStoreWithFlags exports a certificate with explicit flags.
func (m *Module) X509ExportCertificateFromStoreWithFlags(alias string, flags Flag) (string, error) {
	globalMu.Lock()
	defer globalMu.Unlock()

	cAlias := C.CString(alias)
	defer C.free(unsafe.Pointer(cAlias))

	out, rc := callWithGrowingBuffer(32768, func(buf []byte, outLen *C.int) C.ulong {
		return C.kc_x509_export_cert_from_store(
			cAlias,
			C.int(flags),
			(*C.char)(unsafe.Pointer(&buf[0])),
			outLen,
		)
	})
	if err := m.wrapErrorLocked(rc); err != nil {
		return "", err
	}

	if flags&FlagOutDER != 0 {
		return string(out), nil
	}
	return cTextFromBytes(out), nil
}
