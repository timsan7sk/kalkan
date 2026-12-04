package kalkan

/*
#include <stdlib.h>
#include "bridge.h"
*/
import "C"
import "unsafe"

// HashAlg identifies a KalkanCrypt hashing algorithm.
type HashAlg string

const (
	HashAlgSHA256 HashAlg = "sha256"
	HashAlgGOST95 HashAlg = "Gost34311_95"
	HashAlgGOST15 HashAlg = "Gost34311_15"
)

// HashData computes the hash of inData using the specified algorithm and flags.
func (m *Module) HashData(alg HashAlg, flags Flag, inData string) (string, error) {
	globalMu.Lock()
	defer globalMu.Unlock()

	cAlg := C.CString(string(alg))
	defer C.free(unsafe.Pointer(cAlg))

	cInData := C.CString(inData)
	defer C.free(unsafe.Pointer(cInData))

	out, rc := callWithGrowingBuffer(2048, func(buf []byte, outLen *C.int) C.ulong {
		return C.kc_hash_data(
			cAlg,
			C.int(flags),
			cInData,
			C.int(len(inData)),
			(*C.uchar)(unsafe.Pointer(&buf[0])),
			outLen,
		)
	})
	if err := m.wrapErrorLocked(rc); err != nil {
		return "", err
	}

	if flags&(FlagOutBase64|FlagOutPEM) != 0 {
		return cTextFromBytes(out), nil
	}
	return string(out), nil
}
