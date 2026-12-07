package kalkan

/*
#include <stdlib.h>
#include "bridge.h"
*/
import "C"
import (
	"bytes"
	"strings"
	"unsafe"
)

// X509ValidateCertificate validates a certificate via OCSP, CRL, or chain check.
func (m *Module) X509ValidateCertificate(inCert string, validateType ValidateType, validatePath string) (string, error) {
	info, _, err := m.X509ValidateCertificateEx(inCert, validateType, validatePath, 0, 0)
	return info, err
}

// X509ValidateCertificateEx validates a certificate with explicit checkTime and flags,
// optionally returning raw OCSP response bytes when FlagGetOCSPResponse is set.
func (m *Module) X509ValidateCertificateEx(
	inCert string,
	validateType ValidateType,
	validatePath string,
	checkTime int64,
	flags Flag,
) (string, []byte, error) {
	globalMu.Lock()
	defer globalMu.Unlock()

	cInCert := C.CString(inCert)
	defer C.free(unsafe.Pointer(cInCert))

	cValidPath := C.CString(validatePath)
	defer C.free(unsafe.Pointer(cValidPath))

	infoCap := 16384
	respCap := 16384

	for attempt := 0; attempt < maxRetryCount; attempt++ {
		if infoCap > maxCGOAllocSize {
			infoCap = maxCGOAllocSize
		}
		if respCap > maxCGOAllocSize {
			respCap = maxCGOAllocSize
		}

		outInfo := make([]byte, infoCap)
		outInfoLen := C.int(infoCap)

		outResp := make([]byte, respCap)
		outRespLen := C.int(respCap)

		rc := C.kc_x509_validate_cert(
			cInCert,
			C.int(len(inCert)),
			C.int(validateType),
			cValidPath,
			C.longlong(checkTime),
			(*C.char)(unsafe.Pointer(&outInfo[0])),
			&outInfoLen,
			C.int(flags),
			(*C.char)(unsafe.Pointer(&outResp[0])),
			&outRespLen,
		)

		if ErrorCode(rc) == ErrorCodeBufferTooSmall {
			grew := false
			if next := int(outInfoLen); next > infoCap {
				infoCap = next + 1024
				grew = true
			}
			if next := int(outRespLen); next > respCap {
				respCap = next + 1024
				grew = true
			}
			if !grew {
				infoCap *= 2
				respCap *= 2
			}
			if infoCap > maxCGOAllocSize && respCap > maxCGOAllocSize {
				return "", nil, m.wrapErrorLocked(rc)
			}
			continue
		}

		infoLen := clampLen(int(outInfoLen), len(outInfo))
		infoText := normalizeLineEndings(cTextFromBytes(outInfo[:infoLen]))

		var ocspResp []byte
		if flags&FlagGetOCSPResponse != 0 {
			respLen := clampLen(int(outRespLen), len(outResp))
			if respLen > 0 {
				ocspResp = bytes.Clone(outResp[:respLen])
			}
		}

		if err := m.wrapErrorLocked(rc); err != nil {
			return infoText, ocspResp, err
		}
		return infoText, ocspResp, nil
	}

	return "", nil, m.wrapErrorLocked(C.ulong(ErrorCodeBufferTooSmall))
}

func normalizeLineEndings(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	return strings.ReplaceAll(s, "\r", "\n")
}
