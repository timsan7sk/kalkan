package kalkan

/*
#include <stdlib.h>
#include "bridge.h"
*/
import "C"
import (
	"bytes"
	"unsafe"
)

// VerifiedData holds the certificate, verification report, and extracted payload.
type VerifiedData struct {
	Cert []byte
	Info []byte
	Data []byte
}

// VerifyData verifies a signature and extracts signer certificate and payload (cert index 0).
func (m *Module) VerifyData(inSign, inData, alias string, flags Flag) (*VerifiedData, error) {
	return m.VerifyDataByCertID(inSign, inData, alias, flags, 1)
}

// VerifyDataByCertID verifies a signature for a specific signer index in multi-signed CMS.
func (m *Module) VerifyDataByCertID(inSign, inData, alias string, flags Flag, certID int) (*VerifiedData, error) {
	globalMu.Lock()
	defer globalMu.Unlock()

	cAlias := C.CString(alias)
	defer C.free(unsafe.Pointer(cAlias))

	cInData := C.CString(inData)
	defer C.free(unsafe.Pointer(cInData))

	cInSign := C.CString(inSign)
	defer C.free(unsafe.Pointer(cInSign))

	dataCap := max(32768, len(inSign)*2)
	infoCap := 65536
	certCap := 32768

	for attempt := 0; attempt < maxRetryCount; attempt++ {
		if dataCap > maxCGOAllocSize {
			dataCap = maxCGOAllocSize
		}
		if infoCap > maxCGOAllocSize {
			infoCap = maxCGOAllocSize
		}
		if certCap > maxCGOAllocSize {
			certCap = maxCGOAllocSize
		}

		outData := make([]byte, dataCap)
		outDataLen := C.int(dataCap)

		outVerifyInfo := make([]byte, infoCap)
		outVerifyInfoLen := C.int(infoCap)

		outCert := make([]byte, certCap)
		outCertLen := C.int(certCap)

		rc := C.kc_verify_data(
			cAlias,
			C.int(flags),
			cInData,
			C.int(len(inData)),
			(*C.uchar)(unsafe.Pointer(cInSign)),
			C.int(len(inSign)),
			(*C.char)(unsafe.Pointer(&outData[0])),
			&outDataLen,
			(*C.char)(unsafe.Pointer(&outVerifyInfo[0])),
			&outVerifyInfoLen,
			C.int(certID),
			(*C.char)(unsafe.Pointer(&outCert[0])),
			&outCertLen,
		)

		if ErrorCode(rc) == ErrorCodeBufferTooSmall {
			grew := false
			if next := int(outDataLen); next > dataCap {
				dataCap = next + 1024
				grew = true
			}
			if next := int(outVerifyInfoLen); next > infoCap {
				infoCap = next + 1024
				grew = true
			}
			if next := int(outCertLen); next > certCap {
				certCap = next + 1024
				grew = true
			}
			if !grew {
				dataCap *= 2
				infoCap *= 2
				certCap *= 2
			}
			if dataCap > maxCGOAllocSize && infoCap > maxCGOAllocSize && certCap > maxCGOAllocSize {
				return nil, m.wrapErrorLocked(rc)
			}
			continue
		}

		if err := m.wrapErrorLocked(rc); err != nil {
			return nil, err
		}

		actualDataLen := clampLen(int(outDataLen), len(outData))
		actualInfoLen := clampLen(int(outVerifyInfoLen), len(outVerifyInfo))
		actualCertLen := clampLen(int(outCertLen), len(outCert))

		var resData []byte
		if flags&FlagDetachedSign == 0 && actualDataLen > 0 {
			if flags&(FlagOutBase64|FlagOutPEM) != 0 {
				resData = bytes.Clone(cTextBytes(outData[:actualDataLen]))
			} else {
				resData = bytes.Clone(outData[:actualDataLen])
			}
		}

		var resCert []byte
		if actualCertLen > 0 {
			if flags&FlagOutDER != 0 {
				resCert = bytes.Clone(outCert[:actualCertLen])
			} else {
				resCert = bytes.Clone(cTextBytes(outCert[:actualCertLen]))
			}
		}

		return &VerifiedData{
			Cert: resCert,
			Info: bytes.Clone(cTextBytes(outVerifyInfo[:actualInfoLen])),
			Data: resData,
		}, nil
	}

	return nil, m.wrapErrorLocked(C.ulong(ErrorCodeBufferTooSmall))
}
