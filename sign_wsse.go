package kalkan

/*
#include <stdlib.h>
#include "bridge.h"
*/
import "C"
import (
	"encoding/xml"
	"unsafe"
)

const (
	xmlnsSOAP = "http://schemas.xmlsoap.org/soap/envelope/"
	xmlnsWSU  = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd"
)

type soapEnvelope struct {
	XMLName xml.Name `xml:"soap:Envelope"`
	SOAP    string   `xml:"xmlns:soap,attr"`
	WSU     string   `xml:"xmlns:wsu,attr"`
	Body    soapBody `xml:"soap:Body"`
}

type soapBody struct {
	ID      string `xml:"wsu:Id,attr"`
	Content string `xml:",innerxml"`
}

// SignWSSE signs a SOAP message according to WS-Security (SmartBridge / ВШЭП).
func (m *Module) SignWSSE(alias, inData, signNodeID string, flags Flag) (string, error) {
	globalMu.Lock()
	defer globalMu.Unlock()

	cAlias := C.CString(alias)
	defer C.free(unsafe.Pointer(cAlias))

	cInData := C.CString(inData)
	defer C.free(unsafe.Pointer(cInData))

	cSignNodeID := C.CString(signNodeID)
	defer C.free(unsafe.Pointer(cSignNodeID))

	initialSize := 65536 + len(inData)
	out, rc := callWithGrowingBuffer(initialSize, func(buf []byte, outLen *C.int) C.ulong {
		return C.kc_sign_wsse(
			cAlias,
			C.ulong(flags),
			cInData,
			C.int(len(inData)),
			(*C.uchar)(unsafe.Pointer(&buf[0])),
			outLen,
			cSignNodeID,
		)
	})
	if err := m.wrapErrorLocked(rc); err != nil {
		return "", err
	}

	return cTextFromBytes(out), nil
}
