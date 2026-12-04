package kalkan

import "C"
import (
	"bytes"
	"encoding/xml"
)

const (
	maxCGOAllocSize = 64 * 1024 * 1024 // 64 MiB safety ceiling
	maxRetryCount   = 8
)

func clampLen(actual, capacity int) int {
	if actual <= 0 {
		return 0
	}
	if actual > capacity {
		return capacity
	}
	return actual
}

// cTextBytes trims a C text buffer at the first NUL byte.
func cTextBytes(data []byte) []byte {
	if idx := bytes.IndexByte(data, 0); idx >= 0 {
		return data[:idx]
	}
	return data
}

// cTextFromBytes converts a NUL-terminated or length-bounded C text buffer to string.
func cTextFromBytes(data []byte) string {
	return string(cTextBytes(data))
}

// callWithGrowingBuffer executes a KalkanCrypt CGO function and automatically
// grows the zero-initialized Go output buffer on ErrorCodeBufferTooSmall.
func callWithGrowingBuffer(initialSize int, fn func(buf []byte, outLen *C.int) C.ulong) ([]byte, C.ulong) {
	size := initialSize
	if size <= 0 {
		size = 4096
	}
	if size > maxCGOAllocSize {
		size = maxCGOAllocSize
	}

	for attempt := 0; attempt < maxRetryCount; attempt++ {
		buf := make([]byte, size)
		outLen := C.int(size)

		rc := fn(buf, &outLen)
		if ErrorCode(rc) != ErrorCodeBufferTooSmall {
			if rc != 0 {
				return nil, rc
			}
			n := clampLen(int(outLen), len(buf))
			return buf[:n], 0
		}

		nextSize := int(outLen)
		if nextSize <= size {
			nextSize = size * 2
		} else {
			nextSize += 1024
		}
		if nextSize > maxCGOAllocSize {
			if size == maxCGOAllocSize {
				return nil, rc
			}
			nextSize = maxCGOAllocSize
		}
		size = nextSize
	}

	return nil, C.ulong(ErrorCodeBufferTooSmall)
}

// WrapSOAP wraps raw XML content inside a SOAP 1.1 Envelope with a wsu:Id attribute.
func WrapSOAP(inData, id string) (string, error) {
	e := soapEnvelope{
		SOAP: xmlnsSOAP,
		WSU:  xmlnsWSU,
		Body: soapBody{
			ID:      id,
			Content: inData,
		},
	}
	b, err := xml.Marshal(e)
	if err != nil {
		return "", err
	}
	return string(b), nil
}
