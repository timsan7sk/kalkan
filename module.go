package kalkan

import (
	"sync"
	"unsafe"
)

// globalMu serializes all calls into libkalkancryptwr because the underlying
// shared library stores process-global state (loaded keystore, trusted certs,
// TSA/proxy config, LastError buffer, and OpenSSL/XMLSec contexts).
var (
	globalMu    sync.Mutex
	initialized bool
)

// Module provides synchronized access to the loaded KalkanCrypt shared library.
type Module struct {
	h unsafe.Pointer // handle to the shared library (.so).
	o Options        // module options.
}
