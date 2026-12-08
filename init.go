package kalkan

/*
#include "bridge.h"
*/
import "C"
import (
	"fmt"
	"os"
)

// Init resolves the KalkanCrypt function table, initializes the library,
// and applies configured TSP URL and CA certificates.
func (m *Module) Init() error {
	globalMu.Lock()
	defer globalMu.Unlock()

	if m.h == nil {
		return &kalkanError{
			errorCode:   ErrorCodeLibraryNotInit,
			errorString: "library handle is closed or nil",
		}
	}

	f, err := dlSym(m.h)
	if err != nil {
		return err
	}

	C.kc_set_function_list(f)
	rc := C.kc_init()
	if err := m.wrapErrorLocked(rc); err != nil {
		C.kc_reset_function_list()
		return err
	}
	initialized = true

	if m.o.TSP != "" {
		if err := m.tsaSetURLLocked(m.o.TSP); err != nil {
			return fmt.Errorf("apply TSP option: %w", err)
		}
	}

	if m.o.LoadCerts && len(m.o.Certs) > 0 {
		for i, c := range m.o.Certs {
			if c.Cert == nil || len(c.Cert.Raw) == 0 {
				continue
			}
			if err := m.loadDERCertViaTempFileLocked(c.Cert.Raw, c.Type); err != nil {
				return fmt.Errorf("load configured cert %d: %w", i, err)
			}
		}
	}

	return nil
}

func (m *Module) loadDERCertViaTempFileLocked(rawDER []byte, certType CertType) error {
	tmpFile, err := os.CreateTemp("", "kalkan-ca-*.cer")
	if err != nil {
		return err
	}
	tmpPath := tmpFile.Name()
	defer os.Remove(tmpPath)

	if _, err := tmpFile.Write(rawDER); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}

	return m.x509LoadCertificateFromFileLocked(tmpPath, certType)
}
