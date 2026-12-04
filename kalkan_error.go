package kalkan

import "C"
import (
	"errors"
	"fmt"
)

type kalkanError struct {
	errorCode   ErrorCode
	errorString string
}

func (e kalkanError) Error() string {
	if e.errorString == "" {
		return fmt.Sprintf("[%s] %s", e.errorCode.Hex(), e.errorCode.String())
	}
	return fmt.Sprintf("[%s] %s: %s", e.errorCode.Hex(), e.errorCode.String(), e.errorString)
}

// GetErrorCode extracts the KalkanCrypt ErrorCode from an error chain.
func GetErrorCode(err error) (ErrorCode, bool) {
	var kalkanErr kalkanError
	if errors.As(err, &kalkanErr) {
		return kalkanErr.errorCode, true
	}

	var kalkanErrPtr *kalkanError
	if errors.As(err, &kalkanErrPtr) {
		return kalkanErrPtr.errorCode, true
	}

	return 0, false
}

// wrapErrorLocked builds a kalkanError while globalMu is already held.
func (m *Module) wrapErrorLocked(returnCode C.ulong) error {
	if returnCode == 0 {
		return nil
	}

	rc := ErrorCode(returnCode)
	ec, es := m.getLastErrorStringLocked()
	if ec == ErrorCodeOK {
		ec = rc
	}
	return kalkanError{
		errorCode:   ec,
		errorString: es,
	}
}
