package jwt

// MCheck identifies how an organization obtained confirmation of access
// to personal data from a subject.
type MCheck string

const (
	BIO MCheck = "BIO" // Organizational biometrics system.
	DS  MCheck = "DS"  // Digital signature.
	DID MCheck = "DID" // Digital ID system.
	OTP MCheck = "OTP" // One-time password.
	PC  MCheck = "PC"  // Paper information carrier.
)

// IsValid reports whether m is a recognized MCheck value.
func (m MCheck) IsValid() bool {
	switch m {
	case BIO, DS, DID, OTP, PC:
		return true
	default:
		return false
	}
}
