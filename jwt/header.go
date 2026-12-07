package jwt

import "fmt"

// Standard JOSE header parameter names (RFC 7515 Section 4.1).
const (
	HeaderParamTyp = "typ"
	HeaderParamAlg = "alg"
	HeaderParamKid = "kid"
)

// Supported header values for KalkanCrypt JWT tokens.
const (
	TypeJWT   = "JWT"
	AlgGOST15 = "GOST15"
	AlgGOST95 = "GOST95"
)

// Header represents the first (JOSE header) segment of a JWT.
type Header map[string]any

// IsEmpty reports whether the header is nil or contains no entries.
func (h Header) IsEmpty() bool {
	return len(h) == 0
}

// GetString returns a string header parameter, distinguishing between a missing
// key (ErrHeaderParamMissing) and a non-string value (ErrHeaderParamInvalidType).
func (h Header) GetString(key string) (string, error) {
	if h == nil {
		return "", fmt.Errorf("%w: %s", ErrHeaderParamMissing, key)
	}
	raw, exists := h[key]
	if !exists {
		return "", fmt.Errorf("%w: %s", ErrHeaderParamMissing, key)
	}
	val, ok := raw.(string)
	if !ok {
		return "", fmt.Errorf("%w: %s must be string, got %T", ErrHeaderParamInvalidType, key, raw)
	}
	return val, nil
}

// Alg returns the "alg" header parameter with strict type checking.
func (h Header) Alg() (string, error) {
	return h.GetString(HeaderParamAlg)
}

// Typ returns the "typ" header parameter with strict type checking.
func (h Header) Typ() (string, error) {
	return h.GetString(HeaderParamTyp)
}

// Validate checks that mandatory JOSE header parameters exist and have valid types.
func (h Header) Validate() error {
	if h.IsEmpty() {
		return ErrEmptyHeader
	}

	alg, err := h.Alg()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrTokenMalformed, err)
	}
	if alg == "" {
		return fmt.Errorf("%w: %s must not be empty", ErrTokenMalformed, HeaderParamAlg)
	}

	if _, hasTyp := h[HeaderParamTyp]; hasTyp {
		typ, err := h.Typ()
		if err != nil {
			return fmt.Errorf("%w: %w", ErrTokenMalformed, err)
		}
		if typ == "" {
			return fmt.Errorf("%w: %s must not be empty", ErrTokenMalformed, HeaderParamTyp)
		}
	}

	return nil
}
