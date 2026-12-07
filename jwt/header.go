package jwt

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

// Alg returns the "alg" header parameter if present as a string.
func (h Header) Alg() string {
	if h == nil {
		return ""
	}
	v, ok := h["alg"].(string)
	if !ok {
		return ""
	}
	return v
}

// Typ returns the "typ" header parameter if present as a string.
func (h Header) Typ() string {
	if h == nil {
		return ""
	}
	v, ok := h["typ"].(string)
	if !ok {
		return ""
	}
	return v
}
