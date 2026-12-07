package jwt

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"pki.gov.kz/go/kalkan"
)

const (
	// DefaultSignFlags signs raw draft payloads and returns Base64 output.
	DefaultSignFlags kalkan.Flag = kalkan.FlagSignDraft | kalkan.FlagOutBase64

	// DefaultVerifyFlags verifies detached draft Base64 signatures.
	DefaultVerifyFlags kalkan.Flag = kalkan.FlagSignDraft | kalkan.FlagInBase64
)

// Signer abstracts *kalkan.Module signing for testability.
type Signer interface {
	SignData(inSign, inData, alias string, flag kalkan.Flag) (string, error)
}

// Verifier abstracts *kalkan.Module verification for testability.
type Verifier interface {
	VerifyData(inSign, inData, alias string, flags kalkan.Flag) (*kalkan.VerifiedData, error)
}

// Token represents a JWT used for signing or verification.
type Token struct {
	Header    Header      // First segment (JOSE header).
	Claims    Claims      // Second segment (JWT claims set).
	Module    Signer      // KalkanCrypt signer (e.g. *kalkan.Module).
	Alias     string      // Optional keystore alias.
	Flags     kalkan.Flag // Optional signing flags (0 uses DefaultSignFlags).
	URLSafe   bool        // True uses Base64URL without padding (RFC 7515); false uses standard Base64.
	Signature string      // Third segment encoded according to URLSafe.
	Valid     bool        // True after a successful Verify call.

	signedInput string // Signing input recorded during Sign().
	rawInput    string // Exact wire signing input recorded during Parse().
}

// New creates a Token with default JWT/GOST15 header and explicit encoding mode.
// Pass urlSafe=true for standard RFC 7515/7519 URL-safe tokens (recommended).
func New(claims Claims, mod Signer, urlSafe bool) *Token {
	return &Token{
		Header: Header{
			HeaderParamTyp: TypeJWT,
			HeaderParamAlg: AlgGOST15,
		},
		Claims:  claims,
		Module:  mod,
		Flags:   DefaultSignFlags,
		URLSafe: urlSafe,
	}
}

// Parse decodes a compact JWT string using the specified encoding mode without
// verifying its cryptographic signature. Call Verify before trusting claims.
func Parse(tokenString string, urlSafe bool) (*Token, error) {
	parts := strings.Split(tokenString, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return nil, ErrTokenMalformed
	}

	enc := encodingFor(urlSafe)
	for i, part := range parts {
		if !isValidSegment(part, urlSafe) {
			return nil, fmt.Errorf("%w: segment %d contains invalid characters for urlSafe=%t", ErrTokenMalformed, i, urlSafe)
		}
	}

	headerBytes, err := enc.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("%w: decode header: %w", ErrTokenMalformed, err)
	}
	var header Header
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return nil, fmt.Errorf("%w: invalid header JSON: %w", ErrTokenMalformed, err)
	}
	if err := header.Validate(); err != nil {
		return nil, err
	}

	claimsBytes, err := enc.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("%w: decode claims: %w", ErrTokenMalformed, err)
	}
	var claims Claims
	if err := json.Unmarshal(claimsBytes, &claims); err != nil {
		return nil, fmt.Errorf("%w: invalid claims JSON: %w", ErrTokenMalformed, err)
	}

	if _, err := enc.DecodeString(parts[2]); err != nil {
		return nil, fmt.Errorf("%w: decode signature: %w", ErrTokenMalformed, err)
	}

	return &Token{
		Header:    header,
		Claims:    claims,
		URLSafe:   urlSafe,
		Signature: parts[2],
		rawInput:  parts[0] + "." + parts[1],
	}, nil
}

func (t *Token) stringForSign() (string, error) {
	if t == nil {
		return "", ErrTokenMalformed
	}
	if err := t.Header.Validate(); err != nil {
		return "", err
	}
	if t.Claims.IsEmpty() {
		return "", ErrEmptyClaims
	}

	h, err := json.Marshal(t.Header)
	if err != nil {
		return "", err
	}
	c, err := json.Marshal(t.Claims)
	if err != nil {
		return "", err
	}

	enc := encodingFor(t.URLSafe)
	return enc.EncodeToString(h) + "." + enc.EncodeToString(c), nil
}

// Sign computes the signature over encoded(header).encoded(claims) and stores
// the encoded signature in t.Signature according to t.URLSafe.
func (t *Token) Sign() error {
	if t == nil {
		return ErrTokenMalformed
	}
	if t.Module == nil {
		return ErrNilModule
	}

	data, err := t.stringForSign()
	if err != nil {
		return err
	}

	signFlags := t.Flags
	if signFlags == 0 {
		signFlags = DefaultSignFlags
	}

	sigBase64, err := t.Module.SignData("", data, t.Alias, signFlags)
	if err != nil {
		return err
	}

	sigBytes, err := decodeKalkanBase64(sigBase64)
	if err != nil {
		return fmt.Errorf("%w: decode kalkan signature: %w", ErrTokenMalformed, err)
	}
	if len(sigBytes) == 0 {
		return ErrEmptySignature
	}

	t.Signature = encodingFor(t.URLSafe).EncodeToString(sigBytes)
	t.signedInput = data
	t.rawInput = ""
	t.Valid = false
	return nil
}

// SignedString signs the token and returns the serialized JWT string.
func (t *Token) SignedString() (string, error) {
	if err := t.Sign(); err != nil {
		return "", err
	}
	return t.GetToken()
}

// GetToken returns the compact serialized JWT (header.claims.signature).
func (t *Token) GetToken() (string, error) {
	if t == nil {
		return "", ErrTokenMalformed
	}
	if t.Signature == "" {
		return "", ErrEmptySignature
	}
	if !isValidSegment(t.Signature, t.URLSafe) {
		return "", fmt.Errorf("%w: signature violates urlSafe=%t encoding", ErrTokenMalformed, t.URLSafe)
	}
	if t.rawInput != "" {
		return t.rawInput + "." + t.Signature, nil
	}

	hc, err := t.stringForSign()
	if err != nil {
		return "", err
	}
	if t.signedInput != "" && hc != t.signedInput {
		return "", ErrTokenModified
	}
	return hc + "." + t.Signature, nil
}

// Verify validates the JOSE header, checks the cryptographic signature via v,
// and validates Claims against now.
func (t *Token) Verify(v Verifier, now time.Time, verifyFlags kalkan.Flag, opts ...ValidateOption) error {
	if t == nil {
		return ErrTokenMalformed
	}
	t.Valid = false

	if v == nil {
		return ErrTokenUnverifiable
	}
	if err := t.Header.Validate(); err != nil {
		return err
	}
	if t.Signature == "" {
		return ErrEmptySignature
	}
	if !isValidSegment(t.Signature, t.URLSafe) {
		return fmt.Errorf("%w: signature violates urlSafe=%t encoding", ErrTokenMalformed, t.URLSafe)
	}

	sigBytes, err := encodingFor(t.URLSafe).DecodeString(t.Signature)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrTokenMalformed, err)
	}

	signingInput := t.rawInput
	if signingInput == "" {
		if t.signedInput != "" {
			signingInput = t.signedInput
		} else {
			signingInput, err = t.stringForSign()
			if err != nil {
				return err
			}
		}
	}

	if verifyFlags == 0 {
		verifyFlags = DefaultVerifyFlags
	}

	sigStd := base64.StdEncoding.EncodeToString(sigBytes)
	if _, err := v.VerifyData(sigStd, signingInput, t.Alias, verifyFlags); err != nil {
		return fmt.Errorf("%w: %w", ErrTokenSignatureInvalid, err)
	}

	if err := t.Claims.Validate(now, opts...); err != nil {
		return err
	}

	t.Valid = true
	return nil
}

func encodingFor(urlSafe bool) *base64.Encoding {
	if urlSafe {
		return base64.RawURLEncoding
	}
	return base64.StdEncoding
}

// isValidSegment enforces strict RFC 4648 alphabets and rejects CR/LF/whitespace,
// which Go's encoding/base64 DecodeString otherwise ignores.
func isValidSegment(s string, urlSafe bool) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlphaNum := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if isAlphaNum {
			continue
		}
		if urlSafe {
			if c == '-' || c == '_' {
				continue
			}
			return false
		}
		if c == '+' || c == '/' || c == '=' {
			continue
		}
		return false
	}
	return true
}

func decodeKalkanBase64(s string) ([]byte, error) {
	clean := strings.TrimSpace(s)
	if b, err := base64.StdEncoding.DecodeString(clean); err == nil {
		return b, nil
	}
	return base64.RawStdEncoding.DecodeString(clean)
}
