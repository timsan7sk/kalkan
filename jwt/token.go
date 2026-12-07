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
	// Note: FlagNoCheckCertTime is intentionally omitted so expired signing
	// certificates are not silently accepted.
	DefaultSignFlags kalkan.Flag = kalkan.FlagSignDraft | kalkan.FlagOutBase64

	// DefaultVerifyFlags verifies detached draft Base64 signatures.
	DefaultVerifyFlags kalkan.Flag = kalkan.FlagSignDraft | kalkan.FlagInBase64
)

// Signer abstracts the signing operation of *kalkan.Module for testability.
type Signer interface {
	SignData(inSign, inData, alias string, flag kalkan.Flag) (string, error)
}

// Verifier abstracts the verification operation of *kalkan.Module for testability.
type Verifier interface {
	VerifyData(inSign, inData, alias string, flags kalkan.Flag) (*kalkan.VerifiedData, error)
}

// Token represents a JWT used for signing or verification.
type Token struct {
	Header    Header      // First segment (JOSE header).
	Claims    Claims      // Second segment (JWT claims set).
	Module    Signer      // KalkanCrypt signer (e.g. *kalkan.Module).
	Alias     string      // Optional keystore alias (empty uses default key).
	Flags     kalkan.Flag // Optional signing flags (0 uses DefaultSignFlags).
	Signature string      // Third segment (Base64URL without padding).
	Valid     bool        // True after a successful Verify call.

	signedInput string // Signing input recorded during Sign().
	rawInput    string // Exact wire signing input recorded during Parse().
}

// New creates a new Token with default JWT/GOST15 header, claims, and signer.
func New(claims Claims, mod Signer) *Token {
	return &Token{
		Header: Header{
			"typ": TypeJWT,
			"alg": AlgGOST15,
		},
		Claims: claims,
		Module: mod,
		Flags:  DefaultSignFlags,
	}
}

// Parse decodes a compact JWS/JWT string without verifying its cryptographic signature.
// Call Verify on the returned Token before trusting its claims.
func Parse(tokenString string) (*Token, error) {
	parts := strings.Split(tokenString, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return nil, ErrTokenMalformed
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("%w: decode header: %w", ErrTokenMalformed, err)
	}
	var header Header
	if err := json.Unmarshal(headerBytes, &header); err != nil || header.IsEmpty() {
		return nil, fmt.Errorf("%w: invalid header JSON", ErrTokenMalformed)
	}

	claimsBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("%w: decode claims: %w", ErrTokenMalformed, err)
	}
	var claims Claims
	if err := json.Unmarshal(claimsBytes, &claims); err != nil {
		return nil, fmt.Errorf("%w: invalid claims JSON: %w", ErrTokenMalformed, err)
	}

	if _, err := base64.RawURLEncoding.DecodeString(parts[2]); err != nil {
		return nil, fmt.Errorf("%w: decode signature: %w", ErrTokenMalformed, err)
	}

	return &Token{
		Header:    header,
		Claims:    claims,
		Signature: parts[2],
		rawInput:  parts[0] + "." + parts[1],
	}, nil
}

func (t *Token) stringForSign() (string, error) {
	if t == nil {
		return "", ErrTokenMalformed
	}
	if t.Header.IsEmpty() {
		return "", ErrEmptyHeader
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
	return base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(c), nil
}

// Sign computes the cryptographic signature over Base64URL(header).Base64URL(claims)
// and stores it in t.Signature.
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

	sigBytes, err := decodeBase64(sigBase64)
	if err != nil {
		return fmt.Errorf("%w: decode kalkan signature: %w", ErrTokenMalformed, err)
	}
	if len(sigBytes) == 0 {
		return ErrEmptySignature
	}

	t.Signature = base64.RawURLEncoding.EncodeToString(sigBytes)
	t.signedInput = data
	t.rawInput = ""
	t.Valid = false
	return nil
}

// SignedString signs the token and returns the compact serialized JWT string.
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

// Verify checks the cryptographic signature using v and validates Claims against now.
// When the token was created by Parse, verification runs over the exact raw wire bytes.
func (t *Token) Verify(v Verifier, now time.Time, verifyFlags kalkan.Flag, opts ...ValidateOption) error {
	if t == nil {
		return ErrTokenMalformed
	}
	t.Valid = false

	if v == nil {
		return ErrTokenUnverifiable
	}
	if t.Signature == "" {
		return ErrEmptySignature
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(t.Signature)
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

func decodeBase64(s string) ([]byte, error) {
	clean := strings.TrimSpace(s)
	if b, err := base64.StdEncoding.DecodeString(clean); err == nil {
		return b, nil
	}
	return base64.RawStdEncoding.DecodeString(clean)
}
