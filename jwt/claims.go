package jwt

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"time"
)

// ClaimStrings supports RFC 7519 Section 4.1.3 where the "aud" claim
// may be encoded as either a single JSON string or an array of strings.
type ClaimStrings []string

// UnmarshalJSON decodes either a JSON string, an array of strings, or null.
func (s *ClaimStrings) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*s = nil
		return nil
	}
	if trimmed[0] == '"' {
		var single string
		if err := json.Unmarshal(trimmed, &single); err != nil {
			return err
		}
		*s = ClaimStrings{single}
		return nil
	}

	var multi []string
	if err := json.Unmarshal(trimmed, &multi); err != nil {
		return err
	}
	*s = ClaimStrings(multi)
	return nil
}

// MarshalJSON encodes non-empty ClaimStrings as a JSON array of strings.
func (s ClaimStrings) MarshalJSON() ([]byte, error) {
	if len(s) == 0 {
		return []byte("null"), nil
	}
	return json.Marshal([]string(s))
}

// Claims represents the structured JWT Claims Set (RFC 7519 Section 4.1)
// extended with Kazakhstan personal data access fields (cbin, mcheck).
type Claims struct {
	Issuer    string       `json:"iss,omitempty"`    // RFC 7519 §4.1.1
	Subject   string       `json:"sub,omitempty"`    // RFC 7519 §4.1.2
	Audience  ClaimStrings `json:"aud,omitempty"`    // RFC 7519 §4.1.3
	ExpiresAt int64        `json:"exp,omitempty"`    // RFC 7519 §4.1.4
	NotBefore int64        `json:"nbf,omitempty"`    // RFC 7519 §4.1.5
	IssuedAt  int64        `json:"iat,omitempty"`    // RFC 7519 §4.1.6
	ID        string       `json:"jti,omitempty"`    // RFC 7519 §4.1.7
	BIN       string       `json:"cbin,omitempty"`   // BIN of the requesting organization.
	MCheck    MCheck       `json:"mcheck,omitempty"` // Confirmation method for personal data access.
}

// IsEmpty reports whether all claim fields are empty/zero.
func (c Claims) IsEmpty() bool {
	return c.Issuer == "" &&
		c.Subject == "" &&
		len(c.Audience) == 0 &&
		c.ExpiresAt == 0 &&
		c.NotBefore == 0 &&
		c.IssuedAt == 0 &&
		c.ID == "" &&
		c.BIN == "" &&
		c.MCheck == ""
}

// ValidateOption configures claims validation rules.
type ValidateOption func(*validateConfig)

type validateConfig struct {
	expectedIssuer   string
	expectedAudience string
	requireID        bool
	leeway           time.Duration
}

// WithExpectedIssuer enforces an exact match on the "iss" claim.
func WithExpectedIssuer(iss string) ValidateOption {
	return func(cfg *validateConfig) { cfg.expectedIssuer = iss }
}

// WithExpectedAudience requires the given value to be present in the "aud" claim.
func WithExpectedAudience(aud string) ValidateOption {
	return func(cfg *validateConfig) { cfg.expectedAudience = aud }
}

// WithRequireID requires a non-empty "jti" claim.
func WithRequireID() ValidateOption {
	return func(cfg *validateConfig) { cfg.requireID = true }
}

// WithLeeway sets clock skew tolerance for exp, nbf, and iat checks.
func WithLeeway(d time.Duration) ValidateOption {
	return func(cfg *validateConfig) {
		if d > 0 {
			cfg.leeway = d
		}
	}
}

// Validate checks temporal claims (exp, nbf, iat), optional iss/aud/jti constraints,
// and Kazakhstan-specific cbin/mcheck fields against now.
func (c Claims) Validate(now time.Time, opts ...ValidateOption) error {
	if c.IsEmpty() {
		return fmt.Errorf("%w: %w", ErrTokenInvalidClaims, ErrEmptyClaims)
	}

	var cfg validateConfig
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	nowSec := now.Unix()
	leewaySec := int64(cfg.leeway / time.Second)

	if c.ExpiresAt != 0 && nowSec-leewaySec >= c.ExpiresAt {
		return ErrTokenExpired
	}
	if c.NotBefore != 0 && nowSec+leewaySec < c.NotBefore {
		return ErrTokenNotValidYet
	}
	if c.IssuedAt != 0 && nowSec+leewaySec < c.IssuedAt {
		return ErrTokenUsedBeforeIssued
	}
	if cfg.expectedIssuer != "" && c.Issuer != cfg.expectedIssuer {
		return ErrTokenInvalidIssuer
	}
	if cfg.expectedAudience != "" && !slices.Contains(c.Audience, cfg.expectedAudience) {
		return ErrTokenInvalidAudience
	}
	if cfg.requireID && c.ID == "" {
		return ErrTokenInvalidID
	}
	if c.MCheck != "" && !c.MCheck.IsValid() {
		return fmt.Errorf("%w: %w", ErrTokenInvalidClaims, ErrInvalidMCheck)
	}
	if c.BIN != "" && !isValidBIN(c.BIN) {
		return fmt.Errorf("%w: %w", ErrTokenInvalidClaims, ErrInvalidBIN)
	}

	return nil
}

func isValidBIN(bin string) bool {
	if len(bin) != 12 {
		return false
	}
	for i := 0; i < len(bin); i++ {
		if bin[i] < '0' || bin[i] > '9' {
			return false
		}
	}
	return true
}
