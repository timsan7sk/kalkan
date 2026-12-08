package tests

import (
	"errors"
	"strings"
	"testing"
	"time"

	"pki.gov.kz/go/kalkan"
	"pki.gov.kz/go/kalkan/jwt"
)

func TestNewTokenIntegration(t *testing.T) {
	requireIntegration(t)

	now := time.Now().UTC()
	claims := jwt.Claims{
		Issuer:    "kalkan-integration-test",
		Audience:  jwt.ClaimStrings{"egov-service"},
		IssuedAt:  now.Add(-2 * time.Minute).Unix(),
		ExpiresAt: now.Add(15 * time.Minute).Unix(),
		ID:        "jti-integration-001",
		BIN:       "161140016747",
		MCheck:    jwt.OTP,
	}

	for _, urlSafe := range []bool{true, false} {
		name := "std_base64"
		if urlSafe {
			name = "url_safe"
		}
		t.Run(name, func(t *testing.T) {
			token := jwt.New(claims, mod, urlSafe)
			rawToken, err := token.SignedString()
			if err != nil {
				t.Fatalf("SignedString failed: %v", err)
			}
			if urlSafe && strings.ContainsAny(rawToken, "+/=\r\n ") {
				t.Fatalf("URL-safe token contains forbidden characters: %q", rawToken)
			}

			parsed, err := jwt.Parse(rawToken, urlSafe)
			if err != nil {
				t.Fatalf("Parse failed: %v", err)
			}

			alg, err := parsed.Header.Alg()
			if err != nil || alg != jwt.AlgGOST15 {
				t.Fatalf("Header.Alg() = (%q, %v), want (%q, nil)", alg, err, jwt.AlgGOST15)
			}
			typ, err := parsed.Header.Typ()
			if err != nil || typ != jwt.TypeJWT {
				t.Fatalf("Header.Typ() = (%q, %v), want (%q, nil)", typ, err, jwt.TypeJWT)
			}
			if parsed.Claims.BIN != claims.BIN || parsed.Claims.MCheck != claims.MCheck || parsed.Claims.ID != claims.ID {
				t.Fatalf("parsed claims mismatch: got %+v, want %+v", parsed.Claims, claims)
			}

			err = parsed.Verify(
				mod,
				now,
				kalkan.FlagSignDraft|kalkan.FlagInBase64,
				jwt.WithExpectedIssuer("kalkan-integration-test"),
				jwt.WithExpectedAudience("egov-service"),
				jwt.WithRequireID(),
			)
			if err != nil {
				t.Fatalf("Verify failed: %v", err)
			}
			if !parsed.Valid {
				t.Fatal("expected parsed.Valid == true")
			}

			// Tamper last signature character and verify rejection.
			tampered := tamperLastChar(rawToken, urlSafe)
			badParsed, err := jwt.Parse(tampered, urlSafe)
			if err == nil {
				err = badParsed.Verify(mod, now, kalkan.FlagSignDraft|kalkan.FlagInBase64)
				if !errors.Is(err, jwt.ErrTokenSignatureInvalid) {
					t.Fatalf("expected ErrTokenSignatureInvalid for tampered token, got %v", err)
				}
			}
		})
	}
}

func tamperLastChar(token string, urlSafe bool) string {
	b := []byte(token)
	last := len(b) - 1
	for last > 0 && b[last] == '=' {
		last--
	}
	if b[last] == 'A' {
		b[last] = 'B'
	} else {
		b[last] = 'A'
	}
	_ = urlSafe
	return string(b)
}
