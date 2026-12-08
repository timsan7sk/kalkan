package tests

import (
	"strings"
	"testing"
	"time"

	"pki.gov.kz/go/kalkan"
	"pki.gov.kz/go/kalkan/jwt"
)

func TestNewToken(t *testing.T) {
	requireIntegration(t)

	now := time.Now().UTC()
	claims := jwt.Claims{
		IssuedAt:  now.Add(-2 * time.Minute).Unix(),
		ExpiresAt: now.Add(15 * time.Minute).Unix(),
		BIN:       "161140016747",
		MCheck:    jwt.OTP,
	}

	token := jwt.New(claims, mod, true)
	rawToken, err := token.SignedString()
	if err != nil {
		t.Fatalf("SignedString failed: %v", err)
	}
	if strings.ContainsAny(rawToken, "+/=\r\n ") {
		t.Fatalf("URL-safe token contains forbidden characters: %q", rawToken)
	}

	parsed, err := jwt.Parse(rawToken, true)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if err := parsed.Verify(mod, now, kalkan.FlagSignDraft|kalkan.FlagInBase64); err != nil {
		t.Fatalf("Verify failed: %v", err)
	}
	if !parsed.Valid {
		t.Fatal("expected parsed.Valid to be true after Verify")
	}
}
