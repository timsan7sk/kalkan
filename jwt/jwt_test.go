package jwt

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"pki.gov.kz/go/kalkan"
)

type mockCrypto struct {
	signFn   func(inSign, inData, alias string, flag kalkan.Flag) (string, error)
	verifyFn func(inSign, inData, alias string, flags kalkan.Flag) (*kalkan.VerifiedData, error)
}

func (m mockCrypto) SignData(inSign, inData, alias string, flag kalkan.Flag) (string, error) {
	if m.signFn == nil {
		return "", errors.New("unexpected SignData call")
	}
	return m.signFn(inSign, inData, alias, flag)
}

func (m mockCrypto) VerifyData(inSign, inData, alias string, flags kalkan.Flag) (*kalkan.VerifiedData, error) {
	if m.verifyFn == nil {
		return nil, errors.New("unexpected VerifyData call")
	}
	return m.verifyFn(inSign, inData, alias, flags)
}

func TestMCheckIsValid(t *testing.T) {
	for _, valid := range []MCheck{BIO, DS, DID, OTP, PC} {
		if !valid.IsValid() {
			t.Errorf("MCheck(%q).IsValid() = false, want true", valid)
		}
	}
	for _, invalid := range []MCheck{"", "BS", "otp", "UNKNOWN"} {
		if invalid.IsValid() {
			t.Errorf("MCheck(%q).IsValid() = true, want false", invalid)
		}
	}
}

func TestHeaderValidationAndAccessors(t *testing.T) {
	var nilHdr Header
	if !nilHdr.IsEmpty() {
		t.Fatal("nil Header must report IsEmpty() == true")
	}
	if _, err := nilHdr.Alg(); !errors.Is(err, ErrHeaderParamMissing) {
		t.Fatalf("nilHdr.Alg() err = %v, want ErrHeaderParamMissing", err)
	}
	if err := nilHdr.Validate(); !errors.Is(err, ErrEmptyHeader) {
		t.Fatalf("nilHdr.Validate() err = %v, want ErrEmptyHeader", err)
	}

	cases := []struct {
		name     string
		header   Header
		wantErrs []error
	}{
		{
			name:     "empty map",
			header:   Header{},
			wantErrs: []error{ErrEmptyHeader},
		},
		{
			name:     "valid with typ and alg",
			header:   Header{HeaderParamTyp: TypeJWT, HeaderParamAlg: AlgGOST15},
			wantErrs: nil,
		},
		{
			name:     "valid without optional typ",
			header:   Header{HeaderParamAlg: AlgGOST95},
			wantErrs: nil,
		},
		{
			name:     "missing alg",
			header:   Header{HeaderParamTyp: TypeJWT},
			wantErrs: []error{ErrTokenMalformed, ErrHeaderParamMissing},
		},
		{
			name:     "non-string alg",
			header:   Header{HeaderParamAlg: 123},
			wantErrs: []error{ErrTokenMalformed, ErrHeaderParamInvalidType},
		},
		{
			name:     "empty alg",
			header:   Header{HeaderParamAlg: ""},
			wantErrs: []error{ErrTokenMalformed},
		},
		{
			name:     "non-string typ",
			header:   Header{HeaderParamAlg: AlgGOST15, HeaderParamTyp: true},
			wantErrs: []error{ErrTokenMalformed, ErrHeaderParamInvalidType},
		},
		{
			name:     "empty typ",
			header:   Header{HeaderParamAlg: AlgGOST15, HeaderParamTyp: ""},
			wantErrs: []error{ErrTokenMalformed},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.header.Validate()
			if len(tc.wantErrs) == 0 {
				if err != nil {
					t.Fatalf("Validate() unexpected error: %v", err)
				}
				return
			}
			for _, want := range tc.wantErrs {
				if !errors.Is(err, want) {
					t.Fatalf("Validate() err = %v, want errors.Is(_, %v)", err, want)
				}
			}
		})
	}
}

func TestClaimStringsJSON(t *testing.T) {
	t.Run("unmarshal single string", func(t *testing.T) {
		var c Claims
		if err := json.Unmarshal([]byte(`{"aud":"egov-service"}`), &c); err != nil {
			t.Fatalf("Unmarshal single aud failed: %v", err)
		}
		if !slices.Equal(c.Audience, ClaimStrings{"egov-service"}) {
			t.Fatalf("Audience = %v, want [egov-service]", c.Audience)
		}
	})

	t.Run("unmarshal string array", func(t *testing.T) {
		var c Claims
		if err := json.Unmarshal([]byte(`{"aud":["svc-a","svc-b"]}`), &c); err != nil {
			t.Fatalf("Unmarshal array aud failed: %v", err)
		}
		if !slices.Equal(c.Audience, ClaimStrings{"svc-a", "svc-b"}) {
			t.Fatalf("Audience = %v, want [svc-a svc-b]", c.Audience)
		}
	})

	t.Run("unmarshal null", func(t *testing.T) {
		var c Claims
		if err := json.Unmarshal([]byte(`{"aud":null}`), &c); err != nil {
			t.Fatalf("Unmarshal null aud failed: %v", err)
		}
		if c.Audience != nil {
			t.Fatalf("Audience = %v, want nil", c.Audience)
		}
	})

	t.Run("unmarshal invalid type", func(t *testing.T) {
		var c Claims
		if err := json.Unmarshal([]byte(`{"aud":42}`), &c); err == nil {
			t.Fatal("expected error for numeric aud")
		}
	})

	t.Run("marshal empty ClaimStrings as null", func(t *testing.T) {
		raw, err := json.Marshal(ClaimStrings{})
		if err != nil {
			t.Fatalf("Marshal empty ClaimStrings failed: %v", err)
		}
		if string(raw) != "null" {
			t.Fatalf("Marshal empty ClaimStrings = %s, want null", raw)
		}
	})
}

func TestClaimsValidate(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	validClaims := Claims{
		Issuer:    "kdp",
		Subject:   "user-1",
		Audience:  ClaimStrings{"svc-a", "svc-b"},
		IssuedAt:  now.Add(-time.Minute).Unix(),
		NotBefore: now.Add(-time.Minute).Unix(),
		ExpiresAt: now.Add(5 * time.Minute).Unix(),
		ID:        "jti-123",
		BIN:       "161140016747",
		MCheck:    OTP,
	}

	if err := validClaims.Validate(
		now,
		nil,
		WithExpectedIssuer("kdp"),
		WithExpectedAudience("svc-b"),
		WithRequireID(),
		WithLeeway(-5*time.Second),
	); err != nil {
		t.Fatalf("validClaims.Validate failed: %v", err)
	}

	cases := []struct {
		name     string
		claims   Claims
		opts     []ValidateOption
		wantErrs []error
	}{
		{
			name:     "empty claims",
			claims:   Claims{},
			wantErrs: []error{ErrTokenInvalidClaims, ErrEmptyClaims},
		},
		{
			name: "expired token",
			claims: Claims{
				Issuer:    "kdp",
				ExpiresAt: now.Unix(),
			},
			wantErrs: []error{ErrTokenExpired},
		},
		{
			name: "expired within leeway is allowed",
			claims: Claims{
				Issuer:    "kdp",
				ExpiresAt: now.Add(-5 * time.Second).Unix(),
			},
			opts:     []ValidateOption{WithLeeway(10 * time.Second)},
			wantErrs: nil,
		},
		{
			name: "not valid yet",
			claims: Claims{
				Issuer:    "kdp",
				NotBefore: now.Add(30 * time.Second).Unix(),
			},
			wantErrs: []error{ErrTokenNotValidYet},
		},
		{
			name: "not valid yet within leeway is allowed",
			claims: Claims{
				Issuer:    "kdp",
				NotBefore: now.Add(5 * time.Second).Unix(),
			},
			opts:     []ValidateOption{WithLeeway(10 * time.Second)},
			wantErrs: nil,
		},
		{
			name: "used before issued",
			claims: Claims{
				Issuer:   "kdp",
				IssuedAt: now.Add(30 * time.Second).Unix(),
			},
			wantErrs: []error{ErrTokenUsedBeforeIssued},
		},
		{
			name:     "issuer mismatch",
			claims:   validClaims,
			opts:     []ValidateOption{WithExpectedIssuer("other")},
			wantErrs: []error{ErrTokenInvalidIssuer},
		},
		{
			name:     "audience mismatch",
			claims:   validClaims,
			opts:     []ValidateOption{WithExpectedAudience("svc-z")},
			wantErrs: []error{ErrTokenInvalidAudience},
		},
		{
			name: "missing required jti",
			claims: Claims{
				Issuer: "kdp",
			},
			opts:     []ValidateOption{WithRequireID()},
			wantErrs: []error{ErrTokenInvalidID, ErrTokenInvalidId},
		},
		{
			name: "invalid mcheck",
			claims: Claims{
				Issuer: "kdp",
				MCheck: MCheck("INVALID"),
			},
			wantErrs: []error{ErrTokenInvalidClaims, ErrInvalidMCheck},
		},
		{
			name: "invalid BIN length",
			claims: Claims{
				Issuer: "kdp",
				BIN:    "12345",
			},
			wantErrs: []error{ErrTokenInvalidClaims, ErrInvalidBIN},
		},
		{
			name: "invalid BIN non-digits",
			claims: Claims{
				Issuer: "kdp",
				BIN:    "16114001674A",
			},
			wantErrs: []error{ErrTokenInvalidClaims, ErrInvalidBIN},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.claims.Validate(now, tc.opts...)
			if len(tc.wantErrs) == 0 {
				if err != nil {
					t.Fatalf("Validate() unexpected error: %v", err)
				}
				return
			}
			for _, want := range tc.wantErrs {
				if !errors.Is(err, want) {
					t.Fatalf("Validate() err = %v, want errors.Is(_, %v)", err, want)
				}
			}
		})
	}
}

func TestTokenSignParseVerifyRoundTrip(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	// Bytes chosen so standard Base64 contains '+', '/', and '=' ("+//+AQI="),
	// while Base64URL contains '-' and '_' without padding ("-__-AQI").
	sigBytes := []byte{0xfb, 0xff, 0xfe, 0x01, 0x02}
	sigStd := base64.StdEncoding.EncodeToString(sigBytes)

	claims := Claims{
		Issuer:    "issuer-test",
		Audience:  ClaimStrings{"aud-1"},
		IssuedAt:  now.Add(-time.Minute).Unix(),
		ExpiresAt: now.Add(10 * time.Minute).Unix(),
		ID:        "jti-42",
		BIN:       "161140016747",
		MCheck:    DS,
	}

	for _, urlSafe := range []bool{true, false} {
		mode := "std_base64"
		if urlSafe {
			mode = "url_safe"
		}
		t.Run(mode, func(t *testing.T) {
			var signedPayload string
			mc := mockCrypto{
				signFn: func(inSign, inData, alias string, flag kalkan.Flag) (string, error) {
					if inSign != "" {
						t.Fatalf("expected empty inSign, got %q", inSign)
					}
					if alias != "key-alias" {
						t.Fatalf("alias = %q, want %q", alias, "key-alias")
					}
					if flag != DefaultSignFlags {
						t.Fatalf("sign flag = %v, want %v", flag, DefaultSignFlags)
					}
					signedPayload = inData
					// Include trailing newline to verify decodeKalkanBase64 trimming.
					return sigStd + "\n", nil
				},
				verifyFn: func(inSign, inData, alias string, flags kalkan.Flag) (*kalkan.VerifiedData, error) {
					if inSign != sigStd {
						t.Fatalf("VerifyData inSign = %q, want %q", inSign, sigStd)
					}
					if inData != signedPayload {
						t.Fatalf("VerifyData inData = %q, want %q", inData, signedPayload)
					}
					if flags != DefaultVerifyFlags {
						t.Fatalf("verify flags = %v, want %v", flags, DefaultVerifyFlags)
					}
					return &kalkan.VerifiedData{}, nil
				},
			}

			tok := New(claims, mc, urlSafe)
			tok.Alias = "key-alias"
			tok.Flags = 0 // verify DefaultSignFlags fallback

			raw, err := tok.SignedString()
			if err != nil {
				t.Fatalf("SignedString failed: %v", err)
			}
			if urlSafe && strings.ContainsAny(raw, "+/=\r\n ") {
				t.Fatalf("urlSafe token contains forbidden chars: %q", raw)
			}
			if !urlSafe && !strings.Contains(raw, "+//+AQI=") {
				t.Fatalf("std base64 token missing expected signature segment: %q", raw)
			}

			parsed, err := Parse(raw, urlSafe)
			if err != nil {
				t.Fatalf("Parse failed: %v", err)
			}
			gotRaw, err := parsed.GetToken()
			if err != nil || gotRaw != raw {
				t.Fatalf("parsed.GetToken() = (%q, %v), want (%q, nil)", gotRaw, err, raw)
			}

			if err := parsed.Verify(
				mc,
				now,
				0, // verify DefaultVerifyFlags fallback
				WithExpectedIssuer("issuer-test"),
				WithExpectedAudience("aud-1"),
				WithRequireID(),
			); err != nil {
				t.Fatalf("Verify failed: %v", err)
			}
			if !parsed.Valid {
				t.Fatal("expected parsed.Valid == true")
			}

			// Parsing with the opposite urlSafe mode must fail on signature alphabet.
			if _, err := Parse(raw, !urlSafe); !errors.Is(err, ErrTokenMalformed) {
				t.Fatalf("Parse with opposite urlSafe err = %v, want ErrTokenMalformed", err)
			}
		})
	}
}

func TestTokenSignAndGetTokenErrors(t *testing.T) {
	var nilTok *Token
	if err := nilTok.Sign(); !errors.Is(err, ErrTokenMalformed) {
		t.Fatalf("nilTok.Sign() = %v, want ErrTokenMalformed", err)
	}
	if _, err := nilTok.GetToken(); !errors.Is(err, ErrTokenMalformed) {
		t.Fatalf("nilTok.GetToken() = %v, want ErrTokenMalformed", err)
	}

	claims := Claims{Issuer: "iss"}
	t.Run("nil module", func(t *testing.T) {
		tok := New(claims, nil, true)
		if err := tok.Sign(); !errors.Is(err, ErrNilModule) {
			t.Fatalf("Sign() = %v, want ErrNilModule", err)
		}
	})

	t.Run("empty claims", func(t *testing.T) {
		tok := New(Claims{}, mockCrypto{}, true)
		if err := tok.Sign(); !errors.Is(err, ErrEmptyClaims) {
			t.Fatalf("Sign() = %v, want ErrEmptyClaims", err)
		}
	})

	t.Run("signer error propagated", func(t *testing.T) {
		boom := errors.New("cgo sign failed")
		tok := New(claims, mockCrypto{
			signFn: func(_, _, _ string, _ kalkan.Flag) (string, error) { return "", boom },
		}, true)
		if err := tok.Sign(); !errors.Is(err, boom) {
			t.Fatalf("Sign() = %v, want %v", err, boom)
		}
	})

	t.Run("signer returns invalid base64", func(t *testing.T) {
		tok := New(claims, mockCrypto{
			signFn: func(_, _, _ string, _ kalkan.Flag) (string, error) { return "!!!not-base64!!!", nil },
		}, true)
		if err := tok.Sign(); !errors.Is(err, ErrTokenMalformed) {
			t.Fatalf("Sign() = %v, want ErrTokenMalformed", err)
		}
	})

	t.Run("signer returns empty signature", func(t *testing.T) {
		tok := New(claims, mockCrypto{
			signFn: func(_, _, _ string, _ kalkan.Flag) (string, error) { return "   ", nil },
		}, true)
		if err := tok.Sign(); !errors.Is(err, ErrEmptySignature) {
			t.Fatalf("Sign() = %v, want ErrEmptySignature", err)
		}
	})

	t.Run("GetToken detects post-sign modification", func(t *testing.T) {
		tok := New(claims, mockCrypto{
			signFn: func(_, _, _ string, _ kalkan.Flag) (string, error) {
				return base64.StdEncoding.EncodeToString([]byte("sig")), nil
			},
		}, true)
		if err := tok.Sign(); err != nil {
			t.Fatalf("Sign() failed: %v", err)
		}
		tok.Claims.Issuer = "tampered-issuer"
		if _, err := tok.GetToken(); !errors.Is(err, ErrTokenModified) {
			t.Fatalf("GetToken() after mutation = %v, want ErrTokenModified", err)
		}
	})

	t.Run("GetToken rejects empty or invalid signature", func(t *testing.T) {
		tok := New(claims, nil, true)
		if _, err := tok.GetToken(); !errors.Is(err, ErrEmptySignature) {
			t.Fatalf("GetToken() empty sig = %v, want ErrEmptySignature", err)
		}
		tok.Signature = "bad+sig="
		if _, err := tok.GetToken(); !errors.Is(err, ErrTokenMalformed) {
			t.Fatalf("GetToken() bad sig = %v, want ErrTokenMalformed", err)
		}
	})
}

func TestParseErrorsAndWirePreservation(t *testing.T) {
	validHdr := base64.RawURLEncoding.EncodeToString([]byte(`{"typ":"JWT","alg":"GOST15"}`))
	validClaims := base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"kdp","aud":"single-aud"}`))
	validSig := base64.RawURLEncoding.EncodeToString([]byte("signature"))

	// Single-string "aud" on the wire must preserve exact rawInput for verification.
	wireToken := validHdr + "." + validClaims + "." + validSig
	parsed, err := Parse(wireToken, true)
	if err != nil {
		t.Fatalf("Parse valid wireToken failed: %v", err)
	}
	if !slices.Equal(parsed.Claims.Audience, ClaimStrings{"single-aud"}) {
		t.Fatalf("parsed.Claims.Audience = %v, want [single-aud]", parsed.Claims.Audience)
	}
	if got, err := parsed.GetToken(); err != nil || got != wireToken {
		t.Fatalf("GetToken() = (%q, %v), want exact wire token %q", got, err, wireToken)
	}

	badInputs := []struct {
		name    string
		token   string
		urlSafe bool
		wantErr error
	}{
		{"empty", "", true, ErrTokenMalformed},
		{"two segments", "a.b", true, ErrTokenMalformed},
		{"four segments", "a.b.c.d", true, ErrTokenMalformed},
		{"empty segment", "a..c", true, ErrTokenMalformed},
		{"whitespace in segment", validHdr + "." + validClaims + "." + validSig + "\n", true, ErrTokenMalformed},
		{"invalid header json", base64.RawURLEncoding.EncodeToString([]byte(`{bad`)) + "." + validClaims + "." + validSig, true, ErrTokenMalformed},
		{"empty header json", base64.RawURLEncoding.EncodeToString([]byte(`{}`)) + "." + validClaims + "." + validSig, true, ErrEmptyHeader},
		{"invalid claims json", validHdr + "." + base64.RawURLEncoding.EncodeToString([]byte(`{bad`)) + "." + validSig, true, ErrTokenMalformed},
		{"invalid base64 signature", validHdr + "." + validClaims + ".a", true, ErrTokenMalformed},
	}

	for _, tc := range badInputs {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Parse(tc.token, tc.urlSafe); !errors.Is(err, tc.wantErr) {
				t.Fatalf("Parse(%q) err = %v, want %v", tc.token, err, tc.wantErr)
			}
		})
	}
}

func TestTokenVerifyErrors(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	var nilTok *Token
	if err := nilTok.Verify(mockCrypto{}, now, 0); !errors.Is(err, ErrTokenMalformed) {
		t.Fatalf("nilTok.Verify = %v, want ErrTokenMalformed", err)
	}

	tok := New(Claims{Issuer: "kdp", ExpiresAt: now.Add(-time.Minute).Unix()}, nil, true)
	tok.Signature = base64.RawURLEncoding.EncodeToString([]byte("sig"))

	if err := tok.Verify(nil, now, 0); !errors.Is(err, ErrTokenUnverifiable) {
		t.Fatalf("Verify(nil) = %v, want ErrTokenUnverifiable", err)
	}

	badVerifier := mockCrypto{
		verifyFn: func(_, _, _ string, _ kalkan.Flag) (*kalkan.VerifiedData, error) {
			return nil, errors.New("signature mismatch")
		},
	}
	if err := tok.Verify(badVerifier, now, 0); !errors.Is(err, ErrTokenSignatureInvalid) {
		t.Fatalf("Verify(badVerifier) = %v, want ErrTokenSignatureInvalid", err)
	}
	if tok.Valid {
		t.Fatal("tok.Valid must be false after signature failure")
	}

	okVerifier := mockCrypto{
		verifyFn: func(_, _, _ string, _ kalkan.Flag) (*kalkan.VerifiedData, error) {
			return &kalkan.VerifiedData{}, nil
		},
	}
	if err := tok.Verify(okVerifier, now, 0); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("Verify(expired) = %v, want ErrTokenExpired", err)
	}
	if tok.Valid {
		t.Fatal("tok.Valid must be false after claims validation failure")
	}
}
