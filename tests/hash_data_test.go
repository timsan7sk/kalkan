package tests

import (
	"crypto/sha256"
	"encoding/base64"
	rand "math/rand/v2"
	"testing"

	"pki.gov.kz/go/kalkan"
)

func TestHashDataAlgorithmsAndBinaryOutput(t *testing.T) {
	requireIntegration(t)

	t.Run("SHA256 matches standard library", func(t *testing.T) {
		input := []byte("abc")
		want := sha256.Sum256(input)
		wantB64 := base64.StdEncoding.EncodeToString(want[:])

		rawIn := base64.StdEncoding.EncodeToString(input)
		gotB64, err := mod.HashData(kalkan.HashAlgSHA256, kalkan.FlagInBase64|kalkan.FlagOutBase64, rawIn)
		if err != nil {
			t.Fatalf("HashData SHA256 (base64) failed: %v", err)
		}
		if gotB64 != wantB64 {
			t.Fatalf("SHA256 base64 = %q, want %q", gotB64, wantB64)
		}

		gotRaw, err := mod.HashData(kalkan.HashAlgSHA256, kalkan.FlagInBase64, rawIn)
		if err != nil {
			t.Fatalf("HashData SHA256 (raw) failed: %v", err)
		}
		if len(gotRaw) != sha256.Size || gotRaw != string(want[:]) {
			t.Fatalf("SHA256 raw len=%d mismatch", len(gotRaw))
		}
	})

	algCases := []struct {
		name    string
		alg     kalkan.HashAlg
		flags   kalkan.Flag
		wantLen int // expected decoded digest length in bytes
	}{
		{
			name:    "GOST95",
			alg:     kalkan.HashAlgGOST95,
			flags:   kalkan.FlagInBase64 | kalkan.FlagOutBase64,
			wantLen: 32,
		},
		{
			name:    "GOST15-256",
			alg:     "",
			flags:   kalkan.FlagInBase64 | kalkan.FlagOutBase64 | kalkan.FlagHashGOST15_256,
			wantLen: 32,
		},
		{
			name:    "GOST15-512",
			alg:     "",
			flags:   kalkan.FlagInBase64 | kalkan.FlagOutBase64 | kalkan.FlagHashGOST15_512,
			wantLen: 64,
		},
	}

	raw := base64.StdEncoding.EncodeToString([]byte("deterministic-kalkan-payload"))
	for _, tc := range algCases {
		t.Run(tc.name, func(t *testing.T) {
			h1, err := mod.HashData(tc.alg, tc.flags, raw)
			if err != nil {
				t.Fatalf("HashData first call failed: %v", err)
			}
			h2, err := mod.HashData(tc.alg, tc.flags, raw)
			if err != nil {
				t.Fatalf("HashData second call failed: %v", err)
			}
			if h1 != h2 {
				t.Fatalf("hash not deterministic: %q != %q", h1, h2)
			}
			decoded, err := base64.StdEncoding.DecodeString(h1)
			if err != nil {
				t.Fatalf("decode base64 hash failed: %v", err)
			}
			if len(decoded) != tc.wantLen {
				t.Fatalf("digest size = %d bytes, want %d", len(decoded), tc.wantLen)
			}
		})
	}
}

func testHashData(t *testing.T) string {
	t.Helper()
	flags := kalkan.FlagInBase64 | kalkan.FlagOutBase64 | kalkan.FlagHashGOST15_512
	r := make([]byte, rand.UintN(64)+1)
	raw := base64.StdEncoding.EncodeToString(r)
	h, err := mod.HashData("", flags, raw)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func BenchmarkHashData(b *testing.B) {
	requireIntegrationBench(b)

	flags := kalkan.FlagInBase64 | kalkan.FlagOutBase64 | kalkan.FlagHashGOST15_512
	raw := base64.StdEncoding.EncodeToString([]byte("benchmark-payload-32-bytes-long!"))

	b.ResetTimer()
	for b.Loop() {
		if _, err := mod.HashData("", flags, raw); err != nil {
			b.Fatal(err)
		}
	}
}
