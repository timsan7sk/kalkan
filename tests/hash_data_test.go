package tests

import (
	"encoding/base64"
	rand "math/rand/v2"
	"testing"

	"pki.gov.kz/go/kalkan"
)

func TestHashData(t *testing.T) {
	requireIntegration(t)

	flags := kalkan.FlagInBase64 | kalkan.FlagOutBase64 | kalkan.FlagHashGOST15_512
	raw := base64.StdEncoding.EncodeToString([]byte("deterministic-kalkan-payload"))

	h1, err := mod.HashData("", flags, raw)
	if err != nil {
		t.Fatalf("HashData first call failed: %v", err)
	}
	if h1 == "" {
		t.Fatal("expected non-empty hash")
	}

	h2, err := mod.HashData("", flags, raw)
	if err != nil {
		t.Fatalf("HashData second call failed: %v", err)
	}
	if h1 != h2 {
		t.Fatalf("hash mismatch for identical input: %q != %q", h1, h2)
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
