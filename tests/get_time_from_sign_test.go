package tests

import (
	"os"
	"testing"
	"time"

	"pki.gov.kz/go/kalkan"
)

func TestGetTimeFromSign(t *testing.T) {
	requireIntegration(t)
	if os.Getenv("KALKAN_NETWORK_TESTS") != "1" {
		t.Skip("set KALKAN_NETWORK_TESTS=1 to run live TSA timestamp test")
	}

	if err := mod.TSASetURL(mod.Options().TSP); err != nil {
		t.Fatalf("TSASetURL failed: %v", err)
	}

	signFlags := defaultCMSSignFlags | kalkan.FlagWithTimestamp
	signed := testSignData(t, signFlags)

	ts, err := mod.GetTimeFromSign(signed, 0, kalkan.FlagSignCMS|kalkan.FlagInBase64)
	if err != nil {
		t.Fatalf("GetTimeFromSign failed: %v", err)
	}
	if ts.IsZero() || time.Since(ts).Abs() > 10*time.Minute {
		t.Fatalf("unexpected signature timestamp: %v", ts)
	}
}
