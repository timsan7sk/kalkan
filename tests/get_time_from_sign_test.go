package tests

import (
	"testing"
	"time"

	"pki.gov.kz/go/kalkan"
)

func TestGetTimeFromSign(t *testing.T) {
	requireIntegration(t)

	t.Run("offline signature without timestamp returns NoTSAToken", func(t *testing.T) {
		signed := testSignData(t, defaultCMSSignFlags)
		_, err := mod.GetTimeFromSign(signed, 0, kalkan.FlagSignCMS|kalkan.FlagInBase64)
		if err == nil {
			t.Fatal("expected error when CMS has no TSA token")
		}
		if code, ok := kalkan.GetErrorCode(err); !ok || code != kalkan.ErrorCodeNoTSAToken {
			t.Fatalf("expected ErrorCodeNoTSAToken, got code=%v ok=%v err=%v", code, ok, err)
		}
	})

	t.Run("live TSA timestamp", func(t *testing.T) {
		if !cfg.Network {
			t.Skip("pass -network flag or set network:true in config to run live TSA timestamp test")
		}
		if err := mod.TSASetURL(mod.Options().TSP); err != nil {
			t.Fatalf("TSASetURL failed: %v", err)
		}

		signed := testSignData(t, defaultCMSSignFlags|kalkan.FlagWithTimestamp)
		ts, err := mod.GetTimeFromSign(signed, 0, kalkan.FlagSignCMS|kalkan.FlagInBase64)
		if err != nil {
			t.Fatalf("GetTimeFromSign failed: %v", err)
		}
		if ts.IsZero() || time.Since(ts).Abs() > 10*time.Minute {
			t.Fatalf("unexpected signature timestamp: %v", ts)
		}
	})
}
