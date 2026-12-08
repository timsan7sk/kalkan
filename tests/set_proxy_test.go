package tests

import (
	"net/url"
	"testing"

	"pki.gov.kz/go/kalkan"
)

func TestSetProxy(t *testing.T) {
	requireIntegration(t)

	t.Cleanup(func() {
		if err := mod.SetProxy(kalkan.FlagProxyOff, nil); err != nil {
			t.Errorf("failed to reset proxy: %v", err)
		}
	})

	mockURL, err := url.Parse("http://mockproxy.kz:8080")
	if err != nil {
		t.Fatal(err)
	}
	if err := mod.SetProxy(kalkan.FlagProxyOn, mockURL); err != nil {
		t.Fatalf("SetProxy on failed: %v", err)
	}
	if err := mod.SetProxy(kalkan.FlagProxyOff, nil); err != nil {
		t.Fatalf("SetProxy off failed: %v", err)
	}
}
