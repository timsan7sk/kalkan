package tests

import (
	"testing"

	"pki.gov.kz/go/kalkan"
)

func TestGetToken(t *testing.T) {
	requireIntegration(t)
	if !cfg.HWToken {
		t.Skip("pass -hw-token flag or set hw_token:true in config to run hardware token test")
	}

	stores := []struct {
		name  string
		store kalkan.StoreType
	}{
		{"KazToken", kalkan.StoreTypeKazToken},
		{"eToken5110", kalkan.StoreTypeEToken5110},
		{"KZIDCard", kalkan.StoreTypeKZIDCard},
	}

	for _, st := range stores {
		t.Run(st.name, func(t *testing.T) {
			tokens, err := mod.GetToken(st.store)
			if err != nil {
				code, ok := kalkan.GetErrorCode(err)
				if ok && (code == kalkan.ErrorCodeNoTokenFound || code == kalkan.ErrorCodeReaderNotFound) {
					t.Skipf("no %s token connected: %v", st.name, err)
				}
				t.Fatalf("GetToken(%s) failed: %v", st.name, err)
			}
			t.Logf("%s tokens: %s", st.name, tokens)
		})
	}
}
