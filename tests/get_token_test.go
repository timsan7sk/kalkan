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

	tokens, err := mod.GetToken(kalkan.StoreTypeKazToken)
	if err != nil {
		code, ok := kalkan.GetErrorCode(err)
		if ok && (code == kalkan.ErrorCodeNoTokenFound || code == kalkan.ErrorCodeReaderNotFound) {
			t.Skipf("no hardware token connected: %v", err)
		}
		t.Fatalf("GetToken failed: %v", err)
	}
	t.Logf("connected tokens: %s", tokens)
}
