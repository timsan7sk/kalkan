package tests

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"sync"
	"testing"

	"pki.gov.kz/go/kalkan"
)

func TestConcurrentOperationsRaceSafety(t *testing.T) {
	requireIntegration(t)

	const workers = 16
	const rounds = 5

	var wg sync.WaitGroup
	errCh := make(chan error, workers*rounds)

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			for r := 0; r < rounds; r++ {
				payload := fmt.Appendf(nil, "worker-%02d-round-%02d-\x00-data", workerID, r)
				b64 := base64.StdEncoding.EncodeToString(payload)

				if _, err := mod.HashData(kalkan.HashAlgSHA256, kalkan.FlagInBase64|kalkan.FlagOutBase64, b64); err != nil {
					errCh <- fmt.Errorf("worker %d HashData: %w", workerID, err)
					return
				}

				sig, err := mod.SignData("", b64, "", defaultCMSSignFlags)
				if err != nil {
					errCh <- fmt.Errorf("worker %d SignData: %w", workerID, err)
					return
				}

				verified, err := mod.VerifyData(sig, "", "", kalkan.FlagSignCMS|kalkan.FlagInBase64)
				if err != nil {
					errCh <- fmt.Errorf("worker %d VerifyData: %w", workerID, err)
					return
				}
				if !bytes.Equal(verified.Data, payload) {
					errCh <- fmt.Errorf("worker %d payload mismatch: got %q, want %q", workerID, verified.Data, payload)
					return
				}

				xmlDoc := fmt.Sprintf("<doc worker=\"%d\" round=\"%d\">ok</doc>", workerID, r)
				signedXML, err := mod.SignXML(xmlDoc, "", 0, "", "", "")
				if err != nil {
					errCh <- fmt.Errorf("worker %d SignXML: %w", workerID, err)
					return
				}
				if _, err := mod.VerifyXML("", signedXML, 0); err != nil {
					errCh <- fmt.Errorf("worker %d VerifyXML: %w", workerID, err)
					return
				}

				summary, err := mod.X509CertificateGetSummary(testCertPEM)
				if err != nil || summary.CertSubject.DN == "" {
					errCh <- fmt.Errorf("worker %d Summary: err=%v", workerID, err)
					return
				}

				if code, msg := mod.GetLastErrorString(); code != kalkan.ErrorCodeOK {
					errCh <- fmt.Errorf("worker %d unexpected GetLastErrorString: code=%v msg=%q", workerID, code, msg)
					return
				}
			}
		}(w)
	}

	wg.Wait()
	close(errCh)

	for err := range errCh {
		t.Error(err)
	}
}
