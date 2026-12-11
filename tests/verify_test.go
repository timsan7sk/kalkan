package tests

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"os"
	"strings"
	"testing"

	"pki.gov.kz/go/kalkan"
)

func TestVerifyDataAttachedBinaryAndLargePayload(t *testing.T) {
	requireIntegration(t)

	// 128 KiB binary payload with explicit NUL bytes at start, middle, and end.
	// Validates both NUL-safety and dynamic buffer growth (> 28 KB legacy limit).
	raw := make([]byte, 128*1024)
	if _, err := rand.Read(raw); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	raw[0] = 0x00
	raw[1] = 0x7f
	raw[len(raw)/2] = 0x00
	raw[len(raw)-1] = 0x00

	b64In := base64.StdEncoding.EncodeToString(raw)
	signed, err := mod.SignData("", b64In, "", defaultCMSSignFlags)
	if err != nil {
		t.Fatalf("SignData 128KB failed: %v", err)
	}

	res, err := mod.VerifyData(signed, "", "", kalkan.FlagSignCMS|kalkan.FlagInBase64)
	if err != nil {
		t.Fatalf("VerifyData 128KB failed: %v", err)
	}
	if !bytes.Equal(res.Data, raw) {
		t.Fatalf("verified binary payload mismatch: got len=%d, want len=%d", len(res.Data), len(raw))
	}
	if len(res.Cert) == 0 {
		t.Fatal("expected non-empty signer certificate")
	}
	if len(res.Info) == 0 {
		t.Fatal("expected non-empty verification report")
	}
}

func TestVerifyDataDetachedAndTampered(t *testing.T) {
	requireIntegration(t)

	payload := []byte("detached-payload-\x00-integrity-check")
	b64In := base64.StdEncoding.EncodeToString(payload)

	signFlags := defaultCMSSignFlags | kalkan.FlagDetachedSign
	sig, err := mod.SignData("", b64In, "", signFlags)
	if err != nil {
		t.Fatalf("SignData detached failed: %v", err)
	}

	verifyFlags := kalkan.FlagSignCMS | kalkan.FlagInBase64 | kalkan.FlagExInBase64 | kalkan.FlagDetachedSign
	res, err := mod.VerifyData(sig, b64In, "", verifyFlags)
	if err != nil {
		t.Fatalf("VerifyData detached failed: %v", err)
	}
	if len(res.Cert) == 0 || len(res.Info) == 0 {
		t.Fatal("expected cert and info for detached verification")
	}

	tampered := base64.StdEncoding.EncodeToString([]byte("detached-payload-\x00-TAMPERED-check"))
	if _, err := mod.VerifyData(sig, tampered, "", verifyFlags); err == nil {
		t.Fatal("expected verification error for tampered detached payload")
	} else if code, ok := kalkan.GetErrorCode(err); !ok || code == kalkan.ErrorCodeOK {
		t.Fatalf("expected non-zero Kalkan ErrorCode for tampered payload, got err=%v", err)
	}
}

func TestVerifyDataByCertIDMultiSign(t *testing.T) {
	requireIntegration(t)

	if strings.TrimSpace(cfg.P12Path2) == "" || strings.TrimSpace(cfg.PasswordFile2) == "" {
		t.Skip("skipping multi-sign test: p12_path_2 / password_file_2 not configured")
	}

	pwd2Bytes, err := os.ReadFile(cfg.PasswordFile2)
	if err != nil {
		t.Fatalf("read password_file_2 failed: %v", err)
	}
	pwd2 := strings.TrimSpace(string(pwd2Bytes))

	const payloadB64 = "dGVzdA=="
	firstCMS, err := mod.SignData("", payloadB64, "", defaultCMSSignFlags)
	if err != nil {
		t.Fatalf("first SignData failed: %v", err)
	}

	// Switch to second signer and always restore primary keystore afterwards.
	if err := mod.LoadKeyStore(cfg.P12Path2, pwd2, "", kalkan.StoreTypePKCS12); err != nil {
		t.Fatalf("LoadKeyStore(p12_path_2) failed: %v", err)
	}
	defer func() {
		pwd1Bytes, rerr := os.ReadFile(cfg.PasswordFile)
		if rerr != nil {
			t.Errorf("restore primary keystore: read password_file failed: %v", rerr)
			return
		}
		if lerr := mod.LoadKeyStore(cfg.P12Path, strings.TrimSpace(string(pwd1Bytes)), "", kalkan.StoreTypePKCS12); lerr != nil {
			t.Errorf("restore primary keystore failed: %v", lerr)
		}
	}()

	// Co-sign existing CMS container with second key.
	secondCMS, err := mod.SignData(firstCMS, payloadB64, "", defaultCMSSignFlags|kalkan.FlagExInBase64)
	if err != nil {
		t.Fatalf("co-sign SignData failed: %v", err)
	}
	if strings.TrimSpace(secondCMS) == "" {
		t.Fatal("co-sign SignData returned empty CMS")
	}

	verifyFlags := kalkan.FlagSignCMS | kalkan.FlagInBase64
	certs := make([][]byte, 0, 2)
	for _, certID := range []int{1, 2} {
		res, err := mod.VerifyDataByCertID(secondCMS, "", "", verifyFlags, certID)
		if err != nil {
			t.Fatalf("VerifyDataByCertID(certID=%d) failed: %v", certID, err)
		}
		if !bytes.Equal(res.Data, []byte("test")) {
			t.Fatalf("certID=%d unexpected payload: %q", certID, res.Data)
		}
		if len(res.Cert) == 0 {
			t.Fatalf("certID=%d expected non-empty cert", certID)
		}
		certs = append(certs, res.Cert)
	}

	if bytes.Equal(certs[0], certs[1]) {
		t.Fatal("expected distinct certificates for certID=1 and certID=2")
	}
}

func TestVerifyXMLValidAndTampered(t *testing.T) {
	requireIntegration(t)

	sData := testSignXML(t)
	info, err := mod.VerifyXML("", sData, 0)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(info) == "" {
		t.Fatal("expected non-empty XML verification report")
	}

	tampered := strings.Replace(sData, ">data<", ">evil<", 1)
	if tampered == sData {
		t.Fatal("failed to tamper signed XML")
	}
	if _, err := mod.VerifyXML("", tampered, 0); err == nil {
		t.Fatal("expected VerifyXML error for tampered document")
	} else if code, ok := kalkan.GetErrorCode(err); !ok || code == kalkan.ErrorCodeOK {
		t.Fatalf("expected Kalkan ErrorCode for tampered XML, got %v", err)
	}
}
