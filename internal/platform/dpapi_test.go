//go:build windows

package platform

import "testing"

func TestDPAPIProtectAndRDPPassword(t *testing.T) {
	secret := "S3cr3t!Пароль#2026"
	enc, err := ProtectString(secret)
	if err != nil {
		t.Fatalf("ProtectString failed: %v", err)
	}
	if enc == secret || len(enc) < 12 {
		t.Fatalf("expected DPAPI encoded string, got %q", enc)
	}
	dec, err := UnprotectString(enc)
	if err != nil {
		t.Fatalf("UnprotectString failed: %v", err)
	}
	if dec != secret {
		t.Fatalf("roundtrip mismatch: got %q, want %q", dec, secret)
	}

	rdpHex, err := EncryptRDPPassword(secret)
	if err != nil || len(rdpHex) < 32 {
		t.Fatalf("EncryptRDPPassword failed: err=%v len=%d", err, len(rdpHex))
	}
}
