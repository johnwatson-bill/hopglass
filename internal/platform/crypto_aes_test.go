package platform

import (
	"bytes"
	"strings"
	"testing"
)

func TestAESGCMRoundtripTamperAndBoundaries(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, 32)
	wrongKey := bytes.Repeat([]byte{0x24}, 32)

	// 1. Empty secret returns empty without error
	encEmpty, err := ProtectStringWithKey(key, "kc:", "")
	if err != nil || encEmpty != "" {
		t.Fatalf("empty secret: got (%q, %v), want (\"\", nil)", encEmpty, err)
	}

	// 2. Roundtrip with Cyrillic + special characters
	secret := "S3cr3t!Пароль#2026"
	enc1, err := ProtectStringWithKey(key, "kc:", secret)
	if err != nil {
		t.Fatalf("ProtectStringWithKey failed: %v", err)
	}
	if !strings.HasPrefix(enc1, "kc:") || strings.Contains(enc1, secret) {
		t.Fatalf("unexpected encoded output: %q", enc1)
	}
	dec, err := UnprotectStringWithKey(key, "kc:", enc1)
	if err != nil || dec != secret {
		t.Fatalf("roundtrip mismatch: got (%q, %v), want (%q, nil)", dec, err, secret)
	}

	// 3. Repeated encryption produces distinct ciphertexts (fresh random nonce)
	enc2, err := ProtectStringWithKey(key, "kc:", secret)
	if err != nil {
		t.Fatalf("second ProtectStringWithKey failed: %v", err)
	}
	if enc1 == enc2 {
		t.Fatalf("repeated SealAESGCM produced identical ciphertext (nonce reuse!)")
	}

	// 4. Wrong key fails cleanly
	if _, err := UnprotectStringWithKey(wrongKey, "kc:", enc1); err == nil {
		t.Fatalf("expected error with wrong key, got nil")
	}

	// 5. Tampered ciphertext fails cleanly
	rawBlob, err := SealAESGCM(key, []byte(secret))
	if err != nil {
		t.Fatalf("SealAESGCM failed: %v", err)
	}
	rawBlob[len(rawBlob)-1] ^= 0xFF
	if _, err := OpenAESGCM(key, rawBlob); err == nil {
		t.Fatalf("expected error on tampered ciphertext, got nil")
	}

	// 6. Invalid key length & truncated blob fail cleanly
	if _, err := SealAESGCM([]byte("short"), []byte("x")); err == nil {
		t.Fatalf("expected error on short key")
	}
	if _, err := OpenAESGCM(key, []byte{1, 2, 3}); err == nil {
		t.Fatalf("expected error on truncated blob")
	}
}

func TestEscapeAppleScript(t *testing.T) {
	in := "Export \"MTR\"\nC:\\tmp\\a"
	got := EscapeAppleScript(in)
	want := `Export \"MTR\" C:\\tmp\\a`
	if got != want {
		t.Fatalf("EscapeAppleScript(%q) = %q, want %q", in, got, want)
	}
}
