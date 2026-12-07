package netcore

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestCleanHostInput(t *testing.T) {
	cases := map[string]string{
		"https://cloudflare.com/cdn-cgi/trace": "cloudflare.com",
		"http://example.pro:8080/test?a=1":     "example.pro",
		"  1.1.1.1:443  ":                      "1.1.1.1",
		"user@192.168.1.1:22":                  "192.168.1.1",
		"google.com.":                          "google.com",
	}
	for in, want := range cases {
		if got := CleanHostInput(in); got != want {
			t.Errorf("CleanHostInput(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParsePuTTYPPKEd25519(t *testing.T) {
	// Generate a real Ed25519 key pair and serialize it into PuTTY PPK v3 unencrypted format
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	writeSSHStr := func(buf *bytes.Buffer, b []byte) {
		_ = binary.Write(buf, binary.BigEndian, uint32(len(b)))
		buf.Write(b)
	}
	var pubBlob, privBlob bytes.Buffer
	writeSSHStr(&pubBlob, []byte("ssh-ed25519"))
	writeSSHStr(&pubBlob, pub)
	writeSSHStr(&privBlob, priv.Seed())

	ppk := fmt.Sprintf(
		"PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\nComment: test-ed25519\nPublic-Lines: 1\n%s\nPrivate-Lines: 1\n%s\nPrivate-MAC: 0000\n",
		base64.StdEncoding.EncodeToString(pubBlob.Bytes()),
		base64.StdEncoding.EncodeToString(privBlob.Bytes()),
	)

	tmpPath := filepath.Join(t.TempDir(), "test_key.ppk")
	if err := os.WriteFile(tmpPath, []byte(ppk), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	signer, err := LoadSSHKeyFile(tmpPath, "")
	if err != nil {
		t.Fatalf("LoadSSHKeyFile(.ppk) failed: %v", err)
	}
	if signer.PublicKey().Type() != "ssh-ed25519" {
		t.Fatalf("unexpected key type: %s", signer.PublicKey().Type())
	}
}

func TestDetectSSHAgentsLive(t *testing.T) {
	sum := DetectSSHAgents()
	t.Logf("Detected SSH Agents: pageant=%v (%d keys), openssh=%v (%d keys), summary=%q",
		sum.PageantRunning, sum.PageantKeys, sum.OpenSSHRunning, sum.OpenSSHKeys, sum.SummaryText())
}
