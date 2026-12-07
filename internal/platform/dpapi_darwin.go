//go:build darwin

package platform

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"sync"
	"time"
)

const (
	keychainService     = "HopGlass"
	keychainAccount     = "master-key"
	keychainPrefix      = "kc:"
	secExitItemNotFound = 44 // macOS security CLI exit code for errSecItemNotFound
)

var (
	keychainMu  sync.Mutex
	keychainKey []byte
)

// getKeychainKey loads the 32-byte AES-256 master key from the user's macOS Keychain.
// A new key is created ONLY when allowCreate is true AND macOS Keychain explicitly reports
// errSecItemNotFound (exit code 44) — never on timeout, locked keychain, or user denial.
// The key is piped via `security -i` stdin so it never appears in process argv (`ps`).
func getKeychainKey(allowCreate bool) ([]byte, error) {
	keychainMu.Lock()
	defer keychainMu.Unlock()
	if len(keychainKey) == 32 {
		cp := make([]byte, 32)
		copy(cp, keychainKey)
		return cp, nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/bin/security", "find-generic-password",
		"-s", keychainService, "-a", keychainAccount, "-w").Output()
	if err == nil {
		rawHex := strings.TrimSpace(string(out))
		decoded, decErr := hex.DecodeString(rawHex)
		if decErr != nil || len(decoded) != 32 {
			return nil, errors.New("повреждённый мастер-ключ HopGlass в macOS Keychain")
		}
		keychainKey = decoded
		cp := make([]byte, 32)
		copy(cp, keychainKey)
		return cp, nil
	}

	var exitErr *exec.ExitError
	isNotFound := errors.As(err, &exitErr) && exitErr.ExitCode() == secExitItemNotFound
	if !isNotFound {
		return nil, fmt.Errorf("нет доступа к macOS Keychain (разблокируйте связку ключей): %w", err)
	}
	if !allowCreate {
		return nil, errors.New("мастер-ключ HopGlass не найден в macOS Keychain — сохраните пароль заново")
	}

	newKey := make([]byte, 32)
	if _, rErr := io.ReadFull(rand.Reader, newKey); rErr != nil {
		return nil, fmt.Errorf("не удалось сгенерировать ключ Keychain: %w", rErr)
	}
	hexKey := hex.EncodeToString(newKey)

	// Pass command via stdin to `security -i` without `-U` so existing keys can never be overwritten
	// and the secret never appears in `ps` command-line arguments.
	ctx2, cancel2 := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel2()
	addCmd := exec.CommandContext(ctx2, "/usr/bin/security", "-i")
	addCmd.Stdin = strings.NewReader(fmt.Sprintf("add-generic-password -s %s -a %s -w %s\n", keychainService, keychainAccount, hexKey))
	if addOut, addErr := addCmd.CombinedOutput(); addErr != nil {
		return nil, fmt.Errorf("не удалось сохранить мастер-ключ в macOS Keychain: %v (%s)", addErr, strings.TrimSpace(string(addOut)))
	}
	keychainKey = newKey
	cp := make([]byte, 32)
	copy(cp, keychainKey)
	return cp, nil
}

// ProtectBytes encrypts raw bytes for the current macOS user using a Keychain-backed AES-256-GCM key.
func ProtectBytes(plain []byte) ([]byte, error) {
	if len(plain) == 0 {
		return nil, nil
	}
	key, err := getKeychainKey(true)
	if err != nil {
		return nil, err
	}
	return SealAESGCM(key, plain)
}

// UnprotectBytes decrypts bytes produced by ProtectBytes on macOS.
func UnprotectBytes(cipherData []byte) ([]byte, error) {
	if len(cipherData) == 0 {
		return nil, nil
	}
	key, err := getKeychainKey(false)
	if err != nil {
		return nil, err
	}
	return OpenAESGCM(key, cipherData)
}

// ProtectString encrypts a UTF-8 secret into a "kc:<base64>" string safe to save in settings.json.
func ProtectString(secret string) (string, error) {
	if secret == "" {
		return "", nil
	}
	key, err := getKeychainKey(true)
	if err != nil {
		return "", err
	}
	return ProtectStringWithKey(key, keychainPrefix, secret)
}

// UnprotectString decrypts a Keychain-backed secret back to plain UTF-8 text.
func UnprotectString(encoded string) (string, error) {
	if encoded == "" {
		return "", nil
	}
	if strings.HasPrefix(encoded, "dpapi:") {
		return "", errors.New("пароль был зашифрован на Windows (DPAPI) — введите его заново на macOS")
	}
	if !strings.HasPrefix(encoded, keychainPrefix) {
		return encoded, nil
	}
	key, err := getKeychainKey(false)
	if err != nil {
		return "", err
	}
	return UnprotectStringWithKey(key, keychainPrefix, encoded)
}

// EncryptRDPPassword is not supported on macOS because Windows App / Microsoft Remote Desktop
// does not decrypt Windows DPAPI "password 51" blobs; passwords are never written in plaintext to .rdp files.
func EncryptRDPPassword(_ string) (string, error) {
	return "", errors.New("формат DPAPI password 51 поддерживается только на Windows")
}
