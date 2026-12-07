package platform

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"
)

// SealAESGCM encrypts plain bytes using AES-256-GCM with a fresh random 12-byte nonce.
// Output format: [12-byte nonce || ciphertext || 16-byte auth tag].
func SealAESGCM(key32 []byte, plain []byte) ([]byte, error) {
	if len(key32) != 32 {
		return nil, fmt.Errorf("неверная длина ключа AES-256: %d байт", len(key32))
	}
	if len(plain) == 0 {
		return nil, nil
	}
	block, err := aes.NewCipher(key32)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("ошибка генерации nonce: %w", err)
	}
	return gcm.Seal(nonce, nonce, plain, nil), nil
}

// OpenAESGCM decrypts and authenticates bytes produced by SealAESGCM.
func OpenAESGCM(key32 []byte, blob []byte) ([]byte, error) {
	if len(key32) != 32 {
		return nil, fmt.Errorf("неверная длина ключа AES-256: %d байт", len(key32))
	}
	if len(blob) == 0 {
		return nil, nil
	}
	block, err := aes.NewCipher(key32)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	ns := gcm.NonceSize()
	if len(blob) < ns+gcm.Overhead() {
		return nil, errors.New("повреждённые зашифрованные данные (слишком короткий блок)")
	}
	nonce, ct := blob[:ns], blob[ns:]
	plain, err := gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		return nil, errors.New("не удалось расшифровать пароль (неверный ключ или повреждённые данные)")
	}
	return plain, nil
}

// ProtectStringWithKey encrypts secret with AES-256-GCM and encodes it as "<prefix><base64>".
func ProtectStringWithKey(key32 []byte, prefix, secret string) (string, error) {
	if secret == "" {
		return "", nil
	}
	enc, err := SealAESGCM(key32, []byte(secret))
	if err != nil {
		return "", err
	}
	return prefix + base64.StdEncoding.EncodeToString(enc), nil
}

// UnprotectStringWithKey decrypts a string produced by ProtectStringWithKey.
func UnprotectStringWithKey(key32 []byte, prefix, encoded string) (string, error) {
	if encoded == "" {
		return "", nil
	}
	if !strings.HasPrefix(encoded, prefix) {
		return "", errors.New("неподдерживаемый формат зашифрованного секрета")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(encoded, prefix))
	if err != nil {
		return "", fmt.Errorf("ошибка base64 при расшифровке секрета: %w", err)
	}
	plain, err := OpenAESGCM(key32, raw)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

// EscapeAppleScript escapes backslashes, quotes, and control line breaks for AppleScript string literals.
func EscapeAppleScript(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return s
}
