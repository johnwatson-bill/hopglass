package netcore

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/ssh"
)

// SSHAgentSummary describes keys currently available from running SSH agents.
type SSHAgentSummary struct {
	PageantRunning bool
	PageantKeys    int
	OpenSSHRunning bool
	OpenSSHKeys    int
	KeyComments    []string
}

func ruKeysWord(n int) string {
	mod100 := n % 100
	mod10 := n % 10
	if mod100 >= 11 && mod100 <= 14 {
		return "ключей"
	}
	if mod10 == 1 {
		return "ключ"
	}
	if mod10 >= 2 && mod10 <= 4 {
		return "ключа"
	}
	return "ключей"
}

// SummaryText returns a concise human-readable badge string for the SSH toolbar.
func (s SSHAgentSummary) SummaryText() string {
	var parts []string
	if s.PageantRunning {
		parts = append(parts, fmt.Sprintf("Pageant: %d %s (авто)", s.PageantKeys, ruKeysWord(s.PageantKeys)))
	}
	if s.OpenSSHRunning {
		parts = append(parts, fmt.Sprintf("OpenSSH: %d %s (авто)", s.OpenSSHKeys, ruKeysWord(s.OpenSSHKeys)))
	}
	if len(parts) == 0 {
		return "SSH-агент не запущен"
	}
	return strings.Join(parts, " · ")
}

// TotalKeys returns the total number of keys loaded across all active agents.
func (s SSHAgentSummary) TotalKeys() int {
	return s.PageantKeys + s.OpenSSHKeys
}

// LoadSSHKeyFile parses an OpenSSH, PEM, or PuTTY (.ppk v2/v3) private key file.
func LoadSSHKeyFile(path, passphrase string) (ssh.Signer, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if bytes.HasPrefix(bytes.TrimSpace(raw), []byte("PuTTY-User-Key-File-")) {
		return parsePuTTYPPK(raw, passphrase)
	}
	if signer, err := ssh.ParsePrivateKey(raw); err == nil {
		return signer, nil
	} else if passphrase != "" {
		return ssh.ParsePrivateKeyWithPassphrase(raw, []byte(passphrase))
	} else {
		return nil, err
	}
}

// loadDefaultSSHKeys checks standard ~/.ssh/id_{ed25519,rsa,ecdsa} files quietly.
func loadDefaultSSHKeys(passphrase string) []ssh.Signer {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return nil
	}
	var out []ssh.Signer
	for _, name := range []string{"id_ed25519", "id_rsa", "id_ecdsa"} {
		p := filepath.Join(home, ".ssh", name)
		if s, err := LoadSSHKeyFile(p, passphrase); err == nil {
			out = append(out, s)
		}
	}
	return out
}

// parsePuTTYPPK decodes PuTTY .ppk format version 2 and version 3 (unencrypted or AES-256-CBC encrypted).
// Supports ssh-ed25519, ssh-rsa, and ecdsa-sha2-nistp256/384/521.
func parsePuTTYPPK(raw []byte, passphrase string) (ssh.Signer, error) {
	text := strings.ReplaceAll(string(raw), "\r\n", "\n")
	lines := strings.Split(text, "\n")
	if len(lines) < 4 {
		return nil, errors.New("некорректный файл .ppk")
	}

	var (
		version    int
		algo       string
		encryption string
		kdf        string
		argonMem   uint32
		argonPass  uint32
		argonPar   uint8
		argonSalt  []byte
		pubB64     strings.Builder
		privB64    strings.Builder
	)

	i := 0
	for i < len(lines) {
		line := strings.TrimSpace(lines[i])
		i++
		if line == "" {
			continue
		}
		colon := strings.Index(line, ":")
		if colon < 0 {
			continue
		}
		key := strings.TrimSpace(line[:colon])
		val := strings.TrimSpace(line[colon+1:])

		switch key {
		case "PuTTY-User-Key-File-2":
			version = 2
			algo = val
		case "PuTTY-User-Key-File-3":
			version = 3
			algo = val
		case "Encryption":
			encryption = val
		case "Key-Derivation":
			kdf = val
		case "Argon2-Memory":
			n, _ := strconv.ParseUint(val, 10, 32)
			argonMem = uint32(n)
		case "Argon2-Passes":
			n, _ := strconv.ParseUint(val, 10, 32)
			argonPass = uint32(n)
		case "Argon2-Parallelism":
			n, _ := strconv.ParseUint(val, 10, 8)
			argonPar = uint8(n)
		case "Argon2-Salt":
			argonSalt = decodeHexBytes(val)
		case "Public-Lines":
			cnt, _ := strconv.Atoi(val)
			for j := 0; j < cnt && i < len(lines); j++ {
				pubB64.WriteString(strings.TrimSpace(lines[i]))
				i++
			}
		case "Private-Lines":
			cnt, _ := strconv.Atoi(val)
			for j := 0; j < cnt && i < len(lines); j++ {
				privB64.WriteString(strings.TrimSpace(lines[i]))
				i++
			}
		}
	}

	if version != 2 && version != 3 {
		return nil, errors.New("поддерживаются только PuTTY .ppk версии 2 и 3")
	}

	pubBlob, err := base64.StdEncoding.DecodeString(pubB64.String())
	if err != nil {
		return nil, fmt.Errorf("ppk public blob: %w", err)
	}
	privBlob, err := base64.StdEncoding.DecodeString(privB64.String())
	if err != nil {
		return nil, fmt.Errorf("ppk private blob: %w", err)
	}

	if encryption != "" && encryption != "none" {
		if encryption != "aes256-cbc" {
			return nil, fmt.Errorf("неподдерживаемое шифрование .ppk: %s", encryption)
		}
		if passphrase == "" {
			return nil, errors.New("файл .ppk зашифрован — введите passphrase в поле «Пароль»")
		}
		var aesKey, iv []byte
		if version == 2 {
			h1 := sha1.Sum(append([]byte{0, 0, 0, 0}, []byte(passphrase)...))
			h2 := sha1.Sum(append([]byte{0, 0, 0, 1}, []byte(passphrase)...))
			aesKey = append(h1[:], h2[:12]...)
			iv = make([]byte, 16)
		} else {
			if argonPar == 0 {
				argonPar = 1
			}
			var derived []byte
			switch strings.ToLower(kdf) {
			case "argon2id":
				derived = argon2.IDKey([]byte(passphrase), argonSalt, argonPass, argonMem, argonPar, 80)
			case "argon2i":
				derived = argon2.Key([]byte(passphrase), argonSalt, argonPass, argonMem, argonPar, 80)
			default:
				return nil, fmt.Errorf("неподдерживаемый KDF в .ppk v3: %s", kdf)
			}
			aesKey = derived[:32]
			iv = derived[32:48]
		}
		if len(privBlob)%aes.BlockSize != 0 {
			return nil, errors.New("повреждённый зашифрованный блок .ppk")
		}
		blk, err := aes.NewCipher(aesKey)
		if err != nil {
			return nil, err
		}
		plain := make([]byte, len(privBlob))
		cipher.NewCBCDecrypter(blk, iv).CryptBlocks(plain, privBlob)
		privBlob = plain
	}

	return buildSignerFromPPKBlobs(algo, pubBlob, privBlob)
}

func decodeHexBytes(s string) []byte {
	s = strings.TrimSpace(s)
	out := make([]byte, 0, len(s)/2)
	for i := 0; i+1 < len(s); i += 2 {
		v, err := strconv.ParseUint(s[i:i+2], 16, 8)
		if err == nil {
			out = append(out, byte(v))
		}
	}
	return out
}

func readSSHString(r *bytes.Reader) ([]byte, error) {
	var n uint32
	if err := binary.Read(r, binary.BigEndian, &n); err != nil {
		return nil, err
	}
	if n > 65536 {
		return nil, errors.New("неверный пароль или повреждённый ключ .ppk")
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func buildSignerFromPPKBlobs(algo string, pubBlob, privBlob []byte) (ssh.Signer, error) {
	pubR := bytes.NewReader(pubBlob)
	privR := bytes.NewReader(privBlob)

	pubAlgoBytes, err := readSSHString(pubR)
	if err != nil {
		return nil, err
	}
	if algo == "" {
		algo = string(pubAlgoBytes)
	}

	switch algo {
	case "ssh-ed25519":
		pubKeyBytes, err := readSSHString(pubR)
		if err != nil || len(pubKeyBytes) != ed25519.PublicKeySize {
			return nil, errors.New("некорректный открытый ключ Ed25519 в .ppk")
		}
		seed, err := readSSHString(privR)
		if err != nil || len(seed) != ed25519.SeedSize {
			return nil, errors.New("неверный пароль или некорректный закрытый ключ Ed25519 в .ppk")
		}
		priv := ed25519.NewKeyFromSeed(seed)
		return ssh.NewSignerFromKey(priv)

	case "ssh-rsa":
		eBytes, err1 := readSSHString(pubR)
		nBytes, err2 := readSSHString(pubR)
		if err1 != nil || err2 != nil {
			return nil, errors.New("некорректный открытый ключ RSA в .ppk")
		}
		dBytes, err3 := readSSHString(privR)
		pBytes, err4 := readSSHString(privR)
		qBytes, err5 := readSSHString(privR)
		if err3 != nil || err4 != nil || err5 != nil {
			return nil, errors.New("неверный пароль или некорректный закрытый ключ RSA в .ppk")
		}
		key := &rsa.PrivateKey{
			PublicKey: rsa.PublicKey{
				N: new(big.Int).SetBytes(nBytes),
				E: int(new(big.Int).SetBytes(eBytes).Int64()),
			},
			D: new(big.Int).SetBytes(dBytes),
			Primes: []*big.Int{
				new(big.Int).SetBytes(pBytes),
				new(big.Int).SetBytes(qBytes),
			},
		}
		key.Precompute()
		if err := key.Validate(); err != nil {
			return nil, fmt.Errorf("ошибка проверки RSA .ppk (возможно неверный пароль): %w", err)
		}
		return ssh.NewSignerFromKey(key)

	case "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521":
		_, err1 := readSSHString(pubR)
		ptBytes, err2 := readSSHString(pubR)
		dBytes, err3 := readSSHString(privR)
		if err1 != nil || err2 != nil || err3 != nil {
			return nil, errors.New("неверный пароль или некорректный ключ ECDSA в .ppk")
		}
		var curve elliptic.Curve
		switch algo {
		case "ecdsa-sha2-nistp256":
			curve = elliptic.P256()
		case "ecdsa-sha2-nistp384":
			curve = elliptic.P384()
		case "ecdsa-sha2-nistp521":
			curve = elliptic.P521()
		}
		if len(ptBytes) == 0 {
			return nil, errors.New("некорректная точка ECDSA в .ppk")
		}
		byteLen := (curve.Params().BitSize + 7) / 8
		dInt := new(big.Int).SetBytes(dBytes)
		if len(dInt.Bytes()) > byteLen {
			return nil, errors.New("некорректная длина ключа ECDSA в .ppk")
		}
		padded := make([]byte, byteLen)
		dInt.FillBytes(padded)
		key, err := ecdsa.ParseRawPrivateKey(curve, padded)
		if err != nil {
			return nil, fmt.Errorf("некорректный ключ ECDSA в .ppk: %w", err)
		}
		return ssh.NewSignerFromKey(key)

	default:
		return nil, fmt.Errorf("неподдерживаемый алгоритм ключа .ppk: %s", algo)
	}
}
