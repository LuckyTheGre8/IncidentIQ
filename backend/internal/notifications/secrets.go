package notifications

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
)

// ErrSecretKeyMissing indicates notification credential encryption/decryption was requested without a key.
var ErrSecretKeyMissing = errors.New("notification secret encryption key is not configured")

// SecretBox encrypts and decrypts notification destination credentials using AES-256-GCM.
type SecretBox struct {
	key []byte
}

// NewSecretBox constructs a SecretBox from a non-empty passphrase or raw key material.
func NewSecretBox(rawKey string) (*SecretBox, error) {
	trimmed := strings.TrimSpace(rawKey)
	if trimmed == "" {
		return nil, ErrSecretKeyMissing
	}
	sum := sha256.Sum256([]byte(trimmed))
	return &SecretBox{key: sum[:]}, nil
}

// Encrypt seals plaintext using AES-256-GCM with a random 96-bit nonce and returns a v1 base64 envelope.
func (b *SecretBox) Encrypt(plaintext string) (string, error) {
	if b == nil || len(b.key) != 32 {
		return "", ErrSecretKeyMissing
	}
	if plaintext == "" {
		return "", nil
	}
	block, err := aes.NewCipher(b.key)
	if err != nil {
		return "", fmt.Errorf("create cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("create gcm: %w", err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("generate nonce: %w", err)
	}
	sealed := gcm.Seal(nonce, nonce, []byte(plaintext), nil)
	return "v1:" + base64.StdEncoding.EncodeToString(sealed), nil
}

// Decrypt opens a v1 AES-256-GCM envelope.
func (b *SecretBox) Decrypt(ciphertext string) (string, error) {
	if ciphertext == "" {
		return "", nil
	}
	if b == nil || len(b.key) != 32 {
		return "", ErrSecretKeyMissing
	}
	if !strings.HasPrefix(ciphertext, "v1:") {
		return "", errors.New("unsupported secret ciphertext format")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(ciphertext, "v1:"))
	if err != nil {
		return "", fmt.Errorf("decode ciphertext: %w", err)
	}
	block, err := aes.NewCipher(b.key)
	if err != nil {
		return "", fmt.Errorf("create cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("create gcm: %w", err)
	}
	if len(raw) < gcm.NonceSize() {
		return "", errors.New("malformed ciphertext payload")
	}
	nonce, data := raw[:gcm.NonceSize()], raw[gcm.NonceSize():]
	plain, err := gcm.Open(nil, nonce, data, nil)
	if err != nil {
		return "", fmt.Errorf("decrypt destination secret: %w", err)
	}
	return string(plain), nil
}

// MaskSecret returns a safe redacted preview suitable for UI/API responses and audit metadata.
func MaskSecret(channel, secret string) string {
	trimmed := strings.TrimSpace(secret)
	if trimmed == "" {
		return ""
	}
	if channel == ChannelSlackWebhook {
		if parsed, err := url.Parse(trimmed); err == nil && parsed.Host != "" {
			return fmt.Sprintf("%s://%s/***", parsed.Scheme, parsed.Host)
		}
	}
	if len(trimmed) <= 4 {
		return "****"
	}
	return "****" + trimmed[len(trimmed)-4:]
}
