// Package crypto provides reusable AES-256-GCM authenticated encryption for
// server-side secrets (grey-box auth profiles, repository tokens, alert webhooks).
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
)

const (
	KeyLength      = 32
	cipherPrefix   = "v1:"
	MaskedSentinel = "[tersimpan - terenkripsi]"
)

var (
	ErrInvalidKeyLength = errors.New("master encryption key harus tepat 32 byte (raw 32 char, 64 hex, atau base64 32 byte)")
	ErrEmptyPlaintext   = errors.New("nilai rahasia tidak boleh kosong")
	ErrDecryptFailed    = errors.New("gagal mendekripsi secret")
)

// ParseKey accepts a 32-byte raw key, 64-char hex key, or base64-encoded 32-byte key.
func ParseKey(raw string) ([]byte, error) {
	if raw == "" {
		return nil, ErrInvalidKeyLength
	}
	if len(raw) == KeyLength {
		key := make([]byte, KeyLength)
		copy(key, raw)
		return key, nil
	}
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) == KeyLength*2 {
		if decoded, err := hex.DecodeString(trimmed); err == nil && len(decoded) == KeyLength {
			return decoded, nil
		}
	}
	if decoded, err := base64.StdEncoding.DecodeString(trimmed); err == nil && len(decoded) == KeyLength {
		return decoded, nil
	}
	return nil, ErrInvalidKeyLength
}

// Cipher wraps an AES-256-GCM AEAD instance.
type Cipher struct {
	aead cipher.AEAD
}

func NewCipher(rawKey string) (*Cipher, error) {
	key, err := ParseKey(rawKey)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("init aes cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("init gcm: %w", err)
	}
	return &Cipher{aead: aead}, nil
}

// Encrypt seals plaintext using AES-256-GCM with a fresh random nonce per call.
func (c *Cipher) Encrypt(plaintext string) (string, error) {
	if c == nil || c.aead == nil {
		return "", ErrInvalidKeyLength
	}
	if plaintext == "" {
		return "", ErrEmptyPlaintext
	}
	nonce := make([]byte, c.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("generate nonce: %w", err)
	}
	sealed := c.aead.Seal(nonce, nonce, []byte(plaintext), nil)
	return cipherPrefix + base64.StdEncoding.EncodeToString(sealed), nil
}

// Decrypt authenticates and opens a value produced by Encrypt without exposing key or ciphertext.
func (c *Cipher) Decrypt(encoded string) (string, error) {
	if c == nil || c.aead == nil {
		return "", ErrDecryptFailed
	}
	if !strings.HasPrefix(encoded, cipherPrefix) {
		return "", ErrDecryptFailed
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(encoded, cipherPrefix))
	if err != nil {
		return "", ErrDecryptFailed
	}
	nonceSize := c.aead.NonceSize()
	if len(raw) < nonceSize+c.aead.Overhead() {
		return "", ErrDecryptFailed
	}
	nonce, ciphertext := raw[:nonceSize], raw[nonceSize:]
	plain, err := c.aead.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return "", ErrDecryptFailed
	}
	return string(plain), nil
}
