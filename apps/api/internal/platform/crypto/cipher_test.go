package crypto

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

func TestParseKeyFormatsAndRejectsInvalid(t *testing.T) {
	raw32 := strings.Repeat("k", 32)
	hex64 := hex.EncodeToString([]byte(raw32))
	b64 := base64.StdEncoding.EncodeToString([]byte(raw32))

	for _, candidate := range []string{raw32, hex64, b64} {
		k, err := ParseKey(candidate)
		if err != nil || len(k) != KeyLength {
			t.Fatalf("ParseKey valid format failed: len=%d err=%v", len(k), err)
		}
	}
	for _, bad := range []string{"", "short", strings.Repeat("x", 31), strings.Repeat("x", 33), "not-base64-or-hex!!"} {
		if _, err := ParseKey(bad); !errors.Is(err, ErrInvalidKeyLength) {
			t.Fatalf("ParseKey(%q) expected ErrInvalidKeyLength, got %v", bad, err)
		}
	}
}

func TestCipherEncryptDecryptRoundTripAndTamperRejection(t *testing.T) {
	c1, err := NewCipher(strings.Repeat("a", 32))
	if err != nil {
		t.Fatalf("NewCipher c1 failed: %v", err)
	}
	c2, err := NewCipher(strings.Repeat("b", 32))
	if err != nil {
		t.Fatalf("NewCipher c2 failed: %v", err)
	}

	secret := "SYNTH_BEARER_SECRET_VALUE_12345"
	enc1, err := c1.Encrypt(secret)
	if err != nil {
		t.Fatalf("Encrypt 1 failed: %v", err)
	}
	enc2, err := c1.Encrypt(secret)
	if err != nil {
		t.Fatalf("Encrypt 2 failed: %v", err)
	}
	if enc1 == enc2 {
		t.Fatal("each Encrypt call must use a fresh random nonce")
	}
	if strings.Contains(enc1, secret) {
		t.Fatal("ciphertext must not contain plaintext secret")
	}
	got, err := c1.Decrypt(enc1)
	if err != nil || got != secret {
		t.Fatalf("Decrypt failed: got=%q err=%v", got, err)
	}
	if _, err := c2.Decrypt(enc1); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("wrong key must fail decryption, got %v", err)
	}

	// Tamper last byte of encoded payload.
	tampered := enc1[:len(enc1)-1] + "A"
	if tampered == enc1 {
		tampered = enc1[:len(enc1)-1] + "B"
	}
	if _, err := c1.Decrypt(tampered); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("tampered ciphertext must fail decryption, got %v", err)
	}
	if _, err := c1.Encrypt(""); !errors.Is(err, ErrEmptyPlaintext) {
		t.Fatalf("empty plaintext must be rejected, got %v", err)
	}
}
