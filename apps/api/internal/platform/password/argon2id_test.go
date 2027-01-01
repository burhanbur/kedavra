package password

import (
	"errors"
	"strings"
	"testing"
)

func TestHashAndVerify(t *testing.T) {
	t.Parallel()

	hash, err := Hash("correct horse battery staple")
	if err != nil {
		t.Fatalf("Hash() error = %v", err)
	}
	if strings.Contains(hash, "correct horse") {
		t.Fatal("Hash() contains plaintext password")
	}

	matched, err := Verify("correct horse battery staple", hash)
	if err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
	if !matched {
		t.Fatal("Verify() = false, want true")
	}

	matched, err = Verify("wrong password", hash)
	if err != nil {
		t.Fatalf("Verify(wrong) error = %v", err)
	}
	if matched {
		t.Fatal("Verify(wrong) = true, want false")
	}
}

func TestVerifyRejectsMalformedHash(t *testing.T) {
	t.Parallel()

	matched, err := Verify("password", "$argon2id$invalid")
	if matched || !errors.Is(err, ErrInvalidHash) {
		t.Fatalf("Verify() = (%v, %v), want (false, ErrInvalidHash)", matched, err)
	}
}
