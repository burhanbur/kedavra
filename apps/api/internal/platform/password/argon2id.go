package password

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"
)

const (
	algorithm       = "argon2id"
	version         = 19
	memory          = 64 * 1024
	iterations      = 3
	parallelism     = 2
	saltLength      = 16
	keyLength       = 32
	encodedSections = 6
)

var ErrInvalidHash = errors.New("invalid Argon2id hash")

type parameters struct {
	memory      uint32
	iterations  uint32
	parallelism uint8
}

// Hash returns a versioned Argon2id encoded password hash.
func Hash(plainText string) (string, error) {
	if plainText == "" {
		return "", fmt.Errorf("password must not be empty")
	}

	salt := make([]byte, saltLength)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generate password salt: %w", err)
	}

	hash := argon2.IDKey([]byte(plainText), salt, iterations, memory, parallelism, keyLength)
	encoder := base64.RawStdEncoding
	return fmt.Sprintf("$%s$v=%d$m=%d,t=%d,p=%d$%s$%s",
		algorithm,
		version,
		memory,
		iterations,
		parallelism,
		encoder.EncodeToString(salt),
		encoder.EncodeToString(hash),
	), nil
}

// Verify compares a plaintext password with an encoded Argon2id hash.
func Verify(plainText, encodedHash string) (bool, error) {
	params, salt, expected, err := decode(encodedHash)
	if err != nil {
		return false, err
	}

	actual := argon2.IDKey([]byte(plainText), salt, params.iterations, params.memory, params.parallelism, uint32(len(expected)))
	return subtle.ConstantTimeCompare(actual, expected) == 1, nil
}

func decode(encodedHash string) (parameters, []byte, []byte, error) {
	parts := strings.Split(encodedHash, "$")
	if len(parts) != encodedSections || parts[0] != "" || parts[1] != algorithm {
		return parameters{}, nil, nil, ErrInvalidHash
	}

	var hashVersion int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &hashVersion); err != nil || hashVersion != version {
		return parameters{}, nil, nil, ErrInvalidHash
	}

	var params parameters
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &params.memory, &params.iterations, &params.parallelism); err != nil {
		return parameters{}, nil, nil, ErrInvalidHash
	}
	if params.memory < 8*1024 || params.memory > 1024*1024 || params.iterations < 1 || params.iterations > 10 || params.parallelism < 1 || params.parallelism > 16 {
		return parameters{}, nil, nil, ErrInvalidHash
	}

	encoder := base64.RawStdEncoding
	salt, err := encoder.DecodeString(parts[4])
	if err != nil || len(salt) < 16 || len(salt) > 64 {
		return parameters{}, nil, nil, ErrInvalidHash
	}
	expected, err := encoder.DecodeString(parts[5])
	if err != nil || len(expected) < 16 || len(expected) > 64 {
		return parameters{}, nil, nil, ErrInvalidHash
	}
	return params, salt, expected, nil
}
