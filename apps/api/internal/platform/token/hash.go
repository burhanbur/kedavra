package token

import (
	"crypto/sha256"
	"encoding/hex"
)

// HashID returns the non-reversible registry representation of a JWT ID.
func HashID(id string) string {
	digest := sha256.Sum256([]byte(id))
	return hex.EncodeToString(digest[:])
}
