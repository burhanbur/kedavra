package scan

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"github.com/google/uuid"
)

// FindingFingerprint returns a deterministic SHA-256 hex digest identifying
// (asset_id, normalized rule_code, trimmed location) for finding deduplication.
func FindingFingerprint(assetID uuid.UUID, ruleCode, location string) string {
	canonical := strings.Join([]string{
		assetID.String(),
		strings.ToLower(strings.TrimSpace(ruleCode)),
		strings.TrimSpace(location),
	}, "|")
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:])
}
