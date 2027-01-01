package auditlog

import (
	"math"
	"regexp"
	"strings"
)

const (
	redactedPlaceholder = "[REDACTED]"
	maxSafeTokenLen     = 120
)

// allowedMetadataKeys strictly limits audit_logs metadata to known safe fields.
// Any key outside this set is dropped so arbitrary keys or free text never reach storage.
var allowedMetadataKeys = map[string]struct{}{
	"method":              {},
	"status":              {},
	"previous_status":     {},
	"new_status":          {},
	"environment":         {},
	"app_stack":           {},
	"proxy_type":          {},
	"profile":             {},
	"mode":                {},
	"source":              {},
	"severity":            {},
	"category":            {},
	"verification_status": {},
	"rule_code":           {},
	"check_key":           {},
	"ecosystem":           {},
	"format":              {},
	"provider":            {},
	"model_name":          {},
	"channel_type":        {},
	"input_type":          {},
	"hostname":            {},
	"target_host":         {},
	"role_code":           {},
	"permission_code":     {},
	"count":               {},
	"total":               {},
	"findings_count":      {},
	"duration_ms":         {},
	"health_score":        {},
	"is_active":           {},
	"is_enabled":          {},
	"is_approved":         {},
	"is_client_redacted":  {},
	"size_bytes":          {},
	"port":                {},
	"attempt_count":       {},
	"version":             {},
}

var (
	// Only compact identifier/enum/hostname/version tokens are allowed (no whitespace or free text).
	safeTokenPattern = regexp.MustCompile(`^[A-Za-z0-9._:-]+$`)
	jwtPattern       = regexp.MustCompile(`eyJ[a-zA-Z0-9_-]{8,}\.[a-zA-Z0-9_-]{8,}\.[a-zA-Z0-9_-]{8,}`)
	patPattern       = regexp.MustCompile(`(gh[pousr]_[A-Za-z0-9_]{16,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}|sk-[A-Za-z0-9_-]{16,})`)
)

// RedactMetadata returns a sanitized copy containing only allowlisted keys and known-safe primitive values.
// Unknown keys, free-text strings, nested maps/slices, structs, and arbitrary types are never persisted or stringified.
func RedactMetadata(input map[string]any) map[string]any {
	out := make(map[string]any)
	for rawKey, rawVal := range input {
		key := strings.ToLower(strings.TrimSpace(rawKey))
		if _, ok := allowedMetadataKeys[key]; !ok {
			continue
		}
		if rawVal == nil {
			out[key] = nil
			continue
		}
		out[key] = sanitizeAllowedValue(rawVal)
	}
	return out
}

func sanitizeAllowedValue(v any) any {
	switch val := v.(type) {
	case bool, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64:
		return val
	case float32:
		if math.IsNaN(float64(val)) || math.IsInf(float64(val), 0) {
			return redactedPlaceholder
		}
		return val
	case float64:
		if math.IsNaN(val) || math.IsInf(val, 0) {
			return redactedPlaceholder
		}
		return val
	case string:
		trimmed := strings.TrimSpace(val)
		if trimmed == "" || len(trimmed) > maxSafeTokenLen {
			return redactedPlaceholder
		}
		if !safeTokenPattern.MatchString(trimmed) || jwtPattern.MatchString(trimmed) || patPattern.MatchString(trimmed) {
			return redactedPlaceholder
		}
		return trimmed
	default:
		// Never stringify unknown types (typed maps, slices, structs, pointers, errors).
		return redactedPlaceholder
	}
}
