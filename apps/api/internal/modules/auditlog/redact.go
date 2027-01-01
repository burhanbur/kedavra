package auditlog

import (
	"fmt"
	"regexp"
	"strings"
)

const (
	redactedPlaceholder = "[REDACTED]"
	maxRedactDepth      = 8
	maxStringLen        = 512
)

var sensitiveKeyTokens = []string{
	"password",
	"passwd",
	"pwd",
	"secret",
	"token",
	"authorization",
	"authheader",
	"cookie",
	"apikey",
	"appkey",
	"accesskey",
	"privatekey",
	"signingkey",
	"jwt",
	"credential",
	"sessionid",
	"dsn",
	"envraw",
	"smtppass",
	"bottoken",
	"bearer",
}

var (
	bearerPattern = regexp.MustCompile(`(?i)\b(bearer)\s+[a-z0-9\-._~+/]+=*`)
	jwtPattern    = regexp.MustCompile(`\beyJ[a-zA-Z0-9_-]{8,}\.[a-zA-Z0-9_-]{8,}\.[a-zA-Z0-9_-]{8,}\b`)
	dsnPassPat    = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://[^:/\s@]+:)([^@\s]+)(@)`)
	patPattern    = regexp.MustCompile(`\b(gh[pousr]_[A-Za-z0-9_]{16,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}|sk-[A-Za-z0-9_-]{16,})\b`)
)

// RedactMetadata returns a sanitized deep copy of metadata safe for persistence in audit_logs.
func RedactMetadata(input map[string]any) map[string]any {
	if len(input) == 0 {
		return map[string]any{}
	}
	return redactMap(input, 0)
}

func redactMap(input map[string]any, depth int) map[string]any {
	if depth >= maxRedactDepth {
		return map[string]any{"_truncated": redactedPlaceholder}
	}
	out := make(map[string]any, len(input))
	for k, v := range input {
		if isSensitiveKey(k) {
			out[k] = redactedPlaceholder
			continue
		}
		out[k] = redactValue(v, depth+1)
	}
	return out
}

func redactValue(v any, depth int) any {
	if v == nil {
		return nil
	}
	if depth >= maxRedactDepth {
		return redactedPlaceholder
	}
	switch val := v.(type) {
	case map[string]any:
		return redactMap(val, depth)
	case []any:
		out := make([]any, len(val))
		for i, item := range val {
			out[i] = redactValue(item, depth+1)
		}
		return out
	case []string:
		out := make([]string, len(val))
		for i, item := range val {
			out[i] = redactString(item)
		}
		return out
	case string:
		return redactString(val)
	case bool, int, int8, int16, int32, int64,
		uint, uint8, uint16, uint32, uint64,
		float32, float64:
		return val
	default:
		return redactString(fmt.Sprint(val))
	}
}

func redactString(raw string) string {
	s := bearerPattern.ReplaceAllString(raw, "$1 "+redactedPlaceholder)
	s = jwtPattern.ReplaceAllString(s, redactedPlaceholder)
	s = dsnPassPat.ReplaceAllString(s, "${1}"+redactedPlaceholder+"${3}")
	s = patPattern.ReplaceAllString(s, redactedPlaceholder)
	if len([]rune(s)) > maxStringLen {
		return string([]rune(s)[:maxStringLen]) + "...[truncated]"
	}
	return s
}

func isSensitiveKey(key string) bool {
	normalized := strings.ToLower(key)
	normalized = strings.ReplaceAll(normalized, "_", "")
	normalized = strings.ReplaceAll(normalized, "-", "")
	normalized = strings.ReplaceAll(normalized, ".", "")
	normalized = strings.ReplaceAll(normalized, " ", "")
	for _, token := range sensitiveKeyTokens {
		if strings.Contains(normalized, token) {
			return true
		}
	}
	return false
}
