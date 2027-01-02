package configaudit

import (
	"regexp"
	"strings"
)

var (
	sensitiveEnvKeyMarkers = []string{
		"PASSWORD", "PASSWD", "PASS", "SECRET", "PRIVATE", "TOKEN", "API_KEY",
		"APIKEY", "APP_KEY", "AUTH", "JWT", "CREDENTIAL", "DSN", "DATABASE_URL",
		"REDIS_URL", "SMTP", "SALT", "COOKIE_KEY", "ACCESS_KEY", "CLIENT_SECRET",
		"WEBHOOK", "ENCRYPTION_KEY", "MASTER_KEY", "SIGNING_KEY",
	}

	inlineSecretURLRe = regexp.MustCompile(`(?i)\b(mysql|postgres|postgresql|redis|mongodb|amqp)://[^\s'"` + "`" + `]+`)
	bearerRe          = regexp.MustCompile(`(?i)(authorization\s*[:=]\s*bearer\s+)[^\s;"']+`)
)

func isSensitiveEnvKey(key string) bool {
	upper := strings.ToUpper(strings.TrimSpace(key))
	if upper == "" {
		return false
	}
	for _, m := range sensitiveEnvKeyMarkers {
		if strings.Contains(upper, m) {
			return true
		}
	}
	// Match generic *_KEY endings except harmless public flags like APP_KEY already caught above
	if strings.HasSuffix(upper, "_KEY") && !strings.HasPrefix(upper, "PUBLIC_") {
		return true
	}
	return false
}

// DoubleRedactEnv parses KEY=VALUE lines and guarantees sensitive values are ALWAYS stripped
// server-side before analysis. Returns safe map[UPPER_KEY]SAFE_VALUE and count of values redacted.
// Note: SAFE_VALUE is "[REDACTED]" for any sensitive key that had a non-empty raw value.
func DoubleRedactEnv(raw string) (map[string]string, int) {
	out := make(map[string]string)
	redactedCount := 0
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		trimmed = strings.TrimPrefix(trimmed, "export ")
		k, v, ok := strings.Cut(trimmed, "=")
		if !ok {
			continue
		}
		key := strings.ToUpper(strings.TrimSpace(k))
		if key == "" {
			continue
		}
		val := strings.TrimSpace(v)
		val = strings.Trim(val, `"'`)

		if isSensitiveEnvKey(key) {
			if val == "" {
				out[key] = ""
			} else if strings.EqualFold(val, "[REDACTED]") || strings.EqualFold(val, "REDACTED") || val == "<SET>" || val == "<REDACTED>" {
				out[key] = "[REDACTED]"
			} else {
				// Client forgot to redact a real secret value — drop immediately!
				out[key] = "[UNREDACTED_DROPPED]"
				redactedCount++
			}
			continue
		}
		// Even on non-sensitive keys, scrub inline URL credentials or Bearer tokens.
		if inlineSecretURLRe.MatchString(val) || bearerRe.MatchString(val) {
			out[key] = "[REDACTED]"
			redactedCount++
			continue
		}
		if len(val) > 200 {
			val = val[:200]
		}
		out[key] = val
	}
	return out, redactedCount
}

// RedactConfigText scrubs obvious credential URLs and Bearer headers from server/proxy configs.
func RedactConfigText(raw string) string {
	s := strings.ReplaceAll(raw, "\r\n", "\n")
	s = inlineSecretURLRe.ReplaceAllString(s, "${1}://[REDACTED]")
	s = bearerRe.ReplaceAllString(s, "${1}[REDACTED]")
	return s
}

func containsPrivateKeyMaterial(raw string) bool {
	upper := strings.ToUpper(raw)
	return strings.Contains(upper, "-----BEGIN ") && strings.Contains(upper, "PRIVATE KEY")
}
