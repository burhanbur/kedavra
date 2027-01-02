package auditlog

import (
	"strings"
)

const redactedPlaceholder = "[REDACTED]"

type fieldValidator func(any) any

var (
	statusValues = stringSet(
		"unverified", "pending", "verified", "failed", "expired",
		"queued", "running", "completed", "cancelled",
		"open", "in_progress", "resolved", "accepted_risk", "false_positive",
		"not_started", "pass", "fail", "not_applicable",
		"draft", "purged", "skipped", "sent",
	)
	verificationStatusValues = stringSet("unverified", "pending", "verified", "failed")
	verificationMethodValues = stringSet("dns_txt", "http_well_known", "meta_tag")
	environmentValues        = stringSet("production", "staging", "development", "lab")
	appStackValues           = stringSet("laravel", "go_fiber", "react", "wordpress", "ojs", "codeigniter3", "express", "other")
	proxyTypeValues          = stringSet("none", "nginx", "apache2", "haproxy", "cloudflare", "other")
	profileValues            = stringSet("passive", "safe", "standard", "active")
	modeValues               = stringSet("black_box", "grey_box", "white_box")
	sourceValues             = stringSet("automated", "manual")
	severityValues           = stringSet("critical", "high", "medium", "low", "info")
	categoryValues           = stringSet(
		"access_control", "config", "supply_chain", "tls", "headers", "exposure",
		"auth", "integrity", "error_handling", "secret_leak", "log_anomaly",
		"judol", "cloaking", "redirect", "defacement", "vuln",
	)
	ecosystemValues   = stringSet("npm", "composer", "go", "pip")
	formatValues      = stringSet("markdown", "html", "pdf")
	providerValues    = stringSet("ollama", "github", "gitlab", "gitea", "generic")
	channelTypeValues = stringSet("telegram", "email", "webhook")
	inputTypeValues   = stringSet(
		"env_redacted", "server_config", "proxy_config",
		"access_log", "app_log", "lockfile", "source_zip", "source_git",
	)
)

// metadataFieldValidators strictly defines the allowed audit_logs metadata fields,
// their expected Go types, and closed value sets or numeric ranges.
// Dynamic untrusted identifiers (e.g., arbitrary hostnames, role names, model strings)
// and free text are intentionally excluded.
var metadataFieldValidators = map[string]fieldValidator{
	"method":              enumValidator(verificationMethodValues),
	"status":              enumValidator(statusValues),
	"previous_status":     enumValidator(statusValues),
	"new_status":          enumValidator(statusValues),
	"verification_status": enumValidator(verificationStatusValues),
	"environment":         enumValidator(environmentValues),
	"app_stack":           enumValidator(appStackValues),
	"proxy_type":          enumValidator(proxyTypeValues),
	"profile":             enumValidator(profileValues),
	"mode":                enumValidator(modeValues),
	"source":              enumValidator(sourceValues),
	"severity":            enumValidator(severityValues),
	"category":            enumValidator(categoryValues),
	"ecosystem":           enumValidator(ecosystemValues),
	"format":              enumValidator(formatValues),
	"provider":            enumValidator(providerValues),
	"channel_type":        enumValidator(channelTypeValues),
	"input_type":          enumValidator(inputTypeValues),
	"health_score":        intRangeValidator(0, 100),
	"port":                intRangeValidator(1, 65535),
	"count":               intRangeValidator(0, 1_000_000),
	"total":               intRangeValidator(0, 1_000_000),
	"findings_count":      intRangeValidator(0, 1_000_000),
	"attempt_count":       intRangeValidator(0, 1_000_000),
	"duration_ms":         intRangeValidator(0, 86_400_000),
	"size_bytes":          intRangeValidator(0, 10_737_418_240),
	"is_active":           boolValidator,
	"is_enabled":          boolValidator,
	"is_approved":         boolValidator,
	"is_client_redacted":    boolValidator,
	"deterministic_task_id": boolValidator,
}

// RedactMetadata returns a sanitized copy containing only schema-validated fields.
// Unknown keys (including dynamic untrusted identifiers) are dropped.
// Disallowed types or values on known keys are replaced with [REDACTED].
func RedactMetadata(input map[string]any) map[string]any {
	out := make(map[string]any)
	for rawKey, rawVal := range input {
		key := strings.ToLower(strings.TrimSpace(rawKey))
		validate, ok := metadataFieldValidators[key]
		if !ok {
			continue
		}
		if rawVal == nil {
			out[key] = nil
			continue
		}
		out[key] = validate(rawVal)
	}
	return out
}

func stringSet(values ...string) map[string]struct{} {
	set := make(map[string]struct{}, len(values))
	for _, v := range values {
		set[v] = struct{}{}
	}
	return set
}

func enumValidator(allowed map[string]struct{}) fieldValidator {
	return func(v any) any {
		s, ok := v.(string)
		if !ok {
			return redactedPlaceholder
		}
		normalized := strings.ToLower(strings.TrimSpace(s))
		if _, exists := allowed[normalized]; !exists {
			return redactedPlaceholder
		}
		return normalized
	}
}

func intRangeValidator(minVal, maxVal int64) fieldValidator {
	return func(v any) any {
		var n int64
		switch val := v.(type) {
		case int:
			n = int64(val)
		case int8:
			n = int64(val)
		case int16:
			n = int64(val)
		case int32:
			n = int64(val)
		case int64:
			n = val
		case uint:
			if uint64(val) > uint64(maxVal) {
				return redactedPlaceholder
			}
			n = int64(val)
		case uint8:
			n = int64(val)
		case uint16:
			n = int64(val)
		case uint32:
			n = int64(val)
		case uint64:
			if val > uint64(maxVal) {
				return redactedPlaceholder
			}
			n = int64(val)
		default:
			return redactedPlaceholder
		}
		if n < minVal || n > maxVal {
			return redactedPlaceholder
		}
		return n
	}
}

func boolValidator(v any) any {
	b, ok := v.(bool)
	if !ok {
		return redactedPlaceholder
	}
	return b
}
