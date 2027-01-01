package auditlog

import (
	"encoding/json"
	"strings"
	"testing"
)

type syntheticStruct struct {
	Secret string
}

func TestRedactMetadataSchemaValidation(t *testing.T) {
	input := map[string]any{
		// Valid schema-conforming values
		"method":       "dns_txt",
		"environment":  "production",
		"app_stack":    "laravel",
		"proxy_type":   "haproxy",
		"severity":     "high",
		"health_score": 88,
		"count":        uint(3),
		"is_approved":  true,

		// Dynamic untrusted identifiers & unknown keys (must be dropped)
		"hostname":        "app.example.ac.id",
		"target_host":     "internal.example.local",
		"role_code":       "SYNTHETIC_ROLE_SECRET",
		"permission_code": "assets.read",
		"rule_code":       "SYNTHETIC_RULE_SECRET",
		"model_name":      "SYNTHETIC_MODEL_SECRET",
		"unknown_key":     "SYNTHETIC_UNKNOWN_SECRET",
		"typed_map":       map[string]string{"password": "SYNTHETIC_TYPED_MAP_SECRET"},
		"struct_val":      syntheticStruct{Secret: "SYNTHETIC_STRUCT_SECRET"},

		// Single-token synthetic secrets & wrong types on known fields (must become [REDACTED])
		"status":         "SYNTHETIC_ENUM_SECRET",
		"category":       map[string]string{"token": "SYNTHETIC_MAP_ON_ENUM_SECRET"},
		"findings_count": "SYNTHETIC_NUMERIC_SECRET",
		"port":           70000,
		"duration_ms":    float64(12.5),
		"is_active":      "SYNTHETIC_BOOL_SECRET",
	}

	got := RedactMetadata(input)
	encoded, err := json.Marshal(got)
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	raw := string(encoded)

	// Valid values preserved
	if got["method"] != "dns_txt" || got["environment"] != "production" || got["app_stack"] != "laravel" ||
		got["proxy_type"] != "haproxy" || got["severity"] != "high" || got["health_score"] != int64(88) ||
		got["count"] != int64(3) || got["is_approved"] != true {
		t.Fatalf("valid schema fields not preserved: %#v", got)
	}

	// Dynamic identifiers & unknown keys dropped completely
	for _, dropped := range []string{
		"hostname", "target_host", "role_code", "permission_code",
		"rule_code", "model_name", "unknown_key", "typed_map", "struct_val",
	} {
		if _, exists := got[dropped]; exists {
			t.Errorf("key %q must be dropped, got %#v", dropped, got[dropped])
		}
	}

	// Invalid enum, numeric, and bool values redacted
	for _, redactedKey := range []string{"status", "category", "findings_count", "port", "duration_ms", "is_active"} {
		if got[redactedKey] != redactedPlaceholder {
			t.Errorf("field %q expected %s, got %#v", redactedKey, redactedPlaceholder, got[redactedKey])
		}
	}

	// Zero synthetic secrets leak anywhere
	for _, forbidden := range []string{
		"SYNTHETIC_ROLE_SECRET",
		"SYNTHETIC_RULE_SECRET",
		"SYNTHETIC_MODEL_SECRET",
		"SYNTHETIC_UNKNOWN_SECRET",
		"SYNTHETIC_TYPED_MAP_SECRET",
		"SYNTHETIC_STRUCT_SECRET",
		"SYNTHETIC_ENUM_SECRET",
		"SYNTHETIC_MAP_ON_ENUM_SECRET",
		"SYNTHETIC_NUMERIC_SECRET",
		"SYNTHETIC_BOOL_SECRET",
	} {
		if strings.Contains(raw, forbidden) {
			t.Errorf("synthetic secret %q leaked in metadata: %s", forbidden, raw)
		}
	}
}

func TestRedactMetadataEmptyAndNil(t *testing.T) {
	if len(RedactMetadata(nil)) != 0 {
		t.Fatal("expected empty map for nil input")
	}
	got := RedactMetadata(map[string]any{"method": nil})
	if val, ok := got["method"]; !ok || val != nil {
		t.Fatalf("expected nil preserved for known key, got %#v", got)
	}
}
