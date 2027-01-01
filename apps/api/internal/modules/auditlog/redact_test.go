package auditlog

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
)

type syntheticStruct struct {
	Secret string
}

func TestRedactMetadataAllowlist(t *testing.T) {
	rawJWT := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
	input := map[string]any{
		"hostname":     "app.example.ac.id",
		"method":       "dns_txt",
		"health_score": 88,
		"is_approved":  true,
		"count":        3,
		"unknown_key":  "SYNTHETIC_UNKNOWN_KEY_SECRET",
		"note":         "free text SYNTHETIC_FREE_TEXT_SECRET",
		"typed_map":    map[string]string{"password": "SYNTHETIC_TYPED_MAP_SECRET"},
		"struct_val":   syntheticStruct{Secret: "SYNTHETIC_STRUCT_SECRET"},
		"target_host":  map[string]string{"token": "SYNTHETIC_ALLOWED_KEY_TYPED_MAP_SECRET"},
		"rule_code":    "free text SYNTHETIC_ALLOWED_KEY_FREE_TEXT",
		"version":      "ghp_1234567890abcdefghijklmnop",
		"provider":     rawJWT,
		"check_key":    "postgres://admin:SYNTHETIC_DSN_PASS@db:5432/kedavra",
		"duration_ms":  math.NaN(),
	}

	got := RedactMetadata(input)
	encoded, err := json.Marshal(got)
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	raw := string(encoded)

	// Safe allowlisted fields preserved
	if got["hostname"] != "app.example.ac.id" || got["method"] != "dns_txt" || got["health_score"] != 88 || got["is_approved"] != true || got["count"] != 3 {
		t.Fatalf("safe allowlisted fields not preserved: %#v", got)
	}
	// Unknown keys dropped completely
	for _, dropped := range []string{"unknown_key", "note", "typed_map", "struct_val"} {
		if _, exists := got[dropped]; exists {
			t.Errorf("unknown key %q must be dropped, got %v", dropped, got[dropped])
		}
	}
	// Disallowed values on allowlisted keys redacted
	for _, key := range []string{"target_host", "rule_code", "version", "provider", "check_key", "duration_ms"} {
		if got[key] != redactedPlaceholder {
			t.Errorf("allowlisted key %q expected %s, got %#v", key, redactedPlaceholder, got[key])
		}
	}
	// Zero synthetic secrets appear anywhere in serialized payload
	for _, forbidden := range []string{
		"SYNTHETIC_UNKNOWN_KEY_SECRET",
		"SYNTHETIC_FREE_TEXT_SECRET",
		"SYNTHETIC_TYPED_MAP_SECRET",
		"SYNTHETIC_STRUCT_SECRET",
		"SYNTHETIC_ALLOWED_KEY_TYPED_MAP_SECRET",
		"SYNTHETIC_ALLOWED_KEY_FREE_TEXT",
		"SYNTHETIC_DSN_PASS",
		"ghp_1234567890",
		rawJWT,
	} {
		if strings.Contains(raw, forbidden) {
			t.Errorf("forbidden value %q leaked in metadata: %s", forbidden, raw)
		}
	}
}

func TestRedactMetadataEmptyAndNil(t *testing.T) {
	if len(RedactMetadata(nil)) != 0 {
		t.Fatal("expected empty map for nil input")
	}
	got := RedactMetadata(map[string]any{"hostname": nil})
	if val, ok := got["hostname"]; !ok || val != nil {
		t.Fatalf("expected nil preserved for allowlisted key, got %#v", got)
	}
}
