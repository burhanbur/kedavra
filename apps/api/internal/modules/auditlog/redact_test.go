package auditlog

import (
	"strings"
	"testing"
)

func TestRedactMetadata(t *testing.T) {
	rawJWT := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
	input := map[string]any{
		"hostname":    "example.ac.id",
		"DB_PASSWORD": "super-secret-password",
		"app_key":     "base64:secretappkey",
		"X-Api-Key":   "abc123",
		"nested": map[string]any{
			"refresh_token": "tok-123",
			"safe_flag":     true,
			"message":       "Authorization: Bearer my-live-token",
			"dsn":           "postgres://admin:p4ss@db:5432/kedavra",
			"note":          "raw jwt " + rawJWT,
			"gh_note":       "leaked ghp_1234567890abcdefghijklmnop",
		},
		"items": []any{
			map[string]any{"cookie": "session=xyz", "status": 200},
			"postgres://user:secretpass@localhost:5432/app",
		},
		"long_text": strings.Repeat("a", maxStringLen+50),
	}

	got := RedactMetadata(input)

	// Verify safe fields preserved
	if got["hostname"] != "example.ac.id" {
		t.Fatalf("hostname changed: %v", got["hostname"])
	}
	// Verify sensitive keys redacted
	for _, key := range []string{"DB_PASSWORD", "app_key", "X-Api-Key"} {
		if got[key] != redactedPlaceholder {
			t.Errorf("key %s not redacted: %v", key, got[key])
		}
	}
	nested := got["nested"].(map[string]any)
	if nested["refresh_token"] != redactedPlaceholder {
		t.Errorf("nested refresh_token not redacted: %v", nested["refresh_token"])
	}
	if nested["dsn"] != redactedPlaceholder {
		t.Errorf("nested dsn not redacted: %v", nested["dsn"])
	}
	if nested["safe_flag"] != true {
		t.Errorf("safe_flag changed: %v", nested["safe_flag"])
	}
	if strings.Contains(nested["message"].(string), "my-live-token") {
		t.Errorf("bearer token leaked: %v", nested["message"])
	}
	if strings.Contains(nested["note"].(string), rawJWT) {
		t.Errorf("JWT leaked: %v", nested["note"])
	}
	if strings.Contains(nested["gh_note"].(string), "ghp_1234567890") {
		t.Errorf("PAT leaked: %v", nested["gh_note"])
	}
	items := got["items"].([]any)
	if items[0].(map[string]any)["cookie"] != redactedPlaceholder {
		t.Errorf("slice cookie not redacted: %v", items[0])
	}
	if strings.Contains(items[1].(string), "secretpass") {
		t.Errorf("slice DSN password leaked: %v", items[1])
	}
	if !strings.HasSuffix(got["long_text"].(string), "...[truncated]") {
		t.Errorf("long_text not truncated")
	}
	// Verify original input map was not mutated
	if input["DB_PASSWORD"] != "super-secret-password" {
		t.Errorf("original input map mutated")
	}
}

func TestRedactMetadataEmptyAndDeep(t *testing.T) {
	if len(RedactMetadata(nil)) != 0 {
		t.Fatal("expected empty map for nil input")
	}
	deep := map[string]any{"leaf": "ok"}
	for i := 0; i < maxRedactDepth+3; i++ {
		deep = map[string]any{"next": deep}
	}
	res := RedactMetadata(deep)
	if res == nil {
		t.Fatal("expected non-nil redacted map")
	}
}
