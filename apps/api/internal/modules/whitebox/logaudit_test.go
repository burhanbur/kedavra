package whitebox

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/bmafazi/kedavra/apps/api/internal/modules/auditlog"
	platformcrypto "github.com/bmafazi/kedavra/apps/api/internal/platform/crypto"
	"github.com/google/uuid"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

func TestRedactLogLine_ScrubsSecretsAndPII(t *testing.T) {
	line := `10.0.0.1 - user@example.org "GET /login?token=SYNTH_TOK&password=SYNTH_PASS HTTP/1.1" 401 "Authorization: Bearer SYNTH_BEARER" "Cookie: session=SYNTH_COOKIE" ghp_SYNTHGH1234567890123456`
	clean, cnt := RedactLogLine(line)
	if cnt < 4 {
		t.Fatalf("expected >=4 redactions, got %d (%s)", cnt, clean)
	}
	for _, secret := range []string{"SYNTH_TOK", "SYNTH_PASS", "SYNTH_BEARER", "SYNTH_COOKIE", "user@example.org", "ghp_SYNTHGH1234567890123456"} {
		if strings.Contains(clean, secret) {
			t.Fatalf("secret/PII %q leaked after RedactLogLine: %s", secret, clean)
		}
	}
}

func TestAnalyzeLogs_DetectsWebshellAndAnomalies(t *testing.T) {
	lines := []string{
		`198.51.100.1 - - [02/Jan/2027:10:00:00 +0000] "GET /uploads/shell.php?cmd=id&token=SYNTH_QTOK HTTP/1.1" 200 123`,
		`198.51.100.2 - - [02/Jan/2027:10:00:01 +0000] "GET /search?q=1+union+select+1,2 HTTP/1.1" 404 50`,
		`198.51.100.3 - - [02/Jan/2027:10:00:02 +0000] "GET /../../.env HTTP/1.1" 403 10`,
		`198.51.100.4 - - [02/Jan/2027:10:00:03 +0000] "GET /xmlrpc.php HTTP/1.1" 404 10`,
	}
	for i := 0; i < 12; i++ {
		lines = append(lines, `198.51.100.9 - - [02/Jan/2027:10:01:00 +0000] "POST /wp-login.php HTTP/1.1" 401 10`)
	}
	res, hashHex, err := AnalyzeLogs([]byte(strings.Join(lines, "\n")), "access_log")
	if err != nil {
		t.Fatalf("AnalyzeLogs failed: %v", err)
	}
	if len(hashHex) != 64 || res.TotalLines != len(lines) {
		t.Fatalf("unexpected analysis header: hash=%s lines=%d", hashHex, res.TotalLines)
	}
	codes := map[string]bool{}
	for _, a := range res.Anomalies {
		codes[a.RuleCode] = true
	}
	for _, want := range []string{"log_webshell_probe", "log_sqli_pattern", "log_path_traversal", "log_rce_pattern", "log_bruteforce_login", "log_spam_bot_activity"} {
		if !codes[want] {
			t.Fatalf("expected anomaly %q in %+v", want, codes)
		}
	}
	b, _ := json.Marshal(res)
	if strings.Contains(string(b), "SYNTH_QTOK") {
		t.Fatalf("raw query token leaked into analysis result: %s", string(b))
	}
}

func TestLogAuditIntegration(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_DSN")
	if dsn == "" {
		t.Skip("TEST_DATABASE_DSN not set; skipping PostgreSQL integration test")
	}
	db, err := gorm.Open(postgres.Open(dsn), &gorm.Config{})
	if err != nil {
		t.Fatalf("open test db: %v", err)
	}
	userID := uuid.New()
	assetID := uuid.New()
	if err := db.Exec(`INSERT INTO users (id, name, username, email, password_hash, is_active) VALUES (?, 'LogTester', ?, ?, 'hash', true)`,
		userID, "lg_"+userID.String()[:8], "lg_"+userID.String()[:8]+"@example.test").Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Exec(`INSERT INTO assets (id, name, base_url, hostname, environment, app_stack, proxy_type, criticality, verification_status, owner_id)
		VALUES (?, 'Log Asset', 'https://log.example.test', 'log.example.test', 'production', 'laravel', 'nginx', 'high', 'verified', ?)`,
		assetID, userID).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Exec("UPDATE assets SET deleted_at = NOW() WHERE id = ?", assetID) })

	cipher, _ := platformcrypto.NewCipher(strings.Repeat("l", 32))
	svc := NewService(db, auditlog.NewService(auditlog.NewRepository(db)), cipher, nil)
	res, err := svc.AnalyzeLogUpload(context.Background(), assetID.String(), LogAuditRequest{
		InputType:        "access_log",
		Filename:         "access.log",
		Content:          `198.51.100.1 - - [02/Jan/2027:10:00:00 +0000] "GET /uploads/c99.php?token=SYNTH_LOG_SECRET HTTP/1.1" 200 123` + "\n",
		IsClientRedacted: false,
		PersistFindings:  true,
	}, userID, "127.0.0.1")
	if err != nil {
		t.Fatalf("AnalyzeLogUpload failed: %v", err)
	}
	if res.Status != "completed" || !res.WorkspacePurged || res.PersistedCount == 0 {
		t.Fatalf("unexpected log audit response: %+v", res)
	}
	var dbText string
	var purgedAt *string
	_ = db.Raw(`SELECT string_agg(title || ' ' || summary_plain, ' ') FROM findings WHERE asset_id = ? AND category = 'log_anomaly'`, assetID).Scan(&dbText)
	_ = db.Raw(`SELECT purged_at::text FROM whitebox_artifacts WHERE asset_id = ? ORDER BY created_at DESC LIMIT 1`, assetID).Scan(&purgedAt)
	if purgedAt == nil || strings.Contains(dbText, "SYNTH_LOG_SECRET") {
		t.Fatalf("unexpected DB persistence state: purgedAt=%v dbText=%q", purgedAt, dbText)
	}
}
