package configaudit

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/bmafazi/kedavra/apps/api/internal/modules/auditlog"
	"github.com/google/uuid"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

func TestConfigAuditZeroSecretPersistenceIntegration(t *testing.T) {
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
	if err := db.Exec(`INSERT INTO users (id, name, username, email, password_hash, is_active) VALUES (?, 'CfgTester', ?, ?, 'hash', true)`,
		userID, "cf_"+userID.String()[:8], "cf_"+userID.String()[:8]+"@example.test").Error; err != nil {
		t.Fatalf("seed user: %v", err)
	}
	if err := db.Exec(`INSERT INTO assets (id, name, base_url, hostname, environment, app_stack, proxy_type, criticality, verification_status, owner_id)
		VALUES (?, 'Laravel HAProxy', 'https://lv.example.test', 'lv.example.test', 'production', 'laravel', 'haproxy', 'high', 'verified', ?)`,
		assetID, userID).Error; err != nil {
		t.Fatalf("seed asset: %v", err)
	}
	t.Cleanup(func() { _ = db.Exec("UPDATE assets SET deleted_at = NOW() WHERE id = ?", assetID) })

	svc := NewService(NewRepository(db), auditlog.NewService(auditlog.NewRepository(db)))

	// Forbidden file extension rejected
	if _, err := svc.Audit(context.Background(), assetID.String(), AuditRequest{
		InputType: InputTypeEnvRedacted, Filename: "backup.sql", Content: "SELECT 1;",
	}, userID, "127.0.0.1"); err == nil {
		t.Fatal(".sql file must be rejected")
	}

	// Synthetic raw secret NEVER enters response, findings, or audit_logs
	res, err := svc.Audit(context.Background(), assetID.String(), AuditRequest{
		InputType:        InputTypeEnvRedacted,
		Filename:         ".env",
		Content:          "APP_DEBUG=true\nDB_PASSWORD=SYNTH_DB_NEVER_STORE\nAPP_KEY=base64:SYNTH_KEY_NEVER_STORE\n",
		IsClientRedacted: false,
		PersistFindings:  true,
	}, userID, "127.0.0.1")
	if err != nil {
		t.Fatalf("Audit failed: %v", err)
	}
	if res.PersistedCount == 0 || res.RedactedKeyCount != 2 {
		t.Fatalf("unexpected audit counts: %+v", res)
	}

	resJSON, _ := json.Marshal(res)
	var dbFindings, dbAudits string
	_ = db.Raw(`SELECT string_agg(title || ' ' || summary_plain || ' ' || remediation_steps, ' ') FROM findings WHERE asset_id = ?`, assetID).Scan(&dbFindings)
	_ = db.Raw(`SELECT string_agg(metadata::text, ' ') FROM audit_logs WHERE resource_id = ?`, assetID).Scan(&dbAudits)
	combined := string(resJSON) + " " + dbFindings + " " + dbAudits
	for _, secret := range []string{"SYNTH_DB_NEVER_STORE", "SYNTH_KEY_NEVER_STORE"} {
		if strings.Contains(combined, secret) {
			t.Fatalf("synthetic secret %q leaked into response or DB: %s", secret, combined)
		}
	}
}
