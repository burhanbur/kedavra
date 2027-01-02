package notification

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/bmafazi/kedavra/apps/api/internal/modules/auditlog"
	platformcrypto "github.com/bmafazi/kedavra/apps/api/internal/platform/crypto"
	"github.com/google/uuid"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

type fakeSender struct {
	sent []AlertMessage
	err  error
}

func (f *fakeSender) Send(_ context.Context, _ string, _ ChannelConfig, msg AlertMessage) error {
	if f.err != nil {
		return f.err
	}
	f.sent = append(f.sent, msg)
	return nil
}

type fakeDisp struct {
	ids []string
}

func (f *fakeDisp) Dispatch(_ context.Context, _ string, payload any) (string, error) {
	if jp, ok := payload.(NotificationJobPayload); ok {
		f.ids = append(f.ids, jp.DeliveryID)
	}
	return "job-n1", nil
}

func TestValidateWebhookURL_BlocksSSRFAndHTTP(t *testing.T) {
	for _, bad := range []string{
		"http://hooks.example.test/alert",
		"https://127.0.0.1/hook",
		"https://10.0.0.5/hook",
		"https://192.168.1.10/hook",
		"https://169.254.169.254/latest/meta-data",
		"https://localhost/hook",
		"https://user:pass@hooks.example.test/alert",
	} {
		if err := ValidateWebhookURL(bad); err == nil {
			t.Fatalf("expected webhook URL %q to be rejected", bad)
		}
	}
	if err := ValidateWebhookURL("https://hooks.example.test/kedavra"); err != nil {
		t.Fatalf("expected valid HTTPS webhook URL to pass: %v", err)
	}
}

func TestBuildPlainAlertMessage_AndSecretSanitization(t *testing.T) {
	msg := BuildPlainAlertMessage("Portal Utama", "portal.example.test", "critical", 1, 2, 3, true)
	if !strings.Contains(msg.Title, "judol/cloaking/defacement") || !strings.Contains(msg.Body, "1 kritis, 2 tinggi, 3 sedang") {
		t.Fatalf("unexpected alert message: %+v", msg)
	}
	errText := sanitizeDeliveryError(errors.New("dial failed for SYNTH_BOT_TOKEN_123 and SYNTH_WH_SECRET"), ChannelConfig{
		BotToken:     "SYNTH_BOT_TOKEN_123",
		SecretHeader: "SYNTH_WH_SECRET",
	})
	if strings.Contains(errText, "SYNTH_BOT_TOKEN_123") || strings.Contains(errText, "SYNTH_WH_SECRET") {
		t.Fatalf("secret leaked in sanitized delivery error: %s", errText)
	}
}

func TestNotificationIntegration(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_DSN")
	if dsn == "" {
		t.Skip("TEST_DATABASE_DSN not set; skipping PostgreSQL integration test")
	}
	db, err := gorm.Open(postgres.Open(dsn), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	userID := uuid.New()
	assetID := uuid.New()
	runID := uuid.New()
	if err := db.Exec(`INSERT INTO users (id, name, username, email, password_hash, is_active) VALUES (?, 'NotifTester', ?, ?, 'hash', true)`,
		userID, "nf_"+userID.String()[:8], "nf_"+userID.String()[:8]+"@example.test").Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Exec(`INSERT INTO assets (id, name, base_url, hostname, environment, app_stack, proxy_type, criticality, verification_status, owner_id)
		VALUES (?, 'Notif Asset', 'https://notif.example.test', 'notif.example.test', 'production', 'laravel', 'nginx', 'high', 'verified', ?)`,
		assetID, userID).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Exec(`INSERT INTO scan_runs (id, asset_id, mode, profile, status, target_url, critical_count, high_count, medium_count, created_by)
		VALUES (?, ?, 'black_box', 'safe', 'completed', 'https://notif.example.test', 1, 2, 0, ?)`,
		runID, assetID, userID).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Exec("UPDATE assets SET deleted_at = NOW() WHERE id = ?", assetID) })

	cipher, _ := platformcrypto.NewCipher(strings.Repeat("n", 32))
	sender := &fakeSender{}
	disp := &fakeDisp{}
	svc := NewService(db, auditlog.NewService(auditlog.NewRepository(db)), cipher, disp, sender, nil)

	ch, err := svc.CreateChannel(context.Background(), CreateChannelRequest{
		Name:        "Telegram Security",
		ChannelType: "telegram",
		MinSeverity: "high",
		Config: ChannelConfig{
			BotToken: "123456:SYNTH_TG_SECRET_TOKEN",
			ChatID:   "987654321",
		},
	}, userID, "127.0.0.1")
	if err != nil {
		t.Fatalf("CreateChannel failed: %v", err)
	}
	rawResp, _ := json.Marshal(ch)
	if strings.Contains(string(rawResp), "SYNTH_TG_SECRET_TOKEN") || strings.Contains(string(rawResp), "987654321") {
		t.Fatalf("secret leaked in masked channel response: %s", string(rawResp))
	}

	// Verify config_encrypted at rest is actually ciphertext.
	var storedCipher string
	_ = db.Raw(`SELECT config_encrypted FROM notification_channels WHERE id = ?`, ch.ID).Scan(&storedCipher)
	if strings.Contains(storedCipher, "SYNTH_TG_SECRET_TOKEN") {
		t.Fatalf("plaintext secret stored in config_encrypted!")
	}

	// Enqueue for scan run & test retry + eventual sent.
	count, err := svc.EnqueueForScanRun(context.Background(), runID)
	if err != nil || count != 1 || len(disp.ids) != 1 {
		t.Fatalf("expected 1 enqueued delivery, got count=%d err=%v ids=%v", count, err, disp.ids)
	}
	delID, _ := uuid.Parse(disp.ids[0])

	// Attempt 1 fails -> status failed, attempt_count=1, secret redacted.
	sender.err = errors.New("boom 123456:SYNTH_TG_SECRET_TOKEN")
	if err := svc.ProcessDelivery(context.Background(), delID); err == nil {
		t.Fatal("expected first attempt to fail")
	}
	var status string
	var attempts int
	var lastErr string
	_ = db.Raw(`SELECT status::text, attempt_count, COALESCE(last_error,'') FROM notification_deliveries WHERE id = ?`, delID).Row().Scan(&status, &attempts, &lastErr)
	if status != "failed" || attempts != 1 || strings.Contains(lastErr, "SYNTH_TG_SECRET_TOKEN") {
		t.Fatalf("unexpected failed delivery state: status=%s attempts=%d err=%q", status, attempts, lastErr)
	}

	// Attempt 2 succeeds -> status sent, attempt_count=2, last_error cleared.
	sender.err = nil
	if err := svc.ProcessDelivery(context.Background(), delID); err != nil {
		t.Fatalf("expected retry to succeed: %v", err)
	}
	_ = db.Raw(`SELECT status::text, attempt_count, COALESCE(last_error,'') FROM notification_deliveries WHERE id = ?`, delID).Row().Scan(&status, &attempts, &lastErr)
	if status != "sent" || attempts != 2 || lastErr != "" || len(sender.sent) != 1 {
		t.Fatalf("unexpected sent delivery state: status=%s attempts=%d err=%q sent=%d", status, attempts, lastErr, len(sender.sent))
	}

	// Repeat ProcessDelivery after sent -> idempotent no-op.
	if err := svc.ProcessDelivery(context.Background(), delID); err != nil || len(sender.sent) != 1 {
		t.Fatalf("expected idempotent no-op on already-sent delivery, sent=%d err=%v", len(sender.sent), err)
	}
	_ = svc.DeleteChannel(context.Background(), ch.ID.String(), userID, "127.0.0.1")
}
