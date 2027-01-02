package notification_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/bmafazi/kedavra/apps/api/internal/modules/auditlog"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/notification"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/scan"
	platformcrypto "github.com/bmafazi/kedavra/apps/api/internal/platform/crypto"
	"github.com/bmafazi/kedavra/apps/api/internal/platform/safefetch"
	"github.com/google/uuid"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

type hookFakeDispatcher struct {
	scanIDs  []string
	notifIDs []string
}

func (d *hookFakeDispatcher) Dispatch(_ context.Context, taskType string, payload any) (string, error) {
	return d.DispatchWithID(context.Background(), taskType, "", payload)
}

func (d *hookFakeDispatcher) DispatchWithID(_ context.Context, taskType, _ string, payload any) (string, error) {
	switch taskType {
	case scan.TaskScanRun:
		if p, ok := payload.(scan.JobPayload); ok {
			d.scanIDs = append(d.scanIDs, p.ScanRunID)
		}
	case notification.TaskNotificationDeliver:
		if p, ok := payload.(notification.NotificationJobPayload); ok {
			d.notifIDs = append(d.notifIDs, p.DeliveryID)
		}
	}
	return "job-test", nil
}

type hookHighFindingCheck struct{}

func (hookHighFindingCheck) Key() string                   { return "hook_test_check" }
func (hookHighFindingCheck) SupportsProfile(_ string) bool { return true }
func (hookHighFindingCheck) Run(_ context.Context, _ scan.CheckInput) scan.CheckResult {
	return scan.CheckResult{
		Status:  scan.CheckStatusFailed,
		Summary: "synthetic high finding for hook test",
		Details: json.RawMessage(`{}`),
		Findings: []scan.FindingCandidate{
			{
				RuleCode:         "SYNTH_HOOK_HIGH",
				Category:         "headers",
				Severity:         scan.SeverityHigh,
				Title:            "Synthetic High Finding",
				SummaryPlain:     "Ringkasan sintetis",
				ImpactPlain:      "Dampak sintetis",
				RemediationSteps: "Perbaikan sintetis",
				Location:         "/",
				EvidenceRedacted: json.RawMessage(`{}`),
			},
		},
	}
}

func TestScanExecutePostCommitEnqueuesDeliveryOnce(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_DSN")
	if dsn == "" {
		t.Skip("TEST_DATABASE_DSN not set; skipping PostgreSQL integration test")
	}
	db, err := gorm.Open(postgres.Open(dsn), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	fixture := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer fixture.Close()
	u, err := url.Parse(fixture.URL)
	if err != nil {
		t.Fatal(err)
	}

	userID := uuid.New()
	assetID := uuid.New()
	suffix := strings.ReplaceAll(userID.String(), "-", "")[:8]
	if err := db.WithContext(ctx).Exec(
		`INSERT INTO users (id, name, username, email, password_hash, is_active) VALUES (?, 'HookTester', ?, ?, 'hash', true)`,
		userID, "hk_"+suffix, "hk_"+suffix+"@example.test",
	).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.WithContext(ctx).Exec(
		`INSERT INTO assets (id, name, base_url, hostname, environment, app_stack, proxy_type, criticality, verification_status, owner_id)
		 VALUES (?, 'Hook Asset', ?, ?, 'lab', 'other', 'nginx', 'high', 'verified', ?)`,
		assetID, fixture.URL, u.Hostname(), userID,
	).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = db.Exec("DELETE FROM audit_logs WHERE resource_id = ?", assetID)
		_ = db.Exec("DELETE FROM assets WHERE id = ?", assetID)
		_ = db.Exec("DELETE FROM users WHERE id = ?", userID)
	})

	auditSvc := auditlog.NewService(auditlog.NewRepository(db))
	cipher, err := platformcrypto.NewCipher(strings.Repeat("k", 32))
	if err != nil {
		t.Fatal(err)
	}
	disp := &hookFakeDispatcher{}
	notifSvc := notification.NewService(db, auditSvc, cipher, disp, nil, nil).
		WithAllowedSMTPHosts([]string{"127.0.0.1:2525"})

	// Also verify SMTP relay host:port allowlist is enforced on channel creation.
	if _, smtpErr := notifSvc.CreateChannel(ctx, notification.CreateChannelRequest{
		Name:        "Blocked Relay",
		ChannelType: "email",
		MinSeverity: "high",
		Config: notification.ChannelConfig{
			SMTPHost:  "unlisted.example.test",
			SMTPPort:  587,
			FromEmail: "sec@example.test",
			ToEmail:   "it@example.test",
		},
	}, userID, "127.0.0.1"); smtpErr == nil {
		t.Fatal("expected unallowlisted SMTP host to be rejected on CreateChannel")
	}
	if _, smtpErr := notifSvc.CreateChannel(ctx, notification.CreateChannelRequest{
		Name:        "Blocked Port",
		ChannelType: "email",
		MinSeverity: "high",
		Config: notification.ChannelConfig{
			SMTPHost:  "127.0.0.1",
			SMTPPort:  2526,
			FromEmail: "sec@example.test",
			ToEmail:   "it@example.test",
		},
	}, userID, "127.0.0.1"); smtpErr == nil {
		t.Fatal("expected allowed SMTP host with disallowed port to be rejected on CreateChannel")
	}

	ch, err := notifSvc.CreateChannel(ctx, notification.CreateChannelRequest{
		Name:        "Hook Telegram",
		ChannelType: "telegram",
		MinSeverity: "high",
		Config: notification.ChannelConfig{
			BotToken: "111222:SYNTH_HOOK_TOKEN",
			ChatID:   "555666777",
		},
	}, userID, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = notifSvc.DeleteChannel(context.Background(), ch.ID.String(), userID, "127.0.0.1") })

	labClient, err := safefetch.NewClient(safefetch.Config{
		Timeout:         3 * time.Second,
		MaxBodyBytes:    64 * 1024,
		MaxRedirects:    2,
		AllowLabTargets: true,
		LabAllowedHosts: []string{u.Host},
		Environment:     "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	scanSvc := scan.NewService(
		scan.NewRepository(db),
		auditSvc,
		disp,
		labClient,
		[]scan.ScannerCheck{hookHighFindingCheck{}},
		scan.ScanPolicy{
			Environment:     "test",
			AllowLabTargets: true,
			LabAllowedHosts: []string{u.Host},
		},
		nil,
	).WithOnCompleted(notifSvc.EnqueueForScanRun)

	run, err := scanSvc.Trigger(ctx, assetID.String(), scan.TriggerScanRequest{Profile: scan.ProfileSafe}, userID, "127.0.0.1")
	if err != nil {
		t.Fatalf("Trigger failed: %v", err)
	}
	if err := scanSvc.Execute(ctx, run.ID); err != nil {
		t.Fatalf("Execute #1 failed: %v", err)
	}

	var status string
	if err := db.WithContext(ctx).Raw(`SELECT status::text FROM scan_runs WHERE id = ?`, run.ID).Scan(&status).Error; err != nil {
		t.Fatal(err)
	}
	if status != scan.RunStatusCompleted {
		t.Fatalf("expected scan run completed, got %q", status)
	}

	var deliveryCount int64
	if err := db.WithContext(ctx).Raw(`SELECT COUNT(*) FROM notification_deliveries WHERE scan_run_id = ? AND channel_id = ?`, run.ID, ch.ID).Scan(&deliveryCount).Error; err != nil {
		t.Fatal(err)
	}
	if deliveryCount != 1 || len(disp.notifIDs) != 1 {
		t.Fatalf("expected 1 delivery row and 1 job after Execute #1, got rows=%d jobs=%d", deliveryCount, len(disp.notifIDs))
	}

	// Reprocessing the same completed scan job must NOT create duplicate deliveries or jobs.
	if err := scanSvc.Execute(ctx, run.ID); err != nil {
		t.Fatalf("Execute #2 (reprocess) returned unexpected error: %v", err)
	}
	if err := db.WithContext(ctx).Raw(`SELECT COUNT(*) FROM notification_deliveries WHERE scan_run_id = ? AND channel_id = ?`, run.ID, ch.ID).Scan(&deliveryCount).Error; err != nil {
		t.Fatal(err)
	}
	if deliveryCount != 1 || len(disp.notifIDs) != 1 {
		t.Fatalf("expected no duplicate delivery after reprocessed scan, got rows=%d jobs=%d", deliveryCount, len(disp.notifIDs))
	}
}
