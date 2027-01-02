package schedule

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/bmafazi/kedavra/apps/api/internal/modules/auditlog"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/scan"
	"github.com/google/uuid"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

type fakeDispatcher struct {
	tasks []scan.JobPayload
	err   error
}

func (f *fakeDispatcher) Dispatch(_ context.Context, _ string, payload any) (string, error) {
	if f.err != nil {
		return "", f.err
	}
	if jp, ok := payload.(scan.JobPayload); ok {
		f.tasks = append(f.tasks, jp)
	}
	return "job-1", nil
}

func TestValidateCronAndNext(t *testing.T) {
	base := time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC)

	next, err := ValidateCronAndNext("*/15 * * * *", base)
	if err != nil {
		t.Fatalf("expected */15 to pass: %v", err)
	}
	want := time.Date(2027, 1, 2, 10, 15, 0, 0, time.UTC)
	if !next.Equal(want) {
		t.Fatalf("expected next=%v, got %v", want, next)
	}

	daily, err := ValidateCronAndNext("0 2 * * *", base)
	if err != nil {
		t.Fatalf("expected daily cron to pass: %v", err)
	}
	if !daily.Equal(time.Date(2027, 1, 3, 2, 0, 0, 0, time.UTC)) {
		t.Fatalf("unexpected daily next: %v", daily)
	}

	for _, bad := range []string{
		"",
		"@hourly",
		"0 2 * *",
		"* * * * *",
		"*/5 * * * *",
		"*/10 * * * *",
		"1,5 * * * *",
		"99 2 * * *",
	} {
		if _, err := ValidateCronAndNext(bad, base); err == nil {
			t.Fatalf("expected cron %q to be rejected", bad)
		}
	}
}

func TestScheduleIntegration(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_DSN")
	if dsn == "" {
		t.Skip("TEST_DATABASE_DSN not set; skipping PostgreSQL integration test")
	}
	db, err := gorm.Open(postgres.Open(dsn), &gorm.Config{})
	if err != nil {
		t.Fatalf("open test db: %v", err)
	}
	userID := uuid.New()
	verifiedAssetID := uuid.New()
	unverifiedAssetID := uuid.New()
	if err := db.Exec(`INSERT INTO users (id, name, username, email, password_hash, is_active) VALUES (?, 'SchedTester', ?, ?, 'hash', true)`,
		userID, "sc_"+userID.String()[:8], "sc_"+userID.String()[:8]+"@example.test").Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Exec(`INSERT INTO assets (id, name, base_url, hostname, environment, app_stack, proxy_type, criticality, verification_status, owner_id)
		VALUES (?, 'Verified Asset', 'https://sched.example.test', 'sched.example.test', 'production', 'laravel', 'nginx', 'high', 'verified', ?)`,
		verifiedAssetID, userID).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Exec(`INSERT INTO assets (id, name, base_url, hostname, environment, app_stack, proxy_type, criticality, verification_status, owner_id)
		VALUES (?, 'Unverified Asset', 'https://unv.example.test', 'unv.example.test', 'production', 'laravel', 'nginx', 'high', 'unverified', ?)`,
		unverifiedAssetID, userID).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = db.Exec("UPDATE assets SET deleted_at = NOW() WHERE id IN (?, ?)", verifiedAssetID, unverifiedAssetID)
	})

	disp := &fakeDispatcher{}
	svc := NewService(db, auditlog.NewService(auditlog.NewRepository(db)), disp, scan.ScanPolicy{Environment: "production"}, nil)
	now := time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC)
	svc.now = func() time.Time { return now }

	// Unverified asset and active profile must be blocked.
	if _, err := svc.Create(context.Background(), unverifiedAssetID.String(), CreateScheduleRequest{CronExpr: "0 2 * * *", Profile: "passive"}, userID, "127.0.0.1"); err == nil {
		t.Fatal("expected unverified asset schedule to be rejected")
	}
	if _, err := svc.Create(context.Background(), verifiedAssetID.String(), CreateScheduleRequest{CronExpr: "0 2 * * *", Profile: "active"}, userID, "127.0.0.1"); err == nil {
		t.Fatal("expected active profile schedule to be rejected")
	}

	created, err := svc.Create(context.Background(), verifiedAssetID.String(), CreateScheduleRequest{CronExpr: "*/30 * * * *", Profile: "safe"}, userID, "127.0.0.1")
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}
	if created.NextRunAt == nil || !created.NextRunAt.Equal(time.Date(2027, 1, 2, 10, 30, 0, 0, time.UTC)) {
		t.Fatalf("unexpected next_run_at: %+v", created.NextRunAt)
	}

	// First dispatch at due time -> enqueues exactly 1 run and advances next_run_at.
	dueTime := time.Date(2027, 1, 2, 10, 30, 5, 0, time.UTC)
	s1, err := svc.DispatchDue(context.Background(), dueTime)
	if err != nil || s1.Dispatched != 1 || len(disp.tasks) != 1 {
		t.Fatalf("expected 1 dispatch, got summary=%+v err=%v tasks=%d", s1, err, len(disp.tasks))
	}
	// Repeating immediately -> must NOT double enqueue.
	s2, err := svc.DispatchDue(context.Background(), dueTime)
	if err != nil || s2.Dispatched != 0 || len(disp.tasks) != 1 {
		t.Fatalf("expected 0 duplicate dispatch, got summary=%+v err=%v tasks=%d", s2, err, len(disp.tasks))
	}

	// Next due slot while previous scan is still queued -> must skip cleanly without duplicate run.
	s3, err := svc.DispatchDue(context.Background(), time.Date(2027, 1, 2, 11, 0, 5, 0, time.UTC))
	if err != nil || s3.Dispatched != 0 || s3.Skipped != 1 || len(disp.tasks) != 1 {
		t.Fatalf("expected active-scan skip, got summary=%+v err=%v tasks=%d", s3, err, len(disp.tasks))
	}

	// Update + disable clears next_run_at; Delete removes schedule.
	disabled := false
	updated, err := svc.Update(context.Background(), verifiedAssetID.String(), created.ID.String(), UpdateScheduleRequest{IsEnabled: &disabled}, userID, "127.0.0.1")
	if err != nil || updated.IsEnabled || updated.NextRunAt != nil {
		t.Fatalf("unexpected disable result: %+v err=%v", updated, err)
	}
	if err := svc.Delete(context.Background(), verifiedAssetID.String(), created.ID.String(), userID, "127.0.0.1"); err != nil {
		t.Fatalf("Delete failed: %v", err)
	}
	// Verify scan_runs.schedule_id was set NULL by ON DELETE SET NULL FK.
	var nullCount int64
	_ = db.Raw(`SELECT COUNT(*) FROM scan_runs WHERE asset_id = ? AND schedule_id IS NULL`, verifiedAssetID).Scan(&nullCount)
	if nullCount != 1 {
		t.Fatalf("expected scan_runs.schedule_id set to NULL on delete, got %d", nullCount)
	}
}
