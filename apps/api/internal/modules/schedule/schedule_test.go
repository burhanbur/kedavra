package schedule

import (
	"context"
	"errors"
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
	bases := []time.Time{
		time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC),
		time.Date(2027, 1, 2, 23, 55, 0, 0, time.UTC),
		time.Date(2027, 6, 15, 0, 12, 0, 0, time.UTC),
	}

	for _, base := range bases {
		// Valid schedules must remain accepted regardless of submission time.
		for _, good := range []string{
			"*/15 * * * *",
			"*/30 * * * *",
			"50,5 0,1 * * *",
			"0 * * * *",
			"0 2 * * *",
			"0 3 * * 1",
			"0,59 23 * * 0",
		} {
			if _, err := ValidateCronAndNext(good, base); err != nil {
				t.Fatalf("expected valid cron %q at %v to pass, got %v", good, base, err)
			}
		}

		// Burst patterns (intra-hour, cross-hour, cross-midnight) must always be rejected.
		for _, bad := range []string{
			"",
			"@hourly",
			"0 2 * *",
			"* * * * *",
			"*/5 * * * *",
			"*/10 * * * *",
			"*/14 * * * *",
			"1,5 * * * *",
			"0,59 * * * *",
			"55,5 * * * *",
			"50,4 0,1 * * *",
			"0,59 23,0 * * *",
			"99 2 * * *",
		} {
			if _, err := ValidateCronAndNext(bad, base); err == nil {
				t.Fatalf("expected cron %q at %v to be rejected", bad, base)
			}
		}
	}

	base := bases[0]
	next, err := ValidateCronAndNext("*/15 * * * *", base)
	if err != nil || !next.Equal(time.Date(2027, 1, 2, 10, 15, 0, 0, time.UTC)) {
		t.Fatalf("unexpected next for */15: %v (err=%v)", next, err)
	}
	daily, err := ValidateCronAndNext("0 2 * * *", base)
	if err != nil || !daily.Equal(time.Date(2027, 1, 3, 2, 0, 0, 0, time.UTC)) {
		t.Fatalf("unexpected next for daily: %v (err=%v)", daily, err)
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

	// Blocker 2: is_enabled=false on POST must persist false in DB with NULL next_run_at and never dispatch.
	falseVal := false
	disabledSched, err := svc.Create(context.Background(), verifiedAssetID.String(), CreateScheduleRequest{
		CronExpr:  "0 2 * * *",
		Profile:   "passive",
		IsEnabled: &falseVal,
	}, userID, "127.0.0.1")
	if err != nil {
		t.Fatalf("Create disabled schedule failed: %v", err)
	}
	if disabledSched.IsEnabled || disabledSched.NextRunAt != nil {
		t.Fatalf("expected disabled response with nil next_run_at, got %+v", disabledSched)
	}
	var dbEnabled bool
	var dbNext *time.Time
	if err := db.Raw(`SELECT is_enabled, next_run_at FROM scan_schedules WHERE id = ?`, disabledSched.ID).Row().Scan(&dbEnabled, &dbNext); err != nil {
		t.Fatal(err)
	}
	if dbEnabled || dbNext != nil {
		t.Fatalf("expected DB row is_enabled=false & next_run_at=NULL, got enabled=%v next=%v", dbEnabled, dbNext)
	}
	sDisabled, err := svc.DispatchDue(context.Background(), now.Add(48*time.Hour))
	if err != nil || sDisabled.Dispatched != 0 || len(disp.tasks) != 0 {
		t.Fatalf("disabled schedule must not dispatch, got %+v err=%v tasks=%d", sDisabled, err, len(disp.tasks))
	}
	_ = svc.Delete(context.Background(), verifiedAssetID.String(), disabledSched.ID.String(), userID, "127.0.0.1")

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

	// Next due slot while previous run is still FRESH queued -> must skip cleanly without duplicate run.
	s3, err := svc.DispatchDue(context.Background(), time.Date(2027, 1, 2, 10, 40, 0, 0, time.UTC))
	if err != nil || s3.Dispatched != 0 {
		t.Fatalf("expected no early dispatch, got %+v err=%v", s3, err)
	}
	// Force next_run_at due at 10:35 (only 5 min after queued run created at 10:30:05).
	_ = db.Exec(`UPDATE scan_runs SET created_at = ? WHERE asset_id = ?`, time.Date(2027, 1, 2, 10, 59, 0, 0, time.UTC), verifiedAssetID)
	sFreshSkip, err := svc.DispatchDue(context.Background(), time.Date(2027, 1, 2, 11, 0, 5, 0, time.UTC))
	if err != nil || sFreshSkip.Dispatched != 0 || sFreshSkip.Skipped != 1 || len(disp.tasks) != 1 {
		t.Fatalf("expected fresh queued run skip, got summary=%+v err=%v tasks=%d", sFreshSkip, err, len(disp.tasks))
	}

	// Blocker 3a: stale orphaned queued run (> 15m old, started_at IS NULL) must be recovered to failed
	// so future schedules proceed without duplicate enqueue.
	_ = db.Exec(`UPDATE scan_runs SET created_at = ?, started_at = NULL WHERE asset_id = ? AND status = 'queued'`,
		time.Date(2027, 1, 2, 10, 40, 0, 0, time.UTC), verifiedAssetID)
	recoveryTime := time.Date(2027, 1, 2, 11, 30, 5, 0, time.UTC)
	sRecovered, err := svc.DispatchDue(context.Background(), recoveryTime)
	if err != nil || sRecovered.Dispatched != 1 || len(disp.tasks) != 2 {
		t.Fatalf("expected stale queued recovery + 1 dispatch, got summary=%+v err=%v tasks=%d", sRecovered, err, len(disp.tasks))
	}
	var failedRecovered int64
	_ = db.Raw(`SELECT COUNT(*) FROM scan_runs WHERE asset_id = ? AND status = 'failed' AND finished_at IS NOT NULL`, verifiedAssetID).Scan(&failedRecovered)
	if failedRecovered != 1 {
		t.Fatalf("expected 1 stale queued run marked failed, got %d", failedRecovered)
	}
	// Repeating immediately after recovery -> must NOT double enqueue.
	sNoDup, err := svc.DispatchDue(context.Background(), recoveryTime)
	if err != nil || sNoDup.Dispatched != 0 || len(disp.tasks) != 2 {
		t.Fatalf("expected 0 duplicate dispatch after recovery, got %+v err=%v tasks=%d", sNoDup, err, len(disp.tasks))
	}

	// Blocker 3b: enqueue failure marks the newly created run failed immediately instead of leaving it queued.
	disp.err = errors.New("redis unavailable")
	_ = db.Exec(`UPDATE scan_runs SET status = 'completed' WHERE asset_id = ? AND status = 'queued'`, verifiedAssetID)
	failTime := time.Date(2027, 1, 2, 12, 0, 5, 0, time.UTC)
	sFail, err := svc.DispatchDue(context.Background(), failTime)
	if err != nil || sFail.Failed != 1 || sFail.Dispatched != 0 {
		t.Fatalf("expected enqueue failure count=1 with clean markFailed, got summary=%+v err=%v", sFail, err)
	}
	var queuedAfterFail int64
	var totalFailed int64
	_ = db.Raw(`SELECT COUNT(*) FROM scan_runs WHERE asset_id = ? AND status = 'queued'`, verifiedAssetID).Scan(&queuedAfterFail)
	_ = db.Raw(`SELECT COUNT(*) FROM scan_runs WHERE asset_id = ? AND status = 'failed'`, verifiedAssetID).Scan(&totalFailed)
	if queuedAfterFail != 0 || totalFailed != 2 {
		t.Fatalf("expected 0 stuck queued and 2 failed runs, got queued=%d failed=%d", queuedAfterFail, totalFailed)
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
	if nullCount != 3 {
		t.Fatalf("expected 3 scan_runs.schedule_id set to NULL on delete, got %d", nullCount)
	}
}
