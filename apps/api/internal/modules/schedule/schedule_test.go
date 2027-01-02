package schedule

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/bmafazi/kedavra/apps/api/internal/config"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/auditlog"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/scan"
	"github.com/bmafazi/kedavra/apps/api/internal/platform/queue"
	"github.com/google/uuid"
	"github.com/hibiken/asynq"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

type fakeDispatcher struct {
	tasks   []scan.JobPayload
	taskIDs []string
	err     error
}

func (f *fakeDispatcher) Dispatch(_ context.Context, _ string, payload any) (string, error) {
	return f.DispatchWithID(context.Background(), scan.TaskScanRun, "", payload)
}

func (f *fakeDispatcher) DispatchWithID(_ context.Context, _ string, taskID string, payload any) (string, error) {
	if f.err != nil {
		return "", f.err
	}
	if jp, ok := payload.(scan.JobPayload); ok {
		f.tasks = append(f.tasks, jp)
		f.taskIDs = append(f.taskIDs, taskID)
	}
	return taskID, nil
}

type fakeInspector struct {
	present map[string]bool
	err     error
}

func (f *fakeInspector) HasTask(_ context.Context, _ string, taskID string) (bool, error) {
	if f.err != nil {
		return false, f.err
	}
	return f.present[taskID], nil
}

func TestValidateCronAndNext(t *testing.T) {
	bases := []time.Time{
		time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC),
		time.Date(2027, 1, 2, 23, 55, 0, 0, time.UTC),
		time.Date(2027, 6, 15, 0, 12, 0, 0, time.UTC),
	}

	for _, base := range bases {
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
	manualAssetID := uuid.New()
	if err := db.Exec(`INSERT INTO users (id, name, username, email, password_hash, is_active) VALUES (?, 'SchedTester', ?, ?, 'hash', true)`,
		userID, "sc_"+userID.String()[:8], "sc_"+userID.String()[:8]+"@example.test").Error; err != nil {
		t.Fatal(err)
	}
	for _, a := range []struct {
		id     uuid.UUID
		name   string
		url    string
		host   string
		status string
	}{
		{verifiedAssetID, "Verified Asset", "https://sched.example.test", "sched.example.test", "verified"},
		{unverifiedAssetID, "Unverified Asset", "https://unv.example.test", "unv.example.test", "unverified"},
		{manualAssetID, "Manual Asset", "https://man.example.test", "man.example.test", "verified"},
	} {
		if err := db.Exec(`INSERT INTO assets (id, name, base_url, hostname, environment, app_stack, proxy_type, criticality, verification_status, owner_id)
			VALUES (?, ?, ?, ?, 'production', 'laravel', 'nginx', 'high', ?, ?)`,
			a.id, a.name, a.url, a.host, a.status, userID).Error; err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		_ = db.Exec("UPDATE assets SET deleted_at = NOW() WHERE id IN (?, ?, ?)", verifiedAssetID, unverifiedAssetID, manualAssetID)
	})

	disp := &fakeDispatcher{}
	insp := &fakeInspector{present: make(map[string]bool)}
	svc := NewService(db, auditlog.NewService(auditlog.NewRepository(db)), disp, scan.ScanPolicy{Environment: "production"}, nil).WithInspector(insp)
	now := time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC)
	svc.now = func() time.Time { return now }

	// Unverified asset and active profile must be blocked.
	if _, err := svc.Create(context.Background(), unverifiedAssetID.String(), CreateScheduleRequest{CronExpr: "0 2 * * *", Profile: "passive"}, userID, "127.0.0.1"); err == nil {
		t.Fatal("expected unverified asset schedule to be rejected")
	}
	if _, err := svc.Create(context.Background(), verifiedAssetID.String(), CreateScheduleRequest{CronExpr: "0 2 * * *", Profile: "active"}, userID, "127.0.0.1"); err == nil {
		t.Fatal("expected active profile schedule to be rejected")
	}

	// Condition A: Aged manual queued run (schedule_id IS NULL) MUST stay untouched even when inspector says absent.
	manSched, err := svc.Create(context.Background(), manualAssetID.String(), CreateScheduleRequest{CronExpr: "*/30 * * * *", Profile: "passive"}, userID, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	manRunID := uuid.New()
	if err := db.Exec(`INSERT INTO scan_runs (id, asset_id, schedule_id, mode, profile, status, target_url, created_by, created_at)
		VALUES (?, ?, NULL, 'black_box', 'passive'::scan_profile, 'queued'::scan_run_status, 'https://man.example.test', ?, ?)`,
		manRunID, manualAssetID, userID, now.Add(-30*time.Minute)).Error; err != nil {
		t.Fatal(err)
	}
	sManual, err := svc.DispatchDue(context.Background(), time.Date(2027, 1, 2, 10, 30, 5, 0, time.UTC))
	if err != nil || sManual.Dispatched != 0 || sManual.Skipped != 1 {
		t.Fatalf("expected manual run to remain untouched and block dispatch, got %+v err=%v", sManual, err)
	}
	var manStatus string
	_ = db.Raw(`SELECT status::text FROM scan_runs WHERE id = ?`, manRunID).Scan(&manStatus)
	if manStatus != "queued" {
		t.Fatalf("manual queued run must never be modified by scheduler, got status=%s", manStatus)
	}
	_ = svc.Delete(context.Background(), manualAssetID.String(), manSched.ID.String(), userID, "127.0.0.1")

	// is_enabled=false on POST must persist false with NULL next_run_at.
	falseVal := false
	disabledSched, err := svc.Create(context.Background(), verifiedAssetID.String(), CreateScheduleRequest{
		CronExpr:  "0 2 * * *",
		Profile:   "passive",
		IsEnabled: &falseVal,
	}, userID, "127.0.0.1")
	if err != nil || disabledSched.IsEnabled || disabledSched.NextRunAt != nil {
		t.Fatalf("expected disabled response with nil next_run_at, got %+v err=%v", disabledSched, err)
	}
	_ = svc.Delete(context.Background(), verifiedAssetID.String(), disabledSched.ID.String(), userID, "127.0.0.1")

	created, err := svc.Create(context.Background(), verifiedAssetID.String(), CreateScheduleRequest{CronExpr: "*/30 * * * *", Profile: "safe"}, userID, "127.0.0.1")
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	// First dispatch at 10:30:05 -> enqueues exactly 1 run with deterministic TaskID.
	dueTime := time.Date(2027, 1, 2, 10, 30, 5, 0, time.UTC)
	s1, err := svc.DispatchDue(context.Background(), dueTime)
	if err != nil || s1.Dispatched != 1 || len(disp.tasks) != 1 {
		t.Fatalf("expected 1 dispatch, got summary=%+v err=%v tasks=%d", s1, err, len(disp.tasks))
	}
	firstRunID, _ := uuid.Parse(disp.tasks[0].ScanRunID)
	if disp.taskIDs[0] != ScheduledTaskID(firstRunID) {
		t.Fatalf("expected deterministic taskID %s, got %s", ScheduledTaskID(firstRunID), disp.taskIDs[0])
	}

	// Condition B: Aged scheduler-owned queued run whose legitimate job IS still in queue -> MUST stay untouched!
	insp.present[ScheduledTaskID(firstRunID)] = true
	_ = db.Exec(`UPDATE scan_runs SET created_at = ? WHERE id = ?`, time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC), firstRunID)
	sStillQueued, err := svc.DispatchDue(context.Background(), time.Date(2027, 1, 2, 11, 0, 5, 0, time.UTC))
	if err != nil || sStillQueued.Dispatched != 0 || sStillQueued.Skipped != 1 {
		t.Fatalf("expected aged run with live queue task to skip safely, got %+v err=%v", sStillQueued, err)
	}
	var firstStatus string
	_ = db.Raw(`SELECT status::text FROM scan_runs WHERE id = ?`, firstRunID).Scan(&firstStatus)
	if firstStatus != "queued" {
		t.Fatalf("legitimate queued job must stay queued, got %s", firstStatus)
	}

	// Condition D: Inspector error -> MUST leave run untouched (fail-safe).
	insp.err = errors.New("redis inspector timeout")
	sInspErr, err := svc.DispatchDue(context.Background(), time.Date(2027, 1, 2, 11, 30, 5, 0, time.UTC))
	if err != nil || sInspErr.Dispatched != 0 || sInspErr.Skipped != 1 {
		t.Fatalf("expected inspector error to leave run untouched, got %+v err=%v", sInspErr, err)
	}

	// Condition D2: Inconclusive legacy non-atomic scan (e.g., retry -> pending transition) -> MUST leave run untouched.
	insp.err = queue.ErrTaskInspectionInconclusive
	sInconclusive, err := svc.DispatchDue(context.Background(), time.Date(2027, 1, 2, 12, 0, 5, 0, time.UTC))
	if err != nil || sInconclusive.Dispatched != 0 || sInconclusive.Skipped != 1 {
		t.Fatalf("expected inconclusive inspection to leave run untouched, got %+v err=%v", sInconclusive, err)
	}
	_ = db.Raw(`SELECT status::text FROM scan_runs WHERE id = ?`, firstRunID).Scan(&firstStatus)
	if firstStatus != "queued" {
		t.Fatalf("inconclusive inspection must keep run queued, got %s", firstStatus)
	}
	insp.err = nil

	// Condition C: Aged scheduler-owned queued run whose job is DEFINITIVELY ABSENT from queue -> recover to failed & dispatch next run once.
	delete(insp.present, ScheduledTaskID(firstRunID))
	recoveryTime := time.Date(2027, 1, 2, 12, 30, 5, 0, time.UTC)
	sRecovered, err := svc.DispatchDue(context.Background(), recoveryTime)
	if err != nil || sRecovered.Dispatched != 1 || len(disp.tasks) != 2 {
		t.Fatalf("expected orphaned scheduled run recovery + 1 dispatch, got %+v err=%v tasks=%d", sRecovered, err, len(disp.tasks))
	}
	_ = db.Raw(`SELECT status::text FROM scan_runs WHERE id = ?`, firstRunID).Scan(&firstStatus)
	if firstStatus != "failed" {
		t.Fatalf("orphaned scheduled run must be marked failed, got %s", firstStatus)
	}
	// Repeating immediately -> must NOT double enqueue.
	sNoDup, err := svc.DispatchDue(context.Background(), recoveryTime)
	if err != nil || sNoDup.Dispatched != 0 || len(disp.tasks) != 2 {
		t.Fatalf("expected 0 duplicate dispatch after recovery, got %+v err=%v tasks=%d", sNoDup, err, len(disp.tasks))
	}

	// Enqueue failure marks the newly created run failed immediately.
	disp.err = errors.New("redis unavailable")
	_ = db.Exec(`UPDATE scan_runs SET status = 'completed' WHERE asset_id = ? AND status = 'queued'`, verifiedAssetID)
	sFail, err := svc.DispatchDue(context.Background(), time.Date(2027, 1, 2, 13, 0, 5, 0, time.UTC))
	if err != nil || sFail.Failed != 1 || sFail.Dispatched != 0 {
		t.Fatalf("expected enqueue failure count=1, got %+v err=%v", sFail, err)
	}
	var queuedLeft int64
	_ = db.Raw(`SELECT COUNT(*) FROM scan_runs WHERE asset_id = ? AND status = 'queued'`, verifiedAssetID).Scan(&queuedLeft)
	if queuedLeft != 0 {
		t.Fatalf("expected 0 stuck queued runs after enqueue failure, got %d", queuedLeft)
	}
	_ = svc.Delete(context.Background(), verifiedAssetID.String(), created.ID.String(), userID, "127.0.0.1")

	// Condition E: Deleted schedule (ON DELETE SET NULL sets schedule_id = NULL) whose orphaned queued run
	// is missing from queue MUST still be recovered via audit_logs('schedule.dispatched') without touching manual runs.
	disp.err = nil
	oldSched, err := svc.Create(context.Background(), verifiedAssetID.String(), CreateScheduleRequest{CronExpr: "*/30 * * * *", Profile: "passive"}, userID, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	preDelDisp, err := svc.DispatchDue(context.Background(), time.Date(2027, 1, 2, 13, 30, 5, 0, time.UTC))
	if err != nil || preDelDisp.Dispatched != 1 {
		t.Fatalf("expected pre-delete dispatch, got %+v err=%v", preDelDisp, err)
	}
	orphanedAfterDeleteRunID, _ := uuid.Parse(disp.tasks[len(disp.tasks)-1].ScanRunID)
	if err := svc.Delete(context.Background(), verifiedAssetID.String(), oldSched.ID.String(), userID, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	var nullSchedID *string
	if err := db.Raw(`SELECT schedule_id::text FROM scan_runs WHERE id = ?`, orphanedAfterDeleteRunID).Row().Scan(&nullSchedID); err != nil {
		t.Fatal(err)
	}
	if nullSchedID != nil {
		t.Fatalf("expected ON DELETE SET NULL on schedule_id, got %v", *nullSchedID)
	}
	_ = db.Exec(`UPDATE scan_runs SET created_at = ?, started_at = NULL WHERE id = ?`,
		time.Date(2027, 1, 2, 12, 30, 0, 0, time.UTC), orphanedAfterDeleteRunID)

	newSched, err := svc.Create(context.Background(), verifiedAssetID.String(), CreateScheduleRequest{CronExpr: "*/30 * * * *", Profile: "passive"}, userID, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	// First test Condition F: legacy job found by HasTask -> run MUST stay queued and NOT be cancelled.
	insp.present[ScheduledTaskID(orphanedAfterDeleteRunID)] = true
	sLegacy, err := svc.DispatchDue(context.Background(), time.Date(2027, 1, 2, 14, 0, 5, 0, time.UTC))
	if err != nil || sLegacy.Dispatched != 0 || sLegacy.Skipped != 1 {
		t.Fatalf("expected legacy live job to block recovery, got %+v err=%v", sLegacy, err)
	}
	var orphanStatus string
	_ = db.Raw(`SELECT status::text FROM scan_runs WHERE id = ?`, orphanedAfterDeleteRunID).Scan(&orphanStatus)
	if orphanStatus != "queued" {
		t.Fatalf("legacy job must stay queued, got %s", orphanStatus)
	}
	// Now legacy job is definitively absent -> recovered to failed even with schedule_id IS NULL!
	delete(insp.present, ScheduledTaskID(orphanedAfterDeleteRunID))
	tasksBefore := len(disp.tasks)
	sPostDel, err := svc.DispatchDue(context.Background(), time.Date(2027, 1, 2, 14, 30, 5, 0, time.UTC))
	if err != nil || sPostDel.Dispatched != 1 || len(disp.tasks) != tasksBefore+1 {
		t.Fatalf("expected post-delete orphaned run recovery + 1 dispatch, got %+v err=%v", sPostDel, err)
	}
	_ = db.Raw(`SELECT status::text FROM scan_runs WHERE id = ?`, orphanedAfterDeleteRunID).Scan(&orphanStatus)
	if orphanStatus != "failed" {
		t.Fatalf("expected orphaned run (schedule_id=NULL with schedule.dispatched audit) marked failed, got %s", orphanStatus)
	}
	_ = svc.Delete(context.Background(), verifiedAssetID.String(), newSched.ID.String(), userID, "127.0.0.1")
}

func TestScheduleRecoveryWithProductionQueueInspector(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_DSN")
	redisAddr := os.Getenv("TEST_REDIS_ADDR")
	if dsn == "" || redisAddr == "" {
		t.Skip("TEST_DATABASE_DSN or TEST_REDIS_ADDR not set; skipping real queue inspector integration test")
	}
	db, err := gorm.Open(postgres.Open(dsn), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	redisCfg := config.RedisConfig{
		Address:      redisAddr,
		DB:           14, // isolated test DB; cleanup deletes only tasks created by this test
		DialTimeout:  2 * time.Second,
		ReadTimeout:  2 * time.Second,
		WriteTimeout: 2 * time.Second,
	}
	inspector := asynq.NewInspector(asynq.RedisClientOpt{
		Addr:         redisCfg.Address,
		DB:           redisCfg.DB,
		DialTimeout:  redisCfg.DialTimeout,
		ReadTimeout:  redisCfg.ReadTimeout,
		WriteTimeout: redisCfg.WriteTimeout,
	})
	t.Cleanup(func() { _ = inspector.Close() })

	qClient := queue.NewClient(redisCfg)
	t.Cleanup(func() { _ = qClient.Close() })

	var createdTaskIDs []string
	t.Cleanup(func() {
		for _, id := range createdTaskIDs {
			_ = inspector.DeleteTask(queue.Name, id)
		}
	})

	// Seed an unrelated job so queue "kedavra" DEFINITIVELY exists in Redis.
	seedTaskID, err := qClient.Dispatch(context.Background(), "example:ping", map[string]string{"seed": "true"})
	if err != nil {
		t.Fatalf("seed Redis queue: %v", err)
	}
	createdTaskIDs = append(createdTaskIDs, seedTaskID)

	userID := uuid.New()
	assetID := uuid.New()
	if err := db.Exec(`INSERT INTO users (id, name, username, email, password_hash, is_active) VALUES (?, 'RealInsp', ?, ?, 'hash', true)`,
		userID, "ri_"+userID.String()[:8], "ri_"+userID.String()[:8]+"@example.test").Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Exec(`INSERT INTO assets (id, name, base_url, hostname, environment, app_stack, proxy_type, criticality, verification_status, owner_id)
		VALUES (?, 'Real Insp Asset', 'https://realinsp.example.test', 'realinsp.example.test', 'production', 'laravel', 'nginx', 'high', 'verified', ?)`,
		assetID, userID).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Exec("UPDATE assets SET deleted_at = NOW() WHERE id = ?", assetID) })

	// Use production qClient as BOTH dispatcher and inspector.
	svc := NewService(db, auditlog.NewService(auditlog.NewRepository(db)), qClient, scan.ScanPolicy{Environment: "production"}, nil).WithInspector(qClient)
	base := time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC)
	svc.now = func() time.Time { return base }

	sched, err := svc.Create(context.Background(), assetID.String(), CreateScheduleRequest{CronExpr: "*/30 * * * *", Profile: "passive"}, userID, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}

	// Simulate a new deterministic-ID run committed in DB whose job NEVER entered Redis (while queue "kedavra" exists!).
	lostRunID := uuid.New()
	if err := db.Exec(`INSERT INTO scan_runs (id, asset_id, schedule_id, mode, profile, status, target_url, created_by, created_at)
		VALUES (?, ?, ?, 'black_box', 'passive'::scan_profile, 'queued'::scan_run_status, 'https://realinsp.example.test', ?, ?)`,
		lostRunID, assetID, sched.ID, userID, base.Add(-30*time.Minute)).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Exec(`INSERT INTO audit_logs (id, actor_id, action, resource_type, resource_id, metadata, created_at)
		VALUES (?, ?, 'schedule.dispatched', 'scan_run', ?, '{"deterministic_task_id":true,"profile":"passive","status":"queued"}'::jsonb, ?)`,
		uuid.New(), userID, lostRunID, base.Add(-30*time.Minute)).Error; err != nil {
		t.Fatal(err)
	}

	// DispatchDue MUST recover lostRunID via HasExactTask (queue exists, task absent) and dispatch the new run once!
	res, err := svc.DispatchDue(context.Background(), time.Date(2027, 1, 2, 10, 30, 5, 0, time.UTC))
	if err != nil || res.Dispatched != 1 {
		t.Fatalf("expected recovery + 1 dispatch with real inspector, got %+v err=%v", res, err)
	}
	var dispatchedIDs []uuid.UUID
	_ = db.Raw(`SELECT id FROM scan_runs WHERE asset_id = ? AND id <> ?`, assetID, lostRunID).Scan(&dispatchedIDs)
	for _, id := range dispatchedIDs {
		createdTaskIDs = append(createdTaskIDs, ScheduledTaskID(id))
	}
	var lostStatus string
	_ = db.Raw(`SELECT status::text FROM scan_runs WHERE id = ?`, lostRunID).Scan(&lostStatus)
	if lostStatus != "failed" {
		t.Fatalf("expected deterministic lost run marked failed, got %s", lostStatus)
	}

	// The newly dispatched run IS live in Redis -> repeating immediately MUST NOT double enqueue!
	res2, err := svc.DispatchDue(context.Background(), time.Date(2027, 1, 2, 11, 0, 5, 0, time.UTC))
	if err != nil || res2.Dispatched != 0 || res2.Skipped != 1 {
		t.Fatalf("expected live deterministic job in Redis to block duplicate dispatch, got %+v err=%v", res2, err)
	}
	_ = svc.Delete(context.Background(), assetID.String(), sched.ID.String(), userID, "127.0.0.1")
}
