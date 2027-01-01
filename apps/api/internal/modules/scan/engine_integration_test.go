package scan

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bmafazi/kedavra/apps/api/internal/modules/auditlog"
	"github.com/bmafazi/kedavra/apps/api/internal/platform/safefetch"
	"github.com/google/uuid"
	"github.com/hibiken/asynq"
)

type fakeDispatcher struct {
	payloads []JobPayload
}

func (d *fakeDispatcher) Dispatch(_ context.Context, taskType string, payload any) (string, error) {
	if taskType != TaskScanRun {
		return "", errors.New("unexpected task type")
	}
	jp, ok := payload.(JobPayload)
	if !ok {
		return "", errors.New("unexpected payload type")
	}
	d.payloads = append(d.payloads, jp)
	return "job-" + jp.ScanRunID, nil
}

type scriptedCheck struct {
	key    string
	result CheckResult
}

func (c *scriptedCheck) Key() string                   { return c.key }
func (c *scriptedCheck) SupportsProfile(_ string) bool { return true }
func (c *scriptedCheck) Run(_ context.Context, _ CheckInput) CheckResult {
	return c.result
}

func TestEngineIntegrationLifecycleAutoResolveCancelAndLabFixture(t *testing.T) {
	db := openIntegrationPostgres(t)
	ctx := context.Background()
	repo := NewRepository(db)
	auditSvc := auditlog.NewService(auditlog.NewRepository(db))
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))

	suffix := strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
	ownerID, _ := uuid.NewV7()
	assetID, _ := uuid.NewV7()
	if err := db.WithContext(ctx).Exec(
		"INSERT INTO users (id, username, email, password_hash, name, is_active) VALUES (?, ?, ?, ?, ?, true)",
		ownerID, "eng_"+suffix, "eng_"+suffix+"@example.test", "test-hash", "Engine Test",
	).Error; err != nil {
		t.Fatalf("insert user: %v", err)
	}

	labURL := strings.TrimSpace(os.Getenv("TEST_LAB_URL"))
	if labURL == "" {
		labURL = "http://127.0.0.1:8090"
	}
	if err := db.WithContext(ctx).Exec(
		"INSERT INTO assets (id, name, base_url, hostname, environment, app_stack, proxy_type, criticality, verification_status, owner_id) VALUES (?, ?, ?, '127.0.0.1', 'lab', 'other', 'nginx', 'medium', 'unverified', ?)",
		assetID, "Lab Fixture", labURL, ownerID,
	).Error; err != nil {
		t.Fatalf("insert lab asset: %v", err)
	}

	t.Cleanup(func() {
		_ = db.Exec("DELETE FROM audit_logs WHERE resource_id = ?", assetID)
		_ = db.Exec("DELETE FROM assets WHERE id = ?", assetID)
		_ = db.Exec("DELETE FROM users WHERE id = ?", ownerID)
	})

	labClient, err := safefetch.NewClient(safefetch.Config{
		Timeout:         3 * time.Second,
		MaxBodyBytes:    256 * 1024,
		MaxRedirects:    2,
		AllowLabTargets: true,
		LabAllowedHosts: []string{"127.0.0.1:8090"},
		Environment:     "test",
	})
	if err != nil {
		t.Fatalf("lab safefetch client: %v", err)
	}
	policy := ScanPolicy{
		Environment:     "test",
		AllowLabTargets: true,
		LabAllowedHosts: []string{"127.0.0.1:8090"},
	}
	disp := &fakeDispatcher{}

	// 1. Trigger + live lab-target ReachabilityCheck
	liveSvc := NewService(repo, auditSvc, disp, labClient, []ScannerCheck{ReachabilityCheck{}}, policy, logger)
	run1, err := liveSvc.Trigger(ctx, assetID.String(), TriggerScanRequest{Profile: ProfileSafe}, ownerID, "127.0.0.1")
	if err != nil || run1.Status != RunStatusQueued {
		t.Fatalf("Trigger #1 failed: %+v err=%v", run1, err)
	}
	// Duplicate active trigger -> 409 conflict
	if _, err := liveSvc.Trigger(ctx, assetID.String(), TriggerScanRequest{Profile: ProfileSafe}, ownerID, "127.0.0.1"); err == nil {
		t.Fatal("expected conflict on duplicate active scan")
	}
	if err := liveSvc.Execute(ctx, run1.ID); err != nil {
		t.Fatalf("Execute #1 against lab fixture failed: %v", err)
	}
	detail1, err := liveSvc.Get(ctx, run1.ID.String())
	if err != nil || detail1.Status != RunStatusCompleted || detail1.HealthScore == nil || *detail1.HealthScore != 100 {
		t.Fatalf("unexpected run1 detail: %+v err=%v", detail1, err)
	}
	if len(detail1.Checks) != 1 || detail1.Checks[0].CheckKey != "reachability" || detail1.Checks[0].Status != CheckStatusPassed {
		t.Fatalf("unexpected run1 checks: %+v", detail1.Checks)
	}

	// 2. Auto-resolve test: clean check resolves old automated finding; error check & manual finding stay open
	aff := labURL + "/"
	chkA := &scriptedCheck{
		key: "demo_headers",
		result: CheckResult{
			Status:  CheckStatusWarning,
			Summary: "demo header missing",
			Details: json.RawMessage(`{}`),
			Findings: []FindingCandidate{{
				RuleCode:         "DEMO_MISSING_CSP",
				Category:         "headers",
				Severity:         SeverityHigh,
				Title:            "Demo missing CSP",
				SummaryPlain:     "Ringkasan demo",
				ImpactPlain:      "Dampak demo",
				RemediationSteps: "Perbaikan demo",
				AffectedURL:      &aff,
				Location:         "/",
				EvidenceRedacted: json.RawMessage(`{}`),
			}},
		},
	}
	chkB := &scriptedCheck{
		key: "demo_err_check",
		result: CheckResult{
			Status:  CheckStatusWarning,
			Summary: "demo err check finding",
			Details: json.RawMessage(`{}`),
			Findings: []FindingCandidate{{
				RuleCode:         "DEMO_ERR_FINDING",
				Category:         "config",
				Severity:         SeverityLow,
				Title:            "Demo error check finding",
				SummaryPlain:     "Ringkasan",
				ImpactPlain:      "Dampak",
				RemediationSteps: "Perbaikan",
				AffectedURL:      &aff,
				Location:         "/err",
				EvidenceRedacted: json.RawMessage(`{}`),
			}},
		},
	}
	svc2 := NewService(repo, auditSvc, disp, labClient, []ScannerCheck{chkA, chkB}, policy, logger)
	run2, err := svc2.Trigger(ctx, assetID.String(), TriggerScanRequest{Profile: ProfileSafe}, ownerID, "127.0.0.1")
	if err != nil {
		t.Fatalf("Trigger #2: %v", err)
	}
	if err := svc2.Execute(ctx, run2.ID); err != nil {
		t.Fatalf("Execute #2: %v", err)
	}

	// Insert manual finding (medium -> -7)
	manualID, _ := uuid.NewV7()
	if err := db.WithContext(ctx).Exec(
		"INSERT INTO findings (id, asset_id, fingerprint, rule_code, category, severity, status, source, detection_mode, title, summary_plain, impact_plain, remediation_steps) VALUES (?, ?, ?, 'MANUAL_ITEM', 'access_control', 'medium', 'open', 'manual', 'black_box', 'Manual check', 's', 'i', 'r')",
		manualID, assetID, FindingFingerprint(assetID, "MANUAL_ITEM", "/admin"),
	).Error; err != nil {
		t.Fatalf("insert manual finding: %v", err)
	}

	// Run 3: demo_headers now PASSED (no finding) -> auto-resolve; demo_err_check ERROR -> keep open; manual -> keep open
	chkA.result = CheckResult{Status: CheckStatusPassed, Summary: "ok", Details: json.RawMessage(`{}`)}
	chkB.result = CheckResult{Status: CheckStatusError, Summary: "temporary error", Details: json.RawMessage(`{}`)}
	run3, err := svc2.Trigger(ctx, assetID.String(), TriggerScanRequest{Profile: ProfileSafe}, ownerID, "127.0.0.1")
	if err != nil {
		t.Fatalf("Trigger #3: %v", err)
	}
	if err := svc2.Execute(ctx, run3.ID); err != nil {
		t.Fatalf("Execute #3: %v", err)
	}
	detail3, err := svc2.Get(ctx, run3.ID.String())
	if err != nil || detail3.HealthScore == nil || *detail3.HealthScore != 90 {
		t.Fatalf("expected health_score=90 (100 - 7 manual - 3 err_check), got %+v err=%v", detail3, err)
	}
	var cspStatus, errStatus string
	_ = db.WithContext(ctx).Raw("SELECT status FROM findings WHERE asset_id = ? AND rule_code = 'DEMO_MISSING_CSP'", assetID).Scan(&cspStatus)
	_ = db.WithContext(ctx).Raw("SELECT status FROM findings WHERE asset_id = ? AND rule_code = 'DEMO_ERR_FINDING'", assetID).Scan(&errStatus)
	if cspStatus != FindingStatusResolved || errStatus != FindingStatusOpen {
		t.Fatalf("auto-resolve mismatch: csp=%q (want resolved), errCheck=%q (want open)", cspStatus, errStatus)
	}

	// 3. Cancel scan skips worker execution
	run4, err := liveSvc.Trigger(ctx, assetID.String(), TriggerScanRequest{Profile: ProfileSafe}, ownerID, "127.0.0.1")
	if err != nil {
		t.Fatalf("Trigger #4: %v", err)
	}
	cancelled, err := liveSvc.Cancel(ctx, run4.ID.String(), ownerID, "127.0.0.1")
	if err != nil || cancelled.Status != RunStatusCancelled {
		t.Fatalf("Cancel failed: %+v err=%v", cancelled, err)
	}
	if err := liveSvc.Execute(ctx, run4.ID); err != nil {
		t.Fatalf("cancelled Execute should be no-op, got %v", err)
	}
	if _, err := liveSvc.Cancel(ctx, run4.ID.String(), ownerID, "127.0.0.1"); err == nil {
		t.Fatal("expected error cancelling already-cancelled scan")
	}

	// 4. Worker TOCTOU guard: target changed while queued -> fails with SkipRetry
	run5, err := liveSvc.Trigger(ctx, assetID.String(), TriggerScanRequest{Profile: ProfileSafe}, ownerID, "127.0.0.1")
	if err != nil {
		t.Fatalf("Trigger #5: %v", err)
	}
	if err := db.WithContext(ctx).Exec("UPDATE assets SET base_url = 'http://127.0.0.1:9999' WHERE id = ?", assetID).Error; err != nil {
		t.Fatalf("mutate target url: %v", err)
	}
	if err := liveSvc.Execute(ctx, run5.ID); !errors.Is(err, asynq.SkipRetry) {
		t.Fatalf("expected SkipRetry on changed target, got %v", err)
	}
	detail5, err := liveSvc.Get(ctx, run5.ID.String())
	if err != nil || detail5.Status != RunStatusFailed {
		t.Fatalf("expected run5 status failed, got %+v err=%v", detail5, err)
	}
}

type failingDispatcher struct {
	cancelFn context.CancelFunc
	err      error
}

func (d *failingDispatcher) Dispatch(_ context.Context, _ string, _ any) (string, error) {
	if d.cancelFn != nil {
		d.cancelFn()
	}
	return "", d.err
}

type blockingCheck struct {
	key     string
	entered chan struct{}
	release chan struct{}
	result  CheckResult
}

func (c *blockingCheck) Key() string                   { return c.key }
func (c *blockingCheck) SupportsProfile(_ string) bool { return true }
func (c *blockingCheck) Run(_ context.Context, _ CheckInput) CheckResult {
	close(c.entered)
	<-c.release
	return c.result
}

func TestEngineIntegrationRedirectDispatchRetriesAndMidRunGuards(t *testing.T) {
	db := openIntegrationPostgres(t)
	ctx := context.Background()
	repo := NewRepository(db)
	auditSvc := auditlog.NewService(auditlog.NewRepository(db))
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))

	suffix := strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
	ownerID, _ := uuid.NewV7()
	assetID, _ := uuid.NewV7()
	if err := db.WithContext(ctx).Exec(
		"INSERT INTO users (id, username, email, password_hash, name, is_active) VALUES (?, ?, ?, ?, ?, true)",
		ownerID, "blk_"+suffix, "blk_"+suffix+"@example.test", "test-hash", "Engine Blocker Test",
	).Error; err != nil {
		t.Fatalf("insert user: %v", err)
	}

	var hitsB atomic.Int32
	fixtureB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hitsB.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer fixtureB.Close()
	fixtureA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, fixtureB.URL+"/", http.StatusFound)
	}))
	defer fixtureA.Close()
	pA, _ := url.Parse(fixtureA.URL)
	pB, _ := url.Parse(fixtureB.URL)

	if err := db.WithContext(ctx).Exec(
		"INSERT INTO assets (id, name, base_url, hostname, environment, app_stack, proxy_type, criticality, verification_status, health_score, owner_id) VALUES (?, ?, ?, '127.0.0.1', 'lab', 'other', 'nginx', 'medium', 'unverified', 77, ?)",
		assetID, "Redirect Lab", fixtureA.URL, ownerID,
	).Error; err != nil {
		t.Fatalf("insert asset: %v", err)
	}

	t.Cleanup(func() {
		_ = db.Exec("DELETE FROM audit_logs WHERE resource_id = ?", assetID)
		_ = db.Exec("DELETE FROM assets WHERE id = ?", assetID)
		_ = db.Exec("DELETE FROM users WHERE id = ?", ownerID)
	})

	labClient, err := safefetch.NewClient(safefetch.Config{
		Timeout:         3 * time.Second,
		MaxBodyBytes:    64 * 1024,
		MaxRedirects:    5,
		AllowLabTargets: true,
		LabAllowedHosts: []string{pA.Host, pB.Host},
		Environment:     "test",
	})
	if err != nil {
		t.Fatalf("lab client: %v", err)
	}
	policy := ScanPolicy{
		Environment:     "test",
		AllowLabTargets: true,
		LabAllowedHosts: []string{pA.Host, pB.Host},
	}

	// Blocker 1: Worker Execute enforces SameOriginOnly -> fixtureB NEVER contacted
	disp := &fakeDispatcher{}
	redirectSvc := NewService(repo, auditSvc, disp, labClient, []ScannerCheck{ReachabilityCheck{}}, policy, logger)
	r1, err := redirectSvc.Trigger(ctx, assetID.String(), TriggerScanRequest{Profile: ProfileSafe}, ownerID, "127.0.0.1")
	if err != nil {
		t.Fatalf("Trigger r1: %v", err)
	}
	if err := redirectSvc.Execute(ctx, r1.ID); err != nil {
		t.Fatalf("Execute r1: %v", err)
	}
	d1, err := redirectSvc.Get(ctx, r1.ID.String())
	if err != nil || len(d1.Checks) != 1 || d1.Checks[0].Status != CheckStatusError {
		t.Fatalf("expected reachability error on cross-origin redirect, got %+v err=%v", d1, err)
	}
	if hitsB.Load() != 0 {
		t.Fatalf("fixtureB was contacted %d times, want 0", hitsB.Load())
	}

	// Blocker 2b: MarkScanRunFailed must NOT overwrite completed terminal status
	if err := repo.MarkScanRunFailed(ctx, r1.ID, "should not overwrite", time.Now().UTC()); err != nil {
		t.Fatalf("MarkScanRunFailed completed: %v", err)
	}
	if after, _ := repo.GetScanRunByID(ctx, r1.ID); after.Status != RunStatusCompleted {
		t.Fatalf("terminal completed status overwritten: got %q", after.Status)
	}

	// Blocker 2a: Dispatch failure with already-cancelled request ctx still marks run failed (not stuck queued)
	reqCtx, cancelReq := context.WithCancel(ctx)
	failDispSvc := NewService(repo, auditSvc, &failingDispatcher{cancelFn: cancelReq, err: errors.New("redis down")}, labClient, nil, policy, logger)
	if _, err := failDispSvc.Trigger(reqCtx, assetID.String(), TriggerScanRequest{Profile: ProfileSafe}, ownerID, "127.0.0.1"); err == nil {
		t.Fatal("expected dispatch failure error")
	}
	var stuckCount int64
	if err := db.WithContext(ctx).Raw("SELECT count(*) FROM scan_runs WHERE asset_id = ? AND status = 'queued'", assetID).Scan(&stuckCount).Error; err != nil || stuckCount != 0 {
		t.Fatalf("expected 0 stuck queued runs after dispatch failure, got %d err=%v", stuckCount, err)
	}

	// Blocker 2c: Exhausted retry in WorkerHandler marks running run as failed using detached context
	rRetry, err := redirectSvc.Trigger(ctx, assetID.String(), TriggerScanRequest{Profile: ProfileSafe}, ownerID, "127.0.0.1")
	if err != nil {
		t.Fatalf("Trigger rRetry: %v", err)
	}
	if err := db.WithContext(ctx).Exec("UPDATE scan_runs SET status = 'running' WHERE id = ?", rRetry.ID).Error; err != nil {
		t.Fatalf("mark running: %v", err)
	}
	retrySvc := NewService(repo, auditSvc, disp, labClient, nil, policy, logger)
	retrySvc.isFinalAttempt = func(_ context.Context, _ error) bool { return true }
	deadCtx, cancelDead := context.WithCancel(ctx)
	cancelDead()
	payload, _ := json.Marshal(JobPayload{ScanRunID: rRetry.ID.String()})
	if err := retrySvc.WorkerHandler()(deadCtx, asynq.NewTask(TaskScanRun, payload)); err == nil {
		t.Fatal("expected WorkerHandler error on cancelled ctx")
	}
	if after, _ := repo.GetScanRunByID(ctx, rRetry.ID); after.Status != RunStatusFailed {
		t.Fatalf("expected exhausted retry run marked failed, got %q", after.Status)
	}

	// Seed existing open automated finding linked to midrun_check to verify it is NOT auto-resolved on cancel/target change
	seedRun, err := redirectSvc.Trigger(ctx, assetID.String(), TriggerScanRequest{Profile: ProfileSafe}, ownerID, "127.0.0.1")
	if err != nil {
		t.Fatalf("Trigger seedRun: %v", err)
	}
	aff := fixtureA.URL + "/"
	preFinding, _, err := repo.UpsertFindingAndOccurrence(ctx, UpsertFindingInput{
		AssetID:          assetID,
		ScanRunID:        seedRun.ID,
		CheckKey:         "midrun_check",
		RuleCode:         "PRE_EXISTING_CSP",
		Category:         "headers",
		Severity:         SeverityHigh,
		Source:           SourceAutomated,
		DetectionMode:    ModeBlackBox,
		Title:            "Pre-existing issue",
		SummaryPlain:     "s",
		ImpactPlain:      "i",
		RemediationSteps: "r",
		AffectedURL:      &aff,
		Location:         "/",
		EvidenceRedacted: json.RawMessage(`{}`),
		DetectedAt:       time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("seed preFinding: %v", err)
	}
	if err := db.WithContext(ctx).Exec("UPDATE scan_runs SET status = 'completed' WHERE id = ?", seedRun.ID).Error; err != nil {
		t.Fatalf("complete seedRun: %v", err)
	}

	// Blocker 3a: Cancel while check is running -> NO check row, NO new finding, NO auto-resolve
	blkCancel := &blockingCheck{
		key:     "midrun_check",
		entered: make(chan struct{}),
		release: make(chan struct{}),
		result: CheckResult{
			Status:  CheckStatusPassed,
			Summary: "would auto-resolve",
			Details: json.RawMessage(`{}`),
			Findings: []FindingCandidate{{
				RuleCode: "SHOULD_NOT_SAVE_CANCEL", Category: "headers", Severity: SeverityMedium,
				Title: "x", SummaryPlain: "s", ImpactPlain: "i", RemediationSteps: "r",
				Location: "/cancel", EvidenceRedacted: json.RawMessage(`{}`),
			}},
		},
	}
	cancelSvc := NewService(repo, auditSvc, disp, labClient, []ScannerCheck{blkCancel}, policy, logger)
	rCancel, err := cancelSvc.Trigger(ctx, assetID.String(), TriggerScanRequest{Profile: ProfileSafe}, ownerID, "127.0.0.1")
	if err != nil {
		t.Fatalf("Trigger rCancel: %v", err)
	}
	var wg sync.WaitGroup
	var execErr error
	wg.Add(1)
	go func() {
		defer wg.Done()
		execErr = cancelSvc.Execute(ctx, rCancel.ID)
	}()
	<-blkCancel.entered
	if _, err := cancelSvc.Cancel(ctx, rCancel.ID.String(), ownerID, "127.0.0.1"); err != nil {
		close(blkCancel.release)
		wg.Wait()
		t.Fatalf("Cancel mid-run: %v", err)
	}
	close(blkCancel.release)
	wg.Wait()
	if execErr != nil {
		t.Fatalf("expected nil after mid-run cancel, got %v", execErr)
	}
	if checks, _ := repo.ListScanChecksByRun(ctx, rCancel.ID); len(checks) != 0 {
		t.Fatalf("cancelled run must not persist scan_checks, got %d", len(checks))
	}
	var badCnt int64
	_ = db.WithContext(ctx).Raw("SELECT count(*) FROM findings WHERE asset_id = ? AND rule_code = 'SHOULD_NOT_SAVE_CANCEL'", assetID).Scan(&badCnt)
	var preStatus string
	_ = db.WithContext(ctx).Raw("SELECT status FROM findings WHERE id = ?", preFinding.ID).Scan(&preStatus)
	if badCnt != 0 || preStatus != FindingStatusOpen {
		t.Fatalf("mid-run cancel mutated findings: badCnt=%d preStatus=%q", badCnt, preStatus)
	}

	// Blocker 3b: Target URL changed while check is running -> NO check row, NO new finding, NO auto-resolve, health_score unchanged
	blkTarget := &blockingCheck{
		key:     "midrun_check",
		entered: make(chan struct{}),
		release: make(chan struct{}),
		result: CheckResult{
			Status:  CheckStatusPassed,
			Summary: "would auto-resolve",
			Details: json.RawMessage(`{}`),
			Findings: []FindingCandidate{{
				RuleCode: "SHOULD_NOT_SAVE_TARGET", Category: "headers", Severity: SeverityMedium,
				Title: "x", SummaryPlain: "s", ImpactPlain: "i", RemediationSteps: "r",
				Location: "/target", EvidenceRedacted: json.RawMessage(`{}`),
			}},
		},
	}
	targetSvc := NewService(repo, auditSvc, disp, labClient, []ScannerCheck{blkTarget}, policy, logger)
	rTarget, err := targetSvc.Trigger(ctx, assetID.String(), TriggerScanRequest{Profile: ProfileSafe}, ownerID, "127.0.0.1")
	if err != nil {
		t.Fatalf("Trigger rTarget: %v", err)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		execErr = targetSvc.Execute(ctx, rTarget.ID)
	}()
	<-blkTarget.entered
	if err := db.WithContext(ctx).Exec("UPDATE assets SET base_url = ?, health_score = 77 WHERE id = ?", fixtureB.URL, assetID).Error; err != nil {
		close(blkTarget.release)
		wg.Wait()
		t.Fatalf("mutate target mid-run: %v", err)
	}
	close(blkTarget.release)
	wg.Wait()
	if !errors.Is(execErr, asynq.SkipRetry) {
		t.Fatalf("expected SkipRetry on mid-run target change, got %v", execErr)
	}
	if after, _ := repo.GetScanRunByID(ctx, rTarget.ID); after.Status != RunStatusFailed {
		t.Fatalf("expected rTarget failed, got %q", after.Status)
	}
	if checks, _ := repo.ListScanChecksByRun(ctx, rTarget.ID); len(checks) != 0 {
		t.Fatalf("invalidated target run must not persist scan_checks, got %d", len(checks))
	}
	_ = db.WithContext(ctx).Raw("SELECT count(*) FROM findings WHERE asset_id = ? AND rule_code = 'SHOULD_NOT_SAVE_TARGET'", assetID).Scan(&badCnt)
	_ = db.WithContext(ctx).Raw("SELECT status FROM findings WHERE id = ?", preFinding.ID).Scan(&preStatus)
	var healthScore int
	_ = db.WithContext(ctx).Raw("SELECT health_score FROM assets WHERE id = ?", assetID).Scan(&healthScore)
	if badCnt != 0 || preStatus != FindingStatusOpen || healthScore != 77 {
		t.Fatalf("mid-run target change mutated findings/health: badCnt=%d preStatus=%q score=%d", badCnt, preStatus, healthScore)
	}
}
