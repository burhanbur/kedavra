package scan

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bmafazi/kedavra/apps/api/internal/modules/asset"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/auditlog"
	sharedvalidation "github.com/bmafazi/kedavra/apps/api/internal/shared/validation"
	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"github.com/hibiken/asynq"
)

func TestNucleiApprovalGateAndFindingDedupIntegration(t *testing.T) {
	db := openIntegrationPostgres(t)
	ctx := context.Background()
	auditSvc := auditlog.NewService(auditlog.NewRepository(db))
	assetSvc := asset.NewService(asset.NewRepository(db), auditSvc)

	userID := uuid.New()
	assetID := uuid.New()
	if err := db.Exec(`INSERT INTO users (id, name, username, email, password_hash, is_active) VALUES (?, 'NucTester', ?, ?, 'hash', true)`,
		userID, "nuc_"+userID.String()[:8], "nuc_"+userID.String()[:8]+"@example.test").Error; err != nil {
		t.Fatalf("seed user: %v", err)
	}
	if err := db.Exec(`INSERT INTO assets (id, name, base_url, hostname, environment, app_stack, proxy_type, criticality, verification_status, owner_id)
		VALUES (?, 'Prod Nuc', 'https://nuc-prod.example.test', 'nuc-prod.example.test', 'production', 'laravel', 'nginx', 'high', 'verified', ?)`,
		assetID, userID).Error; err != nil {
		t.Fatalf("seed asset: %v", err)
	}
	t.Cleanup(func() { _ = db.Exec("UPDATE assets SET deleted_at = NOW() WHERE id = ?", assetID) })

	oversizedID := strings.Repeat("z", 110)
	mockRunner := func(_ context.Context, _ string, _ []string) ([]byte, error) {
		return []byte(
			`{"template-id":"unknown-synth-template","info":{"severity":"critical"},"matched-at":"https://nuc-prod.example.test/","type":"http"}` + "\n" +
				`{"template-id":"` + oversizedID + `","info":{"severity":"high"},"matched-at":"https://nuc-prod.example.test/","type":"http"}` + "\n" +
				`{"template-id":"CVE-2021-41773","info":{"name":"SYNTH_API_NAME","severity":"high","description":"SYNTH_API_DESC","classification":{"cve-id":["CVE-2021-41773"]}},"matched-at":"https://nuc-prod.example.test/SYNTH_API_PATH?token=SYNTH_TOK","type":"http"}` + "\n" +
				`{"template-id":"CVE-2021-41773","info":{"name":"Test CVE","severity":"high"},"matched-at":"https://nuc-prod.example.test/","type":"http"}`,
		), nil
	}
	nucleiChk := NucleiCheck{
		Config:                   NucleiConfig{Enabled: true, BinaryPath: "/usr/local/bin/nuclei", TemplateDir: DefaultNucleiTemplateDir, RateLimit: 5, Timeout: 30 * time.Second, RequireNonRoot: true, EgressPolicy: "fail_closed"},
		Policy:                   ScanPolicy{Environment: "production"},
		Runner:                   mockRunner,
		EUID:                     func() int { return 1000 },
		NetworkIsolationEnforced: func() bool { return true },
	}
	svc := NewService(NewRepository(db), auditSvc, &fakeDispatcher{}, nil, []ScannerCheck{nucleiChk}, ScanPolicy{Environment: "production"}, nil)

	// Unapproved production standard & active MUST fail at Trigger.
	if _, err := svc.Trigger(ctx, assetID.String(), TriggerScanRequest{Profile: ProfileStandard, Mode: ModeBlackBox}, userID, "127.0.0.1"); err == nil {
		t.Fatal("production standard without approval must be rejected")
	}
	if _, err := svc.Trigger(ctx, assetID.String(), TriggerScanRequest{Profile: ProfileActive, Mode: ModeBlackBox}, userID, "127.0.0.1"); err == nil {
		t.Fatal("production active without approval must be rejected")
	}

	// Grant written approval -> run succeeds and deduplicates JSONL into 1 finding.
	if _, err := assetSvc.ApproveActiveScan(ctx, assetID.String(), userID, "127.0.0.1"); err != nil {
		t.Fatalf("ApproveActiveScan failed: %v", err)
	}
	runResp, err := svc.Trigger(ctx, assetID.String(), TriggerScanRequest{Profile: ProfileActive, Mode: ModeBlackBox}, userID, "127.0.0.1")
	if err != nil {
		t.Fatalf("Trigger approved active failed: %v", err)
	}
	jobBytes, _ := json.Marshal(JobPayload{ScanRunID: runResp.ID.String()})
	if err := svc.WorkerHandler()(ctx, asynq.NewTask(TaskScanRun, jobBytes)); err != nil {
		t.Fatalf("Worker approved active failed: %v", err)
	}

	var fCnt int64
	_ = db.Raw(`SELECT count(*)::bigint FROM findings WHERE asset_id = ? AND rule_code = 'nuclei:CVE-2021-41773'`, assetID).Scan(&fCnt)
	var totalCnt int64
	_ = db.Raw(`SELECT count(*)::bigint FROM findings WHERE asset_id = ?`, assetID).Scan(&totalCnt)
	if fCnt != 1 || totalCnt != 1 {
		t.Fatalf("expected only 1 valid deduplicated nuclei finding, got valid=%d total=%d", fCnt, totalCnt)
	}

	// Verify synthetic free text and URL path never enter DB or API responses.
	var fText, occText string
	_ = db.Raw(`SELECT title || ' ' || summary_plain || ' ' || COALESCE(affected_url,'') FROM findings WHERE asset_id = ?`, assetID).Scan(&fText)
	_ = db.Raw(`SELECT evidence_redacted::text FROM finding_occurrences WHERE scan_run_id = ?`, runResp.ID).Scan(&occText)
	apiApp := fiber.New()
	RegisterRoutes(apiApp.Group("/api/v1"), NewHandler(svc, sharedvalidation.New()), func(c *fiber.Ctx) error { return c.Next() }, func(string) fiber.Handler { return func(c *fiber.Ctx) error { return c.Next() } })
	fResp, err := apiApp.Test(httptest.NewRequest(http.MethodGet, "/api/v1/findings?asset_id="+assetID.String(), nil))
	if err != nil {
		t.Fatalf("GET /api/v1/findings failed: %v", err)
	}
	defer fResp.Body.Close()
	fBody, err := io.ReadAll(fResp.Body)
	if err != nil {
		t.Fatalf("read findings response failed: %v", err)
	}
	if fResp.StatusCode != http.StatusOK || !strings.Contains(string(fBody), "CVE-2021-41773") {
		t.Fatalf("expected 200 containing CVE-2021-41773, got %d: %s", fResp.StatusCode, string(fBody))
	}
	combined := fText + " " + occText + " " + string(fBody)
	for _, marker := range []string{"SYNTH_API_NAME", "SYNTH_API_DESC", "SYNTH_API_PATH", "SYNTH_TOK", "unknown-synth-template", oversizedID} {
		if strings.Contains(combined, marker) {
			t.Fatalf("synthetic Nuclei marker %q leaked into DB or API: %s", marker, combined)
		}
	}

	// Revoking approval right before Nuclei launches MUST prevent invoking the stub runner.
	stubCalled := false
	revokeFirst := &expiringAfterFirstCheck{
		key: "pre_nuclei_check",
		onAfter: func() {
			if _, err := assetSvc.RevokeActiveScan(ctx, assetID.String(), userID, "127.0.0.1"); err != nil {
				t.Errorf("RevokeActiveScan mid-run failed: %v", err)
			}
		},
	}
	guardedNuclei := NucleiCheck{
		Config: NucleiConfig{Enabled: true, BinaryPath: "/usr/local/bin/nuclei", TemplateDir: DefaultNucleiTemplateDir, RateLimit: 5, Timeout: 30 * time.Second, RequireNonRoot: true, EgressPolicy: "fail_closed"},
		Policy: ScanPolicy{Environment: "production"},
		Runner: func(_ context.Context, _ string, _ []string) ([]byte, error) {
			stubCalled = true
			return nil, nil
		},
		EUID:                     func() int { return 1000 },
		NetworkIsolationEnforced: func() bool { return true },
	}
	revokeSvc := NewService(NewRepository(db), auditSvc, &fakeDispatcher{}, nil, []ScannerCheck{revokeFirst, guardedNuclei}, ScanPolicy{Environment: "production"}, nil)
	run2, err := revokeSvc.Trigger(ctx, assetID.String(), TriggerScanRequest{Profile: ProfileActive, Mode: ModeBlackBox}, userID, "127.0.0.1")
	if err != nil {
		t.Fatalf("Trigger run2 failed: %v", err)
	}
	job2, _ := json.Marshal(JobPayload{ScanRunID: run2.ID.String()})
	if err := revokeSvc.WorkerHandler()(ctx, asynq.NewTask(TaskScanRun, job2)); !errors.Is(err, asynq.SkipRetry) {
		t.Fatalf("expected SkipRetry after pre-launch revoke, got %v", err)
	}
	if stubCalled {
		t.Fatal("Nuclei stub MUST NOT be called after approval was revoked before launch")
	}

	// Changing target URL atomically clears written approval.
	if _, err := assetSvc.ApproveActiveScan(ctx, assetID.String(), userID, "127.0.0.1"); err != nil {
		t.Fatalf("re-approve active scan failed: %v", err)
	}
	newURL := "https://nuc-prod-v2.example.test"
	updated, err := assetSvc.Update(ctx, assetID.String(), asset.UpdateRequest{BaseURL: &newURL}, userID, "127.0.0.1")
	if err != nil {
		t.Fatalf("Update target failed: %v", err)
	}
	if updated.ActiveScanApprovedBy != nil || updated.ActiveScanApprovedAt != nil {
		t.Fatalf("target change must clear active_scan_approved_*, got %+v", updated)
	}
}
