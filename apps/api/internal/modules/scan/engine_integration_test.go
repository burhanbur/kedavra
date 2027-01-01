package scan

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"strings"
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
