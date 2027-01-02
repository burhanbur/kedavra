package scan

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/bmafazi/kedavra/apps/api/internal/modules/asset"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/auditlog"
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

	mockRunner := func(_ context.Context, _ string, _ []string) ([]byte, error) {
		return []byte(
			`{"template-id":"CVE-2024-99999","info":{"name":"Test CVE","severity":"high","classification":{"cve-id":["CVE-2024-99999"]}},"matched-at":"https://nuc-prod.example.test/?token=SYNTH_TOK","type":"http"}` + "\n" +
				`{"template-id":"CVE-2024-99999","info":{"name":"Test CVE","severity":"high"},"matched-at":"https://nuc-prod.example.test/","type":"http"}`,
		), nil
	}
	nucleiChk := NucleiCheck{
		Config: NucleiConfig{Enabled: true, BinaryPath: "/usr/local/bin/nuclei", TemplateDir: DefaultNucleiTemplateDir, RateLimit: 5, Timeout: 30 * time.Second, RequireNonRoot: true},
		Policy: ScanPolicy{Environment: "production"},
		Runner: mockRunner,
		EUID:   func() int { return 1000 },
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
	_ = db.Raw(`SELECT count(*)::bigint FROM findings WHERE asset_id = ? AND rule_code = 'nuclei:CVE-2024-99999'`, assetID).Scan(&fCnt)
	if fCnt != 1 {
		t.Fatalf("expected 1 deduplicated nuclei finding, got %d", fCnt)
	}

	// Changing target URL atomically clears written approval.
	newURL := "https://nuc-prod-v2.example.test"
	updated, err := assetSvc.Update(ctx, assetID.String(), asset.UpdateRequest{BaseURL: &newURL}, userID, "127.0.0.1")
	if err != nil {
		t.Fatalf("Update target failed: %v", err)
	}
	if updated.ActiveScanApprovedBy != nil || updated.ActiveScanApprovedAt != nil {
		t.Fatalf("target change must clear active_scan_approved_*, got %+v", updated)
	}
}
