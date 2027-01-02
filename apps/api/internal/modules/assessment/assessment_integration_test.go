package assessment

import (
	"context"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/bmafazi/kedavra/apps/api/internal/modules/auditlog"
	"github.com/google/uuid"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

func openIsolatedTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	dsn := strings.TrimSpace(os.Getenv("TEST_DATABASE_DSN"))
	if dsn == "" {
		t.Skip("TEST_DATABASE_DSN not set")
	}
	if !strings.Contains(strings.ToLower(dsn), "test") {
		t.Fatal("refusing to run integration test on non-test DSN")
	}
	db, err := gorm.Open(postgres.Open(dsn), &gorm.Config{})
	if err != nil {
		t.Fatalf("open test db: %v", err)
	}
	sqlDB, err := db.DB()
	if err == nil {
		t.Cleanup(func() { _ = sqlDB.Close() })
	}
	return db
}

func TestAssessmentCRUDPromoteAndCoverageIntegration(t *testing.T) {
	db := openIsolatedTestDB(t)
	ctx := context.Background()
	repo := NewRepository(db)
	auditSvc := auditlog.NewService(auditlog.NewRepository(db))
	svc := NewService(repo, auditSvc)

	// 1. Idempotent seed of 17 templates.
	n1, err := repo.SeedDefaultTemplates(ctx)
	if err != nil || n1 != 17 {
		t.Fatalf("seed 1 failed: n=%d err=%v", n1, err)
	}
	n2, err := repo.SeedDefaultTemplates(ctx)
	if err != nil || n2 != 17 {
		t.Fatalf("seed 2 failed: n=%d err=%v", n2, err)
	}
	var tplCount int64
	db.Raw(`SELECT count(*) FROM checklist_templates WHERE framework = 'owasp-2025'`).Scan(&tplCount)
	if tplCount != 17 {
		t.Fatalf("expected 17 templates after idempotent seed, got %d", tplCount)
	}

	userID := uuid.New()
	assetID := uuid.New()
	otherAssetID := uuid.New()
	otherScanID := uuid.New()
	if err := db.Exec(`INSERT INTO users (id, name, username, email, password_hash, is_active) VALUES (?, 'Tester', ?, ?, 'hash', true)`,
		userID, "asmt_"+userID.String()[:8], "asmt_"+userID.String()[:8]+"@example.test").Error; err != nil {
		t.Fatalf("seed user: %v", err)
	}
	for _, a := range []struct {
		id   uuid.UUID
		host string
	}{{assetID, "target.example.test"}, {otherAssetID, "other.example.test"}} {
		if err := db.Exec(`INSERT INTO assets (id, name, base_url, hostname, environment, app_stack, proxy_type, criticality, verification_status, owner_id)
			VALUES (?, ?, ?, ?, 'staging', 'laravel', 'nginx', 'high', 'verified', ?)`,
			a.id, a.host, "https://"+a.host, a.host, userID).Error; err != nil {
			t.Fatalf("seed asset: %v", err)
		}
	}
	if err := db.Exec(`INSERT INTO scan_runs (id, asset_id, profile, status, target_url, created_by) VALUES (?, ?, 'safe', 'completed', 'https://other.example.test', ?)`,
		otherScanID, otherAssetID, userID).Error; err != nil {
		t.Fatalf("seed other scan: %v", err)
	}

	// Reject cross-asset scan_run_id.
	badScan := otherScanID.String()
	if _, err := svc.Create(ctx, assetID.String(), CreateAssessmentInput{Mode: "grey_box", ScanRunID: &badScan}, userID, "127.0.0.1"); err == nil {
		t.Fatal("expected error for cross-asset scan_run_id")
	}

	// 2. Create assessment -> materializes 17 not_started items.
	detail, err := svc.Create(ctx, assetID.String(), CreateAssessmentInput{Mode: "grey_box"}, userID, "127.0.0.1")
	if err != nil {
		t.Fatalf("Create assessment failed: %v", err)
	}
	if detail.TotalItems != 17 || detail.NotStartedCount != 17 || detail.Mode != "grey_box" {
		t.Fatalf("unexpected created detail: %+v", detail.AssessmentSummaryResponse)
	}
	if detail.Coverage.CanClaimSecure {
		t.Fatal("must not claim secure when items are not_started")
	}

	// Reject bad evidence_url with credentials.
	badURL := "https://user:pw@example.test/proof"
	if _, err := svc.UpdateItem(ctx, detail.ID.String(), detail.Items[0].ID.String(), UpdateItemInput{Status: ItemFail, EvidenceURL: &badURL}, userID, "127.0.0.1"); err == nil {
		t.Fatal("expected rejection of credentialed evidence_url")
	}

	// 3. Cannot promote non-fail item.
	if _, err := svc.PromoteItem(ctx, detail.ID.String(), detail.Items[0].ID.String(), userID, "127.0.0.1"); err == nil {
		t.Fatal("expected rejection promoting not_started item")
	}

	// 4. Mark A01-01 fail and promote -> creates manual finding, links item, idempotent on retry.
	note := "User B dapat membaca invoice User A"
	evURL := "https://target.example.test/docs/proof"
	updated, err := svc.UpdateItem(ctx, detail.ID.String(), detail.Items[0].ID.String(), UpdateItemInput{
		Status: ItemFail, Notes: &note, EvidenceURL: &evURL,
	}, userID, "127.0.0.1")
	if err != nil || updated.Status != ItemFail {
		t.Fatalf("UpdateItem fail failed: %+v err=%v", updated, err)
	}
	promo1, err := svc.PromoteItem(ctx, detail.ID.String(), updated.ID.String(), userID, "127.0.0.1")
	if err != nil || !promo1.Created || promo1.Item.LinkedFindingID == nil {
		t.Fatalf("PromoteItem 1 failed: %+v err=%v", promo1, err)
	}
	promo2, err := svc.PromoteItem(ctx, detail.ID.String(), updated.ID.String(), userID, "127.0.0.1")
	if err != nil || promo2.Created || promo2.FindingID != promo1.FindingID {
		t.Fatalf("PromoteItem 2 must be idempotent, got %+v err=%v", promo2, err)
	}

	var fRow struct {
		Source        string
		DetectionMode string
		OWASPCategory string
		Status        string
	}
	if err := db.Raw(`SELECT source::text AS source, detection_mode::text AS detection_mode, owasp_category, status::text AS status FROM findings WHERE id = ?`, promo1.FindingID).Scan(&fRow).Error; err != nil {
		t.Fatalf("query promoted finding: %v", err)
	}
	if fRow.Source != "manual" || fRow.DetectionMode != "grey_box" || fRow.OWASPCategory != "A01:2025" || fRow.Status != "open" {
		t.Fatalf("unexpected promoted finding row: %+v", fRow)
	}

	// Coverage must show A01:2025 as needs_fix and CanClaimSecure=false.
	cov, err := svc.GetAssetCoverage(ctx, assetID.String())
	if err != nil {
		t.Fatalf("GetAssetCoverage failed: %v", err)
	}
	if !cov.HasLatestAssessment || cov.NotStartedTotal != 16 || cov.CategoriesTotal != 10 || cov.CanClaimSecure || cov.Categories[0].CoverageStatus != CoverageNeedsFix {
		t.Fatalf("unexpected coverage: %+v", cov)
	}
	// Mark remaining items pass & resolve finding -> still check coverage updates honestly.
	asmtUpdated, err := svc.Update(ctx, detail.ID.String(), UpdateAssessmentInput{Status: ptr(StatusCompleted)}, userID, "127.0.0.1")
	if err != nil || asmtUpdated.Status != StatusCompleted || asmtUpdated.CompletedAt == nil {
		t.Fatalf("Update assessment completed failed: %+v err=%v", asmtUpdated, err)
	}
	if err := svc.Delete(ctx, detail.ID.String(), userID, "127.0.0.1"); err != nil {
		t.Fatalf("Delete assessment failed: %v", err)
	}
}

func ptr(s string) *string { return &s }

func TestAutomatedCoverageRequiresActualNonSkippedNonErrorChecksIntegration(t *testing.T) {
	db := openIsolatedTestDB(t)
	ctx := context.Background()
	repo := NewRepository(db)
	svc := NewService(repo, auditlog.NewService(auditlog.NewRepository(db)))

	userID := uuid.New()
	assetID := uuid.New()
	runID := uuid.New()
	if err := db.Exec(`INSERT INTO users (id, name, username, email, password_hash, is_active) VALUES (?, 'Cov Tester', ?, ?, 'hash', true)`,
		userID, "cov_"+userID.String()[:8], "cov_"+userID.String()[:8]+"@example.test").Error; err != nil {
		t.Fatalf("seed user: %v", err)
	}
	if err := db.Exec(`INSERT INTO assets (id, name, base_url, hostname, environment, app_stack, proxy_type, criticality, verification_status, owner_id)
		VALUES (?, 'Cov Asset', 'https://cov.example.test', 'cov.example.test', 'staging', 'laravel', 'nginx', 'medium', 'verified', ?)`,
		assetID, userID).Error; err != nil {
		t.Fatalf("seed asset: %v", err)
	}
	// Completed scan with NO relevant scan_checks must NOT mark categories as automated.
	if err := db.Exec(`INSERT INTO scan_runs (id, asset_id, profile, status, target_url, created_by, finished_at) VALUES (?, ?, 'safe', 'completed', 'https://cov.example.test', ?, NOW())`,
		runID, assetID, userID).Error; err != nil {
		t.Fatalf("seed scan_run: %v", err)
	}
	if err := db.Exec(`INSERT INTO scan_checks (id, scan_run_id, check_key, status) VALUES (?, ?, 'reachability', 'passed')`,
		uuid.New(), runID).Error; err != nil {
		t.Fatalf("seed reachability check: %v", err)
	}

	covEmpty, err := svc.GetAssetCoverage(ctx, assetID.String())
	if err != nil {
		t.Fatalf("GetAssetCoverage empty failed: %v", err)
	}
	for _, cat := range covEmpty.Categories {
		if cat.CoverageStatus == CoverageAutomated {
			t.Fatalf("category %s must NOT be automated when no relevant check ran", cat.Code)
		}
	}

	// Add skipped tls_cert (A04), error verbose_errors (A10), and passed sri_integrity (A08).
	for _, chk := range []struct {
		key    string
		status string
	}{
		{"tls_cert", "skipped"},
		{"verbose_errors", "error"},
		{"sri_integrity", "passed"},
	} {
		if err := db.Exec(`INSERT INTO scan_checks (id, scan_run_id, check_key, status) VALUES (?, ?, ?, ?::scan_check_status)`,
			uuid.New(), runID, chk.key, chk.status).Error; err != nil {
			t.Fatalf("seed check %s: %v", chk.key, err)
		}
	}

	covPartial, err := svc.GetAssetCoverage(ctx, assetID.String())
	if err != nil {
		t.Fatalf("GetAssetCoverage partial failed: %v", err)
	}
	statusByCode := map[string]string{}
	for _, cat := range covPartial.Categories {
		statusByCode[cat.Code] = cat.CoverageStatus
	}
	if statusByCode["A04:2025"] != CoverageNotChecked {
		t.Fatalf("expected A04:2025 not_checked when tls_cert is skipped, got %s", statusByCode["A04:2025"])
	}
	if statusByCode["A10:2025"] != CoverageNotChecked {
		t.Fatalf("expected A10:2025 not_checked when verbose_errors is error, got %s", statusByCode["A10:2025"])
	}
	if statusByCode["A08:2025"] != CoverageAutomated {
		t.Fatalf("expected A08:2025 automated when sri_integrity passed, got %s", statusByCode["A08:2025"])
	}
}

func TestConcurrentPromoteSameAssetTemplateSharesManualFindingIntegration(t *testing.T) {
	db := openIsolatedTestDB(t)
	ctx := context.Background()
	repo := NewRepository(db)
	if _, err := repo.SeedDefaultTemplates(ctx); err != nil {
		t.Fatalf("seed templates: %v", err)
	}
	svc := NewService(repo, auditlog.NewService(auditlog.NewRepository(db)))

	userID := uuid.New()
	assetID := uuid.New()
	if err := db.Exec(`INSERT INTO users (id, name, username, email, password_hash, is_active) VALUES (?, 'Conc Tester', ?, ?, 'hash', true)`,
		userID, "conc_"+userID.String()[:8], "conc_"+userID.String()[:8]+"@example.test").Error; err != nil {
		t.Fatalf("seed user: %v", err)
	}
	if err := db.Exec(`INSERT INTO assets (id, name, base_url, hostname, environment, app_stack, proxy_type, criticality, verification_status, owner_id)
		VALUES (?, 'Conc Asset', 'https://conc.example.test', 'conc.example.test', 'staging', 'laravel', 'nginx', 'high', 'verified', ?)`,
		assetID, userID).Error; err != nil {
		t.Fatalf("seed asset: %v", err)
	}

	d1, err := svc.Create(ctx, assetID.String(), CreateAssessmentInput{Mode: "grey_box"}, userID, "127.0.0.1")
	if err != nil {
		t.Fatalf("Create assessment 1 failed: %v", err)
	}
	d2, err := svc.Create(ctx, assetID.String(), CreateAssessmentInput{Mode: "grey_box"}, userID, "127.0.0.1")
	if err != nil {
		t.Fatalf("Create assessment 2 failed: %v", err)
	}
	if _, err := svc.UpdateItem(ctx, d1.ID.String(), d1.Items[0].ID.String(), UpdateItemInput{Status: ItemFail}, userID, "127.0.0.1"); err != nil {
		t.Fatalf("mark item 1 fail: %v", err)
	}
	if _, err := svc.UpdateItem(ctx, d2.ID.String(), d2.Items[0].ID.String(), UpdateItemInput{Status: ItemFail}, userID, "127.0.0.1"); err != nil {
		t.Fatalf("mark item 2 fail: %v", err)
	}

	start := make(chan struct{})
	var wg sync.WaitGroup
	results := make([]PromoteResult, 2)
	errs := make([]error, 2)
	for i, target := range []struct {
		asmtID string
		itemID string
	}{
		{d1.ID.String(), d1.Items[0].ID.String()},
		{d2.ID.String(), d2.Items[0].ID.String()},
	} {
		wg.Add(1)
		go func(idx int, aID, iID string) {
			defer wg.Done()
			<-start
			results[idx], errs[idx] = svc.PromoteItem(ctx, aID, iID, userID, "127.0.0.1")
		}(i, target.asmtID, target.itemID)
	}
	close(start)
	wg.Wait()

	if errs[0] != nil || errs[1] != nil {
		t.Fatalf("concurrent PromoteItem must not error: err0=%v err1=%v", errs[0], errs[1])
	}
	if results[0].FindingID != results[1].FindingID {
		t.Fatalf("both items must link to same manual finding: %s vs %s", results[0].FindingID, results[1].FindingID)
	}
	if results[0].Created == results[1].Created {
		t.Fatalf("expected exactly one created=true and one created=false, got %v and %v", results[0].Created, results[1].Created)
	}

	var findingCount int64
	if err := db.Raw(`SELECT count(*) FROM findings WHERE asset_id = ? AND source = 'manual'`, assetID).Scan(&findingCount).Error; err != nil {
		t.Fatalf("count findings: %v", err)
	}
	if findingCount != 1 {
		t.Fatalf("expected exactly 1 manual finding, got %d", findingCount)
	}
	var auditCount int64
	if err := db.Raw(`SELECT count(*) FROM audit_logs WHERE action = 'assessment_item.promoted' AND resource_id = ?`, results[0].FindingID).Scan(&auditCount).Error; err != nil {
		t.Fatalf("count audit logs: %v", err)
	}
	if auditCount != 2 {
		t.Fatalf("expected 2 atomic audit_logs entries, got %d", auditCount)
	}
}
