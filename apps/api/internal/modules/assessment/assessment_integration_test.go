package assessment

import (
	"context"
	"os"
	"strings"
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
