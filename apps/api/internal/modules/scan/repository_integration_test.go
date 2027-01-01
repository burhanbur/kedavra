package scan

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/bmafazi/kedavra/apps/api/internal/config"
	platformdatabase "github.com/bmafazi/kedavra/apps/api/internal/platform/database"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

func TestRepositoryIntegrationDeduplicationBaselinesChecksAndSeed(t *testing.T) {
	db := openIntegrationPostgres(t)
	ctx := context.Background()
	repo := NewRepository(db)

	suffix := strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
	ownerID, _ := uuid.NewV7()
	asset1ID, _ := uuid.NewV7()
	asset2ID, _ := uuid.NewV7()
	run1ID, _ := uuid.NewV7()
	run2ID, _ := uuid.NewV7()
	runOldID, _ := uuid.NewV7()
	runAsset2ID, _ := uuid.NewV7()

	if err := db.WithContext(ctx).Exec(
		"INSERT INTO users (id, username, email, password_hash, name, is_active) VALUES (?, ?, ?, ?, ?, true)",
		ownerID, "scan_"+suffix, "scan_"+suffix+"@example.test", "test-hash", "Scan Repo Test",
	).Error; err != nil {
		t.Fatalf("insert user: %v", err)
	}
	for _, a := range []struct {
		id   uuid.UUID
		name string
		host string
	}{
		{asset1ID, "Asset 1", "scan1-" + suffix + ".example.test"},
		{asset2ID, "Asset 2", "scan2-" + suffix + ".example.test"},
	} {
		if err := db.WithContext(ctx).Exec(
			"INSERT INTO assets (id, name, base_url, hostname, environment, app_stack, proxy_type, criticality, owner_id) VALUES (?, ?, ?, ?, 'lab', 'laravel', 'nginx', 'high', ?)",
			a.id, a.name, "https://"+a.host, a.host, ownerID,
		).Error; err != nil {
			t.Fatalf("insert %s: %v", a.name, err)
		}
	}

	t.Cleanup(func() {
		_ = db.Exec("DELETE FROM assets WHERE id IN (?, ?)", asset1ID, asset2ID)
		_ = db.Exec("DELETE FROM users WHERE id = ?", ownerID)
	})

	// 1. Idempotent keyword_rules seed
	count1, err := repo.SeedDefaultKeywordRules(ctx)
	if err != nil {
		t.Fatalf("SeedDefaultKeywordRules #1: %v", err)
	}
	count2, err := repo.SeedDefaultKeywordRules(ctx)
	if err != nil {
		t.Fatalf("SeedDefaultKeywordRules #2: %v", err)
	}
	if count1 < int64(len(DefaultKeywordRules())) || count1 != count2 {
		t.Fatalf("expected idempotent seed count %d == %d", count1, count2)
	}

	// 2. CHECK constraints enforced
	badRunID, _ := uuid.NewV7()
	if err := db.WithContext(ctx).Exec(
		"INSERT INTO scan_runs (id, asset_id, target_url, health_score) VALUES (?, ?, 'https://bad.test', 101)",
		badRunID, asset1ID,
	).Error; err == nil {
		t.Fatal("expected CHECK violation for health_score=101")
	}
	badKwID, _ := uuid.NewV7()
	if err := db.WithContext(ctx).Exec(
		"INSERT INTO keyword_rules (id, keyword, match_type, category, weight) VALUES (?, 'invalid weight', 'word', 'judol', 0)",
		badKwID,
	).Error; err == nil {
		t.Fatal("expected CHECK violation for weight=0")
	}

	// 3. Create scan runs + upsert scan check
	now := time.Now().UTC()
	for _, r := range []ScanRun{
		{ID: run1ID, AssetID: asset1ID, Mode: ModeBlackBox, Profile: ProfileSafe, Status: RunStatusRunning, TargetURL: "https://scan1-" + suffix + ".example.test", CreatedBy: &ownerID, CreatedAt: now},
		{ID: run2ID, AssetID: asset1ID, Mode: ModeGreyBox, Profile: ProfileSafe, Status: RunStatusRunning, TargetURL: "https://scan1-" + suffix + ".example.test", CreatedBy: &ownerID, CreatedAt: now.Add(time.Minute)},
		{ID: runOldID, AssetID: asset1ID, Mode: ModeWhiteBox, Profile: ProfileSafe, Status: RunStatusRunning, TargetURL: "https://scan1-" + suffix + ".example.test", CreatedBy: &ownerID, CreatedAt: now.Add(-time.Hour)},
		{ID: runAsset2ID, AssetID: asset2ID, Mode: ModeBlackBox, Profile: ProfileSafe, Status: RunStatusRunning, TargetURL: "https://scan2-" + suffix + ".example.test", CreatedBy: &ownerID, CreatedAt: now},
	} {
		if _, err := repo.CreateScanRun(ctx, r); err != nil {
			t.Fatalf("CreateScanRun %s: %v", r.ID, err)
		}
	}
	chkID, _ := uuid.NewV7()
	if _, err := repo.UpsertScanCheck(ctx, ScanCheck{ID: chkID, ScanRunID: run1ID, CheckKey: "security_headers", Status: CheckStatusWarning, DurationMs: 42, Details: json.RawMessage(`{"missing":["csp"]}`), CreatedAt: now}); err != nil {
		t.Fatalf("UpsertScanCheck #1: %v", err)
	}
	chkID2, _ := uuid.NewV7()
	chk, err := repo.UpsertScanCheck(ctx, ScanCheck{ID: chkID2, ScanRunID: run1ID, CheckKey: "security_headers", Status: CheckStatusPassed, DurationMs: 18, Details: json.RawMessage(`{}`), CreatedAt: now})
	if err != nil || chk.Status != CheckStatusPassed || chk.DurationMs != 18 {
		t.Fatalf("expected updated scan check, got %+v err=%v", chk, err)
	}

	// 4. Finding deduplication by (asset_id, fingerprint)
	baseURL := "https://scan1-" + suffix + ".example.test/"
	in := UpsertFindingInput{
		AssetID:          asset1ID,
		ScanRunID:        run1ID,
		CheckKey:         "security_headers",
		RuleCode:         "HEADER_MISSING_CSP",
		Category:         "headers",
		Severity:         SeverityMedium,
		Source:           SourceAutomated,
		DetectionMode:    ModeBlackBox,
		Title:            "Header CSP belum dipasang",
		SummaryPlain:     "Website belum mengirim header Content-Security-Policy.",
		ImpactPlain:      "Lebih rentan terhadap sisipan script berbahaya.",
		RemediationSteps: "Tambahkan header CSP pada reverse proxy atau aplikasi.",
		AffectedURL:      &baseURL,
		Location:         "/",
		EvidenceRedacted: json.RawMessage(`{"missing_header":"Content-Security-Policy"}`),
		DetectedAt:       now,
	}
	f1, isNew, err := repo.UpsertFindingAndOccurrence(ctx, in)
	if err != nil || !isNew || f1.OccurrenceCount != 1 {
		t.Fatalf("expected new finding count=1, got %+v isNew=%v err=%v", f1, isNew, err)
	}

	// Mismatched scan_run (belongs to asset2) with asset1 finding MUST fail without writing anything
	mismatchIn := in
	mismatchIn.RuleCode = "HEADER_MISMATCH_TEST"
	mismatchIn.ScanRunID = runAsset2ID
	if _, _, err := repo.UpsertFindingAndOccurrence(ctx, mismatchIn); !errors.Is(err, ErrScanRunAssetMismatch) {
		t.Fatalf("expected ErrScanRunAssetMismatch, got %v", err)
	}
	var mismatchCount int64
	if err := db.WithContext(ctx).Raw("SELECT count(*) FROM findings WHERE rule_code = 'HEADER_MISMATCH_TEST'").Scan(&mismatchCount).Error; err != nil || mismatchCount != 0 {
		t.Fatalf("expected 0 findings after mismatch, got %d err=%v", mismatchCount, err)
	}
	var mismatchOccCount int64
	if err := db.WithContext(ctx).Raw("SELECT count(*) FROM finding_occurrences WHERE scan_run_id = ?", runAsset2ID).Scan(&mismatchOccCount).Error; err != nil || mismatchOccCount != 0 {
		t.Fatalf("expected 0 occurrences for runAsset2ID after mismatch, got %d err=%v", mismatchOccCount, err)
	}

	// Retry same scan_run_id with different DetectionMode & newer timestamp -> strict no-op on finding metadata
	retryIn := in
	retryIn.DetectionMode = ModeWhiteBox
	retryIn.DetectedAt = now.Add(30 * time.Minute)
	f1Retry, isNew, err := repo.UpsertFindingAndOccurrence(ctx, retryIn)
	if err != nil || isNew || f1Retry.ID != f1.ID || f1Retry.OccurrenceCount != 1 {
		t.Fatalf("expected idempotent retry count=1, got %+v isNew=%v err=%v", f1Retry, isNew, err)
	}
	if f1Retry.DetectionMode != ModeBlackBox || !f1Retry.LastSeenAt.Equal(f1.LastSeenAt) || !f1Retry.UpdatedAt.Equal(f1.UpdatedAt) {
		t.Fatalf("duplicate retry mutated finding metadata: before=%+v after=%+v", f1, f1Retry)
	}

	// Preserve triaged status across subsequent scan runs
	if err := db.WithContext(ctx).Exec("UPDATE findings SET status = 'false_positive' WHERE id = ?", f1.ID).Error; err != nil {
		t.Fatalf("set false_positive: %v", err)
	}

	// Newer scan_run_id -> occurrence_count becomes 2, last_seen_at advances, detection_mode updates, status stays false_positive
	newerAt := now.Add(time.Minute).Truncate(time.Microsecond)
	inRun2 := in
	inRun2.ScanRunID = run2ID
	inRun2.DetectionMode = ModeGreyBox
	inRun2.DetectedAt = newerAt
	f2, isNew, err := repo.UpsertFindingAndOccurrence(ctx, inRun2)
	if err != nil || isNew || f2.ID != f1.ID || f2.OccurrenceCount != 2 || f2.Status != FindingStatusFalsePositive {
		t.Fatalf("expected deduped count=2 preserving false_positive, got %+v isNew=%v err=%v", f2, isNew, err)
	}
	if f2.DetectionMode != ModeGreyBox || !f2.LastSeenAt.Equal(newerAt) {
		t.Fatalf("expected newer occurrence to advance last_seen_at/mode, got %+v", f2)
	}

	// Older new scan_run_id -> occurrence_count becomes 3, last_seen_at & detection_mode NOT regressed, status stays false_positive
	inRunOld := in
	inRunOld.ScanRunID = runOldID
	inRunOld.DetectionMode = ModeWhiteBox
	inRunOld.DetectedAt = now.Add(-time.Hour)
	f3, isNew, err := repo.UpsertFindingAndOccurrence(ctx, inRunOld)
	if err != nil || isNew || f3.ID != f1.ID || f3.OccurrenceCount != 3 || f3.Status != FindingStatusFalsePositive {
		t.Fatalf("expected deduped count=3 preserving false_positive, got %+v isNew=%v err=%v", f3, isNew, err)
	}
	if f3.DetectionMode != ModeGreyBox || !f3.LastSeenAt.Equal(newerAt) {
		t.Fatalf("older occurrence regressed metadata: got mode=%q last_seen_at=%v, want mode=%q last_seen_at=%v", f3.DetectionMode, f3.LastSeenAt, ModeGreyBox, newerAt)
	}
	var occCount int64
	if err := db.WithContext(ctx).Raw("SELECT count(*) FROM finding_occurrences WHERE finding_id = ?", f1.ID).Scan(&occCount).Error; err != nil || occCount != 3 {
		t.Fatalf("expected 3 finding_occurrences rows, got %d err=%v", occCount, err)
	}

	// Different asset with same rule & location -> distinct finding row
	inAsset2 := in
	inAsset2.AssetID = asset2ID
	inAsset2.ScanRunID = runAsset2ID
	fOther, isNew, err := repo.UpsertFindingAndOccurrence(ctx, inAsset2)
	if err != nil || !isNew || fOther.ID == f1.ID || fOther.OccurrenceCount != 1 {
		t.Fatalf("expected separate finding for asset2, got %+v isNew=%v err=%v", fOther, isNew, err)
	}

	// 5. Partial unique index on page_baselines (1 approved per asset_id, page_path)
	b1ID, _ := uuid.NewV7()
	b2ID, _ := uuid.NewV7()
	hash := strings.Repeat("a", 64)
	if _, err := repo.CreatePageBaseline(ctx, PageBaseline{ID: b1ID, AssetID: asset1ID, PagePath: "/", ContentHash: hash, IsApproved: true, ApprovedBy: &ownerID, ApprovedAt: &now, CreatedAt: now}); err != nil {
		t.Fatalf("CreatePageBaseline b1 approved: %v", err)
	}
	if _, err := repo.CreatePageBaseline(ctx, PageBaseline{ID: b2ID, AssetID: asset1ID, PagePath: "/", ContentHash: hash, IsApproved: true, ApprovedBy: &ownerID, ApprovedAt: &now, CreatedAt: now}); err == nil {
		t.Fatal("expected partial unique index violation for second approved baseline")
	}
	if _, err := repo.CreatePageBaseline(ctx, PageBaseline{ID: b2ID, AssetID: asset1ID, PagePath: "/", ContentHash: hash, IsApproved: false, CreatedAt: now}); err != nil {
		t.Fatalf("CreatePageBaseline b2 unapproved: %v", err)
	}
	approvedB2, err := repo.ApprovePageBaseline(ctx, asset1ID, b2ID, ownerID, now.Add(time.Minute))
	if err != nil || !approvedB2.IsApproved {
		t.Fatalf("ApprovePageBaseline b2 failed: %+v err=%v", approvedB2, err)
	}
	var approvedCount int64
	if err := db.WithContext(ctx).Raw("SELECT count(*) FROM page_baselines WHERE asset_id = ? AND page_path = '/' AND is_approved = TRUE", asset1ID).Scan(&approvedCount).Error; err != nil || approvedCount != 1 {
		t.Fatalf("expected exactly 1 approved baseline after switch, got %d err=%v", approvedCount, err)
	}
}

func openIntegrationPostgres(t *testing.T) *gorm.DB {
	t.Helper()
	if os.Getenv("TEST_INTEGRATION") != "true" {
		t.Skip("TEST_INTEGRATION=true is required; skipping PostgreSQL integration test")
	}
	databaseName := strings.TrimSpace(os.Getenv("TEST_DB_NAME"))
	if databaseName == "" || !strings.Contains(strings.ToLower(databaseName), "test") {
		t.Fatalf("TEST_DB_NAME must contain 'test', got %q", databaseName)
	}
	port := 5432
	if value := strings.TrimSpace(os.Getenv("TEST_DB_PORT")); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil || parsed < 1 || parsed > 65535 {
			t.Fatalf("TEST_DB_PORT invalid: %q", value)
		}
		port = parsed
	}
	cfg := config.DatabaseConfig{
		Host:            testEnv("TEST_DB_HOST", "localhost"),
		Port:            port,
		Name:            databaseName,
		User:            testEnv("TEST_DB_USER", "postgres"),
		Password:        os.Getenv("TEST_DB_PASSWORD"),
		SSLMode:         testEnv("TEST_DB_SSL_MODE", "disable"),
		TimeZone:        "UTC",
		ConnectTimeout:  3 * time.Second,
		MaxOpenConns:    2,
		MaxIdleConns:    1,
		ConnMaxLifetime: 5 * time.Minute,
	}
	db, err := platformdatabase.Open(context.Background(), cfg)
	if err != nil {
		t.Fatalf("open integration database: %v", err)
	}
	t.Cleanup(func() {
		if err := platformdatabase.Close(db); err != nil && !errors.Is(err, gorm.ErrInvalidDB) {
			t.Errorf("close integration database: %v", err)
		}
	})
	return db
}

func testEnv(key, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(key)); value != "" {
		return value
	}
	return fallback
}
