package scan

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	httpprincipal "github.com/bmafazi/kedavra/apps/api/internal/http/principal"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/user"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/apperror"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/pagination"
	sharedvalidation "github.com/bmafazi/kedavra/apps/api/internal/shared/validation"
	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
)

func TestDashboardAndOWASPFilterHandlers(t *testing.T) {
	svc := NewService(nil, nil, nil, nil, nil, ScanPolicy{}, nil)
	h := NewHandler(svc, sharedvalidation.New())
	actor := httpprincipal.Principal{User: user.User{ID: uuid.New(), Username: "tester"}}

	newApp := func(perms ...string) *fiber.App {
		app := fiber.New(fiber.Config{
			ErrorHandler: func(c *fiber.Ctx, err error) error {
				if appErr, ok := apperror.As(err); ok {
					return c.Status(appErr.Status).JSON(fiber.Map{"code": appErr.Code, "message": appErr.Message})
				}
				return c.Status(http.StatusInternalServerError).JSON(fiber.Map{"error": err.Error()})
			},
		})
		permSet := map[string]bool{}
		for _, p := range perms {
			permSet[p] = true
		}
		auth := func(c *fiber.Ctx) error {
			httpprincipal.Set(c, actor)
			return c.Next()
		}
		reqPerm := func(code string) fiber.Handler {
			return func(c *fiber.Ctx) error {
				if !permSet[code] {
					return apperror.New(http.StatusForbidden, apperror.CodeForbidden, "Akses ditolak.", nil)
				}
				return c.Next()
			}
		}
		RegisterRoutes(app.Group("/api/v1"), h, auth, reqPerm)
		return app
	}

	// Dashboard summary requires BOTH assets.read AND findings.read
	for _, perms := range [][]string{{}, {"assets.read"}, {"findings.read"}} {
		app := newApp(perms...)
		resp, err := app.Test(httptest.NewRequest(http.MethodGet, "/api/v1/dashboard/summary", nil))
		if err != nil || resp.StatusCode != http.StatusForbidden {
			t.Fatalf("perms=%v: expected 403 on dashboard summary, got %v err=%v", perms, resp.StatusCode, err)
		}
	}

	// Pagination overflow on dashboard summary -> 400
	appFull := newApp("assets.read", "findings.read")
	resp, err := appFull.Test(httptest.NewRequest(http.MethodGet, "/api/v1/dashboard/summary?page=999999999999999999&per_page=100", nil))
	if err != nil || resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on dashboard pagination overflow, got %v err=%v", resp.StatusCode, err)
	}

	// Invalid owasp_category -> 400 on both global & asset-scoped findings endpoints
	for _, path := range []string{
		"/api/v1/findings?owasp_category=INVALID",
		"/api/v1/assets/" + uuid.NewString() + "/findings?owasp_category=A99:2025",
	} {
		r := httptest.NewRequest(http.MethodGet, path, bytes.NewReader(nil))
		resp, err := appFull.Test(r)
		if err != nil || resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("%s: expected 400 on invalid owasp_category, got %v err=%v", path, resp.StatusCode, err)
		}
	}
}

func TestDashboardAggregationOver50AssetsAnd100FindingsAndOWASPFilterIntegration(t *testing.T) {
	db := openIntegrationPostgres(t)
	ctx := context.Background()
	repo := NewRepository(db)
	svc := NewService(repo, nil, nil, nil, nil, ScanPolicy{Environment: "test"}, slog.New(slog.NewJSONHandler(io.Discard, nil)))

	suffix := strings.ReplaceAll(uuid.NewString(), "-", "")[:10]
	ownerID, _ := uuid.NewV7()
	if err := db.WithContext(ctx).Exec(
		"INSERT INTO users (id, username, email, password_hash, name, is_active) VALUES (?, ?, ?, ?, ?, true)",
		ownerID, "dash12_"+suffix, "dash12_"+suffix+"@example.test", "test-hash", "Dashboard 12 Test",
	).Error; err != nil {
		t.Fatalf("insert user: %v", err)
	}

	// Clean any pre-existing assets/findings in isolated test DB so global totals are exact.
	if err := db.WithContext(ctx).Exec("DELETE FROM assets").Error; err != nil {
		t.Fatalf("clean assets in test db: %v", err)
	}

	const totalAssets = 55
	assetIDs := make([]uuid.UUID, 0, totalAssets)
	runIDs := make([]uuid.UUID, 0, totalAssets)
	now := time.Now().UTC()

	for i := 0; i < totalAssets; i++ {
		aid, _ := uuid.NewV7()
		rid, _ := uuid.NewV7()
		host := fmt.Sprintf("site-%02d-%s.example.test", i, suffix)
		if err := db.WithContext(ctx).Exec(
			"INSERT INTO assets (id, name, base_url, hostname, environment, app_stack, proxy_type, criticality, verification_status, verified_at, last_scan_at, owner_id) VALUES (?, ?, ?, ?, 'production', 'laravel', 'nginx', 'medium', 'verified', NOW(), NOW(), ?)",
			aid, fmt.Sprintf("Site %02d", i), "https://"+host+"/", host, ownerID,
		).Error; err != nil {
			t.Fatalf("insert asset %d: %v", i, err)
		}
		if _, err := repo.CreateScanRun(ctx, ScanRun{
			ID: rid, AssetID: aid, Mode: ModeBlackBox, Profile: ProfileSafe,
			Status: RunStatusCompleted, TargetURL: "https://" + host + "/",
			CreatedBy: &ownerID, CreatedAt: now,
		}); err != nil {
			t.Fatalf("create scan run %d: %v", i, err)
		}
		assetIDs = append(assetIDs, aid)
		runIDs = append(runIDs, rid)
	}

	// Add 1 soft-deleted asset with open critical finding (MUST be excluded from totals)
	deletedAssetID, _ := uuid.NewV7()
	deletedRunID, _ := uuid.NewV7()
	delHost := "deleted-" + suffix + ".example.test"
	if err := db.WithContext(ctx).Exec(
		"INSERT INTO assets (id, name, base_url, hostname, environment, app_stack, proxy_type, criticality, verification_status, verified_at, owner_id, deleted_at) VALUES (?, 'Deleted Site', ?, ?, 'production', 'other', 'none', 'low', 'verified', NOW(), ?, NOW())",
		deletedAssetID, "https://"+delHost+"/", delHost, ownerID,
	).Error; err != nil {
		t.Fatalf("insert deleted asset: %v", err)
	}
	if _, err := repo.CreateScanRun(ctx, ScanRun{
		ID: deletedRunID, AssetID: deletedAssetID, Mode: ModeBlackBox, Profile: ProfileSafe,
		Status: RunStatusCompleted, TargetURL: "https://" + delHost + "/",
		CreatedBy: &ownerID, CreatedAt: now,
	}); err != nil {
		t.Fatalf("create deleted run: %v", err)
	}
	if _, _, err := repo.UpsertFindingAndOccurrence(ctx, UpsertFindingInput{
		AssetID: deletedAssetID, ScanRunID: deletedRunID, CheckKey: "exposed_paths",
		RuleCode: "EXPOSED_ENV_FILE", Category: "exposure", Severity: SeverityCritical,
		Source: SourceAutomated, DetectionMode: ModeBlackBox,
		Title: "Deleted Critical", SummaryPlain: "s", ImpactPlain: "i", RemediationSteps: "r",
		OWASPCategory: strPtr("A02:2025"), Location: "/.env", EvidenceRedacted: json.RawMessage(`{}`), DetectedAt: now,
	}); err != nil {
		t.Fatalf("insert deleted asset finding: %v", err)
	}

	t.Cleanup(func() {
		_ = db.Exec("DELETE FROM assets WHERE owner_id = ?", ownerID)
		_ = db.Exec("DELETE FROM users WHERE id = ?", ownerID)
	})

	// Insert 115 open findings across 55 active assets (>100 open findings!)
	var expectCrit, expectHigh, expectJC int64
	// 2 open findings per asset = 110 findings
	for i := 0; i < totalAssets; i++ {
		sev := SeverityMedium
		cat := "headers"
		owasp := "A02:2025"
		if i%3 == 0 {
			sev = SeverityCritical
			expectCrit++
		} else if i%3 == 1 {
			sev = SeverityHigh
			expectHigh++
		}
		if i == 54 {
			// Last asset alphabetically gets critical + judol so it surfaces cleanly on page 1
			cat = "judol"
			owasp = "A08:2025"
			expectJC++
		}
		if _, _, err := repo.UpsertFindingAndOccurrence(ctx, UpsertFindingInput{
			AssetID: assetIDs[i], ScanRunID: runIDs[i], CheckKey: "security_headers",
			RuleCode: fmt.Sprintf("RULE_A_%02d", i), Category: cat, Severity: sev,
			Source: SourceAutomated, DetectionMode: ModeBlackBox,
			Title: fmt.Sprintf("Finding A %02d", i), SummaryPlain: "s", ImpactPlain: "i", RemediationSteps: "r",
			OWASPCategory: &owasp, Location: fmt.Sprintf("/a/%d", i), EvidenceRedacted: json.RawMessage(`{}`), DetectedAt: now,
		}); err != nil {
			t.Fatalf("insert finding A %d: %v", i, err)
		}

		// Second finding per asset
		if _, _, err := repo.UpsertFindingAndOccurrence(ctx, UpsertFindingInput{
			AssetID: assetIDs[i], ScanRunID: runIDs[i], CheckKey: "security_headers",
			RuleCode: fmt.Sprintf("RULE_B_%02d", i), Category: "headers", Severity: SeverityLow,
			Source: SourceAutomated, DetectionMode: ModeBlackBox,
			Title: fmt.Sprintf("Finding B %02d", i), SummaryPlain: "s", ImpactPlain: "i", RemediationSteps: "r",
			OWASPCategory: strPtr("A02:2025"), Location: fmt.Sprintf("/b/%d", i), EvidenceRedacted: json.RawMessage(`{}`), DetectedAt: now,
		}); err != nil {
			t.Fatalf("insert finding B %d: %v", i, err)
		}
	}
	// +5 extra open findings on asset 54 (including cloaking & high) -> total open = 115
	extraSpecs := []struct {
		code, cat, sev, owasp string
	}{
		{"EXTRA_CLOAK", "cloaking", SeverityCritical, "A08:2025"},
		{"EXTRA_REDIR", "redirect", SeverityHigh, "A01:2025"},
		{"EXTRA_DEFACE", "defacement", SeverityHigh, "A08:2025"},
		{"EXTRA_HDR_1", "headers", SeverityMedium, "A02:2025"},
		{"EXTRA_HDR_2", "headers", SeverityInfo, "A02:2025"},
	}
	for idx, sp := range extraSpecs {
		if sp.sev == SeverityCritical {
			expectCrit++
		}
		if sp.sev == SeverityHigh {
			expectHigh++
		}
		if sp.cat == "judol" || sp.cat == "cloaking" || sp.cat == "redirect" || sp.cat == "defacement" {
			expectJC++
		}
		owasp := sp.owasp
		if _, _, err := repo.UpsertFindingAndOccurrence(ctx, UpsertFindingInput{
			AssetID: assetIDs[54], ScanRunID: runIDs[54], CheckKey: "cloaking_check",
			RuleCode: sp.code, Category: sp.cat, Severity: sp.sev,
			Source: SourceAutomated, DetectionMode: ModeBlackBox,
			Title: "Extra " + sp.code, SummaryPlain: "s", ImpactPlain: "i", RemediationSteps: "r",
			OWASPCategory: &owasp, Location: fmt.Sprintf("/extra/%d", idx), EvidenceRedacted: json.RawMessage(`{}`), DetectedAt: now,
		}); err != nil {
			t.Fatalf("insert extra finding %s: %v", sp.code, err)
		}
	}
	// 1 resolved finding on asset 0 (MUST NOT be counted in open totals)
	fRes, _, err := repo.UpsertFindingAndOccurrence(ctx, UpsertFindingInput{
		AssetID: assetIDs[0], ScanRunID: runIDs[0], CheckKey: "exposed_paths",
		RuleCode: "RESOLVED_OLD", Category: "judol", Severity: SeverityCritical,
		Source: SourceAutomated, DetectionMode: ModeBlackBox,
		Title: "Resolved Old", SummaryPlain: "s", ImpactPlain: "i", RemediationSteps: "r",
		OWASPCategory: strPtr("A08:2025"), Location: "/old", EvidenceRedacted: json.RawMessage(`{}`), DetectedAt: now,
	})
	if err != nil {
		t.Fatalf("insert resolved finding: %v", err)
	}
	if err := db.WithContext(ctx).Exec("UPDATE findings SET status = 'resolved' WHERE id = ?", fRes.ID).Error; err != nil {
		t.Fatalf("mark resolved: %v", err)
	}

	// Verify full SQL aggregation across ALL pages (page 1, 2, 3)
	seen := map[uuid.UUID]DashboardAssetRow{}
	for page := 1; page <= 3; page++ {
		summary, total, sErr := svc.GetDashboardSummary(ctx, pagination.Params{Page: page, PerPage: 20})
		if sErr != nil {
			t.Fatalf("GetDashboardSummary page %d: %v", page, sErr)
		}
		if total != totalAssets || summary.TotalAssets != totalAssets {
			t.Fatalf("page %d: expected total_assets=%d, got total=%d summary=%d", page, totalAssets, total, summary.TotalAssets)
		}
		if summary.TotalOpenFindings != 115 {
			t.Fatalf("page %d: expected total_open_findings=115, got %d", page, summary.TotalOpenFindings)
		}
		if summary.OpenCriticalCount != expectCrit || summary.OpenHighCount != expectHigh || summary.OpenJudolCloakingCount != expectJC {
			t.Fatalf("page %d: global mismatch got crit=%d high=%d jc=%d want crit=%d high=%d jc=%d",
				page, summary.OpenCriticalCount, summary.OpenHighCount, summary.OpenJudolCloakingCount, expectCrit, expectHigh, expectJC)
		}
		for _, row := range summary.Assets {
			if _, dup := seen[row.ID]; dup {
				t.Fatalf("duplicate asset %s across dashboard pages", row.ID)
			}
			seen[row.ID] = row
		}
	}
	if len(seen) != totalAssets {
		t.Fatalf("expected %d unique assets across 3 dashboard pages, got %d", totalAssets, len(seen))
	}
	site54 := seen[assetIDs[54]]
	if site54.OpenCriticalCount != 2 || site54.OpenHighCount != 2 || !site54.HasJudolIndicator || !site54.HasCloakingIndicator {
		t.Fatalf("unexpected exact aggregates for site 54: %+v", site54)
	}

	// Blocker 2: OWASP filter applied BEFORE pagination finds records strictly beyond page 1
	owaspAssetID := assetIDs[1]
	owaspRunID := runIDs[1]
	older := now.Add(-24 * time.Hour)
	for i := 0; i < 2; i++ {
		if _, _, err := repo.UpsertFindingAndOccurrence(ctx, UpsertFindingInput{
			AssetID: owaspAssetID, ScanRunID: owaspRunID, CheckKey: "judol_content",
			RuleCode: fmt.Sprintf("OLD_A08_%d", i), Category: "judol", Severity: SeverityHigh,
			Source: SourceAutomated, DetectionMode: ModeBlackBox,
			Title: fmt.Sprintf("Old A08 %d", i), SummaryPlain: "s", ImpactPlain: "i", RemediationSteps: "r",
			OWASPCategory: strPtr("A08:2025"), Location: fmt.Sprintf("/a08/%d", i), EvidenceRedacted: json.RawMessage(`{}`), DetectedAt: older,
		}); err != nil {
			t.Fatalf("insert older A08 %d: %v", i, err)
		}
	}
	newer := now.Add(time.Minute)
	for i := 0; i < 25; i++ {
		if _, _, err := repo.UpsertFindingAndOccurrence(ctx, UpsertFindingInput{
			AssetID: owaspAssetID, ScanRunID: owaspRunID, CheckKey: "security_headers",
			RuleCode: fmt.Sprintf("NEW_A02_%02d", i), Category: "headers", Severity: SeverityLow,
			Source: SourceAutomated, DetectionMode: ModeBlackBox,
			Title: fmt.Sprintf("New A02 %02d", i), SummaryPlain: "s", ImpactPlain: "i", RemediationSteps: "r",
			OWASPCategory: strPtr("A02:2025"), Location: fmt.Sprintf("/a02/%d", i), EvidenceRedacted: json.RawMessage(`{}`), DetectedAt: newer,
		}); err != nil {
			t.Fatalf("insert newer A02 %d: %v", i, err)
		}
	}

	unfiltered, _, err := svc.ListFindings(ctx, FindingFilter{AssetID: &owaspAssetID}, pagination.Params{Page: 1, PerPage: 20})
	if err != nil {
		t.Fatalf("ListFindings unfiltered: %v", err)
	}
	for _, f := range unfiltered {
		if f.OWASPCategory != nil && *f.OWASPCategory == "A08:2025" {
			t.Fatalf("test setup invalid: A08:2025 appeared on unfiltered page 1")
		}
	}
	filtered, fTotal, err := svc.ListFindings(ctx, FindingFilter{AssetID: &owaspAssetID, OWASPCategory: "A08:2025"}, pagination.Params{Page: 1, PerPage: 20})
	if err != nil || fTotal != 2 || len(filtered) != 2 {
		t.Fatalf("expected server-side OWASP filter A08:2025 to find 2 items beyond page 1, got total=%d len=%d err=%v", fTotal, len(filtered), err)
	}
	for _, f := range filtered {
		if f.OWASPCategory == nil || *f.OWASPCategory != "A08:2025" {
			t.Fatalf("unexpected OWASP category in filtered result: %+v", f)
		}
	}
}
