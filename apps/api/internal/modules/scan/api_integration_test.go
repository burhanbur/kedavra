package scan

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/bmafazi/kedavra/apps/api/internal/modules/auditlog"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/apperror"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/pagination"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

type failingAuditRecorder struct{}

func (failingAuditRecorder) RecordInTx(_ context.Context, _ *gorm.DB, _ auditlog.Entry) error {
	return errors.New("synthetic audit failure")
}

func TestFindingsBaselinesAndKeywordRulesAPIIntegration(t *testing.T) {
	db := openIntegrationPostgres(t)
	ctx := context.Background()
	repo := NewRepository(db)
	auditSvc := auditlog.NewService(auditlog.NewRepository(db))
	disp := &fakeDispatcher{}
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	policy := ScanPolicy{Environment: "test", AllowLabTargets: true, LabAllowedHosts: []string{"127.0.0.1:8090"}}
	svc := NewService(repo, auditSvc, disp, nil, nil, policy, logger)

	suffix := strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
	ownerID, _ := uuid.NewV7()
	assetID, _ := uuid.NewV7()
	otherAssetID, _ := uuid.NewV7()
	if err := db.WithContext(ctx).Exec(
		"INSERT INTO users (id, username, email, password_hash, name, is_active) VALUES (?, ?, ?, ?, ?, true)",
		ownerID, "api11_"+suffix, "api11_"+suffix+"@example.test", "test-hash", "API 11 Test",
	).Error; err != nil {
		t.Fatalf("insert user: %v", err)
	}
	if err := db.WithContext(ctx).Exec(
		"INSERT INTO assets (id, name, base_url, hostname, environment, app_stack, proxy_type, criticality, verification_status, verified_at, owner_id) VALUES (?, 'Laravel App', 'https://laravel-"+suffix+".example.test/', ?, 'production', 'laravel', 'nginx', 'high', 'verified', NOW(), ?)",
		assetID, "laravel-"+suffix+".example.test", ownerID,
	).Error; err != nil {
		t.Fatalf("insert asset: %v", err)
	}
	if err := db.WithContext(ctx).Exec(
		"INSERT INTO assets (id, name, base_url, hostname, environment, app_stack, proxy_type, criticality, verification_status, verified_at, owner_id) VALUES (?, 'Other App', 'https://other-"+suffix+".example.test/', ?, 'production', 'wordpress', 'apache2', 'medium', 'verified', NOW(), ?)",
		otherAssetID, "other-"+suffix+".example.test", ownerID,
	).Error; err != nil {
		t.Fatalf("insert other asset: %v", err)
	}
	t.Cleanup(func() {
		_ = db.Exec("DELETE FROM audit_logs WHERE actor_id = ?", ownerID)
		_ = db.Exec("DELETE FROM assets WHERE id IN (?, ?)", assetID, otherAssetID)
		_ = db.Exec("DELETE FROM users WHERE id = ?", ownerID)
	})

	// Seed one scan run + finding for assetID
	runID, _ := uuid.NewV7()
	now := time.Now().UTC()
	if _, err := repo.CreateScanRun(ctx, ScanRun{
		ID: runID, AssetID: assetID, Mode: ModeBlackBox, Profile: ProfileSafe,
		Status: RunStatusCompleted, TargetURL: "https://laravel-" + suffix + ".example.test/",
		CreatedBy: &ownerID, CreatedAt: now,
	}); err != nil {
		t.Fatalf("CreateScanRun: %v", err)
	}
	finding, _, err := repo.UpsertFindingAndOccurrence(ctx, UpsertFindingInput{
		AssetID: assetID, ScanRunID: runID, CheckKey: "exposed_paths",
		RuleCode: "EXPOSED_ENV_FILE", Category: "exposure", Severity: SeverityCritical,
		Source: SourceAutomated, DetectionMode: ModeBlackBox,
		Title: "File .env terbuka", SummaryPlain: "Terbuka", ImpactPlain: "Bahaya", RemediationSteps: "Blokir",
		Location: "/.env", EvidenceRedacted: json.RawMessage(`{"path":"/.env","status_code":200}`), DetectedAt: now,
	})
	if err != nil {
		t.Fatalf("UpsertFindingAndOccurrence: %v", err)
	}

	// 1. Findings list filter + detail with Laravel+Nginx playbook
	items, total, err := svc.ListFindings(ctx, FindingFilter{
		AssetID: &assetID, Severity: SeverityCritical, Category: "exposure", Source: SourceAutomated, DetectionMode: ModeBlackBox,
	}, pagination.Params{Page: 1, PerPage: 20})
	if err != nil || total != 1 || len(items) != 1 || items[0].ID != finding.ID {
		t.Fatalf("unexpected ListFindings result: total=%d len=%d err=%v", total, len(items), err)
	}
	detail, err := svc.GetFinding(ctx, finding.ID.String())
	if err != nil {
		t.Fatalf("GetFinding: %v", err)
	}
	if detail.Playbook == nil || detail.Playbook.AppStack != "laravel" || detail.Playbook.ProxyType != "nginx" || !strings.Contains(detail.Playbook.StackGuidance, "public/") {
		t.Fatalf("expected tailored laravel/nginx playbook, got %+v", detail.Playbook)
	}
	if len(detail.Occurrences) != 1 {
		t.Fatalf("expected 1 occurrence on finding detail, got %d", len(detail.Occurrences))
	}

	// 2. Status transitions + resolved_at + audit log + invalid transition 409 + audit rollback
	inProg, err := svc.UpdateFindingStatus(ctx, finding.ID.String(), UpdateFindingStatusRequest{Status: FindingStatusInProgress}, ownerID, "127.0.0.1")
	if err != nil || inProg.Status != FindingStatusInProgress {
		t.Fatalf("open->in_progress failed: %+v err=%v", inProg, err)
	}
	resolved, err := svc.UpdateFindingStatus(ctx, finding.ID.String(), UpdateFindingStatusRequest{Status: FindingStatusResolved}, ownerID, "127.0.0.1")
	if err != nil || resolved.ResolvedAt == nil {
		t.Fatalf("in_progress->resolved should set resolved_at: %+v err=%v", resolved, err)
	}
	if _, err := svc.UpdateFindingStatus(ctx, finding.ID.String(), UpdateFindingStatusRequest{Status: FindingStatusFalsePositive}, ownerID, "127.0.0.1"); err == nil {
		t.Fatal("expected resolved->false_positive rejected")
	} else if appErr, ok := err.(*apperror.Error); !ok || appErr.Status != http.StatusConflict {
		t.Fatalf("expected 409 Conflict, got %v", err)
	}
	// Rollback test when audit fails
	failSvc := NewService(repo, failingAuditRecorder{}, disp, nil, nil, policy, logger)
	if _, err := failSvc.UpdateFindingStatus(ctx, finding.ID.String(), UpdateFindingStatusRequest{Status: FindingStatusOpen}, ownerID, "127.0.0.1"); err == nil {
		t.Fatal("expected error when audit insert fails")
	}
	stillResolved, _ := repo.GetFindingByID(ctx, finding.ID)
	if stillResolved.Status != FindingStatusResolved {
		t.Fatalf("expected status rollback to resolved on audit failure, got %q", stillResolved.Status)
	}
	// Re-open clears resolved_at
	reopened, err := svc.UpdateFindingStatus(ctx, finding.ID.String(), UpdateFindingStatusRequest{Status: FindingStatusOpen}, ownerID, "127.0.0.1")
	if err != nil || reopened.ResolvedAt != nil {
		t.Fatalf("resolved->open should clear resolved_at: %+v err=%v", reopened, err)
	}

	// 3. Re-scan finding triggers queued safe scan
	rescanRun, err := svc.RescanFinding(ctx, finding.ID.String(), ownerID, "127.0.0.1")
	if err != nil || rescanRun.Status != RunStatusQueued || rescanRun.AssetID != assetID {
		t.Fatalf("RescanFinding failed: %+v err=%v", rescanRun, err)
	}

	// 4. Baselines create (redacts script origin), history, cross-asset 404, approval switch + audit
	b1, err := svc.CreateBaseline(ctx, assetID.String(), CreateBaselineRequest{
		PagePath:          "/",
		ContentHash:       strings.Repeat("a", 64),
		ScriptSources:     []string{"https://u:SYNTHETIC_SECRET@cdn.example.invalid/app.js?tok=SYNTHETIC_TOK"},
		ExternalDomains:   []string{"CDN.EXAMPLE.INVALID."},
		OutboundLinkCount: 1,
		Approve:           true,
	}, ownerID, "127.0.0.1")
	if err != nil || !b1.IsApproved {
		t.Fatalf("CreateBaseline b1 failed: %+v err=%v", b1, err)
	}
	if strings.Contains(string(b1.ScriptSources), "SYNTHETIC_SECRET") || strings.Contains(string(b1.ScriptSources), "SYNTHETIC_TOK") {
		t.Fatalf("baseline script_sources leaked raw URL: %s", b1.ScriptSources)
	}
	b2, err := svc.CreateBaseline(ctx, assetID.String(), CreateBaselineRequest{
		PagePath: "/", ContentHash: strings.Repeat("b", 64), OutboundLinkCount: 2, Approve: false,
	}, ownerID, "127.0.0.1")
	if err != nil || b2.IsApproved {
		t.Fatalf("CreateBaseline b2 failed: %+v err=%v", b2, err)
	}
	if _, err := svc.ApproveBaseline(ctx, otherAssetID.String(), b2.ID.String(), ownerID, "127.0.0.1"); err == nil {
		t.Fatal("expected cross-asset baseline approval rejected")
	}
	approvedB2, err := svc.ApproveBaseline(ctx, assetID.String(), b2.ID.String(), ownerID, "127.0.0.1")
	if err != nil || !approvedB2.IsApproved {
		t.Fatalf("ApproveBaseline b2 failed: %+v err=%v", approvedB2, err)
	}
	bList, bTotal, err := svc.ListBaselines(ctx, assetID.String(), "/", nil, pagination.Params{Page: 1, PerPage: 10})
	if err != nil || bTotal != 2 || len(bList) != 2 {
		t.Fatalf("ListBaselines failed: total=%d err=%v", bTotal, err)
	}
	activeBaseline, err := repo.GetApprovedPageBaseline(ctx, assetID, "/")
	if err != nil || activeBaseline.ID != b2.ID {
		t.Fatalf("expected b2 active baseline, got %+v err=%v", activeBaseline, err)
	}

	// 5. Keyword Rules CRUD + duplicate 409 + ReDoS regex 422 + audit rows
	createdRule, err := svc.CreateKeywordRule(ctx, CreateKeywordRuleRequest{
		Keyword: `  Slot\s+Uji_` + suffix + `  `, MatchType: MatchRegex, Category: KeywordCategorySlot, Weight: 70,
	}, ownerID, "127.0.0.1")
	if err != nil || !createdRule.IsActive {
		t.Fatalf("CreateKeywordRule failed: %+v err=%v", createdRule, err)
	}
	t.Cleanup(func() {
		_ = db.Exec("DELETE FROM keyword_rules WHERE id = ?", createdRule.ID)
	})
	if _, err := svc.CreateKeywordRule(ctx, CreateKeywordRuleRequest{
		Keyword: createdRule.Keyword, MatchType: MatchRegex, Category: KeywordCategorySlot, Weight: 70,
	}, ownerID, "127.0.0.1"); err == nil {
		t.Fatal("expected duplicate keyword rule 409")
	} else if appErr, ok := err.(*apperror.Error); !ok || appErr.Status != http.StatusConflict {
		t.Fatalf("expected 409 Conflict on duplicate rule, got %v", err)
	}
	if _, err := svc.CreateKeywordRule(ctx, CreateKeywordRuleRequest{
		Keyword: `(a+)+`, MatchType: MatchRegex, Category: KeywordCategoryJudol, Weight: 50,
	}, ownerID, "127.0.0.1"); err == nil {
		t.Fatal("expected ReDoS regex rejected")
	}
	inactive := false
	weight := 85
	updatedRule, err := svc.UpdateKeywordRule(ctx, createdRule.ID.String(), UpdateKeywordRuleRequest{
		Weight: &weight, IsActive: &inactive,
	}, ownerID, "127.0.0.1")
	if err != nil || updatedRule.Weight != 85 || updatedRule.IsActive {
		t.Fatalf("UpdateKeywordRule failed: %+v err=%v", updatedRule, err)
	}
	if err := svc.DeleteKeywordRule(ctx, createdRule.ID.String(), ownerID, "127.0.0.1"); err != nil {
		t.Fatalf("DeleteKeywordRule failed: %v", err)
	}

	var auditCount int64
	_ = db.WithContext(ctx).Raw("SELECT count(*) FROM audit_logs WHERE actor_id = ? AND action IN ('finding.status_updated', 'baseline.created', 'baseline.approved', 'keyword_rule.created', 'keyword_rule.updated', 'keyword_rule.deleted')", ownerID).Scan(&auditCount)
	if auditCount < 8 {
		t.Fatalf("expected at least 8 audit_logs entries for findings/baselines/rules mutations, got %d", auditCount)
	}
}

func TestKeywordRegexCasePreservedAndBaselineRejectsInvalidInputs(t *testing.T) {
	db := openIntegrationPostgres(t)
	ctx := context.Background()
	repo := NewRepository(db)
	auditSvc := auditlog.NewService(auditlog.NewRepository(db))
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	svc := NewService(repo, auditSvc, &fakeDispatcher{}, nil, nil, ScanPolicy{Environment: "test"}, logger)

	suffix := strings.ReplaceAll(uuid.NewString(), "-", "")[:10]
	ownerID, _ := uuid.NewV7()
	assetID, _ := uuid.NewV7()
	if err := db.WithContext(ctx).Exec(
		"INSERT INTO users (id, username, email, password_hash, name, is_active) VALUES (?, ?, ?, ?, ?, true)",
		ownerID, "api11r1_"+suffix, "api11r1_"+suffix+"@example.test", "test-hash", "API 11 R1 Test",
	).Error; err != nil {
		t.Fatalf("insert user: %v", err)
	}
	if err := db.WithContext(ctx).Exec(
		"INSERT INTO assets (id, name, base_url, hostname, environment, app_stack, proxy_type, criticality, verification_status, verified_at, owner_id) VALUES (?, 'R1 App', 'https://r1-"+suffix+".example.test/', ?, 'production', 'laravel', 'nginx', 'high', 'verified', NOW(), ?)",
		assetID, "r1-"+suffix+".example.test", ownerID,
	).Error; err != nil {
		t.Fatalf("insert asset: %v", err)
	}
	t.Cleanup(func() {
		_ = db.Exec("DELETE FROM audit_logs WHERE actor_id = ?", ownerID)
		_ = db.Exec("DELETE FROM assets WHERE id = ?", assetID)
		_ = db.Exec("DELETE FROM users WHERE id = ?", ownerID)
	})

	// Blocker 1: create & PATCH regex rule preserve case and semantic meaning in PostgreSQL
	createPattern := `Slot\S+` + suffix
	rule, err := svc.CreateKeywordRule(ctx, CreateKeywordRuleRequest{
		Keyword: "  " + createPattern + "  ", MatchType: MatchRegex, Category: KeywordCategorySlot, Weight: 75,
	}, ownerID, "127.0.0.1")
	if err != nil {
		t.Fatalf("CreateKeywordRule regex: %v", err)
	}
	t.Cleanup(func() {
		_ = db.Exec("DELETE FROM keyword_rules WHERE id = ?", rule.ID)
	})
	if rule.Keyword != createPattern {
		t.Fatalf("expected stored regex %q verbatim, got %q", createPattern, rule.Keyword)
	}
	reloaded, err := repo.GetKeywordRuleByID(ctx, rule.ID)
	if err != nil || reloaded.Keyword != createPattern {
		t.Fatalf("reloaded regex mismatch: %+v err=%v", reloaded, err)
	}
	if scoreKeywords("SlotX"+suffix, []KeywordRule{reloaded}).Score != 75 {
		t.Fatalf("reloaded regex failed to match non-whitespace")
	}
	if scoreKeywords("Slot "+suffix, []KeywordRule{reloaded}).Score != 0 {
		t.Fatalf("reloaded regex erroneously matched whitespace (\\S became \\s?)")
	}

	patchPattern := `MAX\D+` + strings.ToUpper(suffix)
	updated, err := svc.UpdateKeywordRule(ctx, rule.ID.String(), UpdateKeywordRuleRequest{
		Keyword: &patchPattern,
	}, ownerID, "127.0.0.1")
	if err != nil || updated.Keyword != patchPattern {
		t.Fatalf("PATCH regex altered pattern: got %+v err=%v", updated, err)
	}
	reloaded2, _ := repo.GetKeywordRuleByID(ctx, rule.ID)
	if scoreKeywords("MAXabc"+strings.ToUpper(suffix), []KeywordRule{reloaded2}).Score != 75 {
		t.Fatalf("PATCHed regex failed to match non-digit")
	}
	if scoreKeywords("MAX123"+strings.ToUpper(suffix), []KeywordRule{reloaded2}).Score != 0 {
		t.Fatalf("PATCHed regex erroneously matched digits (\\D became \\d?)")
	}

	// Literal keyword still lowercased (and switching regex -> substring lowercases cleanly)
	litRule, err := svc.CreateKeywordRule(ctx, CreateKeywordRuleRequest{
		Keyword: "  DemoSlot_" + strings.ToUpper(suffix) + "  ", MatchType: MatchWord, Category: KeywordCategorySlot, Weight: 40,
	}, ownerID, "127.0.0.1")
	if err != nil || litRule.Keyword != "demoslot_"+strings.ToLower(suffix) {
		t.Fatalf("expected literal keyword lowercased, got %+v err=%v", litRule, err)
	}
	t.Cleanup(func() {
		_ = db.Exec("DELETE FROM keyword_rules WHERE id = ?", litRule.ID)
	})
	sub := MatchSubstring
	switched, err := svc.UpdateKeywordRule(ctx, rule.ID.String(), UpdateKeywordRuleRequest{MatchType: &sub}, ownerID, "127.0.0.1")
	if err != nil || switched.Keyword != strings.ToLower(patchPattern) {
		t.Fatalf("expected switching regex->substring to lowercase keyword, got %+v err=%v", switched, err)
	}

	// Blocker 2: invalid page_path & external_domains rejected BEFORE DB storage and never echoed in response
	validHash := strings.Repeat("c", 64)
	badReqs := []struct {
		name   string
		req    CreateBaselineRequest
		marker string
	}{
		{"path_query", CreateBaselineRequest{PagePath: "/x?tok=SYNTHETIC_PATH_QUERY", ContentHash: validHash}, "SYNTHETIC_PATH_QUERY"},
		{"path_fragment", CreateBaselineRequest{PagePath: "/x#SYNTHETIC_PATH_FRAG", ContentHash: validHash}, "SYNTHETIC_PATH_FRAG"},
		{"domain_path", CreateBaselineRequest{PagePath: "/", ContentHash: validHash, ExternalDomains: []string{"evil.example.invalid/SYNTHETIC_DOM_PATH"}}, "SYNTHETIC_DOM_PATH"},
		{"domain_scheme", CreateBaselineRequest{PagePath: "/", ContentHash: validHash, ExternalDomains: []string{"https://SYNTHETIC_DOM_SCHEME.example.invalid"}}, "SYNTHETIC_DOM_SCHEME"},
		{"domain_port", CreateBaselineRequest{PagePath: "/", ContentHash: validHash, ExternalDomains: []string{"SYNTHETIC_DOM_PORT.example.invalid:8443"}}, "SYNTHETIC_DOM_PORT"},
	}
	for _, tc := range badReqs {
		_, err := svc.CreateBaseline(ctx, assetID.String(), tc.req, ownerID, "127.0.0.1")
		if err == nil {
			t.Fatalf("%s: expected 422 rejection", tc.name)
		}
		if strings.Contains(err.Error(), tc.marker) {
			t.Fatalf("%s: error message echoed synthetic marker %q: %v", tc.name, tc.marker, err)
		}
		if appErr, ok := apperror.As(err); !ok || appErr.Status != http.StatusUnprocessableEntity {
			t.Fatalf("%s: expected 422 UnprocessableEntity, got %v", tc.name, err)
		}
	}
	var baselineCount int64
	_ = db.WithContext(ctx).Raw("SELECT count(*) FROM page_baselines WHERE asset_id = ?", assetID).Scan(&baselineCount)
	if baselineCount != 0 {
		t.Fatalf("expected 0 baselines stored after invalid requests, got %d", baselineCount)
	}
}
