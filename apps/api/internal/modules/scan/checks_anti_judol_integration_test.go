package scan

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bmafazi/kedavra/apps/api/internal/modules/auditlog"
	"github.com/bmafazi/kedavra/apps/api/internal/platform/safefetch"
	"github.com/google/uuid"
)

func TestAntiJudolIntegrationAgainstLabFixture(t *testing.T) {
	db := openIntegrationPostgres(t)
	ctx := context.Background()
	repo := NewRepository(db)
	auditSvc := auditlog.NewService(auditlog.NewRepository(db))
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))

	if _, err := repo.SeedDefaultKeywordRules(ctx); err != nil {
		t.Fatalf("SeedDefaultKeywordRules: %v", err)
	}

	labBase := strings.TrimRight(strings.TrimSpace(os.Getenv("TEST_LAB_URL")), "/")
	if labBase == "" {
		labBase = "http://127.0.0.1:8090"
	}

	suffix := strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
	ownerID, _ := uuid.NewV7()
	assetID, _ := uuid.NewV7()
	if err := db.WithContext(ctx).Exec(
		"INSERT INTO users (id, username, email, password_hash, name, is_active) VALUES (?, ?, ?, ?, ?, true)",
		ownerID, "aj_"+suffix, "aj_"+suffix+"@example.test", "test-hash", "AntiJudol Lab Test",
	).Error; err != nil {
		t.Fatalf("insert user: %v", err)
	}
	if err := db.WithContext(ctx).Exec(
		"INSERT INTO assets (id, name, base_url, hostname, environment, app_stack, proxy_type, criticality, verification_status, owner_id) VALUES (?, 'Lab AntiJudol Fixture', ?, '127.0.0.1', 'lab', 'other', 'nginx', 'medium', 'unverified', ?)",
		assetID, labBase+"/", ownerID,
	).Error; err != nil {
		t.Fatalf("insert lab asset: %v", err)
	}
	t.Cleanup(func() {
		_ = db.Exec("DELETE FROM audit_logs WHERE resource_id = ?", assetID)
		_ = db.Exec("DELETE FROM assets WHERE id = ?", assetID)
		_ = db.Exec("DELETE FROM users WHERE id = ?", ownerID)
	})

	client, err := safefetch.NewClient(safefetch.Config{
		Timeout:         3 * time.Second,
		MaxBodyBytes:    2 * 1024 * 1024,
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

	runPath := func(path string, checks []ScannerCheck) ([]Finding, []string) {
		t.Helper()
		if err := db.WithContext(ctx).Exec("DELETE FROM findings WHERE asset_id = ?", assetID).Error; err != nil {
			t.Fatalf("clear findings: %v", err)
		}
		if err := db.WithContext(ctx).Exec("UPDATE assets SET base_url = ? WHERE id = ?", labBase+path, assetID).Error; err != nil {
			t.Fatalf("update base_url to %s: %v", path, err)
		}
		svc := NewService(repo, auditSvc, &fakeDispatcher{}, client, checks, policy, logger)
		run, err := svc.Trigger(ctx, assetID.String(), TriggerScanRequest{Profile: ProfileSafe}, ownerID, "127.0.0.1")
		if err != nil {
			t.Fatalf("Trigger %s: %v", path, err)
		}
		if err := svc.Execute(ctx, run.ID); err != nil {
			t.Fatalf("Execute %s: %v", path, err)
		}
		findings, err := repo.ListFindingsByAsset(ctx, assetID)
		if err != nil {
			t.Fatalf("ListFindingsByAsset %s: %v", path, err)
		}
		var evidences []string
		_ = db.WithContext(ctx).Raw(`
			SELECT fo.evidence_redacted::text FROM finding_occurrences fo
			JOIN findings f ON f.id = fo.finding_id WHERE f.asset_id = ?`, assetID).Scan(&evidences)
		return findings, evidences
	}

	hasRule := func(findings []Finding, code string) bool {
		for _, f := range findings {
			if f.RuleCode == code {
				return true
			}
		}
		return false
	}

	// 1. Clean baseline "/" has zero anti-judol / hidden / redirect / cloaking findings
	cleanChecks := []ScannerCheck{JudolContentCheck{}, HiddenLinksCheck{}, RedirectCheck{}, CloakingCheck{}}
	if fs, _ := runPath("/", cleanChecks); len(fs) != 0 {
		t.Fatalf("expected 0 findings on clean baseline /, got %+v", fs)
	}

	// 2. /judol-keyword -> JUDOL_CONTENT_DETECTED (slot gacor + maxwin + sbobet = 235)
	if fs, ev := runPath("/judol-keyword", []ScannerCheck{JudolContentCheck{}}); !hasRule(fs, "JUDOL_CONTENT_DETECTED") {
		t.Fatalf("expected JUDOL_CONTENT_DETECTED on /judol-keyword, got %+v", fs)
	} else if !strings.Contains(strings.Join(ev, "\n"), "slot gacor") {
		t.Fatalf("expected matched keyword metadata in evidence, got %v", ev)
	}

	// 3. /hidden-link -> HIDDEN_EXTERNAL_LINK redacted to origin only (no /promo path)
	if fs, ev := runPath("/hidden-link", []ScannerCheck{HiddenLinksCheck{}}); !hasRule(fs, "HIDDEN_EXTERNAL_LINK") {
		t.Fatalf("expected HIDDEN_EXTERNAL_LINK on /hidden-link, got %+v", fs)
	} else if strings.Contains(strings.Join(ev, "\n"), "/promo") {
		t.Fatalf("hidden link path leaked in evidence: %v", ev)
	} else if fs[0].AffectedURL == nil || *fs[0].AffectedURL != "https://spam.example.invalid" {
		t.Fatalf("expected origin-only affected_url, got %v", fs[0].AffectedURL)
	}

	// 4. /redirect-spam -> CROSS_ORIGIN_HTTP_REDIRECT without dialing redirect-fixture.example.invalid
	if fs, ev := runPath("/redirect-spam", []ScannerCheck{RedirectCheck{}}); !hasRule(fs, "CROSS_ORIGIN_HTTP_REDIRECT") {
		t.Fatalf("expected CROSS_ORIGIN_HTTP_REDIRECT on /redirect-spam, got %+v", fs)
	} else if !strings.Contains(strings.Join(ev, "\n"), "https://redirect-fixture.example.invalid") {
		t.Fatalf("expected redacted redirect origin in evidence, got %v", ev)
	}

	// 5. /cloaking -> CLOAKING_DETECTED with bot keyword score & new external origin
	if fs, ev := runPath("/cloaking", []ScannerCheck{CloakingCheck{}}); !hasRule(fs, "CLOAKING_DETECTED") {
		t.Fatalf("expected CLOAKING_DETECTED on /cloaking, got %+v", fs)
	} else {
		joined := strings.Join(ev, "\n")
		if !strings.Contains(joined, "https://cloaked.example.invalid") || !strings.Contains(joined, `"title_changed": true`) && !strings.Contains(joined, `"title_changed":true`) {
			t.Fatalf("unexpected cloaking evidence: %s", joined)
		}
	}

	// 6. Baseline diff against live "/" fixture: matches clean "/", fires BASELINE_CHANGED on mismatched baseline
	cleanResp, err := client.Get(ctx, labBase+"/")
	if err != nil {
		t.Fatalf("fetch clean baseline /: %v", err)
	}
	snap, err := ExtractPageSnapshot(labBase+"/", cleanResp.Body)
	if err != nil {
		t.Fatalf("ExtractPageSnapshot: %v", err)
	}
	bID, _ := uuid.NewV7()
	now := time.Now().UTC()
	title := snap.Title
	domJSON, _ := json.Marshal(snap.ExternalDomains)
	scrJSON, _ := json.Marshal(snap.ScriptSources)
	if _, err := repo.CreatePageBaseline(ctx, PageBaseline{
		ID: bID, AssetID: assetID, PagePath: "/", ContentHash: snap.ContentHash,
		Title: &title, ExternalDomains: domJSON, ScriptSources: scrJSON,
		OutboundLinkCount: snap.OutboundLinkCount, IsApproved: true,
		ApprovedBy: &ownerID, ApprovedAt: &now, CreatedAt: now,
	}); err != nil {
		t.Fatalf("CreatePageBaseline: %v", err)
	}
	if fs, _ := runPath("/", []ScannerCheck{BaselineDiffCheck{}}); len(fs) != 0 {
		t.Fatalf("expected 0 baseline_diff findings on matching /, got %+v", fs)
	}
	// Create an approved baseline for /judol-keyword using "/" hash to prove drift detection in DB
	b2ID, _ := uuid.NewV7()
	if _, err := repo.CreatePageBaseline(ctx, PageBaseline{
		ID: b2ID, AssetID: assetID, PagePath: "/judol-keyword", ContentHash: snap.ContentHash,
		Title: &title, ExternalDomains: domJSON, ScriptSources: scrJSON,
		OutboundLinkCount: snap.OutboundLinkCount, IsApproved: true,
		ApprovedBy: &ownerID, ApprovedAt: &now, CreatedAt: now,
	}); err != nil {
		t.Fatalf("CreatePageBaseline /judol-keyword: %v", err)
	}
	if fs, _ := runPath("/judol-keyword", []ScannerCheck{BaselineDiffCheck{}}); !hasRule(fs, "BASELINE_CHANGED") {
		t.Fatalf("expected BASELINE_CHANGED on drifted /judol-keyword, got %+v", fs)
	}
}

func TestAntiJudolIntegrationFalsePositiveAndCloakingNoAutoResolve(t *testing.T) {
	db := openIntegrationPostgres(t)
	ctx := context.Background()
	repo := NewRepository(db)
	auditSvc := auditlog.NewService(auditlog.NewRepository(db))
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))

	if _, err := repo.SeedDefaultKeywordRules(ctx); err != nil {
		t.Fatalf("SeedDefaultKeywordRules: %v", err)
	}

	var failBot atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/berita":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><head><title>Edukasi Siber</title></head><body><p>Pemerintah mengedukasi masyarakat tentang bahaya situs judi online.</p></body></html>`))
		case "/cloak":
			if strings.Contains(strings.ToLower(r.Header.Get("User-Agent")), "googlebot") {
				if failBot.Load() {
					if hj, ok := w.(http.Hijacker); ok {
						conn, _, err := hj.Hijack()
						if err == nil {
							_ = conn.Close()
							return
						}
					}
					w.WriteHeader(http.StatusBadGateway)
					return
				}
				w.Header().Set("Content-Type", "text/html")
				_, _ = w.Write([]byte(`<html><head><title>Promo</title></head><body><p>slot gacor <a href="https://u:SYNTHETIC_C_USER@cloak.example.invalid/SYNTHETIC_C_PATH?tok=SYNTHETIC_C_Q">cek</a></p></body></html>`))
				return
			}
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><head><title>Portal</title></head><body><p>Konten resmi perusahaan.</p></body></html>`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	parsed, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse srv url: %v", err)
	}
	client, err := safefetch.NewClient(safefetch.Config{
		Timeout:         2 * time.Second,
		MaxBodyBytes:    2 * 1024 * 1024,
		MaxRedirects:    2,
		AllowLabTargets: true,
		LabAllowedHosts: []string{parsed.Host},
		Environment:     "test",
	})
	if err != nil {
		t.Fatalf("safefetch client: %v", err)
	}
	policy := ScanPolicy{Environment: "test", AllowLabTargets: true, LabAllowedHosts: []string{parsed.Host}}

	suffix := strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
	ownerID, _ := uuid.NewV7()
	assetID, _ := uuid.NewV7()
	if err := db.WithContext(ctx).Exec(
		"INSERT INTO users (id, username, email, password_hash, name, is_active) VALUES (?, ?, ?, ?, ?, true)",
		ownerID, "ajfp_"+suffix, "ajfp_"+suffix+"@example.test", "test-hash", "AntiJudol FP Test",
	).Error; err != nil {
		t.Fatalf("insert user: %v", err)
	}
	if err := db.WithContext(ctx).Exec(
		"INSERT INTO assets (id, name, base_url, hostname, environment, app_stack, proxy_type, criticality, verification_status, owner_id) VALUES (?, 'FP Fixture', ?, ?, 'lab', 'other', 'nginx', 'medium', 'unverified', ?)",
		assetID, srv.URL+"/berita", parsed.Hostname(), ownerID,
	).Error; err != nil {
		t.Fatalf("insert asset: %v", err)
	}
	t.Cleanup(func() {
		_ = db.Exec("DELETE FROM audit_logs WHERE resource_id = ?", assetID)
		_ = db.Exec("DELETE FROM assets WHERE id = ?", assetID)
		_ = db.Exec("DELETE FROM users WHERE id = ?", ownerID)
	})

	execScan := func(checks []ScannerCheck) uuid.UUID {
		t.Helper()
		svc := NewService(repo, auditSvc, &fakeDispatcher{}, client, checks, policy, logger)
		run, tErr := svc.Trigger(ctx, assetID.String(), TriggerScanRequest{Profile: ProfileSafe}, ownerID, "127.0.0.1")
		if tErr != nil {
			t.Fatalf("Trigger: %v", tErr)
		}
		if eErr := svc.Execute(ctx, run.ID); eErr != nil {
			t.Fatalf("Execute: %v", eErr)
		}
		return run.ID
	}

	// False-positive news page -> 0 findings
	execScan([]ScannerCheck{JudolContentCheck{}})
	if fs, err := repo.ListFindingsByAsset(ctx, assetID); err != nil || len(fs) != 0 {
		t.Fatalf("expected 0 findings on news article, got %+v err=%v", fs, err)
	}

	// Cloaking detected on run 1 with secret URL redacted
	if err := db.WithContext(ctx).Exec("UPDATE assets SET base_url = ? WHERE id = ?", srv.URL+"/cloak", assetID).Error; err != nil {
		t.Fatalf("update base_url: %v", err)
	}
	execScan([]ScannerCheck{CloakingCheck{}})
	var evs []string
	_ = db.WithContext(ctx).Raw(`
		SELECT fo.evidence_redacted::text FROM finding_occurrences fo
		JOIN findings f ON f.id = fo.finding_id WHERE f.asset_id = ?`, assetID).Scan(&evs)
	joined := strings.Join(evs, "\n")
	for _, secret := range []string{"SYNTHETIC_C_USER", "SYNTHETIC_C_PATH", "SYNTHETIC_C_Q"} {
		if strings.Contains(joined, secret) {
			t.Fatalf("cloaking evidence leaked %q: %s", secret, joined)
		}
	}

	// Bot fetch fails on run 2 -> check status is error & prior CLOAKING_DETECTED stays open
	failBot.Store(true)
	run2 := execScan([]ScannerCheck{CloakingCheck{}})
	var chkStatus string
	_ = db.WithContext(ctx).Raw("SELECT status::text FROM scan_checks WHERE scan_run_id = ? AND check_key = 'cloaking_check'", run2).Scan(&chkStatus)
	if chkStatus != "error" {
		t.Fatalf("expected cloaking_check status=error when bot fetch fails, got %q", chkStatus)
	}
	var fStatus string
	_ = db.WithContext(ctx).Raw("SELECT status::text FROM findings WHERE asset_id = ? AND rule_code = 'CLOAKING_DETECTED'", assetID).Scan(&fStatus)
	if fStatus != "open" {
		t.Fatalf("expected prior CLOAKING_DETECTED to stay open on errored check, got %q", fStatus)
	}
}
