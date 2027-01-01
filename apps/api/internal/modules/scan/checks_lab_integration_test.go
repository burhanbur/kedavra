package scan

import (
	"context"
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

func TestSafeChecksIntegrationAgainstLabFixture(t *testing.T) {
	db := openIntegrationPostgres(t)
	ctx := context.Background()
	repo := NewRepository(db)
	auditSvc := auditlog.NewService(auditlog.NewRepository(db))
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))

	labBase := strings.TrimRight(strings.TrimSpace(os.Getenv("TEST_LAB_URL")), "/")
	if labBase == "" {
		labBase = "http://127.0.0.1:8090"
	}

	suffix := strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
	ownerID, _ := uuid.NewV7()
	assetID, _ := uuid.NewV7()
	if err := db.WithContext(ctx).Exec(
		"INSERT INTO users (id, username, email, password_hash, name, is_active) VALUES (?, ?, ?, ?, ?, true)",
		ownerID, "chk_"+suffix, "chk_"+suffix+"@example.test", "test-hash", "Checks Lab Test",
	).Error; err != nil {
		t.Fatalf("insert user: %v", err)
	}
	if err := db.WithContext(ctx).Exec(
		"INSERT INTO assets (id, name, base_url, hostname, environment, app_stack, proxy_type, criticality, verification_status, owner_id) VALUES (?, 'Lab Fixture', ?, '127.0.0.1', 'lab', 'other', 'nginx', 'medium', 'unverified', ?)",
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

	runPath := func(path string, checks []ScannerCheck) ([]Finding, []string) {
		t.Helper()
		if err := db.WithContext(ctx).Exec("DELETE FROM findings WHERE asset_id = ?", assetID).Error; err != nil {
			t.Fatalf("clear findings: %v", err)
		}
		if err := db.WithContext(ctx).Exec("UPDATE assets SET base_url = ? WHERE id = ?", labBase+path, assetID).Error; err != nil {
			t.Fatalf("update base_url to %s: %v", path, err)
		}
		disp := &fakeDispatcher{}
		svc := NewService(repo, auditSvc, disp, client, checks, policy, logger)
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
			JOIN findings f ON f.id = fo.finding_id
			WHERE f.asset_id = ?`, assetID).Scan(&evidences)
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

	assertNoLeak := func(label string, evidences []string, needles ...string) {
		t.Helper()
		joined := strings.ToLower(strings.Join(evidences, "\n"))
		for _, n := range needles {
			if strings.Contains(joined, strings.ToLower(n)) {
				t.Fatalf("%s leaked raw value %q in evidence: %s", label, n, joined)
			}
		}
	}

	// Clean baseline "/" -> clean on headers (except optional info Permissions-Policy), cookies, CORS, dir listing, SRI, verbose errors
	cleanFindings, _ := runPath("/", []ScannerCheck{
		SecurityHeadersCheck{}, CookieFlagsCheck{}, CORSPolicyCheck{},
		DirectoryListingCheck{}, SRIIntegrityCheck{}, VerboseErrorsCheck{},
	})
	for _, f := range cleanFindings {
		if f.RuleCode != "HEADER_MISSING_PERMISSIONS_POLICY" {
			t.Fatalf("unexpected finding on clean baseline /: %+v", f)
		}
	}

	// Vulnerable fixture endpoints -> positive detections & zero raw secret/cookie/trace leakage
	if fs, _ := runPath("/missing-headers", []ScannerCheck{SecurityHeadersCheck{}}); !hasRule(fs, "HEADER_MISSING_CSP") {
		t.Fatalf("expected HEADER_MISSING_CSP, got %+v", fs)
	}
	if fs, ev := runPath("/weak-cookie", []ScannerCheck{CookieFlagsCheck{}}); !hasRule(fs, "COOKIE_MISSING_SECURE") {
		t.Fatalf("expected COOKIE_MISSING_SECURE, got %+v", fs)
	} else {
		assertNoLeak("/weak-cookie", ev, "fixture_only")
	}
	if fs, _ := runPath("/cors-wildcard", []ScannerCheck{CORSPolicyCheck{}}); !hasRule(fs, "CORS_WILDCARD_ORIGIN") {
		t.Fatalf("expected CORS_WILDCARD_ORIGIN, got %+v", fs)
	}
	if fs, ev := runPath("/", []ScannerCheck{ExposedPathsCheck{}}); !hasRule(fs, "EXPOSED_ENV_FILE") || !hasRule(fs, "EXPOSED_GIT_HEAD") {
		t.Fatalf("expected EXPOSED_ENV_FILE and EXPOSED_GIT_HEAD, got %+v", fs)
	} else {
		assertNoLeak("exposed_paths", ev, "dummy-not-a-real-secret", "FAKE_PASSWORD_PLACEHOLDER", "lab-fixture-only")
	}
	if fs, _ := runPath("/dir-listing/", []ScannerCheck{DirectoryListingCheck{}}); !hasRule(fs, "DIRECTORY_LISTING_ENABLED") {
		t.Fatalf("expected DIRECTORY_LISTING_ENABLED, got %+v", fs)
	}
	if fs, _ := runPath("/no-sri", []ScannerCheck{SRIIntegrityCheck{}}); !hasRule(fs, "MISSING_SRI_INTEGRITY") {
		t.Fatalf("expected MISSING_SRI_INTEGRITY, got %+v", fs)
	}
	if fs, ev := runPath("/debug-leak", []ScannerCheck{VerboseErrorsCheck{}}); !hasRule(fs, "VERBOSE_ERROR_EXPOSED") {
		t.Fatalf("expected VERBOSE_ERROR_EXPOSED, got %+v", fs)
	} else {
		assertNoLeak("/debug-leak", ev, "fake stack trace placeholder")
	}
}

type staticHTTPSFetcher struct {
	resp *safefetch.Response
}

func (f staticHTTPSFetcher) Get(_ context.Context, _ string) (*safefetch.Response, error) {
	return f.resp, nil
}

func (f staticHTTPSFetcher) Do(_ context.Context, _ *http.Request) (*safefetch.Response, error) {
	return f.resp, nil
}

func TestSafeChecksIntegrationRedactionAndIncompleteProbeGuard(t *testing.T) {
	db := openIntegrationPostgres(t)
	ctx := context.Background()
	repo := NewRepository(db)
	auditSvc := auditlog.NewService(auditlog.NewRepository(db))
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))

	var failEnvProbe atomic.Bool
	var serveGitHead atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.env":
			if failEnvProbe.Load() {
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
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("APP_ENV=test\nDB_PASSWORD=SYNTHETIC_ENV_SECRET\n"))
		case "/.git/HEAD":
			if serveGitHead.Load() {
				w.Header().Set("Content-Type", "text/plain")
				_, _ = w.Write([]byte("ref: refs/heads/SYNTHETIC_BRANCH_SECRET\n"))
				return
			}
			http.NotFound(w, r)
		case "/backup.zip":
			w.Header().Set("Content-Type", "application/zip; name=SYNTHETIC_CT_SECRET; note=SYNTHETIC_CT_PARAM")
			_, _ = w.Write([]byte("PK_SYNTHETIC_ARCHIVE_BODY"))
		case "/sri-secret":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><head>` +
				`<script src="https://u:SYNTHETIC_SRI_USER@cdn.example.invalid/SYNTHETIC_SRI_PATH/a.js?tok=SYNTHETIC_SRI_QUERY#SYNTHETIC_SRI_FRAG"></script>` +
				`<script src="https://bad%ZZSYNTHETIC_SRI_RAW/x.js"></script>` +
				`</head><body>ok</body></html>`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	parsed, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse httptest url: %v", err)
	}
	client, err := safefetch.NewClient(safefetch.Config{
		Timeout:         2 * time.Second,
		MaxBodyBytes:    256 * 1024,
		MaxRedirects:    2,
		AllowLabTargets: true,
		LabAllowedHosts: []string{parsed.Host},
		Environment:     "test",
	})
	if err != nil {
		t.Fatalf("safefetch client: %v", err)
	}
	policy := ScanPolicy{
		Environment:     "test",
		AllowLabTargets: true,
		LabAllowedHosts: []string{parsed.Host},
	}

	suffix := strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
	ownerID, _ := uuid.NewV7()
	assetID, _ := uuid.NewV7()
	if err := db.WithContext(ctx).Exec(
		"INSERT INTO users (id, username, email, password_hash, name, is_active) VALUES (?, ?, ?, ?, ?, true)",
		ownerID, "chk_r1_"+suffix, "chk_r1_"+suffix+"@example.test", "test-hash", "Checks R1 Test",
	).Error; err != nil {
		t.Fatalf("insert user: %v", err)
	}
	if err := db.WithContext(ctx).Exec(
		"INSERT INTO assets (id, name, base_url, hostname, environment, app_stack, proxy_type, criticality, verification_status, owner_id) VALUES (?, 'Checks R1 Fixture', ?, ?, 'lab', 'other', 'nginx', 'medium', 'unverified', ?)",
		assetID, srv.URL+"/sri-secret", parsed.Hostname(), ownerID,
	).Error; err != nil {
		t.Fatalf("insert asset: %v", err)
	}
	t.Cleanup(func() {
		_ = db.Exec("DELETE FROM audit_logs WHERE resource_id = ?", assetID)
		_ = db.Exec("DELETE FROM assets WHERE id = ?", assetID)
		_ = db.Exec("DELETE FROM users WHERE id = ?", ownerID)
	})

	runWith := func(checks []ScannerCheck, fetcher HTTPFetcher) uuid.UUID {
		t.Helper()
		svc := NewService(repo, auditSvc, &fakeDispatcher{}, fetcher, checks, policy, logger)
		run, tErr := svc.Trigger(ctx, assetID.String(), TriggerScanRequest{Profile: ProfileSafe}, ownerID, "127.0.0.1")
		if tErr != nil {
			t.Fatalf("Trigger: %v", tErr)
		}
		if eErr := svc.Execute(ctx, run.ID); eErr != nil {
			t.Fatalf("Execute: %v", eErr)
		}
		return run.ID
	}

	// Blocker 1a: backup Content-Type and SRI URL redaction persisted in PostgreSQL
	run1 := runWith([]ScannerCheck{ExposedPathsCheck{}, SRIIntegrityCheck{}}, client)

	var persistedRows []struct {
		RuleCode         string
		AffectedURL      string
		EvidenceRedacted string
	}
	if err := db.WithContext(ctx).Raw(`
		SELECT f.rule_code, COALESCE(f.affected_url, '') AS affected_url, fo.evidence_redacted::text AS evidence_redacted
		FROM findings f
		JOIN finding_occurrences fo ON fo.finding_id = f.id
		WHERE f.asset_id = ?`, assetID).Scan(&persistedRows).Error; err != nil {
		t.Fatalf("query persisted findings: %v", err)
	}
	var gotEnv, gotBackup, gotSRI bool
	for _, row := range persistedRows {
		blob := row.AffectedURL + " " + row.EvidenceRedacted
		for _, secret := range []string{
			"SYNTHETIC_ENV_SECRET", "SYNTHETIC_CT_SECRET", "SYNTHETIC_CT_PARAM", "PK_SYNTHETIC_ARCHIVE_BODY",
			"SYNTHETIC_SRI_USER", "SYNTHETIC_SRI_PATH", "SYNTHETIC_SRI_QUERY", "SYNTHETIC_SRI_FRAG", "SYNTHETIC_SRI_RAW",
			`"content_type":`, `"resource_url":`,
		} {
			if strings.Contains(blob, secret) {
				t.Fatalf("persisted %s leaked %q: %s", row.RuleCode, secret, blob)
			}
		}
		switch row.RuleCode {
		case "EXPOSED_ENV_FILE":
			gotEnv = true
		case "EXPOSED_BACKUP_FILE":
			gotBackup = true
			if !strings.Contains(row.EvidenceRedacted, `"content_type_kind": "archive"`) && !strings.Contains(row.EvidenceRedacted, `"content_type_kind":"archive"`) {
				t.Fatalf("expected content_type_kind=archive persisted, got %s", row.EvidenceRedacted)
			}
		case "MISSING_SRI_INTEGRITY":
			gotSRI = true
			if row.AffectedURL != "https://cdn.example.invalid" {
				t.Fatalf("expected origin-only SRI affected_url persisted, got %q", row.AffectedURL)
			}
		}
	}
	if !gotEnv || !gotBackup || !gotSRI {
		t.Fatalf("expected env/backup/sri findings persisted on run %s, got env=%v backup=%v sri=%v (%+v)", run1, gotEnv, gotBackup, gotSRI, persistedRows)
	}

	// Blocker 1b: MixedContentCheck persisted origin-only redaction (unparseable URL dropped)
	if err := db.WithContext(ctx).Exec("UPDATE assets SET base_url = ?, hostname = ? WHERE id = ?", "https://mc.example.invalid/", "mc.example.invalid", assetID).Error; err != nil {
		t.Fatalf("update base_url to https fixture: %v", err)
	}
	mcPolicy := ScanPolicy{Environment: "test", AllowLabTargets: true, LabAllowedHosts: []string{"mc.example.invalid"}}
	mcSvc := NewService(repo, auditSvc, &fakeDispatcher{}, staticHTTPSFetcher{
		resp: &safefetch.Response{
			StatusCode: 200,
			FinalURL:   "https://mc.example.invalid/",
			Headers:    http.Header{},
			Body: []byte(`<html><head>` +
				`<link rel="stylesheet" href="http://u:SYNTHETIC_MC_USER@mc-assets.example.invalid/SYNTHETIC_MC_PATH/a.css?k=SYNTHETIC_MC_QUERY#SYNTHETIC_MC_FRAG">` +
				`<script src="http://bad%ZZSYNTHETIC_MC_RAW/x.js"></script>` +
				`</head></html>`),
		},
	}, []ScannerCheck{MixedContentCheck{}}, mcPolicy, logger)
	mcRun, err := mcSvc.Trigger(ctx, assetID.String(), TriggerScanRequest{Profile: ProfileSafe}, ownerID, "127.0.0.1")
	if err != nil {
		t.Fatalf("Trigger mixed content: %v", err)
	}
	if err := mcSvc.Execute(ctx, mcRun.ID); err != nil {
		t.Fatalf("Execute mixed content: %v", err)
	}
	var mcRows []struct {
		AffectedURL      string
		EvidenceRedacted string
	}
	if err := db.WithContext(ctx).Raw(`
		SELECT COALESCE(f.affected_url, '') AS affected_url, fo.evidence_redacted::text AS evidence_redacted
		FROM findings f JOIN finding_occurrences fo ON fo.finding_id = f.id
		WHERE f.asset_id = ? AND f.rule_code = 'MIXED_CONTENT_RESOURCE'`, assetID).Scan(&mcRows).Error; err != nil {
		t.Fatalf("query mixed content findings: %v", err)
	}
	if len(mcRows) != 1 || mcRows[0].AffectedURL != "http://mc-assets.example.invalid" {
		t.Fatalf("expected 1 origin-only mixed content row persisted, got %+v", mcRows)
	}
	mcBlob := mcRows[0].AffectedURL + " " + mcRows[0].EvidenceRedacted
	for _, secret := range []string{"SYNTHETIC_MC_USER", "SYNTHETIC_MC_PATH", "SYNTHETIC_MC_QUERY", "SYNTHETIC_MC_FRAG", "SYNTHETIC_MC_RAW", `"resource_url":`} {
		if strings.Contains(mcBlob, secret) {
			t.Fatalf("persisted mixed content leaked %q: %s", secret, mcBlob)
		}
	}

	// Blocker 2: incomplete exposed_paths probe marks check as error, preserves new positive finding, and keeps prior EXPOSED_ENV_FILE open
	if err := db.WithContext(ctx).Exec("UPDATE assets SET base_url = ?, hostname = ? WHERE id = ?", srv.URL+"/sri-secret", parsed.Hostname(), assetID).Error; err != nil {
		t.Fatalf("restore base_url: %v", err)
	}
	failEnvProbe.Store(true)
	serveGitHead.Store(true)
	run2 := runWith([]ScannerCheck{ExposedPathsCheck{}}, client)

	var checkStatus string
	if err := db.WithContext(ctx).Raw("SELECT status::text FROM scan_checks WHERE scan_run_id = ? AND check_key = 'exposed_paths'", run2).Scan(&checkStatus).Error; err != nil {
		t.Fatalf("query scan_checks status: %v", err)
	}
	if checkStatus != "error" {
		t.Fatalf("expected exposed_paths check status=error on incomplete coverage, got %q", checkStatus)
	}

	statuses := map[string]string{}
	var statusRows []struct {
		RuleCode string
		Status   string
	}
	if err := db.WithContext(ctx).Raw("SELECT rule_code, status::text AS status FROM findings WHERE asset_id = ?", assetID).Scan(&statusRows).Error; err != nil {
		t.Fatalf("query finding statuses: %v", err)
	}
	for _, r := range statusRows {
		statuses[r.RuleCode] = r.Status
	}
	if statuses["EXPOSED_ENV_FILE"] != "open" {
		t.Fatalf("expected prior EXPOSED_ENV_FILE to remain open when /.env probe failed, got statuses=%+v", statuses)
	}
	if statuses["EXPOSED_GIT_HEAD"] != "open" {
		t.Fatalf("expected new positive EXPOSED_GIT_HEAD finding persisted as open, got statuses=%+v", statuses)
	}

	// Ensure SYNTHETIC_BRANCH_SECRET never entered storage either
	var allEv []string
	_ = db.WithContext(ctx).Raw(`
		SELECT fo.evidence_redacted::text FROM finding_occurrences fo
		JOIN findings f ON f.id = fo.finding_id WHERE f.asset_id = ?`, assetID).Scan(&allEv)
	if strings.Contains(strings.Join(allEv, "\n"), "SYNTHETIC_BRANCH_SECRET") {
		t.Fatalf("SYNTHETIC_BRANCH_SECRET leaked into persisted evidence: %v", allEv)
	}
}
