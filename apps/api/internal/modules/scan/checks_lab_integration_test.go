package scan

import (
	"context"
	"io"
	"log/slog"
	"os"
	"strings"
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
