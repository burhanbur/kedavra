package report

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/bmafazi/kedavra/apps/api/internal/http/principal"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/assessment"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/auditlog"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/user"
	"github.com/bmafazi/kedavra/apps/api/internal/platform/storage"
	sharedvalidation "github.com/bmafazi/kedavra/apps/api/internal/shared/validation"
	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

func openTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_DSN")
	if dsn == "" {
		t.Skip("TEST_DATABASE_DSN not set; skipping PostgreSQL integration test")
	}
	db, err := gorm.Open(postgres.Open(dsn), &gorm.Config{})
	if err != nil {
		t.Fatalf("open test db: %v", err)
	}
	return db
}

func TestReportGenerateAndDownloadIntegration(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()

	userID := uuid.New()
	assetID := uuid.New()
	scanRunID := uuid.New()
	findingID := uuid.New()
	aiID := uuid.New()

	if err := db.Exec(`INSERT INTO users (id, name, username, email, password_hash, is_active) VALUES (?, 'Reporter', ?, ?, 'hash', true)`,
		userID, "rp_"+userID.String()[:8], "rp_"+userID.String()[:8]+"@example.test").Error; err != nil {
		t.Fatalf("seed user: %v", err)
	}
	if err := db.Exec(`INSERT INTO assets (id, name, base_url, hostname, environment, app_stack, proxy_type, criticality, verification_status, health_score, owner_id)
		VALUES (?, 'Report Asset <script>', 'https://rep.example.test', 'rep.example.test', 'staging', 'laravel', 'nginx', 'high', 'verified', 78, ?)`,
		assetID, userID).Error; err != nil {
		t.Fatalf("seed asset: %v", err)
	}
	t.Cleanup(func() { _ = db.Exec("UPDATE assets SET deleted_at = NOW() WHERE id = ?", assetID) })

	if err := db.Exec(`INSERT INTO scan_runs (id, asset_id, mode, profile, status, target_url, health_score, created_by)
		VALUES (?, ?, 'black_box', 'safe', 'completed', 'https://rep.example.test', 78, ?)`,
		scanRunID, assetID, userID).Error; err != nil {
		t.Fatalf("seed scan run: %v", err)
	}
	if err := db.Exec(`INSERT INTO findings (id, asset_id, fingerprint, rule_code, category, severity, status, source, detection_mode, owasp_category, title, summary_plain, impact_plain, remediation_steps)
		VALUES (?, ?, ?, 'headers_missing', 'headers', 'medium', 'open', 'automated', 'black_box', 'A02:2025', 'Missing CSP', 'CSP belum aktif', 'Risiko XSS meningkat', 'Pasang header CSP')`,
		findingID, assetID, strings.Repeat("b", 64)).Error; err != nil {
		t.Fatalf("seed finding: %v", err)
	}
	if err := db.Exec(`INSERT INTO ai_analyses (id, kind, status, scan_run_id, provider, model_name, prompt_version, summary_plain, requested_by, finished_at)
		VALUES (?, 'executive_summary', 'completed', ?, 'ollama', 'qwen4:35b', 'v1', 'Ringkasan AI <script>alert(9)</script>', ?, NOW())`,
		aiID, scanRunID, userID).Error; err != nil {
		t.Fatalf("seed ai summary: %v", err)
	}

	reportStore, err := storage.NewReportLocal(t.TempDir(), MaxReportBytes)
	if err != nil {
		t.Fatal(err)
	}
	auditSvc := auditlog.NewService(auditlog.NewRepository(db))
	assessSvc := assessment.NewService(assessment.NewRepository(db), auditSvc)
	svc := NewService(NewRepository(db), auditSvc, assessSvc, reportStore, nil)
	handler := NewHandler(svc, sharedvalidation.New())

	app := fiber.New()
	RegisterRoutes(app.Group("/api/v1"), handler,
		func(c *fiber.Ctx) error {
			principal.Set(c, principal.Principal{User: user.User{ID: userID}})
			return c.Next()
		},
		func(string) fiber.Handler { return func(c *fiber.Ctx) error { return c.Next() } },
	)

	// Generate HTML, Markdown, and PDF with AI summary included
	for _, format := range []string{FormatHTML, FormatMarkdown, FormatPDF} {
		body := `{"format":"` + format + `","include_ai":true}`
		req := httptest.NewRequest(http.MethodPost, "/api/v1/assets/"+assetID.String()+"/reports", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		resp, err := app.Test(req)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("generate %s failed: %d %s", format, resp.StatusCode, string(raw))
		}
		if strings.Contains(string(raw), "storage_key") {
			t.Fatalf("response leaked storage_key: %s", string(raw))
		}
		var env struct {
			Data ReportResponse `json:"data"`
		}
		if err := json.Unmarshal(raw, &env); err != nil {
			t.Fatal(err)
		}

		dlResp, err := app.Test(httptest.NewRequest(http.MethodGet, "/api/v1/assets/"+assetID.String()+"/reports/"+env.Data.ID.String()+"/download", nil))
		if err != nil {
			t.Fatal(err)
		}
		dlBytes, _ := io.ReadAll(dlResp.Body)
		_ = dlResp.Body.Close()
		if dlResp.StatusCode != http.StatusOK {
			t.Fatalf("download %s failed: %d", format, dlResp.StatusCode)
		}
		if !strings.HasPrefix(dlResp.Header.Get("Content-Disposition"), "attachment;") || dlResp.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("missing security headers on %s download: %+v", format, dlResp.Header)
		}
		text := string(dlBytes)
		if format == FormatHTML && strings.Contains(text, "<script>") {
			t.Fatalf("HTML report failed to escape script tag")
		}
		if format == FormatPDF && !strings.HasPrefix(text, "%PDF-1.4\n") {
			t.Fatalf("PDF report missing valid header")
		}
	}

	_ = ctx
}
