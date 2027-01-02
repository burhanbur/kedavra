package dependency

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/bmafazi/kedavra/apps/api/internal/http/principal"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/auditlog"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/user"
	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

type fakeOSV struct{}

func (fakeOSV) QueryBatch(_ context.Context, pkgs []Package) ([]PackageVulns, error) {
	return []PackageVulns{{
		Package: pkgs[0],
		Vulns:   []Vulnerability{{ID: "GHSA-test-0001-0002", Summary: "Test CVE summary", Severity: "high"}},
	}}, nil
}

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

func TestDependencyScanIntegration(t *testing.T) {
	db := openTestDB(t)
	userID := uuid.New()
	assetID := uuid.New()

	if err := db.Exec(`INSERT INTO users (id, name, username, email, password_hash, is_active) VALUES (?, 'DepTester', ?, ?, 'hash', true)`,
		userID, "dp_"+userID.String()[:8], "dp_"+userID.String()[:8]+"@example.test").Error; err != nil {
		t.Fatalf("seed user: %v", err)
	}
	if err := db.Exec(`INSERT INTO assets (id, name, base_url, hostname, environment, app_stack, proxy_type, criticality, verification_status, owner_id)
		VALUES (?, 'Dep Asset', 'https://dep.example.test', 'dep.example.test', 'staging', 'laravel', 'nginx', 'high', 'verified', ?)`,
		assetID, userID).Error; err != nil {
		t.Fatalf("seed asset: %v", err)
	}
	t.Cleanup(func() { _ = db.Exec("UPDATE assets SET deleted_at = NOW() WHERE id = ?", assetID) })

	auditSvc := auditlog.NewService(auditlog.NewRepository(db))
	svc := NewService(NewRepository(db), auditSvc, fakeOSV{})
	app := fiber.New()
	RegisterRoutes(app.Group("/api/v1"), NewHandler(svc),
		func(c *fiber.Ctx) error {
			principal.Set(c, principal.Principal{User: user.User{ID: userID}})
			return c.Next()
		},
		func(string) fiber.Handler { return func(c *fiber.Ctx) error { return c.Next() } },
	)

	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	part, _ := w.CreateFormFile("file", "composer.lock")
	_, _ = part.Write([]byte(`{"packages":[{"name":"laravel/framework","version":"v10.1.0"}]}`))
	_ = w.Close()

	req := httptest.NewRequest(http.MethodPost, "/api/v1/assets/"+assetID.String()+"/dependencies/scans", &buf)
	req.Header.Set("Content-Type", w.FormDataContentType())
	resp, err := app.Test(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", resp.StatusCode, string(raw))
	}
	var env struct {
		Data DependencyScanResponse `json:"data"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatal(err)
	}
	if env.Data.Status != StatusCompleted || env.Data.TotalPackages != 1 || env.Data.VulnerableCount != 1 {
		t.Fatalf("unexpected scan response: %+v", env.Data)
	}

	var fCnt int64
	_ = db.Raw(`SELECT count(*)::bigint FROM findings WHERE asset_id = ? AND category = 'supply_chain' AND owasp_category = 'A03:2025' AND detection_mode = 'white_box' AND rule_code = 'osv:GHSA-test-0001-0002'`, assetID).Scan(&fCnt)
	if fCnt != 1 {
		t.Fatalf("expected 1 supply_chain A03:2025 finding, got %d", fCnt)
	}
}
