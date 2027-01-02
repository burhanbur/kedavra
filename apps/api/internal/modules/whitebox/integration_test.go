package whitebox

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/bmafazi/kedavra/apps/api/internal/http/principal"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/auditlog"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/user"
	platformcrypto "github.com/bmafazi/kedavra/apps/api/internal/platform/crypto"
	sharedvalidation "github.com/bmafazi/kedavra/apps/api/internal/shared/validation"
	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

func TestWhiteboxRepoAndZipScanIntegration(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_DSN")
	if dsn == "" {
		t.Skip("TEST_DATABASE_DSN not set; skipping PostgreSQL integration test")
	}
	db, err := gorm.Open(postgres.Open(dsn), &gorm.Config{})
	if err != nil {
		t.Fatalf("open test db: %v", err)
	}

	userID := uuid.New()
	assetID := uuid.New()
	if err := db.Exec(`INSERT INTO users (id, name, username, email, password_hash, is_active) VALUES (?, 'WBTester', ?, ?, 'hash', true)`,
		userID, "wb_"+userID.String()[:8], "wb_"+userID.String()[:8]+"@example.test").Error; err != nil {
		t.Fatalf("seed user: %v", err)
	}
	if err := db.Exec(`INSERT INTO assets (id, name, base_url, hostname, environment, app_stack, proxy_type, criticality, verification_status, owner_id)
		VALUES (?, 'WB Asset', 'https://wb.example.test', 'wb.example.test', 'staging', 'laravel', 'nginx', 'high', 'verified', ?)`,
		assetID, userID).Error; err != nil {
		t.Fatalf("seed asset: %v", err)
	}
	t.Cleanup(func() { _ = db.Exec("UPDATE assets SET deleted_at = NOW() WHERE id = ?", assetID) })

	cipher, err := platformcrypto.NewCipher(strings.Repeat("w", 32))
	if err != nil {
		t.Fatal(err)
	}
	svc := NewService(db, auditlog.NewService(auditlog.NewRepository(db)), cipher, []string{"git.internal.test"})
	app := fiber.New()
	RegisterRoutes(app.Group("/api/v1"), NewHandler(svc, sharedvalidation.New()),
		func(c *fiber.Ctx) error {
			principal.Set(c, principal.Principal{User: user.User{ID: userID}})
			return c.Next()
		},
		func(string) fiber.Handler { return func(c *fiber.Ctx) error { return c.Next() } },
	)

	// 1. Add repo with PAT -> token encrypted at rest and never returned in API
	repoResp, err := svc.AddRepository(context.Background(), assetID.String(), CreateRepositoryRequest{
		Provider: "gitea", RepoURL: "https://git.internal.test/org/app.git", DefaultBranch: "main", Token: "SYNTH_PAT_SECRET",
	}, userID, "127.0.0.1")
	if err != nil {
		t.Fatalf("AddRepository failed: %v", err)
	}
	if !repoResp.HasToken {
		t.Fatal("expected HasToken=true")
	}
	rb, _ := json.Marshal(repoResp)
	if strings.Contains(string(rb), "SYNTH_PAT_SECRET") {
		t.Fatal("PAT leaked in response")
	}

	// 2. Upload ZIP containing Blade XSS + GitHub token -> findings saved WITHOUT raw secret, artifact marked purged
	synthTok := "ghp_SYNTH9999999999999999999999"
	zipBytes := buildTestZip(t, []struct {
		name string
		body string
		mode os.FileMode
	}{
		{name: "resources/views/x.blade.php", body: "{!! $bad !!}"},
		{name: "config/token.php", body: "<?php $t = '" + synthTok + "';"},
	})
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	p, _ := mw.CreateFormFile("file", "src.zip")
	_, _ = p.Write(zipBytes)
	_ = mw.Close()

	req := httptest.NewRequest(http.MethodPost, "/api/v1/assets/"+assetID.String()+"/whitebox/scans/zip", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	resp, err := app.Test(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 for zip scan, got %d: %s", resp.StatusCode, string(body))
	}

	var fCnt int64
	var fText string
	_ = db.Raw(`SELECT count(*)::bigint FROM findings WHERE asset_id = ? AND detection_mode = 'white_box'`, assetID).Scan(&fCnt)
	_ = db.Raw(`SELECT string_agg(title || ' ' || summary_plain, ' ') FROM findings WHERE asset_id = ?`, assetID).Scan(&fText)
	if fCnt != 2 {
		t.Fatalf("expected 2 white_box findings, got %d", fCnt)
	}
	if strings.Contains(fText, synthTok) {
		t.Fatalf("raw token leaked into findings DB: %s", fText)
	}
}
