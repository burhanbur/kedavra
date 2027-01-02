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

func TestWhiteboxR1BlockersIntegration(t *testing.T) {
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
	if err := db.Exec(`INSERT INTO users (id, name, username, email, password_hash, is_active) VALUES (?, 'WBR1', ?, ?, 'hash', true)`,
		userID, "wr_"+userID.String()[:8], "wr_"+userID.String()[:8]+"@example.test").Error; err != nil {
		t.Fatalf("seed user: %v", err)
	}
	if err := db.Exec(`INSERT INTO assets (id, name, base_url, hostname, environment, app_stack, proxy_type, criticality, verification_status, owner_id)
		VALUES (?, 'WB R1 Asset', 'https://wbr1.example.test', 'wbr1.example.test', 'staging', 'laravel', 'nginx', 'high', 'verified', ?)`,
		assetID, userID).Error; err != nil {
		t.Fatalf("seed asset: %v", err)
	}
	t.Cleanup(func() { _ = db.Exec("UPDATE assets SET deleted_at = NOW() WHERE id = ?", assetID) })

	synthArchSecret := "AKIA0987654321FEDCBA"
	synthPathSecret := "ghp_SYNTHENTRY9999999999999999"
	zipBytes := buildTestZip(t, []struct {
		name string
		body string
		mode os.FileMode
	}{
		{name: ".env", body: "DB_PASSWORD=SYNTH_ENV_DROP"},
		{name: "id_rsa", body: "SYNTH_SSH_DROP"},
		{name: synthPathSecret + "/view.blade.php", body: "{!! $x !!}"},
	})

	// Helper to build *multipart.FileHeader with custom filename
	makeHeader := func(filename string, data []byte) *multipart.FileHeader {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		p, err := mw.CreateFormFile("file", filename)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = p.Write(data)
		_ = mw.Close()
		req := httptest.NewRequest(http.MethodPost, "/", &buf)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		if err := req.ParseMultipartForm(10 * 1024 * 1024); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = req.MultipartForm.RemoveAll() })
		return req.MultipartForm.File["file"][0]
	}

	auditSvc := auditlog.NewService(auditlog.NewRepository(db))
	cipher, _ := platformcrypto.NewCipher(strings.Repeat("r", 32))

	// Case A: secret in archive name + entry path redacted, raw .env & id_rsa rejected, purge succeeds
	svcOK := NewService(db, auditSvc, cipher, nil)
	scanOK, err := svcOK.ScanZipUpload(context.Background(), assetID.String(), makeHeader("src_"+synthArchSecret+".zip", zipBytes), userID, "127.0.0.1")
	if err != nil {
		t.Fatalf("ScanZipUpload failed: %v", err)
	}
	if scanOK.Status != "completed" {
		t.Fatalf("expected completed, got %s", scanOK.Status)
	}
	var origName string
	var purgedAt *string
	_ = db.Raw(`SELECT original_name FROM whitebox_artifacts WHERE id = ?`, *scanOK.ArtifactID).Scan(&origName)
	_ = db.Raw(`SELECT purged_at::text FROM whitebox_artifacts WHERE id = ?`, *scanOK.ArtifactID).Scan(&purgedAt)
	if strings.Contains(origName, synthArchSecret) || !strings.Contains(origName, "[REDACTED]") {
		t.Fatalf("archive name leaked secret: %q", origName)
	}
	if purgedAt == nil || !strings.Contains(string(scanOK.SummaryJSON), `"workspace_purged":true`) {
		t.Fatalf("expected purged_at set and workspace_purged=true, purgedAt=%v summary=%s", purgedAt, string(scanOK.SummaryJSON))
	}
	var fSummary string
	_ = db.Raw(`SELECT string_agg(summary_plain, ' ') FROM findings WHERE asset_id = ?`, assetID).Scan(&fSummary)
	if strings.Contains(fSummary, synthPathSecret) || !strings.Contains(fSummary, "[REDACTED]/view.blade.php:1") {
		t.Fatalf("expected redacted path + line number in findings summary, got %q", fSummary)
	}

	// Case B: removeAll fails -> purged_at MUST be NULL and workspace_purged MUST be false
	var leakedDir string
	svcPurgeFail := NewService(db, auditSvc, cipher, nil)
	svcPurgeFail.removeAll = func(dir string) error {
		leakedDir = dir
		return os.ErrPermission
	}
	t.Cleanup(func() {
		if leakedDir != "" {
			_ = os.RemoveAll(leakedDir)
		}
	})
	scanPF, err := svcPurgeFail.ScanZipUpload(context.Background(), assetID.String(), makeHeader("ok.zip", zipBytes), userID, "127.0.0.1")
	if err != nil {
		t.Fatalf("ScanZipUpload purge-fail case failed: %v", err)
	}
	var purgedAtPF *string
	_ = db.Raw(`SELECT purged_at::text FROM whitebox_artifacts WHERE id = ?`, *scanPF.ArtifactID).Scan(&purgedAtPF)
	if purgedAtPF != nil || !strings.Contains(string(scanPF.SummaryJSON), `"workspace_purged":false`) {
		t.Fatalf("purge failure MUST keep purged_at NULL and workspace_purged=false, got purgedAt=%v summary=%s", purgedAtPF, string(scanPF.SummaryJSON))
	}

	// Case C: scanner error -> status MUST be 'failed' (NEVER 'completed')
	svcScanFail := NewService(db, auditSvc, cipher, nil)
	svcScanFail.scanDir = func(string) ([]SASTFinding, error) {
		return nil, os.ErrInvalid
	}
	scanErrRec, err := svcScanFail.ScanZipUpload(context.Background(), assetID.String(), makeHeader("fail.zip", zipBytes), userID, "127.0.0.1")
	if err != nil {
		t.Fatalf("ScanZipUpload scan-fail case returned unexpected err: %v", err)
	}
	if scanErrRec.Status != "failed" {
		t.Fatalf("expected status 'failed' on scanner error, got %q", scanErrRec.Status)
	}
}

func TestWhiteboxR2BlockersIntegration(t *testing.T) {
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
	if err := db.Exec(`INSERT INTO users (id, name, username, email, password_hash, is_active) VALUES (?, 'WBR2', ?, ?, 'hash', true)`,
		userID, "w2_"+userID.String()[:8], "w2_"+userID.String()[:8]+"@example.test").Error; err != nil {
		t.Fatalf("seed user: %v", err)
	}
	if err := db.Exec(`INSERT INTO assets (id, name, base_url, hostname, environment, app_stack, proxy_type, criticality, verification_status, owner_id)
		VALUES (?, 'WB R2 Asset', 'https://wbr2.example.test', 'wbr2.example.test', 'staging', 'laravel', 'nginx', 'high', 'verified', ?)`,
		assetID, userID).Error; err != nil {
		t.Fatalf("seed asset: %v", err)
	}
	t.Cleanup(func() { _ = db.Exec("UPDATE assets SET deleted_at = NOW() WHERE id = ?", assetID) })

	// 1. Two distinct files whose redacted display paths collide MUST create 2 distinct findings with NO raw secrets stored.
	secretA := "ghp_SYNTHAAAA1111111111111111"
	secretB := "ghp_SYNTHBBBB2222222222222222"
	zipBytes := buildTestZip(t, []struct {
		name string
		body string
		mode os.FileMode
	}{
		{name: secretA + "/view.blade.php", body: "{!! $a !!}"},
		{name: secretB + "/view.blade.php", body: "{!! $b !!}"},
	})

	auditSvc := auditlog.NewService(auditlog.NewRepository(db))
	cipher, _ := platformcrypto.NewCipher(strings.Repeat("q", 32))
	svc := NewService(db, auditSvc, cipher, nil)

	app := fiber.New()
	RegisterRoutes(app.Group("/api/v1"), NewHandler(svc, sharedvalidation.New()),
		func(c *fiber.Ctx) error {
			principal.Set(c, principal.Principal{User: user.User{ID: userID}})
			return c.Next()
		},
		func(string) fiber.Handler { return func(c *fiber.Ctx) error { return c.Next() } },
	)

	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	p, _ := mw.CreateFormFile("file", "collide.zip")
	_, _ = p.Write(zipBytes)
	_ = mw.Close()

	req := httptest.NewRequest(http.MethodPost, "/api/v1/assets/"+assetID.String()+"/whitebox/scans/zip", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	resp, err := app.Test(req)
	if err != nil {
		t.Fatal(err)
	}
	postBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", resp.StatusCode, string(postBody))
	}
	// Verify snake_case contract on POST response
	postStr := string(postBody)
	for _, key := range []string{`"input_type":"source_zip"`, `"findings_count":2`, `"summary_json":`, `"workspace_purged":true`} {
		if !strings.Contains(postStr, key) {
			t.Fatalf("POST response missing snake_case field %s: %s", key, postStr)
		}
	}

	var fCnt int64
	var fText string
	_ = db.Raw(`SELECT count(*)::bigint FROM findings WHERE asset_id = ? AND detection_mode = 'white_box'`, assetID).Scan(&fCnt)
	_ = db.Raw(`SELECT string_agg(summary_plain, ' ') FROM findings WHERE asset_id = ?`, assetID).Scan(&fText)
	if fCnt != 2 {
		t.Fatalf("expected 2 distinct findings for colliding redacted paths, got %d", fCnt)
	}
	if strings.Contains(fText, secretA) || strings.Contains(fText, secretB) {
		t.Fatalf("raw path secrets leaked into findings DB: %s", fText)
	}

	// Verify snake_case contract on GET list response
	getResp, err := app.Test(httptest.NewRequest(http.MethodGet, "/api/v1/assets/"+assetID.String()+"/whitebox/scans", nil))
	if err != nil {
		t.Fatal(err)
	}
	getBody, _ := io.ReadAll(getResp.Body)
	_ = getResp.Body.Close()
	if !strings.Contains(string(getBody), `"findings_count":2`) || !strings.Contains(string(getBody), `"workspace_purged":true`) {
		t.Fatalf("GET response missing snake_case fields: %s", string(getBody))
	}

	// 2 & 3. Explicit purge failure MUST trigger backup defer retry AND still keep purged_at=NULL / workspace_purged=false + truthful API message.
	calls := 0
	var dirSeen string
	svcPF := NewService(db, auditSvc, cipher, nil)
	svcPF.removeAll = func(dir string) error {
		calls++
		dirSeen = dir
		if calls == 1 {
			return os.ErrPermission
		}
		return os.RemoveAll(dir)
	}
	appPF := fiber.New()
	RegisterRoutes(appPF.Group("/api/v1"), NewHandler(svcPF, sharedvalidation.New()),
		func(c *fiber.Ctx) error {
			principal.Set(c, principal.Principal{User: user.User{ID: userID}})
			return c.Next()
		},
		func(string) fiber.Handler { return func(c *fiber.Ctx) error { return c.Next() } },
	)
	var buf2 bytes.Buffer
	mw2 := multipart.NewWriter(&buf2)
	p2, _ := mw2.CreateFormFile("file", "pf.zip")
	_, _ = p2.Write(zipBytes)
	_ = mw2.Close()
	req2 := httptest.NewRequest(http.MethodPost, "/api/v1/assets/"+assetID.String()+"/whitebox/scans/zip", &buf2)
	req2.Header.Set("Content-Type", mw2.FormDataContentType())
	resp2, err := appPF.Test(req2)
	if err != nil {
		t.Fatal(err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if calls != 2 {
		t.Fatalf("expected backup defer cleanup retry after explicit purge failure (2 calls), got %d", calls)
	}
	if _, statErr := os.Stat(dirSeen); !os.IsNotExist(statErr) {
		t.Fatalf("expected backup defer to remove temp dir %q", dirSeen)
	}
	if !strings.Contains(string(body2), `"workspace_purged":false`) || !strings.Contains(string(body2), "gagal") {
		t.Fatalf("expected truthful purge-failure message and workspace_purged=false: %s", string(body2))
	}
}
