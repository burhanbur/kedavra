package findingcollab

import (
	"bytes"
	"context"
	"encoding/json"
	"image"
	"image/png"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bmafazi/kedavra/apps/api/internal/http/principal"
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

func makeMultipartReq(t *testing.T, urlPath, filename string, data []byte) *http.Request {
	t.Helper()
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	p, err := w.CreateFormFile("file", filename)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, urlPath, &buf)
	req.Header.Set("Content-Type", w.FormDataContentType())
	return req
}

func TestFindingCommentsAndEvidencesIntegration(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()

	userA := uuid.New()
	userB := uuid.New()
	assetID := uuid.New()
	findingID := uuid.New()

	for _, u := range []struct {
		id   uuid.UUID
		name string
	}{{userA, "Alice"}, {userB, "Bob"}} {
		if err := db.Exec(`INSERT INTO users (id, name, username, email, password_hash, is_active) VALUES (?, ?, ?, ?, 'hash', true)`,
			u.id, u.name, "fc_"+u.id.String()[:8], "fc_"+u.id.String()[:8]+"@example.test").Error; err != nil {
			t.Fatalf("seed user: %v", err)
		}
	}
	if err := db.Exec(`INSERT INTO assets (id, name, base_url, hostname, environment, app_stack, proxy_type, criticality, verification_status, owner_id)
		VALUES (?, 'Collab Asset', 'https://collab.example.test', 'collab.example.test', 'staging', 'laravel', 'nginx', 'medium', 'verified', ?)`,
		assetID, userA).Error; err != nil {
		t.Fatalf("seed asset: %v", err)
	}
	t.Cleanup(func() { _ = db.Exec("UPDATE assets SET deleted_at = NOW() WHERE id = ?", assetID) })

	fp := strings.Repeat("a", 64)
	if err := db.Exec(`INSERT INTO findings (id, asset_id, fingerprint, rule_code, category, severity, status, source, detection_mode, title, summary_plain, impact_plain, remediation_steps)
		VALUES (?, ?, ?, 'test_collab', 'config', 'medium', 'open', 'automated', 'black_box', 'Test', 'Sum', 'Imp', 'Rem')`,
		findingID, assetID, fp).Error; err != nil {
		t.Fatalf("seed finding: %v", err)
	}

	storeDir := t.TempDir()
	store, err := storage.NewLocal(storeDir, 1024*1024, AllowedEvidenceMIMEs)
	if err != nil {
		t.Fatal(err)
	}
	auditSvc := auditlog.NewService(auditlog.NewRepository(db))
	svc := NewService(NewRepository(db), auditSvc, store, nil)
	handler := NewHandler(svc, sharedvalidation.New())

	currentActor := userA
	app := fiber.New()
	RegisterRoutes(app.Group("/api/v1"), handler,
		func(c *fiber.Ctx) error {
			principal.Set(c, principal.Principal{User: user.User{ID: currentActor}})
			return c.Next()
		},
		func(string) fiber.Handler { return func(c *fiber.Ctx) error { return c.Next() } },
	)

	// 1. Comment CRUD + author-only 403 + soft delete
	comment, err := svc.CreateComment(ctx, findingID.String(), CreateCommentRequest{Body: "Progres perbaikan awal"}, userA, "127.0.0.1")
	if err != nil {
		t.Fatalf("CreateComment failed: %v", err)
	}
	if _, err := svc.UpdateComment(ctx, findingID.String(), comment.ID.String(), UpdateCommentRequest{Body: "hack"}, userB, "127.0.0.1"); err == nil {
		t.Fatal("other user must not update comment")
	}
	if err := svc.DeleteComment(ctx, findingID.String(), comment.ID.String(), userB, "127.0.0.1"); err == nil {
		t.Fatal("other user must not delete comment")
	}
	if _, err := svc.UpdateComment(ctx, findingID.String(), comment.ID.String(), UpdateCommentRequest{Body: "Sudah fixed di PR #12"}, userA, "127.0.0.1"); err != nil {
		t.Fatalf("UpdateComment failed: %v", err)
	}
	if err := svc.DeleteComment(ctx, findingID.String(), comment.ID.String(), userA, "127.0.0.1"); err != nil {
		t.Fatalf("DeleteComment failed: %v", err)
	}
	listComments, err := svc.ListComments(ctx, findingID.String())
	if err != nil || len(listComments) != 0 {
		t.Fatalf("expected 0 active comments after soft delete, got %d err=%v", len(listComments), err)
	}

	// 2. Reject HTML disguised as TXT via HTTP
	badResp, err := app.Test(makeMultipartReq(t, "/api/v1/findings/"+findingID.String()+"/evidences", "poc.txt", []byte("<html><script>alert(1)</script></html>")))
	if err != nil {
		t.Fatal(err)
	}
	_ = badResp.Body.Close()
	if badResp.StatusCode == http.StatusCreated {
		t.Fatal("HTML upload must be rejected")
	}

	// 3. Upload valid PNG via HTTP, verify no storage_key leaked
	var pngBuf bytes.Buffer
	if err := png.Encode(&pngBuf, image.NewRGBA(image.Rect(0, 0, 2, 2))); err != nil {
		t.Fatal(err)
	}
	upResp, err := app.Test(makeMultipartReq(t, "/api/v1/findings/"+findingID.String()+"/evidences", "../../proof.png", pngBuf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	upBody, _ := io.ReadAll(upResp.Body)
	_ = upResp.Body.Close()
	if upResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 for PNG upload, got %d: %s", upResp.StatusCode, string(upBody))
	}
	if strings.Contains(string(upBody), "storage_key") {
		t.Fatalf("upload response leaked storage_key: %s", string(upBody))
	}
	var env struct {
		Data EvidenceResponse `json:"data"`
	}
	if err := json.Unmarshal(upBody, &env); err != nil {
		t.Fatalf("decode upload envelope: %v", err)
	}
	if env.Data.OriginalName != "proof.png" || env.Data.MimeType != "image/png" {
		t.Fatalf("unexpected evidence metadata: %+v", env.Data)
	}

	// 4. Download via authenticated endpoint with strict headers
	dlResp, err := app.Test(httptest.NewRequest(http.MethodGet, "/api/v1/findings/"+findingID.String()+"/evidences/"+env.Data.ID.String()+"/download", nil))
	if err != nil {
		t.Fatal(err)
	}
	dlBytes, _ := io.ReadAll(dlResp.Body)
	_ = dlResp.Body.Close()
	if dlResp.StatusCode != http.StatusOK || !bytes.Equal(dlBytes, pngBuf.Bytes()) {
		t.Fatalf("download failed: status=%d len=%d", dlResp.StatusCode, len(dlBytes))
	}
	if disp := dlResp.Header.Get("Content-Disposition"); !strings.HasPrefix(disp, "attachment;") {
		t.Fatalf("expected attachment Content-Disposition, got %q", disp)
	}
	if nosniff := dlResp.Header.Get("X-Content-Type-Options"); nosniff != "nosniff" {
		t.Fatalf("expected nosniff header, got %q", nosniff)
	}

	// 5. Other user cannot delete evidence
	if err := svc.DeleteEvidence(ctx, findingID.String(), env.Data.ID.String(), userB, "127.0.0.1"); err == nil {
		t.Fatal("other user must not delete evidence")
	}

	// 6. Owner deletes evidence -> DB row & disk file removed
	if err := svc.DeleteEvidence(ctx, findingID.String(), env.Data.ID.String(), userA, "127.0.0.1"); err != nil {
		t.Fatalf("DeleteEvidence failed: %v", err)
	}
	entries, err := os.ReadDir(storeDir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("expected empty storage dir after delete, got %d files (dir=%s)", len(entries), filepath.Base(storeDir))
	}
}
