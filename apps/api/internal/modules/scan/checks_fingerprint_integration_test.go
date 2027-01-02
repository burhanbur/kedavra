package scan

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/bmafazi/kedavra/apps/api/internal/modules/auditlog"
	"github.com/bmafazi/kedavra/apps/api/internal/platform/safefetch"
	sharedvalidation "github.com/bmafazi/kedavra/apps/api/internal/shared/validation"
	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"github.com/hibiken/asynq"
)

func TestTechFingerprintPersistenceAndAPIIntegration(t *testing.T) {
	db := openIntegrationPostgres(t)
	ctx := context.Background()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Server", "nginx/1.20.1-SYNTH_NGINX_SUFFIX_99")
		w.Header().Set("X-Powered-By", "PHP/8.2.28-SYNTH_PHP_SUFFIX_88")
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><head><meta name="generator" content="WordPress 6.2.1"></head></html>`))
	}))
	defer srv.Close()
	parsed, _ := url.Parse(srv.URL)

	userID := uuid.New()
	assetID := uuid.New()
	if err := db.Exec(`INSERT INTO users (id, name, username, email, password_hash, is_active) VALUES (?, 'FPTester', ?, ?, 'hash', true)`,
		userID, "fp_"+userID.String()[:8], "fp_"+userID.String()[:8]+"@example.test").Error; err != nil {
		t.Fatalf("seed user: %v", err)
	}
	if err := db.Exec(`INSERT INTO assets (id, name, base_url, hostname, environment, app_stack, proxy_type, criticality, verification_status, owner_id)
		VALUES (?, 'FP Asset', ?, ?, 'lab', 'wordpress', 'nginx', 'medium', 'verified', ?)`,
		assetID, srv.URL, parsed.Hostname(), userID).Error; err != nil {
		t.Fatalf("seed asset: %v", err)
	}
	t.Cleanup(func() { _ = db.Exec("UPDATE assets SET deleted_at = NOW() WHERE id = ?", assetID) })

	safeClient, err := safefetch.NewClient(safefetch.Config{
		Timeout: 5 * time.Second, MaxBodyBytes: 64 * 1024, MaxRedirects: 2,
		AllowLabTargets: true, LabAllowedHosts: []string{parsed.Host}, Environment: "test",
	})
	if err != nil {
		t.Fatalf("safefetch.NewClient failed: %v", err)
	}
	svc := NewService(NewRepository(db), auditlog.NewService(auditlog.NewRepository(db)), &fakeDispatcher{}, safeClient, []ScannerCheck{TechFingerprintCheck{}}, ScanPolicy{
		Environment: "test", AllowLabTargets: true, LabAllowedHosts: []string{parsed.Host},
	}, nil)

	run1, err := svc.Trigger(ctx, assetID.String(), TriggerScanRequest{Profile: ProfilePassive, Mode: ModeBlackBox}, userID, "127.0.0.1")
	if err != nil {
		t.Fatalf("Trigger 1 failed: %v", err)
	}
	job1, _ := json.Marshal(JobPayload{ScanRunID: run1.ID.String()})
	if err := svc.WorkerHandler()(ctx, asynq.NewTask(TaskScanRun, job1)); err != nil {
		t.Fatalf("Worker 1 failed: %v", err)
	}

	var firstSeen1 time.Time
	if err := db.Raw(`SELECT first_seen_at FROM asset_technologies WHERE asset_id = ? AND name = 'PHP'`, assetID).Scan(&firstSeen1).Error; err != nil || firstSeen1.IsZero() {
		t.Fatalf("expected PHP first_seen_at saved, got %v err=%v", firstSeen1, err)
	}

	// Second scan must preserve first_seen_at and advance last_seen_at without duplicate rows.
	time.Sleep(10 * time.Millisecond)
	run2, err := svc.Trigger(ctx, assetID.String(), TriggerScanRequest{Profile: ProfilePassive, Mode: ModeBlackBox}, userID, "127.0.0.1")
	if err != nil {
		t.Fatalf("Trigger 2 failed: %v", err)
	}
	job2, _ := json.Marshal(JobPayload{ScanRunID: run2.ID.String()})
	if err := svc.WorkerHandler()(ctx, asynq.NewTask(TaskScanRun, job2)); err != nil {
		t.Fatalf("Worker 2 failed: %v", err)
	}

	var row struct {
		Cnt       int64
		FirstSeen time.Time
		LastSeen  time.Time
	}
	if err := db.Raw(`SELECT count(*)::bigint AS cnt, min(first_seen_at) AS first_seen, max(last_seen_at) AS last_seen FROM asset_technologies WHERE asset_id = ? AND name = 'PHP'`, assetID).Scan(&row).Error; err != nil {
		t.Fatalf("query PHP row: %v", err)
	}
	if row.Cnt != 1 || !row.FirstSeen.Equal(firstSeen1) || !row.LastSeen.After(row.FirstSeen) {
		t.Fatalf("unexpected upsert timestamps: %+v (orig=%v)", row, firstSeen1)
	}

	apiApp := fiber.New()
	RegisterRoutes(apiApp.Group("/api/v1"), NewHandler(svc, sharedvalidation.New()), func(c *fiber.Ctx) error { return c.Next() }, func(string) fiber.Handler { return func(c *fiber.Ctx) error { return c.Next() } })
	resp, _ := apiApp.Test(httptest.NewRequest(http.MethodGet, "/api/v1/assets/"+assetID.String()+"/technologies", nil))
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"is_eol":true`) || !strings.Contains(string(body), `"WordPress"`) {
		t.Fatalf("unexpected technologies API response: status=%d body=%s", resp.StatusCode, string(body))
	}
	if strings.Contains(string(body), "SYNTH_NGINX_SUFFIX_99") || strings.Contains(string(body), "SYNTH_PHP_SUFFIX_88") {
		t.Fatalf("synthetic version suffix leaked into API response: %s", string(body))
	}
	var dbVersions string
	_ = db.Raw(`SELECT COALESCE(string_agg(version, ' '), '') FROM asset_technologies WHERE asset_id = ?`, assetID).Scan(&dbVersions)
	if strings.Contains(dbVersions, "SYNTH_") {
		t.Fatalf("synthetic suffix leaked into DB versions: %q", dbVersions)
	}

	// Out-of-order upsert must NOT move last_seen_at backward or modify first_seen_at.
	repo := NewRepository(db)
	older := firstSeen1.Add(-2 * time.Hour)
	origLast := row.LastSeen
	if err := repo.UpsertAssetTechnologies(ctx, assetID, []DetectedTechnology{{
		Name: "PHP", Version: "8.2.28", Category: "language", Confidence: "high",
	}}, older); err != nil {
		t.Fatalf("out-of-order upsert failed: %v", err)
	}
	var after struct {
		FirstSeen time.Time
		LastSeen  time.Time
	}
	if err := db.Raw(`SELECT first_seen_at AS first_seen, last_seen_at AS last_seen FROM asset_technologies WHERE asset_id = ? AND name = 'PHP' AND version = '8.2.28'`, assetID).Scan(&after).Error; err != nil {
		t.Fatalf("query PHP after out-of-order upsert: %v", err)
	}
	if !after.FirstSeen.Equal(firstSeen1) || !after.LastSeen.Equal(origLast) {
		t.Fatalf("out-of-order upsert mutated timestamps: got %+v, want first=%v last=%v", after, firstSeen1, origLast)
	}

	// Overlong numeric version (> 80 chars) must still persist the technology with empty version.
	overDetected := DetectTechnologiesFromResponse(http.Header{"Server": []string{"apache/2." + strings.Repeat("8", 90)}}, nil)
	if err := repo.UpsertAssetTechnologies(ctx, assetID, overDetected, time.Now().UTC()); err != nil {
		t.Fatalf("overlong version upsert failed: %v", err)
	}
	var apVer string
	var apCnt int64
	_ = db.Raw(`SELECT count(*)::bigint FROM asset_technologies WHERE asset_id = ? AND name = 'Apache'`, assetID).Scan(&apCnt)
	_ = db.Raw(`SELECT version FROM asset_technologies WHERE asset_id = ? AND name = 'Apache'`, assetID).Scan(&apVer)
	if apCnt != 1 || apVer != "" {
		t.Fatalf("expected Apache saved with empty version, got cnt=%d ver=%q", apCnt, apVer)
	}
}
