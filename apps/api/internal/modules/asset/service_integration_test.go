package asset

import (
	"context"
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/bmafazi/kedavra/apps/api/internal/config"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/auditlog"
	platformdatabase "github.com/bmafazi/kedavra/apps/api/internal/platform/database"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

func TestServiceIntegrationAtomicAssetAndAuditTransaction(t *testing.T) {
	db := openIntegrationPostgres(t)
	ctx := context.Background()

	ownerID, err := uuid.NewV7()
	if err != nil {
		t.Fatalf("generate owner ID: %v", err)
	}
	suffix := strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
	if err := db.WithContext(ctx).Exec(
		"INSERT INTO users (id, username, email, password_hash, name, is_active) VALUES (?, ?, ?, ?, ?, true)",
		ownerID, "asset_tx_"+suffix, "asset_tx_"+suffix+"@example.test", "test-hash", "Asset TX Test",
	).Error; err != nil {
		t.Fatalf("insert test user: %v", err)
	}

	auditSvc := auditlog.NewService(auditlog.NewRepository(db))
	assetRepo := NewRepository(db)
	svc := NewService(assetRepo, auditSvc)

	var createdID uuid.UUID
	t.Cleanup(func() {
		_ = db.Exec("DROP TRIGGER IF EXISTS trg_fail_asset_audit_test ON audit_logs")
		_ = db.Exec("DROP FUNCTION IF EXISTS fail_asset_audit_test()")
		if createdID != uuid.Nil {
			_ = db.Exec("DELETE FROM audit_logs WHERE resource_id = ?", createdID)
			_ = db.Exec("DELETE FROM assets WHERE id = ?", createdID)
		}
		_ = db.Exec("DELETE FROM audit_logs WHERE actor_id = ?", ownerID)
		_ = db.Exec("DELETE FROM users WHERE id = ?", ownerID)
	})

	// Happy path create persists asset and audit log together
	initialNote := "Catatan awal DB"
	created, err := svc.Create(ctx, CreateRequest{
		Name:        "Portal TX",
		BaseURL:     "https://tx-" + suffix + ".example.test/a/b",
		Environment: "lab",
		AppStack:    "laravel",
		ProxyType:   "nginx",
		Criticality: "high",
		Notes:       &initialNote,
	}, ownerID, "127.0.0.1")
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	createdID = created.ID

	// Simulate prior ownership verification
	verifiedAt := time.Now().UTC().Truncate(time.Microsecond)
	if err := db.WithContext(ctx).Exec(
		"UPDATE assets SET verification_status = 'verified', verified_at = ? WHERE id = ?",
		verifiedAt, createdID,
	).Error; err != nil {
		t.Fatalf("seed verification status: %v", err)
	}

	// Happy path PATCH: escaped path resets verification AND explicit null clears notes
	escapedURL := "https://tx-" + suffix + ".example.test/a%2Fb"
	updated, err := svc.Update(ctx, createdID.String(), UpdateRequest{
		BaseURL: &escapedURL,
		Notes:   NullableString{Set: true, Value: nil},
	}, ownerID, "127.0.0.1")
	if err != nil {
		t.Fatalf("Update() happy path error = %v", err)
	}
	if updated.BaseURL != escapedURL {
		t.Fatalf("BaseURL = %q, want %q", updated.BaseURL, escapedURL)
	}
	if updated.VerificationStatus != VerificationUnverified || updated.VerifiedAt != nil {
		t.Fatalf("expected verification reset on escaped path change, got %+v", updated)
	}
	if updated.Notes != nil {
		t.Fatalf("expected notes cleared to NULL in DB, got %q", *updated.Notes)
	}

	// Install trigger forcing audit_logs INSERT failure
	if err := db.WithContext(ctx).Exec(`
		CREATE OR REPLACE FUNCTION fail_asset_audit_test() RETURNS trigger AS $$
		BEGIN
			IF NEW.resource_type = 'asset' THEN
				RAISE EXCEPTION 'simulated audit_logs insert failure';
			END IF;
			RETURN NEW;
		END;
		$$ LANGUAGE plpgsql;
	`).Error; err != nil {
		t.Fatalf("create trigger function: %v", err)
	}
	if err := db.WithContext(ctx).Exec(`
		CREATE TRIGGER trg_fail_asset_audit_test
		BEFORE INSERT ON audit_logs
		FOR EACH ROW EXECUTE FUNCTION fail_asset_audit_test();
	`).Error; err != nil {
		t.Fatalf("create trigger: %v", err)
	}

	// Create fails -> no asset row left behind
	rollbackURL := "https://rb-" + suffix + ".example.test"
	if _, err := svc.Create(ctx, CreateRequest{
		Name:        "Should Rollback",
		BaseURL:     rollbackURL,
		Environment: "lab",
		AppStack:    "laravel",
		ProxyType:   "nginx",
		Criticality: "medium",
	}, ownerID, "127.0.0.1"); err == nil {
		t.Fatal("expected Create() error when audit_logs insert fails")
	}
	var rollbackCount int64
	if err := db.WithContext(ctx).Raw("SELECT count(*) FROM assets WHERE base_url = ?", rollbackURL).Scan(&rollbackCount).Error; err != nil {
		t.Fatalf("count rollback asset: %v", err)
	}
	if rollbackCount != 0 {
		t.Fatalf("expected 0 asset rows after rolled-back Create, got %d", rollbackCount)
	}

	// Update fails -> existing asset stays unchanged
	newName := "Should Not Persist"
	if _, err := svc.Update(ctx, createdID.String(), UpdateRequest{Name: &newName}, ownerID, "127.0.0.1"); err == nil {
		t.Fatal("expected Update() error when audit_logs insert fails")
	}
	afterUpdateFail, err := assetRepo.GetByID(ctx, createdID)
	if err != nil {
		t.Fatalf("GetByID after failed Update: %v", err)
	}
	if afterUpdateFail.Name != "Portal TX" {
		t.Fatalf("asset name changed despite audit failure: got %q, want %q", afterUpdateFail.Name, "Portal TX")
	}

	// Delete fails -> existing asset is NOT soft-deleted
	if err := svc.Delete(ctx, createdID.String(), ownerID, "127.0.0.1"); err == nil {
		t.Fatal("expected Delete() error when audit_logs insert fails")
	}
	if _, err := assetRepo.GetByID(ctx, createdID); err != nil {
		t.Fatalf("asset missing/deleted despite audit failure: %v", err)
	}
}

func openIntegrationPostgres(t *testing.T) *gorm.DB {
	t.Helper()
	if os.Getenv("TEST_INTEGRATION") != "true" {
		t.Skip("TEST_INTEGRATION=true is required; skipping PostgreSQL integration test")
	}
	databaseName := strings.TrimSpace(os.Getenv("TEST_DB_NAME"))
	if databaseName == "" {
		t.Fatal("TEST_DB_NAME must be set when integration tests are enabled")
	}
	if !strings.Contains(strings.ToLower(databaseName), "test") {
		t.Fatalf("TEST_DB_NAME must contain 'test', got %q", databaseName)
	}

	port := 5432
	if value := strings.TrimSpace(os.Getenv("TEST_DB_PORT")); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil || parsed < 1 || parsed > 65535 {
			t.Fatalf("TEST_DB_PORT is invalid: %q", value)
		}
		port = parsed
	}
	cfg := config.DatabaseConfig{
		Host:            testEnv("TEST_DB_HOST", "localhost"),
		Port:            port,
		Name:            databaseName,
		User:            testEnv("TEST_DB_USER", "postgres"),
		Password:        os.Getenv("TEST_DB_PASSWORD"),
		SSLMode:         testEnv("TEST_DB_SSL_MODE", "disable"),
		TimeZone:        "UTC",
		ConnectTimeout:  3 * time.Second,
		MaxOpenConns:    2,
		MaxIdleConns:    1,
		ConnMaxLifetime: 5 * time.Minute,
	}
	db, err := platformdatabase.Open(context.Background(), cfg)
	if err != nil {
		t.Fatalf("open integration database: %v", err)
	}
	t.Cleanup(func() {
		if err := platformdatabase.Close(db); err != nil && !errors.Is(err, gorm.ErrInvalidDB) {
			t.Errorf("close integration database: %v", err)
		}
	})
	return db
}

func testEnv(key, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(key)); value != "" {
		return value
	}
	return fallback
}
