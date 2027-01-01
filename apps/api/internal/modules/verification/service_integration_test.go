package verification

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

func TestServiceIntegrationTokenHashOnlyAndAuditRollback(t *testing.T) {
	db := openIntegrationPostgres(t)
	ctx := context.Background()

	suffix := strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
	ownerID, _ := uuid.NewV7()
	assetID, _ := uuid.NewV7()
	if err := db.WithContext(ctx).Exec(
		"INSERT INTO users (id, username, email, password_hash, name, is_active) VALUES (?, ?, ?, ?, ?, true)",
		ownerID, "verif_"+suffix, "verif_"+suffix+"@example.test", "test-hash", "Verif Test",
	).Error; err != nil {
		t.Fatalf("insert user: %v", err)
	}
	if err := db.WithContext(ctx).Exec(
		"INSERT INTO assets (id, name, base_url, hostname, environment, app_stack, proxy_type, criticality, owner_id) VALUES (?, ?, ?, ?, 'lab', 'laravel', 'nginx', 'high', ?)",
		assetID, "Verif Asset", "https://verif-"+suffix+".example.test", "verif-"+suffix+".example.test", ownerID,
	).Error; err != nil {
		t.Fatalf("insert asset: %v", err)
	}

	t.Cleanup(func() {
		_ = db.Exec("DROP TRIGGER IF EXISTS trg_fail_verif_audit_test ON audit_logs")
		_ = db.Exec("DROP FUNCTION IF EXISTS fail_verif_audit_test()")
		_ = db.Exec("DELETE FROM audit_logs WHERE resource_id = ?", assetID)
		_ = db.Exec("DELETE FROM asset_verifications WHERE asset_id = ?", assetID)
		_ = db.Exec("DELETE FROM assets WHERE id = ?", assetID)
		_ = db.Exec("DELETE FROM users WHERE id = ?", ownerID)
	})

	resolver := &fakeTXTResolver{records: make(map[string][]string)}
	svc := NewService(NewRepository(db), auditlog.NewService(auditlog.NewRepository(db)), NewVerifier(nil, resolver))

	challenge, err := svc.CreateChallenge(ctx, assetID.String(), CreateRequest{Method: MethodDNSTXT}, ownerID, "127.0.0.1")
	if err != nil {
		t.Fatalf("CreateChallenge error = %v", err)
	}

	var storedHash string
	if err := db.WithContext(ctx).Raw("SELECT token_hash FROM asset_verifications WHERE id = ?", challenge.ID).Scan(&storedHash).Error; err != nil {
		t.Fatalf("read token_hash: %v", err)
	}
	if storedHash == challenge.Token || storedHash != HashToken(challenge.Token) {
		t.Fatalf("stored token_hash mismatch: got %q", storedHash)
	}

	resolver.records[DNSTXTPrefix+"verif-"+suffix+".example.test"] = []string{challenge.Token}
	verified, err := svc.Check(ctx, assetID.String(), challenge.ID.String(), ownerID, "127.0.0.1")
	if err != nil || verified.Status != StatusVerified {
		t.Fatalf("Check verified failed: %+v err=%v", verified, err)
	}

	var auditCount int64
	if err := db.WithContext(ctx).Raw(
		"SELECT count(*) FROM audit_logs WHERE resource_id = ? AND action IN ('asset.verification_requested', 'asset.verified')",
		assetID,
	).Scan(&auditCount).Error; err != nil || auditCount != 2 {
		t.Fatalf("expected 2 audit entries, got %d err=%v", auditCount, err)
	}

	// Trigger audit failure -> new challenge must roll back cleanly
	if err := db.WithContext(ctx).Exec(`
		CREATE OR REPLACE FUNCTION fail_verif_audit_test() RETURNS trigger AS $$
		BEGIN
			IF NEW.resource_type = 'asset' THEN
				RAISE EXCEPTION 'simulated verification audit failure';
			END IF;
			RETURN NEW;
		END;
		$$ LANGUAGE plpgsql;
	`).Error; err != nil {
		t.Fatalf("create trigger fn: %v", err)
	}
	if err := db.WithContext(ctx).Exec(`
		CREATE TRIGGER trg_fail_verif_audit_test
		BEFORE INSERT ON audit_logs
		FOR EACH ROW EXECUTE FUNCTION fail_verif_audit_test();
	`).Error; err != nil {
		t.Fatalf("create trigger: %v", err)
	}

	if _, err := svc.CreateChallenge(ctx, assetID.String(), CreateRequest{Method: MethodMetaTag}, ownerID, "127.0.0.1"); err == nil {
		t.Fatal("expected error when audit insert fails")
	}
	var totalVerifs int64
	if err := db.WithContext(ctx).Raw("SELECT count(*) FROM asset_verifications WHERE asset_id = ?", assetID).Scan(&totalVerifs).Error; err != nil || totalVerifs != 1 {
		t.Fatalf("expected challenge rollback leaving 1 row, got %d err=%v", totalVerifs, err)
	}
}

func openIntegrationPostgres(t *testing.T) *gorm.DB {
	t.Helper()
	if os.Getenv("TEST_INTEGRATION") != "true" {
		t.Skip("TEST_INTEGRATION=true is required; skipping PostgreSQL integration test")
	}
	databaseName := strings.TrimSpace(os.Getenv("TEST_DB_NAME"))
	if databaseName == "" || !strings.Contains(strings.ToLower(databaseName), "test") {
		t.Fatalf("TEST_DB_NAME must contain 'test', got %q", databaseName)
	}
	port := 5432
	if value := strings.TrimSpace(os.Getenv("TEST_DB_PORT")); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil || parsed < 1 || parsed > 65535 {
			t.Fatalf("TEST_DB_PORT invalid: %q", value)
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
