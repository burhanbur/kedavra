package verification

import (
	"context"
	"errors"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bmafazi/kedavra/apps/api/internal/config"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/auditlog"
	platformdatabase "github.com/bmafazi/kedavra/apps/api/internal/platform/database"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

func TestServiceIntegrationTokenHashConcurrencyAndRollback(t *testing.T) {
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
	origURL := "https://verif-" + suffix + ".example.test"
	origHost := "verif-" + suffix + ".example.test"
	if err := db.WithContext(ctx).Exec(
		"INSERT INTO assets (id, name, base_url, hostname, environment, app_stack, proxy_type, criticality, owner_id) VALUES (?, ?, ?, ?, 'lab', 'laravel', 'nginx', 'high', ?)",
		assetID, "Verif Asset", origURL, origHost, ownerID,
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

	repo := NewRepository(db)
	auditSvc := auditlog.NewService(auditlog.NewRepository(db))
	resolver := &fakeTXTResolver{records: make(map[string][]string)}
	svc := NewService(repo, auditSvc, NewVerifier(nil, resolver))

	// 1. Only token_hash stored in DB
	c1, err := svc.CreateChallenge(ctx, assetID.String(), CreateRequest{Method: MethodDNSTXT}, ownerID, "127.0.0.1")
	if err != nil {
		t.Fatalf("CreateChallenge c1: %v", err)
	}
	var storedHash string
	if err := db.WithContext(ctx).Raw("SELECT token_hash FROM asset_verifications WHERE id = ?", c1.ID).Scan(&storedHash).Error; err != nil {
		t.Fatalf("read token_hash: %v", err)
	}
	if storedHash == c1.Token || storedHash != HashToken(c1.Token) {
		t.Fatalf("expected SHA-256 token_hash only, got %q", storedHash)
	}

	// 2. Concurrent CreateChallenge supersedes c1 while Check(c1) is mid-flight -> c1 stays expired, asset stays pending
	entered := make(chan struct{})
	release := make(chan struct{})
	racingSvc := NewService(repo, auditSvc, checkerFunc(func(_ context.Context, _ AssetSnapshot, _, _ string) (bool, string) {
		close(entered)
		<-release
		return true, ""
	}))
	var checkRes Response
	var checkErr error
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		checkRes, checkErr = racingSvc.Check(ctx, assetID.String(), c1.ID.String(), ownerID, "127.0.0.1")
	}()
	<-entered
	c2, err := svc.CreateChallenge(ctx, assetID.String(), CreateRequest{Method: MethodDNSTXT}, ownerID, "127.0.0.1")
	if err != nil {
		close(release)
		wg.Wait()
		t.Fatalf("concurrent CreateChallenge c2: %v", err)
	}
	close(release)
	wg.Wait()
	if checkErr != nil || checkRes.Status != StatusExpired {
		t.Fatalf("expected superseded c1 to remain expired, got %+v err=%v", checkRes, checkErr)
	}
	assetAfterRace, err := repo.GetAssetByID(ctx, assetID)
	if err != nil || assetAfterRace.VerificationStatus != StatusPending {
		t.Fatalf("asset must stay pending after superseded check, got %+v err=%v", assetAfterRace, err)
	}

	// 3. Concurrent target URL change while Check(c2) is mid-flight -> c2 fails, new target stays unverified
	entered2 := make(chan struct{})
	release2 := make(chan struct{})
	racingSvc2 := NewService(repo, auditSvc, checkerFunc(func(_ context.Context, _ AssetSnapshot, _, _ string) (bool, string) {
		close(entered2)
		<-release2
		return true, ""
	}))
	wg.Add(1)
	go func() {
		defer wg.Done()
		checkRes, checkErr = racingSvc2.Check(ctx, assetID.String(), c2.ID.String(), ownerID, "127.0.0.1")
	}()
	<-entered2
	if err := db.WithContext(ctx).Exec(
		"UPDATE assets SET base_url = ?, hostname = ?, verification_status = 'unverified', verified_at = NULL WHERE id = ?",
		"https://changed-"+suffix+".example.test", "changed-"+suffix+".example.test", assetID,
	).Error; err != nil {
		close(release2)
		wg.Wait()
		t.Fatalf("simulate concurrent target update: %v", err)
	}
	close(release2)
	wg.Wait()
	if checkErr != nil || checkRes.Status != StatusFailed {
		t.Fatalf("expected TOCTOU failure on c2, got %+v err=%v", checkRes, checkErr)
	}
	assetAfterChange, err := repo.GetAssetByID(ctx, assetID)
	if err != nil || assetAfterChange.VerificationStatus != "unverified" {
		t.Fatalf("new target must remain unverified, got %+v err=%v", assetAfterChange, err)
	}

	// 4. Audit trigger failure rolls back both CreateChallenge and Check(verified)
	c3, err := svc.CreateChallenge(ctx, assetID.String(), CreateRequest{Method: MethodDNSTXT}, ownerID, "127.0.0.1")
	if err != nil {
		t.Fatalf("CreateChallenge c3: %v", err)
	}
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

	resolver.records[DNSTXTPrefix+"changed-"+suffix+".example.test"] = []string{c3.Token}
	if _, err := svc.Check(ctx, assetID.String(), c3.ID.String(), ownerID, "127.0.0.1"); err == nil {
		t.Fatal("expected Check error when audit insert fails")
	}
	c3After, err := repo.GetByID(ctx, assetID, c3.ID)
	if err != nil || c3After.Status != StatusPending {
		t.Fatalf("c3 must roll back to pending on audit failure, got %+v err=%v", c3After, err)
	}
	assetAfterRollback, err := repo.GetAssetByID(ctx, assetID)
	if err != nil || assetAfterRollback.VerificationStatus != StatusPending {
		t.Fatalf("asset must remain pending on audit rollback, got %+v err=%v", assetAfterRollback, err)
	}
	if _, err := svc.CreateChallenge(ctx, assetID.String(), CreateRequest{Method: MethodMetaTag}, ownerID, "127.0.0.1"); err == nil {
		t.Fatal("expected CreateChallenge error when audit insert fails")
	}
	var totalVerifs int64
	if err := db.WithContext(ctx).Raw("SELECT count(*) FROM asset_verifications WHERE asset_id = ?", assetID).Scan(&totalVerifs).Error; err != nil || totalVerifs != 3 {
		t.Fatalf("expected challenge rollback leaving 3 rows, got %d err=%v", totalVerifs, err)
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
		MaxOpenConns:    4,
		MaxIdleConns:    2,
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
