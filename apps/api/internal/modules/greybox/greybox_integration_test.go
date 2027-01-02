package greybox

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/bmafazi/kedavra/apps/api/internal/modules/auditlog"
	platformcrypto "github.com/bmafazi/kedavra/apps/api/internal/platform/crypto"
	"github.com/google/uuid"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

func openIsolatedTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	dsn := strings.TrimSpace(os.Getenv("TEST_DATABASE_DSN"))
	if dsn == "" {
		t.Skip("TEST_DATABASE_DSN not set")
	}
	if !strings.Contains(strings.ToLower(dsn), "test") {
		t.Fatal("refusing to run integration test on non-test DSN")
	}
	db, err := gorm.Open(postgres.Open(dsn), &gorm.Config{})
	if err != nil {
		t.Fatalf("open test db: %v", err)
	}
	sqlDB, err := db.DB()
	if err == nil {
		t.Cleanup(func() { _ = sqlDB.Close() })
	}
	return db
}

func TestGreyboxProfileEncryptionExpiryAndAuditRedactionIntegration(t *testing.T) {
	db := openIsolatedTestDB(t)
	ctx := context.Background()
	cipher, err := platformcrypto.NewCipher(strings.Repeat("z", 32))
	if err != nil {
		t.Fatalf("NewCipher failed: %v", err)
	}
	repo := NewRepository(db)
	auditSvc := auditlog.NewService(auditlog.NewRepository(db))
	svc := NewService(repo, auditSvc, cipher)

	userID := uuid.New()
	assetID := uuid.New()
	otherAssetID := uuid.New()
	if err := db.Exec(`INSERT INTO users (id, name, username, email, password_hash, is_active) VALUES (?, 'GB Tester', ?, ?, 'hash', true)`,
		userID, "gb_"+userID.String()[:8], "gb_"+userID.String()[:8]+"@example.test").Error; err != nil {
		t.Fatalf("seed user: %v", err)
	}
	for _, a := range []struct {
		id   uuid.UUID
		host string
	}{{assetID, "gb.example.test"}, {otherAssetID, "other-gb.example.test"}} {
		if err := db.Exec(`INSERT INTO assets (id, name, base_url, hostname, environment, app_stack, proxy_type, criticality, verification_status, owner_id)
			VALUES (?, ?, ?, ?, 'staging', 'laravel', 'nginx', 'high', 'verified', ?)`,
			a.id, a.host, "https://"+a.host, a.host, userID).Error; err != nil {
			t.Fatalf("seed asset: %v", err)
		}
	}

	plaintext := "SYNTH_GREYBOX_SUPER_SECRET_TOKEN_789"
	// Reject past expiry.
	past := time.Now().UTC().Add(-time.Hour).Format(time.RFC3339)
	if _, err := svc.Create(ctx, assetID.String(), CreateProfileInput{
		Name: "Expired", AuthType: AuthTypeBearerToken, Secret: plaintext, ExpiresAt: past,
	}, userID, "127.0.0.1"); err == nil {
		t.Fatal("expected rejection of past expires_at")
	}

	future := time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339)
	created, err := svc.Create(ctx, assetID.String(), CreateProfileInput{
		Name: "Akun Test Biasa", AuthType: AuthTypeBearerToken, Secret: plaintext, RoleLabel: "standard_user", ExpiresAt: future,
	}, userID, "127.0.0.1")
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	// Stored ciphertext must not contain plaintext.
	var storedEnc string
	if err := db.Raw(`SELECT secret_encrypted FROM greybox_auth_profiles WHERE id = ?`, created.ID).Scan(&storedEnc).Error; err != nil {
		t.Fatalf("read secret_encrypted: %v", err)
	}
	if strings.Contains(storedEnc, plaintext) || !strings.HasPrefix(storedEnc, "v1:") {
		t.Fatalf("secret_encrypted is not properly encrypted: %q", storedEnc)
	}

	// Audit log metadata must not contain plaintext or ciphertext.
	var auditMeta string
	if err := db.Raw(`SELECT metadata::text FROM audit_logs WHERE resource_id = ? AND action = 'greybox_profile.created'`, created.ID).Scan(&auditMeta).Error; err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	if strings.Contains(auditMeta, plaintext) || strings.Contains(auditMeta, storedEnc) {
		t.Fatalf("audit metadata leaked secret: %s", auditMeta)
	}

	// Resolve works for matching asset while active & unexpired, rejects cross-asset.
	hName, hVal, boundOrigin, _, err := svc.ResolveAuthHeader(ctx, assetID, created.ID)
	if err != nil || hName != "Authorization" || hVal != "Bearer "+plaintext || boundOrigin != "https://gb.example.test" {
		t.Fatalf("ResolveAuthHeader failed: %q=%q err=%v", hName, hVal, err)
	}
	if _, _, _, _, err := svc.ResolveAuthHeader(ctx, otherAssetID, created.ID); err == nil {
		t.Fatal("cross-asset ResolveAuthHeader must be rejected")
	}

	// Force expiration directly in DB -> ValidateUsable & ResolveAuthHeader must reject.
	if err := db.Exec(`UPDATE greybox_auth_profiles SET expires_at = ? WHERE id = ?`, time.Now().UTC().Add(-time.Minute), created.ID).Error; err != nil {
		t.Fatalf("expire profile: %v", err)
	}
	if err := svc.ValidateUsable(ctx, assetID, created.ID); err == nil {
		t.Fatal("expired profile must be rejected by ValidateUsable")
	}
	if _, _, _, _, err := svc.ResolveAuthHeader(ctx, assetID, created.ID); err == nil {
		t.Fatal("expired profile must be rejected by ResolveAuthHeader")
	}

	if err := svc.Delete(ctx, assetID.String(), created.ID.String(), userID, "127.0.0.1"); err != nil {
		t.Fatalf("Delete failed: %v", err)
	}
}
