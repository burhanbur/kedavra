package user

import (
	"context"
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/bmafazi/kedavra/apps/api/internal/config"
	platformdatabase "github.com/bmafazi/kedavra/apps/api/internal/platform/database"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

func TestRepositoryIntegrationCreateFindAndConflict(t *testing.T) {
	db := openIntegrationPostgres(t)
	tx := db.Begin()
	if tx.Error != nil {
		t.Fatalf("begin rollback-only test transaction: %v", tx.Error)
	}
	t.Cleanup(func() {
		if err := tx.Rollback().Error; err != nil && !errors.Is(err, gorm.ErrInvalidTransaction) {
			t.Errorf("rollback test transaction: %v", err)
		}
	})

	repository := NewRepository(tx)
	ctx := context.Background()
	suffix := strings.ReplaceAll(uuid.NewString(), "-", "")
	accountID, err := uuid.NewV7()
	if err != nil {
		t.Fatalf("generate UUIDv7: %v", err)
	}
	account := User{
		ID:           accountID,
		Username:     "integration_" + suffix[:12],
		Email:        "integration_" + suffix[:12] + "@example.test",
		PasswordHash: "integration-test-hash",
		Name:         "Integration Test",
		IsActive:     true,
	}

	if err := repository.Create(ctx, &account); err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	found, err := repository.FindByLogin(ctx, strings.ToUpper(account.Email))
	if err != nil {
		t.Fatalf("FindByLogin() error = %v", err)
	}
	if found.ID != account.ID || found.Email != account.Email {
		t.Fatalf("FindByLogin() = %#v, want ID %s and email %s", found, account.ID, account.Email)
	}

	duplicateID, err := uuid.NewV7()
	if err != nil {
		t.Fatalf("generate duplicate UUIDv7: %v", err)
	}
	duplicate := account
	duplicate.ID = duplicateID
	duplicate.Username = account.Username + "_other"
	if err := repository.Create(ctx, &duplicate); !errors.Is(err, ErrConflict) {
		t.Fatalf("Create(duplicate email) error = %v, want %v", err, ErrConflict)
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
		Host:            testEnvironment("TEST_DB_HOST", "localhost"),
		Port:            port,
		Name:            databaseName,
		User:            testEnvironment("TEST_DB_USER", "postgres"),
		Password:        os.Getenv("TEST_DB_PASSWORD"),
		SSLMode:         testEnvironment("TEST_DB_SSL_MODE", "disable"),
		TimeZone:        "UTC",
		ConnectTimeout:  3 * time.Second,
		MaxOpenConns:    2,
		MaxIdleConns:    1,
		ConnMaxLifetime: time.Minute,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	db, err := platformdatabase.Open(ctx, cfg)
	if err != nil {
		t.Fatalf("connect to dedicated test PostgreSQL: %v", err)
	}
	t.Cleanup(func() {
		if err := platformdatabase.Close(db); err != nil {
			t.Errorf("close test PostgreSQL: %v", err)
		}
	})

	var actualDatabase string
	if err := db.WithContext(ctx).Raw("SELECT current_database()").Scan(&actualDatabase).Error; err != nil {
		t.Fatalf("verify current test database: %v", err)
	}
	if actualDatabase != databaseName || !strings.Contains(strings.ToLower(actualDatabase), "test") {
		t.Fatalf("refusing integration test: connected database is %q, expected dedicated test database %q", actualDatabase, databaseName)
	}
	var usersTable *string
	if err := db.WithContext(ctx).Raw("SELECT to_regclass('public.users')::text").Scan(&usersTable).Error; err != nil {
		t.Fatalf("verify test schema: %v", err)
	}
	if usersTable == nil {
		t.Fatal("test database schema is missing; apply Goose migrations to the dedicated test database explicitly")
	}
	return db
}

func testEnvironment(key, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(key)); value != "" {
		return value
	}
	return fallback
}
