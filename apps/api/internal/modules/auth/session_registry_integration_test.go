package auth

import (
	"context"
	"errors"
	"os"
	"strconv"
	"testing"
	"time"

	platformtoken "github.com/bmafazi/kedavra/apps/api/internal/platform/token"
	"github.com/google/uuid"
	redisclient "github.com/redis/go-redis/v9"
)

func TestSessionRegistryIntegrationRotateAndDetectReuse(t *testing.T) {
	client := openIntegrationRedis(t)
	registry := NewSessionRegistry(client)
	ctx := context.Background()
	userID := uuid.NewString()
	sessionID := uuid.NewString()
	initial := integrationTokenPair(sessionID)
	replacement := integrationTokenPair(sessionID)

	cleanupRegistryKeys(t, client, userID, sessionID, initial, replacement)

	if err := registry.Create(ctx, userID, initial); err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if err := registry.Validate(ctx, userID, sessionID, initial.Access.ID, platformtoken.TypeAccess); err != nil {
		t.Fatalf("Validate(initial access) error = %v", err)
	}
	if err := registry.Rotate(ctx, userID, sessionID, initial.Refresh.ID, replacement); err != nil {
		t.Fatalf("Rotate() error = %v", err)
	}
	if err := registry.Validate(ctx, userID, sessionID, initial.Access.ID, platformtoken.TypeAccess); !errors.Is(err, ErrInactiveSession) {
		t.Fatalf("Validate(rotated access) error = %v, want %v", err, ErrInactiveSession)
	}
	if err := registry.Validate(ctx, userID, sessionID, replacement.Access.ID, platformtoken.TypeAccess); err != nil {
		t.Fatalf("Validate(replacement access) error = %v", err)
	}

	if err := registry.Rotate(ctx, userID, sessionID, initial.Refresh.ID, integrationTokenPair(sessionID)); !errors.Is(err, ErrRefreshReused) {
		t.Fatalf("Rotate(reused refresh) error = %v, want %v", err, ErrRefreshReused)
	}
	if err := registry.Validate(ctx, userID, sessionID, replacement.Access.ID, platformtoken.TypeAccess); !errors.Is(err, ErrInactiveSession) {
		t.Fatalf("Validate(after reuse) error = %v, want %v", err, ErrInactiveSession)
	}
}

func openIntegrationRedis(t *testing.T) *redisclient.Client {
	t.Helper()
	if os.Getenv("TEST_INTEGRATION") != "true" {
		t.Skip("TEST_INTEGRATION=true is required; skipping Redis integration test")
	}
	address := os.Getenv("TEST_REDIS_ADDR")
	if address == "" {
		t.Fatal("TEST_REDIS_ADDR must be set when integration tests are enabled")
	}
	databaseText := os.Getenv("TEST_REDIS_DB")
	if databaseText == "" {
		t.Fatal("TEST_REDIS_DB must be set to a dedicated non-zero Redis database")
	}
	database, err := strconv.Atoi(databaseText)
	if err != nil || database <= 0 {
		t.Fatalf("TEST_REDIS_DB must be a dedicated non-zero Redis database, got %q", databaseText)
	}

	client := redisclient.NewClient(&redisclient.Options{
		Addr:         address,
		Username:     os.Getenv("TEST_REDIS_USERNAME"),
		Password:     os.Getenv("TEST_REDIS_PASSWORD"),
		DB:           database,
		DialTimeout:  2 * time.Second,
		ReadTimeout:  2 * time.Second,
		WriteTimeout: 2 * time.Second,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := client.Ping(ctx).Err(); err != nil {
		_ = client.Close()
		t.Fatalf("connect to dedicated test Redis: %v", err)
	}
	t.Cleanup(func() {
		if err := client.Close(); err != nil {
			t.Errorf("close test Redis client: %v", err)
		}
	})
	return client
}

func integrationTokenPair(sessionID string) platformtoken.Pair {
	now := time.Now()
	return platformtoken.Pair{
		SessionID: sessionID,
		Access: platformtoken.IssuedToken{
			ID:        uuid.NewString(),
			Type:      platformtoken.TypeAccess,
			ExpiresAt: now.Add(5 * time.Minute),
		},
		Refresh: platformtoken.IssuedToken{
			ID:        uuid.NewString(),
			Type:      platformtoken.TypeRefresh,
			ExpiresAt: now.Add(30 * time.Minute),
		},
	}
}

func cleanupRegistryKeys(t *testing.T, client *redisclient.Client, userID, sessionID string, pairs ...platformtoken.Pair) {
	t.Helper()
	keys := []string{sessionKey(sessionID), sessionTokensKey(sessionID), userSessionsKey(userID)}
	for _, pair := range pairs {
		keys = append(keys,
			tokenKey(platformtoken.HashID(pair.Access.ID)),
			tokenKey(platformtoken.HashID(pair.Refresh.ID)),
			usedRefreshKey(platformtoken.HashID(pair.Refresh.ID)),
		)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := client.Del(ctx, keys...).Err(); err != nil {
			t.Errorf("remove test-owned Redis keys: %v", err)
		}
	})
}
