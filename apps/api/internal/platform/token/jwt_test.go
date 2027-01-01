package token

import (
	"errors"
	"testing"
	"time"

	"github.com/bmafazi/kedavra/apps/api/internal/config"
	"github.com/golang-jwt/jwt/v5"
)

func testManager() *Manager {
	manager := NewManager(config.JWTConfig{
		Issuer:     "test-issuer",
		Audience:   "test-audience",
		SigningKey: "01234567890123456789012345678901",
		AccessTTL:  15 * time.Minute,
		RefreshTTL: 24 * time.Hour,
	})
	manager.now = func() time.Time { return time.Unix(1_700_000_000, 0) }
	return manager
}

func TestIssuePairAndVerify(t *testing.T) {
	t.Parallel()
	manager := testManager()

	pair, err := manager.IssuePair("user-1", "session-1")
	if err != nil {
		t.Fatalf("IssuePair() error = %v", err)
	}
	if pair.Access.ID == pair.Refresh.ID {
		t.Fatal("access and refresh token IDs must differ")
	}

	claims, err := manager.Verify(pair.Access.Raw, TypeAccess)
	if err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
	if claims.Subject != "user-1" || claims.SessionID != "session-1" || claims.Type != TypeAccess {
		t.Fatalf("Verify() claims = %+v", claims)
	}
}

func TestVerifyRejectsWrongType(t *testing.T) {
	t.Parallel()
	manager := testManager()
	pair, err := manager.IssuePair("user-1", "session-1")
	if err != nil {
		t.Fatalf("IssuePair() error = %v", err)
	}

	if _, err := manager.Verify(pair.Refresh.Raw, TypeAccess); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("Verify() error = %v, want ErrInvalidToken", err)
	}
}

func TestVerifyRejectsWrongAlgorithm(t *testing.T) {
	t.Parallel()
	manager := testManager()
	claims := Claims{
		SessionID: "session-1",
		Type:      TypeAccess,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    "test-issuer",
			Subject:   "user-1",
			Audience:  jwt.ClaimStrings{"test-audience"},
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			ID:        "token-1",
		},
	}
	raw, err := jwt.NewWithClaims(jwt.SigningMethodHS384, claims).SignedString(manager.signingKey)
	if err != nil {
		t.Fatalf("sign test token: %v", err)
	}

	if _, err := manager.Verify(raw, TypeAccess); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("Verify() error = %v, want ErrInvalidToken", err)
	}
}
