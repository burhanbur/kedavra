package token

import (
	"errors"
	"fmt"
	"time"

	"github.com/bmafazi/kedavra/apps/api/internal/config"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

const (
	TypeAccess  = "access"
	TypeRefresh = "refresh"
)

var ErrInvalidToken = errors.New("invalid token")

// Claims contains the registered and application-specific JWT claims.
type Claims struct {
	SessionID string `json:"sid"`
	Type      string `json:"type"`
	jwt.RegisteredClaims
}

// IssuedToken is a signed JWT and its registry metadata.
type IssuedToken struct {
	Raw       string
	ID        string
	Type      string
	ExpiresAt time.Time
}

// Pair contains a newly issued access and refresh token pair.
type Pair struct {
	SessionID string
	Access    IssuedToken
	Refresh   IssuedToken
}

// Manager signs and verifies application JWTs.
type Manager struct {
	issuer     string
	audience   string
	signingKey []byte
	accessTTL  time.Duration
	refreshTTL time.Duration
	now        func() time.Time
}

func NewManager(cfg config.JWTConfig) *Manager {
	return &Manager{
		issuer:     cfg.Issuer,
		audience:   cfg.Audience,
		signingKey: []byte(cfg.SigningKey),
		accessTTL:  cfg.AccessTTL,
		refreshTTL: cfg.RefreshTTL,
		now:        time.Now,
	}
}

// IssuePair creates independently identifiable access and refresh JWTs for one session.
func (m *Manager) IssuePair(userID, sessionID string) (Pair, error) {
	if userID == "" || sessionID == "" {
		return Pair{}, fmt.Errorf("user ID and session ID are required")
	}

	access, err := m.issue(userID, sessionID, TypeAccess, m.accessTTL)
	if err != nil {
		return Pair{}, err
	}
	refresh, err := m.issue(userID, sessionID, TypeRefresh, m.refreshTTL)
	if err != nil {
		return Pair{}, err
	}
	return Pair{SessionID: sessionID, Access: access, Refresh: refresh}, nil
}

// Verify validates signature, algorithm, standard claims, and expected token type.
func (m *Manager) Verify(rawToken, expectedType string) (*Claims, error) {
	claims := &Claims{}
	parsed, err := jwt.ParseWithClaims(
		rawToken,
		claims,
		func(token *jwt.Token) (any, error) {
			if token.Method != jwt.SigningMethodHS256 {
				return nil, ErrInvalidToken
			}
			return m.signingKey, nil
		},
		jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}),
		jwt.WithIssuer(m.issuer),
		jwt.WithAudience(m.audience),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
		jwt.WithTimeFunc(m.now),
	)
	if err != nil || !parsed.Valid {
		return nil, ErrInvalidToken
	}
	if claims.Subject == "" || claims.SessionID == "" || claims.ID == "" || claims.IssuedAt == nil || claims.ExpiresAt == nil || claims.Type != expectedType {
		return nil, ErrInvalidToken
	}
	return claims, nil
}

func (m *Manager) issue(userID, sessionID, tokenType string, ttl time.Duration) (IssuedToken, error) {
	now := m.now().UTC()
	expiresAt := now.Add(ttl)
	id, err := uuid.NewV7()
	if err != nil {
		return IssuedToken{}, fmt.Errorf("generate token ID: %w", err)
	}

	claims := Claims{
		SessionID: sessionID,
		Type:      tokenType,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    m.issuer,
			Subject:   userID,
			Audience:  jwt.ClaimStrings{m.audience},
			ExpiresAt: jwt.NewNumericDate(expiresAt),
			IssuedAt:  jwt.NewNumericDate(now),
			ID:        id.String(),
		},
	}

	raw, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(m.signingKey)
	if err != nil {
		return IssuedToken{}, fmt.Errorf("sign %s token: %w", tokenType, err)
	}
	return IssuedToken{Raw: raw, ID: claims.ID, Type: tokenType, ExpiresAt: expiresAt}, nil
}
