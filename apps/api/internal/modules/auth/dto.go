package auth

import (
	"time"

	"github.com/bmafazi/kedavra/apps/api/internal/modules/user"
	platformtoken "github.com/bmafazi/kedavra/apps/api/internal/platform/token"
)

type LoginRequest struct {
	Login    string `json:"login" validate:"required,min=3,max=255"`
	Password string `json:"password" validate:"required,min=8,max=128"`
}

type RefreshRequest struct {
	RefreshToken string `json:"refresh_token" validate:"required"`
}

type TokenResponse struct {
	TokenType        string    `json:"token_type"`
	AccessToken      string    `json:"access_token"`
	AccessExpiresAt  time.Time `json:"access_expires_at"`
	RefreshToken     string    `json:"refresh_token"`
	RefreshExpiresAt time.Time `json:"refresh_expires_at"`
}

type UserResponse struct {
	ID        string    `json:"id"`
	Username  string    `json:"username"`
	Email     string    `json:"email"`
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type LoginResponse struct {
	Tokens TokenResponse `json:"tokens"`
	User   UserResponse  `json:"user"`
}

func newTokenResponse(pair platformtoken.Pair) TokenResponse {
	return TokenResponse{
		TokenType:        "Bearer",
		AccessToken:      pair.Access.Raw,
		AccessExpiresAt:  pair.Access.ExpiresAt,
		RefreshToken:     pair.Refresh.Raw,
		RefreshExpiresAt: pair.Refresh.ExpiresAt,
	}
}

func newUserResponse(account user.User) UserResponse {
	return UserResponse{
		ID:        account.ID.String(),
		Username:  account.Username,
		Email:     account.Email,
		Name:      account.Name,
		CreatedAt: account.CreatedAt.UTC(),
		UpdatedAt: account.UpdatedAt.UTC(),
	}
}
