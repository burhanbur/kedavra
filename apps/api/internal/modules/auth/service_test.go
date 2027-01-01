package auth

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/bmafazi/kedavra/apps/api/internal/modules/user"
	"github.com/bmafazi/kedavra/apps/api/internal/platform/password"
	platformtoken "github.com/bmafazi/kedavra/apps/api/internal/platform/token"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/apperror"
	"github.com/google/uuid"
)

type fakeUsers struct {
	account user.User
	err     error
}

func (f fakeUsers) FindByLogin(context.Context, string) (user.User, error) {
	return f.account, f.err
}

func (f fakeUsers) FindActiveByID(context.Context, string) (user.User, error) {
	return f.account, f.err
}

type fakeTokens struct {
	pair   platformtoken.Pair
	claims *platformtoken.Claims
	err    error
}

func (f fakeTokens) IssuePair(string, string) (platformtoken.Pair, error) { return f.pair, f.err }
func (f fakeTokens) Verify(string, string) (*platformtoken.Claims, error) { return f.claims, f.err }

type fakeSessions struct {
	createErr error
	rotateErr error
	revokeErr error
}

func (f fakeSessions) Create(context.Context, string, platformtoken.Pair) error { return f.createErr }
func (f fakeSessions) Rotate(context.Context, string, string, string, platformtoken.Pair) error {
	return f.rotateErr
}
func (f fakeSessions) RevokeSession(context.Context, string, string) error { return f.revokeErr }

func TestServiceLogin(t *testing.T) {
	t.Parallel()
	hash, err := password.Hash("correct-password")
	if err != nil {
		t.Fatalf("Hash() error = %v", err)
	}
	account := user.User{ID: uuid.MustParse("01999999-9999-7999-8999-999999999999"), PasswordHash: hash, IsActive: true}
	pair := testPair()

	tests := []struct {
		name       string
		password   string
		users      fakeUsers
		sessions   fakeSessions
		wantCode   string
		wantTokens bool
	}{
		{name: "success", password: "correct-password", users: fakeUsers{account: account}, sessions: fakeSessions{}, wantTokens: true},
		{name: "unknown user", password: "correct-password", users: fakeUsers{err: user.ErrNotFound}, wantCode: CodeInvalidCredentials},
		{name: "wrong password", password: "wrong-password", users: fakeUsers{account: account}, wantCode: CodeInvalidCredentials},
		{name: "redis unavailable", password: "correct-password", users: fakeUsers{account: account}, sessions: fakeSessions{createErr: errors.New("redis unavailable")}, wantCode: apperror.CodeServiceUnavailable},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			service := NewService(test.users, fakeTokens{pair: pair}, test.sessions)
			result, err := service.Login(context.Background(), LoginRequest{Login: "user@example.com", Password: test.password})
			if test.wantCode != "" {
				assertAppErrorCode(t, err, test.wantCode)
				return
			}
			if err != nil || !test.wantTokens || result.Tokens.AccessToken != pair.Access.Raw {
				t.Fatalf("Login() = (%+v, %v)", result, err)
			}
		})
	}
}

func TestServiceRefreshRejectsReuse(t *testing.T) {
	t.Parallel()
	account := user.User{ID: uuid.MustParse("01999999-9999-7999-8999-999999999999"), IsActive: true}
	claims := &platformtoken.Claims{SessionID: "session-1"}
	claims.Subject = account.ID.String()
	claims.ID = "refresh-1"
	service := NewService(
		fakeUsers{account: account},
		fakeTokens{pair: testPair(), claims: claims},
		fakeSessions{rotateErr: ErrRefreshReused},
	)

	_, err := service.Refresh(context.Background(), "refresh-token")
	assertAppErrorCode(t, err, apperror.CodeUnauthorized)
}

func testPair() platformtoken.Pair {
	now := time.Now()
	return platformtoken.Pair{
		SessionID: "session-1",
		Access:    platformtoken.IssuedToken{Raw: "access", ID: "access-1", ExpiresAt: now.Add(15 * time.Minute)},
		Refresh:   platformtoken.IssuedToken{Raw: "refresh", ID: "refresh-1", ExpiresAt: now.Add(24 * time.Hour)},
	}
}

func assertAppErrorCode(t *testing.T, err error, code string) {
	t.Helper()
	appErr, ok := apperror.As(err)
	if !ok || appErr.Code != code {
		t.Fatalf("error = %v, want application code %q", err, code)
	}
}
