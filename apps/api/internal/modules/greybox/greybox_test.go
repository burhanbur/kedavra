package greybox

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	httpprincipal "github.com/bmafazi/kedavra/apps/api/internal/http/principal"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/user"
	platformcrypto "github.com/bmafazi/kedavra/apps/api/internal/platform/crypto"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/apperror"
	sharedvalidation "github.com/bmafazi/kedavra/apps/api/internal/shared/validation"
	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
)

func TestBuildAuthHeaderAndResponseRedaction(t *testing.T) {
	name, val, err := BuildAuthHeader(AuthTypeBearerToken, "SYNTH_TOK_ABC")
	if err != nil || name != "Authorization" || val != "Bearer SYNTH_TOK_ABC" {
		t.Fatalf("unexpected bearer header: %q=%q err=%v", name, val, err)
	}
	name, val, err = BuildAuthHeader(AuthTypeCookie, "session=SYNTH_COOKIE_XYZ")
	if err != nil || name != "Cookie" || val != "session=SYNTH_COOKIE_XYZ" {
		t.Fatalf("unexpected cookie header: %q=%q err=%v", name, val, err)
	}
	name, val, err = BuildAuthHeader(AuthTypeCustomHeader, "X-Test-Auth: SYNTH_HDR_999")
	if err != nil || name != "X-Test-Auth" || val != "SYNTH_HDR_999" {
		t.Fatalf("unexpected custom header: %q=%q err=%v", name, val, err)
	}

	for _, bad := range []struct{ typ, sec string }{
		{AuthTypeCustomHeader, "Host: evil.example"},
		{AuthTypeCustomHeader, "NoColonHeader"},
		{AuthTypeCustomHeader, "X-Bad: val\r\nInjected: 1"},
		{AuthTypeBearerToken, "tok\nnewline"},
	} {
		if _, _, err := BuildAuthHeader(bad.typ, bad.sec); err == nil {
			t.Fatalf("expected error for %s/%q", bad.typ, bad.sec)
		}
	}

	resp := toResponse(AuthProfile{
		ID:              uuid.New(),
		AssetID:         uuid.New(),
		Name:            "Akun Test",
		AuthType:        AuthTypeBearerToken,
		SecretEncrypted: "v1:SYNTH_ENCRYPTED_PAYLOAD",
		RoleLabel:       "standard_user",
		IsActive:        true,
		ExpiresAt:       time.Now().UTC().Add(time.Hour),
	}, time.Now().UTC())
	encoded, _ := json.Marshal(resp)
	if strings.Contains(string(encoded), "SYNTH_ENCRYPTED_PAYLOAD") || strings.Contains(string(encoded), "secret_encrypted") {
		t.Fatalf("response must never expose secret_encrypted: %s", string(encoded))
	}
	if resp.SecretMask != platformcrypto.MaskedSentinel || !resp.SecretConfigured {
		t.Fatalf("unexpected mask fields: %+v", resp)
	}
}

func TestRoutesRequireGreyboxManagePermission(t *testing.T) {
	app := fiber.New(fiber.Config{
		ErrorHandler: func(c *fiber.Ctx, err error) error {
			if ae, ok := apperror.As(err); ok {
				return c.Status(ae.Status).JSON(fiber.Map{"code": ae.Code})
			}
			return c.Status(http.StatusInternalServerError).JSON(fiber.Map{"code": "INTERNAL"})
		},
	})
	handler := NewHandler(NewService(nil, nil, nil), sharedvalidation.New())
	auth := func(c *fiber.Ctx) error {
		httpprincipal.Set(c, httpprincipal.Principal{User: user.User{ID: uuid.New()}})
		return c.Next()
	}
	deny := func(string) fiber.Handler {
		return func(c *fiber.Ctx) error {
			return apperror.New(http.StatusForbidden, apperror.CodeForbidden, "forbidden", nil)
		}
	}
	RegisterRoutes(app.Group("/api/v1"), handler, auth, deny)

	resp, err := app.Test(httptest.NewRequest(http.MethodGet, "/api/v1/assets/"+uuid.New().String()+"/greybox-profiles", nil))
	if err != nil {
		t.Fatalf("app.Test failed: %v", err)
	}
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for missing greybox.manage, got %d", resp.StatusCode)
	}
}
