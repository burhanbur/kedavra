package assessment

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	httpprincipal "github.com/bmafazi/kedavra/apps/api/internal/http/principal"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/user"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/apperror"
	sharedvalidation "github.com/bmafazi/kedavra/apps/api/internal/shared/validation"
	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
)

func TestDefaultOWASP2025TemplatesCoverAllTenCategories(t *testing.T) {
	items := DefaultOWASP2025Templates()
	if len(items) != 17 {
		t.Fatalf("expected 17 owasp-2025 checklist templates, got %d", len(items))
	}
	seenCodes := map[string]bool{}
	seenCats := map[string]bool{}
	for _, it := range items {
		if seenCodes[it.ItemCode] {
			t.Fatalf("duplicate item code %q", it.ItemCode)
		}
		seenCodes[it.ItemCode] = true
		seenCats[it.OWASPCategory] = true
		if strings.TrimSpace(it.Title) == "" || strings.TrimSpace(it.QuestionPlain) == "" || strings.TrimSpace(it.HowToVerify) == "" || strings.TrimSpace(it.RemediationHint) == "" {
			t.Fatalf("template %s has blank text fields", it.ItemCode)
		}
	}
	for _, cat := range owaspCategories {
		if !seenCats[cat.Code] {
			t.Fatalf("missing OWASP category %s in seeded templates", cat.Code)
		}
	}
}

func TestRoutesEnforceRBACAndValidation(t *testing.T) {
	app := fiber.New(fiber.Config{
		ErrorHandler: func(c *fiber.Ctx, err error) error {
			if ae, ok := apperror.As(err); ok {
				return c.Status(ae.Status).JSON(fiber.Map{"code": ae.Code})
			}
			return c.Status(http.StatusInternalServerError).JSON(fiber.Map{"code": "INTERNAL"})
		},
	})
	handler := NewHandler(NewService(nil, nil), sharedvalidation.New())
	auth := func(c *fiber.Ctx) error {
		httpprincipal.Set(c, httpprincipal.Principal{User: user.User{ID: uuid.New()}})
		return c.Next()
	}
	denyManage := func(code string) fiber.Handler {
		return func(c *fiber.Ctx) error {
			if code == "assessments.manage" {
				return apperror.New(http.StatusForbidden, apperror.CodeForbidden, "forbidden", nil)
			}
			return c.Next()
		}
	}
	RegisterRoutes(app.Group("/api/v1"), handler, auth, denyManage)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/assets/"+uuid.New().String()+"/assessments", strings.NewReader(`{"mode":"grey_box"}`))
	req.Header.Set("Content-Type", "application/json")
	resp, err := app.Test(req)
	if err != nil {
		t.Fatalf("app.Test failed: %v", err)
	}
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 when missing assessments.manage, got %d", resp.StatusCode)
	}

	bad := httptest.NewRequest(http.MethodGet, "/api/v1/assessments/not-a-uuid", nil)
	badResp, err := app.Test(bad)
	if err != nil {
		t.Fatalf("app.Test failed: %v", err)
	}
	if badResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid uuid, got %d", badResp.StatusCode)
	}
}
