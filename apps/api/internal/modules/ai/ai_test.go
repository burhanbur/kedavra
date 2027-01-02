package ai

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bmafazi/kedavra/apps/api/internal/modules/user"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/apperror"
	sharedvalidation "github.com/bmafazi/kedavra/apps/api/internal/shared/validation"
	httpprincipal "github.com/bmafazi/kedavra/apps/api/internal/http/principal"
	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
)

func TestRoutesEnforceRBACPermissions(t *testing.T) {
	app := fiber.New(fiber.Config{
		ErrorHandler: func(c *fiber.Ctx, err error) error {
			if ae, ok := apperror.As(err); ok {
				return c.Status(ae.Status).JSON(fiber.Map{"code": ae.Code})
			}
			return c.Status(http.StatusInternalServerError).JSON(fiber.Map{"code": "INTERNAL"})
		},
	})
	handler := NewHandler(NewService(nil, nil, nil, nil, 0, nil), sharedvalidation.New())
	auth := func(c *fiber.Ctx) error {
		httpprincipal.Set(c, httpprincipal.Principal{User: user.User{ID: uuid.New()}})
		return c.Next()
	}
	denyAnalyze := func(code string) fiber.Handler {
		return func(c *fiber.Ctx) error {
			if code == "ai.analyze" {
				return apperror.New(http.StatusForbidden, apperror.CodeForbidden, "forbidden", nil)
			}
			return c.Next()
		}
	}
	RegisterRoutes(app.Group("/api/v1"), handler, auth, denyAnalyze)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/findings/"+uuid.New().String()+"/ai-analyses", strings.NewReader(`{"kind":"finding_explain"}`))
	req.Header.Set("Content-Type", "application/json")
	resp, err := app.Test(req)
	if err != nil {
		t.Fatalf("app.Test failed: %v", err)
	}
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for missing ai.analyze, got %d", resp.StatusCode)
	}

	bad := httptest.NewRequest(http.MethodGet, "/api/v1/ai-analyses/not-a-uuid", nil)
	badResp, err := app.Test(bad)
	if err != nil {
		t.Fatalf("app.Test failed: %v", err)
	}
	if badResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid UUID, got %d", badResp.StatusCode)
	}
}

func TestBuildCompletionUpdatesValidatesSchema(t *testing.T) {
	if _, err := buildCompletionUpdates(KindFindingExplain, testChatResult(`{"bad":true}`)); err == nil {
		t.Fatal("expected error for invalid finding_explain JSON")
	}
	if _, err := buildCompletionUpdates(KindJudolSecondOpinion, testChatResult(`{"verdict":"hacked","confidence":0.9,"summary_plain":"x","remediation_suggestion":""}`)); err == nil {
		t.Fatal("expected error for invalid judol verdict")
	}
}
