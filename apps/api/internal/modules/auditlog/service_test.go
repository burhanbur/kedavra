package auditlog

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"errors"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/apperror"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/pagination"
	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
)

type fakeStore struct {
	listCalled bool
	created    []AuditLog
	rows       []AuditLog
	total      int64
	filter     ListFilter
}

func (f *fakeStore) Create(_ context.Context, entry AuditLog) error {
	f.created = append(f.created, entry)
	return nil
}

func (f *fakeStore) List(_ context.Context, _ pagination.Params, filter ListFilter) ([]AuditLog, int64, error) {
	f.listCalled = true
	f.filter = filter
	return f.rows, f.total, nil
}

func TestServiceRecordRejectsSyntheticTokenSecretsOnEnumAndNumeric(t *testing.T) {
	store := &fakeStore{}
	svc := NewService(store)
	actorID := uuid.New()
	resID := uuid.New()

	err := svc.Record(context.Background(), Entry{
		ActorID:      &actorID,
		Action:       "asset.verified",
		ResourceType: "asset",
		ResourceID:   &resID,
		IPAddress:    "203.0.113.10",
		Metadata: map[string]any{
			// Valid typed/enum fields (must be stored)
			"method":       "dns_txt",
			"environment":  "staging",
			"health_score": 92,
			"is_approved":  true,

			// Single-token synthetic secrets on enum & numeric fields (must become [REDACTED])
			"status":         "SYNTHETIC_SINGLE_TOKEN_ENUM_SECRET",
			"app_stack":      "SYNTHETIC_SINGLE_TOKEN_STACK_SECRET",
			"findings_count": "SYNTHETIC_SINGLE_TOKEN_NUM_SECRET",
			"port":           "SYNTHETIC_SINGLE_TOKEN_PORT_SECRET",

			// Unknown keys & dynamic untrusted identifiers (must be dropped)
			"password":  "SYNTHETIC_PASSWORD_SECRET",
			"typed_map": map[string]string{"secret": "SYNTHETIC_TYPED_MAP_STORE_SECRET"},
			"hostname":  "SYNTHETIC_DYNAMIC_HOST_SECRET",
		},
	})
	if err != nil {
		t.Fatalf("Record() error = %v", err)
	}
	if len(store.created) != 1 {
		t.Fatalf("expected 1 created log, got %d", len(store.created))
	}
	saved := store.created[0]
	if saved.ID == uuid.Nil {
		t.Fatal("expected generated UUIDv7")
	}
	rawMeta := string(saved.Metadata)
	for _, forbidden := range []string{
		"SYNTHETIC_SINGLE_TOKEN_ENUM_SECRET",
		"SYNTHETIC_SINGLE_TOKEN_STACK_SECRET",
		"SYNTHETIC_SINGLE_TOKEN_NUM_SECRET",
		"SYNTHETIC_SINGLE_TOKEN_PORT_SECRET",
		"SYNTHETIC_PASSWORD_SECRET",
		"SYNTHETIC_TYPED_MAP_STORE_SECRET",
		"SYNTHETIC_DYNAMIC_HOST_SECRET",
	} {
		if strings.Contains(rawMeta, forbidden) {
			t.Fatalf("secret %q leaked in persisted metadata: %s", forbidden, rawMeta)
		}
	}
	var decoded map[string]any
	if err := json.Unmarshal(saved.Metadata, &decoded); err != nil {
		t.Fatalf("invalid metadata json: %v", err)
	}
	if decoded["method"] != "dns_txt" || decoded["environment"] != "staging" || decoded["health_score"] != float64(92) || decoded["is_approved"] != true {
		t.Fatalf("valid fields not preserved: %v", decoded)
	}
	for _, k := range []string{"status", "app_stack", "findings_count", "port"} {
		if decoded[k] != redactedPlaceholder {
			t.Fatalf("field %q expected [REDACTED], got %v", k, decoded[k])
		}
	}
	for _, dropped := range []string{"password", "typed_map", "hostname"} {
		if _, exists := decoded[dropped]; exists {
			t.Fatalf("key %q must be dropped, got %v", dropped, decoded[dropped])
		}
	}
}

func TestServiceRecordRejectsBlankActionOrResource(t *testing.T) {
	svc := NewService(&fakeStore{})
	if err := svc.Record(context.Background(), Entry{Action: " ", ResourceType: "asset"}); err == nil {
		t.Fatal("expected error for blank action")
	}
	if err := svc.Record(context.Background(), Entry{Action: "asset.created", ResourceType: ""}); err == nil {
		t.Fatal("expected error for blank resource_type")
	}
}

func TestHandlerListValidationAndRBAC(t *testing.T) {
	resID := uuid.New()
	store := &fakeStore{
		rows: []AuditLog{{
			ID:           uuid.New(),
			Action:       "asset.created",
			ResourceType: "asset",
			ResourceID:   &resID,
			Metadata:     json.RawMessage(`{"hostname":"example.ac.id"}`),
		}},
		total: 1,
	}
	handler := NewHandler(NewService(store))
	var checkedPerm string
	allow := true

	app := fiber.New(fiber.Config{ErrorHandler: func(c *fiber.Ctx, err error) error {
		var appErr *apperror.Error
		if errors.As(err, &appErr) {
			return c.Status(appErr.Status).JSON(fiber.Map{"success": false, "message": appErr.Message})
		}
		return c.Status(http.StatusInternalServerError).JSON(fiber.Map{"success": false})
	}})
	api := app.Group("/api/v1")
	RegisterRoutes(api, handler,
		func(c *fiber.Ctx) error { return c.Next() },
		func(code string) fiber.Handler {
			return func(c *fiber.Ctx) error {
				checkedPerm = code
				if !allow {
					return c.Status(http.StatusForbidden).JSON(fiber.Map{"success": false})
				}
				return c.Next()
			}
		},
	)

	// Invalid UUID query
	req := httptest.NewRequest(http.MethodGet, "/api/v1/audit-logs?resource_id=not-a-uuid", nil)
	resp, err := app.Test(req)
	if err != nil {
		t.Fatalf("app.Test invalid uuid: %v", err)
	}
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", resp.StatusCode)
	}
	if checkedPerm != "audit_logs.read" {
		t.Fatalf("expected permission audit_logs.read, got %q", checkedPerm)
	}

	// Forbidden when permission denied
	allow = false
	req = httptest.NewRequest(http.MethodGet, "/api/v1/audit-logs", nil)
	resp, err = app.Test(req)
	if err != nil {
		t.Fatalf("app.Test forbidden: %v", err)
	}
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", resp.StatusCode)
	}

	allow = true
	// Offset overflow must return 400 before calling store.List
	store.listCalled = false
	req = httptest.NewRequest(http.MethodGet, "/api/v1/audit-logs?page=9223372036854775807&per_page=100", nil)
	resp, err = app.Test(req)
	if err != nil {
		t.Fatalf("app.Test offset overflow: %v", err)
	}
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for offset overflow, got %d", resp.StatusCode)
	}
	if store.listCalled {
		t.Fatal("store.List must not be called on offset overflow")
	}

	// Normal pagination still works
	store.listCalled = false
	req = httptest.NewRequest(http.MethodGet, "/api/v1/audit-logs?page=2&per_page=10", nil)
	resp, err = app.Test(req)
	if err != nil {
		t.Fatalf("app.Test normal pagination: %v", err)
	}
	if resp.StatusCode != http.StatusOK || !store.listCalled {
		t.Fatalf("expected 200 and store.List called for normal pagination, got %d / %v", resp.StatusCode, store.listCalled)
	}

	// Allowed valid query
	allow = true
	req = httptest.NewRequest(http.MethodGet, "/api/v1/audit-logs?action=asset.created&resource_type=asset&resource_id="+resID.String(), nil)
	resp, err = app.Test(req)
	if err != nil {
		t.Fatalf("app.Test ok: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	if store.filter.Action != "asset.created" || store.filter.ResourceType != "asset" || store.filter.ResourceID == nil || *store.filter.ResourceID != resID {
		t.Fatalf("unexpected filter forwarded: %+v", store.filter)
	}
}
