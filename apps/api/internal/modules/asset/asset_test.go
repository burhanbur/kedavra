package asset

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"gorm.io/gorm"

	httpprincipal "github.com/bmafazi/kedavra/apps/api/internal/http/principal"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/auditlog"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/user"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/apperror"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/pagination"
	sharedvalidation "github.com/bmafazi/kedavra/apps/api/internal/shared/validation"
	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
)

type fakeStore struct {
	items        map[uuid.UUID]Asset
	expiredCalls []uuid.UUID
	lastErr      error
}

func (f *fakeStore) WithinTx(_ context.Context, fn func(txStore store, tx *gorm.DB) error) error {
	snapshot := make(map[uuid.UUID]Asset, len(f.items))
	for k, v := range f.items {
		snapshot[k] = v
	}
	expSnap := append([]uuid.UUID(nil), f.expiredCalls...)
	if err := fn(f, nil); err != nil {
		f.items = snapshot
		f.expiredCalls = expSnap
		return err
	}
	return nil
}

func (f *fakeStore) GetByIDForUpdate(ctx context.Context, id uuid.UUID) (Asset, error) {
	return f.GetByID(ctx, id)
}

func (f *fakeStore) DeactivateGreyBoxProfiles(_ context.Context, _ uuid.UUID) error {
	return nil
}

func (f *fakeStore) ExpireActiveVerifications(_ context.Context, assetID uuid.UUID) error {
	f.expiredCalls = append(f.expiredCalls, assetID)
	return nil
}

func newFakeStore() *fakeStore {
	return &fakeStore{items: make(map[uuid.UUID]Asset)}
}

func (f *fakeStore) Create(_ context.Context, item Asset) (Asset, error) {
	if f.lastErr != nil {
		return Asset{}, f.lastErr
	}
	for _, existing := range f.items {
		if existing.Hostname == item.Hostname && existing.Environment == item.Environment {
			return Asset{}, ErrConflict
		}
	}
	f.items[item.ID] = item
	return item, nil
}

func (f *fakeStore) GetByID(_ context.Context, id uuid.UUID) (Asset, error) {
	item, ok := f.items[id]
	if !ok {
		return Asset{}, ErrNotFound
	}
	return item, nil
}

func (f *fakeStore) List(_ context.Context, _ pagination.Params, _ ListFilter) ([]Asset, int64, error) {
	out := make([]Asset, 0, len(f.items))
	for _, item := range f.items {
		out = append(out, item)
	}
	return out, int64(len(out)), nil
}

func (f *fakeStore) Update(_ context.Context, item Asset) (Asset, error) {
	if _, ok := f.items[item.ID]; !ok {
		return Asset{}, ErrNotFound
	}
	f.items[item.ID] = item
	return item, nil
}

func (f *fakeStore) Delete(_ context.Context, id uuid.UUID) error {
	if _, ok := f.items[id]; !ok {
		return ErrNotFound
	}
	delete(f.items, id)
	return nil
}

type fakeAudit struct {
	entries []auditlog.Entry
	err     error
}

func (a *fakeAudit) RecordInTx(_ context.Context, _ *gorm.DB, entry auditlog.Entry) error {
	if a.err != nil {
		return a.err
	}
	a.entries = append(a.entries, entry)
	return nil
}

func TestNormalizeBaseURL(t *testing.T) {
	tests := []struct {
		name     string
		raw      string
		wantURL  string
		wantHost string
		wantErr  bool
	}{
		{name: "https clean", raw: "https://Portal.Example.AC.ID/", wantURL: "https://portal.example.ac.id", wantHost: "portal.example.ac.id"},
		{name: "default port stripped", raw: "https://example.ac.id:443/app/", wantURL: "https://example.ac.id/app", wantHost: "example.ac.id"},
		{name: "custom port kept", raw: "http://lab.local:8090/v1", wantURL: "http://lab.local:8090/v1", wantHost: "lab.local"},
		{name: "escaped slash preserved", raw: "https://example.ac.id/a%2Fb", wantURL: "https://example.ac.id/a%2Fb", wantHost: "example.ac.id"},
		{name: "escaped slash trailing slash trimmed only", raw: "https://example.ac.id/a%2Fb/", wantURL: "https://example.ac.id/a%2Fb", wantHost: "example.ac.id"},
		{name: "trailing escaped slash kept", raw: "https://example.ac.id/app%2F", wantURL: "https://example.ac.id/app%2F", wantHost: "example.ac.id"},
		{name: "escaped space preserved", raw: "https://example.ac.id/app%20v1/", wantURL: "https://example.ac.id/app%20v1", wantHost: "example.ac.id"},
		{name: "reject userinfo", raw: "https://user:pass@example.ac.id", wantErr: true},
		{name: "reject query", raw: "https://example.ac.id?a=1", wantErr: true},
		{name: "reject fragment", raw: "https://example.ac.id#top", wantErr: true},
		{name: "reject ftp", raw: "ftp://example.ac.id", wantErr: true},
		{name: "reject decimal ip", raw: "http://2130706433", wantErr: true},
		{name: "reject octal ip", raw: "http://0177.0.0.1", wantErr: true},
		{name: "reject whitespace", raw: "https://example.ac.id/ bad", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			u, h, err := NormalizeBaseURL(tc.raw)
			if (err != nil) != tc.wantErr {
				t.Fatalf("NormalizeBaseURL(%q) err=%v wantErr=%v", tc.raw, err, tc.wantErr)
			}
			if !tc.wantErr && (u != tc.wantURL || h != tc.wantHost) {
				t.Fatalf("got (%q, %q), want (%q, %q)", u, h, tc.wantURL, tc.wantHost)
			}
		})
	}
}

func TestNormalizeTags(t *testing.T) {
	tags, err := NormalizeTags([]string{"  Laravel ", "laravel", "Kampus", ""})
	if err != nil {
		t.Fatalf("NormalizeTags error = %v", err)
	}
	if len(tags) != 2 || tags[0] != "laravel" || tags[1] != "kampus" {
		t.Fatalf("unexpected tags: %#v", tags)
	}
}

func TestServiceUpdateResetsVerificationOnTargetChange(t *testing.T) {
	store := newFakeStore()
	audit := &fakeAudit{}
	svc := NewService(store, audit)
	actorID := uuid.New()

	created, err := svc.Create(context.Background(), CreateRequest{
		Name:        "Portal Akademik",
		BaseURL:     "https://Portal.Kampus.ac.id/",
		Environment: "production",
		AppStack:    "laravel",
		ProxyType:   "haproxy",
		Criticality: "high",
		Tags:        []string{"Akademik", "akademik"},
	}, actorID, "127.0.0.1")
	if err != nil {
		t.Fatalf("Create error = %v", err)
	}
	if created.Hostname != "portal.kampus.ac.id" || created.VerificationStatus != VerificationUnverified {
		t.Fatalf("unexpected created asset: %+v", created)
	}

	// Simulate prior ownership verification
	stored := store.items[created.ID]
	now := time.Now().UTC()
	stored.VerificationStatus = "verified"
	stored.VerifiedAt = &now
	store.items[created.ID] = stored

	// Updating only name preserves verified status
	newName := "Portal Akademik Utama"
	updated, err := svc.Update(context.Background(), created.ID.String(), UpdateRequest{Name: &newName}, actorID, "127.0.0.1")
	if err != nil {
		t.Fatalf("Update name error = %v", err)
	}
	if updated.VerificationStatus != "verified" || updated.VerifiedAt == nil {
		t.Fatalf("expected verification preserved when changing name, got %+v", updated)
	}

	// Changing base_url resets verification
	newURL := "https://baru.kampus.ac.id"
	updated, err = svc.Update(context.Background(), created.ID.String(), UpdateRequest{BaseURL: &newURL}, actorID, "127.0.0.1")
	if err != nil {
		t.Fatalf("Update url error = %v", err)
	}
	if updated.VerificationStatus != VerificationUnverified || updated.VerifiedAt != nil {
		t.Fatalf("expected verification reset when changing URL, got %+v", updated)
	}

	// Verify audit logs recorded create + 2 updates
	if len(audit.entries) != 3 {
		t.Fatalf("expected 3 audit entries, got %d", len(audit.entries))
	}
	if audit.entries[0].Action != "asset.created" || audit.entries[2].Action != "asset.updated" {
		t.Fatalf("unexpected audit actions: %+v", audit.entries)
	}
	if err := svc.Delete(context.Background(), created.ID.String(), actorID, "127.0.0.1"); err != nil {
		t.Fatalf("Delete error = %v", err)
	}
	if len(audit.entries) != 4 || audit.entries[3].Action != "asset.deleted" {
		t.Fatalf("expected asset.deleted audit log, got %+v", audit.entries)
	}
}

func TestServiceUpdateResetsVerificationOnEscapedPathChange(t *testing.T) {
	store := newFakeStore()
	audit := &fakeAudit{}
	svc := NewService(store, audit)
	actorID := uuid.New()

	created, err := svc.Create(context.Background(), CreateRequest{
		Name:        "Portal Kampus",
		BaseURL:     "https://portal.kampus.ac.id/a/b",
		Environment: "production",
		AppStack:    "laravel",
		ProxyType:   "nginx",
		Criticality: "high",
	}, actorID, "127.0.0.1")
	if err != nil {
		t.Fatalf("Create error = %v", err)
	}

	stored := store.items[created.ID]
	now := time.Now().UTC()
	stored.VerificationStatus = "verified"
	stored.VerifiedAt = &now
	store.items[created.ID] = stored

	escapedURL := "https://portal.kampus.ac.id/a%2Fb"
	updated, err := svc.Update(context.Background(), created.ID.String(), UpdateRequest{BaseURL: &escapedURL}, actorID, "127.0.0.1")
	if err != nil {
		t.Fatalf("Update escaped path error = %v", err)
	}
	if updated.BaseURL != escapedURL {
		t.Fatalf("BaseURL = %q, want %q", updated.BaseURL, escapedURL)
	}
	if updated.VerificationStatus != VerificationUnverified || updated.VerifiedAt != nil {
		t.Fatalf("expected verification reset on /a/b -> /a%%2Fb, got status=%q verified_at=%v", updated.VerificationStatus, updated.VerifiedAt)
	}
	if len(store.expiredCalls) != 1 || store.expiredCalls[0] != created.ID {
		t.Fatalf("expected active verification challenges expired on target change, got %v", store.expiredCalls)
	}
}

func TestServiceAuditFailureRollsBackMutations(t *testing.T) {
	store := newFakeStore()
	audit := &fakeAudit{}
	svc := NewService(store, audit)
	actorID := uuid.New()
	simErr := errors.New("audit write failed")

	// Create rollback
	audit.err = simErr
	if _, err := svc.Create(context.Background(), CreateRequest{
		Name:        "Rollback Target",
		BaseURL:     "https://rollback.kampus.ac.id",
		Environment: "staging",
		AppStack:    "laravel",
		ProxyType:   "nginx",
		Criticality: "medium",
	}, actorID, "127.0.0.1"); !errors.Is(err, simErr) {
		t.Fatalf("Create error = %v, want %v", err, simErr)
	}
	if len(store.items) != 0 {
		t.Fatalf("expected no persisted asset after audit failure on Create, got %d", len(store.items))
	}

	// Seed committed asset
	audit.err = nil
	created, err := svc.Create(context.Background(), CreateRequest{
		Name:        "Original",
		BaseURL:     "https://orig.kampus.ac.id",
		Environment: "production",
		AppStack:    "go_fiber",
		ProxyType:   "haproxy",
		Criticality: "high",
	}, actorID, "127.0.0.1")
	if err != nil {
		t.Fatalf("seed Create error = %v", err)
	}

	// Update rollback
	audit.err = simErr
	newName := "Changed"
	if _, err := svc.Update(context.Background(), created.ID.String(), UpdateRequest{Name: &newName}, actorID, "127.0.0.1"); !errors.Is(err, simErr) {
		t.Fatalf("Update error = %v, want %v", err, simErr)
	}
	if got := store.items[created.ID].Name; got != "Original" {
		t.Fatalf("asset name mutated despite audit failure: got %q, want %q", got, "Original")
	}

	// Delete rollback
	if err := svc.Delete(context.Background(), created.ID.String(), actorID, "127.0.0.1"); !errors.Is(err, simErr) {
		t.Fatalf("Delete error = %v, want %v", err, simErr)
	}
	if _, exists := store.items[created.ID]; !exists {
		t.Fatalf("asset deleted despite audit failure")
	}
}

func TestHandlerCRUDAndRBAC(t *testing.T) {
	store := newFakeStore()
	audit := &fakeAudit{}
	handler := NewHandler(NewService(store, audit), sharedvalidation.New())
	actorID := uuid.New()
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
		func(c *fiber.Ctx) error {
			httpprincipal.Set(c, httpprincipal.Principal{User: user.User{ID: actorID}})
			return c.Next()
		},
		func(_ string) fiber.Handler {
			return func(c *fiber.Ctx) error {
				if !allow {
					return c.Status(http.StatusForbidden).JSON(fiber.Map{"success": false})
				}
				return c.Next()
			}
		},
	)

	// Invalid enum filter returns 400
	resp, err := app.Test(httptest.NewRequest(http.MethodGet, "/api/v1/assets?environment=bogus", nil))
	if err != nil || resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid environment filter, got %v / %v", resp, err)
	}

	// Create valid asset -> 201
	body, _ := json.Marshal(CreateRequest{
		Name:        "OJS Jurnal",
		BaseURL:     "https://jurnal.kampus.ac.id",
		Environment: "production",
		AppStack:    "ojs",
		ProxyType:   "nginx",
		Criticality: "critical",
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/assets", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err = app.Test(req)
	if err != nil || resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201, got %v / %v", resp, err)
	}
	var createdEnv struct {
		Data Response `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&createdEnv); err != nil {
		t.Fatalf("decode create response: %v", err)
	}

	// Duplicate hostname+env -> 409
	req2 := httptest.NewRequest(http.MethodPost, "/api/v1/assets", bytes.NewReader(body))
	req2.Header.Set("Content-Type", "application/json")
	resp, err = app.Test(req2)
	if err != nil || resp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 conflict, got %v / %v", resp, err)
	}

	assetPath := "/api/v1/assets/" + createdEnv.Data.ID.String()

	patchJSON := func(payload string) Response {
		t.Helper()
		preq := httptest.NewRequest(http.MethodPatch, assetPath, strings.NewReader(payload))
		preq.Header.Set("Content-Type", "application/json")
		presp, perr := app.Test(preq)
		if perr != nil || presp.StatusCode != http.StatusOK {
			t.Fatalf("PATCH %s status=%v err=%v", payload, presp, perr)
		}
		var out struct {
			Data Response `json:"data"`
		}
		if derr := json.NewDecoder(presp.Body).Decode(&out); derr != nil {
			t.Fatalf("decode PATCH response: %v", derr)
		}
		return out.Data
	}

	// Set note
	if got := patchJSON(`{"notes":"Catatan awal"}`); got.Notes == nil || *got.Notes != "Catatan awal" {
		t.Fatalf("expected note set, got %v", got.Notes)
	}
	// Omit notes -> keep existing
	if got := patchJSON(`{"name":"OJS Jurnal Updated"}`); got.Notes == nil || *got.Notes != "Catatan awal" {
		t.Fatalf("expected omitted notes preserved, got %v", got.Notes)
	}
	// Explicit null -> clear notes
	if got := patchJSON(`{"notes":null}`); got.Notes != nil {
		t.Fatalf("expected null notes to clear note, got %q", *got.Notes)
	}
	// Restore then clear via whitespace
	_ = patchJSON(`{"notes":"Catatan lagi"}`)
	if got := patchJSON(`{"notes":"   "}`); got.Notes != nil {
		t.Fatalf("expected blank notes to clear note, got %q", *got.Notes)
	}
	// Over max length -> 422
	tooLong := `{"notes":"` + strings.Repeat("a", 2001) + `"}`
	lreq := httptest.NewRequest(http.MethodPatch, assetPath, strings.NewReader(tooLong))
	lreq.Header.Set("Content-Type", "application/json")
	if lresp, lerr := app.Test(lreq); lerr != nil || lresp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 for oversized notes, got %v / %v", lresp, lerr)
	}

	// Permission denied -> 403
	allow = false
	resp, err = app.Test(httptest.NewRequest(http.MethodGet, "/api/v1/assets", nil))
	if err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403, got %v / %v", resp, err)
	}
}
