package verification

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	httpprincipal "github.com/bmafazi/kedavra/apps/api/internal/http/principal"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/auditlog"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/user"
	"github.com/bmafazi/kedavra/apps/api/internal/platform/safefetch"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/apperror"
	sharedvalidation "github.com/bmafazi/kedavra/apps/api/internal/shared/validation"
	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

type fakeStore struct {
	assets  map[uuid.UUID]AssetSnapshot
	records map[uuid.UUID]AssetVerification
}

func newFakeStore() *fakeStore {
	return &fakeStore{
		assets:  make(map[uuid.UUID]AssetSnapshot),
		records: make(map[uuid.UUID]AssetVerification),
	}
}

func (f *fakeStore) WithinTx(_ context.Context, fn func(txStore store, tx *gorm.DB) error) error {
	assetSnap := make(map[uuid.UUID]AssetSnapshot, len(f.assets))
	for k, v := range f.assets {
		assetSnap[k] = v
	}
	recSnap := make(map[uuid.UUID]AssetVerification, len(f.records))
	for k, v := range f.records {
		recSnap[k] = v
	}
	if err := fn(f, nil); err != nil {
		f.assets = assetSnap
		f.records = recSnap
		return err
	}
	return nil
}

func (f *fakeStore) GetAssetByID(_ context.Context, assetID uuid.UUID) (AssetSnapshot, error) {
	a, ok := f.assets[assetID]
	if !ok {
		return AssetSnapshot{}, ErrAssetNotFound
	}
	return a, nil
}

func (f *fakeStore) UpdateAssetStatus(_ context.Context, assetID uuid.UUID, status string, verifiedAt *time.Time, _ time.Time) error {
	a, ok := f.assets[assetID]
	if !ok {
		return ErrAssetNotFound
	}
	a.VerificationStatus = status
	a.VerifiedAt = verifiedAt
	f.assets[assetID] = a
	return nil
}

func (f *fakeStore) ListByAssetID(_ context.Context, assetID uuid.UUID) ([]AssetVerification, error) {
	var out []AssetVerification
	for _, r := range f.records {
		if r.AssetID == assetID {
			out = append(out, r)
		}
	}
	return out, nil
}

func (f *fakeStore) GetByID(_ context.Context, assetID, verificationID uuid.UUID) (AssetVerification, error) {
	r, ok := f.records[verificationID]
	if !ok || r.AssetID != assetID {
		return AssetVerification{}, ErrVerificationNotFound
	}
	return r, nil
}

func (f *fakeStore) ExpirePendingForAsset(_ context.Context, assetID uuid.UUID) error {
	for id, r := range f.records {
		if r.AssetID == assetID && r.Status == StatusPending {
			r.Status = StatusExpired
			msg := "Digantikan oleh challenge verifikasi baru."
			r.LastError = &msg
			f.records[id] = r
		}
	}
	return nil
}

func (f *fakeStore) Create(_ context.Context, item AssetVerification) (AssetVerification, error) {
	f.records[item.ID] = item
	return item, nil
}

func (f *fakeStore) Update(_ context.Context, item AssetVerification) (AssetVerification, error) {
	existing, ok := f.records[item.ID]
	if !ok || existing.AssetID != item.AssetID {
		return AssetVerification{}, ErrVerificationNotFound
	}
	f.records[item.ID] = item
	return item, nil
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

type fakeTXTResolver struct {
	records map[string][]string
	err     error
}

func (r *fakeTXTResolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	if r.err != nil {
		return nil, r.err
	}
	vals, ok := r.records[name]
	if !ok {
		return nil, errors.New("not found")
	}
	return vals, nil
}

func TestExtractVerificationMetaContents(t *testing.T) {
	html := `<!doctype html><html><head>
		<!-- <meta name="kedavra-verification" content="kedavra-verify-commented"> -->
		<script>const x = '<meta name="kedavra-verification" content="kedavra-verify-script">';</script>
		<meta content='kedavra-verify-abc123' NAME="KEDAVRA-VERIFICATION" />
		<meta name="description" content="ignore-me">
	</head><body><meta name="kedavra-verification" content="kedavra-verify-body"></body></html>`
	got := extractVerificationMetaContents(html, MetaTagName)
	if len(got) != 1 || got[0] != "kedavra-verify-abc123" {
		t.Fatalf("extractVerificationMetaContents() = %#v, want [kedavra-verify-abc123]", got)
	}
}

func TestVerifierUsesSafefetchForHTTPMethods(t *testing.T) {
	rawToken, tokenHash, err := GenerateChallengeToken()
	if err != nil {
		t.Fatalf("GenerateChallengeToken: %v", err)
	}
	if rawToken == tokenHash || len(tokenHash) != 64 {
		t.Fatalf("invalid token/hash pair")
	}

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case WellKnownPath:
			_, _ = w.Write([]byte("\uFEFF" + rawToken + "\r\n"))
		case "/app":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><head><meta name="kedavra-verification" content="` + rawToken + `"></head></html>`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	parsed, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse test server URL: %v", err)
	}

	// Default safefetch client (no lab exception) MUST block loopback target.
	strictClient, err := safefetch.NewClient(safefetch.Config{
		Timeout:      3 * time.Second,
		MaxBodyBytes: 64 * 1024,
		MaxRedirects: 2,
	})
	if err != nil {
		t.Fatalf("strict safefetch client: %v", err)
	}
	strictVerifier := NewVerifier(strictClient, &fakeTXTResolver{})
	asset := AssetSnapshot{ID: uuid.New(), BaseURL: srv.URL + "/app", Hostname: parsed.Hostname(), Environment: "lab"}
	ok, msg := strictVerifier.Check(context.Background(), asset, MethodHTTPWellKnown, tokenHash)
	if ok || !strings.Contains(msg, "tidak diizinkan") {
		t.Fatalf("expected strict safefetch to block ephemeral port, got ok=%v msg=%q", ok, msg)
	}
	loopbackPort80 := AssetSnapshot{ID: uuid.New(), BaseURL: "http://127.0.0.1/app", Hostname: "127.0.0.1", Environment: "production"}
	ok, msg = strictVerifier.Check(context.Background(), loopbackPort80, MethodHTTPWellKnown, tokenHash)
	if ok || !strings.Contains(msg, "anti-SSRF") {
		t.Fatalf("expected strict safefetch to block loopback IP on port 80, got ok=%v msg=%q", ok, msg)
	}

	// Explicit lab allowlist client succeeds on both http_well_known (origin root) and meta_tag (base_url).
	labClient, err := safefetch.NewClient(safefetch.Config{
		Timeout:         3 * time.Second,
		MaxBodyBytes:    64 * 1024,
		MaxRedirects:    2,
		AllowLabTargets: true,
		LabAllowedHosts: []string{parsed.Host},
		Environment:     "test",
	})
	if err != nil {
		t.Fatalf("lab safefetch client: %v", err)
	}
	labVerifier := NewVerifier(labClient, &fakeTXTResolver{})

	if ok, msg := labVerifier.Check(context.Background(), asset, MethodHTTPWellKnown, tokenHash); !ok {
		t.Fatalf("http_well_known failed: %s", msg)
	}
	if ok, msg := labVerifier.Check(context.Background(), asset, MethodMetaTag, tokenHash); !ok {
		t.Fatalf("meta_tag failed: %s", msg)
	}
	if ok, msg := labVerifier.Check(context.Background(), asset, MethodHTTPWellKnown, HashToken("kedavra-verify-wrong")); ok || msg == "" {
		t.Fatalf("expected mismatch to fail cleanly, got ok=%v msg=%q", ok, msg)
	}
}

func TestServiceLifecycleDNSTXTExpiryTOCTOUAndRollback(t *testing.T) {
	store := newFakeStore()
	audit := &fakeAudit{}
	resolver := &fakeTXTResolver{records: make(map[string][]string)}
	svc := NewService(store, audit, NewVerifier(nil, resolver))
	actorID := uuid.New()
	assetID := uuid.New()
	store.assets[assetID] = AssetSnapshot{
		ID:                 assetID,
		BaseURL:            "https://portal.kampus.ac.id",
		Hostname:           "portal.kampus.ac.id",
		Environment:        "production",
		VerificationStatus: "unverified",
	}

	// Create challenge stores only token_hash (not raw token) and logs asset.verification_requested
	challenge, err := svc.CreateChallenge(context.Background(), assetID.String(), CreateRequest{Method: MethodDNSTXT}, actorID, "127.0.0.1")
	if err != nil {
		t.Fatalf("CreateChallenge error = %v", err)
	}
	storedRec := store.records[challenge.ID]
	if storedRec.TokenHash == challenge.Token || storedRec.TokenHash != HashToken(challenge.Token) {
		t.Fatalf("expected only SHA-256 hash persisted, got %q", storedRec.TokenHash)
	}
	if store.assets[assetID].VerificationStatus != StatusPending {
		t.Fatalf("expected asset status pending, got %q", store.assets[assetID].VerificationStatus)
	}
	if len(audit.entries) != 1 || audit.entries[0].Action != "asset.verification_requested" {
		t.Fatalf("unexpected audit entries: %+v", audit.entries)
	}

	// Check before DNS record exists -> failed + asset.verification_failed
	failedRes, err := svc.Check(context.Background(), assetID.String(), challenge.ID.String(), actorID, "127.0.0.1")
	if err != nil || failedRes.Status != StatusFailed || failedRes.LastError == nil {
		t.Fatalf("expected failed result, got %+v err=%v", failedRes, err)
	}
	if audit.entries[1].Action != "asset.verification_failed" {
		t.Fatalf("expected asset.verification_failed, got %q", audit.entries[1].Action)
	}

	// Add matching TXT record -> verified + asset.verified
	resolver.records[DNSTXTPrefix+"portal.kampus.ac.id"] = []string{challenge.Token}
	okRes, err := svc.Check(context.Background(), assetID.String(), challenge.ID.String(), actorID, "127.0.0.1")
	if err != nil || okRes.Status != StatusVerified || okRes.VerifiedAt == nil {
		t.Fatalf("expected verified result, got %+v err=%v", okRes, err)
	}
	if store.assets[assetID].VerificationStatus != StatusVerified || audit.entries[2].Action != "asset.verified" {
		t.Fatalf("expected asset verified & audited, asset=%+v entries=%+v", store.assets[assetID], audit.entries)
	}

	// Expired challenge marks expired + logs asset.verification_failed
	otherAssetID := uuid.New()
	store.assets[otherAssetID] = AssetSnapshot{
		ID:                 otherAssetID,
		BaseURL:            "https://lama.kampus.ac.id",
		Hostname:           "lama.kampus.ac.id",
		Environment:        "staging",
		VerificationStatus: "unverified",
	}
	expChallenge, err := svc.CreateChallenge(context.Background(), otherAssetID.String(), CreateRequest{Method: MethodDNSTXT}, actorID, "127.0.0.1")
	if err != nil {
		t.Fatalf("CreateChallenge expired case: %v", err)
	}
	rec := store.records[expChallenge.ID]
	rec.ExpiresAt = time.Now().UTC().Add(-time.Minute)
	store.records[expChallenge.ID] = rec
	expRes, err := svc.Check(context.Background(), otherAssetID.String(), expChallenge.ID.String(), actorID, "127.0.0.1")
	if err != nil || expRes.Status != StatusExpired {
		t.Fatalf("expected expired status, got %+v err=%v", expRes, err)
	}

	// TOCTOU guard: target changed while verification in flight -> fails instead of verifying new URL
	toctouAssetID := uuid.New()
	store.assets[toctouAssetID] = AssetSnapshot{
		ID:                 toctouAssetID,
		BaseURL:            "https://awal.kampus.ac.id",
		Hostname:           "awal.kampus.ac.id",
		Environment:        "production",
		VerificationStatus: "unverified",
	}
	toctouChallenge, err := svc.CreateChallenge(context.Background(), toctouAssetID.String(), CreateRequest{Method: MethodDNSTXT}, actorID, "127.0.0.1")
	if err != nil {
		t.Fatalf("CreateChallenge TOCTOU: %v", err)
	}
	mutatingChecker := checkerFunc(func(_ context.Context, _ AssetSnapshot, _, _ string) (bool, string) {
		a := store.assets[toctouAssetID]
		a.BaseURL = "https://berubah.kampus.ac.id"
		a.Hostname = "berubah.kampus.ac.id"
		store.assets[toctouAssetID] = a
		return true, ""
	})
	toctouSvc := NewService(store, audit, mutatingChecker)
	toctouRes, err := toctouSvc.Check(context.Background(), toctouAssetID.String(), toctouChallenge.ID.String(), actorID, "127.0.0.1")
	if err != nil || toctouRes.Status != StatusFailed {
		t.Fatalf("expected TOCTOU failure, got %+v err=%v", toctouRes, err)
	}
	if store.assets[toctouAssetID].VerificationStatus == StatusVerified {
		t.Fatal("changed target must not be marked verified")
	}

	// Audit failure rolls back challenge creation
	audit.err = errors.New("audit down")
	prevLen := len(store.records)
	if _, err := svc.CreateChallenge(context.Background(), otherAssetID.String(), CreateRequest{Method: MethodMetaTag}, actorID, "127.0.0.1"); err == nil {
		t.Fatal("expected error on audit failure")
	}
	if len(store.records) != prevLen {
		t.Fatal("expected challenge insert rolled back when audit fails")
	}
}

type checkerFunc func(ctx context.Context, asset AssetSnapshot, method, expectedHash string) (bool, string)

func (f checkerFunc) Check(ctx context.Context, asset AssetSnapshot, method, expectedHash string) (bool, string) {
	return f(ctx, asset, method, expectedHash)
}

func TestHandlerRBACAndNoTokenLeakOnList(t *testing.T) {
	store := newFakeStore()
	audit := &fakeAudit{}
	actorID := uuid.New()
	assetID := uuid.New()
	store.assets[assetID] = AssetSnapshot{
		ID:                 assetID,
		BaseURL:            "https://jurnal.kampus.ac.id",
		Hostname:           "jurnal.kampus.ac.id",
		Environment:        "production",
		VerificationStatus: "unverified",
	}
	handler := NewHandler(NewService(store, audit, NewVerifier(nil, &fakeTXTResolver{})), sharedvalidation.New())
	canVerify := false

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
		func(perm string) fiber.Handler {
			return func(c *fiber.Ctx) error {
				if perm == "assets.verify" && !canVerify {
					return c.Status(http.StatusForbidden).JSON(fiber.Map{"success": false})
				}
				return c.Next()
			}
		},
	)

	// Missing assets.verify -> 403
	body, _ := json.Marshal(CreateRequest{Method: MethodHTTPWellKnown})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/assets/"+assetID.String()+"/verifications", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := app.Test(req)
	if err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 without assets.verify, got %v / %v", resp, err)
	}

	// Grant assets.verify -> 201 with one-time token & instructions
	canVerify = true
	req = httptest.NewRequest(http.MethodPost, "/api/v1/assets/"+assetID.String()+"/verifications", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err = app.Test(req)
	if err != nil || resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201, got %v / %v", resp, err)
	}
	var created struct {
		Data ChallengeResponse `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&created); err != nil {
		t.Fatalf("decode challenge: %v", err)
	}
	if !strings.HasPrefix(created.Data.Token, tokenPrefix) || created.Data.Instructions.FileURL != "https://jurnal.kampus.ac.id/.well-known/kedavra-verify.txt" {
		t.Fatalf("unexpected challenge payload: %+v", created.Data)
	}

	// GET list must never include raw token or token_hash
	listResp, err := app.Test(httptest.NewRequest(http.MethodGet, "/api/v1/assets/"+assetID.String()+"/verifications", nil))
	if err != nil || listResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 list, got %v / %v", listResp, err)
	}
	buf := new(bytes.Buffer)
	_, _ = buf.ReadFrom(listResp.Body)
	if strings.Contains(buf.String(), created.Data.Token) || strings.Contains(buf.String(), "token_hash") {
		t.Fatalf("GET list leaked token or token_hash: %s", buf.String())
	}

	// Cross-asset check IDOR returns 404
	otherAssetID := uuid.New()
	store.assets[otherAssetID] = AssetSnapshot{ID: otherAssetID, BaseURL: "https://other.kampus.ac.id", Hostname: "other.kampus.ac.id", Environment: "production"}
	idorResp, err := app.Test(httptest.NewRequest(http.MethodPost, "/api/v1/assets/"+otherAssetID.String()+"/verifications/"+created.Data.ID.String()+"/check", nil))
	if err != nil || idorResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 on cross-asset verification check, got %v / %v", idorResp, err)
	}
}
