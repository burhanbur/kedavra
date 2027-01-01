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

func (f *fakeStore) GetAssetForUpdate(ctx context.Context, assetID uuid.UUID) (AssetSnapshot, error) {
	return f.GetAssetByID(ctx, assetID)
}

func (f *fakeStore) UpdateAssetStatusIfTargetMatches(
	_ context.Context,
	assetID uuid.UUID,
	expectedBaseURL, expectedHostname, expectedEnv string,
	status string,
	verifiedAt *time.Time,
	_ time.Time,
) error {
	a, ok := f.assets[assetID]
	if !ok {
		return ErrAssetNotFound
	}
	if expectedBaseURL != "" || expectedHostname != "" || expectedEnv != "" {
		if a.BaseURL != expectedBaseURL || a.Hostname != expectedHostname || a.Environment != expectedEnv {
			if status == StatusVerified {
				return ErrTargetChanged
			}
			return nil
		}
	}
	if status != StatusVerified && a.VerificationStatus == StatusVerified {
		return nil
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

func (f *fakeStore) GetByIDForUpdate(ctx context.Context, assetID, verificationID uuid.UUID) (AssetVerification, error) {
	return f.GetByID(ctx, assetID, verificationID)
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

func (f *fakeStore) UpdateIfActive(_ context.Context, item AssetVerification) (AssetVerification, error) {
	existing, ok := f.records[item.ID]
	if !ok || existing.AssetID != item.AssetID {
		return AssetVerification{}, ErrVerificationNotFound
	}
	if existing.Status != StatusPending && existing.Status != StatusFailed {
		return AssetVerification{}, ErrVerificationStale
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

type stubFetcher struct {
	resp *safefetch.Response
	err  error
}

func (s stubFetcher) Get(_ context.Context, _ string) (*safefetch.Response, error) {
	return s.resp, s.err
}

func TestExtractVerificationMetaContents(t *testing.T) {
	t.Run("ignores non-meta and non-head contexts with unicode prefix", func(t *testing.T) {
		// Kelvin sign (K U+212A, 3 bytes) and Turkish İ (2 bytes) shift byte length when lowercased.
		doc := []byte(`<!doctype html><html><head>
			<title>KKK İİİ 🔐 検証 <meta name="kedavra-verification" content="kedavra-verify-title"></title>
			<!-- <meta name="kedavra-verification" content="kedavra-verify-commented"> -->
			<script>const x = '<meta name="kedavra-verification" content="kedavra-verify-script">';</script>
			<style>/* <meta name="kedavra-verification" content="kedavra-verify-style"> */</style>
			<noscript><meta name="kedavra-verification" content="kedavra-verify-noscript"></noscript>
			<template><meta name="kedavra-verification" content="kedavra-verify-template"></template>
			<link rel="icon" title='<meta name="kedavra-verification" content="kedavra-verify-attr">' href="/favicon.ico">
			<meta content='kedavra-verify-real-head' NAME="KEDAVRA-VERIFICATION" />
			<meta name="description" content="ignore-me">
		</head><body>
			<textarea><meta name="kedavra-verification" content="kedavra-verify-textarea"></textarea>
			<meta name="kedavra-verification" content="kedavra-verify-body">
		</body></html>`)
		got := extractVerificationMetaContents(doc, MetaTagName)
		if len(got) != 1 || got[0] != "kedavra-verify-real-head" {
			t.Fatalf("extractVerificationMetaContents() = %#v, want [kedavra-verify-real-head]", got)
		}
	})

	t.Run("accepts implicit head created by HTML5 parser", func(t *testing.T) {
		doc := []byte(`Kİ<meta name="kedavra-verification" content="kedavra-verify-implicit">`)
		// Text before meta pushes meta into body per HTML5 spec — must NOT match head.
		if got := extractVerificationMetaContents(doc, MetaTagName); len(got) != 0 {
			t.Fatalf("expected text-preceded meta outside head ignored, got %#v", got)
		}
		clean := []byte(`<meta name="kedavra-verification" content="kedavra-verify-implicit">`)
		got := extractVerificationMetaContents(clean, MetaTagName)
		if len(got) != 1 || got[0] != "kedavra-verify-implicit" {
			t.Fatalf("expected implicit head meta extracted, got %#v", got)
		}
		// Per HTML5, <textarea> inside <head> implicitly closes <head> and moves following <meta> into <body>.
		afterTextarea := []byte(`<html><head><textarea>x</textarea><meta name="kedavra-verification" content="kedavra-verify-after-ta"></head></html>`)
		if got := extractVerificationMetaContents(afterTextarea, MetaTagName); len(got) != 0 {
			t.Fatalf("expected meta after textarea excluded from head, got %#v", got)
		}
	})
}

func TestVerifierUsesSafefetchAndBindsOriginAndPath(t *testing.T) {
	rawToken, tokenHash, err := GenerateChallengeToken()
	if err != nil {
		t.Fatalf("GenerateChallengeToken: %v", err)
	}

	var originB *httptest.Server
	var originA *httptest.Server

	originB = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/bounce":
			http.Redirect(w, r, originA.URL+WellKnownPath, http.StatusFound)
		case WellKnownPath:
			_, _ = w.Write([]byte(rawToken))
		case "/meta":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><head><meta name="kedavra-verification" content="` + rawToken + `"></head></html>`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer originB.Close()

	originA = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case WellKnownPath:
			switch r.URL.Query().Get("case") {
			case "cross":
				http.Redirect(w, r, originB.URL+WellKnownPath, http.StatusFound)
			case "bounce":
				http.Redirect(w, r, originB.URL+"/bounce", http.StatusFound)
			case "path":
				http.Redirect(w, r, "/other-token.txt", http.StatusFound)
			case "query":
				http.Redirect(w, r, WellKnownPath+"?bypass=1", http.StatusFound)
			default:
				_, _ = w.Write([]byte("\uFEFF" + rawToken + "\r\n"))
			}
		case "/other-token.txt":
			_, _ = w.Write([]byte(rawToken))
		case "/app":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(`<html><head><title>Kİ</title><meta name="kedavra-verification" content="` + rawToken + `"></head></html>`))
		case "/meta-same-origin":
			http.Redirect(w, r, "/app", http.StatusFound)
		case "/meta-cross-origin":
			http.Redirect(w, r, originB.URL+"/meta", http.StatusFound)
		case "/wellknown-redirect-cross":
			http.Redirect(w, r, originB.URL+WellKnownPath, http.StatusFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer originA.Close()

	parsedA, _ := url.Parse(originA.URL)
	parsedB, _ := url.Parse(originB.URL)

	// Strict safefetch blocks ephemeral port and loopback port 80.
	strictClient, err := safefetch.NewClient(safefetch.Config{
		Timeout:      3 * time.Second,
		MaxBodyBytes: 64 * 1024,
		MaxRedirects: 5,
	})
	if err != nil {
		t.Fatalf("strict safefetch client: %v", err)
	}
	strictVerifier := NewVerifier(strictClient, &fakeTXTResolver{})
	assetA := AssetSnapshot{ID: uuid.New(), BaseURL: originA.URL + "/app", Hostname: parsedA.Hostname(), Environment: "lab"}
	if ok, msg := strictVerifier.Check(context.Background(), assetA, MethodHTTPWellKnown, tokenHash); ok || !strings.Contains(msg, "tidak diizinkan") {
		t.Fatalf("expected strict safefetch port block, got ok=%v msg=%q", ok, msg)
	}
	loopback80 := AssetSnapshot{ID: uuid.New(), BaseURL: "http://127.0.0.1/app", Hostname: "127.0.0.1", Environment: "production"}
	if ok, msg := strictVerifier.Check(context.Background(), loopback80, MethodHTTPWellKnown, tokenHash); ok || !strings.Contains(msg, "anti-SSRF") {
		t.Fatalf("expected strict safefetch SSRF block on port 80, got ok=%v msg=%q", ok, msg)
	}

	// Lab client allowing BOTH origins verifies our RedirectPolicy rejects cross-origin & path changes.
	labClient, err := safefetch.NewClient(safefetch.Config{
		Timeout:         3 * time.Second,
		MaxBodyBytes:    64 * 1024,
		MaxRedirects:    5,
		AllowLabTargets: true,
		LabAllowedHosts: []string{parsedA.Host, parsedB.Host},
		Environment:     "test",
	})
	if err != nil {
		t.Fatalf("lab safefetch client: %v", err)
	}
	labVerifier := NewVerifier(labClient, &fakeTXTResolver{})

	// Happy paths
	if ok, msg := labVerifier.Check(context.Background(), assetA, MethodHTTPWellKnown, tokenHash); !ok {
		t.Fatalf("http_well_known failed: %s", msg)
	}
	if ok, msg := labVerifier.Check(context.Background(), assetA, MethodMetaTag, tokenHash); !ok {
		t.Fatalf("meta_tag failed: %s", msg)
	}
	sameOriginMeta := assetA
	sameOriginMeta.BaseURL = originA.URL + "/meta-same-origin"
	if ok, msg := labVerifier.Check(context.Background(), sameOriginMeta, MethodMetaTag, tokenHash); !ok {
		t.Fatalf("same-origin meta_tag redirect should succeed, got: %s", msg)
	}

	// Cross-origin redirect on meta_tag rejected
	crossMeta := assetA
	crossMeta.BaseURL = originA.URL + "/meta-cross-origin"
	if ok, msg := labVerifier.Check(context.Background(), crossMeta, MethodMetaTag, tokenHash); ok || !strings.Contains(msg, "lintas origin") {
		t.Fatalf("expected cross-origin meta_tag redirect rejected, got ok=%v msg=%q", ok, msg)
	}

	// Cross-origin redirect & path/query redirects on .well-known rejected via stubbed originA handler swap
	cases := []struct {
		name     string
		redirect string
		wantSub  string
	}{
		{"cross origin", originB.URL + WellKnownPath, "lintas origin"},
		{"cross origin bounce A->B->A", originB.URL + "/bounce", "lintas origin"},
		{"same origin path change", "/other-token.txt", "path tidak sesuai"},
		{"same origin query added", WellKnownPath + "?bypass=1", "path tidak sesuai"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, tc.redirect, http.StatusFound)
			}))
			defer srv.Close()
			ps, _ := url.Parse(srv.URL)
			cli, cErr := safefetch.NewClient(safefetch.Config{
				Timeout:         3 * time.Second,
				MaxBodyBytes:    64 * 1024,
				MaxRedirects:    5,
				AllowLabTargets: true,
				LabAllowedHosts: []string{ps.Host, parsedA.Host, parsedB.Host},
				Environment:     "test",
			})
			if cErr != nil {
				t.Fatalf("client err: %v", cErr)
			}
			v := NewVerifier(cli, &fakeTXTResolver{})
			target := AssetSnapshot{ID: uuid.New(), BaseURL: srv.URL + "/app", Hostname: ps.Hostname(), Environment: "lab"}
			ok, msg := v.Check(context.Background(), target, MethodHTTPWellKnown, tokenHash)
			if ok || !strings.Contains(msg, tc.wantSub) {
				t.Fatalf("%s: got ok=%v msg=%q, want substring %q", tc.name, ok, msg, tc.wantSub)
			}
		})
	}

	// Defense-in-depth FinalURL guard even if HTTPFetcher ignores context policy
	stubV := NewVerifier(stubFetcher{resp: &safefetch.Response{
		StatusCode: http.StatusOK,
		Body:       []byte(rawToken),
		FinalURL:   originA.URL + "/other-token.txt",
	}}, &fakeTXTResolver{})
	if ok, msg := stubV.Check(context.Background(), assetA, MethodHTTPWellKnown, tokenHash); ok || !strings.Contains(msg, "origin atau path") {
		t.Fatalf("expected FinalURL guard to reject path mismatch, got ok=%v msg=%q", ok, msg)
	}
}

func TestServiceLifecycleGuardsAndRollback(t *testing.T) {
	store := newFakeStore()
	audit := &fakeAudit{}
	resolver := &fakeTXTResolver{records: make(map[string][]string)}
	currentTime := time.Date(2027, 1, 1, 10, 0, 0, 0, time.UTC)
	svc := NewService(store, audit, NewVerifier(nil, resolver))
	svc.now = func() time.Time { return currentTime }

	actorID := uuid.New()
	assetID := uuid.New()
	store.assets[assetID] = AssetSnapshot{
		ID:                 assetID,
		BaseURL:            "https://portal.kampus.ac.id",
		Hostname:           "portal.kampus.ac.id",
		Environment:        "production",
		VerificationStatus: "unverified",
	}

	// Create stores only token_hash
	challenge, err := svc.CreateChallenge(context.Background(), assetID.String(), CreateRequest{Method: MethodDNSTXT}, actorID, "127.0.0.1")
	if err != nil {
		t.Fatalf("CreateChallenge error = %v", err)
	}
	if store.records[challenge.ID].TokenHash == challenge.Token || store.records[challenge.ID].TokenHash != HashToken(challenge.Token) {
		t.Fatal("expected only SHA-256 hash stored")
	}

	// Superseded challenge cannot be verified mid-flight
	supersededSvc := NewService(store, audit, checkerFunc(func(_ context.Context, _ AssetSnapshot, _, _ string) (bool, string) {
		_, cErr := svc.CreateChallenge(context.Background(), assetID.String(), CreateRequest{Method: MethodDNSTXT}, actorID, "127.0.0.1")
		if cErr != nil {
			t.Fatalf("superseding CreateChallenge: %v", cErr)
		}
		return true, ""
	}))
	supersededSvc.now = svc.now
	res, err := supersededSvc.Check(context.Background(), assetID.String(), challenge.ID.String(), actorID, "127.0.0.1")
	if err != nil || res.Status != StatusExpired {
		t.Fatalf("expected superseded challenge to stay expired, got %+v err=%v", res, err)
	}
	if store.assets[assetID].VerificationStatus == StatusVerified {
		t.Fatal("superseded challenge must not verify asset")
	}

	// Expiry elapsing mid-flight turns outcome into expired (not verified)
	c2, err := svc.CreateChallenge(context.Background(), assetID.String(), CreateRequest{Method: MethodDNSTXT}, actorID, "127.0.0.1")
	if err != nil {
		t.Fatalf("CreateChallenge c2: %v", err)
	}
	expiringSvc := NewService(store, audit, checkerFunc(func(_ context.Context, _ AssetSnapshot, _, _ string) (bool, string) {
		currentTime = currentTime.Add(25 * time.Hour)
		return true, ""
	}))
	expiringSvc.now = func() time.Time { return currentTime }
	res, err = expiringSvc.Check(context.Background(), assetID.String(), c2.ID.String(), actorID, "127.0.0.1")
	if err != nil || res.Status != StatusExpired {
		t.Fatalf("expected mid-flight expiry, got %+v err=%v", res, err)
	}

	// Target change mid-flight leaves NEW target unverified (not failed, not verified)
	c3, err := svc.CreateChallenge(context.Background(), assetID.String(), CreateRequest{Method: MethodDNSTXT}, actorID, "127.0.0.1")
	if err != nil {
		t.Fatalf("CreateChallenge c3: %v", err)
	}
	toctouSvc := NewService(store, audit, checkerFunc(func(_ context.Context, _ AssetSnapshot, _, _ string) (bool, string) {
		a := store.assets[assetID]
		a.BaseURL = "https://baru.kampus.ac.id"
		a.Hostname = "baru.kampus.ac.id"
		a.VerificationStatus = "unverified"
		store.assets[assetID] = a
		return true, ""
	}))
	toctouSvc.now = func() time.Time { return currentTime }
	res, err = toctouSvc.Check(context.Background(), assetID.String(), c3.ID.String(), actorID, "127.0.0.1")
	if err != nil || res.Status != StatusFailed {
		t.Fatalf("expected TOCTOU failure, got %+v err=%v", res, err)
	}
	if store.assets[assetID].VerificationStatus != "unverified" {
		t.Fatalf("expected new target status preserved as unverified, got %q", store.assets[assetID].VerificationStatus)
	}

	// Audit failure rolls back challenge creation
	audit.err = errors.New("audit down")
	prevLen := len(store.records)
	if _, err := svc.CreateChallenge(context.Background(), assetID.String(), CreateRequest{Method: MethodMetaTag}, actorID, "127.0.0.1"); err == nil {
		t.Fatal("expected error on audit failure")
	}
	if len(store.records) != prevLen {
		t.Fatal("expected challenge rolled back when audit fails")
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

	body, _ := json.Marshal(CreateRequest{Method: MethodHTTPWellKnown})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/assets/"+assetID.String()+"/verifications", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if resp, err := app.Test(req); err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 without assets.verify, got %v / %v", resp, err)
	}

	canVerify = true
	req = httptest.NewRequest(http.MethodPost, "/api/v1/assets/"+assetID.String()+"/verifications", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := app.Test(req)
	if err != nil || resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201, got %v / %v", resp, err)
	}
	var created struct {
		Data ChallengeResponse `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&created); err != nil {
		t.Fatalf("decode challenge: %v", err)
	}

	listResp, err := app.Test(httptest.NewRequest(http.MethodGet, "/api/v1/assets/"+assetID.String()+"/verifications", nil))
	if err != nil || listResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 list, got %v / %v", listResp, err)
	}
	buf := new(bytes.Buffer)
	_, _ = buf.ReadFrom(listResp.Body)
	if strings.Contains(buf.String(), created.Data.Token) || strings.Contains(buf.String(), "token_hash") {
		t.Fatalf("GET list leaked token or token_hash: %s", buf.String())
	}

	otherAssetID := uuid.New()
	store.assets[otherAssetID] = AssetSnapshot{ID: otherAssetID, BaseURL: "https://other.kampus.ac.id", Hostname: "other.kampus.ac.id", Environment: "production"}
	if idorResp, err := app.Test(httptest.NewRequest(http.MethodPost, "/api/v1/assets/"+otherAssetID.String()+"/verifications/"+created.Data.ID.String()+"/check", nil)); err != nil || idorResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 on cross-asset check, got %v / %v", idorResp, err)
	}
}
