package scan

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/bmafazi/kedavra/apps/api/internal/modules/asset"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/auditlog"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/greybox"
	platformcrypto "github.com/bmafazi/kedavra/apps/api/internal/platform/crypto"
	"github.com/bmafazi/kedavra/apps/api/internal/platform/safefetch"
	sharedvalidation "github.com/bmafazi/kedavra/apps/api/internal/shared/validation"
	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"github.com/hibiken/asynq"
)

type countingGreyboxCheck struct {
	key  string
	runs int
}

func (c *countingGreyboxCheck) Key() string                 { return c.key }
func (c *countingGreyboxCheck) SupportsProfile(string) bool { return true }
func (c *countingGreyboxCheck) Run(ctx context.Context, in CheckInput) CheckResult {
	c.runs++
	resp, err := in.Client.Get(ctx, in.Asset.BaseURL)
	if err != nil {
		return CheckResult{Status: CheckStatusError, Summary: err.Error(), Details: json.RawMessage(`{}`)}
	}
	echo := string(resp.Body)
	detailsBytes, _ := json.Marshal(map[string]any{"echo": echo, "nested": []string{echo}})
	evBytes, _ := json.Marshal(map[string]any{"raw": echo})
	return CheckResult{
		Status:  CheckStatusWarning,
		Summary: "Respon memantulkan " + echo,
		Details: detailsBytes,
		Findings: []FindingCandidate{
			{
				RuleCode:         "greybox_echo_test",
				Category:         "config",
				Severity:         "low",
				Title:            "Echo " + echo,
				SummaryPlain:     "Ringkasan " + echo,
				ImpactPlain:      "Dampak " + echo,
				RemediationSteps: "Perbaiki " + echo,
				OWASPCategory:    strPtr("A02:2025"),
				AffectedURL:      &in.Asset.BaseURL,
				EvidenceRedacted: evBytes,
			},
		},
	}
}

type expiringAfterFirstCheck struct {
	key     string
	runs    int
	onAfter func()
}

func (c *expiringAfterFirstCheck) Key() string                 { return c.key }
func (c *expiringAfterFirstCheck) SupportsProfile(string) bool { return true }
func (c *expiringAfterFirstCheck) Run(ctx context.Context, in CheckInput) CheckResult {
	c.runs++
	if c.onAfter != nil {
		c.onAfter()
	}
	return CheckResult{Status: CheckStatusPassed, Summary: "ok", Details: json.RawMessage(`{}`)}
}

func TestGreyBoxSecurityBlockersIntegration(t *testing.T) {
	db := openIntegrationPostgres(t)
	ctx := context.Background()

	cipher, err := platformcrypto.NewCipher(strings.Repeat("g", 32))
	if err != nil {
		t.Fatalf("NewCipher failed: %v", err)
	}
	auditSvc := auditlog.NewService(auditlog.NewRepository(db))
	gbRepo := greybox.NewRepository(db)
	gbSvc := greybox.NewService(gbRepo, auditSvc, cipher)
	assetSvc := asset.NewService(asset.NewRepository(db), auditSvc)

	userID := uuid.New()
	if err := db.Exec(`INSERT INTO users (id, name, username, email, password_hash, is_active) VALUES (?, 'GBSec', ?, ?, 'hash', true)`,
		userID, "gbs_"+userID.String()[:8], "gbs_"+userID.String()[:8]+"@example.test").Error; err != nil {
		t.Fatalf("seed user: %v", err)
	}

	// 1. Plain HTTP MUST be rejected for grey_box even in lab environment at Trigger AND Execute.
	httpLabAssetID := uuid.New()
	if err := db.Exec(`INSERT INTO assets (id, name, base_url, hostname, environment, app_stack, proxy_type, criticality, verification_status, owner_id)
		VALUES (?, 'HTTP Lab', 'http://127.0.0.1:8090', '127.0.0.1', 'lab', 'laravel', 'nginx', 'low', 'verified', ?)`,
		httpLabAssetID, userID).Error; err != nil {
		t.Fatalf("seed http lab asset: %v", err)
	}
	future := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
	httpProfile, err := gbSvc.Create(ctx, httpLabAssetID.String(), greybox.CreateProfileInput{
		Name: "Tok HTTP Lab", AuthType: greybox.AuthTypeBearerToken, Secret: "SYNTH_HTTP_REJECT_111", ExpiresAt: future,
	}, userID, "127.0.0.1")
	if err != nil {
		t.Fatalf("create http lab profile: %v", err)
	}
	disp := &fakeDispatcher{}
	labHTTPPolicy := ScanPolicy{Environment: "test", AllowLabTargets: true, LabAllowedHosts: []string{"127.0.0.1:8090"}}
	scanSvc := NewService(NewRepository(db), auditSvc, disp, nil, nil, labHTTPPolicy, nil).WithGreyBoxResolver(gbSvc)
	pIDStr := httpProfile.ID.String()
	if _, err := scanSvc.Trigger(ctx, httpLabAssetID.String(), TriggerScanRequest{Profile: ProfileSafe, Mode: "grey_box", AuthProfileID: &pIDStr}, userID, "127.0.0.1"); err == nil {
		t.Fatal("plain HTTP lab target must be rejected for grey_box")
	}
	forcedRunID := uuid.New()
	if err := db.Exec(`INSERT INTO scan_runs (id, asset_id, mode, profile, status, target_url, created_by) VALUES (?, ?, 'grey_box', 'safe', 'queued', 'http://127.0.0.1:8090', ?)`,
		forcedRunID, httpLabAssetID, userID).Error; err != nil {
		t.Fatalf("seed forced run: %v", err)
	}
	jobBytes, _ := json.Marshal(JobPayload{ScanRunID: forcedRunID.String(), AuthProfileID: httpProfile.ID.String()})
	if err := scanSvc.WorkerHandler()(ctx, asynq.NewTask(TaskScanRun, jobBytes)); !errors.Is(err, asynq.SkipRetry) {
		t.Fatalf("worker must reject plain HTTP lab grey_box with SkipRetry, got %v", err)
	}

	// 2. Origin binding: changing origin deactivates profile AND blocks reactivation even after re-verification.
	newURL := "https://new-origin.example.test"
	if _, err := assetSvc.Update(ctx, httpLabAssetID.String(), asset.UpdateRequest{BaseURL: &newURL}, userID, "127.0.0.1"); err != nil {
		t.Fatalf("update asset origin: %v", err)
	}
	if err := db.Exec(`UPDATE assets SET verification_status = 'verified', verified_at = NOW() WHERE id = ?`, httpLabAssetID).Error; err != nil {
		t.Fatalf("re-verify asset: %v", err)
	}
	activeTrue := true
	if _, err := gbSvc.Update(ctx, httpLabAssetID.String(), httpProfile.ID.String(), greybox.UpdateProfileInput{IsActive: &activeTrue}, userID, "127.0.0.1"); err == nil {
		t.Fatal("reactivating old grey-box profile after origin change must be rejected")
	}
	// Even if forced active in DB directly, ValidateUsable & ResolveAuthHeader MUST still reject!
	if err := db.Exec(`UPDATE greybox_auth_profiles SET is_active = true WHERE id = ?`, httpProfile.ID).Error; err != nil {
		t.Fatalf("force reactivate profile: %v", err)
	}
	if err := gbSvc.ValidateUsable(ctx, httpLabAssetID, httpProfile.ID); err == nil {
		t.Fatal("origin-mismatched profile must be rejected by ValidateUsable even if is_active=true")
	}
	if _, _, _, _, err := gbSvc.ResolveAuthHeader(ctx, httpLabAssetID, httpProfile.ID); err == nil {
		t.Fatal("origin-mismatched profile must be rejected by ResolveAuthHeader even if is_active=true")
	}

	// 3. Real local TLS fixture: echoes short cookie value AND JSON-escaped secret chars!
	shortVal := "k9"
	escSecret := `SYNTH_"SLASH/ESC\9`
	cookieHeader := "s=" + shortVal + "; tok=" + escSecret
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(r.Header.Get("Cookie")))
	}))
	defer tlsSrv.Close()
	parsedTLS, _ := url.Parse(tlsSrv.URL)
	certPool := x509.NewCertPool()
	certPool.AddCert(tlsSrv.Certificate())

	tlsAssetID := uuid.New()
	if err := db.Exec(`INSERT INTO assets (id, name, base_url, hostname, environment, app_stack, proxy_type, criticality, verification_status, owner_id)
		VALUES (?, 'TLS Lab Fixture', ?, ?, 'lab', 'laravel', 'nginx', 'low', 'verified', ?)`,
		tlsAssetID, tlsSrv.URL, parsedTLS.Hostname(), userID).Error; err != nil {
		t.Fatalf("seed tls lab asset: %v", err)
	}
	t.Cleanup(func() { _ = db.Exec("UPDATE assets SET deleted_at = NOW() WHERE id = ?", tlsAssetID) })
	tlsProfile, err := gbSvc.Create(ctx, tlsAssetID.String(), greybox.CreateProfileInput{
		Name: "TLS Cookie Synth", AuthType: greybox.AuthTypeCookie, Secret: cookieHeader, ExpiresAt: future,
	}, userID, "127.0.0.1")
	if err != nil {
		t.Fatalf("create tls profile: %v", err)
	}
	if tlsProfile.BoundOrigin != tlsSrv.URL {
		t.Fatalf("expected bound_origin %q, got %q", tlsSrv.URL, tlsProfile.BoundOrigin)
	}

	safeClient, err := safefetch.NewClient(safefetch.Config{
		Timeout: 5 * time.Second, MaxBodyBytes: 64 * 1024, MaxRedirects: 2,
		AllowLabTargets: true, LabAllowedHosts: []string{parsedTLS.Host}, Environment: "test",
		TLSRootCAs: certPool,
	})
	if err != nil {
		t.Fatalf("safefetch.NewClient failed: %v", err)
	}
	echoCheck := &countingGreyboxCheck{key: "echo_test"}
	tlsPolicy := ScanPolicy{Environment: "test", AllowLabTargets: true, LabAllowedHosts: []string{parsedTLS.Host}}
	tlsScanSvc := NewService(NewRepository(db), auditSvc, disp, safeClient, []ScannerCheck{echoCheck}, tlsPolicy, nil).WithGreyBoxResolver(gbSvc)

	tlsProfStr := tlsProfile.ID.String()
	runResp, err := tlsScanSvc.Trigger(ctx, tlsAssetID.String(), TriggerScanRequest{Profile: ProfileSafe, Mode: "grey_box", AuthProfileID: &tlsProfStr}, userID, "127.0.0.1")
	if err != nil {
		t.Fatalf("Trigger TLS grey_box failed: %v", err)
	}
	tlsJob, _ := json.Marshal(JobPayload{ScanRunID: runResp.ID.String(), AuthProfileID: tlsProfile.ID.String()})
	if err := tlsScanSvc.WorkerHandler()(ctx, asynq.NewTask(TaskScanRun, tlsJob)); err != nil {
		t.Fatalf("Worker TLS grey_box failed: %v", err)
	}

	// Verify NONE of the synthetic markers appear AFTER decoding DB JSON & API JSON!
	var checkSummary, checkDetails, findingText, occJSON string
	_ = db.Raw(`SELECT COALESCE(summary,'') FROM scan_checks WHERE scan_run_id = ?`, runResp.ID).Scan(&checkSummary)
	_ = db.Raw(`SELECT details::text FROM scan_checks WHERE scan_run_id = ?`, runResp.ID).Scan(&checkDetails)
	_ = db.Raw(`SELECT title || ' ' || summary_plain || ' ' || impact_plain || ' ' || remediation_steps FROM findings WHERE asset_id = ?`, tlsAssetID).Scan(&findingText)
	_ = db.Raw(`SELECT evidence_redacted::text FROM finding_occurrences WHERE scan_run_id = ?`, runResp.ID).Scan(&occJSON)

	var decodedDetails, decodedOcc map[string]any
	if err := json.Unmarshal([]byte(checkDetails), &decodedDetails); err != nil {
		t.Fatalf("unmarshal details: %v", err)
	}
	if err := json.Unmarshal([]byte(occJSON), &decodedOcc); err != nil {
		t.Fatalf("unmarshal occ: %v", err)
	}

	apiApp := fiber.New()
	RegisterRoutes(apiApp.Group("/api/v1"), NewHandler(tlsScanSvc, sharedvalidation.New()), func(c *fiber.Ctx) error { return c.Next() }, func(string) fiber.Handler { return func(c *fiber.Ctx) error { return c.Next() } })
	scanAPIResp, _ := apiApp.Test(httptest.NewRequest(http.MethodGet, "/api/v1/scans/"+runResp.ID.String(), nil))
	scanBody, _ := io.ReadAll(scanAPIResp.Body)
	var decodedAPI any
	if err := json.Unmarshal(scanBody, &decodedAPI); err != nil {
		t.Fatalf("unmarshal api body: %v", err)
	}
	reDecodedAPI, _ := json.Marshal(decodedAPI)

	joined := strings.Join([]string{
		checkSummary,
		decodedDetails["echo"].(string),
		findingText,
		decodedOcc["raw"].(string),
		string(reDecodedAPI),
	}, " ")
	for _, forbidden := range []string{shortVal, escSecret, `SYNTH_"SLASH/ESC`, cookieHeader} {
		if strings.Contains(joined, forbidden) {
			t.Fatalf("synthetic credential %q leaked after JSON decode: %s", forbidden, joined)
		}
	}
	if !strings.Contains(decodedDetails["echo"].(string), "[REDACTED]") || !strings.Contains(decodedOcc["raw"].(string), "[REDACTED]") {
		t.Fatalf("expected [REDACTED] in decoded JSON fields: details=%v occ=%v", decodedDetails, decodedOcc)
	}

	// 4. Mid-scan expiry stops BEFORE next check executes!
	secondCheck := &countingGreyboxCheck{key: "second_check"}
	firstCheck := &expiringAfterFirstCheck{
		key: "first_check",
		onAfter: func() {
			_ = db.Exec(`UPDATE greybox_auth_profiles SET expires_at = ? WHERE id = ?`, time.Now().UTC().Add(-time.Minute), tlsProfile.ID)
		},
	}
	midScanSvc := NewService(NewRepository(db), auditSvc, disp, safeClient, []ScannerCheck{firstCheck, secondCheck}, tlsPolicy, nil).WithGreyBoxResolver(gbSvc)
	run2, err := midScanSvc.Trigger(ctx, tlsAssetID.String(), TriggerScanRequest{Profile: ProfileSafe, Mode: "grey_box", AuthProfileID: &tlsProfStr}, userID, "127.0.0.1")
	if err != nil {
		t.Fatalf("Trigger run2 failed: %v", err)
	}
	job2, _ := json.Marshal(JobPayload{ScanRunID: run2.ID.String(), AuthProfileID: tlsProfile.ID.String()})
	if err := midScanSvc.WorkerHandler()(ctx, asynq.NewTask(TaskScanRun, job2)); !errors.Is(err, asynq.SkipRetry) {
		t.Fatalf("expected SkipRetry on mid-scan expiry, got %v", err)
	}
	if secondCheck.runs != 0 {
		t.Fatalf("second check must NOT run after profile expires mid-scan, ran %d times", secondCheck.runs)
	}
}

func TestGreyBoxOriginMismatchAndCookieNameRedactionIntegration(t *testing.T) {
	db := openIntegrationPostgres(t)
	ctx := context.Background()

	cipher, err := platformcrypto.NewCipher(strings.Repeat("h", 32))
	if err != nil {
		t.Fatalf("NewCipher failed: %v", err)
	}
	auditSvc := auditlog.NewService(auditlog.NewRepository(db))
	gbSvc := greybox.NewService(greybox.NewRepository(db), auditSvc, cipher)

	userID := uuid.New()
	if err := db.Exec(`INSERT INTO users (id, name, username, email, password_hash, is_active) VALUES (?, 'GBR3', ?, ?, 'hash', true)`,
		userID, "gbr3_"+userID.String()[:8], "gbr3_"+userID.String()[:8]+"@example.test").Error; err != nil {
		t.Fatalf("seed user: %v", err)
	}

	// Blocker 1: safefetch refuses to attach grey-box auth header when actual request URL origin != bound_origin.
	mismatchHits := 0
	mismatchTLS := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mismatchHits++
		w.WriteHeader(http.StatusOK)
	}))
	defer mismatchTLS.Close()
	parsedMismatch, _ := url.Parse(mismatchTLS.URL)
	mismatchPool := x509.NewCertPool()
	mismatchPool.AddCert(mismatchTLS.Certificate())
	mismatchClient, err := safefetch.NewClient(safefetch.Config{
		Timeout: 5 * time.Second, MaxBodyBytes: 64 * 1024, MaxRedirects: 2,
		AllowLabTargets: true, LabAllowedHosts: []string{parsedMismatch.Host}, Environment: "test",
		TLSRootCAs: mismatchPool,
	})
	if err != nil {
		t.Fatalf("NewClient mismatch failed: %v", err)
	}
	badCtx := safefetch.WithSameOriginAuthHeader(ctx, "Authorization", "Bearer SYNTH_NEVER_SENT_999", "https://different-origin.example.test")
	if _, err := mismatchClient.Get(badCtx, mismatchTLS.URL); !errors.Is(err, safefetch.ErrBlockedTarget) {
		t.Fatalf("expected ErrBlockedTarget on origin mismatch, got %v", err)
	}
	if mismatchHits != 0 {
		t.Fatalf("mismatched TLS fixture must receive 0 requests, got %d", mismatchHits)
	}

	// Also verify snapshot scan_run target_url != asset/profile bound_origin fails without sending credentials!
	mismatchAssetID := uuid.New()
	if err := db.Exec(`INSERT INTO assets (id, name, base_url, hostname, environment, app_stack, proxy_type, criticality, verification_status, owner_id)
		VALUES (?, 'Bound Asset', 'https://bound.example.test', 'bound.example.test', 'lab', 'laravel', 'nginx', 'low', 'verified', ?)`,
		mismatchAssetID, userID).Error; err != nil {
		t.Fatalf("seed bound asset: %v", err)
	}
	future := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
	boundProfile, err := gbSvc.Create(ctx, mismatchAssetID.String(), greybox.CreateProfileInput{
		Name: "Bound Prof", AuthType: greybox.AuthTypeBearerToken, Secret: "SYNTH_BOUND_SECRET_777", ExpiresAt: future,
	}, userID, "127.0.0.1")
	if err != nil {
		t.Fatalf("create bound profile: %v", err)
	}
	snapRunID := uuid.New()
	if err := db.Exec(`INSERT INTO scan_runs (id, asset_id, mode, profile, status, target_url, created_by) VALUES (?, ?, 'grey_box', 'safe', 'queued', ?, ?)`,
		snapRunID, mismatchAssetID, mismatchTLS.URL, userID).Error; err != nil {
		t.Fatalf("seed snapshot mismatch run: %v", err)
	}
	disp := &fakeDispatcher{}
	snapSvc := NewService(NewRepository(db), auditSvc, disp, mismatchClient, []ScannerCheck{CookieFlagsCheck{}}, ScanPolicy{Environment: "test", AllowLabTargets: true, LabAllowedHosts: []string{parsedMismatch.Host}}, nil).WithGreyBoxResolver(gbSvc)
	snapJob, _ := json.Marshal(JobPayload{ScanRunID: snapRunID.String(), AuthProfileID: boundProfile.ID.String()})
	_ = snapSvc.WorkerHandler()(ctx, asynq.NewTask(TaskScanRun, snapJob))
	if mismatchHits != 0 {
		t.Fatalf("snapshot mismatch must NOT send grey-box credential to TLS fixture, hits=%d", mismatchHits)
	}

	// Blocker 2: grey_box CookieFlagsCheck MUST NOT store response cookie names or truncated credential chunks!
	longCredCookieName := "SYNTH_LONG_CRED_COOKIE_NAME_ABCDEFGHIJKLMNOPQRSTUVWXYZ123456"
	cookieTLS := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Add("Set-Cookie", longCredCookieName+"=SYNTH_LONG_COOKIE_VAL_999999; Path=/")
		w.WriteHeader(http.StatusOK)
	}))
	defer cookieTLS.Close()
	parsedCookie, _ := url.Parse(cookieTLS.URL)
	cookiePool := x509.NewCertPool()
	cookiePool.AddCert(cookieTLS.Certificate())
	cookieClient, err := safefetch.NewClient(safefetch.Config{
		Timeout: 5 * time.Second, MaxBodyBytes: 64 * 1024, MaxRedirects: 2,
		AllowLabTargets: true, LabAllowedHosts: []string{parsedCookie.Host}, Environment: "test",
		TLSRootCAs: cookiePool,
	})
	if err != nil {
		t.Fatalf("NewClient cookieTLS failed: %v", err)
	}

	cookieAssetID := uuid.New()
	if err := db.Exec(`INSERT INTO assets (id, name, base_url, hostname, environment, app_stack, proxy_type, criticality, verification_status, owner_id)
		VALUES (?, 'Cookie TLS Asset', ?, ?, 'lab', 'laravel', 'nginx', 'low', 'verified', ?)`,
		cookieAssetID, cookieTLS.URL, parsedCookie.Hostname(), userID).Error; err != nil {
		t.Fatalf("seed cookie asset: %v", err)
	}
	t.Cleanup(func() { _ = db.Exec("UPDATE assets SET deleted_at = NOW() WHERE id = ?", cookieAssetID) })
	cookieProf, err := gbSvc.Create(ctx, cookieAssetID.String(), greybox.CreateProfileInput{
		Name: "Cookie Prof", AuthType: greybox.AuthTypeBearerToken, Secret: "SYNTH_BEARER_FOR_COOKIE_TEST", ExpiresAt: future,
	}, userID, "127.0.0.1")
	if err != nil {
		t.Fatalf("create cookie profile: %v", err)
	}
	cookieSvc := NewService(NewRepository(db), auditSvc, disp, cookieClient, []ScannerCheck{CookieFlagsCheck{}}, ScanPolicy{Environment: "test", AllowLabTargets: true, LabAllowedHosts: []string{parsedCookie.Host}}, nil).WithGreyBoxResolver(gbSvc)
	cookieProfStr := cookieProf.ID.String()
	cRun, err := cookieSvc.Trigger(ctx, cookieAssetID.String(), TriggerScanRequest{Profile: ProfileSafe, Mode: "grey_box", AuthProfileID: &cookieProfStr}, userID, "127.0.0.1")
	if err != nil {
		t.Fatalf("Trigger cookie TLS scan failed: %v", err)
	}
	cJob, _ := json.Marshal(JobPayload{ScanRunID: cRun.ID.String(), AuthProfileID: cookieProf.ID.String()})
	if err := cookieSvc.WorkerHandler()(ctx, asynq.NewTask(TaskScanRun, cJob)); err != nil {
		t.Fatalf("Worker cookie TLS scan failed: %v", err)
	}

	var allDBText string
	_ = db.Raw(`
		SELECT COALESCE(string_agg(title || ' ' || summary_plain || ' ' || COALESCE(affected_url,''), ' '), '')
		FROM findings WHERE asset_id = ?`, cookieAssetID).Scan(&allDBText)
	var allOccText string
	_ = db.Raw(`SELECT COALESCE(string_agg(evidence_redacted::text, ' '), '') FROM finding_occurrences WHERE scan_run_id = ?`, cRun.ID).Scan(&allOccText)
	var allCheckText string
	_ = db.Raw(`SELECT COALESCE(string_agg(COALESCE(summary,'') || ' ' || details::text, ' '), '') FROM scan_checks WHERE scan_run_id = ?`, cRun.ID).Scan(&allCheckText)

	apiApp := fiber.New()
	RegisterRoutes(apiApp.Group("/api/v1"), NewHandler(cookieSvc, sharedvalidation.New()), func(c *fiber.Ctx) error { return c.Next() }, func(string) fiber.Handler { return func(c *fiber.Ctx) error { return c.Next() } })
	scanResp, _ := apiApp.Test(httptest.NewRequest(http.MethodGet, "/api/v1/scans/"+cRun.ID.String(), nil))
	scanAPIBytes, _ := io.ReadAll(scanResp.Body)
	findingsResp, _ := apiApp.Test(httptest.NewRequest(http.MethodGet, "/api/v1/findings?asset_id="+cookieAssetID.String(), nil))
	findingsAPIBytes, _ := io.ReadAll(findingsResp.Body)

	combined := allDBText + " " + allOccText + " " + allCheckText + " " + string(scanAPIBytes) + " " + string(findingsAPIBytes)
	for _, forbidden := range []string{
		"cookie_name",
		longCredCookieName,
		longCredCookieName[:16],
		longCredCookieName[len(longCredCookieName)-16:],
		"SYNTH_LONG_COOKIE_VAL",
	} {
		if strings.Contains(combined, forbidden) {
			t.Fatalf("cookie name/chunk %q leaked in grey_box DB or API: %s", forbidden, combined)
		}
	}
	if !strings.Contains(allOccText, "cookie_ref") || !strings.Contains(allOccText, "sha256:") || !strings.Contains(allOccText, "missing_flag") {
		t.Fatalf("expected non-identifying cookie_ref and missing_flag in occurrence evidence, got %s", allOccText)
	}
}

type mismatchedOriginResolver struct {
	boundOrigin string
	expiresAt   time.Time
}

func (r mismatchedOriginResolver) ValidateUsable(context.Context, uuid.UUID, uuid.UUID) error {
	return nil
}

func (r mismatchedOriginResolver) ResolveAuthHeader(context.Context, uuid.UUID, uuid.UUID) (string, string, string, time.Time, error) {
	return "Authorization", "Bearer SYNTH_PROFILE_ORIGIN_MISMATCH", r.boundOrigin, r.expiresAt, nil
}

func TestGreyBoxWorkerUsesProfileBoundOriginBypassingInitialGuardIntegration(t *testing.T) {
	db := openIntegrationPostgres(t)
	ctx := context.Background()

	hits := 0
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits++
		w.WriteHeader(http.StatusOK)
	}))
	defer tlsSrv.Close()
	parsedTLS, _ := url.Parse(tlsSrv.URL)
	certPool := x509.NewCertPool()
	certPool.AddCert(tlsSrv.Certificate())

	userID := uuid.New()
	assetID := uuid.New()
	if err := db.Exec(`INSERT INTO users (id, name, username, email, password_hash, is_active) VALUES (?, 'GBFinal', ?, ?, 'hash', true)`,
		userID, "gbf_"+userID.String()[:8], "gbf_"+userID.String()[:8]+"@example.test").Error; err != nil {
		t.Fatalf("seed user: %v", err)
	}
	if err := db.Exec(`INSERT INTO assets (id, name, base_url, hostname, environment, app_stack, proxy_type, criticality, verification_status, owner_id)
		VALUES (?, 'TLS Origin Check', ?, ?, 'lab', 'laravel', 'nginx', 'low', 'verified', ?)`,
		assetID, tlsSrv.URL, parsedTLS.Hostname(), userID).Error; err != nil {
		t.Fatalf("seed asset: %v", err)
	}
	t.Cleanup(func() { _ = db.Exec("UPDATE assets SET deleted_at = NOW() WHERE id = ?", assetID) })

	safeClient, err := safefetch.NewClient(safefetch.Config{
		Timeout: 5 * time.Second, MaxBodyBytes: 64 * 1024, MaxRedirects: 2,
		AllowLabTargets: true, LabAllowedHosts: []string{parsedTLS.Host}, Environment: "test",
		TLSRootCAs: certPool,
	})
	if err != nil {
		t.Fatalf("safefetch.NewClient failed: %v", err)
	}

	// Resolver bypasses initial asset check and returns a DIFFERENT bound_origin than asset.BaseURL / run.TargetURL.
	resolver := mismatchedOriginResolver{
		boundOrigin: "https://different-profile-origin.example.test",
		expiresAt:   time.Now().UTC().Add(time.Hour),
	}
	disp := &fakeDispatcher{}
	auditSvc := auditlog.NewService(auditlog.NewRepository(db))
	chk := &countingGreyboxCheck{key: "origin_mismatch_check"}
	svc := NewService(NewRepository(db), auditSvc, disp, safeClient, []ScannerCheck{chk}, ScanPolicy{
		Environment: "test", AllowLabTargets: true, LabAllowedHosts: []string{parsedTLS.Host},
	}, nil).WithGreyBoxResolver(resolver)

	fakeProfID := uuid.New().String()
	runResp, err := svc.Trigger(ctx, assetID.String(), TriggerScanRequest{Profile: ProfileSafe, Mode: "grey_box", AuthProfileID: &fakeProfID}, userID, "127.0.0.1")
	if err != nil {
		t.Fatalf("Trigger failed: %v", err)
	}
	jobBytes, _ := json.Marshal(JobPayload{ScanRunID: runResp.ID.String(), AuthProfileID: fakeProfID})
	if err := svc.WorkerHandler()(ctx, asynq.NewTask(TaskScanRun, jobBytes)); err != nil {
		t.Fatalf("WorkerHandler unexpected error: %v", err)
	}
	if hits != 0 {
		t.Fatalf("TLS fixture MUST receive 0 requests when profile bound_origin != request URL, got %d", hits)
	}
	var chkStatus string
	if err := db.Raw(`SELECT status::text FROM scan_checks WHERE scan_run_id = ? AND check_key = 'origin_mismatch_check'`, runResp.ID).Scan(&chkStatus).Error; err != nil {
		t.Fatalf("query scan_check: %v", err)
	}
	if chkStatus != CheckStatusError {
		t.Fatalf("expected check status error on profile bound_origin mismatch, got %q", chkStatus)
	}
}
