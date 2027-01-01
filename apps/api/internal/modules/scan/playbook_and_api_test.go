package scan

import (
	"bytes"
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

func TestPlaybookCatalogCoversAllPhase2RulesAndStacks(t *testing.T) {
	phase2Rules := []string{
		"TLS_NOT_HTTPS", "TLS_WEAK_VERSION", "TLS_WEAK_CIPHER", "TLS_CERT_EXPIRED", "TLS_CERT_EXPIRING_SOON", "MIXED_CONTENT_RESOURCE",
		"HEADER_MISSING_CSP", "HEADER_MISSING_HSTS", "HEADER_MISSING_XCTO", "HEADER_MISSING_XFO", "HEADER_MISSING_REFERRER_POLICY", "HEADER_MISSING_PERMISSIONS_POLICY",
		"COOKIE_MISSING_SECURE", "COOKIE_MISSING_HTTPONLY", "COOKIE_MISSING_SAMESITE",
		"CORS_REFLECTED_WITH_CREDENTIALS", "CORS_ORIGIN_REFLECTION", "CORS_WILDCARD_WITH_CREDENTIALS", "CORS_WILDCARD_ORIGIN",
		"EXPOSED_ENV_FILE", "EXPOSED_GIT_HEAD", "EXPOSED_PHPINFO", "EXPOSED_BACKUP_FILE", "DIRECTORY_LISTING_ENABLED",
		"MISSING_SRI_INTEGRITY", "VERBOSE_ERROR_EXPOSED",
		"JUDOL_CONTENT_DETECTED", "HIDDEN_EXTERNAL_LINK", "HIDDEN_EXTERNAL_IFRAME",
		"CROSS_ORIGIN_HTTP_REDIRECT", "REDIRECT_CHAIN_DETECTED", "META_REFRESH_EXTERNAL_REDIRECT", "JS_EXTERNAL_REDIRECT",
		"CLOAKING_DETECTED", "BASELINE_CHANGED",
	}
	catalog := PlaybookCatalog()
	for _, code := range phase2Rules {
		entry, ok := catalog[code]
		if !ok {
			t.Fatalf("missing playbook entry for rule_code %q", code)
		}
		if entry.Title == "" || entry.SummaryPlain == "" || entry.ImpactPlain == "" || entry.RemediationSteps == "" {
			t.Fatalf("incomplete plain-Indonesian fields in playbook %q", code)
		}
		for _, stack := range allAppStacks {
			if strings.TrimSpace(entry.StackGuidance[stack]) == "" {
				t.Fatalf("playbook %q missing stack guidance for %q", code, stack)
			}
		}
		for _, proxy := range allProxies {
			if strings.TrimSpace(entry.ProxyGuidance[proxy]) == "" {
				t.Fatalf("playbook %q missing proxy guidance for %q", code, proxy)
			}
		}
	}

	resolved := ResolvePlaybook("EXPOSED_ENV_FILE", "laravel", "nginx", "", "", "", "")
	if !strings.Contains(resolved.StackGuidance, "public/") || !strings.Contains(resolved.ProxyGuidance, "deny all") {
		t.Fatalf("unexpected Laravel+Nginx playbook resolution: %+v", resolved)
	}
	fallback := ResolvePlaybook("CUSTOM_UNKNOWN_RULE", "other", "none", "Judul", "Ringkasan", "Dampak", "Langkah")
	if fallback.Title != "Judul" || fallback.RemediationSteps != "Langkah" {
		t.Fatalf("unexpected fallback playbook: %+v", fallback)
	}
}

func TestValidateFindingStatusTransition(t *testing.T) {
	valid := [][2]string{
		{FindingStatusOpen, FindingStatusOpen},
		{FindingStatusOpen, FindingStatusInProgress},
		{FindingStatusOpen, FindingStatusResolved},
		{FindingStatusOpen, FindingStatusAcceptedRisk},
		{FindingStatusOpen, FindingStatusFalsePositive},
		{FindingStatusInProgress, FindingStatusResolved},
		{FindingStatusResolved, FindingStatusOpen},
		{FindingStatusAcceptedRisk, FindingStatusResolved},
		{FindingStatusFalsePositive, FindingStatusOpen},
	}
	for _, tc := range valid {
		if err := ValidateFindingStatusTransition(tc[0], tc[1]); err != nil {
			t.Errorf("expected transition %s -> %s allowed, got err=%v", tc[0], tc[1], err)
		}
	}
	invalid := [][2]string{
		{FindingStatusResolved, FindingStatusAcceptedRisk},
		{FindingStatusResolved, FindingStatusFalsePositive},
		{FindingStatusFalsePositive, FindingStatusResolved},
		{FindingStatusFalsePositive, FindingStatusAcceptedRisk},
		{FindingStatusAcceptedRisk, FindingStatusFalsePositive},
	}
	for _, tc := range invalid {
		if err := ValidateFindingStatusTransition(tc[0], tc[1]); err == nil {
			t.Errorf("expected transition %s -> %s rejected", tc[0], tc[1])
		}
	}
}

func TestValidateSafeKeywordRegex(t *testing.T) {
	valid := []string{
		`slot\s+gacor`,
		`judi\s*(online|bola)`,
		`maxwin\d{2,4}`,
		`toto\s+macau`,
	}
	for _, p := range valid {
		if err := ValidateSafeKeywordRegex(p); err != nil {
			t.Errorf("expected regex %q valid, got err=%v", p, err)
		}
	}
	invalid := []string{
		`a`,
		strings.Repeat("a", maxKeywordRegexLen+1),
		`[unclosed`,
		`(a+)+`,
		`(.*)*`,
		`(a{1,5})+`,
		`.*`,
		`a*`,
	}
	for _, p := range invalid {
		if err := ValidateSafeKeywordRegex(p); err == nil {
			t.Errorf("expected regex %q rejected", p)
		}
	}
}

func TestFindingsBaselinesRulesHandlersValidationAndRBAC(t *testing.T) {
	svc := NewService(nil, nil, nil, nil, nil, ScanPolicy{}, nil)
	h := NewHandler(svc, sharedvalidation.New())
	actor := httpprincipal.Principal{
		User: user.User{ID: uuid.New(), Username: "tester"},
	}

	newApp := func(perms ...string) *fiber.App {
		app := fiber.New(fiber.Config{
			ErrorHandler: func(c *fiber.Ctx, err error) error {
				if appErr, ok := err.(*apperror.Error); ok {
					return c.Status(appErr.Status).JSON(fiber.Map{"code": appErr.Code, "message": appErr.Message})
				}
				return c.Status(http.StatusInternalServerError).JSON(fiber.Map{"error": err.Error()})
			},
		})
		permSet := map[string]bool{}
		for _, p := range perms {
			permSet[p] = true
		}
		auth := func(c *fiber.Ctx) error {
			httpprincipal.Set(c, actor)
			return c.Next()
		}
		reqPerm := func(code string) fiber.Handler {
			return func(c *fiber.Ctx) error {
				if !permSet[code] {
					return apperror.New(http.StatusForbidden, apperror.CodeForbidden, "Akses ditolak.", nil)
				}
				return c.Next()
			}
		}
		RegisterRoutes(app.Group("/api/v1"), h, auth, reqPerm)
		return app
	}

	// Missing RBAC permissions return 403
	appNoPerm := newApp()
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/v1/findings"},
		{http.MethodPatch, "/api/v1/findings/" + uuid.NewString() + "/status"},
		{http.MethodPost, "/api/v1/findings/" + uuid.NewString() + "/rescan"},
		{http.MethodGet, "/api/v1/assets/" + uuid.NewString() + "/baselines"},
		{http.MethodPost, "/api/v1/assets/" + uuid.NewString() + "/baselines"},
		{http.MethodGet, "/api/v1/rules/keywords"},
		{http.MethodPost, "/api/v1/rules/keywords"},
	} {
		req := httptest.NewRequest(tc.method, tc.path, bytes.NewReader([]byte(`{}`)))
		req.Header.Set("Content-Type", "application/json")
		resp, err := appNoPerm.Test(req)
		if err != nil {
			t.Fatalf("request %s %s failed: %v", tc.method, tc.path, err)
		}
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("%s %s: expected 403, got %d", tc.method, tc.path, resp.StatusCode)
		}
	}

	// Validation & pagination overflow guards
	appPerm := newApp("findings.read", "findings.update", "baselines.read", "baselines.manage", "rules.read", "rules.manage")

	// Pagination overflow -> 400
	req := httptest.NewRequest(http.MethodGet, "/api/v1/findings?page=999999999999999999&per_page=100", nil)
	if resp, err := appPerm.Test(req); err != nil || resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on pagination overflow, got resp=%v err=%v", resp.StatusCode, err)
	}
	// Invalid finding status enum -> 422
	req = httptest.NewRequest(http.MethodPatch, "/api/v1/findings/"+uuid.NewString()+"/status", bytes.NewReader([]byte(`{"status":"bogus"}`)))
	req.Header.Set("Content-Type", "application/json")
	if resp, err := appPerm.Test(req); err != nil || resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 on invalid status, got resp=%v err=%v", resp.StatusCode, err)
	}
	// Unsafe ReDoS regex -> 422
	req = httptest.NewRequest(http.MethodPost, "/api/v1/rules/keywords", bytes.NewReader([]byte(`{"keyword":"(a+)+","match_type":"regex","category":"judol","weight":50}`)))
	req.Header.Set("Content-Type", "application/json")
	if resp, err := appPerm.Test(req); err != nil || resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 on ReDoS regex, got resp=%v err=%v", resp.StatusCode, err)
	}
	// Invalid content_hash on baseline -> 422
	req = httptest.NewRequest(http.MethodPost, "/api/v1/assets/"+uuid.NewString()+"/baselines", bytes.NewReader([]byte(`{"page_path":"/","content_hash":"not-a-hash"}`)))
	req.Header.Set("Content-Type", "application/json")
	if resp, err := appPerm.Test(req); err != nil || resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 on invalid content_hash, got resp=%v err=%v", resp.StatusCode, err)
	}
}

func TestRegexCasePreservedAndBaselineValidation(t *testing.T) {
	// Regex preserves \S and \D and uppercase literals; literal keywords are lowercased
	if got := normalizeKeywordRuleValue(`  Slot\S+Gacor  `, MatchRegex); got != `Slot\S+Gacor` {
		t.Fatalf("regex normalization altered pattern: %q", got)
	}
	if got := normalizeKeywordRuleValue(`  Slot Gacor  `, MatchSubstring); got != `slot gacor` {
		t.Fatalf("substring normalization failed: %q", got)
	}
	// Semantics check in scoreKeywords: \S+ must match non-whitespace, NOT whitespace
	regexRule := []KeywordRule{{Keyword: `Slot\S+Gacor`, MatchType: MatchRegex, Category: KeywordCategorySlot, Weight: 80, IsActive: true}}
	if res := scoreKeywords("promo SlotXGacor demo", regexRule); res.Score != 80 {
		t.Fatalf("expected regex Slot\\S+Gacor to match SlotXGacor, got score=%d", res.Score)
	}
	if res := scoreKeywords("promo Slot Gacor demo", regexRule); res.Score != 0 {
		t.Fatalf("expected regex Slot\\S+Gacor NOT to match Slot Gacor (whitespace), got score=%d", res.Score)
	}
	if res := scoreKeywords("promo slotxgacor demo", regexRule); res.Score != 0 {
		t.Fatalf("expected case-sensitive regex Slot\\S+Gacor NOT to match lowercase slotxgacor, got score=%d", res.Score)
	}

	// page_path validation
	for _, okPath := range []string{"", "/", "/app/index.html", "/a%2Fb"} {
		if _, err := validateBaselinePagePath(okPath); err != nil {
			t.Errorf("expected valid page_path %q, got err=%v", okPath, err)
		}
	}
	for _, badPath := range []string{
		"relative/path",
		"/home?tok=SYNTHETIC_PATH_SECRET",
		"/home#SYNTHETIC_FRAG_SECRET",
		"https://evil.example.invalid/SYNTHETIC",
		"/bad space",
		"/bad%ZZ",
	} {
		if _, err := validateBaselinePagePath(badPath); err == nil {
			t.Errorf("expected invalid page_path %q rejected", badPath)
		}
	}

	// external_domains validation
	for _, okHost := range []string{"cdn.example.invalid", "CDN.EXAMPLE.INVALID.", "sub-1.example.invalid"} {
		if _, err := validateExternalHostname(okHost); err != nil {
			t.Errorf("expected valid hostname %q, got err=%v", okHost, err)
		}
	}
	for _, badHost := range []string{
		"https://evil.example.invalid",
		"evil.example.invalid/SYNTHETIC_DOM_PATH",
		"evil.example.invalid?tok=SYNTHETIC_DOM_Q",
		"evil.example.invalid:8443",
		"user@evil.example.invalid",
		"*.evil.example.invalid",
		"bad_label.example.invalid",
		"SYNTHETIC_SINGLE_LABEL",
		"127.0.0.1",
	} {
		if _, err := validateExternalHostname(badHost); err == nil {
			t.Errorf("expected invalid hostname %q rejected", badHost)
		}
	}
}
