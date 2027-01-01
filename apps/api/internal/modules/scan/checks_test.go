package scan

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/bmafazi/kedavra/apps/api/internal/platform/safefetch"
	"github.com/google/uuid"
)

type mapFetcher struct {
	responses map[string]*safefetch.Response
	errs      map[string]error
	lastReq   *http.Request
}

func (m *mapFetcher) Get(_ context.Context, rawURL string) (*safefetch.Response, error) {
	if m.errs != nil {
		if err, ok := m.errs[rawURL]; ok {
			return nil, err
		}
	}
	if r, ok := m.responses[rawURL]; ok {
		return r, nil
	}
	return &safefetch.Response{StatusCode: http.StatusNotFound, FinalURL: rawURL, Headers: http.Header{}}, nil
}

func (m *mapFetcher) Do(_ context.Context, req *http.Request) (*safefetch.Response, error) {
	m.lastReq = req
	return m.Get(req.Context(), req.URL.String())
}

func TestTLSCertAndMixedContentChecks(t *testing.T) {
	// Expired cert & weak TLS 1.1 on HTTPS
	expired := &x509.Certificate{NotAfter: time.Now().UTC().Add(-24 * time.Hour)}
	f := &mapFetcher{responses: map[string]*safefetch.Response{
		"https://secure.example.test/": {
			StatusCode: 200,
			FinalURL:   "https://secure.example.test/",
			Headers:    http.Header{},
			Body: []byte(`<html><head>` +
				`<link rel="stylesheet" href="http://u:SYNTHETIC_MC_USER@assets.example.invalid/SYNTHETIC_MC_PATH/app.css?tok=SYNTHETIC_MC_QUERY#SYNTHETIC_MC_FRAG">` +
				`<script src="http://bad%ZZSYNTHETIC_MC_RAW/x.js"></script>` +
				`</head><body><img src="https://ok.example.invalid/a.png"></body></html>`),
			TLS: &tls.ConnectionState{
				Version:          tls.VersionTLS11,
				CipherSuite:      tls.TLS_RSA_WITH_RC4_128_SHA,
				PeerCertificates: []*x509.Certificate{expired},
			},
		},
	}}
	in := CheckInput{
		Asset:   AssetTarget{ID: uuid.New(), BaseURL: "https://secure.example.test/", Hostname: "secure.example.test", Environment: "production"},
		ScanRun: ScanRun{ID: uuid.New(), TargetURL: "https://secure.example.test/"},
		Client:  f,
	}

	tlsRes := TLSCertCheck{}.Run(context.Background(), in)
	if len(tlsRes.Findings) != 3 {
		t.Fatalf("expected 3 TLS findings (version, cipher, expired), got %+v", tlsRes.Findings)
	}

	mcRes := MixedContentCheck{}.Run(context.Background(), in)
	if len(mcRes.Findings) != 1 {
		t.Fatalf("expected 1 redacted mixed content finding (unparseable URL dropped), got %+v", mcRes.Findings)
	}
	mcFinding := mcRes.Findings[0]
	if mcFinding.AffectedURL == nil || *mcFinding.AffectedURL != "http://assets.example.invalid" {
		t.Fatalf("expected origin-only AffectedURL, got %v", mcFinding.AffectedURL)
	}
	if mcFinding.Location != "link:http://assets.example.invalid" {
		t.Fatalf("expected origin-only Location, got %q", mcFinding.Location)
	}
	combined := *mcFinding.AffectedURL + " " + mcFinding.Location + " " + string(mcFinding.EvidenceRedacted)
	for _, needle := range []string{"SYNTHETIC_MC_USER", "SYNTHETIC_MC_PATH", "SYNTHETIC_MC_QUERY", "SYNTHETIC_MC_FRAG", "SYNTHETIC_MC_RAW", "resource_url"} {
		if strings.Contains(combined, needle) {
			t.Fatalf("mixed content finding leaked %q: %s", needle, combined)
		}
	}
	if !strings.Contains(string(mcFinding.EvidenceRedacted), `"resource_origin":"http://assets.example.invalid"`) {
		t.Fatalf("expected resource_origin in evidence, got %s", mcFinding.EvidenceRedacted)
	}

	// HTTP target flags TLS_NOT_HTTPS and skips mixed_content
	inHTTP := in
	inHTTP.ScanRun.TargetURL = "http://plain.example.test/"
	if res := (TLSCertCheck{}).Run(context.Background(), inHTTP); res.Status != CheckStatusFailed || res.Findings[0].RuleCode != "TLS_NOT_HTTPS" {
		t.Fatalf("expected TLS_NOT_HTTPS, got %+v", res)
	}
	if res := (MixedContentCheck{}).Run(context.Background(), inHTTP); res.Status != CheckStatusSkipped {
		t.Fatalf("expected mixed_content skipped on http, got %+v", res)
	}
}

func TestHeadersCookiesAndCORSChecks(t *testing.T) {
	f := &mapFetcher{responses: map[string]*safefetch.Response{
		"https://app.example.test/": {
			StatusCode: 200,
			FinalURL:   "https://app.example.test/",
			Headers: http.Header{
				"Set-Cookie":                       []string{"SESSIONID=super-secret-cookie-value; Path=/"},
				"Access-Control-Allow-Origin":      []string{"https://cors-probe.example.invalid"},
				"Access-Control-Allow-Credentials": []string{"true"},
			},
		},
	}}
	in := CheckInput{
		Asset:   AssetTarget{ID: uuid.New(), BaseURL: "https://app.example.test/", Hostname: "app.example.test", Environment: "production"},
		ScanRun: ScanRun{ID: uuid.New(), TargetURL: "https://app.example.test/"},
		Client:  f,
	}

	hRes := SecurityHeadersCheck{}.Run(context.Background(), in)
	if len(hRes.Findings) != 6 {
		t.Fatalf("expected 6 missing header findings on HTTPS, got %d (%+v)", len(hRes.Findings), hRes.Findings)
	}

	cRes := CookieFlagsCheck{}.Run(context.Background(), in)
	if len(cRes.Findings) != 3 {
		t.Fatalf("expected 3 cookie flag findings, got %+v", cRes.Findings)
	}
	for _, fd := range cRes.Findings {
		if strings.Contains(string(fd.EvidenceRedacted), "super-secret-cookie-value") {
			t.Fatalf("cookie value leaked in evidence: %s", fd.EvidenceRedacted)
		}
	}

	corsRes := CORSPolicyCheck{}.Run(context.Background(), in)
	if len(corsRes.Findings) != 1 || corsRes.Findings[0].RuleCode != "CORS_REFLECTED_WITH_CREDENTIALS" || corsRes.Findings[0].Severity != SeverityCritical {
		t.Fatalf("expected critical reflected CORS with creds, got %+v", corsRes.Findings)
	}
	if f.lastReq == nil || f.lastReq.Header.Get("Origin") != "https://cors-probe.example.invalid" {
		t.Fatal("expected CORSPolicyCheck to send safe Origin probe header via Do")
	}
}

func TestExposureRedactionAndContentChecks(t *testing.T) {
	f := &mapFetcher{responses: map[string]*safefetch.Response{
		"https://exp.example.test/.env": {
			StatusCode: 200,
			FinalURL:   "https://exp.example.test/.env",
			Headers:    http.Header{"Content-Type": []string{"text/plain"}},
			Body:       []byte("APP_ENV=production\nDB_PASSWORD=top-secret-password-value\n# comment\n"),
		},
		"https://exp.example.test/.git/HEAD": {
			StatusCode: 200,
			FinalURL:   "https://exp.example.test/.git/HEAD",
			Headers:    http.Header{"Content-Type": []string{"text/plain"}},
			Body:       []byte("ref: refs/heads/secret-branch-name\n"),
		},
		"https://exp.example.test/phpinfo.php": {
			StatusCode: 200,
			FinalURL:   "https://exp.example.test/phpinfo.php",
			Headers:    http.Header{"Content-Type": []string{"text/html"}},
			Body:       []byte("<html><title>phpinfo()</title></html>"),
		},
		"https://exp.example.test/backup.zip": {
			StatusCode: 200,
			FinalURL:   "https://exp.example.test/backup.zip",
			Headers:    http.Header{"Content-Type": []string{"application/zip; name=SYNTHETIC_CT_SECRET; boundary=SYNTHETIC_CT_BOUNDARY"}},
			Body:       []byte("PKdummy"),
		},
		"https://exp.example.test/": {
			StatusCode: 500,
			FinalURL:   "https://exp.example.test/",
			Headers:    http.Header{"Content-Type": []string{"text/html"}},
			Body: []byte(`<html><head><title>Index of /</title>` +
				`<script src="https://u:SYNTHETIC_SRI_USER@cdn.example.invalid/SYNTHETIC_SRI_PATH/a.js?tok=SYNTHETIC_SRI_QUERY#SYNTHETIC_SRI_FRAG"></script>` +
				`<script src="https://bad%ZZSYNTHETIC_SRI_RAW/x.js"></script>` +
				`<script src="https://cdn.example.invalid/b.js" integrity="sha384-abc"></script>` +
				`<script src="/local.js"></script>` +
				`</head><body>Fatal error: secret_internal_path.php on line 42</body></html>`),
		},
	}}
	in := CheckInput{
		Asset:   AssetTarget{ID: uuid.New(), BaseURL: "https://exp.example.test/", Hostname: "exp.example.test", Environment: "production"},
		ScanRun: ScanRun{ID: uuid.New(), TargetURL: "https://exp.example.test/", Profile: ProfileSafe},
		Client:  f,
	}

	// Passive skips exposed_paths & directory_listing
	if (ExposedPathsCheck{}).SupportsProfile(ProfilePassive) || (DirectoryListingCheck{}).SupportsProfile(ProfilePassive) {
		t.Fatal("passive profile must not enable exposed_paths or directory_listing")
	}

	expRes := ExposedPathsCheck{}.Run(context.Background(), in)
	if expRes.Status != CheckStatusFailed || len(expRes.Findings) != 4 {
		t.Fatalf("expected failed status and 4 exposed path findings, got status=%s findings=%+v", expRes.Status, expRes.Findings)
	}
	for _, fd := range expRes.Findings {
		ev := string(fd.EvidenceRedacted)
		if strings.Contains(ev, "top-secret-password-value") || strings.Contains(ev, "secret-branch-name") || strings.Contains(ev, "PKdummy") ||
			strings.Contains(ev, "SYNTHETIC_CT_SECRET") || strings.Contains(ev, "SYNTHETIC_CT_BOUNDARY") {
			t.Fatalf("raw secret/body/content-type leaked in %s evidence: %s", fd.RuleCode, ev)
		}
		if fd.RuleCode == "EXPOSED_BACKUP_FILE" {
			if strings.Contains(ev, `"content_type":`) || !strings.Contains(ev, `"content_type_kind":"archive"`) {
				t.Fatalf("expected safe content_type_kind=archive without raw content_type, got %s", ev)
			}
		}
	}

	dirRes := DirectoryListingCheck{}.Run(context.Background(), in)
	if len(dirRes.Findings) != 1 || dirRes.Findings[0].RuleCode != "DIRECTORY_LISTING_ENABLED" {
		t.Fatalf("expected directory listing finding, got %+v", dirRes)
	}

	sriRes := SRIIntegrityCheck{}.Run(context.Background(), in)
	if len(sriRes.Findings) != 1 {
		t.Fatalf("expected only 1 external non-SRI script flagged (unparseable URL dropped), got %+v", sriRes.Findings)
	}
	sriFinding := sriRes.Findings[0]
	if sriFinding.AffectedURL == nil || *sriFinding.AffectedURL != "https://cdn.example.invalid" {
		t.Fatalf("expected origin-only AffectedURL, got %v", sriFinding.AffectedURL)
	}
	if sriFinding.Location != "script:https://cdn.example.invalid" {
		t.Fatalf("expected origin-only Location, got %q", sriFinding.Location)
	}
	sriCombined := *sriFinding.AffectedURL + " " + sriFinding.Location + " " + string(sriFinding.EvidenceRedacted)
	for _, needle := range []string{"SYNTHETIC_SRI_USER", "SYNTHETIC_SRI_PATH", "SYNTHETIC_SRI_QUERY", "SYNTHETIC_SRI_FRAG", "SYNTHETIC_SRI_RAW", "resource_url"} {
		if strings.Contains(sriCombined, needle) {
			t.Fatalf("SRI finding leaked %q: %s", needle, sriCombined)
		}
	}
	if !strings.Contains(string(sriFinding.EvidenceRedacted), `"resource_origin":"https://cdn.example.invalid"`) {
		t.Fatalf("expected resource_origin in SRI evidence, got %s", sriFinding.EvidenceRedacted)
	}

	errRes := VerboseErrorsCheck{}.Run(context.Background(), in)
	if len(errRes.Findings) != 1 || strings.Contains(string(errRes.Findings[0].EvidenceRedacted), "secret_internal_path") {
		t.Fatalf("expected redacted verbose error finding, got %+v", errRes.Findings)
	}
}

func TestExposedPathsIncompleteCoverageReturnsErrorAndKeepsFindings(t *testing.T) {
	f := &mapFetcher{
		errs: map[string]error{
			"https://partial.example.test/.env": errors.New("probe timeout"),
		},
		responses: map[string]*safefetch.Response{
			"https://partial.example.test/.git/HEAD": {
				StatusCode: 200,
				FinalURL:   "https://partial.example.test/.git/HEAD",
				Headers:    http.Header{"Content-Type": []string{"text/plain"}},
				Body:       []byte("ref: refs/heads/main\n"),
			},
		},
	}
	in := CheckInput{
		Asset:   AssetTarget{ID: uuid.New(), BaseURL: "https://partial.example.test/", Hostname: "partial.example.test", Environment: "production"},
		ScanRun: ScanRun{ID: uuid.New(), TargetURL: "https://partial.example.test/", Profile: ProfileSafe},
		Client:  f,
	}

	res := ExposedPathsCheck{}.Run(context.Background(), in)
	if res.Status != CheckStatusError {
		t.Fatalf("expected error status on incomplete probe coverage, got %s (%s)", res.Status, res.Summary)
	}
	if len(res.Findings) != 1 || res.Findings[0].RuleCode != "EXPOSED_GIT_HEAD" {
		t.Fatalf("expected positive EXPOSED_GIT_HEAD finding preserved, got %+v", res.Findings)
	}
	var details map[string]any
	if err := json.Unmarshal(res.Details, &details); err != nil {
		t.Fatalf("unmarshal details: %v", err)
	}
	if details["incomplete"] != true || details["paths_checked"] != float64(4) || details["paths_total"] != float64(5) || details["exposed_count"] != float64(1) {
		t.Fatalf("unexpected details on incomplete run: %+v", details)
	}
}

func TestRedactResourceOriginAndClassifyBackupContentType(t *testing.T) {
	originCases := []struct {
		raw  string
		want string
	}{
		{"https://user:SYNTHETIC@cdn.example.invalid:8443/path/a.js?k=SYNTHETIC#SYNTHETIC", "https://cdn.example.invalid:8443"},
		{"HTTP://Assets.Example.Invalid/a.css", "http://assets.example.invalid"},
		{"http://bad%ZZSYNTHETIC/a.js", ""},
		{"http://", ""},
		{"ftp://cdn.example.invalid/a.js", ""},
		{"javascript:alert(1)", ""},
	}
	for _, tc := range originCases {
		if got := redactResourceOrigin(tc.raw); got != tc.want {
			t.Errorf("redactResourceOrigin(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}

	ctCases := []struct {
		raw  string
		want string
	}{
		{"application/zip; name=SYNTHETIC_CT_SECRET", "archive"},
		{"application/x-tar", "archive"},
		{"application/sql; charset=utf-8; note=SYNTHETIC_CT_SECRET", "sql"},
		{"application/octet-stream; filename=SYNTHETIC_CT_SECRET", "binary"},
		{"text/plain; token=SYNTHETIC_CT_SECRET", "other"},
		{"not/a valid header; token=SYNTHETIC_CT_SECRET", "other"},
		{"", "other"},
	}
	for _, tc := range ctCases {
		if got := classifyBackupContentType(tc.raw); got != tc.want {
			t.Errorf("classifyBackupContentType(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}
}
