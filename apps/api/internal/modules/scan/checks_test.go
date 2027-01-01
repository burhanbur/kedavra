package scan

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/bmafazi/kedavra/apps/api/internal/platform/safefetch"
	"github.com/google/uuid"
)

type mapFetcher struct {
	responses map[string]*safefetch.Response
	lastReq   *http.Request
}

func (m *mapFetcher) Get(_ context.Context, rawURL string) (*safefetch.Response, error) {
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
			Body:       []byte(`<html><head><link rel="stylesheet" href="http://assets.example.invalid/app.css?tok=secret"></head><body><img src="https://ok.example.invalid/a.png"></body></html>`),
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
	if len(mcRes.Findings) != 1 || strings.Contains(string(mcRes.Findings[0].EvidenceRedacted), "tok=secret") {
		t.Fatalf("expected 1 redacted mixed content finding, got %+v", mcRes.Findings)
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
			Headers:    http.Header{"Content-Type": []string{"application/zip"}},
			Body:       []byte("PKdummy"),
		},
		"https://exp.example.test/": {
			StatusCode: 500,
			FinalURL:   "https://exp.example.test/",
			Headers:    http.Header{"Content-Type": []string{"text/html"}},
			Body:       []byte(`<html><head><title>Index of /</title><script src="https://cdn.example.invalid/a.js"></script><script src="https://cdn.example.invalid/b.js" integrity="sha384-abc"></script><script src="/local.js"></script></head><body>Fatal error: secret_internal_path.php on line 42</body></html>`),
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
	if len(expRes.Findings) != 4 {
		t.Fatalf("expected 4 exposed path findings, got %+v", expRes.Findings)
	}
	for _, fd := range expRes.Findings {
		ev := string(fd.EvidenceRedacted)
		if strings.Contains(ev, "top-secret-password-value") || strings.Contains(ev, "secret-branch-name") || strings.Contains(ev, "PKdummy") {
			t.Fatalf("raw secret/body leaked in %s evidence: %s", fd.RuleCode, ev)
		}
	}

	dirRes := DirectoryListingCheck{}.Run(context.Background(), in)
	if len(dirRes.Findings) != 1 || dirRes.Findings[0].RuleCode != "DIRECTORY_LISTING_ENABLED" {
		t.Fatalf("expected directory listing finding, got %+v", dirRes)
	}

	sriRes := SRIIntegrityCheck{}.Run(context.Background(), in)
	if len(sriRes.Findings) != 1 || !strings.Contains(string(sriRes.Findings[0].EvidenceRedacted), "cdn.example.invalid/a.js") {
		t.Fatalf("expected only external non-SRI script flagged, got %+v", sriRes.Findings)
	}

	errRes := VerboseErrorsCheck{}.Run(context.Background(), in)
	if len(errRes.Findings) != 1 || strings.Contains(string(errRes.Findings[0].EvidenceRedacted), "secret_internal_path") {
		t.Fatalf("expected redacted verbose error finding, got %+v", errRes.Findings)
	}
}
