package scan

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/bmafazi/kedavra/apps/api/internal/platform/safefetch"
	"github.com/google/uuid"
)

func defaultKeywordRuleModels() []KeywordRule {
	defs := DefaultKeywordRules()
	rules := make([]KeywordRule, 0, len(defs))
	for _, d := range defs {
		rules = append(rules, KeywordRule{
			ID:        uuid.New(),
			Keyword:   d.Keyword,
			MatchType: d.MatchType,
			Category:  d.Category,
			Weight:    d.Weight,
			IsActive:  true,
		})
	}
	return rules
}

type uaMapFetcher struct {
	byUA map[string]*safefetch.Response
	errs map[string]error
}

func (f *uaMapFetcher) Get(_ context.Context, rawURL string) (*safefetch.Response, error) {
	if r, ok := f.byUA[rawURL]; ok {
		return r, nil
	}
	return &safefetch.Response{StatusCode: http.StatusNotFound, FinalURL: rawURL, Headers: http.Header{}}, nil
}

func (f *uaMapFetcher) Do(_ context.Context, req *http.Request) (*safefetch.Response, error) {
	ua := req.Header.Get("User-Agent")
	key := req.URL.String() + "|bot"
	if !strings.Contains(strings.ToLower(ua), "googlebot") {
		key = req.URL.String() + "|normal"
	}
	if f.errs != nil {
		if err, ok := f.errs[key]; ok {
			return nil, err
		}
	}
	if r, ok := f.byUA[key]; ok {
		return r, nil
	}
	return f.Get(req.Context(), req.URL.String())
}

func TestJudolContentScoringAndFalsePositiveResistance(t *testing.T) {
	rules := defaultKeywordRuleModels()

	// Single mention in an educational/news article stays below threshold (95 < 100)
	newsFetcher := &mapFetcher{responses: map[string]*safefetch.Response{
		"https://news.example.test/": {
			StatusCode: 200,
			FinalURL:   "https://news.example.test/",
			Body:       []byte(`<html><head><title>Berita Edukasi</title></head><body><p>Artikel pencegahan bahaya situs judi online di sekolah dan kampus.</p></body></html>`),
		},
	}}
	newsIn := CheckInput{
		Asset:        AssetTarget{ID: uuid.New(), BaseURL: "https://news.example.test/", Hostname: "news.example.test"},
		ScanRun:      ScanRun{ID: uuid.New(), TargetURL: "https://news.example.test/", Profile: ProfileSafe},
		Client:       newsFetcher,
		KeywordRules: rules,
	}
	newsRes := JudolContentCheck{}.Run(context.Background(), newsIn)
	if newsRes.Status != CheckStatusPassed || len(newsRes.Findings) != 0 {
		t.Fatalf("expected news article below threshold to pass without findings, got status=%s findings=%+v", newsRes.Status, newsRes.Findings)
	}

	// Repetition of a single low-weight word must NOT multiply score
	repFetcher := &mapFetcher{responses: map[string]*safefetch.Response{
		"https://rep.example.test/": {
			StatusCode: 200,
			FinalURL:   "https://rep.example.test/",
			Body:       []byte(`<html><body><p>maxwin maxwin maxwin maxwin maxwin</p></body></html>`),
		},
	}}
	repIn := newsIn
	repIn.ScanRun.TargetURL = "https://rep.example.test/"
	repIn.Client = repFetcher
	if res := (JudolContentCheck{}).Run(context.Background(), repIn); res.Status != CheckStatusPassed || len(res.Findings) != 0 {
		t.Fatalf("expected repeated single keyword deduplicated (65 < 100), got %+v", res)
	}

	// Multiple weighted spam markers trigger critical finding with sanitized snippet
	spamFetcher := &mapFetcher{responses: map[string]*safefetch.Response{
		"https://spam.example.test/": {
			StatusCode: 200,
			FinalURL:   "https://spam.example.test/",
			Body:       []byte(`<html><head><title>SYNTHETIC_PLAIN_TITLE</title></head><body><p>SYNTHETIC_PLAIN_BODY <b>slot gacor</b> maxwin sbobet password=SYNTHETIC_PW_SECRET https://evil.example.invalid/x?tok=SYNTHETIC_TOK_SECRET</p></body></html>`),
		},
	}}
	spamIn := newsIn
	spamIn.ScanRun.TargetURL = "https://spam.example.test/"
	spamIn.Client = spamFetcher
	spamRes := JudolContentCheck{}.Run(context.Background(), spamIn)
	if spamRes.Status != CheckStatusFailed || len(spamRes.Findings) != 1 || spamRes.Findings[0].Severity != SeverityCritical {
		t.Fatalf("expected critical JUDOL_CONTENT_DETECTED, got status=%s findings=%+v", spamRes.Status, spamRes.Findings)
	}
	ev := string(spamRes.Findings[0].EvidenceRedacted)
	for _, needle := range []string{"SYNTHETIC_PLAIN_TITLE", "SYNTHETIC_PLAIN_BODY", "SYNTHETIC_PW_SECRET", "SYNTHETIC_TOK_SECRET", "<b>", "</b>", "evil.example.invalid", "snippet_plain"} {
		if strings.Contains(ev, needle) {
			t.Fatalf("evidence leaked unsanitized value %q: %s", needle, ev)
		}
	}

	// DB error loading rules returns error (no false passed / auto-resolve)
	errIn := newsIn
	errIn.KeywordRules = nil
	errIn.KeywordRulesError = true
	if res := (JudolContentCheck{}).Run(context.Background(), errIn); res.Status != CheckStatusError {
		t.Fatalf("expected CheckStatusError when KeywordRulesError=true, got %+v", res)
	}
}

func TestHiddenLinksRedactionAndSameOriginIgnored(t *testing.T) {
	f := &mapFetcher{responses: map[string]*safefetch.Response{
		"https://site.example.test/": {
			StatusCode: 200,
			FinalURL:   "https://site.example.test/",
			Body: []byte(`<html><body>
				<div style="display:none">
					<a href="/internal-menu">menu</a>
					<a href="https://u:SYNTHETIC_H_USER@spam.example.invalid/SYNTHETIC_H_PATH?tok=SYNTHETIC_H_QUERY#SYNTHETIC_H_FRAG">slot gacor</a>
					<a href="https://bad%ZZSYNTHETIC_H_RAW/x">broken</a>
				</div>
				<iframe src="https://ads.example.invalid/SYNTHETIC_IF_PATH?k=SYNTHETIC_IF_QUERY" style="opacity:0"></iframe>
			</body></html>`),
		},
	}}
	in := CheckInput{
		Asset:        AssetTarget{ID: uuid.New(), BaseURL: "https://site.example.test/", Hostname: "site.example.test"},
		ScanRun:      ScanRun{ID: uuid.New(), TargetURL: "https://site.example.test/", Profile: ProfileSafe},
		Client:       f,
		KeywordRules: defaultKeywordRuleModels(),
	}
	res := HiddenLinksCheck{}.Run(context.Background(), in)
	if res.Status != CheckStatusFailed || len(res.Findings) != 2 {
		t.Fatalf("expected 2 hidden external findings (same-origin & malformed dropped), got status=%s findings=%+v", res.Status, res.Findings)
	}
	for _, fd := range res.Findings {
		blob := *fd.AffectedURL + " " + fd.Location + " " + string(fd.EvidenceRedacted)
		for _, secret := range []string{"SYNTHETIC_H_USER", "SYNTHETIC_H_PATH", "SYNTHETIC_H_QUERY", "SYNTHETIC_H_FRAG", "SYNTHETIC_H_RAW", "SYNTHETIC_IF_PATH", "SYNTHETIC_IF_QUERY"} {
			if strings.Contains(blob, secret) {
				t.Fatalf("hidden link finding leaked %q: %s", secret, blob)
			}
		}
	}
}

func TestRedirectCheckChainLoopUpgradeMetaJSAndRedaction(t *testing.T) {
	// 1. 3-hop same-origin chain -> REDIRECT_CHAIN_DETECTED (low/warning)
	chain := &mapFetcher{responses: map[string]*safefetch.Response{
		"https://chain.example.test/":     {StatusCode: 302, FinalURL: "https://chain.example.test/", Headers: http.Header{"Location": {"/h1"}}},
		"https://chain.example.test/h1":   {StatusCode: 302, FinalURL: "https://chain.example.test/h1", Headers: http.Header{"Location": {"/h2"}}},
		"https://chain.example.test/h2":   {StatusCode: 302, FinalURL: "https://chain.example.test/h2", Headers: http.Header{"Location": {"/done"}}},
		"https://chain.example.test/done": {StatusCode: 200, FinalURL: "https://chain.example.test/done", Body: []byte(`<html><body>ok</body></html>`)},
	}}
	res := RedirectCheck{}.Run(context.Background(), CheckInput{
		ScanRun: ScanRun{TargetURL: "https://chain.example.test/"},
		Client:  chain,
	})
	if res.Status != CheckStatusWarning || len(res.Findings) != 1 || res.Findings[0].RuleCode != "REDIRECT_CHAIN_DETECTED" {
		t.Fatalf("expected REDIRECT_CHAIN_DETECTED warning, got %+v", res)
	}

	// 2. Benign same-host http -> https upgrade does NOT trigger finding
	upgrade := &mapFetcher{responses: map[string]*safefetch.Response{
		"http://ok.example.test/": {StatusCode: 301, FinalURL: "http://ok.example.test/", Headers: http.Header{"Location": {"https://ok.example.test/"}}},
	}}
	if upRes := (RedirectCheck{}).Run(context.Background(), CheckInput{
		ScanRun: ScanRun{TargetURL: "http://ok.example.test/"},
		Client:  upgrade,
	}); upRes.Status != CheckStatusPassed || len(upRes.Findings) != 0 {
		t.Fatalf("expected benign http->https same-host upgrade to pass, got %+v", upRes)
	}

	// 3. Meta refresh + inline JS redirects redacted to origin only
	htmlRedir := &mapFetcher{responses: map[string]*safefetch.Response{
		"https://html.example.test/": {
			StatusCode: 200,
			FinalURL:   "https://html.example.test/",
			Body: []byte(`<html><head><meta http-equiv="refresh" content="0; url=https://u:SYNTHETIC_M_USER@meta.example.invalid/SYNTHETIC_M_PATH?tok=SYNTHETIC_M_Q"></head>` +
				`<body><script>window.location.href = "https://u:SYNTHETIC_J_USER@js.example.invalid/SYNTHETIC_J_PATH?k=SYNTHETIC_J_Q";</script></body></html>`),
		},
	}}
	hr := RedirectCheck{}.Run(context.Background(), CheckInput{
		ScanRun: ScanRun{TargetURL: "https://html.example.test/"},
		Client:  htmlRedir,
	})
	if hr.Status != CheckStatusFailed || len(hr.Findings) != 2 {
		t.Fatalf("expected 2 HTML/JS redirect findings, got status=%s findings=%+v", hr.Status, hr.Findings)
	}
	for _, fd := range hr.Findings {
		blob := *fd.AffectedURL + " " + string(fd.EvidenceRedacted)
		for _, s := range []string{"SYNTHETIC_M_USER", "SYNTHETIC_M_PATH", "SYNTHETIC_M_Q", "SYNTHETIC_J_USER", "SYNTHETIC_J_PATH", "SYNTHETIC_J_Q"} {
			if strings.Contains(blob, s) {
				t.Fatalf("HTML/JS redirect leaked %q: %s", s, blob)
			}
		}
	}

	// 4. Malformed Location header stores invalid_location=true without raw value
	mal := &mapFetcher{responses: map[string]*safefetch.Response{
		"https://mal.example.test/": {StatusCode: 302, FinalURL: "https://mal.example.test/", Headers: http.Header{"Location": {"javascript:SYNTHETIC_BAD_LOC"}}},
	}}
	mr := RedirectCheck{}.Run(context.Background(), CheckInput{
		ScanRun: ScanRun{TargetURL: "https://mal.example.test/"},
		Client:  mal,
	})
	if len(mr.Findings) != 1 || strings.Contains(string(mr.Findings[0].EvidenceRedacted), "SYNTHETIC_BAD_LOC") || !strings.Contains(string(mr.Findings[0].EvidenceRedacted), `"invalid_location":true`) {
		t.Fatalf("expected sanitized invalid_location finding, got %+v", mr)
	}
}

func TestCloakingCheckAndBaselineDiff(t *testing.T) {
	rules := defaultKeywordRuleModels()

	// Cloaking error on bot request must return CheckStatusError (no auto-resolve)
	errBot := &uaMapFetcher{
		byUA: map[string]*safefetch.Response{
			"https://c.example.test/|normal": {StatusCode: 200, FinalURL: "https://c.example.test/", Body: []byte(`<html><body>normal</body></html>`)},
		},
		errs: map[string]error{"https://c.example.test/|bot": errors.New("timeout")},
	}
	if res := (CloakingCheck{}).Run(context.Background(), CheckInput{
		ScanRun:      ScanRun{TargetURL: "https://c.example.test/", Profile: ProfileSafe},
		Client:       errBot,
		KeywordRules: rules,
	}); res.Status != CheckStatusError {
		t.Fatalf("expected CheckStatusError on failed bot fetch, got %+v", res)
	}
	if (CloakingCheck{}).SupportsProfile(ProfilePassive) {
		t.Fatal("cloaking_check should skip on passive profile")
	}
	if res := (CloakingCheck{}).Run(context.Background(), CheckInput{
		ScanRun:           ScanRun{TargetURL: "https://c.example.test/", Profile: ProfileSafe},
		Client:            errBot,
		KeywordRulesError: true,
	}); res.Status != CheckStatusError {
		t.Fatalf("expected CheckStatusError when KeywordRulesError=true in cloaking_check, got %+v", res)
	}
	for _, tc := range []struct {
		name string
		resp *safefetch.Response
	}{
		{"bot_429", &safefetch.Response{StatusCode: 429, FinalURL: "https://c.example.test/", Headers: http.Header{"Content-Type": {"text/html"}}, Body: []byte("<html>rate limited</html>")}},
		{"bot_json", &safefetch.Response{StatusCode: 200, FinalURL: "https://c.example.test/", Headers: http.Header{"Content-Type": {"application/json"}}, Body: []byte(`{"ok":true}`)}},
		{"bot_empty", &safefetch.Response{StatusCode: 200, FinalURL: "https://c.example.test/", Headers: http.Header{"Content-Type": {"text/html"}}, Body: []byte("   ")}},
	} {
		nonComp := &uaMapFetcher{byUA: map[string]*safefetch.Response{
			"https://c.example.test/|normal": {StatusCode: 200, FinalURL: "https://c.example.test/", Headers: http.Header{"Content-Type": {"text/html"}}, Body: []byte("<html><title>Normal</title><body>ok</body></html>")},
			"https://c.example.test/|bot":    tc.resp,
		}}
		if res := (CloakingCheck{}).Run(context.Background(), CheckInput{
			ScanRun: ScanRun{TargetURL: "https://c.example.test/", Profile: ProfileSafe}, Client: nonComp, KeywordRules: rules,
		}); res.Status != CheckStatusError {
			t.Fatalf("%s: expected CheckStatusError for non-comparable response, got %+v", tc.name, res)
		}
	}

	// BaselineDiff: normalized whitespace matches, no baseline skips, added script with query secret is redacted
	snap, err := ExtractPageSnapshot("https://b.example.test/", []byte(`<html><head><title>SYNTHETIC_BASE_TITLE</title><script src="https://cdn.example.invalid/app.js"></script></head><body><p>Halo  Dunia</p></body></html>`))
	if err != nil {
		t.Fatalf("ExtractPageSnapshot: %v", err)
	}
	title := snap.Title
	domainsJSON, _ := json.Marshal(snap.ExternalDomains)
	scriptsJSON, _ := json.Marshal(snap.ScriptSources)
	approved := PageBaseline{
		PagePath:          "/",
		ContentHash:       snap.ContentHash,
		Title:             &title,
		ExternalDomains:   domainsJSON,
		ScriptSources:     scriptsJSON,
		OutboundLinkCount: snap.OutboundLinkCount,
		IsApproved:        true,
	}

	// Identical normalized content passes
	sameFetcher := &mapFetcher{responses: map[string]*safefetch.Response{
		"https://b.example.test/": {
			StatusCode: 200,
			FinalURL:   "https://b.example.test/",
			Body:       []byte("<html><head><title>  SYNTHETIC_BASE_TITLE </title><script src=\"https://cdn.example.invalid/app.js?v=2\"></script></head><body><p>Halo\n\tDunia</p></body></html>"),
		},
	}}
	if res := (BaselineDiffCheck{}).Run(context.Background(), CheckInput{
		ScanRun:          ScanRun{TargetURL: "https://b.example.test/"},
		Client:           sameFetcher,
		ApprovedBaseline: &approved,
	}); res.Status != CheckStatusPassed {
		t.Fatalf("expected normalized baseline match to pass, got %+v", res)
	}

	// Missing baseline skips cleanly
	if res := (BaselineDiffCheck{}).Run(context.Background(), CheckInput{
		ScanRun: ScanRun{TargetURL: "https://b.example.test/"},
		Client:  sameFetcher,
	}); res.Status != CheckStatusSkipped {
		t.Fatalf("expected skipped when no approved baseline, got %+v", res)
	}

	// Modified title + injected script with secret query -> critical BASELINE_CHANGED, origin redacted
	changedFetcher := &mapFetcher{responses: map[string]*safefetch.Response{
		"https://b.example.test/": {
			StatusCode: 200,
			FinalURL:   "https://b.example.test/",
			Body:       []byte(`<html><head><title>SYNTHETIC_CUR_TITLE</title><script src="https://u:SYNTHETIC_B_USER@evil.example.invalid/SYNTHETIC_B_PATH.js?tok=SYNTHETIC_B_QUERY"></script></head><body><p>Defaced</p></body></html>`),
		},
	}}
	changedRes := BaselineDiffCheck{}.Run(context.Background(), CheckInput{
		ScanRun:          ScanRun{TargetURL: "https://b.example.test/"},
		Client:           changedFetcher,
		ApprovedBaseline: &approved,
	})
	if changedRes.Status != CheckStatusFailed || len(changedRes.Findings) != 1 || changedRes.Findings[0].Severity != SeverityCritical {
		t.Fatalf("expected critical BASELINE_CHANGED, got %+v", changedRes)
	}
	ev := string(changedRes.Findings[0].EvidenceRedacted)
	for _, s := range []string{"SYNTHETIC_BASE_TITLE", "SYNTHETIC_CUR_TITLE", "baseline_title_plain", "current_title_plain", "SYNTHETIC_B_USER", "SYNTHETIC_B_PATH", "SYNTHETIC_B_QUERY"} {
		if strings.Contains(ev, s) {
			t.Fatalf("baseline diff evidence leaked %q: %s", s, ev)
		}
	}
	if !strings.Contains(ev, `"https://evil.example.invalid"`) {
		t.Fatalf("expected origin-only added_script_origins, got %s", ev)
	}
}
