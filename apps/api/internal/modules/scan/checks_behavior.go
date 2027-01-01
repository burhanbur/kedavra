package scan

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/bmafazi/kedavra/apps/api/internal/platform/safefetch"
	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

const (
	maxRedirectInspectHops   = 5
	maxInlineScriptScanBytes = 64 * 1024
	normalBrowserUserAgent   = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36"
	googlebotUserAgent       = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
)

var (
	jsRedirectHrefPattern    = regexp.MustCompile(`(?i)\b(?:window|document|top|self)?\.?location(?:\.href)?\s*=\s*["'](https?://[^"'\s]{1,512})["']`)
	jsRedirectReplacePattern = regexp.MustCompile(`(?i)\blocation\.replace\s*\(\s*["'](https?://[^"'\s]{1,512})["']\s*\)`)
	jsRedirectAssignPattern  = regexp.MustCompile(`(?i)\blocation\.assign\s*\(\s*["'](https?://[^"'\s]{1,512})["']\s*\)`)
)

// RedirectCheck inspects HTTP 3xx hops (without ever dialing foreign origins),
// <meta http-equiv="refresh">, and inline JS redirects to foreign domains.
type RedirectCheck struct{}

func (RedirectCheck) Key() string                   { return "redirect_check" }
func (RedirectCheck) SupportsProfile(_ string) bool { return true }

func (RedirectCheck) Run(ctx context.Context, input CheckInput) CheckResult {
	if input.Client == nil {
		return CheckResult{Status: CheckStatusError, Summary: "HTTP client aman (safefetch) belum tersedia.", Details: marshalJSON(map[string]any{})}
	}
	target := input.ScanRun.TargetURL
	originParsed, err := url.ParseRequestURI(target)
	if err != nil {
		return CheckResult{Status: CheckStatusError, Summary: "URL target tidak valid.", Details: marshalJSON(map[string]any{})}
	}

	noFollowCtx := safefetch.WithRedirectPolicy(ctx, safefetch.RedirectPolicy{
		SameOriginOnly: true,
		NoFollow:       true,
	})

	currentURL := target
	visited := map[string]struct{}{currentURL: {}}
	sameOriginHops := 0
	var lastResp *safefetch.Response
	var findings []FindingCandidate

	for hop := 0; hop <= maxRedirectInspectHops; hop++ {
		resp, fErr := input.Client.Get(noFollowCtx, currentURL)
		if fErr != nil {
			if hop == 0 || len(findings) == 0 {
				return CheckResult{
					Status:  CheckStatusError,
					Summary: "Gagal memeriksa rantai redirect target.",
					Details: marshalJSON(map[string]any{"same_origin_hops": sameOriginHops}),
				}
			}
			return CheckResult{
				Status:   CheckStatusError,
				Summary:  "Pemeriksaan redirect tidak lengkap; temuan yang sudah didapat tetap dicatat.",
				Details:  marshalJSON(map[string]any{"same_origin_hops": sameOriginHops, "incomplete": true}),
				Findings: findings,
			}
		}
		lastResp = resp
		if resp.StatusCode < 300 || resp.StatusCode >= 400 {
			break
		}
		rawLoc := strings.TrimSpace(resp.Headers.Get("Location"))
		if rawLoc == "" {
			break
		}
		curParsed, pErr := url.ParseRequestURI(currentURL)
		if pErr != nil {
			break
		}
		nextParsed, nErr := curParsed.Parse(rawLoc)
		if nErr != nil || (strings.ToLower(nextParsed.Scheme) != "http" && strings.ToLower(nextParsed.Scheme) != "https") || nextParsed.Host == "" {
			findings = append(findings, FindingCandidate{
				RuleCode:         "CROSS_ORIGIN_HTTP_REDIRECT",
				Category:         "redirect",
				Severity:         SeverityMedium,
				Title:            "Header redirect Location tidak valid atau non-HTTP(S)",
				SummaryPlain:     "Server mengirim header Location yang tidak dapat diparse dengan aman atau memakai skema non-HTTP(S).",
				ImpactPlain:      "Berpotensi mengarah ke open redirect atau skema berbahaya bagi pengunjung.",
				RemediationSteps: "Validasi aturan redirect di aplikasi dan konfigurasi web server.",
				OWASPCategory:    strPtr("A01:2025"),
				CWEID:            strPtr("CWE-601"),
				AffectedURL:      strPtr(target),
				Location:         "http_redirect:invalid",
				EvidenceRedacted: marshalJSON(map[string]any{
					"status_code":      resp.StatusCode,
					"hop_count":        hop + 1,
					"invalid_location": true,
				}),
			})
			break
		}

		if !safefetch.SameOrigin(originParsed, nextParsed) {
			if isSameHostHTTPSUpgrade(originParsed, nextParsed) {
				break
			}
			safeOrigin := redactResourceOrigin(nextParsed.String())
			if safeOrigin == "" {
				findings = append(findings, FindingCandidate{
					RuleCode:         "CROSS_ORIGIN_HTTP_REDIRECT",
					Category:         "redirect",
					Severity:         SeverityMedium,
					Title:            "Header redirect Location tidak valid atau non-HTTP(S)",
					SummaryPlain:     "Server mengirim header Location yang tidak dapat diparse dengan aman.",
					ImpactPlain:      "Berpotensi mengarah ke open redirect bagi pengunjung.",
					RemediationSteps: "Validasi aturan redirect di aplikasi dan konfigurasi web server.",
					OWASPCategory:    strPtr("A01:2025"),
					CWEID:            strPtr("CWE-601"),
					AffectedURL:      strPtr(target),
					Location:         "http_redirect:invalid",
					EvidenceRedacted: marshalJSON(map[string]any{
						"status_code":      resp.StatusCode,
						"hop_count":        hop + 1,
						"invalid_location": true,
					}),
				})
				break
			}
			findings = append(findings, FindingCandidate{
				RuleCode:         "CROSS_ORIGIN_HTTP_REDIRECT",
				Category:         "redirect",
				Severity:         SeverityHigh,
				Title:            "Redirect HTTP otomatis menuju domain asing",
				SummaryPlain:     fmt.Sprintf("Halaman mengembalikan HTTP %d yang mengarahkan pengunjung ke origin eksternal %s.", resp.StatusCode, safeOrigin),
				ImpactPlain:      "Redirect asing sering dipakai untuk mengalihkan traffic ke situs judol atau phishing.",
				RemediationSteps: "Periksa rule redirect di .htaccess/Nginx/middleware aplikasi dan hapus target yang tidak resmi.",
				OWASPCategory:    strPtr("A01:2025"),
				CWEID:            strPtr("CWE-601"),
				AffectedURL:      strPtr(safeOrigin),
				Location:         "http_redirect:" + safeOrigin,
				EvidenceRedacted: marshalJSON(map[string]any{
					"status_code":   resp.StatusCode,
					"hop_count":     hop + 1,
					"target_origin": safeOrigin,
				}),
			})
			break
		}

		sameOriginHops++
		nextURL := nextParsed.String()
		if _, looped := visited[nextURL]; looped {
			findings = append(findings, FindingCandidate{
				RuleCode:         "REDIRECT_CHAIN_DETECTED",
				Category:         "redirect",
				Severity:         SeverityMedium,
				Title:            "Terdeteksi redirect loop pada domain yang sama",
				SummaryPlain:     fmt.Sprintf("Rantai redirect berputar kembali setelah %d lompatan.", sameOriginHops),
				ImpactPlain:      "Pengunjung gagal membuka halaman dan dapat mengganggu indeks mesin pencari.",
				RemediationSteps: "Perbaiki konfigurasi redirect pada Nginx/Apache2 atau middleware aplikasi.",
				OWASPCategory:    strPtr("A02:2025"),
				CWEID:            strPtr("CWE-835"),
				AffectedURL:      strPtr(target),
				Location:         "redirect_loop",
				EvidenceRedacted: marshalJSON(map[string]any{
					"hop_count": sameOriginHops,
					"loop":      true,
				}),
			})
			break
		}
		if sameOriginHops > maxRedirectInspectHops {
			findings = append(findings, FindingCandidate{
				RuleCode:         "REDIRECT_CHAIN_DETECTED",
				Category:         "redirect",
				Severity:         SeverityMedium,
				Title:            "Rantai redirect melebihi batas aman (5 lompatan)",
				SummaryPlain:     fmt.Sprintf("Ditemukan lebih dari %d redirect berturut-turut sebelum mencapai halaman akhir.", maxRedirectInspectHops),
				ImpactPlain:      "Memperlambat situs dan menyembunyikan tujuan redirect sebenarnya.",
				RemediationSteps: "Sederhanakan aturan redirect agar langsung menuju URL final.",
				OWASPCategory:    strPtr("A02:2025"),
				CWEID:            strPtr("CWE-601"),
				AffectedURL:      strPtr(target),
				Location:         "redirect_chain",
				EvidenceRedacted: marshalJSON(map[string]any{
					"hop_count": sameOriginHops,
					"exceeded":  true,
				}),
			})
			break
		}
		visited[nextURL] = struct{}{}
		currentURL = nextURL
	}

	if sameOriginHops >= 3 && !hasRuleCode(findings, "REDIRECT_CHAIN_DETECTED") {
		findings = append(findings, FindingCandidate{
			RuleCode:         "REDIRECT_CHAIN_DETECTED",
			Category:         "redirect",
			Severity:         SeverityLow,
			Title:            "Rantai redirect bertingkat terdeteksi",
			SummaryPlain:     fmt.Sprintf("Halaman melakukan %d redirect berurutan pada domain yang sama.", sameOriginHops),
			ImpactPlain:      "Dapat menurunkan performa halaman dan mempersulit audit URL.",
			RemediationSteps: "Arahkan redirect langsung ke URL tujuan akhir.",
			OWASPCategory:    strPtr("A02:2025"),
			CWEID:            strPtr("CWE-601"),
			AffectedURL:      strPtr(target),
			Location:         "redirect_chain",
			EvidenceRedacted: marshalJSON(map[string]any{
				"hop_count": sameOriginHops,
			}),
		})
	}

	if lastResp != nil && lastResp.StatusCode >= 200 && lastResp.StatusCode < 300 && len(lastResp.Body) > 0 {
		findings = append(findings, findHTMLRedirects(currentURL, clampBody(lastResp.Body))...)
	}

	var remoteIP string
	if lastResp != nil {
		remoteIP = lastResp.RemoteIP
	}
	details := marshalJSON(map[string]any{
		"same_origin_hops": sameOriginHops,
		"finding_count":    len(findings),
	})
	if len(findings) == 0 {
		return CheckResult{
			Status:     CheckStatusPassed,
			Summary:    "Tidak ditemukan redirect asing atau rantai redirect berlebih.",
			Details:    details,
			ResolvedIP: remoteIP,
		}
	}
	status := CheckStatusWarning
	for _, fd := range findings {
		if fd.Severity == SeverityHigh || fd.Severity == SeverityCritical {
			status = CheckStatusFailed
			break
		}
	}
	return CheckResult{
		Status:     status,
		Summary:    fmt.Sprintf("Ditemukan %d indikasi redirect mencurigakan atau berantai.", len(findings)),
		Details:    details,
		ResolvedIP: remoteIP,
		Findings:   findings,
	}
}

func isSameHostHTTPSUpgrade(origin, next *url.URL) bool {
	if strings.ToLower(origin.Scheme) != "http" || strings.ToLower(next.Scheme) != "https" {
		return false
	}
	oHost := strings.ToLower(strings.TrimSuffix(origin.Hostname(), "."))
	nHost := strings.ToLower(strings.TrimSuffix(next.Hostname(), "."))
	return oHost != "" && oHost == nHost
}

func hasRuleCode(findings []FindingCandidate, code string) bool {
	for _, f := range findings {
		if f.RuleCode == code {
			return true
		}
	}
	return false
}

func findHTMLRedirects(pageURL string, body []byte) []FindingCandidate {
	base, err := url.ParseRequestURI(pageURL)
	if err != nil {
		return nil
	}
	doc, err := html.Parse(bytes.NewReader(body))
	if err != nil {
		return nil
	}
	var findings []FindingCandidate
	seen := make(map[string]struct{})
	inlineBytes := 0

	walkHTML(doc, func(n *html.Node) {
		if n.Type != html.ElementNode || len(findings) >= 10 {
			return
		}
		if n.DataAtom == atom.Meta {
			httpEquiv, ok := getAttr(n, "http-equiv")
			if !ok || !strings.EqualFold(strings.TrimSpace(httpEquiv), "refresh") {
				return
			}
			content, ok := getAttr(n, "content")
			if !ok {
				return
			}
			delay, rawURL := parseMetaRefresh(content)
			if rawURL == "" {
				return
			}
			refParsed, pErr := base.Parse(rawURL)
			if pErr != nil || safefetch.SameOrigin(base, refParsed) {
				return
			}
			safeOrigin := redactResourceOrigin(refParsed.String())
			if safeOrigin == "" {
				return
			}
			key := "meta|" + safeOrigin
			if _, dup := seen[key]; dup {
				return
			}
			seen[key] = struct{}{}
			findings = append(findings, FindingCandidate{
				RuleCode:         "META_REFRESH_EXTERNAL_REDIRECT",
				Category:         "redirect",
				Severity:         SeverityHigh,
				Title:            "Tag meta refresh mengarahkan ke domain asing",
				SummaryPlain:     fmt.Sprintf("Halaman memuat <meta http-equiv=\"refresh\"> menuju origin eksternal %s.", safeOrigin),
				ImpactPlain:      "Pengunjung dapat dialihkan otomatis ke halaman judol atau phishing tanpa klik.",
				RemediationSteps: "Hapus tag <meta http-equiv=\"refresh\"> yang tidak sah dari template HTML.",
				OWASPCategory:    strPtr("A08:2025"),
				CWEID:            strPtr("CWE-601"),
				AffectedURL:      strPtr(safeOrigin),
				Location:         "meta_refresh:" + safeOrigin,
				EvidenceRedacted: marshalJSON(map[string]any{
					"target_origin": safeOrigin,
					"delay_seconds": delay,
				}),
			})
			return
		}
		if n.DataAtom == atom.Script {
			if _, hasSrc := getAttr(n, "src"); hasSrc {
				return
			}
			if inlineBytes >= maxInlineScriptScanBytes {
				return
			}
			scriptText := nodeText(n)
			if len(scriptText) > maxInlineScriptScanBytes-inlineBytes {
				scriptText = scriptText[:maxInlineScriptScanBytes-inlineBytes]
			}
			inlineBytes += len(scriptText)
			checks := []struct {
				pattern string
				re      *regexp.Regexp
			}{
				{"location_href", jsRedirectHrefPattern},
				{"location_replace", jsRedirectReplacePattern},
				{"location_assign", jsRedirectAssignPattern},
			}
			for _, c := range checks {
				for _, match := range c.re.FindAllStringSubmatch(scriptText, 5) {
					if len(match) < 2 {
						continue
					}
					refParsed, pErr := base.Parse(strings.TrimSpace(match[1]))
					if pErr != nil || safefetch.SameOrigin(base, refParsed) {
						continue
					}
					safeOrigin := redactResourceOrigin(refParsed.String())
					if safeOrigin == "" {
						continue
					}
					key := "js|" + safeOrigin
					if _, dup := seen[key]; dup {
						continue
					}
					seen[key] = struct{}{}
					findings = append(findings, FindingCandidate{
						RuleCode:         "JS_EXTERNAL_REDIRECT",
						Category:         "redirect",
						Severity:         SeverityHigh,
						Title:            "Script inline mengarahkan pengunjung ke domain asing",
						SummaryPlain:     fmt.Sprintf("Ditemukan pola JavaScript redirect (%s) menuju origin eksternal %s.", c.pattern, safeOrigin),
						ImpactPlain:      "Sisipan JS redirect umum digunakan untuk mengalihkan pengunjung ke situs judol/phishing.",
						RemediationSteps: "Periksa file JS/template sumber dan hapus script redirect yang tidak diotorisasi.",
						OWASPCategory:    strPtr("A08:2025"),
						CWEID:            strPtr("CWE-601"),
						AffectedURL:      strPtr(safeOrigin),
						Location:         "js_redirect:" + safeOrigin,
						EvidenceRedacted: marshalJSON(map[string]any{
							"target_origin": safeOrigin,
							"pattern":       c.pattern,
						}),
					})
				}
			}
		}
	})
	return findings
}

func parseMetaRefresh(content string) (delay int, targetURL string) {
	parts := strings.SplitN(strings.TrimSpace(content), ";", 2)
	if d, err := strconv.Atoi(strings.TrimSpace(parts[0])); err == nil && d >= 0 {
		delay = d
	}
	if len(parts) < 2 {
		return delay, ""
	}
	rest := strings.TrimSpace(parts[1])
	lower := strings.ToLower(rest)
	if !strings.HasPrefix(lower, "url=") {
		return delay, ""
	}
	val := strings.TrimSpace(rest[4:])
	val = strings.Trim(val, `"'`)
	return delay, strings.TrimSpace(val)
}

// PageSnapshot captures normalized structural signals used by cloaking_check and baseline_diff.
type PageSnapshot struct {
	PagePath          string
	ContentHash       string
	Title             string
	ExternalDomains   []string
	ScriptSources     []string
	OutboundLinkCount int
	externalOrigins   []string
	plainText         string
}

// ExtractPageSnapshot parses HTML safely (without executing JS) and builds a normalized, redacted snapshot.
func ExtractPageSnapshot(pageURL string, body []byte) (PageSnapshot, error) {
	base, err := url.ParseRequestURI(strings.TrimSpace(pageURL))
	if err != nil {
		return PageSnapshot{}, safefetch.ErrInvalidURL
	}
	doc, err := html.Parse(bytes.NewReader(clampBody(body)))
	if err != nil {
		return PageSnapshot{}, err
	}
	title, visibleText := extractDocumentText(doc)
	normText := strings.ToLower(collapseSpaces(visibleText))
	sum := sha256.Sum256([]byte(normText))

	domainSet := make(map[string]struct{})
	originSet := make(map[string]struct{})
	scriptSet := make(map[string]struct{})
	outboundLinks := 0

	walkHTML(doc, func(n *html.Node) {
		if n.Type != html.ElementNode {
			return
		}
		switch n.DataAtom {
		case atom.A:
			if raw, ok := getAttr(n, "href"); ok {
				if ref, pErr := base.Parse(strings.TrimSpace(raw)); pErr == nil && isHTTPURL(ref) && !safefetch.SameOrigin(base, ref) {
					outboundLinks++
					addDomainAndOrigin(ref, domainSet, originSet)
				}
			}
		case atom.Iframe:
			if raw, ok := getAttr(n, "src"); ok {
				if ref, pErr := base.Parse(strings.TrimSpace(raw)); pErr == nil && isHTTPURL(ref) && !safefetch.SameOrigin(base, ref) {
					addDomainAndOrigin(ref, domainSet, originSet)
				}
			}
		case atom.Form:
			if raw, ok := getAttr(n, "action"); ok {
				if ref, pErr := base.Parse(strings.TrimSpace(raw)); pErr == nil && isHTTPURL(ref) && !safefetch.SameOrigin(base, ref) {
					addDomainAndOrigin(ref, domainSet, originSet)
				}
			}
		case atom.Script:
			if raw, ok := getAttr(n, "src"); ok {
				if ref, pErr := base.Parse(strings.TrimSpace(raw)); pErr == nil && isHTTPURL(ref) && !safefetch.SameOrigin(base, ref) {
					if safeOrigin := redactResourceOrigin(ref.String()); safeOrigin != "" {
						scriptSet[safeOrigin] = struct{}{}
					}
				}
			}
		}
	})

	titleRunes := []rune(sanitizePlainText(title, 255))
	return PageSnapshot{
		PagePath:          baselinePagePath(pageURL),
		ContentHash:       hex.EncodeToString(sum[:]),
		Title:             string(titleRunes),
		ExternalDomains:   sortedLimitedKeys(domainSet, 50),
		ScriptSources:     sortedLimitedKeys(scriptSet, 50),
		OutboundLinkCount: outboundLinks,
		externalOrigins:   sortedLimitedKeys(originSet, 50),
		plainText:         normText,
	}, nil
}

func isHTTPURL(u *url.URL) bool {
	s := strings.ToLower(u.Scheme)
	return (s == "http" || s == "https") && u.Host != ""
}

func addDomainAndOrigin(u *url.URL, domains, origins map[string]struct{}) {
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host != "" {
		domains[host] = struct{}{}
	}
	if safeOrigin := redactResourceOrigin(u.String()); safeOrigin != "" {
		origins[safeOrigin] = struct{}{}
	}
}

func sortedLimitedKeys(set map[string]struct{}, limit int) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	if len(out) > limit {
		return out[:limit]
	}
	return out
}

func setDiff(before, after []string, limit int) []string {
	seen := make(map[string]struct{}, len(before))
	for _, b := range before {
		seen[b] = struct{}{}
	}
	var added []string
	for _, a := range after {
		if _, ok := seen[a]; !ok {
			added = append(added, a)
			if len(added) >= limit {
				break
			}
		}
	}
	return added
}

func wordJaccardSimilarity(a, b string) float64 {
	setA := wordTokenSet(a)
	setB := wordTokenSet(b)
	if len(setA) == 0 && len(setB) == 0 {
		return 1.0
	}
	if len(setA) == 0 || len(setB) == 0 {
		return 0.0
	}
	inter := 0
	for tok := range setA {
		if _, ok := setB[tok]; ok {
			inter++
		}
	}
	union := len(setA) + len(setB) - inter
	if union == 0 {
		return 1.0
	}
	return float64(inter) / float64(union)
}

func wordTokenSet(s string) map[string]struct{} {
	out := make(map[string]struct{})
	for _, tok := range strings.Fields(strings.ToLower(s)) {
		if len(tok) >= 2 && len(out) < 2000 {
			out[tok] = struct{}{}
		}
	}
	return out
}

// CloakingCheck compares normalized responses for a normal browser User-Agent vs Googlebot User-Agent.
type CloakingCheck struct{}

func (CloakingCheck) Key() string { return "cloaking_check" }
func (CloakingCheck) SupportsProfile(profile string) bool {
	return profile == ProfileSafe || profile == ProfileStandard || profile == ProfileActive
}

func (CloakingCheck) Run(ctx context.Context, input CheckInput) CheckResult {
	if input.Client == nil {
		return CheckResult{Status: CheckStatusError, Summary: "HTTP client aman (safefetch) belum tersedia.", Details: marshalJSON(map[string]any{})}
	}
	if input.KeywordRulesError {
		return CheckResult{Status: CheckStatusError, Summary: "Gagal memuat aturan keyword anti-judol untuk uji cloaking.", Details: marshalJSON(map[string]any{})}
	}
	if _, ok := input.Client.(requestDoer); !ok {
		return CheckResult{Status: CheckStatusSkipped, Summary: "HTTP client belum mendukung header User-Agent kustom.", Details: marshalJSON(map[string]any{})}
	}
	target := input.ScanRun.TargetURL
	normalResp, err := safeDoWithUserAgent(ctx, input.Client, target, normalBrowserUserAgent)
	if err != nil {
		summary := "Gagal mengambil respons User-Agent standar untuk uji cloaking."
		if isCrossOriginErr(err) {
			summary = "Redirect lintas origin ditolak saat uji cloaking."
		}
		return CheckResult{Status: CheckStatusError, Summary: summary, Details: marshalJSON(map[string]any{})}
	}
	botResp, err := safeDoWithUserAgent(ctx, input.Client, target, googlebotUserAgent)
	if err != nil {
		summary := "Gagal mengambil respons User-Agent Googlebot untuk uji cloaking."
		if isCrossOriginErr(err) {
			summary = "Redirect lintas origin ditolak saat uji cloaking Googlebot."
		}
		return CheckResult{Status: CheckStatusError, Summary: summary, Details: marshalJSON(map[string]any{})}
	}

	if !isComparableHTMLResponse(normalResp) || !isComparableHTMLResponse(botResp) {
		return CheckResult{
			Status:  CheckStatusError,
			Summary: "Respons browser standar atau Googlebot tidak layak dibandingkan untuk uji cloaking.",
			Details: marshalJSON(map[string]any{
				"normal_status": normalResp.StatusCode,
				"bot_status":    botResp.StatusCode,
			}),
		}
	}

	normalSnap, err := ExtractPageSnapshot(target, normalResp.Body)
	if err != nil {
		return CheckResult{Status: CheckStatusError, Summary: "Gagal memparsing HTML respons browser standar.", Details: marshalJSON(map[string]any{})}
	}
	botSnap, err := ExtractPageSnapshot(target, botResp.Body)
	if err != nil {
		return CheckResult{Status: CheckStatusError, Summary: "Gagal memparsing HTML respons Googlebot.", Details: marshalJSON(map[string]any{})}
	}

	similarity := wordJaccardSimilarity(normalSnap.plainText, botSnap.plainText)
	titleChanged := strings.ToLower(strings.TrimSpace(normalSnap.Title)) != strings.ToLower(strings.TrimSpace(botSnap.Title))
	newOrigins := setDiff(normalSnap.externalOrigins, botSnap.externalOrigins, 10)
	normalScore := scoreKeywords(normalSnap.Title+" "+normalSnap.plainText, input.KeywordRules)
	botScore := scoreKeywords(botSnap.Title+" "+botSnap.plainText, input.KeywordRules)
	scoreDelta := botScore.Score - normalScore.Score

	cloaked := false
	severity := SeverityMedium
	switch {
	case scoreDelta >= 90 || (scoreDelta > 0 && len(newOrigins) > 0):
		cloaked = true
		severity = SeverityCritical
	case scoreDelta >= 65 || (len(newOrigins) > 0 && similarity < 0.50):
		cloaked = true
		severity = SeverityHigh
	case normalResp.StatusCode == 200 && botResp.StatusCode == 200 && titleChanged && similarity < 0.40:
		cloaked = true
		severity = SeverityMedium
	}

	simRounded := float64(int(similarity*100+0.5)) / 100
	details := marshalJSON(map[string]any{
		"normal_status":        normalResp.StatusCode,
		"bot_status":           botResp.StatusCode,
		"title_changed":        titleChanged,
		"similarity":           simRounded,
		"normal_keyword_score": normalScore.Score,
		"bot_keyword_score":    botScore.Score,
		"new_external_count":   len(newOrigins),
	})
	if !cloaked {
		return CheckResult{
			Status:     CheckStatusPassed,
			Summary:    fmt.Sprintf("Tidak terdeteksi cloaking Googlebot (kemiripan konten %.2f).", simRounded),
			Details:    details,
			ResolvedIP: normalResp.RemoteIP,
		}
	}

	status := CheckStatusWarning
	if severity == SeverityHigh || severity == SeverityCritical {
		status = CheckStatusFailed
	}
	return CheckResult{
		Status:     status,
		Summary:    "Terdeteksi perbedaan mencurigakan antara respons pengunjung biasa dan Googlebot (indikasi cloaking).",
		Details:    details,
		ResolvedIP: normalResp.RemoteIP,
		Findings: []FindingCandidate{{
			RuleCode:         "CLOAKING_DETECTED",
			Category:         "cloaking",
			Severity:         severity,
			Title:            "Indikasi Googlebot cloaking pada halaman",
			SummaryPlain:     "Website menampilkan konten berbeda kepada Googlebot dibanding pengunjung biasa.",
			ImpactPlain:      "Teknik cloaking sering dipakai untuk menyembunyikan halaman judol agar hanya diindeks Google.",
			RemediationSteps: "Periksa file index.php/.htaccess/middleware terhadap kondisi User-Agent Googlebot, bersihkan kode sisipan, dan rotasi kredensial.",
			OWASPCategory:    strPtr("A08:2025"),
			CWEID:            strPtr("CWE-94"),
			AffectedURL:      strPtr(target),
			Location:         "cloaking:googlebot",
			EvidenceRedacted: marshalJSON(map[string]any{
				"normal_status":        normalResp.StatusCode,
				"bot_status":           botResp.StatusCode,
				"normal_text_hash":     normalSnap.ContentHash,
				"bot_text_hash":        botSnap.ContentHash,
				"title_changed":        titleChanged,
				"normal_title_hash":    hashNormalizedText(normalSnap.Title),
				"bot_title_hash":       hashNormalizedText(botSnap.Title),
				"normal_title_len":     len([]rune(collapseSpaces(normalSnap.Title))),
				"bot_title_len":        len([]rune(collapseSpaces(botSnap.Title))),
				"similarity":           simRounded,
				"normal_keyword_score": normalScore.Score,
				"bot_keyword_score":    botScore.Score,
				"new_external_origins": newOrigins,
				"bot_matched_count":    len(botScore.Matches),
			}),
		}},
	}
}

// BaselineDiffCheck compares a normalized page snapshot against the approved page_baselines row.
type BaselineDiffCheck struct{}

func (BaselineDiffCheck) Key() string                   { return "baseline_diff" }
func (BaselineDiffCheck) SupportsProfile(_ string) bool { return true }

func (BaselineDiffCheck) Run(ctx context.Context, input CheckInput) CheckResult {
	if input.Client == nil {
		return CheckResult{Status: CheckStatusError, Summary: "HTTP client aman (safefetch) belum tersedia.", Details: marshalJSON(map[string]any{})}
	}
	if input.BaselineError {
		return CheckResult{Status: CheckStatusError, Summary: "Gagal memuat baseline halaman dari database.", Details: marshalJSON(map[string]any{})}
	}
	if input.ApprovedBaseline == nil {
		return CheckResult{Status: CheckStatusSkipped, Summary: "Belum ada baseline yang disetujui untuk halaman ini.", Details: marshalJSON(map[string]any{})}
	}
	target := input.ScanRun.TargetURL
	resp, err := safeFetchSameOrigin(ctx, input.Client, target, "")
	if err != nil {
		summary := "Gagal mengambil halaman target untuk perbandingan baseline."
		if isCrossOriginErr(err) {
			summary = "Redirect lintas origin ditolak saat membandingkan baseline."
		}
		return CheckResult{Status: CheckStatusError, Summary: summary, Details: marshalJSON(map[string]any{})}
	}
	current, err := ExtractPageSnapshot(target, resp.Body)
	if err != nil {
		return CheckResult{Status: CheckStatusError, Summary: "Gagal memparsing HTML untuk perbandingan baseline.", Details: marshalJSON(map[string]any{})}
	}

	base := input.ApprovedBaseline
	baseTitle := ""
	if base.Title != nil {
		baseTitle = *base.Title
	}
	baseDomains := unmarshalNormalizedDomains(base.ExternalDomains)
	baseScripts := unmarshalNormalizedOrigins(base.ScriptSources)

	hashChanged := current.ContentHash != base.ContentHash
	titleChanged := strings.ToLower(collapseSpaces(current.Title)) != strings.ToLower(collapseSpaces(baseTitle))
	addedDomains := setDiff(baseDomains, current.ExternalDomains, 10)
	addedScripts := setDiff(baseScripts, current.ScriptSources, 10)
	linkDelta := current.OutboundLinkCount - base.OutboundLinkCount
	linkSurge := linkDelta >= 5 || (base.OutboundLinkCount > 0 && current.OutboundLinkCount >= base.OutboundLinkCount*2 && linkDelta >= 3)

	changed := hashChanged || titleChanged || len(addedDomains) > 0 || len(addedScripts) > 0 || linkSurge
	details := marshalJSON(map[string]any{
		"page_path":        current.PagePath,
		"hash_changed":     hashChanged,
		"title_changed":    titleChanged,
		"added_domains":    len(addedDomains),
		"added_scripts":    len(addedScripts),
		"link_surge":       linkSurge,
		"baseline_matches": !changed,
	})
	if !changed {
		return CheckResult{
			Status:     CheckStatusPassed,
			Summary:    "Halaman masih cocok dengan baseline yang disetujui.",
			Details:    details,
			ResolvedIP: resp.RemoteIP,
		}
	}

	severity := SeverityMedium
	status := CheckStatusWarning
	if len(addedScripts) > 0 || len(addedDomains) > 0 {
		severity = SeverityHigh
		status = CheckStatusFailed
	}
	if titleChanged && (len(addedScripts) > 0 || len(addedDomains) > 0) {
		severity = SeverityCritical
		status = CheckStatusFailed
	}

	return CheckResult{
		Status:     status,
		Summary:    "Terdeteksi perubahan halaman dibanding baseline yang disetujui.",
		Details:    details,
		ResolvedIP: resp.RemoteIP,
		Findings: []FindingCandidate{{
			RuleCode:         "BASELINE_CHANGED",
			Category:         "defacement",
			Severity:         severity,
			Title:            "Perubahan halaman terdeteksi terhadap baseline disetujui",
			SummaryPlain:     "Judul, hash konten, script eksternal, atau domain tujuan keluar berubah dari baseline resmi.",
			ImpactPlain:      "Perubahan tanpa rencana rilis dapat menandakan defacement atau injeksi spam/script berbahaya.",
			RemediationSteps: "Verifikasi apakah perubahan berasal dari rilis resmi. Jika tidak, kembalikan dari backup bersih dan audit akses server; jika resmi, perbarui baseline.",
			OWASPCategory:    strPtr("A08:2025"),
			CWEID:            strPtr("CWE-494"),
			AffectedURL:      strPtr(target),
			Location:         "baseline:" + current.PagePath,
			EvidenceRedacted: marshalJSON(map[string]any{
				"page_path":               current.PagePath,
				"baseline_hash":           base.ContentHash,
				"current_hash":            current.ContentHash,
				"title_changed":           titleChanged,
				"baseline_title_hash":     hashNormalizedText(baseTitle),
				"current_title_hash":      hashNormalizedText(current.Title),
				"baseline_title_len":      len([]rune(collapseSpaces(baseTitle))),
				"current_title_len":       len([]rune(collapseSpaces(current.Title))),
				"added_domains":           addedDomains,
				"added_script_origins":    addedScripts,
				"baseline_outbound_links": base.OutboundLinkCount,
				"current_outbound_links":  current.OutboundLinkCount,
			}),
		}},
	}
}

func unmarshalNormalizedDomains(raw json.RawMessage) []string {
	var items []string
	if len(raw) == 0 || json.Unmarshal(raw, &items) != nil {
		return nil
	}
	set := make(map[string]struct{}, len(items))
	for _, item := range items {
		trimmed := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(item), "."))
		if trimmed != "" {
			set[trimmed] = struct{}{}
		}
	}
	return sortedLimitedKeys(set, 50)
}

func unmarshalNormalizedOrigins(raw json.RawMessage) []string {
	var items []string
	if len(raw) == 0 || json.Unmarshal(raw, &items) != nil {
		return nil
	}
	set := make(map[string]struct{}, len(items))
	for _, item := range items {
		if safeOrigin := redactResourceOrigin(item); safeOrigin != "" {
			set[safeOrigin] = struct{}{}
		}
	}
	return sortedLimitedKeys(set, 50)
}

func isComparableHTMLResponse(resp *safefetch.Response) bool {
	if resp == nil || resp.StatusCode != http.StatusOK || len(bytes.TrimSpace(resp.Body)) == 0 {
		return false
	}
	ct := strings.TrimSpace(resp.Headers.Get("Content-Type"))
	if ct == "" {
		return true
	}
	mediaType, _, err := mime.ParseMediaType(ct)
	if err != nil {
		mediaType = strings.ToLower(strings.TrimSpace(strings.SplitN(ct, ";", 2)[0]))
	} else {
		mediaType = strings.ToLower(mediaType)
	}
	return mediaType == "text/html" || mediaType == "application/xhtml+xml"
}
