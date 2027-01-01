package scan

import (
	"bytes"
	"context"
	"fmt"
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
	judolScoreThresholdWarning  = 100
	judolScoreThresholdHigh     = 160
	judolScoreThresholdCritical = 220
	maxMatchedKeywordsStored    = 10
	maxKeywordRegexLen          = 128
	maxHiddenFindings           = 10
)

type matchedKeyword struct {
	Keyword  string `json:"keyword"`
	Category string `json:"category"`
	Weight   int    `json:"weight"`
}

type keywordScoreResult struct {
	Score      int
	Matches    []matchedKeyword
	Categories []string
	FirstPos   int
}

func scoreKeywords(text string, rules []KeywordRule) keywordScoreResult {
	lower := strings.ToLower(collapseSpaces(text))
	if lower == "" || len(rules) == 0 {
		return keywordScoreResult{FirstPos: -1}
	}
	res := keywordScoreResult{FirstPos: -1}
	catSet := make(map[string]struct{})
	seenRule := make(map[string]struct{})

	for _, rule := range rules {
		if !rule.IsActive || rule.Weight <= 0 {
			continue
		}
		kw := strings.ToLower(strings.TrimSpace(rule.Keyword))
		if kw == "" {
			continue
		}
		dedupKey := rule.MatchType + "|" + rule.Category + "|" + kw
		if _, dup := seenRule[dedupKey]; dup {
			continue
		}
		matched := false
		pos := -1
		switch rule.MatchType {
		case MatchSubstring:
			if idx := strings.Index(lower, kw); idx >= 0 {
				matched = true
				pos = idx
			}
		case MatchWord:
			if containsWord(lower, kw) {
				matched = true
				pos = strings.Index(lower, kw)
			}
		case MatchRegex:
			if len(kw) <= maxKeywordRegexLen {
				if re, err := regexp.Compile(kw); err == nil {
					if loc := re.FindStringIndex(lower); loc != nil {
						matched = true
						pos = loc[0]
					}
				}
			}
		}
		if !matched {
			continue
		}
		seenRule[dedupKey] = struct{}{}
		res.Score += rule.Weight
		catSet[rule.Category] = struct{}{}
		res.Matches = append(res.Matches, matchedKeyword{
			Keyword:  kw,
			Category: rule.Category,
			Weight:   rule.Weight,
		})
		if pos >= 0 && (res.FirstPos < 0 || pos < res.FirstPos) {
			res.FirstPos = pos
		}
	}

	sort.Slice(res.Matches, func(i, j int) bool {
		if res.Matches[i].Weight != res.Matches[j].Weight {
			return res.Matches[i].Weight > res.Matches[j].Weight
		}
		return res.Matches[i].Keyword < res.Matches[j].Keyword
	})
	for c := range catSet {
		res.Categories = append(res.Categories, c)
	}
	sort.Strings(res.Categories)
	return res
}

func extractSnippetAround(plainText string, bytePos int, maxRunes int) string {
	collapsed := collapseSpaces(plainText)
	if collapsed == "" {
		return ""
	}
	if bytePos > 0 {
		// Map normalized byte offset to a rune window centered around the first match.
		lower := strings.ToLower(collapsed)
		if bytePos > len(lower) {
			bytePos = len(lower)
		}
		runes := []rune(collapsed)
		approx := len([]rune(lower[:bytePos]))
		start := approx - 30
		if start < 0 {
			start = 0
		}
		end := start + maxRunes
		if end > len(runes) {
			end = len(runes)
		}
		return sanitizePlainText(string(runes[start:end]), maxRunes)
	}
	return sanitizePlainText(collapsed, maxRunes)
}

// JudolContentCheck scores visible/meta HTML text against weighted keyword_rules
// to flag likely judi online, SEO spam, or phishing pages with low false positives.
type JudolContentCheck struct{}

func (JudolContentCheck) Key() string                   { return "judol_content" }
func (JudolContentCheck) SupportsProfile(_ string) bool { return true }

func (JudolContentCheck) Run(ctx context.Context, input CheckInput) CheckResult {
	if input.Client == nil {
		return CheckResult{Status: CheckStatusError, Summary: "HTTP client aman (safefetch) belum tersedia.", Details: marshalJSON(map[string]any{})}
	}
	if input.KeywordRulesError {
		return CheckResult{Status: CheckStatusError, Summary: "Gagal memuat aturan keyword anti-judol dari database.", Details: marshalJSON(map[string]any{})}
	}
	if len(input.KeywordRules) == 0 {
		return CheckResult{Status: CheckStatusSkipped, Summary: "Belum ada aturan keyword anti-judol aktif.", Details: marshalJSON(map[string]any{})}
	}
	target := input.ScanRun.TargetURL
	resp, err := safeFetchSameOrigin(ctx, input.Client, target, "")
	if err != nil {
		summary := "Gagal memeriksa konten anti-judol pada target."
		if isCrossOriginErr(err) {
			summary = "Redirect lintas origin ditolak saat memeriksa konten anti-judol."
		}
		return CheckResult{Status: CheckStatusError, Summary: summary, Details: marshalJSON(map[string]any{})}
	}
	doc, err := html.Parse(bytes.NewReader(clampBody(resp.Body)))
	if err != nil {
		return CheckResult{Status: CheckStatusError, Summary: "Gagal mengurai HTML halaman target.", Details: marshalJSON(map[string]any{})}
	}
	title, text := extractDocumentText(doc)
	combined := strings.TrimSpace(title + " " + text)
	scored := scoreKeywords(combined, input.KeywordRules)
	details := marshalJSON(map[string]any{
		"score":           scored.Score,
		"threshold":       judolScoreThresholdWarning,
		"matched_count":   len(scored.Matches),
		"categories":      scored.Categories,
		"below_threshold": scored.Score < judolScoreThresholdWarning,
	})
	if scored.Score < judolScoreThresholdWarning {
		return CheckResult{
			Status:     CheckStatusPassed,
			Summary:    fmt.Sprintf("Tidak terdeteksi indikasi kuat judol/spam (skor %d/%d).", scored.Score, judolScoreThresholdWarning),
			Details:    details,
			ResolvedIP: resp.RemoteIP,
		}
	}

	severity := SeverityMedium
	status := CheckStatusWarning
	summary := fmt.Sprintf("Terdeteksi indikasi konten judol/spam (skor %d).", scored.Score)
	if scored.Score >= judolScoreThresholdCritical {
		severity = SeverityCritical
		status = CheckStatusFailed
		summary = fmt.Sprintf("Terdeteksi kuat konten judol/spam (skor %d).", scored.Score)
	} else if scored.Score >= judolScoreThresholdHigh {
		severity = SeverityHigh
		status = CheckStatusFailed
		summary = fmt.Sprintf("Terdeteksi konten judol/spam (skor %d).", scored.Score)
	}

	storedMatches := scored.Matches
	if len(storedMatches) > maxMatchedKeywordsStored {
		storedMatches = storedMatches[:maxMatchedKeywordsStored]
	}
	snippet := extractSnippetAround(combined, scored.FirstPos, 120)
	return CheckResult{
		Status:     status,
		Summary:    summary,
		Details:    details,
		ResolvedIP: resp.RemoteIP,
		Findings: []FindingCandidate{{
			RuleCode:         "JUDOL_CONTENT_DETECTED",
			Category:         "judol",
			Severity:         severity,
			Title:            "Indikasi sisipan konten judol atau spam pada halaman",
			SummaryPlain:     fmt.Sprintf("Skor kata kunci mencurigakan mencapai %d dari ambang %d (%d frasa unik cocok).", scored.Score, judolScoreThresholdWarning, len(scored.Matches)),
			ImpactPlain:      "Pengunjung dapat diarahkan ke situs judi online/phishing dan reputasi domain di Google berisiko jatuh.",
			RemediationSteps: "Periksa file template, plugin/theme, database post, dan akses akun admin/FTP/SSH; bersihkan sisipan spam dan rotasi kredensial.",
			OWASPCategory:    strPtr("A08:2025"),
			CWEID:            strPtr("CWE-94"),
			AffectedURL:      strPtr(target),
			Location:         "content",
			EvidenceRedacted: marshalJSON(map[string]any{
				"score":            scored.Score,
				"threshold":        judolScoreThresholdWarning,
				"matched_count":    len(scored.Matches),
				"categories":       scored.Categories,
				"matched_keywords": storedMatches,
				"snippet_plain":    snippet,
			}),
		}},
	}
}

// HiddenLinksCheck detects CSS/HTML-hidden external links and iframes often used for SEO spam injection.
type HiddenLinksCheck struct{}

func (HiddenLinksCheck) Key() string                   { return "hidden_links" }
func (HiddenLinksCheck) SupportsProfile(_ string) bool { return true }

type hiddenHit struct {
	Tag            string
	SafeOrigin     string
	Reason         string
	KeywordMatched bool
}

func (HiddenLinksCheck) Run(ctx context.Context, input CheckInput) CheckResult {
	if input.Client == nil {
		return CheckResult{Status: CheckStatusError, Summary: "HTTP client aman (safefetch) belum tersedia.", Details: marshalJSON(map[string]any{})}
	}
	target := input.ScanRun.TargetURL
	resp, err := safeFetchSameOrigin(ctx, input.Client, target, "")
	if err != nil {
		summary := "Gagal memeriksa tautan tersembunyi pada target."
		if isCrossOriginErr(err) {
			summary = "Redirect lintas origin ditolak saat memeriksa tautan tersembunyi."
		}
		return CheckResult{Status: CheckStatusError, Summary: summary, Details: marshalJSON(map[string]any{})}
	}
	hits := findHiddenExternalLinks(target, clampBody(resp.Body), input.KeywordRules)
	if len(hits) == 0 {
		return CheckResult{
			Status:     CheckStatusPassed,
			Summary:    "Tidak ditemukan link atau iframe eksternal tersembunyi.",
			Details:    marshalJSON(map[string]any{"hidden_external_count": 0}),
			ResolvedIP: resp.RemoteIP,
		}
	}

	findings := make([]FindingCandidate, 0, len(hits))
	status := CheckStatusWarning
	for _, h := range hits {
		ruleCode := "HIDDEN_EXTERNAL_LINK"
		title := "Ditemukan tautan eksternal tersembunyi"
		severity := SeverityMedium
		if h.Tag == "iframe" {
			ruleCode = "HIDDEN_EXTERNAL_IFRAME"
			title = "Ditemukan iframe eksternal tersembunyi"
			severity = SeverityHigh
			status = CheckStatusFailed
		} else if h.KeywordMatched || h.Reason == "offscreen" || h.Reason == "font_size_tiny" || h.Reason == "opacity_zero" {
			severity = SeverityHigh
			status = CheckStatusFailed
		}
		findings = append(findings, FindingCandidate{
			RuleCode:         ruleCode,
			Category:         "judol",
			Severity:         severity,
			Title:            title,
			SummaryPlain:     fmt.Sprintf("Elemen <%s> menuju origin eksternal disembunyikan dengan teknik %s.", h.Tag, h.Reason),
			ImpactPlain:      "Teknik ini sering dipakai untuk menyuntikkan backlink judol/SEO spam tanpa terlihat admin.",
			RemediationSteps: "Hapus link/iframe yang tidak dikenal dari template atau database, lalu audit perubahan file dan plugin terbaru.",
			OWASPCategory:    strPtr("A08:2025"),
			CWEID:            strPtr("CWE-451"),
			AffectedURL:      strPtr(h.SafeOrigin),
			Location:         h.Tag + ":" + h.SafeOrigin,
			EvidenceRedacted: marshalJSON(map[string]any{
				"tag":             h.Tag,
				"reason":          h.Reason,
				"resource_origin": h.SafeOrigin,
				"keyword_matched": h.KeywordMatched,
			}),
		})
	}
	return CheckResult{
		Status:     status,
		Summary:    fmt.Sprintf("Ditemukan %d link/iframe eksternal tersembunyi.", len(findings)),
		Details:    marshalJSON(map[string]any{"hidden_external_count": len(findings)}),
		ResolvedIP: resp.RemoteIP,
		Findings:   findings,
	}
}

func findHiddenExternalLinks(pageURL string, body []byte, rules []KeywordRule) []hiddenHit {
	base, err := url.ParseRequestURI(pageURL)
	if err != nil {
		return nil
	}
	doc, err := html.Parse(bytes.NewReader(body))
	if err != nil {
		return nil
	}
	var hits []hiddenHit
	seen := make(map[string]struct{})
	var walk func(n *html.Node, inheritedReason string)
	walk = func(n *html.Node, inheritedReason string) {
		if len(hits) >= maxHiddenFindings {
			return
		}
		reason := inheritedReason
		if n.Type == html.ElementNode {
			if n.DataAtom == atom.Script || n.DataAtom == atom.Style {
				return
			}
			if own := detectHiddenReason(n); own != "" {
				reason = own
			}
			if reason != "" && (n.DataAtom == atom.A || n.DataAtom == atom.Iframe) {
				attrName := "href"
				if n.DataAtom == atom.Iframe {
					attrName = "src"
				}
				if rawRef, ok := getAttr(n, attrName); ok {
					if refParsed, pErr := base.Parse(strings.TrimSpace(rawRef)); pErr == nil {
						scheme := strings.ToLower(refParsed.Scheme)
						if (scheme == "http" || scheme == "https") && !safefetch.SameOrigin(base, refParsed) {
							safeOrigin := redactResourceOrigin(refParsed.String())
							if safeOrigin != "" {
								key := n.Data + "|" + safeOrigin
								if _, dup := seen[key]; !dup {
									seen[key] = struct{}{}
									anchorText := ""
									if n.DataAtom == atom.A {
										anchorText = nodeText(n)
									}
									kwMatched := false
									if len(rules) > 0 {
										sample := strings.ToLower(strings.TrimSpace(refParsed.Hostname() + " " + anchorText))
										kwMatched = scoreKeywords(sample, rules).Score > 0
									}
									hits = append(hits, hiddenHit{
										Tag:            n.Data,
										SafeOrigin:     safeOrigin,
										Reason:         reason,
										KeywordMatched: kwMatched,
									})
								}
							}
						}
					}
				}
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c, reason)
		}
	}
	walk(doc, "")
	return hits
}

func detectHiddenReason(n *html.Node) string {
	if _, ok := getAttr(n, "hidden"); ok {
		return "hidden_attr"
	}
	if n.DataAtom == atom.Iframe {
		if isTinyDimension(n, "width") || isTinyDimension(n, "height") {
			return "tiny_iframe"
		}
	}
	style, ok := getAttr(n, "style")
	if !ok {
		return ""
	}
	for _, decl := range strings.Split(style, ";") {
		parts := strings.SplitN(decl, ":", 2)
		if len(parts) != 2 {
			continue
		}
		prop := strings.ToLower(strings.TrimSpace(parts[0]))
		val := strings.ToLower(strings.TrimSpace(parts[1]))
		val = strings.TrimSpace(strings.TrimSuffix(val, "!important"))
		switch prop {
		case "display":
			if val == "none" {
				return "display_none"
			}
		case "visibility":
			if val == "hidden" || val == "collapse" {
				return "visibility_hidden"
			}
		case "opacity":
			if f, err := strconv.ParseFloat(val, 64); err == nil && f <= 0.01 {
				return "opacity_zero"
			}
		case "font-size":
			if isTinyFontSize(val) {
				return "font_size_tiny"
			}
		case "left", "top", "text-indent":
			if isNegativeOffscreen(val) {
				return "offscreen"
			}
		}
	}
	return ""
}

func isTinyDimension(n *html.Node, attr string) bool {
	val, ok := getAttr(n, attr)
	if !ok {
		return false
	}
	trimmed := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(val)), "px")
	num, err := strconv.Atoi(strings.TrimSpace(trimmed))
	return err == nil && num >= 0 && num <= 1
}

func isTinyFontSize(val string) bool {
	if val == "0" {
		return true
	}
	for _, unit := range []string{"px", "pt", "em", "rem", "%"} {
		if strings.HasSuffix(val, unit) {
			numStr := strings.TrimSpace(strings.TrimSuffix(val, unit))
			if f, err := strconv.ParseFloat(numStr, 64); err == nil && f >= 0 && f <= 1 {
				return true
			}
		}
	}
	return false
}

func isNegativeOffscreen(val string) bool {
	if !strings.HasPrefix(val, "-") {
		return false
	}
	trimmed := strings.TrimSuffix(val, "px")
	num, err := strconv.ParseFloat(strings.TrimSpace(trimmed), 64)
	return err == nil && num <= -500
}

func nodeText(n *html.Node) string {
	var b strings.Builder
	walkHTML(n, func(cur *html.Node) {
		if cur.Type == html.TextNode {
			b.WriteByte(' ')
			b.WriteString(cur.Data)
		}
	})
	return collapseSpaces(b.String())
}
