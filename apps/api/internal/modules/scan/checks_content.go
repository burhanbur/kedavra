package scan

import (
	"bytes"
	"context"
	"fmt"
	"net/url"
	"strings"

	"github.com/bmafazi/kedavra/apps/api/internal/platform/safefetch"
	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

// SRIIntegrityCheck flags cross-origin <script>/<link rel="stylesheet"> tags lacking SRI (A08:2025).
type SRIIntegrityCheck struct{}

func (SRIIntegrityCheck) Key() string                   { return "sri_integrity" }
func (SRIIntegrityCheck) SupportsProfile(_ string) bool { return true }

func (SRIIntegrityCheck) Run(ctx context.Context, input CheckInput) CheckResult {
	if input.Client == nil {
		return CheckResult{Status: CheckStatusError, Summary: "HTTP client aman (safefetch) belum tersedia.", Details: marshalJSON(map[string]any{})}
	}
	target := input.ScanRun.TargetURL
	resp, err := safeFetchSameOrigin(ctx, input.Client, target, "")
	if err != nil {
		return CheckResult{Status: CheckStatusError, Summary: "Gagal memuat halaman untuk cek SRI.", Details: marshalJSON(map[string]any{})}
	}
	missing := findMissingSRIRefs(target, resp.Body)
	if len(missing) == 0 {
		return CheckResult{Status: CheckStatusPassed, Summary: "Seluruh aset eksternal memiliki atribut integrity (SRI).", Details: marshalJSON(map[string]any{"missing_count": 0}), ResolvedIP: resp.RemoteIP}
	}
	findings := make([]FindingCandidate, 0, len(missing))
	for _, ref := range missing {
		safeOrigin := redactResourceOrigin(ref.URL)
		if safeOrigin == "" {
			continue
		}
		findings = append(findings, FindingCandidate{
			RuleCode:         "MISSING_SRI_INTEGRITY",
			Category:         "integrity",
			Severity:         SeverityLow,
			Title:            fmt.Sprintf("Aset eksternal <%s> belum memakai SRI", ref.Tag),
			SummaryPlain:     "Script atau stylesheet dari domain luar dimuat tanpa verifikasi hash integritas.",
			ImpactPlain:      "Jika CDN pihak ketiga disusupi, kode berbahaya dapat ikut dieksekusi di website.",
			RemediationSteps: "Tambahkan atribut integrity=\"sha384-...\" dan crossorigin=\"anonymous\", atau host library sendiri secara lokal.",
			OWASPCategory:    strPtr("A08:2025"),
			CWEID:            strPtr("CWE-353"),
			AffectedURL:      strPtr(safeOrigin),
			Location:         ref.Tag + ":" + safeOrigin,
			EvidenceRedacted: marshalJSON(map[string]any{"tag": ref.Tag, "resource_origin": safeOrigin}),
		})
	}
	return CheckResult{
		Status:     CheckStatusWarning,
		Summary:    fmt.Sprintf("Ditemukan %d aset eksternal tanpa SRI.", len(findings)),
		Details:    marshalJSON(map[string]any{"missing_count": len(findings)}),
		ResolvedIP: resp.RemoteIP,
		Findings:   findings,
	}
}

func findMissingSRIRefs(pageURL string, body []byte) []htmlRef {
	base, err := url.ParseRequestURI(pageURL)
	if err != nil {
		return nil
	}
	doc, err := html.Parse(bytes.NewReader(body))
	if err != nil {
		return nil
	}
	var out []htmlRef
	seen := make(map[string]struct{})
	walkHTML(doc, func(n *html.Node) {
		if n.Type != html.ElementNode || len(out) >= 10 {
			return
		}
		var rawRef string
		switch n.DataAtom {
		case atom.Script:
			val, ok := getAttr(n, "src")
			if !ok {
				return
			}
			rawRef = val
		case atom.Link:
			rel, ok := getAttr(n, "rel")
			if !ok || !strings.Contains(strings.ToLower(rel), "stylesheet") {
				return
			}
			href, ok := getAttr(n, "href")
			if !ok {
				return
			}
			rawRef = href
		default:
			return
		}

		refParsed, pErr := base.Parse(strings.TrimSpace(rawRef))
		if pErr != nil || (refParsed.Scheme != "http" && refParsed.Scheme != "https") {
			return
		}
		if safefetch.SameOrigin(base, refParsed) {
			return
		}
		if integrity, ok := getAttr(n, "integrity"); ok && strings.TrimSpace(integrity) != "" {
			return
		}
		safeOrigin := redactResourceOrigin(refParsed.String())
		if safeOrigin == "" {
			return
		}
		key := n.Data + "|" + safeOrigin
		if _, dup := seen[key]; dup {
			return
		}
		seen[key] = struct{}{}
		out = append(out, htmlRef{Tag: n.Data, URL: safeOrigin})
	})
	return out
}

// VerboseErrorsCheck detects debug banners and stack trace disclosures without saving raw bodies (A10:2025).
type VerboseErrorsCheck struct{}

func (VerboseErrorsCheck) Key() string                   { return "verbose_errors" }
func (VerboseErrorsCheck) SupportsProfile(_ string) bool { return true }

var verboseErrorMarkers = []struct {
	label   string
	pattern string
}{
	{"APP_DEBUG", "app_debug"},
	{"Laravel Whoops/Ignition", "spatie\\ignition"},
	{"Whoops Error Page", "whoops! there was an error"},
	{"PHP Fatal/Warning", "fatal error:"},
	{"PHP Trace Line", ".php on line "},
	{"Python Traceback", "traceback (most recent call last):"},
	{"SQL Error Leak", "sqlstate["},
	{"SimulatedLabException", "simulatedlabexception"},
}

func (VerboseErrorsCheck) Run(ctx context.Context, input CheckInput) CheckResult {
	if input.Client == nil {
		return CheckResult{Status: CheckStatusError, Summary: "HTTP client aman (safefetch) belum tersedia.", Details: marshalJSON(map[string]any{})}
	}
	target := input.ScanRun.TargetURL
	resp, err := safeFetchSameOrigin(ctx, input.Client, target, "")
	if err != nil {
		return CheckResult{Status: CheckStatusError, Summary: "Gagal memeriksa pesan error target.", Details: marshalJSON(map[string]any{})}
	}
	lower := strings.ToLower(string(resp.Body))
	var matched []string
	for _, m := range verboseErrorMarkers {
		if strings.Contains(lower, m.pattern) {
			matched = append(matched, m.label)
		}
	}
	if len(matched) == 0 {
		return CheckResult{Status: CheckStatusPassed, Summary: "Tidak ditemukan kebocoran pesan error/debug.", Details: marshalJSON(map[string]any{"status_code": resp.StatusCode}), ResolvedIP: resp.RemoteIP}
	}
	return CheckResult{
		Status:     CheckStatusWarning,
		Summary:    fmt.Sprintf("Ditemukan indikator pesan error/debug terbuka (%d marker).", len(matched)),
		Details:    marshalJSON(map[string]any{"status_code": resp.StatusCode, "matched_markers": matched}),
		ResolvedIP: resp.RemoteIP,
		Findings: []FindingCandidate{{
			RuleCode:         "VERBOSE_ERROR_EXPOSED",
			Category:         "error_handling",
			Severity:         SeverityMedium,
			Title:            "Pesan error teknis / mode debug terbuka untuk publik",
			SummaryPlain:     "Server menampilkan indikator stack trace atau mode debug pada respons HTTP.",
			ImpactPlain:      "Detail internal framework, path file, atau query database dapat dimanfaatkan penyerang.",
			RemediationSteps: "Matikan mode debug di production (mis. APP_DEBUG=false di Laravel, display_errors=Off di PHP) dan tampilkan halaman error generik.",
			OWASPCategory:    strPtr("A10:2025"),
			CWEID:            strPtr("CWE-209"),
			AffectedURL:      strPtr(target),
			Location:         "verbose_error",
			EvidenceRedacted: marshalJSON(map[string]any{"status_code": resp.StatusCode, "matched_markers": matched}),
		}},
	}
}
