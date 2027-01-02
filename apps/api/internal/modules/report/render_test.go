package report

import (
	"strings"
	"testing"
	"time"

	"github.com/bmafazi/kedavra/apps/api/internal/modules/assessment"
	"github.com/google/uuid"
)

func sampleData() ReportData {
	score := 72
	owasp := "A02:2025"
	u := "https://app.example.test"
	return ReportData{
		Title:       `Laporan <script>alert("xss")</script>`,
		GeneratedAt: time.Date(2027, 1, 2, 4, 0, 0, 0, time.UTC),
		Asset: AssetInfo{
			ID:          uuid.New(),
			Name:        `<img src=x onerror=alert(1)>`,
			BaseURL:     "https://app.example.test",
			Environment: "staging",
			AppStack:    "laravel",
			ProxyType:   "nginx",
			HealthScore: &score,
		},
		Coverage: assessment.OWASPCoverageSummary{
			CategoriesCovered: 4,
			CategoriesTotal:   10,
			OpenFindingsTotal: 1,
			CanClaimSecure:    false,
			Categories: []assessment.OWASPCategoryCoverage{
				{Code: "A02:2025", Label: "Security Misconfiguration", CoverageStatus: "automated", HasAutomatedCheck: true, OpenFindingsCount: 1},
			},
		},
		Findings: []FindingRow{
			{
				ID:               uuid.New(),
				RuleCode:         "security_headers",
				Category:         "headers",
				Severity:         "medium",
				Status:           "open",
				DetectionMode:    "black_box",
				OWASPCategory:    &owasp,
				Title:            `Header hilang <svg onload=alert(2)>`,
				SummaryPlain:     "Ringkasan <b>uji</b>",
				ImpactPlain:      "Dampak aman",
				RemediationSteps: "Tambahkan header CSP",
				AffectedURL:      &u,
			},
		},
		AIExecutiveSummary: `Ringkasan AI <script>evil()</script>`,
		CanClaimSecure:     false,
		HonestDisclaimer:   "Cakupan baru 4/10 kategori OWASP Top 10:2025 dengan 1 temuan terbuka. Laporan ini TIDAK menyatakan aplikasi 100% aman.",
		SeverityCounts:     map[string]int{"critical": 0, "high": 0, "medium": 1, "low": 0, "info": 0},
	}
}

func TestRenderHTML_EscapesAllDynamicContent(t *testing.T) {
	out, err := RenderHTML(sampleData())
	if err != nil {
		t.Fatalf("RenderHTML failed: %v", err)
	}
	html := string(out)
	for _, raw := range []string{"<script>alert(", "<img src=x onerror=", "<svg onload=alert(2)>", "<script>evil()"} {
		if strings.Contains(html, raw) {
			t.Fatalf("unescaped XSS marker %q found in HTML report", raw)
		}
	}
	if !strings.Contains(html, "&lt;script&gt;") || !strings.Contains(html, "TIDAK menyatakan aplikasi 100% aman") {
		t.Fatalf("expected escaped markup and honest disclaimer in HTML report")
	}
}

func TestRenderMarkdownAndPDF(t *testing.T) {
	d := sampleData()
	md := string(RenderMarkdown(d))
	if strings.Contains(md, "<script>") || !strings.Contains(md, "A02:2025") || !strings.Contains(md, "TIDAK menyatakan aplikasi 100% aman") {
		t.Fatalf("unexpected markdown output: %s", md)
	}
	pdf := string(RenderPDF(d))
	if !strings.HasPrefix(pdf, "%PDF-1.4\n") || !strings.Contains(pdf, "%%EOF") || !strings.Contains(pdf, "xref") {
		t.Fatalf("invalid PDF structure: %q", pdf[:min(120, len(pdf))])
	}
}

func TestBuildHonestDisclaimer(t *testing.T) {
	can, msg := buildHonestDisclaimer(assessment.OWASPCoverageSummary{CategoriesCovered: 5, CategoriesTotal: 10, OpenFindingsTotal: 0, CanClaimSecure: false})
	if can || !strings.Contains(msg, "TIDAK menyatakan aplikasi 100% aman") {
		t.Fatalf("expected honest non-secure disclaimer, got can=%v msg=%q", can, msg)
	}
}
