package report

import (
	"bytes"
	"fmt"
	"html/template"
	"strings"
)

// RenderMarkdown produces a structured plain-text Markdown report without raw HTML passthrough.
func RenderMarkdown(d ReportData) []byte {
	var b strings.Builder
	scoreText := "Belum tersedia"
	if d.Asset.HealthScore != nil {
		scoreText = fmt.Sprintf("%d/100", *d.Asset.HealthScore)
	}
	fmt.Fprintf(&b, "# %s\n\n", sanitizeMarkdownInline(d.Title))
	fmt.Fprintf(&b, "- **Website**: %s (`%s`)\n", sanitizeMarkdownInline(d.Asset.Name), sanitizeMarkdownInline(d.Asset.BaseURL))
	fmt.Fprintf(&b, "- **Environment**: %s\n", sanitizeMarkdownInline(d.Asset.Environment))
	fmt.Fprintf(&b, "- **Stack / Proxy**: %s / %s\n", sanitizeMarkdownInline(d.Asset.AppStack), sanitizeMarkdownInline(d.Asset.ProxyType))
	fmt.Fprintf(&b, "- **Skor Kesehatan**: %s\n", scoreText)
	fmt.Fprintf(&b, "- **Cakupan OWASP Top 10:2025**: %d/%d kategori\n", d.Coverage.CategoriesCovered, d.Coverage.CategoriesTotal)
	fmt.Fprintf(&b, "- **Temuan Terbuka**: %d (Critical: %d, High: %d, Medium: %d, Low: %d, Info: %d)\n",
		d.Coverage.OpenFindingsTotal, d.SeverityCounts["critical"], d.SeverityCounts["high"],
		d.SeverityCounts["medium"], d.SeverityCounts["low"], d.SeverityCounts["info"])
	fmt.Fprintf(&b, "- **Waktu Generate**: %s\n\n", d.GeneratedAt.UTC().Format("2006-01-02 15:04:05 UTC"))

	fmt.Fprintf(&b, "> **Catatan Kejujuran Cakupan**: %s\n\n", sanitizeMarkdownInline(d.HonestDisclaimer))

	if d.AIExecutiveSummary != "" {
		fmt.Fprintf(&b, "## Ringkasan Eksekutif (AI Lokal)\n\n%s\n\n", sanitizeMarkdownInline(d.AIExecutiveSummary))
	}

	b.WriteString("## Matriks Cakupan OWASP Top 10:2025\n\n")
	b.WriteString("| Kode | Kategori | Status | Automated | Temuan Terbuka |\n")
	b.WriteString("|---|---|---|---|---|\n")
	for _, cat := range d.Coverage.Categories {
		auto := "Tidak"
		if cat.HasAutomatedCheck {
			auto = "Ya"
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %d |\n",
			sanitizeMarkdownInline(cat.Code),
			sanitizeMarkdownInline(cat.Label),
			sanitizeMarkdownInline(cat.CoverageStatus),
			auto,
			cat.OpenFindingsCount,
		)
	}

	b.WriteString("\n## Detail Temuan\n\n")
	if len(d.Findings) == 0 {
		b.WriteString("Belum ada temuan tercatat pada website ini.\n")
	} else {
		for i, f := range d.Findings {
			owasp := "-"
			if f.OWASPCategory != nil && *f.OWASPCategory != "" {
				owasp = *f.OWASPCategory
			}
			fmt.Fprintf(&b, "### %d. [%s] %s\n\n", i+1, strings.ToUpper(sanitizeMarkdownInline(f.Severity)), sanitizeMarkdownInline(f.Title))
			fmt.Fprintf(&b, "- **Status**: %s | **Mode**: %s | **OWASP**: %s | **Rule**: `%s`\n",
				sanitizeMarkdownInline(f.Status), sanitizeMarkdownInline(f.DetectionMode),
				sanitizeMarkdownInline(owasp), sanitizeMarkdownInline(f.RuleCode))
			if f.AffectedURL != nil && *f.AffectedURL != "" {
				fmt.Fprintf(&b, "- **Origin/URL**: `%s`\n", sanitizeMarkdownInline(*f.AffectedURL))
			}
			fmt.Fprintf(&b, "\n**Apa yang salah:** %s\n\n", sanitizeMarkdownInline(f.SummaryPlain))
			fmt.Fprintf(&b, "**Kenapa bahaya:** %s\n\n", sanitizeMarkdownInline(f.ImpactPlain))
			fmt.Fprintf(&b, "**Cara perbaikan:** %s\n\n", sanitizeMarkdownInline(f.RemediationSteps))
		}
	}
	return []byte(b.String())
}

var reportHTMLTemplate = template.Must(template.New("report").Parse(`<!doctype html>
<html lang="id">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>{{.Title}}</title>
<style>
body{font-family:Arial,Helvetica,sans-serif;color:#0f172a;max-width:960px;margin:24px auto;padding:0 16px;line-height:1.5}
h1,h2,h3{color:#0f172a}
.meta,.card{border:1px solid #cbd5e1;border-radius:8px;padding:12px 16px;margin:12px 0;background:#f8fafc}
.notice{border:1px solid #fcd34d;background:#fffbeb;color:#78350f;border-radius:8px;padding:12px 16px;margin:12px 0}
table{width:100%;border-collapse:collapse;margin:12px 0;font-size:13px}
th,td{border:1px solid #cbd5e1;padding:8px;text-align:left}
th{background:#f1f5f9}
.badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:bold;background:#e2e8f0}
</style>
</head>
<body>
<h1>{{.Title}}</h1>
<div class="meta">
<p><strong>Website:</strong> {{.Asset.Name}} ({{.Asset.BaseURL}})</p>
<p><strong>Environment:</strong> {{.Asset.Environment}} | <strong>Stack / Proxy:</strong> {{.Asset.AppStack}} / {{.Asset.ProxyType}}</p>
<p><strong>Skor Kesehatan:</strong> {{.ScoreText}} | <strong>Cakupan OWASP:</strong> {{.Coverage.CategoriesCovered}}/{{.Coverage.CategoriesTotal}} | <strong>Temuan Terbuka:</strong> {{.Coverage.OpenFindingsTotal}}</p>
<p><strong>Waktu Generate:</strong> {{.GeneratedAtText}}</p>
</div>
<div class="notice"><strong>Catatan Kejujuran Cakupan:</strong> {{.HonestDisclaimer}}</div>
{{if .AIExecutiveSummary}}
<div class="card"><h2>Ringkasan Eksekutif (AI Lokal)</h2><p>{{.AIExecutiveSummary}}</p></div>
{{end}}
<h2>Matriks Cakupan OWASP Top 10:2025</h2>
<table>
<thead><tr><th>Kode</th><th>Kategori</th><th>Status</th><th>Automated</th><th>Temuan Terbuka</th></tr></thead>
<tbody>
{{range .Coverage.Categories}}
<tr><td>{{.Code}}</td><td>{{.Label}}</td><td>{{.CoverageStatus}}</td><td>{{if .HasAutomatedCheck}}Ya{{else}}Tidak{{end}}</td><td>{{.OpenFindingsCount}}</td></tr>
{{end}}
</tbody>
</table>
<h2>Detail Temuan</h2>
{{if .Findings}}
{{range .Findings}}
<div class="card">
<h3><span class="badge">{{.Severity}}</span> {{.Title}}</h3>
<p><strong>Status:</strong> {{.Status}} | <strong>Mode:</strong> {{.DetectionMode}} | <strong>Rule:</strong> {{.RuleCode}}{{if .OWASPCategory}} | <strong>OWASP:</strong> {{.OWASPCategory}}{{end}}</p>
{{if .AffectedURL}}<p><strong>Origin/URL:</strong> {{.AffectedURL}}</p>{{end}}
<p><strong>Apa yang salah:</strong> {{.SummaryPlain}}</p>
<p><strong>Kenapa bahaya:</strong> {{.ImpactPlain}}</p>
<p><strong>Cara perbaikan:</strong> {{.RemediationSteps}}</p>
</div>
{{end}}
{{else}}
<p>Belum ada temuan tercatat pada website ini.</p>
{{end}}
</body>
</html>`))

// RenderHTML auto-escapes all dynamic content via html/template and emits zero external assets/scripts.
func RenderHTML(d ReportData) ([]byte, error) {
	scoreText := "Belum tersedia"
	if d.Asset.HealthScore != nil {
		scoreText = fmt.Sprintf("%d/100", *d.Asset.HealthScore)
	}
	vm := struct {
		ReportData
		ScoreText       string
		GeneratedAtText string
	}{
		ReportData:      d,
		ScoreText:       scoreText,
		GeneratedAtText: d.GeneratedAt.UTC().Format("2006-01-02 15:04:05 UTC"),
	}
	var buf bytes.Buffer
	if err := reportHTMLTemplate.Execute(&buf, vm); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// RenderPDF produces a valid pure-Go multi-page PDF 1.4 using built-in Helvetica font.
// No headless browser, HTML renderer, or network fetches are used (zero SSRF risk).
func RenderPDF(d ReportData) []byte {
	lines := make([]string, 0, 64)
	addWrapped := func(prefix, text string) {
		raw := strings.TrimSpace(prefix + text)
		if raw == "" {
			lines = append(lines, "")
			return
		}
		for _, chunk := range wrapASCII(raw, 88) {
			lines = append(lines, chunk)
		}
	}
	scoreText := "Belum tersedia"
	if d.Asset.HealthScore != nil {
		scoreText = fmt.Sprintf("%d/100", *d.Asset.HealthScore)
	}
	addWrapped("", d.Title)
	addWrapped("Website: ", d.Asset.Name+" ("+d.Asset.BaseURL+")")
	addWrapped("Environment: ", d.Asset.Environment+" | Stack/Proxy: "+d.Asset.AppStack+"/"+d.Asset.ProxyType)
	addWrapped("Skor Kesehatan: ", fmt.Sprintf("%s | OWASP: %d/%d | Temuan Terbuka: %d",
		scoreText, d.Coverage.CategoriesCovered, d.Coverage.CategoriesTotal, d.Coverage.OpenFindingsTotal))
	addWrapped("Generated: ", d.GeneratedAt.UTC().Format("2006-01-02 15:04:05 UTC"))
	lines = append(lines, "")
	addWrapped("Catatan: ", d.HonestDisclaimer)
	if d.AIExecutiveSummary != "" {
		lines = append(lines, "")
		addWrapped("", "RINGKASAN EKSEKUTIF (AI LOKAL)")
		addWrapped("", d.AIExecutiveSummary)
	}
	lines = append(lines, "")
	addWrapped("", "MATRIKS CAKUPAN OWASP TOP 10:2025")
	for _, c := range d.Coverage.Categories {
		addWrapped("- ", fmt.Sprintf("%s %s | %s | open=%d", c.Code, c.Label, c.CoverageStatus, c.OpenFindingsCount))
	}
	lines = append(lines, "")
	addWrapped("", "DETAIL TEMUAN")
	if len(d.Findings) == 0 {
		addWrapped("", "Belum ada temuan tercatat.")
	} else {
		for i, f := range d.Findings {
			addWrapped(fmt.Sprintf("%d. [%s] ", i+1, strings.ToUpper(f.Severity)), f.Title)
			addWrapped("   ", fmt.Sprintf("Status: %s | Mode: %s | Rule: %s", f.Status, f.DetectionMode, f.RuleCode))
			addWrapped("   Masalah: ", f.SummaryPlain)
			addWrapped("   Dampak: ", f.ImpactPlain)
			addWrapped("   Perbaikan: ", f.RemediationSteps)
			lines = append(lines, "")
		}
	}
	return buildSimplePDF(lines)
}

func buildSimplePDF(lines []string) []byte {
	const linesPerPage = 52
	if len(lines) == 0 {
		lines = []string{""}
	}
	var pages [][]string
	for i := 0; i < len(lines); i += linesPerPage {
		end := i + linesPerPage
		if end > len(lines) {
			end = len(lines)
		}
		pages = append(pages, lines[i:end])
	}

	var buf bytes.Buffer
	buf.WriteString("%PDF-1.4\n")
	offsets := make([]int, 1) // 1-indexed

	writeObj := func(id int, body string) {
		offsets = append(offsets, buf.Len())
		fmt.Fprintf(&buf, "%d 0 obj\n%s\nendobj\n", id, body)
	}

	// Object 1: Catalog, Object 2: Pages, Object 3: Font
	pageCount := len(pages)
	kids := make([]string, 0, pageCount)
	for i := 0; i < pageCount; i++ {
		kids = append(kids, fmt.Sprintf("%d 0 R", 4+i*2))
	}
	writeObj(1, "<< /Type /Catalog /Pages 2 0 R >>")
	writeObj(2, fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d >>", strings.Join(kids, " "), pageCount))
	writeObj(3, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")

	for i, pageLines := range pages {
		pageObjID := 4 + i*2
		contentObjID := pageObjID + 1
		var stream strings.Builder
		stream.WriteString("BT\n/F1 10 Tf\n48 760 Td\n13 TL\n")
		for idx, line := range pageLines {
			if idx > 0 {
				stream.WriteString("T*\n")
			}
			fmt.Fprintf(&stream, "(%s) Tj\n", escapePDFString(line))
		}
		stream.WriteString("ET\n")
		content := stream.String()
		writeObj(pageObjID, fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R >> >> /Contents %d 0 R >>", contentObjID))
		writeObj(contentObjID, fmt.Sprintf("<< /Length %d >>\nstream\n%sendstream", len(content), content))
	}

	xrefPos := buf.Len()
	totalObjs := len(offsets)
	fmt.Fprintf(&buf, "xref\n0 %d\n0000000000 65535 f \n", totalObjs)
	for i := 1; i < totalObjs; i++ {
		fmt.Fprintf(&buf, "%010d 00000 n \n", offsets[i])
	}
	fmt.Fprintf(&buf, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", totalObjs, xrefPos)
	return buf.Bytes()
}

func escapePDFString(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r == '\\' || r == '(' || r == ')' {
			b.WriteByte('\\')
			b.WriteByte(byte(r))
		} else if r >= 0x20 && r <= 0x7E {
			b.WriteByte(byte(r))
		} else {
			b.WriteByte(' ')
		}
	}
	return b.String()
}

func wrapASCII(s string, width int) []string {
	words := strings.Fields(s)
	if len(words) == 0 {
		return []string{""}
	}
	out := make([]string, 0, 4)
	cur := words[0]
	for _, w := range words[1:] {
		if len(cur)+1+len(w) <= width {
			cur += " " + w
		} else {
			out = append(out, cur)
			cur = w
		}
	}
	out = append(out, cur)
	return out
}

func sanitizeMarkdownInline(s string) string {
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "<", "&lt;")
	s = strings.ReplaceAll(s, ">", "&gt;")
	return strings.TrimSpace(s)
}
