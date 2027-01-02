package scan

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
)

// SecurityHeadersCheck evaluates defensive HTTP response headers (A02:2025 / A04:2025).
type SecurityHeadersCheck struct{}

func (SecurityHeadersCheck) Key() string                   { return "security_headers" }
func (SecurityHeadersCheck) SupportsProfile(_ string) bool { return true }

func (SecurityHeadersCheck) Run(ctx context.Context, input CheckInput) CheckResult {
	if input.Client == nil {
		return CheckResult{Status: CheckStatusError, Summary: "HTTP client aman (safefetch) belum tersedia.", Details: marshalJSON(map[string]any{})}
	}
	target := input.ScanRun.TargetURL
	resp, err := safeFetchSameOrigin(ctx, input.Client, target, "")
	if err != nil {
		return CheckResult{Status: CheckStatusError, Summary: "Gagal memuat header respons target.", Details: marshalJSON(map[string]any{})}
	}
	parsed, _ := url.ParseRequestURI(target)
	isHTTPS := parsed != nil && strings.EqualFold(parsed.Scheme, "https")

	csp := strings.TrimSpace(resp.Headers.Get("Content-Security-Policy"))
	hsts := strings.TrimSpace(resp.Headers.Get("Strict-Transport-Security"))
	xcto := strings.ToLower(strings.TrimSpace(resp.Headers.Get("X-Content-Type-Options")))
	xfo := strings.TrimSpace(resp.Headers.Get("X-Frame-Options"))
	referrer := strings.TrimSpace(resp.Headers.Get("Referrer-Policy"))
	perms := strings.TrimSpace(resp.Headers.Get("Permissions-Policy"))

	var findings []FindingCandidate
	var missing []string

	if csp == "" {
		missing = append(missing, "Content-Security-Policy")
		findings = append(findings, headerFinding(target, "HEADER_MISSING_CSP", SeverityMedium, "A02:2025", "CWE-693",
			"Header Content-Security-Policy belum dipasang",
			"Browser tidak memiliki aturan sumber script/aset yang diizinkan.",
			"Risiko sisipan script berbahaya (XSS) dan script judol pihak ketiga lebih tinggi.",
			"Tambahkan header Content-Security-Policy bertahap mulai dari report-only lalu aktifkan aturan ketat.",
			"Content-Security-Policy"))
	}
	if isHTTPS && hsts == "" {
		missing = append(missing, "Strict-Transport-Security")
		findings = append(findings, headerFinding(target, "HEADER_MISSING_HSTS", SeverityMedium, "A04:2025", "CWE-319",
			"Header Strict-Transport-Security (HSTS) belum dipasang",
			"Browser belum dipaksa selalu mengakses website melalui HTTPS.",
			"Pengguna dapat diarahkan ke versi HTTP pada koneksi pertama di jaringan tidak aman.",
			"Tambahkan Strict-Transport-Security: max-age=31536000; includeSubDomains pada HTTPS.",
			"Strict-Transport-Security"))
	}
	if xcto != "nosniff" {
		missing = append(missing, "X-Content-Type-Options")
		findings = append(findings, headerFinding(target, "HEADER_MISSING_XCTO", SeverityLow, "A02:2025", "CWE-693",
			"Header X-Content-Type-Options: nosniff belum dipasang",
			"Browser dapat menebak tipe konten file secara otomatis.",
			"File upload tertentu bisa salah dieksekusi sebagai script oleh browser lama.",
			"Set header X-Content-Type-Options: nosniff di web server atau aplikasi.",
			"X-Content-Type-Options"))
	}
	hasFrameAncestors := strings.Contains(strings.ToLower(csp), "frame-ancestors")
	if xfo == "" && !hasFrameAncestors {
		missing = append(missing, "X-Frame-Options")
		findings = append(findings, headerFinding(target, "HEADER_MISSING_XFO", SeverityLow, "A02:2025", "CWE-1021",
			"Proteksi anti-clickjacking belum dipasang",
			"Header X-Frame-Options atau CSP frame-ancestors belum ditemukan.",
			"Halaman website berpotensi disematkan ke iframe situs lain untuk menipu pengguna.",
			"Set header X-Frame-Options: DENY (atau SAMEORIGIN) serta CSP frame-ancestors.",
			"X-Frame-Options"))
	}
	if referrer == "" {
		missing = append(missing, "Referrer-Policy")
		findings = append(findings, headerFinding(target, "HEADER_MISSING_REFERRER_POLICY", SeverityLow, "A02:2025", "CWE-200",
			"Header Referrer-Policy belum dipasang",
			"Browser dapat mengirim path URL lengkap ke situs tujuan saat pengguna klik tautan keluar.",
			"Informasi parameter atau path sensitif dapat bocor melalui header Referer.",
			"Tambahkan Referrer-Policy: strict-origin-when-cross-origin.",
			"Referrer-Policy"))
	}
	if perms == "" {
		missing = append(missing, "Permissions-Policy")
		findings = append(findings, headerFinding(target, "HEADER_MISSING_PERMISSIONS_POLICY", SeverityInfo, "A02:2025", "CWE-693",
			"Header Permissions-Policy belum dikonfigurasi",
			"Batasan fitur browser (kamera, mikrofon, geolokasi) belum didefinisikan eksplisit.",
			"Hardening tambahan untuk meminimalkan penyalahgunaan fitur browser.",
			"Tambahkan Permissions-Policy sesuai fitur yang benar-benar dipakai website.",
			"Permissions-Policy"))
	}

	status := CheckStatusPassed
	summary := "Seluruh header keamanan utama terpasang."
	if len(findings) > 0 {
		status = CheckStatusWarning
		summary = fmt.Sprintf("%d header keamanan perlu dilengkapi.", len(findings))
	}
	return CheckResult{
		Status:     status,
		Summary:    summary,
		Details:    marshalJSON(map[string]any{"missing_headers": missing}),
		ResolvedIP: resp.RemoteIP,
		Findings:   findings,
	}
}

func headerFinding(target, code, severity, owasp, cwe, title, summary, impact, remediation, headerName string) FindingCandidate {
	return FindingCandidate{
		RuleCode:         code,
		Category:         "headers",
		Severity:         severity,
		Title:            title,
		SummaryPlain:     summary,
		ImpactPlain:      impact,
		RemediationSteps: remediation,
		OWASPCategory:    strPtr(owasp),
		CWEID:            strPtr(cwe),
		AffectedURL:      strPtr(target),
		Location:         "header:" + strings.ToLower(headerName),
		EvidenceRedacted: marshalJSON(map[string]any{"missing_header": headerName}),
	}
}

// CookieFlagsCheck validates Secure, HttpOnly, and SameSite flags without storing cookie values (A04/A07:2025).
type CookieFlagsCheck struct{}

func (CookieFlagsCheck) Key() string                   { return "cookie_flags" }
func (CookieFlagsCheck) SupportsProfile(_ string) bool { return true }

func (CookieFlagsCheck) Run(ctx context.Context, input CheckInput) CheckResult {
	if input.Client == nil {
		return CheckResult{Status: CheckStatusError, Summary: "HTTP client aman (safefetch) belum tersedia.", Details: marshalJSON(map[string]any{})}
	}
	target := input.ScanRun.TargetURL
	resp, err := safeFetchSameOrigin(ctx, input.Client, target, "")
	if err != nil {
		return CheckResult{Status: CheckStatusError, Summary: "Gagal memuat header cookie target.", Details: marshalJSON(map[string]any{})}
	}
	setCookies := resp.Headers.Values("Set-Cookie")
	if len(setCookies) == 0 {
		return CheckResult{Status: CheckStatusPassed, Summary: "Tidak ada header Set-Cookie pada halaman utama.", Details: marshalJSON(map[string]any{"cookies_checked": 0}), ResolvedIP: resp.RemoteIP}
	}

	isGreyBox := input.ScanRun.Mode == "grey_box"
	var findings []FindingCandidate
	for idx, raw := range setCookies {
		name := redactCookieName(raw)
		if name == "" {
			continue
		}
		displayLabel := name
		locKey := name
		buildEvidence := func(flag string) json.RawMessage {
			if isGreyBox {
				sum := sha256.Sum256([]byte(name))
				ref := "sha256:" + hex.EncodeToString(sum[:6])
				return marshalJSON(map[string]any{"cookie_ref": ref, "missing_flag": flag})
			}
			return marshalJSON(map[string]any{"cookie_name": name, "missing_flag": flag})
		}
		if isGreyBox {
			sum := sha256.Sum256([]byte(name))
			displayLabel = fmt.Sprintf("#%d", idx+1)
			locKey = "sha256:" + hex.EncodeToString(sum[:6])
		}
		lower := strings.ToLower(raw)
		hasSecure := hasCookieAttr(lower, "secure")
		hasHTTPOnly := hasCookieAttr(lower, "httponly")
		hasSameSite := strings.Contains(lower, "samesite=lax") || strings.Contains(lower, "samesite=strict") || strings.Contains(lower, "samesite=none")

		if !hasSecure {
			findings = append(findings, FindingCandidate{
				RuleCode:         "COOKIE_MISSING_SECURE",
				Category:         "auth",
				Severity:         SeverityMedium,
				Title:            fmt.Sprintf("Cookie %s belum memakai flag Secure", displayLabel),
				SummaryPlain:     "Cookie dapat dikirim lewat koneksi HTTP biasa.",
				ImpactPlain:      "Berisiko bocor jika pengguna pernah mengakses halaman tanpa HTTPS.",
				RemediationSteps: "Aktifkan atribut Secure pada konfigurasi session/cookie (mis. SESSION_SECURE_COOKIE=true di Laravel).",
				OWASPCategory:    strPtr("A04:2025"),
				CWEID:            strPtr("CWE-614"),
				AffectedURL:      strPtr(target),
				Location:         "cookie:" + locKey + ":secure",
				EvidenceRedacted: buildEvidence("Secure"),
			})
		}
		if !hasHTTPOnly {
			findings = append(findings, FindingCandidate{
				RuleCode:         "COOKIE_MISSING_HTTPONLY",
				Category:         "auth",
				Severity:         SeverityMedium,
				Title:            fmt.Sprintf("Cookie %s belum memakai flag HttpOnly", displayLabel),
				SummaryPlain:     "Cookie dapat dibaca langsung oleh JavaScript di browser.",
				ImpactPlain:      "Jika terjadi celah XSS, cookie sesi dapat dicuri.",
				RemediationSteps: "Aktifkan atribut HttpOnly pada cookie autentikasi/sesi.",
				OWASPCategory:    strPtr("A07:2025"),
				CWEID:            strPtr("CWE-1004"),
				AffectedURL:      strPtr(target),
				Location:         "cookie:" + locKey + ":httponly",
				EvidenceRedacted: buildEvidence("HttpOnly"),
			})
		}
		if !hasSameSite {
			findings = append(findings, FindingCandidate{
				RuleCode:         "COOKIE_MISSING_SAMESITE",
				Category:         "auth",
				Severity:         SeverityLow,
				Title:            fmt.Sprintf("Cookie %s belum memakai flag SameSite", displayLabel),
				SummaryPlain:     "Atribut SameSite belum diatur eksplisit pada cookie.",
				ImpactPlain:      "Perlindungan terhadap serangan Cross-Site Request Forgery (CSRF) melemah.",
				RemediationSteps: "Atur SameSite=Lax atau SameSite=Strict pada cookie sesi.",
				OWASPCategory:    strPtr("A07:2025"),
				CWEID:            strPtr("CWE-1275"),
				AffectedURL:      strPtr(target),
				Location:         "cookie:" + locKey + ":samesite",
				EvidenceRedacted: buildEvidence("SameSite"),
			})
		}
	}

	status := CheckStatusPassed
	summary := fmt.Sprintf("Seluruh %d cookie memiliki atribut keamanan dasar.", len(setCookies))
	if len(findings) > 0 {
		status = CheckStatusWarning
		summary = fmt.Sprintf("Ditemukan %d flag cookie yang belum lengkap.", len(findings))
	}
	return CheckResult{
		Status:     status,
		Summary:    summary,
		Details:    marshalJSON(map[string]any{"cookies_checked": len(setCookies)}),
		ResolvedIP: resp.RemoteIP,
		Findings:   findings,
	}
}

func hasCookieAttr(lowerHeader, attr string) bool {
	parts := strings.Split(lowerHeader, ";")
	for _, part := range parts[1:] {
		if strings.TrimSpace(part) == attr {
			return true
		}
	}
	return false
}

// CORSPolicyCheck checks wildcard+credentials and arbitrary Origin reflection (A01:2025).
type CORSPolicyCheck struct{}

func (CORSPolicyCheck) Key() string                   { return "cors_policy" }
func (CORSPolicyCheck) SupportsProfile(_ string) bool { return true }

func (CORSPolicyCheck) Run(ctx context.Context, input CheckInput) CheckResult {
	if input.Client == nil {
		return CheckResult{Status: CheckStatusError, Summary: "HTTP client aman (safefetch) belum tersedia.", Details: marshalJSON(map[string]any{})}
	}
	const probeOrigin = "https://cors-probe.example.invalid"
	target := input.ScanRun.TargetURL
	resp, err := safeDoWithOriginHeader(ctx, input.Client, target, probeOrigin)
	if err != nil {
		return CheckResult{Status: CheckStatusError, Summary: "Gagal memeriksa kebijakan CORS target.", Details: marshalJSON(map[string]any{})}
	}
	acao := strings.TrimSpace(resp.Headers.Get("Access-Control-Allow-Origin"))
	acac := strings.EqualFold(strings.TrimSpace(resp.Headers.Get("Access-Control-Allow-Credentials")), "true")
	var findings []FindingCandidate

	switch {
	case strings.EqualFold(acao, probeOrigin) && acac:
		findings = append(findings, FindingCandidate{
			RuleCode:         "CORS_REFLECTED_WITH_CREDENTIALS",
			Category:         "access_control",
			Severity:         SeverityCritical,
			Title:            "CORS memantulkan Origin sembarang dengan credentials aktif",
			SummaryPlain:     "Server mengizinkan website asing membaca data terautentikasi pengguna.",
			ImpactPlain:      "Situs berbahaya dapat mengambil data akun pengguna yang sedang login.",
			RemediationSteps: "Batasi Access-Control-Allow-Origin hanya ke daftar domain resmi aplikasi.",
			OWASPCategory:    strPtr("A01:2025"),
			CWEID:            strPtr("CWE-942"),
			AffectedURL:      strPtr(target),
			Location:         "cors",
			EvidenceRedacted: marshalJSON(map[string]any{"acao_reflected": true, "acac": true}),
		})
	case strings.EqualFold(acao, probeOrigin):
		findings = append(findings, FindingCandidate{
			RuleCode:         "CORS_ORIGIN_REFLECTION",
			Category:         "access_control",
			Severity:         SeverityHigh,
			Title:            "CORS memantulkan header Origin sembarang",
			SummaryPlain:     "Server menyalin Origin dari permintaan asing ke header respons.",
			ImpactPlain:      "Berisiko membuka akses lintas domain yang tidak diinginkan.",
			RemediationSteps: "Gunakan allowlist origin eksplisit alih-alih memantulkan header Origin.",
			OWASPCategory:    strPtr("A01:2025"),
			CWEID:            strPtr("CWE-942"),
			AffectedURL:      strPtr(target),
			Location:         "cors",
			EvidenceRedacted: marshalJSON(map[string]any{"acao_reflected": true, "acac": false}),
		})
	case acao == "*" && acac:
		findings = append(findings, FindingCandidate{
			RuleCode:         "CORS_WILDCARD_WITH_CREDENTIALS",
			Category:         "access_control",
			Severity:         SeverityHigh,
			Title:            "CORS wildcard (*) digabung dengan credentials",
			SummaryPlain:     "Kombinasi konfigurasi CORS terlalu permisif.",
			ImpactPlain:      "Menandakan salah konfigurasi kontrol akses lintas origin.",
			RemediationSteps: "Ganti wildcard '*' dengan daftar origin terpercaya.",
			OWASPCategory:    strPtr("A01:2025"),
			CWEID:            strPtr("CWE-942"),
			AffectedURL:      strPtr(target),
			Location:         "cors",
			EvidenceRedacted: marshalJSON(map[string]any{"acao": "*", "acac": true}),
		})
	case acao == "*":
		findings = append(findings, FindingCandidate{
			RuleCode:         "CORS_WILDCARD_ORIGIN",
			Category:         "access_control",
			Severity:         SeverityLow,
			Title:            "CORS membuka akses wildcard (*)",
			SummaryPlain:     "Endpoint mengirim header Access-Control-Allow-Origin: *.",
			ImpactPlain:      "Aman hanya untuk aset publik; berbahaya bila dipakai pada API sensitif.",
			RemediationSteps: "Pastikan endpoint ini memang publik atau batasi origin ke frontend resmi.",
			OWASPCategory:    strPtr("A01:2025"),
			CWEID:            strPtr("CWE-942"),
			AffectedURL:      strPtr(target),
			Location:         "cors",
			EvidenceRedacted: marshalJSON(map[string]any{"acao": "*", "acac": false}),
		})
	}

	status := CheckStatusPassed
	summary := "Kebijakan CORS tidak menampilkan konfigurasi berisiko."
	if len(findings) > 0 {
		status = CheckStatusWarning
		summary = fmt.Sprintf("Ditemukan %d temuan konfigurasi CORS.", len(findings))
	}
	return CheckResult{Status: status, Summary: summary, Details: marshalJSON(map[string]any{"acac": acac}), ResolvedIP: resp.RemoteIP, Findings: findings}
}
