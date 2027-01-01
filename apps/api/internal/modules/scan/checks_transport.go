package scan

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"net/url"
	"strings"
	"time"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

// TLSCertCheck verifies HTTPS usage, TLS version, weak ciphers, and certificate expiry (A04:2025).
type TLSCertCheck struct{}

func (TLSCertCheck) Key() string                   { return "tls_cert" }
func (TLSCertCheck) SupportsProfile(_ string) bool { return true }

func (TLSCertCheck) Run(ctx context.Context, input CheckInput) CheckResult {
	if input.Client == nil {
		return CheckResult{Status: CheckStatusError, Summary: "HTTP client aman (safefetch) belum tersedia.", Details: marshalJSON(map[string]any{})}
	}
	target := input.ScanRun.TargetURL
	parsed, err := url.ParseRequestURI(target)
	if err != nil {
		return CheckResult{Status: CheckStatusError, Summary: "URL target tidak valid.", Details: marshalJSON(map[string]any{})}
	}
	if !strings.EqualFold(parsed.Scheme, "https") {
		sev := SeverityHigh
		if input.Asset.Environment == "development" || input.Asset.Environment == "lab" {
			sev = SeverityMedium
		}
		return CheckResult{
			Status:  CheckStatusFailed,
			Summary: "Website belum menggunakan HTTPS.",
			Details: marshalJSON(map[string]any{"scheme": strings.ToLower(parsed.Scheme)}),
			Findings: []FindingCandidate{{
				RuleCode:         "TLS_NOT_HTTPS",
				Category:         "tls",
				Severity:         sev,
				Title:            "Website belum menggunakan HTTPS",
				SummaryPlain:     "Alamat website masih memakai HTTP biasa tanpa enkripsi.",
				ImpactPlain:      "Data pengguna dan sesi login dapat disadap atau diubah di jaringan publik.",
				RemediationSteps: "Aktifkan sertifikat TLS (mis. Let's Encrypt) di Nginx/Apache2/HAProxy/Cloudflare dan alihkan semua trafik HTTP ke HTTPS.",
				OWASPCategory:    strPtr("A04:2025"),
				CWEID:            strPtr("CWE-319"),
				AffectedURL:      strPtr(target),
				Location:         "/",
				EvidenceRedacted: marshalJSON(map[string]any{"scheme": "http"}),
			}},
		}
	}

	resp, err := safeFetchSameOrigin(ctx, input.Client, target, "")
	if err != nil {
		return CheckResult{Status: CheckStatusError, Summary: "Gagal memeriksa koneksi TLS target.", Details: marshalJSON(map[string]any{})}
	}
	if resp.TLS == nil {
		return CheckResult{Status: CheckStatusError, Summary: "Informasi koneksi TLS tidak tersedia.", Details: marshalJSON(map[string]any{})}
	}

	state := resp.TLS
	tlsVersion := tlsVersionName(state.Version)
	cipherName := tls.CipherSuiteName(state.CipherSuite)
	var findings []FindingCandidate

	if state.Version < tls.VersionTLS12 {
		findings = append(findings, FindingCandidate{
			RuleCode:         "TLS_WEAK_VERSION",
			Category:         "tls",
			Severity:         SeverityHigh,
			Title:            "Versi TLS terlalu lama",
			SummaryPlain:     fmt.Sprintf("Server masih memakai %s yang sudah tidak aman.", tlsVersion),
			ImpactPlain:      "Protokol TLS lama memiliki kelemahan kriptografi yang diketahui.",
			RemediationSteps: "Nonaktifkan TLS 1.0 dan 1.1; izinkan hanya TLS 1.2 dan TLS 1.3.",
			OWASPCategory:    strPtr("A04:2025"),
			CWEID:            strPtr("CWE-327"),
			AffectedURL:      strPtr(target),
			Location:         "tls_version",
			EvidenceRedacted: marshalJSON(map[string]any{"tls_version": tlsVersion}),
		})
	}

	if isWeakCipher(cipherName) {
		findings = append(findings, FindingCandidate{
			RuleCode:         "TLS_WEAK_CIPHER",
			Category:         "tls",
			Severity:         SeverityMedium,
			Title:            "Cipher suite TLS lemah",
			SummaryPlain:     fmt.Sprintf("Koneksi TLS menegosiasikan cipher lama (%s).", cipherName),
			ImpactPlain:      "Cipher lemah menurunkan kekuatan enkripsi koneksi HTTPS.",
			RemediationSteps: "Gunakan cipher modern AEAD (ECDHE dengan AES-GCM atau CHACHA20-POLY1305).",
			OWASPCategory:    strPtr("A04:2025"),
			CWEID:            strPtr("CWE-327"),
			AffectedURL:      strPtr(target),
			Location:         "tls_cipher",
			EvidenceRedacted: marshalJSON(map[string]any{"cipher_suite": cipherName}),
		})
	}

	details := map[string]any{"tls_version": tlsVersion, "cipher_suite": cipherName}
	if len(state.PeerCertificates) > 0 {
		leaf := state.PeerCertificates[0]
		daysRemaining := int(time.Until(leaf.NotAfter).Hours() / 24)
		details["days_remaining"] = daysRemaining
		if time.Now().UTC().After(leaf.NotAfter) {
			findings = append(findings, FindingCandidate{
				RuleCode:         "TLS_CERT_EXPIRED",
				Category:         "tls",
				Severity:         SeverityCritical,
				Title:            "Sertifikat HTTPS sudah kedaluwarsa",
				SummaryPlain:     "Masa berlaku sertifikat TLS website telah habis.",
				ImpactPlain:      "Browser menampilkan peringatan bahaya dan koneksi tidak lagi terpercaya.",
				RemediationSteps: "Perbarui sertifikat TLS segera dan aktifkan auto-renew.",
				OWASPCategory:    strPtr("A04:2025"),
				CWEID:            strPtr("CWE-295"),
				AffectedURL:      strPtr(target),
				Location:         "tls_cert",
				EvidenceRedacted: marshalJSON(map[string]any{"days_remaining": daysRemaining}),
			})
		} else if daysRemaining <= 14 {
			sev := SeverityMedium
			if daysRemaining <= 7 {
				sev = SeverityHigh
			}
			findings = append(findings, FindingCandidate{
				RuleCode:         "TLS_CERT_EXPIRING_SOON",
				Category:         "tls",
				Severity:         sev,
				Title:            "Sertifikat HTTPS segera kedaluwarsa",
				SummaryPlain:     fmt.Sprintf("Sertifikat TLS tersisa sekitar %d hari.", daysRemaining),
				ImpactPlain:      "Website berisiko tidak bisa diakses aman jika lupa diperpanjang.",
				RemediationSteps: "Perpanjang sertifikat TLS dan pastikan cron/timer renewal berjalan normal.",
				OWASPCategory:    strPtr("A04:2025"),
				CWEID:            strPtr("CWE-295"),
				AffectedURL:      strPtr(target),
				Location:         "tls_cert",
				EvidenceRedacted: marshalJSON(map[string]any{"days_remaining": daysRemaining}),
			})
		}
	}

	status := CheckStatusPassed
	summary := fmt.Sprintf("TLS aktif (%s).", tlsVersion)
	if len(findings) > 0 {
		status = CheckStatusWarning
		summary = fmt.Sprintf("Ditemukan %d catatan konfigurasi TLS.", len(findings))
	}
	return CheckResult{Status: status, Summary: summary, Details: marshalJSON(details), ResolvedIP: resp.RemoteIP, Findings: findings}
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return fmt.Sprintf("0x%x", v)
	}
}

func isWeakCipher(name string) bool {
	upper := strings.ToUpper(name)
	for _, weak := range []string{"RC4", "3DES", "DES_", "NULL", "EXPORT", "MD5"} {
		if strings.Contains(upper, weak) {
			return true
		}
	}
	return false
}

// MixedContentCheck detects insecure http:// subresource references on https:// pages (A04:2025).
type MixedContentCheck struct{}

func (MixedContentCheck) Key() string                   { return "mixed_content" }
func (MixedContentCheck) SupportsProfile(_ string) bool { return true }

func (MixedContentCheck) Run(ctx context.Context, input CheckInput) CheckResult {
	if input.Client == nil {
		return CheckResult{Status: CheckStatusError, Summary: "HTTP client aman (safefetch) belum tersedia.", Details: marshalJSON(map[string]any{})}
	}
	parsed, err := url.ParseRequestURI(input.ScanRun.TargetURL)
	if err != nil {
		return CheckResult{Status: CheckStatusError, Summary: "URL target tidak valid.", Details: marshalJSON(map[string]any{})}
	}
	if !strings.EqualFold(parsed.Scheme, "https") {
		return CheckResult{Status: CheckStatusSkipped, Summary: "Cek mixed content dilewati karena target belum memakai HTTPS.", Details: marshalJSON(map[string]any{})}
	}
	resp, err := safeFetchSameOrigin(ctx, input.Client, input.ScanRun.TargetURL, "")
	if err != nil {
		return CheckResult{Status: CheckStatusError, Summary: "Gagal memuat halaman untuk cek mixed content.", Details: marshalJSON(map[string]any{})}
	}
	refs := findMixedContentRefs(resp.Body)
	if len(refs) == 0 {
		return CheckResult{Status: CheckStatusPassed, Summary: "Tidak ditemukan resource http:// di halaman HTTPS.", Details: marshalJSON(map[string]any{"count": 0}), ResolvedIP: resp.RemoteIP}
	}
	findings := make([]FindingCandidate, 0, len(refs))
	for _, ref := range refs {
		safeOrigin := redactResourceOrigin(ref.URL)
		if safeOrigin == "" {
			continue
		}
		findings = append(findings, FindingCandidate{
			RuleCode:         "MIXED_CONTENT_RESOURCE",
			Category:         "tls",
			Severity:         SeverityMedium,
			Title:            "Resource HTTP tidak terenkripsi di halaman HTTPS",
			SummaryPlain:     fmt.Sprintf("Elemen <%s> memuat alamat http:// pada halaman HTTPS.", ref.Tag),
			ImpactPlain:      "Browser dapat memblokir aset tersebut atau membuka celah manipulasi di jaringan.",
			RemediationSteps: "Ubah seluruh URL aset eksternal/internal menjadi https:// atau path relatif.",
			OWASPCategory:    strPtr("A04:2025"),
			CWEID:            strPtr("CWE-319"),
			AffectedURL:      strPtr(safeOrigin),
			Location:         ref.Tag + ":" + safeOrigin,
			EvidenceRedacted: marshalJSON(map[string]any{"tag": ref.Tag, "resource_origin": safeOrigin}),
		})
	}
	return CheckResult{
		Status:     CheckStatusWarning,
		Summary:    fmt.Sprintf("Ditemukan %d referensi mixed content.", len(findings)),
		Details:    marshalJSON(map[string]any{"count": len(findings)}),
		ResolvedIP: resp.RemoteIP,
		Findings:   findings,
	}
}

type htmlRef struct {
	Tag string
	URL string
}

func findMixedContentRefs(body []byte) []htmlRef {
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
		var attrName string
		switch n.DataAtom {
		case atom.Script, atom.Img, atom.Iframe, atom.Source:
			attrName = "src"
		case atom.Link:
			attrName = "href"
		default:
			return
		}
		val, ok := getAttr(n, attrName)
		if !ok {
			return
		}
		trimmed := strings.TrimSpace(val)
		if !strings.HasPrefix(strings.ToLower(trimmed), "http://") {
			return
		}
		safeOrigin := redactResourceOrigin(trimmed)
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
