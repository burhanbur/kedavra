package scan

import (
	"context"
	"fmt"
	"strings"
)

// ExposedPathsCheck performs bounded read-only checks for accidentally exposed sensitive files
// (A02:2025). It NEVER persists raw file contents — only status, byte length, and redacted key names.
type ExposedPathsCheck struct{}

func (ExposedPathsCheck) Key() string { return "exposed_paths" }
func (ExposedPathsCheck) SupportsProfile(profile string) bool {
	return profile == ProfileSafe || profile == ProfileStandard || profile == ProfileActive
}

func (ExposedPathsCheck) Run(ctx context.Context, input CheckInput) CheckResult {
	if input.Client == nil {
		return CheckResult{Status: CheckStatusError, Summary: "HTTP client aman (safefetch) belum tersedia.", Details: marshalJSON(map[string]any{})}
	}
	baseOrigin, err := originURL(input.ScanRun.TargetURL)
	if err != nil {
		return CheckResult{Status: CheckStatusError, Summary: "URL origin target tidak valid.", Details: marshalJSON(map[string]any{})}
	}

	probes := []string{"/.env", "/.git/HEAD", "/phpinfo.php", "/backup.zip", "/backup.sql"}
	var findings []FindingCandidate
	var remoteIP string
	checked := 0

	for _, path := range probes {
		if ctx.Err() != nil {
			break
		}
		probeURL := baseOrigin + path
		resp, pErr := safeFetchSameOrigin(ctx, input.Client, probeURL, path)
		if pErr != nil {
			continue
		}
		checked++
		if remoteIP == "" && resp.RemoteIP != "" {
			remoteIP = resp.RemoteIP
		}
		if resp.StatusCode != 200 || len(resp.Body) == 0 {
			continue
		}

		bodyStr := string(resp.Body)
		lower := strings.ToLower(bodyStr)
		ct := strings.ToLower(resp.Headers.Get("Content-Type"))

		switch path {
		case "/.env":
			keys := extractEnvKeys(resp.Body)
			if len(keys) == 0 {
				continue
			}
			findings = append(findings, FindingCandidate{
				RuleCode:         "EXPOSED_ENV_FILE",
				Category:         "exposure",
				Severity:         SeverityCritical,
				Title:            "File konfigurasi /.env dapat diakses publik",
				SummaryPlain:     "File lingkungan aplikasi (.env) merespons HTTP 200 secara terbuka.",
				ImpactPlain:      "Kredensial database, API key, atau encryption key dapat diambil pihak luar.",
				RemediationSteps: "Blokir akses ke file dotfile (deny all pada /.env di Nginx/Apache2), pindahkan web root ke folder public/, dan rotasi semua secret.",
				OWASPCategory:    strPtr("A02:2025"),
				CWEID:            strPtr("CWE-538"),
				AffectedURL:      strPtr(probeURL),
				Location:         path,
				EvidenceRedacted: marshalJSON(map[string]any{"path": path, "status_code": resp.StatusCode, "size_bytes": len(resp.Body), "exposed_keys": keys}),
			})
		case "/.git/HEAD":
			if !strings.HasPrefix(strings.TrimSpace(bodyStr), "ref:") && !isHexSHA1(strings.TrimSpace(bodyStr)) {
				continue
			}
			findings = append(findings, FindingCandidate{
				RuleCode:         "EXPOSED_GIT_HEAD",
				Category:         "exposure",
				Severity:         SeverityHigh,
				Title:            "Folder repository /.git terekspos ke publik",
				SummaryPlain:     "File /.git/HEAD dapat diakses langsung dari internet.",
				ImpactPlain:      "Riwayat kode sumber dan kredensial lama berpotensi direkonstruksi.",
				RemediationSteps: "Blokir akses ke /.git pada Nginx/Apache2 dan jangan menyimpan folder .git di document root.",
				OWASPCategory:    strPtr("A02:2025"),
				CWEID:            strPtr("CWE-538"),
				AffectedURL:      strPtr(probeURL),
				Location:         path,
				EvidenceRedacted: marshalJSON(map[string]any{"path": path, "status_code": resp.StatusCode, "size_bytes": len(resp.Body), "signature": "git_head"}),
			})
		case "/phpinfo.php":
			if !strings.Contains(lower, "phpinfo()") && !strings.Contains(lower, "php version") {
				continue
			}
			findings = append(findings, FindingCandidate{
				RuleCode:         "EXPOSED_PHPINFO",
				Category:         "exposure",
				Severity:         SeverityHigh,
				Title:            "Halaman phpinfo.php terbuka untuk publik",
				SummaryPlain:     "Informasi konfigurasi server PHP terekspos di /phpinfo.php.",
				ImpactPlain:      "Membantu penyerang memetakan versi PHP, ekstensi, dan path internal.",
				RemediationSteps: "Hapus file phpinfo.php segera dari server production.",
				OWASPCategory:    strPtr("A02:2025"),
				CWEID:            strPtr("CWE-200"),
				AffectedURL:      strPtr(probeURL),
				Location:         path,
				EvidenceRedacted: marshalJSON(map[string]any{"path": path, "status_code": resp.StatusCode, "size_bytes": len(resp.Body)}),
			})
		case "/backup.zip", "/backup.sql":
			if strings.Contains(ct, "text/html") {
				continue
			}
			findings = append(findings, FindingCandidate{
				RuleCode:         "EXPOSED_BACKUP_FILE",
				Category:         "exposure",
				Severity:         SeverityHigh,
				Title:            fmt.Sprintf("File backup %s dapat diakses publik", path),
				SummaryPlain:     "File cadangan website berada di web root dan dapat diunduh.",
				ImpactPlain:      "Seluruh data aplikasi atau database berisiko bocor.",
				RemediationSteps: "Pindahkan file backup ke luar web root atau hapus setelah diverifikasi.",
				OWASPCategory:    strPtr("A02:2025"),
				CWEID:            strPtr("CWE-538"),
				AffectedURL:      strPtr(probeURL),
				Location:         path,
				EvidenceRedacted: marshalJSON(map[string]any{"path": path, "status_code": resp.StatusCode, "size_bytes": len(resp.Body), "content_type_kind": classifyBackupContentType(ct)}),
			})
		}
	}

	incomplete := checked < len(probes)
	status := CheckStatusPassed
	summary := fmt.Sprintf("Tidak ada file sensitif terbuka (%d/%d path diperiksa).", checked, len(probes))
	if incomplete {
		status = CheckStatusError
		if len(findings) > 0 {
			summary = fmt.Sprintf("Pemeriksaan path sensitif tidak lengkap (%d/%d path diperiksa); %d temuan positif tetap dicatat.", checked, len(probes), len(findings))
		} else {
			summary = fmt.Sprintf("Pemeriksaan path sensitif tidak lengkap (%d/%d path diperiksa).", checked, len(probes))
		}
	} else if len(findings) > 0 {
		status = CheckStatusFailed
		summary = fmt.Sprintf("Ditemukan %d file sensitif yang terekspos.", len(findings))
	}
	return CheckResult{
		Status:     status,
		Summary:    summary,
		Details:    marshalJSON(map[string]any{"paths_checked": checked, "paths_total": len(probes), "exposed_count": len(findings), "incomplete": incomplete}),
		ResolvedIP: remoteIP,
		Findings:   findings,
	}
}

func isHexSHA1(s string) bool {
	if len(s) != 40 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

// DirectoryListingCheck detects Apache/Nginx directory index pages (A02:2025).
type DirectoryListingCheck struct{}

func (DirectoryListingCheck) Key() string { return "directory_listing" }
func (DirectoryListingCheck) SupportsProfile(profile string) bool {
	return profile == ProfileSafe || profile == ProfileStandard || profile == ProfileActive
}

func (DirectoryListingCheck) Run(ctx context.Context, input CheckInput) CheckResult {
	if input.Client == nil {
		return CheckResult{Status: CheckStatusError, Summary: "HTTP client aman (safefetch) belum tersedia.", Details: marshalJSON(map[string]any{})}
	}
	target := input.ScanRun.TargetURL
	resp, err := safeFetchSameOrigin(ctx, input.Client, target, "")
	if err != nil {
		return CheckResult{Status: CheckStatusError, Summary: "Gagal memeriksa directory listing target.", Details: marshalJSON(map[string]any{})}
	}
	lower := strings.ToLower(string(resp.Body))
	if strings.Contains(lower, "<title>index of /") || strings.Contains(lower, "<h1>index of /") {
		return CheckResult{
			Status:     CheckStatusWarning,
			Summary:    "Directory listing tampak aktif pada URL ini.",
			Details:    marshalJSON(map[string]any{"signature": "index_of"}),
			ResolvedIP: resp.RemoteIP,
			Findings: []FindingCandidate{{
				RuleCode:         "DIRECTORY_LISTING_ENABLED",
				Category:         "exposure",
				Severity:         SeverityMedium,
				Title:            "Daftar isi folder (directory listing) terbuka",
				SummaryPlain:     "Web server menampilkan daftar file dalam folder secara langsung.",
				ImpactPlain:      "Penyerang mudah menemukan file lama, arsip, atau backup.",
				RemediationSteps: "Matikan autoindex (Nginx: autoindex off; Apache2: Options -Indexes).",
				OWASPCategory:    strPtr("A02:2025"),
				CWEID:            strPtr("CWE-548"),
				AffectedURL:      strPtr(target),
				Location:         "/",
				EvidenceRedacted: marshalJSON(map[string]any{"status_code": resp.StatusCode, "signature": "index_of"}),
			}},
		}
	}
	return CheckResult{Status: CheckStatusPassed, Summary: "Directory listing tidak terdeteksi.", Details: marshalJSON(map[string]any{}), ResolvedIP: resp.RemoteIP}
}
