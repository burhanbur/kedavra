package whitebox

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

type SASTFinding struct {
	RuleCode         string
	Category         string
	Severity         string
	OWASPCategory    string
	FilePath         string
	PathHash         string // SHA-256 of unredacted relative path for collision-free dedup/fingerprint.
	LineNumber       int
	Title            string
	SummaryPlain     string
	ImpactPlain      string
	RemediationSteps string
}

type staticRule struct {
	code        string
	category    string
	severity    string
	owasp       string
	exts        []string
	pattern     *regexp.Regexp
	title       string
	summary     string
	impact      string
	remediation string
}

// Note: secret rules report ONLY file path & line number — matched secret values are NEVER persisted.
var staticRules = []staticRule{
	{
		code:        "sast_blade_unescaped_xss",
		category:    "vuln",
		severity:    "high",
		owasp:       "A05:2025",
		exts:        []string{".php"},
		pattern:     regexp.MustCompile(`\{!!\s*.+\s*!!\}`),
		title:       "Output Blade tanpa escaping ({!! !!}) berisiko XSS",
		summary:     "Ditemukan sintaks Blade `{!! ... !!}` yang mencetak data mentah ke HTML.",
		impact:      "Jika input berasal dari pengguna/database yang tercemar, script berbahaya/judol bisa dieksekusi di browser pengunjung.",
		remediation: "Ganti menjadi `{{ ... }}` atau sanitasi HTML ketat dengan allowlist sebelum dicetak.",
	},
	{
		code:        "sast_php_raw_sql",
		category:    "vuln",
		severity:    "high",
		owasp:       "A05:2025",
		exts:        []string{".php"},
		pattern:     regexp.MustCompile(`(?i)(DB::raw|whereRaw|selectRaw|mysql_query|->query)\s*\([^)]*\$`),
		title:       "Query SQL mentah dengan interpolasi variabel PHP",
		summary:     "Ditemukan pemanggilan query SQL mentah yang menyisipkan variabel secara langsung.",
		impact:      "Berisiko SQL Injection yang bisa membocorkan database atau mengambil alih akun admin.",
		remediation: "Gunakan prepared statement / parameter binding (Eloquent/PDO `?` atau named binding).",
	},
	{
		code:        "sast_php_cmd_exec",
		category:    "vuln",
		severity:    "critical",
		owasp:       "A05:2025",
		exts:        []string{".php"},
		pattern:     regexp.MustCompile(`(?i)\b(eval|shell_exec|passthru|system|proc_open)\s*\(`),
		title:       "Pemanggilan fungsi eksekusi kode/perintah berisiko tinggi (PHP)",
		summary:     "Ditemukan fungsi `eval`, `shell_exec`, `system`, `passthru`, atau `proc_open`.",
		impact:      "Jika parameter tidak terkontrol ketat, penyerang bisa menjalankan perintah server (RCE/webshell).",
		remediation: "Hapus pemanggilan yang tidak perlu atau gunakan allowlist argumen tanpa shell string.",
	},
	{
		code:        "sast_php_unsafe_upload",
		category:    "vuln",
		severity:    "medium",
		owasp:       "A06:2025",
		exts:        []string{".php"},
		pattern:     regexp.MustCompile(`(?i)\bmove_uploaded_file\s*\(`),
		title:       "Upload file PHP manual terdeteksi",
		summary:     "Ditemukan `move_uploaded_file(`; pastikan validasi ekstensi, MIME, dan non-eksekusi aktif.",
		impact:      "Upload tanpa validasi ketat adalah jalur umum masuknya webshell judol.",
		remediation: "Validasi MIME/magic bytes dengan allowlist, ganti nama file acak, dan blokir eksekusi PHP di folder upload.",
	},
	{
		code:        "sast_js_dangerously_html",
		category:    "vuln",
		severity:    "high",
		owasp:       "A05:2025",
		exts:        []string{".js", ".jsx", ".ts", ".tsx"},
		pattern:     regexp.MustCompile(`dangerouslySetInnerHTML`),
		title:       "Penggunaan dangerouslySetInnerHTML terdeteksi",
		summary:     "Ditemukan render HTML mentah pada komponen React.",
		impact:      "Input tak tepercaya berisiko menyebabkan XSS di browser pengguna.",
		remediation: "Render sebagai teks biasa atau sanitasi dengan DOMPurify ketat.",
	},
	{
		code:        "sast_js_eval_exec",
		category:    "vuln",
		severity:    "high",
		owasp:       "A05:2025",
		exts:        []string{".js", ".jsx", ".ts", ".tsx"},
		pattern:     regexp.MustCompile(`\b(eval\s*\(|child_process\.exec\s*\()`),
		title:       "Pemanggilan eval / child_process.exec terdeteksi",
		summary:     "Ditemukan eksekusi kode atau shell string di JavaScript/Node.js.",
		impact:      "Berisiko injection perintah sistem bila menerima input pengguna.",
		remediation: "Hindari `eval` dan gunakan `execFile` dengan array argumen tanpa shell.",
	},
	{
		code:        "sast_go_raw_sql_fmt",
		category:    "vuln",
		severity:    "high",
		owasp:       "A05:2025",
		exts:        []string{".go"},
		pattern:     regexp.MustCompile(`\b(Raw|Exec)\s*\(\s*fmt\.Sprintf`),
		title:       "Query SQL Go memakai fmt.Sprintf",
		summary:     "Ditemukan konstruksi query SQL dengan `fmt.Sprintf`.",
		impact:      "Berisiko SQL Injection jika menyisipkan input pengguna.",
		remediation: "Gunakan placeholder parameter (`?` / `$1`) yang terpisah dari string query.",
	},
	{
		code:        "sast_go_exec_shell",
		category:    "vuln",
		severity:    "high",
		owasp:       "A05:2025",
		exts:        []string{".go"},
		pattern:     regexp.MustCompile(`exec\.Command\s*\(\s*"(sh|bash)"\s*,\s*"-c"`),
		title:       "Eksekusi shell string di Go (`exec.Command(\"sh\", \"-c\", ...)`) terdeteksi",
		summary:     "Ditemukan pemanggilan shell string pada kode Go.",
		impact:      "Rentan command injection jika argumen berasal dari input eksternal.",
		remediation: "Panggil binary langsung dengan slice argumen tanpa wrapper shell.",
	},
	{
		code:        "secret_aws_access_key",
		category:    "secret_leak",
		severity:    "critical",
		owasp:       "A02:2025",
		exts:        nil,
		pattern:     regexp.MustCompile(`AKIA[0-9A-Z]{16}`),
		title:       "Indikasi AWS Access Key tertanam di source code",
		summary:     "Terdeteksi pola AWS Access Key (nilai rahasia tidak disimpan).",
		impact:      "Kredensial cloud bisa disalahgunakan untuk mengambil data atau merusak infrastruktur.",
		remediation: "Segera cabut/rotasi key di IAM dan pindahkan ke environment/secret manager.",
	},
	{
		code:        "secret_github_token",
		category:    "secret_leak",
		severity:    "critical",
		owasp:       "A02:2025",
		exts:        nil,
		pattern:     regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{20,}`),
		title:       "Indikasi token GitHub tertanam di source code",
		summary:     "Terdeteksi pola Personal Access Token GitHub (nilai token tidak disimpan).",
		impact:      "Penyerang dapat mengakses repositori privat atau menyisipkan kode berbahaya.",
		remediation: "Cabut token segera di GitHub Settings dan simpan lewat environment aman.",
	},
	{
		code:        "secret_private_key",
		category:    "secret_leak",
		severity:    "critical",
		owasp:       "A02:2025",
		exts:        nil,
		pattern:     regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`),
		title:       "Indikasi Private Key tertanam di source code",
		summary:     "Terdeteksi header private key (isi kunci tidak disimpan).",
		impact:      "Private key yang bocor memungkinkan penyamaran identitas server atau dekripsi traffic.",
		remediation: "Hapus file/key dari repo, rotasi sertifikat/kunci segera.",
	},
}

// redactSecretValues scrubs any substring matching secret scan rules before persisting paths or filenames.
func redactSecretValues(raw string) string {
	out := raw
	for _, rule := range staticRules {
		if rule.category == "secret_leak" {
			out = rule.pattern.ReplaceAllString(out, "[REDACTED]")
		}
	}
	return out
}

func ScanDirectory(rootDir string) ([]SASTFinding, error) {
	findings := make([]SASTFinding, 0)
	seen := make(map[string]struct{})
	const maxFindings = 500

	err := filepath.WalkDir(rootDir, func(fullPath string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if _, skip := skippedZipDirs[strings.ToLower(d.Name())]; skip {
				return filepath.SkipDir
			}
			return nil
		}
		if len(findings) >= maxFindings {
			return nil
		}
		rel, err := filepath.Rel(rootDir, fullPath)
		if err != nil {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		if strings.HasSuffix(strings.ToLower(relSlash), "_test.go") || strings.Contains(strings.ToLower(relSlash), ".test.") {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(relSlash))
		data, err := os.ReadFile(fullPath)
		if err != nil {
			return err
		}
		if bytes.IndexByte(data, 0) >= 0 {
			return nil // skip binary files
		}

		safeRel := redactSecretValues(relSlash)
		pathSum := sha256.Sum256([]byte(relSlash))
		pathHash := hex.EncodeToString(pathSum[:])
		scanner := bufio.NewScanner(bytes.NewReader(data))
		scanner.Buffer(make([]byte, 64*1024), MaxSingleFileBytes+1)
		lineNo := 0
		for scanner.Scan() {
			lineNo++
			line := scanner.Text()
			for _, rule := range staticRules {
				if len(findings) >= maxFindings {
					break
				}
				if len(rule.exts) > 0 && !containsExt(rule.exts, ext) {
					continue
				}
				if rule.pattern.MatchString(line) {
					key := rule.code + "|" + pathHash
					if _, dup := seen[key]; dup {
						continue
					}
					seen[key] = struct{}{}
					findings = append(findings, SASTFinding{
						RuleCode:         rule.code,
						Category:         rule.category,
						Severity:         rule.severity,
						OWASPCategory:    rule.owasp,
						FilePath:         safeRel,
						PathHash:         pathHash,
						LineNumber:       lineNo,
						Title:            rule.title,
						SummaryPlain:     rule.summary,
						ImpactPlain:      rule.impact,
						RemediationSteps: rule.remediation,
					})
				}
			}
		}
		if sErr := scanner.Err(); sErr != nil {
			return sErr
		}
		return nil
	})
	return findings, err
}

func containsExt(exts []string, target string) bool {
	for _, e := range exts {
		if e == target {
			return true
		}
	}
	return false
}
