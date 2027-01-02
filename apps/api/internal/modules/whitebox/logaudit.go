package whitebox

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/bmafazi/kedavra/apps/api/internal/modules/auditlog"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/apperror"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

const (
	MaxLogBytes     = 5 * 1024 * 1024
	MaxLogLineBytes = 256 * 1024
)

var (
	// JSON / escaped-JSON header redaction (must run before plain key:value rules so trailing JSON fields stay intact)
	logJSONAuthRe      = regexp.MustCompile(`(?i)(\\?"(?:proxy-)?authorization\\?"\s*:\s*\\?")([^"\\]*)(\\?")`)
	logJSONCookieArrRe = regexp.MustCompile(`(?i)(\\?"(?:set-)?cookie\\?"\s*:\s*\[)[^\]]*(\])`)
	logJSONCookieRe    = regexp.MustCompile(`(?i)(\\?"(?:set-)?cookie\\?"\s*:\s*\\?")([^"\\]*)(\\?")`)

	// Plain text header / key-value redaction
	logAuthKVRe      = regexp.MustCompile(`(?i)((?:proxy-)?authorization\s*[:=]\s*)(?:(?:bearer|basic|digest|token)\s+)?[^\s;"',}]+`)
	logCookieRe      = regexp.MustCompile(`(?i)((?:set-)?cookie\s*[:=]\s*)[^\r\n]+`)
	logQuerySecretRe = regexp.MustCompile(`(?i)([?&](?:token|access_token|password|passwd|pass|pwd|secret|api_key|apikey|key|auth|session|jwt|sid)=)[^&\s"'#]+`)
	logCredURLRe     = regexp.MustCompile(`(?i)\b(mysql|postgres|postgresql|redis|mongodb|amqp)://[^\s'"` + "`" + `]+`)
	logHTTPCredURLRe = regexp.MustCompile(`(?i)\b(https?)://[^\s/'"` + "`" + `?#@]+@`)
	logEmailRe       = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)

	// Access / app log extraction helpers
	ipv4Re       = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	httpReqRe    = regexp.MustCompile(`"(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+([^\s"]+)\s+HTTP/[0-9.]+"\s+([1-5]\d{2})`)
	haproxyReqRe = regexp.MustCompile(`\s([1-5]\d{2})\s+(?:[+-]?\d+|-)\s+.*"(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+([^\s"]+)\s+HTTP/[0-9.]+"`)
	morganReqRe  = regexp.MustCompile(`(?i)\b(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(/[^\s"']+)\s+([1-5]\d{2})\b`)
	kvPathRe     = regexp.MustCompile(`(?i)\b(?:path|request_uri|uri|url)=([^\s"',}]+)`)
	kvStatusRe   = regexp.MustCompile(`(?i)\b(?:status|status_code|http_status)=([1-5]\d{2})\b`)

	// Threat detection patterns (evaluated strictly AFTER redaction!)
	webshellRe    = regexp.MustCompile(`(?i)(/(?:uploads|images|storage|media|files)/[^?\s]*\.php\b|/(?:shell|c99|r57|wso|alfa|b374k|uploader)\.php\b)`)
	sqliRe        = regexp.MustCompile(`(?i)(union(?:[\s+]|%20)+(?:all(?:[\s+]|%20)+)?select|information_schema|\bsleep\s*\(|\bbenchmark\s*\(|\bor(?:[\s+]|%20)+1\s*=\s*1|\bwaitfor(?:[\s+]|%20)+delay)`)
	traversalRe   = regexp.MustCompile(`(?i)(\.\./|\.\.\\|%2e%2e%2f|%2e%2e/|\.\.%2f|/etc/passwd|wp-config\.php|/\.env\b|/\.git/)`)
	rceRe         = regexp.MustCompile(`(?i)([?&](?:cmd|exec|command)=|base64_decode\s*\(|system\s*\(|\$\{jndi:|;\s*cat\s+|\|\s*sh\b)`)
	loginPathRe   = regexp.MustCompile(`(?i)/(?:wp-login\.php|admin/login|api/v1/auth/login|login|signin)\b`)
	appAuthFailRe = regexp.MustCompile(`(?i)(failed\s+login|login\s+failed|authentication\s+failed|auth\s+failed|invalid\s+credentials|wrong\s+password|incorrect\s+password|unauthorized\s+access)`)
	spamBotRe     = regexp.MustCompile(`(?i)(/xmlrpc\.php|/wp-json/wp/v2/users|sqlmap|nikto|acunetix|masscan|\b(?:slot|gacor|judol|togel|maxwin)\b)`)
	appErrRe      = regexp.MustCompile(`(?i)(pdoexception|sqlstate\[|fatal error|uncaught exception|stack trace:|call to undefined)`)
)

type LogAuditRequest struct {
	InputType        string `json:"input_type" validate:"required,oneof=access_log app_log"`
	Filename         string `json:"filename" validate:"omitempty,max=255"`
	Content          string `json:"content" validate:"required"`
	IsClientRedacted bool   `json:"is_client_redacted"`
	PersistFindings  bool   `json:"persist_findings"`
}

type LogCounter struct {
	Key   string `json:"key"`
	Count int    `json:"count"`
}

type LogAnomaly struct {
	RuleCode         string `json:"rule_code"`
	Severity         string `json:"severity"`
	OWASPCategory    string `json:"owasp_category"`
	Count            int    `json:"count"`
	Title            string `json:"title"`
	SummaryPlain     string `json:"summary_plain"`
	ImpactPlain      string `json:"impact_plain"`
	RemediationSteps string `json:"remediation_steps"`
}

type LogAnalysisResult struct {
	TotalLines     int          `json:"total_lines"`
	UniqueIPs      int          `json:"unique_ips"`
	Status404Count int          `json:"status_404_count"`
	Status500Count int          `json:"status_500_count"`
	SuspiciousHits int          `json:"suspicious_hits"`
	TopIPs         []LogCounter `json:"top_ips"`
	TopPaths       []LogCounter `json:"top_paths"`
	Anomalies      []LogAnomaly `json:"anomalies"`
	RedactedCount  int          `json:"redacted_count"`
}

type LogAuditResponse struct {
	ScanID          uuid.UUID         `json:"scan_id"`
	Status          string            `json:"status"`
	InputType       string            `json:"input_type"`
	WorkspacePurged bool              `json:"workspace_purged"`
	AISummary       string            `json:"ai_summary,omitempty"`
	ErrorMessage    *string           `json:"error_message"`
	Analysis        LogAnalysisResult `json:"analysis"`
	PersistedCount  int               `json:"persisted_count"`
}

func emptyLogAnalysisResult() LogAnalysisResult {
	return LogAnalysisResult{
		TopIPs:    make([]LogCounter, 0),
		TopPaths:  make([]LogCounter, 0),
		Anomalies: make([]LogAnomaly, 0),
	}
}

// RedactLogLine removes Authorization headers (plain and JSON), cookies/set-cookies
// (plain and JSON string/array), sensitive query params, emails, DB and HTTP(S)
// credential URLs, and AWS/GitHub secret patterns from a single log line.
func RedactLogLine(line string) (string, int) {
	count := 0
	out := line

	replaceJSON := func(re *regexp.Regexp) {
		out = re.ReplaceAllStringFunc(out, func(m string) string {
			sub := re.FindStringSubmatch(m)
			if len(sub) != 4 {
				return m
			}
			if strings.TrimSpace(sub[2]) == "[REDACTED]" {
				return m
			}
			count++
			return sub[1] + "[REDACTED]" + sub[3]
		})
	}
	replaceJSON(logJSONAuthRe)
	out = logJSONCookieArrRe.ReplaceAllStringFunc(out, func(m string) string {
		sub := logJSONCookieArrRe.FindStringSubmatch(m)
		if len(sub) != 3 {
			return m
		}
		if strings.Contains(m, `["[REDACTED]"]`) {
			return m
		}
		count++
		return sub[1] + `"[REDACTED]"` + sub[2]
	})
	replaceJSON(logJSONCookieRe)

	for _, re := range []struct {
		r   *regexp.Regexp
		rep string
	}{
		{logAuthKVRe, "${1}[REDACTED]"},
		{logCookieRe, "${1}[REDACTED]"},
		{logQuerySecretRe, "${1}[REDACTED]"},
		{logCredURLRe, "${1}://[REDACTED]"},
		{logHTTPCredURLRe, "${1}://[REDACTED]@"},
		{logEmailRe, "[EMAIL]"},
	} {
		next := re.r.ReplaceAllString(out, re.rep)
		if next != out {
			count++
			out = next
		}
	}
	redacted := redactSecretValues(out)
	if redacted != out {
		count++
		out = redacted
	}
	return out, count
}

func topCounters(m map[string]int, limit int) []LogCounter {
	out := make([]LogCounter, 0, len(m))
	for k, v := range m {
		out = append(out, LogCounter{Key: k, Count: v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Key < out[j].Key
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

func sanitizeLogPath(raw string) string {
	p := strings.TrimSpace(raw)
	p, _ = RedactLogLine(p)
	if idx := strings.IndexByte(p, '?'); idx >= 0 {
		p = p[:idx]
	}
	if idx := strings.IndexByte(p, '#'); idx >= 0 {
		p = p[:idx]
	}
	p = redactSecretValues(p)
	p = strings.ReplaceAll(p, "<", "")
	p = strings.ReplaceAll(p, ">", "")
	if len(p) > 120 {
		p = p[:120]
	}
	return p
}

func extractJSONReqFields(obj map[string]any, depth int) (reqPath string, statusCode int, ip string) {
	if depth > 4 {
		return "", 0, ""
	}
	norm := make(map[string]any, len(obj))
	for k, v := range obj {
		norm[strings.ToLower(k)] = v
	}
	pickStr := func(keys ...string) string {
		for _, k := range keys {
			if v, ok := norm[k].(string); ok && strings.TrimSpace(v) != "" {
				return strings.TrimSpace(v)
			}
		}
		return ""
	}
	pickInt := func(keys ...string) int {
		for _, k := range keys {
			switch v := norm[k].(type) {
			case float64:
				n := int(v)
				if n >= 100 && n <= 599 {
					return n
				}
			case string:
				if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n >= 100 && n <= 599 {
					return n
				}
			}
		}
		return 0
	}
	reqPath = pickStr("path", "request_uri", "uri", "url", "target")
	statusCode = pickInt("status", "status_code", "http_status", "statuscode")
	ip = pickStr("ip", "client_ip", "remote_addr", "remote_ip")
	for _, nestedKey := range []string{"req", "request", "context", "http"} {
		if sub, ok := norm[nestedKey].(map[string]any); ok {
			np, ns, ni := extractJSONReqFields(sub, depth+1)
			if reqPath == "" {
				reqPath = np
			}
			if statusCode == 0 {
				statusCode = ns
			}
			if ip == "" {
				ip = ni
			}
		}
	}
	if resObj, ok := norm["res"].(map[string]any); ok && statusCode == 0 {
		_, statusCode, _ = extractJSONReqFields(resObj, depth+1)
	}
	return reqPath, statusCode, ip
}

func extractRequestTargetAndStatus(safeLine string, inputType string) (reqPath string, statusCode int, structuredIP string) {
	if m := httpReqRe.FindStringSubmatch(safeLine); len(m) == 3 {
		statusCode, _ = strconv.Atoi(m[2])
		return m[1], statusCode, ""
	}
	if m := haproxyReqRe.FindStringSubmatch(safeLine); len(m) == 3 {
		statusCode, _ = strconv.Atoi(m[1])
		return m[2], statusCode, ""
	}
	// Structured JSON log (standalone or embedded context object like Laravel Monolog)
	if idx := strings.IndexByte(safeLine, '{'); idx >= 0 {
		var obj map[string]any
		dec := json.NewDecoder(strings.NewReader(safeLine[idx:]))
		if err := dec.Decode(&obj); err == nil {
			reqPath, statusCode, structuredIP = extractJSONReqFields(obj, 0)
			if reqPath != "" || statusCode != 0 || structuredIP != "" {
				return reqPath, statusCode, ipv4Re.FindString(structuredIP)
			}
		}
	}
	if inputType == "app_log" {
		if m := morganReqRe.FindStringSubmatch(safeLine); len(m) == 3 {
			statusCode, _ = strconv.Atoi(m[2])
			return m[1], statusCode, ""
		}
		if m := kvPathRe.FindStringSubmatch(safeLine); len(m) == 2 {
			reqPath = m[1]
		}
		if m := kvStatusRe.FindStringSubmatch(safeLine); len(m) == 2 {
			statusCode, _ = strconv.Atoi(m[1])
		}
	}
	return reqPath, statusCode, ""
}

// AnalyzeLogs streams raw log bytes line-by-line, redacts secrets before evaluation,
// and produces aggregate indicators without returning raw log lines.
func AnalyzeLogs(raw []byte, inputType string) (LogAnalysisResult, string, error) {
	res := emptyLogAnalysisResult()
	if len(raw) == 0 {
		return res, "", errors.New("konten log kosong")
	}
	if len(raw) > MaxLogBytes {
		return res, "", errors.New("ukuran log melebihi batas 5 MB")
	}
	if bytes.IndexByte(raw, 0) >= 0 {
		return res, "", errors.New("konten log mengandung byte biner tidak valid")
	}

	ipCounts := make(map[string]int)
	loginIPCounts := make(map[string]int)
	pathCounts := make(map[string]int)

	var webshellHits, sqliHits, traversalHits, rceHits, loginFailHits, spamHits, appErrHits int
	hasher := sha256.New()

	scanner := bufio.NewScanner(bytes.NewReader(raw))
	scanner.Buffer(make([]byte, 32*1024), MaxLogLineBytes)
	for scanner.Scan() {
		res.TotalLines++
		safeLine, rc := RedactLogLine(scanner.Text())
		res.RedactedCount += rc
		hasher.Write([]byte(safeLine))
		hasher.Write([]byte("\n"))

		reqPath, statusCode, structuredIP := extractRequestTargetAndStatus(safeLine, inputType)
		ip := structuredIP
		if ip == "" {
			if m := ipv4Re.FindString(safeLine); m != "" {
				ip = m
			}
		}
		if ip != "" {
			ipCounts[ip]++
		}

		if statusCode == 404 {
			res.Status404Count++
		} else if statusCode >= 500 && statusCode <= 599 {
			res.Status500Count++
		}

		lineSuspicious := false
		isLoginFailureStatus := statusCode == 401 || statusCode == 403 || statusCode == 429
		if reqPath != "" {
			safePath := sanitizeLogPath(reqPath)
			if webshellRe.MatchString(reqPath) {
				webshellHits++
				lineSuspicious = true
				pathCounts[safePath]++
			}
			if sqliRe.MatchString(reqPath) {
				sqliHits++
				lineSuspicious = true
				pathCounts[safePath]++
			}
			if traversalRe.MatchString(reqPath) {
				traversalHits++
				lineSuspicious = true
				pathCounts[safePath]++
			}
			if rceRe.MatchString(reqPath) {
				rceHits++
				lineSuspicious = true
				pathCounts[safePath]++
			}
			if loginPathRe.MatchString(reqPath) && isLoginFailureStatus {
				loginFailHits++
				if ip != "" {
					loginIPCounts[ip]++
				}
			} else if inputType == "app_log" && appAuthFailRe.MatchString(safeLine) {
				loginFailHits++
				if ip != "" {
					loginIPCounts[ip]++
				}
			}
			if spamBotRe.MatchString(reqPath) || spamBotRe.MatchString(safeLine) {
				spamHits++
				lineSuspicious = true
				pathCounts[safePath]++
			}
		} else {
			if inputType == "app_log" && appAuthFailRe.MatchString(safeLine) {
				loginFailHits++
				if ip != "" {
					loginIPCounts[ip]++
				}
			}
			if spamBotRe.MatchString(safeLine) {
				spamHits++
				lineSuspicious = true
			}
		}

		if inputType == "app_log" || appErrRe.MatchString(safeLine) {
			if appErrRe.MatchString(safeLine) {
				appErrHits++
				lineSuspicious = true
			}
		}
		if lineSuspicious {
			res.SuspiciousHits++
		}
	}
	if err := scanner.Err(); err != nil {
		return emptyLogAnalysisResult(), "", fmt.Errorf("pembacaan log tidak lengkap: %w", err)
	}

	res.UniqueIPs = len(ipCounts)
	res.TopIPs = topCounters(ipCounts, 5)
	res.TopPaths = topCounters(pathCounts, 5)

	maxLoginByIP := 0
	for _, c := range loginIPCounts {
		if c > maxLoginByIP {
			maxLoginByIP = c
		}
	}

	anomalies := make([]LogAnomaly, 0)
	if webshellHits > 0 {
		anomalies = append(anomalies, LogAnomaly{
			RuleCode:         "log_webshell_probe",
			Severity:         "critical",
			OWASPCategory:    "A05:2025",
			Count:            webshellHits,
			Title:            "Indikasi akses/probe webshell pada log",
			SummaryPlain:     fmt.Sprintf("Ditemukan %d baris permintaan mengarah ke file PHP di folder upload/storage atau nama webshell umum.", webshellHits),
			ImpactPlain:      "Bila salah satu file benar-benar terpasang, penyerang dapat mengendalikan server dan menyisipkan konten judol.",
			RemediationSteps: "Periksa segera folder /uploads, /images, dan /storage; hapus file asing dan blokir eksekusi PHP di folder upload.",
		})
	}
	if sqliHits > 0 {
		anomalies = append(anomalies, LogAnomaly{
			RuleCode:         "log_sqli_pattern",
			Severity:         "high",
			OWASPCategory:    "A05:2025",
			Count:            sqliHits,
			Title:            "Pola serangan SQL Injection terdeteksi pada log",
			SummaryPlain:     fmt.Sprintf("Ditemukan %d permintaan dengan indikator payload SQL Injection.", sqliHits),
			ImpactPlain:      "Berisiko membocorkan data atau mengambil alih akun jika ada endpoint tanpa prepared statement.",
			RemediationSteps: "Audit endpoint terkait, pastikan seluruh query memakai parameter binding, dan pertimbangkan rate limit/WAF.",
		})
	}
	if traversalHits > 0 {
		anomalies = append(anomalies, LogAnomaly{
			RuleCode:         "log_path_traversal",
			Severity:         "high",
			OWASPCategory:    "A01:2025",
			Count:            traversalHits,
			Title:            "Percobaan path traversal / akses file rahasia pada log",
			SummaryPlain:     fmt.Sprintf("Ditemukan %d percobaan akses path sensitif seperti `.env`, `.git`, `wp-config.php`, atau `../`.", traversalHits),
			ImpactPlain:      "Kredensial atau file konfigurasi bisa terbaca bila web server tidak memblokir akses file tersembunyi.",
			RemediationSteps: "Blokir akses ke file tersembunyi di Nginx/Apache2 dan validasi parameter path file pada kode aplikasi.",
		})
	}
	if rceHits > 0 {
		anomalies = append(anomalies, LogAnomaly{
			RuleCode:         "log_rce_pattern",
			Severity:         "critical",
			OWASPCategory:    "A05:2025",
			Count:            rceHits,
			Title:            "Indikasi percobaan RCE / command injection pada log",
			SummaryPlain:     fmt.Sprintf("Ditemukan %d permintaan dengan pola eksekusi perintah berbahaya.", rceHits),
			ImpactPlain:      "Penyerang dapat mengambil alih server jika endpoint rentan mengeksekusi input pengguna.",
			RemediationSteps: "Periksa status respons (200 vs 403/404), patch framework/plugin, dan audit penggunaan exec/system.",
		})
	}
	if maxLoginByIP >= 10 || loginFailHits >= 20 {
		count := maxLoginByIP
		if loginFailHits > count {
			count = loginFailHits
		}
		anomalies = append(anomalies, LogAnomaly{
			RuleCode:         "log_bruteforce_login",
			Severity:         "high",
			OWASPCategory:    "A07:2025",
			Count:            count,
			Title:            "Indikasi brute-force login pada log",
			SummaryPlain:     fmt.Sprintf("Terdeteksi pola percobaan login gagal berulang tinggi (puncak %d hit).", count),
			ImpactPlain:      "Akun admin dengan password lemah berisiko ditembus untuk defacement atau penyisipan spam.",
			RemediationSteps: "Aktifkan rate limiting login, lockout sementara, MFA, dan pastikan password admin kuat.",
		})
	}
	if res.Status404Count >= 20 || res.Status500Count >= 10 {
		anomalies = append(anomalies, LogAnomaly{
			RuleCode:         "log_404_500_spike",
			Severity:         "medium",
			OWASPCategory:    "A09:2025",
			Count:            res.Status404Count + res.Status500Count,
			Title:            "Lonjakan error HTTP 404/500 pada log",
			SummaryPlain:     fmt.Sprintf("Tercatat %d respons 404 dan %d respons 5xx dalam potongan log.", res.Status404Count, res.Status500Count),
			ImpactPlain:      "Lonjakan 404 menandakan scanning otomatis; lonjakan 5xx bisa berarti error aplikasi atau percobaan eksploit.",
			RemediationSteps: "Tinjau error log aplikasi untuk 5xx dan batasi IP scanner agresif di firewall/HAProxy.",
		})
	}
	if spamHits > 0 {
		anomalies = append(anomalies, LogAnomaly{
			RuleCode:         "log_spam_bot_activity",
			Severity:         "medium",
			OWASPCategory:    "A02:2025",
			Count:            spamHits,
			Title:            "Aktivitas bot scanner / spam judol terdeteksi pada log",
			SummaryPlain:     fmt.Sprintf("Ditemukan %d baris aktivitas bot scanner atau kata kunci spam/judol.", spamHits),
			ImpactPlain:      "Situs berpotensi sedang dipetakan untuk penyisipan halaman judol atau penyalahgunaan xmlrpc/API.",
			RemediationSteps: "Batasi `xmlrpc.php`, cek file halaman asing yang baru dibuat, dan pantau perubahan sitemap.",
		})
	}
	if appErrHits >= 5 {
		anomalies = append(anomalies, LogAnomaly{
			RuleCode:         "log_app_exception_spike",
			Severity:         "medium",
			OWASPCategory:    "A10:2025",
			Count:            appErrHits,
			Title:            "Lonjakan exception / error database di log aplikasi",
			SummaryPlain:     fmt.Sprintf("Ditemukan %d entri error fatal/exception/SQLSTATE pada app log.", appErrHits),
			ImpactPlain:      "Error berulang dapat mengganggu layanan atau menandakan probing ke endpoint rentan.",
			RemediationSteps: "Perbaiki exception yang muncul berulang dan pastikan mode debug production dimatikan.",
		})
	}
	res.Anomalies = anomalies
	return res, hex.EncodeToString(hasher.Sum(nil)), nil
}

func (s *Service) AnalyzeLogUpload(ctx context.Context, assetIDRaw string, req LogAuditRequest, actorID uuid.UUID, ip string) (LogAuditResponse, error) {
	assetID, err := uuid.Parse(strings.TrimSpace(assetIDRaw))
	if err != nil {
		return LogAuditResponse{}, apperror.BadRequest("ID website tidak valid.")
	}
	ok, err := s.assetExists(ctx, assetID)
	if err != nil {
		return LogAuditResponse{}, apperror.Internal(err)
	}
	if !ok {
		return LogAuditResponse{}, apperror.NotFound("Website tidak ditemukan.")
	}
	if req.Filename != "" {
		base := strings.ToLower(path.Base(strings.ReplaceAll(strings.TrimSpace(req.Filename), "\\", "/")))
		ext := strings.ToLower(path.Ext(base))
		if _, bad := forbiddenSourceExts[ext]; bad || base == ".env" || strings.HasPrefix(base, ".env.") {
			return LogAuditResponse{}, apperror.New(http.StatusUnprocessableEntity, apperror.CodeValidation, "File sensitif (.pem, .key, .pfx, .p12, .sql, .env) ditolak keras.", nil)
		}
	}

	raw := []byte(req.Content)
	analysis, contentHash, analyzeErr := AnalyzeLogs(raw, req.InputType)
	now := s.now()
	scanStatus := "completed"
	var errMsg *string
	if analyzeErr != nil {
		scanStatus = "failed"
		analysis = emptyLogAnalysisResult()
		msg := analyzeErr.Error()
		if len(msg) > 500 {
			msg = msg[:500]
		}
		errMsg = &msg
		sum := sha256.Sum256(raw)
		contentHash = hex.EncodeToString(sum[:])
	}

	// Fixed artifact name — never persist caller-supplied filename metadata.
	origName := "access.log"
	if req.InputType == "app_log" {
		origName = "app.log"
	}

	artifactID, _ := uuid.NewV7()
	scanID, _ := uuid.NewV7()
	summaryBytes, _ := json.Marshal(map[string]any{
		"total_lines":      analysis.TotalLines,
		"unique_ips":       analysis.UniqueIPs,
		"status_404_count": analysis.Status404Count,
		"status_500_count": analysis.Status500Count,
		"suspicious_hits":  analysis.SuspiciousHits,
		"findings_count":   len(analysis.Anomalies),
		"workspace_purged": true, // processed strictly in-memory; raw log never written to disk
	})

	artifact := WhiteboxArtifact{
		ID:               artifactID,
		AssetID:          assetID,
		InputType:        req.InputType,
		OriginalName:     origName,
		ContentHash:      contentHash,
		SizeBytes:        int64(len(raw)),
		IsClientRedacted: req.IsClientRedacted,
		StorageKey:       nil,
		PurgedAt:         &now,
		UploadedBy:       &actorID,
		CreatedAt:        now,
	}
	scanRec := WhiteboxScan{
		ID:            scanID,
		AssetID:       assetID,
		ArtifactID:    &artifactID,
		InputType:     req.InputType,
		Status:        scanStatus,
		FindingsCount: len(analysis.Anomalies),
		SummaryJSON:   json.RawMessage(summaryBytes),
		ErrorMessage:  errMsg,
		CreatedBy:     &actorID,
		CreatedAt:     now,
		FinishedAt:    &now,
	}

	persisted := 0
	err = s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if txErr := tx.Create(&artifact).Error; txErr != nil {
			return apperror.Internal(txErr)
		}
		if txErr := tx.Create(&scanRec).Error; txErr != nil {
			return apperror.Internal(txErr)
		}
		if scanStatus == "completed" && req.PersistFindings {
			for _, a := range analysis.Anomalies {
				fpSum := sha256.Sum256([]byte("log|" + assetID.String() + "|" + a.RuleCode))
				fp := hex.EncodeToString(fpSum[:])
				fid, _ := uuid.NewV7()
				if txErr := tx.Exec(`
					INSERT INTO findings (
						id, asset_id, fingerprint, rule_code, category, severity, status, source, detection_mode,
						owasp_category, title, summary_plain, impact_plain, remediation_steps,
						first_seen_at, last_seen_at, occurrence_count, created_at, updated_at
					)
					VALUES (?, ?, ?, ?, 'log_anomaly', ?::severity_level, 'open', 'automated', 'white_box',
						?, ?, ?, ?, ?,
						?, ?, 1, ?, ?)
					ON CONFLICT (asset_id, fingerprint) DO UPDATE SET
						last_seen_at = GREATEST(findings.last_seen_at, EXCLUDED.last_seen_at),
						updated_at = EXCLUDED.updated_at
				`, fid, assetID, fp, a.RuleCode, a.Severity, a.OWASPCategory,
					a.Title, a.SummaryPlain, a.ImpactPlain, a.RemediationSteps, now, now, now, now).Error; txErr != nil {
					return apperror.Internal(txErr)
				}
				persisted++
			}
		}
		return s.audit.RecordInTx(ctx, tx, auditlog.Entry{
			ActorID:      &actorID,
			Action:       "whitebox_log.audit",
			ResourceType: "whitebox_scan",
			ResourceID:   &scanID,
			Metadata: map[string]any{
				"input_type":         req.InputType,
				"status":             scanStatus,
				"is_client_redacted": req.IsClientRedacted,
				"findings_count":     len(analysis.Anomalies),
				"size_bytes":         len(raw),
			},
			IPAddress: ip,
		})
	})
	if err != nil {
		return LogAuditResponse{}, err
	}

	return LogAuditResponse{
		ScanID:          scanID,
		Status:          scanStatus,
		InputType:       req.InputType,
		WorkspacePurged: true,
		ErrorMessage:    errMsg,
		Analysis:        analysis,
		PersistedCount:  persisted,
	}, nil
}
