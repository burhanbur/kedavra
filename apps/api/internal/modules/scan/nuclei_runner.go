package scan

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	CheckKeyNucleiCurated = "nuclei_curated"

	DefaultNucleiBinaryPath  = "/usr/local/bin/nuclei"
	DefaultNucleiTemplateDir = "/opt/kedavra/nuclei-templates"
	DefaultNucleiRateLimit   = 5
	DefaultNucleiTimeout     = 90 * time.Second

	maxNucleiJSONLLines     = 512
	maxNucleiJSONLLineBytes = 64 * 1024
	maxNucleiOutputBytes    = 4 * 1024 * 1024
	excludedNucleiTags      = "dos,fuzz,intrusive,bruteforce,sqli-time,rce,upload"
)

var (
	// AllowedNucleiStandardTemplates are curated, non-destructive template directories
	// permitted under the `standard` profile.
	AllowedNucleiStandardTemplates = []string{
		"http/misconfiguration",
		"http/exposures/configs",
		"http/exposures/backups",
		"http/technologies",
		"ssl",
	}

	// AllowedNucleiActiveTemplates adds curated CVE checks under the `active` profile
	// (strictly gated by written active_scan_approved_by + active_scan_approved_at).
	AllowedNucleiActiveTemplates = []string{
		"http/misconfiguration",
		"http/exposures/configs",
		"http/exposures/backups",
		"http/technologies",
		"ssl",
		"http/cves",
	}

	nucleiTemplateIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	nucleiCVEPattern        = regexp.MustCompile(`(?i)^CVE-[0-9]{4}-[0-9]{4,7}$`)
	nucleiCWEPattern        = regexp.MustCompile(`(?i)^CWE-[0-9]{1,6}$`)
	shellMetaChars          = ";|&$`()<>\\\"'\r\n\t "
)

var (
	ErrNucleiDisabled        = errors.New("nuclei belum diaktifkan di server (NUCLEI_ENABLED=false)")
	ErrNucleiInvalidTarget   = errors.New("target URL tidak aman untuk runner nuclei")
	ErrNucleiInvalidTemplate = errors.New("template nuclei tidak berada pada allowlist aman")
	ErrNucleiNotApproved     = errors.New("profil scan ini memerlukan persetujuan tertulis terlebih dahulu")
	ErrNucleiRootForbidden   = errors.New("runner nuclei tidak boleh dijalankan sebagai root")
)

type NucleiConfig struct {
	Enabled        bool
	BinaryPath     string
	TemplateDir    string
	RateLimit      int
	Timeout        time.Duration
	RequireNonRoot bool
	EgressPolicy   string   // Must be "fail_closed" before Nuclei may launch.
	Templates      []string // Optional subset; every entry MUST be inside the curated allowlist.
}

type CommandRunner func(ctx context.Context, binary string, args []string) ([]byte, error)

func minimalNucleiEnv() []string {
	return []string{
		"PATH=/usr/local/bin:/usr/bin:/bin",
		"HOME=/tmp",
		"TMPDIR=/tmp",
	}
}

func DefaultCommandRunner(ctx context.Context, binary string, args []string) ([]byte, error) {
	// Strictly execute binary directly with argv slice, minimal env, and /tmp cwd — NEVER invoke a shell.
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Env = minimalNucleiEnv()
	cmd.Dir = "/tmp"
	var stdout bytes.Buffer
	cmd.Stdout = &limitedBuffer{buf: &stdout, max: maxNucleiOutputBytes}
	cmd.Stderr = &limitedBuffer{buf: &bytes.Buffer{}, max: 16 * 1024}
	err := cmd.Run()
	return stdout.Bytes(), err
}

type limitedBuffer struct {
	buf *bytes.Buffer
	max int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if l.buf.Len() >= l.max {
		return len(p), nil
	}
	remain := l.max - l.buf.Len()
	if len(p) > remain {
		p = p[:remain]
	}
	return l.buf.Write(p)
}

// ValidateNucleiTarget guards against command, flag, and control-character injection.
func ValidateNucleiTarget(rawURL string) (string, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" || strings.HasPrefix(trimmed, "-") {
		return "", ErrNucleiInvalidTarget
	}
	if strings.ContainsAny(trimmed, shellMetaChars) {
		return "", ErrNucleiInvalidTarget
	}
	for _, r := range trimmed {
		if r < 0x20 || r == 0x7f {
			return "", ErrNucleiInvalidTarget
		}
	}
	parsed, err := url.ParseRequestURI(trimmed)
	if err != nil || parsed.Host == "" {
		return "", ErrNucleiInvalidTarget
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", ErrNucleiInvalidTarget
	}
	if parsed.User != nil || parsed.Fragment != "" {
		return "", ErrNucleiInvalidTarget
	}
	if strings.HasPrefix(parsed.Hostname(), "-") {
		return "", ErrNucleiInvalidTarget
	}
	return parsed.String(), nil
}

// ValidateNucleiAllowed enforces profile & written approval gates before running Nuclei.
func ValidateNucleiAllowed(asset AssetTarget, profile string, policy ScanPolicy) error {
	if profile != ProfileStandard && profile != ProfileActive {
		return fmt.Errorf("nuclei hanya berjalan pada profil standard atau active")
	}
	if err := ValidateTargetAllowed(asset, profile, policy); err != nil {
		return err
	}
	if strings.EqualFold(asset.Environment, "production") {
		if asset.ActiveScanApprovedBy == nil || asset.ActiveScanApprovedAt == nil {
			return ErrNucleiNotApproved
		}
	}
	return nil
}

// ResolveNucleiTemplates returns validated allowlisted template paths resolved under templateDir.
func ResolveNucleiTemplates(profile, templateDir string, requested []string) ([]string, error) {
	allowedList := AllowedNucleiStandardTemplates
	if profile == ProfileActive {
		allowedList = AllowedNucleiActiveTemplates
	}
	allowedSet := make(map[string]struct{}, len(allowedList))
	for _, t := range allowedList {
		allowedSet[t] = struct{}{}
	}
	cleanBase := filepath.Clean(strings.TrimSpace(templateDir))
	if !filepath.IsAbs(cleanBase) || strings.ContainsAny(cleanBase, shellMetaChars) {
		return nil, ErrNucleiInvalidTemplate
	}
	candidates := allowedList
	if len(requested) > 0 {
		candidates = requested
	}
	resolved := make([]string, 0, len(candidates))
	for _, raw := range candidates {
		entry := strings.TrimSpace(raw)
		if entry == "" || strings.HasPrefix(entry, "-") || filepath.IsAbs(entry) || strings.Contains(entry, "..") || strings.ContainsAny(entry, shellMetaChars) {
			return nil, fmt.Errorf("%w: %q", ErrNucleiInvalidTemplate, raw)
		}
		norm := filepath.ToSlash(filepath.Clean(entry))
		if _, ok := allowedSet[norm]; !ok {
			return nil, fmt.Errorf("%w: %q", ErrNucleiInvalidTemplate, raw)
		}
		full := filepath.Join(cleanBase, filepath.FromSlash(norm))
		if !strings.HasPrefix(full, cleanBase+string(filepath.Separator)) {
			return nil, fmt.Errorf("%w: %q", ErrNucleiInvalidTemplate, raw)
		}
		resolved = append(resolved, full)
	}
	return resolved, nil
}

// BuildNucleiArgs constructs a shell-free argv slice with strict rate-limit, timeout,
// JSONL output, no update/OOB/interactsh, and excluded intrusive tags.
func BuildNucleiArgs(cfg NucleiConfig, profile, targetURL string) ([]string, error) {
	safeTarget, err := ValidateNucleiTarget(targetURL)
	if err != nil {
		return nil, err
	}
	binary := strings.TrimSpace(cfg.BinaryPath)
	if !filepath.IsAbs(binary) || strings.ContainsAny(binary, shellMetaChars) {
		return nil, fmt.Errorf("%w: binary path tidak valid", ErrNucleiInvalidTarget)
	}
	templates, err := ResolveNucleiTemplates(profile, cfg.TemplateDir, cfg.Templates)
	if err != nil {
		return nil, err
	}
	rl := cfg.RateLimit
	if rl < 1 {
		rl = DefaultNucleiRateLimit
	}
	if rl > 20 {
		rl = 20
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultNucleiTimeout
	}
	if timeout > 300*time.Second {
		timeout = 300 * time.Second
	}
	reqTimeoutSec := max(5, min(30, int(timeout.Seconds()/6)))

	args := []string{
		"-u", safeTarget,
		"-jsonl",
		"-silent",
		"-nc",
		"-duc",
		"-ni",
		"-rl", strconv.Itoa(rl),
		"-timeout", strconv.Itoa(reqTimeoutSec),
		"-retries", "1",
		"-etags", excludedNucleiTags,
	}
	for _, tpl := range templates {
		args = append(args, "-t", tpl)
	}
	return args, nil
}

type nucleiJSONLLine struct {
	TemplateID string `json:"template-id"`
	Info       struct {
		Severity       string `json:"severity"`
		Classification struct {
			CVEID []string `json:"cve-id"`
			CWEID []string `json:"cwe-id"`
		} `json:"classification"`
	} `json:"info"`
	MatchedAt string `json:"matched-at"`
	Type      string `json:"type"`
	// Intentionally omit request, response, curl-command, and extracted-results.
}

// sanitizeNucleiOrigin returns scheme://lowercase-host[:non-default-port] ONLY (no path/query/fragment).
func sanitizeNucleiOrigin(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Host == "" {
		return ""
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return ""
	}
	host := strings.ToLower(parsed.Hostname())
	port := parsed.Port()
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port != "" {
		return scheme + "://" + host + ":" + port
	}
	return scheme + "://" + host
}

// ParseNucleiJSONL parses bounded JSONL output from Nuclei, strips raw request/response
// secrets and query strings, normalizes severity & OWASP mapping, and deduplicates candidates.
func ParseNucleiJSONL(data []byte) ([]FindingCandidate, error) {
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 4096), maxNucleiJSONLLineBytes)

	seen := make(map[string]struct{})
	out := make([]FindingCandidate, 0)
	lineCount := 0

	for scanner.Scan() {
		lineCount++
		if lineCount > maxNucleiJSONLLines {
			break
		}
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var rec nucleiJSONLLine
		if err := json.Unmarshal(line, &rec); err != nil {
			continue
		}
		tplID := strings.TrimSpace(rec.TemplateID)
		if !nucleiTemplateIDPattern.MatchString(tplID) {
			continue
		}
		matchedOrigin := sanitizeNucleiOrigin(rec.MatchedAt)
		dedupKey := tplID + "|" + matchedOrigin
		if _, dup := seen[dedupKey]; dup {
			continue
		}
		seen[dedupKey] = struct{}{}

		sev := strings.ToLower(strings.TrimSpace(rec.Info.Severity))
		switch sev {
		case SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow, SeverityInfo:
		default:
			sev = SeverityInfo
		}

		var cveID string
		for _, c := range rec.Info.Classification.CVEID {
			if nucleiCVEPattern.MatchString(strings.TrimSpace(c)) {
				cveID = strings.ToUpper(strings.TrimSpace(c))
				break
			}
		}
		var cwePtr *string
		for _, c := range rec.Info.Classification.CWEID {
			if nucleiCWEPattern.MatchString(strings.TrimSpace(c)) {
				val := strings.ToUpper(strings.TrimSpace(c))
				cwePtr = &val
				break
			}
		}

		category := "config"
		owasp := "A02:2025"
		if cveID != "" {
			category = "supply_chain"
			owasp = "A03:2025"
		} else if strings.Contains(strings.ToLower(tplID), "sqli") || strings.Contains(strings.ToLower(tplID), "xss") {
			category = "vuln"
			owasp = "A05:2025"
		} else if strings.Contains(strings.ToLower(tplID), "ssl") || strings.Contains(strings.ToLower(tplID), "tls") {
			category = "tls"
			owasp = "A04:2025"
		}

		// Strictly discard free-form info.name/info.description and URL paths.
		title := fmt.Sprintf("Temuan terkurasi Nuclei (%s)", tplID)
		summary := "Template terkurasi Nuclei mendeteksi indikasi masalah keamanan atau konfigurasi yang perlu diperiksa."
		recType := strings.ToLower(strings.TrimSpace(rec.Type))
		switch recType {
		case "http", "dns", "ssl", "network":
		default:
			recType = "other"
		}

		var affectedPtr *string
		if matchedOrigin != "" {
			u := matchedOrigin
			affectedPtr = &u
		}
		evMap := map[string]any{
			"template_id": tplID,
			"severity":    sev,
			"type":        recType,
		}
		if cveID != "" {
			evMap["cve_id"] = cveID
		}
		if matchedOrigin != "" {
			evMap["origin"] = matchedOrigin
		}

		out = append(out, FindingCandidate{
			RuleCode:         "nuclei:" + tplID,
			Category:         category,
			Severity:         sev,
			Title:            title,
			SummaryPlain:     summary,
			ImpactPlain:      "Kerentanan yang terdeteksi template terkurasi dapat dimanfaatkan untuk mengganggu keamanan aplikasi bila tidak segera ditambal.",
			RemediationSteps: "Periksa konfigurasi atau versi komponen terkait, terapkan patch keamanan resmi, lalu jalankan re-scan verifikasi.",
			OWASPCategory:    &owasp,
			CWEID:            cwePtr,
			AffectedURL:      affectedPtr,
			Location:         "nuclei:" + tplID,
			EvidenceRedacted: marshalJSON(evMap),
		})
	}
	return out, scanner.Err()
}

// NucleiCheck executes the isolated, non-shell curated Nuclei runner for standard/active profiles.
type NucleiCheck struct {
	Config NucleiConfig
	Policy ScanPolicy
	Runner CommandRunner
	EUID   func() int
}

func (NucleiCheck) Key() string { return CheckKeyNucleiCurated }

func (NucleiCheck) SupportsProfile(profile string) bool {
	return profile == ProfileStandard || profile == ProfileActive
}

func (c NucleiCheck) Run(ctx context.Context, input CheckInput) CheckResult {
	if !c.Config.Enabled {
		return CheckResult{
			Status:  CheckStatusSkipped,
			Summary: "Runner Nuclei nonaktif di server (NUCLEI_ENABLED=false).",
			Details: marshalJSON(map[string]any{"enabled": false}),
		}
	}
	if !strings.EqualFold(strings.TrimSpace(c.Config.EgressPolicy), "fail_closed") {
		return CheckResult{
			Status:  CheckStatusError,
			Summary: "Runner Nuclei diblokir karena kebijakan egress fail-closed belum aktif.",
			Details: marshalJSON(map[string]any{"blocked": true}),
		}
	}
	if err := ValidateNucleiAllowed(input.Asset, input.ScanRun.Profile, c.Policy); err != nil {
		return CheckResult{
			Status:  CheckStatusError,
			Summary: err.Error(),
			Details: marshalJSON(map[string]any{"blocked": true}),
		}
	}
	euidFn := c.EUID
	if euidFn == nil {
		euidFn = os.Geteuid
	}
	if c.Config.RequireNonRoot && euidFn() == 0 {
		return CheckResult{
			Status:  CheckStatusError,
			Summary: ErrNucleiRootForbidden.Error(),
			Details: marshalJSON(map[string]any{"blocked": true}),
		}
	}
	args, err := BuildNucleiArgs(c.Config, input.ScanRun.Profile, input.ScanRun.TargetURL)
	if err != nil {
		return CheckResult{
			Status:  CheckStatusError,
			Summary: err.Error(),
			Details: marshalJSON(map[string]any{"blocked": true}),
		}
	}
	runner := c.Runner
	if runner == nil {
		runner = DefaultCommandRunner
	}
	timeout := c.Config.Timeout
	if timeout <= 0 {
		timeout = DefaultNucleiTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	rawOut, runErr := runner(runCtx, c.Config.BinaryPath, args)
	findings, parseErr := ParseNucleiJSONL(rawOut)
	if parseErr != nil {
		return CheckResult{
			Status:  CheckStatusError,
			Summary: "Gagal membaca output JSONL dari Nuclei.",
			Details: marshalJSON(map[string]any{"parse_error": true}),
		}
	}
	if runErr != nil {
		// Preserve valid parsed findings if any, mark check error so auto-resolve does not fire.
		return CheckResult{
			Status:   CheckStatusError,
			Summary:  "Eksekusi Nuclei tidak selesai dengan sempurna.",
			Details:  marshalJSON(map[string]any{"findings_count": len(findings), "incomplete": true}),
			Findings: findings,
		}
	}
	status := CheckStatusPassed
	summary := "Tidak ada temuan dari template terkurasi Nuclei."
	if len(findings) > 0 {
		status = CheckStatusWarning
		summary = fmt.Sprintf("Nuclei menemukan %d indikasi kerentanan dari template terkurasi.", len(findings))
	}
	return CheckResult{
		Status:   status,
		Summary:  summary,
		Details:  marshalJSON(map[string]any{"findings_count": len(findings), "rate_limit": c.Config.RateLimit}),
		Findings: findings,
	}
}
