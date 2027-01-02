package scan

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"golang.org/x/net/html"
)

const CheckKeyTechFingerprint = "tech_fingerprint"

// DetectedTechnology is a bounded passive fingerprint observation.
type DetectedTechnology struct {
	Name       string `json:"name"`
	Version    string `json:"version"`
	Category   string `json:"category"`
	Confidence string `json:"confidence"`
	IsEOL      bool   `json:"is_eol"`
	EOLReason  string `json:"eol_reason,omitempty"`
}

type AssetTechnology struct {
	ID          uuid.UUID `gorm:"type:uuid;primaryKey" json:"id"`
	AssetID     uuid.UUID `gorm:"type:uuid;not null" json:"asset_id"`
	Name        string    `gorm:"type:varchar(120);not null" json:"name"`
	Version     string    `gorm:"type:varchar(80);not null;default:''" json:"version"`
	Category    string    `gorm:"type:varchar(80);not null" json:"category"`
	Confidence  string    `gorm:"type:varchar(30);not null;default:'medium'" json:"confidence"`
	FirstSeenAt time.Time `gorm:"not null" json:"first_seen_at"`
	LastSeenAt  time.Time `gorm:"not null" json:"last_seen_at"`
}

func (AssetTechnology) TableName() string { return "asset_technologies" }

type AssetTechnologyResponse struct {
	ID          uuid.UUID `json:"id"`
	AssetID     uuid.UUID `json:"asset_id"`
	Name        string    `json:"name"`
	Version     string    `json:"version"`
	Category    string    `json:"category"`
	Confidence  string    `json:"confidence"`
	IsEOL       bool      `json:"is_eol"`
	EOLReason   string    `json:"eol_reason,omitempty"`
	FirstSeenAt time.Time `json:"first_seen_at"`
	LastSeenAt  time.Time `json:"last_seen_at"`
}

var (
	versionTokenPattern = regexp.MustCompile(`^[0-9]+(?:\.[0-9]+){0,3}$`)
	serverNginxRe       = regexp.MustCompile(`(?i)\bnginx(?:/([0-9]+(?:\.[0-9]+){0,3}))?`)
	serverApacheRe      = regexp.MustCompile(`(?i)\bapache(?:/([0-9]+(?:\.[0-9]+){0,3}))?`)
	serverIISRe         = regexp.MustCompile(`(?i)\bmicrosoft-iis(?:/([0-9]+(?:\.[0-9]+){0,3}))?`)
	poweredPHPRe        = regexp.MustCompile(`(?i)\bphp(?:/([0-9]+(?:\.[0-9]+){0,3}))?`)
	genWordPressRe      = regexp.MustCompile(`(?i)\bwordpress\s+([0-9]+(?:\.[0-9]+){0,3})`)
	genOJSRe            = regexp.MustCompile(`(?i)\bopen journal systems\s+([0-9]+(?:\.[0-9]+){0,3})`)
)

// TechFingerprintCheck passively inspects headers, cookie names (in-memory only),
// and safe HTML meta/asset signatures without aggressive probing.
type TechFingerprintCheck struct{}

func (TechFingerprintCheck) Key() string                   { return CheckKeyTechFingerprint }
func (TechFingerprintCheck) SupportsProfile(_ string) bool { return true }

func (TechFingerprintCheck) Run(ctx context.Context, input CheckInput) CheckResult {
	if input.Client == nil {
		return CheckResult{Status: CheckStatusError, Summary: "HTTP client aman (safefetch) belum tersedia.", Details: marshalJSON(map[string]any{})}
	}
	resp, err := safeFetchSameOrigin(ctx, input.Client, input.ScanRun.TargetURL, "")
	if err != nil {
		return CheckResult{Status: CheckStatusError, Summary: "Gagal mengambil respons untuk fingerprinting teknologi.", Details: marshalJSON(map[string]any{})}
	}
	detected := DetectTechnologiesFromResponse(resp.Headers, resp.Body)

	var findings []FindingCandidate
	eolCount := 0
	for _, tech := range detected {
		if !tech.IsEOL {
			continue
		}
		eolCount++
		title := fmt.Sprintf("Teknologi %s terdeteksi versi usang / EOL", tech.Name)
		if tech.Version != "" {
			title = fmt.Sprintf("Teknologi %s %s sudah usang / EOL", tech.Name, tech.Version)
		}
		findings = append(findings, FindingCandidate{
			RuleCode:         "TECH_STACK_EOL",
			Category:         "supply_chain",
			Severity:         SeverityMedium,
			Title:            title,
			SummaryPlain:     tech.EOLReason,
			ImpactPlain:      "Komponen yang sudah berakhir masa dukungannya (EOL) tidak lagi menerima patch keamanan sehingga rawan dieksploitasi.",
			RemediationSteps: "Rencanakan upgrade ke versi stabil yang masih didukung resmi dan catat jadwal pemeliharaan berkala.",
			OWASPCategory:    strPtr("A03:2025"),
			CWEID:            strPtr("CWE-1104"),
			AffectedURL:      strPtr(input.ScanRun.TargetURL),
			Location:         "tech:" + strings.ToLower(strings.ReplaceAll(tech.Name, " ", "_")),
			EvidenceRedacted: marshalJSON(map[string]any{
				"name":     tech.Name,
				"version":  tech.Version,
				"category": tech.Category,
				"is_eol":   true,
			}),
		})
	}

	status := CheckStatusPassed
	summary := fmt.Sprintf("Terdeteksi %d teknologi secara pasif.", len(detected))
	if eolCount > 0 {
		status = CheckStatusWarning
		summary = fmt.Sprintf("Terdeteksi %d teknologi (%d berstatus usang/EOL).", len(detected), eolCount)
	}
	return CheckResult{
		Status:     status,
		Summary:    summary,
		Details:    marshalJSON(map[string]any{"detected": detected}),
		ResolvedIP: resp.RemoteIP,
		Findings:   findings,
	}
}

const maxVersionLength = 80

func sanitizeVersion(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > maxVersionLength || !versionTokenPattern.MatchString(trimmed) {
		return ""
	}
	return trimmed
}

// DetectTechnologiesFromResponse extracts safe, bounded technology signatures from
// HTTP headers and HTML body. Cookie names are inspected strictly in memory and never returned.
func DetectTechnologiesFromResponse(headers http.Header, body []byte) []DetectedTechnology {
	found := make(map[string]DetectedTechnology)
	add := func(name, version, category, confidence string) {
		ver := sanitizeVersion(version)
		key := strings.ToLower(name)
		if prev, ok := found[key]; ok {
			if prev.Version != "" && ver == "" {
				return
			}
			if prev.Confidence == "high" && confidence != "high" && prev.Version == ver {
				return
			}
		}
		isEOL, reason := EvaluateStackEOL(name, ver)
		found[key] = DetectedTechnology{
			Name:       name,
			Version:    ver,
			Category:   category,
			Confidence: confidence,
			IsEOL:      isEOL,
			EOLReason:  reason,
		}
	}

	server := headers.Get("Server")
	if m := serverNginxRe.FindStringSubmatch(server); m != nil {
		add("Nginx", m[1], "server", "high")
	}
	if m := serverApacheRe.FindStringSubmatch(server); m != nil {
		add("Apache", m[1], "server", "high")
	}
	if m := serverIISRe.FindStringSubmatch(server); m != nil {
		add("Microsoft IIS", m[1], "server", "high")
	}
	if strings.Contains(strings.ToLower(server), "cloudflare") || headers.Get("CF-Ray") != "" {
		add("Cloudflare", "", "cdn", "high")
	}
	if strings.Contains(strings.ToLower(server), "caddy") {
		add("Caddy", "", "server", "high")
	}
	if strings.Contains(strings.ToLower(server), "haproxy") {
		add("HAProxy", "", "server", "medium")
	}

	poweredBy := headers.Get("X-Powered-By")
	if m := poweredPHPRe.FindStringSubmatch(poweredBy); m != nil {
		add("PHP", m[1], "language", "high")
	}
	if strings.Contains(strings.ToLower(poweredBy), "express") {
		add("Express", "", "framework", "high")
		add("Node.js", "", "language", "medium")
	}

	// Inspect cookie names strictly in memory (never echoed or persisted).
	for _, rawCookie := range headers.Values("Set-Cookie") {
		cname := strings.ToLower(strings.TrimSpace(redactCookieName(rawCookie)))
		switch {
		case cname == "laravel_session":
			add("Laravel", "", "framework", "high")
			add("PHP", "", "language", "medium")
		case cname == "ci_session":
			add("CodeIgniter 3", "", "framework", "high")
			add("PHP", "", "language", "medium")
		case strings.HasPrefix(cname, "ojssid"):
			add("Open Journal Systems (OJS)", "", "cms", "high")
			add("PHP", "", "language", "medium")
		case cname == "phpsessid":
			add("PHP", "", "language", "medium")
		}
	}

	bodyStr := strings.ToLower(string(body))
	if strings.Contains(bodyStr, "/wp-content/") || strings.Contains(bodyStr, "/wp-includes/") {
		add("WordPress", "", "cms", "medium")
		add("PHP", "", "language", "low")
	}
	if strings.Contains(bodyStr, "pkp-") || strings.Contains(bodyStr, "ojs") && strings.Contains(bodyStr, "journal") {
		add("Open Journal Systems (OJS)", "", "cms", "medium")
	}
	if strings.Contains(bodyStr, "data-reactroot") || strings.Contains(bodyStr, "__next_data__") {
		add("React", "", "framework", "medium")
	}

	if len(body) > 0 && strings.Contains(bodyStr, "<meta") {
		if doc, err := html.Parse(strings.NewReader(string(body))); err == nil {
			var walk func(*html.Node)
			walk = func(n *html.Node) {
				if n.Type == html.ElementNode && n.Data == "meta" {
					var mName, mContent string
					for _, attr := range n.Attr {
						if strings.EqualFold(attr.Key, "name") {
							mName = strings.ToLower(strings.TrimSpace(attr.Val))
						} else if strings.EqualFold(attr.Key, "content") {
							mContent = strings.TrimSpace(attr.Val)
						}
					}
					if mName == "generator" && mContent != "" {
						if m := genWordPressRe.FindStringSubmatch(mContent); m != nil {
							add("WordPress", m[1], "cms", "high")
						}
						if m := genOJSRe.FindStringSubmatch(mContent); m != nil {
							add("Open Journal Systems (OJS)", m[1], "cms", "high")
						}
						if strings.Contains(strings.ToLower(mContent), "laravel") {
							add("Laravel", "", "framework", "high")
						}
					}
				}
				for c := n.FirstChild; c != nil; c = c.NextSibling {
					walk(c)
				}
			}
			walk(doc)
		}
	}

	out := make([]DetectedTechnology, 0, len(found))
	for _, tech := range found {
		out = append(out, tech)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Category != out[j].Category {
			return out[i].Category < out[j].Category
		}
		return out[i].Name < out[j].Name
	})
	return out
}

func parseMajorMinor(ver string) (major, minor int, ok bool) {
	if ver == "" {
		return 0, 0, false
	}
	parts := strings.Split(ver, ".")
	maj, err := strconv.Atoi(strings.TrimLeft(parts[0], "v"))
	if err != nil {
		return 0, 0, false
	}
	min := 0
	if len(parts) > 1 {
		digits := ""
		for _, r := range parts[1] {
			if r >= '0' && r <= '9' {
				digits += string(r)
			} else {
				break
			}
		}
		if digits != "" {
			if m, merr := strconv.Atoi(digits); merr == nil {
				min = m
			}
		}
	}
	return maj, min, true
}

// EvaluateStackEOL flags known end-of-life or severely outdated branches in plain Indonesian.
func EvaluateStackEOL(name, version string) (bool, string) {
	maj, min, hasVer := parseMajorMinor(version)
	switch strings.ToLower(name) {
	case "codeigniter 3":
		return true, "CodeIgniter 3 sudah mencapai akhir masa dukungan (EOL). Pertimbangkan migrasi ke CodeIgniter 4, Laravel terbaru, atau Go Fiber."
	case "php":
		if hasVer && (maj < 8 || (maj == 8 && min < 3)) {
			return true, fmt.Sprintf("PHP %s sudah berakhir masa dukungan keamanan (EOL). Upgrade ke PHP 8.3+ atau 8.4.", version)
		}
	case "wordpress":
		if hasVer && (maj < 6 || (maj == 6 && min < 5)) {
			return true, fmt.Sprintf("WordPress %s termasuk versi lama dan berisiko memiliki celah keamanan yang sudah diketahui.", version)
		}
	case "open journal systems (ojs)":
		if hasVer && (maj < 3 || (maj == 3 && min < 3)) {
			return true, fmt.Sprintf("OJS %s termasuk cabang lama. Upgrade ke OJS 3.3+ atau 3.4 LTS.", version)
		}
	case "laravel":
		if hasVer && maj < 10 {
			return true, fmt.Sprintf("Laravel %s sudah berakhir masa dukungan keamanan (EOL).", version)
		}
	case "apache":
		if hasVer && (maj < 2 || (maj == 2 && min < 4)) {
			return true, fmt.Sprintf("Apache %s sudah EOL. Upgrade ke Apache 2.4.", version)
		}
	case "nginx":
		if hasVer && (maj < 1 || (maj == 1 && min < 24)) {
			return true, fmt.Sprintf("Nginx %s sudah tertinggal cukup jauh. Pertimbangkan upgrade ke cabang stabil terbaru.", version)
		}
	}
	return false, ""
}

func (r *Repository) UpsertAssetTechnologies(ctx context.Context, assetID uuid.UUID, items []DetectedTechnology, now time.Time) error {
	for _, tech := range items {
		id, err := uuid.NewV7()
		if err != nil {
			return fmt.Errorf("generate tech id: %w", err)
		}
		if err := r.db.WithContext(ctx).Exec(`
			INSERT INTO asset_technologies (id, asset_id, name, version, category, confidence, first_seen_at, last_seen_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (asset_id, name, version) DO UPDATE SET
				category = EXCLUDED.category,
				confidence = EXCLUDED.confidence,
				last_seen_at = GREATEST(asset_technologies.last_seen_at, EXCLUDED.last_seen_at)`,
			id, assetID, tech.Name, tech.Version, tech.Category, tech.Confidence, now, now,
		).Error; err != nil {
			return fmt.Errorf("upsert asset technology %s: %w", tech.Name, err)
		}
	}
	return nil
}

func (r *Repository) ListAssetTechnologies(ctx context.Context, assetID uuid.UUID) ([]AssetTechnology, error) {
	var rows []AssetTechnology
	if err := r.db.WithContext(ctx).
		Where("asset_id = ?", assetID).
		Order("category ASC, name ASC, version ASC").
		Find(&rows).Error; err != nil {
		return nil, fmt.Errorf("list asset technologies: %w", err)
	}
	return rows, nil
}
