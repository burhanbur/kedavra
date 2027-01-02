package scan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/bmafazi/kedavra/apps/api/internal/config"
	"github.com/bmafazi/kedavra/apps/api/internal/platform/safefetch"
	"github.com/google/uuid"
)

const (
	TaskScanRun = "scan:run"
)

// AssetTarget is the authoritative asset state used by scan guards and workers.
type AssetTarget struct {
	ID                   uuid.UUID
	BaseURL              string
	Hostname             string
	Environment          string
	VerificationStatus   string
	ActiveScanApprovedBy *uuid.UUID
	ActiveScanApprovedAt *time.Time
}

// HTTPFetcher abstracts safefetch.Client for deterministic tests.
type HTTPFetcher interface {
	Get(ctx context.Context, rawURL string) (*safefetch.Response, error)
}

// CheckInput supplies target context and the SSRF-guarded HTTP client to a ScannerCheck.
type CheckInput struct {
	Asset             AssetTarget
	ScanRun           ScanRun
	Client            HTTPFetcher
	KeywordRules      []KeywordRule
	KeywordRulesError bool
	ApprovedBaseline  *PageBaseline
	BaselineError     bool
}

// FindingCandidate describes a redacted finding emitted by a non-invasive ScannerCheck.
type FindingCandidate struct {
	RuleCode         string
	Category         string
	Severity         string
	Title            string
	SummaryPlain     string
	ImpactPlain      string
	RemediationSteps string
	OWASPCategory    *string
	CWEID            *string
	AffectedURL      *string
	Location         string
	EvidenceRedacted json.RawMessage
}

// CheckResult is the bounded output of one ScannerCheck execution.
type CheckResult struct {
	Status     string
	Summary    string
	Details    json.RawMessage
	ResolvedIP string
	Findings   []FindingCandidate
}

// ScannerCheck is the plugin interface implemented by every Kedavra security/anti-judol check.
type ScannerCheck interface {
	Key() string
	SupportsProfile(profile string) bool
	Run(ctx context.Context, input CheckInput) CheckResult
}

// SeverityCounts tracks finding totals per severity bucket.
type SeverityCounts struct {
	Critical int
	High     int
	Medium   int
	Low      int
	Info     int
}

// CalculateHealthScore deterministically computes a 0..100 score from active finding severities.
func CalculateHealthScore(counts SeverityCounts) int {
	score := 100
	score -= counts.Critical * 25
	score -= counts.High * 15
	score -= counts.Medium * 7
	score -= counts.Low * 3
	if score < 0 {
		return 0
	}
	if score > 100 {
		return 100
	}
	return score
}

// ScanPolicy controls target authorization and lab exceptions for both API trigger and worker re-check.
type ScanPolicy struct {
	Environment     string
	AllowLabTargets bool
	LabAllowedHosts []string
}

func PolicyFromConfig(cfg config.Config) ScanPolicy {
	return ScanPolicy{
		Environment:     cfg.App.Environment,
		AllowLabTargets: cfg.Scanner.AllowLabTargets,
		LabAllowedHosts: cfg.Scanner.LabAllowedHosts,
	}
}

// ValidateTargetAllowed enforces ownership verification and active-scan approval before any network fetch.
func ValidateTargetAllowed(asset AssetTarget, profile string, policy ScanPolicy) error {
	isAllowedLab := false
	if strings.EqualFold(asset.Environment, "lab") && policy.AllowLabTargets && safefetch.IsLabEnvironment(policy.Environment) {
		isAllowedLab = isLabTargetAllowlisted(asset.BaseURL, asset.Hostname, policy.LabAllowedHosts)
	}
	if asset.VerificationStatus != "verified" && !isAllowedLab {
		return fmt.Errorf("website belum terverifikasi kepemilikannya sehingga belum boleh di-scan")
	}
	if profile == ProfileActive && (asset.ActiveScanApprovedBy == nil || asset.ActiveScanApprovedAt == nil) {
		return fmt.Errorf("profil scan aktif memerlukan persetujuan tertulis terlebih dahulu")
	}
	return nil
}

// ValidateGreyBoxTransport enforces HTTPS for grey-box credentials.
// Plain HTTP is permitted solely for explicit local lab fixtures using synthetic credentials.
func ValidateGreyBoxTransport(asset AssetTarget, policy ScanPolicy) error {
	parsed, err := url.Parse(strings.TrimSpace(asset.BaseURL))
	if err != nil || parsed.Host == "" {
		return fmt.Errorf("URL target tidak valid untuk mode grey_box")
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme == "https" {
		return nil
	}
	if scheme == "http" && strings.EqualFold(asset.Environment, "lab") && policy.AllowLabTargets && safefetch.IsLabEnvironment(policy.Environment) {
		if isLabTargetAllowlisted(asset.BaseURL, asset.Hostname, policy.LabAllowedHosts) {
			return nil
		}
	}
	return fmt.Errorf("mode grey_box wajib menggunakan HTTPS kecuali pada fixture lab lokal eksplisit")
}

func isLabTargetAllowlisted(baseURL, hostname string, entries []string) bool {
	hosts, hostPorts, err := safefetch.ValidateLabHosts(entries)
	if err != nil {
		return false
	}
	normHost := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(hostname), "."))
	if _, ok := hosts[normHost]; ok {
		return true
	}
	parsed, err := url.ParseRequestURI(baseURL)
	if err != nil {
		return false
	}
	port := parsed.Port()
	if port == "" {
		if strings.EqualFold(parsed.Scheme, "https") {
			port = "443"
		} else {
			port = "80"
		}
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		return false
	}
	_, ok := hostPorts[net.JoinHostPort(normHost, strconv.Itoa(p))]
	return ok
}

// ReachabilityCheck is a non-invasive baseline check verifying target accessibility via safefetch.
type ReachabilityCheck struct{}

func (ReachabilityCheck) Key() string { return "reachability" }

func (ReachabilityCheck) SupportsProfile(_ string) bool { return true }

func (ReachabilityCheck) Run(ctx context.Context, input CheckInput) CheckResult {
	if input.Client == nil {
		return CheckResult{
			Status:  CheckStatusError,
			Summary: "HTTP client aman (safefetch) belum tersedia.",
			Details: json.RawMessage(`{}`),
		}
	}
	fetchCtx := safefetch.WithRedirectPolicy(ctx, safefetch.RedirectPolicy{
		SameOriginOnly: true,
	})
	resp, err := input.Client.Get(fetchCtx, input.ScanRun.TargetURL)
	if err != nil {
		summary := "Target belum dapat dijangkau melalui pemeriksaan aman."
		if isCrossOriginErr(err) {
			summary = "Redirect lintas origin ditolak oleh kebijakan keamanan scan."
		}
		return CheckResult{
			Status:  CheckStatusError,
			Summary: summary,
			Details: json.RawMessage(`{}`),
		}
	}
	if expected, pErr := url.ParseRequestURI(input.ScanRun.TargetURL); pErr == nil {
		if finalParsed, fErr := url.ParseRequestURI(resp.FinalURL); fErr != nil || !safefetch.SameOrigin(expected, finalParsed) {
			return CheckResult{
				Status:  CheckStatusError,
				Summary: "Redirect lintas origin ditolak oleh kebijakan keamanan scan.",
				Details: json.RawMessage(`{}`),
			}
		}
	}
	details, _ := json.Marshal(map[string]any{
		"status_code":    resp.StatusCode,
		"redirect_count": resp.RedirectCount,
		"content_bytes":  len(resp.Body),
	})
	status := CheckStatusPassed
	summary := fmt.Sprintf("Target merespons dengan HTTP %d.", resp.StatusCode)
	if resp.StatusCode >= 500 {
		status = CheckStatusWarning
		summary = fmt.Sprintf("Target merespons HTTP %d (server error).", resp.StatusCode)
	}
	return CheckResult{
		Status:     status,
		Summary:    summary,
		Details:    json.RawMessage(details),
		ResolvedIP: resp.RemoteIP,
	}
}

func isCrossOriginErr(err error) bool {
	return errors.Is(err, safefetch.ErrCrossOriginRedirect)
}
