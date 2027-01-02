package scan

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestValidateNucleiTargetBlocksCommandAndFlagInjection(t *testing.T) {
	valid := []string{
		"https://app.example.test",
		"https://app.example.test:8443/sub",
		"http://127.0.0.1:8090/",
	}
	for _, raw := range valid {
		if _, err := ValidateNucleiTarget(raw); err != nil {
			t.Fatalf("expected valid target %q, got %v", raw, err)
		}
	}

	malicious := []string{
		"",
		"-config=/etc/passwd",
		"--headless",
		"https://app.example.test;id",
		"https://app.example.test|cat /etc/passwd",
		"https://app.example.test$(whoami)",
		"https://app.example.test`id`",
		"https://app.example.test\n-rl 999",
		"https://user:pass@app.example.test",
		"https://app.example.test#frag",
		"javascript:alert(1)",
		"file:///etc/passwd",
		"https://-evil.example.test",
	}
	for _, raw := range malicious {
		if _, err := ValidateNucleiTarget(raw); !errors.Is(err, ErrNucleiInvalidTarget) {
			t.Fatalf("expected ErrNucleiInvalidTarget for %q, got %v", raw, err)
		}
	}
}

func TestResolveNucleiTemplatesAndBuildArgs(t *testing.T) {
	for _, bad := range [][]string{
		{"../../etc/passwd"},
		{"/opt/evil.yaml"},
		{"-headless"},
		{"http/cves"}, // not allowed in standard profile
	} {
		if _, err := ResolveNucleiTemplates(ProfileStandard, DefaultNucleiTemplateDir, bad); !errors.Is(err, ErrNucleiInvalidTemplate) {
			t.Fatalf("standard profile must reject template %v, got %v", bad, err)
		}
	}

	cfg := NucleiConfig{
		Enabled:        true,
		BinaryPath:     "/usr/local/bin/nuclei",
		TemplateDir:    "/opt/kedavra/nuclei-templates",
		RateLimit:      7,
		Timeout:        60 * time.Second,
		RequireNonRoot: true,
	}
	args, err := BuildNucleiArgs(cfg, ProfileStandard, "https://staging.example.test")
	if err != nil {
		t.Fatalf("BuildNucleiArgs failed: %v", err)
	}
	joined := strings.Join(args, " ")
	for _, required := range []string{"-u https://staging.example.test", "-jsonl", "-silent", "-duc", "-ni", "-rl 7", "-etags " + excludedNucleiTags} {
		if !strings.Contains(joined, required) {
			t.Fatalf("missing required arg %q in %q", required, joined)
		}
	}
	if strings.Contains(joined, "sh -c") || strings.Contains(joined, "http/cves") {
		t.Fatalf("unexpected shell or cves template in standard args: %q", joined)
	}
}

func TestValidateNucleiAllowedEnforcesApprovalGates(t *testing.T) {
	now := time.Now().UTC()
	uid := uuid.New()
	policy := ScanPolicy{Environment: "production"}

	prodUnapproved := AssetTarget{ID: uuid.New(), BaseURL: "https://prod.example.test", Hostname: "prod.example.test", Environment: "production", VerificationStatus: "verified"}
	if err := ValidateNucleiAllowed(prodUnapproved, ProfileStandard, policy); !errors.Is(err, ErrNucleiNotApproved) {
		t.Fatalf("production standard without approval must fail, got %v", err)
	}
	if err := ValidateNucleiAllowed(prodUnapproved, ProfileActive, policy); err == nil {
		t.Fatal("production active without approval must fail")
	}

	prodApproved := prodUnapproved
	prodApproved.ActiveScanApprovedBy = &uid
	prodApproved.ActiveScanApprovedAt = &now
	if err := ValidateNucleiAllowed(prodApproved, ProfileActive, policy); err != nil {
		t.Fatalf("production active with written approval must pass, got %v", err)
	}

	stagingUnapproved := AssetTarget{ID: uuid.New(), BaseURL: "https://stg.example.test", Hostname: "stg.example.test", Environment: "staging", VerificationStatus: "verified"}
	if err := ValidateNucleiAllowed(stagingUnapproved, ProfileStandard, ScanPolicy{Environment: "staging"}); err != nil {
		t.Fatalf("staging standard must pass, got %v", err)
	}
	if err := ValidateNucleiAllowed(stagingUnapproved, ProfileActive, ScanPolicy{Environment: "staging"}); err == nil {
		t.Fatal("staging active without written approval must fail")
	}
}

func TestParseNucleiJSONLDedupAndRedactsRawBodies(t *testing.T) {
	line1 := `{"template-id":"CVE-2024-12345","info":{"name":"Sample Vuln","severity":"high","description":"desc","classification":{"cve-id":["CVE-2024-12345"],"cwe-id":["CWE-79"]}},"matched-at":"https://stg.example.test/path?token=SYNTH_QUERY_SECRET#frag","type":"http","request":"GET /secret HTTP/1.1\nAuthorization: Bearer SYNTH_RAW_REQ","response":"SYNTH_RAW_RESP","curl-command":"curl -H SYNTH_CURL","extracted-results":["SYNTH_EXTRACTED"]}`
	line2 := `{"template-id":"CVE-2024-12345","info":{"name":"Sample Vuln","severity":"high"},"matched-at":"https://stg.example.test/path?other=1","type":"http"}`
	lineBad := `not-json`

	findings, err := ParseNucleiJSONL([]byte(strings.Join([]string{line1, line2, lineBad}, "\n")))
	if err != nil {
		t.Fatalf("ParseNucleiJSONL failed: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected 1 deduplicated finding, got %d", len(findings))
	}
	f := findings[0]
	if f.OWASPCategory == nil || *f.OWASPCategory != "A03:2025" || f.Severity != SeverityHigh {
		t.Fatalf("unexpected finding classification: %+v", f)
	}
	combined := f.Title + " " + f.SummaryPlain + " " + *f.AffectedURL + " " + string(f.EvidenceRedacted)
	for _, secret := range []string{"SYNTH_QUERY_SECRET", "SYNTH_RAW_REQ", "SYNTH_RAW_RESP", "SYNTH_CURL", "SYNTH_EXTRACTED"} {
		if strings.Contains(combined, secret) {
			t.Fatalf("raw Nuclei secret %q leaked into finding: %s", secret, combined)
		}
	}
}

func TestNucleiCheckDisabledNonRootAndMockExecution(t *testing.T) {
	in := CheckInput{
		Asset:   AssetTarget{ID: uuid.New(), BaseURL: "https://stg.example.test", Hostname: "stg.example.test", Environment: "staging", VerificationStatus: "verified"},
		ScanRun: ScanRun{ID: uuid.New(), Profile: ProfileStandard, TargetURL: "https://stg.example.test"},
	}

	disabled := NucleiCheck{Config: NucleiConfig{Enabled: false}}.Run(context.Background(), in)
	if disabled.Status != CheckStatusSkipped {
		t.Fatalf("expected skipped when disabled, got %s", disabled.Status)
	}

	rootCheck := NucleiCheck{
		Config: NucleiConfig{Enabled: true, BinaryPath: "/usr/local/bin/nuclei", TemplateDir: DefaultNucleiTemplateDir, RequireNonRoot: true},
		Policy: ScanPolicy{Environment: "staging"},
		EUID:   func() int { return 0 },
	}.Run(context.Background(), in)
	if rootCheck.Status != CheckStatusError {
		t.Fatalf("expected error when running as root, got %s", rootCheck.Status)
	}

	var capturedBin string
	var capturedArgs []string
	mockRes := NucleiCheck{
		Config: NucleiConfig{Enabled: true, BinaryPath: "/usr/local/bin/nuclei", TemplateDir: DefaultNucleiTemplateDir, RateLimit: 5, Timeout: 30 * time.Second, RequireNonRoot: true},
		Policy: ScanPolicy{Environment: "staging"},
		EUID:   func() int { return 1000 },
		Runner: func(_ context.Context, bin string, args []string) ([]byte, error) {
			capturedBin = bin
			capturedArgs = args
			return []byte(`{"template-id":"laravel-debug-mode","info":{"name":"Laravel Debug Mode","severity":"medium"},"matched-at":"https://stg.example.test/","type":"http"}`), nil
		},
	}.Run(context.Background(), in)
	if mockRes.Status != CheckStatusWarning || len(mockRes.Findings) != 1 {
		t.Fatalf("unexpected mock Nuclei result: %+v", mockRes)
	}
	if capturedBin != "/usr/local/bin/nuclei" || len(capturedArgs) == 0 {
		t.Fatalf("unexpected binary/args: %q %v", capturedBin, capturedArgs)
	}
}
