package scan

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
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

func TestDefaultNucleiCatalogFitsSchemaAndPattern(t *testing.T) {
	if len(DefaultNucleiCatalog) == 0 {
		t.Fatal("DefaultNucleiCatalog must not be empty")
	}
	for id, entry := range DefaultNucleiCatalog {
		if len(id) > maxNucleiTemplateIDLen || len("nuclei:"+id) > 100 {
			t.Fatalf("catalog ID %q exceeds rule_code VARCHAR(100)", id)
		}
		if !nucleiTemplateIDPattern.MatchString(id) {
			t.Fatalf("catalog ID %q fails pattern", id)
		}
		if entry.Category == "" || entry.OWASP == "" || entry.Title == "" || entry.Summary == "" || len(entry.Profiles) == 0 {
			t.Fatalf("incomplete catalog entry for %q: %+v", id, entry)
		}
	}
}

func TestParseNucleiJSONLDedupAndRedactsRawBodies(t *testing.T) {
	oversizedID := strings.Repeat("a", 110)
	lineUnknown := `{"template-id":"unknown-synth-template","info":{"severity":"critical"},"matched-at":"https://stg.example.test/","type":"http"}`
	lineOversized := fmt.Sprintf(`{"template-id":"%s","info":{"severity":"high"},"matched-at":"https://stg.example.test/","type":"http"}`, oversizedID)
	line1 := `{"template-id":"CVE-2021-41773","info":{"name":"SYNTH_FREE_TITLE","severity":"high","description":"SYNTH_FREE_DESC","classification":{"cve-id":["CVE-2021-41773"],"cwe-id":["CWE-79"]}},"matched-at":"https://stg.example.test/SYNTH_SECRET_PATH?token=SYNTH_QUERY_SECRET#frag","type":"http","request":"GET /secret HTTP/1.1\nAuthorization: Bearer SYNTH_RAW_REQ","response":"SYNTH_RAW_RESP","curl-command":"curl -H SYNTH_CURL","extracted-results":["SYNTH_EXTRACTED"]}`
	line2 := `{"template-id":"CVE-2021-41773","info":{"name":"Other","severity":"high"},"matched-at":"https://stg.example.test/other?other=1","type":"http"}`
	lineStd := `{"template-id":"missing-security-headers","info":{"severity":"low"},"matched-at":"https://stg.example.test/","type":"http"}`
	lineBad := `not-json`

	findings, err := ParseNucleiJSONL([]byte(strings.Join([]string{lineUnknown, lineOversized, line1, line2, lineBad}, "\n")), ProfileActive)
	if err != nil {
		t.Fatalf("ParseNucleiJSONL active failed: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected 1 deduplicated valid active finding, got %d: %+v", len(findings), findings)
	}
	f := findings[0]
	if f.RuleCode != "nuclei:CVE-2021-41773" || len(f.RuleCode) > 100 || f.OWASPCategory == nil || *f.OWASPCategory != "A03:2025" || f.Severity != SeverityHigh {
		t.Fatalf("unexpected finding classification: %+v", f)
	}

	// Standard profile must reject active-only CVE-2021-41773 while accepting missing-security-headers.
	stdFindings, err := ParseNucleiJSONL([]byte(strings.Join([]string{lineUnknown, lineOversized, line1, lineStd}, "\n")), ProfileStandard)
	if err != nil {
		t.Fatalf("ParseNucleiJSONL standard failed: %v", err)
	}
	if len(stdFindings) != 1 || stdFindings[0].RuleCode != "nuclei:missing-security-headers" {
		t.Fatalf("expected only missing-security-headers for standard profile, got %+v", stdFindings)
	}
	combined := f.Title + " " + f.SummaryPlain + " " + *f.AffectedURL + " " + string(f.EvidenceRedacted)
	for _, secret := range []string{"SYNTH_FREE_TITLE", "SYNTH_FREE_DESC", "SYNTH_SECRET_PATH", "SYNTH_QUERY_SECRET", "SYNTH_RAW_REQ", "SYNTH_RAW_RESP", "SYNTH_CURL", "SYNTH_EXTRACTED"} {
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

	// Self-declared EgressPolicy="fail_closed" alone MUST NOT allow launching a local stub process.
	stubDir := t.TempDir()
	marker := filepath.Join(stubDir, "stub-ran")
	stubBin := filepath.Join(stubDir, "nuclei-stub")
	if err := os.WriteFile(stubBin, []byte("#!/bin/sh\ntouch "+marker+"\nexit 0\n"), 0o755); err != nil {
		t.Fatalf("write stub binary failed: %v", err)
	}
	noIsolation := NucleiCheck{
		Config: NucleiConfig{Enabled: true, BinaryPath: stubBin, TemplateDir: DefaultNucleiTemplateDir, RequireNonRoot: true, EgressPolicy: "fail_closed"},
		Policy: ScanPolicy{Environment: "staging"},
		EUID:   func() int { return 1000 },
	}.Run(context.Background(), in)
	if noIsolation.Status != CheckStatusError {
		t.Fatalf("expected error without enforced network isolation, got %s", noIsolation.Status)
	}
	if _, statErr := os.Stat(marker); statErr == nil {
		t.Fatal("local stub process MUST NOT execute when network isolation is not enforced")
	}

	rootCheck := NucleiCheck{
		Config:                   NucleiConfig{Enabled: true, BinaryPath: "/usr/local/bin/nuclei", TemplateDir: DefaultNucleiTemplateDir, RequireNonRoot: true, EgressPolicy: "fail_closed"},
		Policy:                   ScanPolicy{Environment: "staging"},
		EUID:                     func() int { return 0 },
		NetworkIsolationEnforced: func() bool { return true },
	}.Run(context.Background(), in)
	if rootCheck.Status != CheckStatusError {
		t.Fatalf("expected error when running as root, got %s", rootCheck.Status)
	}

	// Verify minimalNucleiEnv excludes sensitive server secrets.
	minEnv := strings.Join(minimalNucleiEnv(), "\n")
	for _, key := range []string{"DB_PASSWORD", "JWT_SIGNING_KEY", "KEDAVRA_MASTER_KEY", "REDIS_PASSWORD"} {
		if strings.Contains(minEnv, key) {
			t.Fatalf("minimalNucleiEnv must not contain %s", key)
		}
	}

	var capturedBin string
	var capturedArgs []string
	mockRes := NucleiCheck{
		Config:                   NucleiConfig{Enabled: true, BinaryPath: "/usr/local/bin/nuclei", TemplateDir: DefaultNucleiTemplateDir, RateLimit: 5, Timeout: 30 * time.Second, RequireNonRoot: true, EgressPolicy: "fail_closed"},
		Policy:                   ScanPolicy{Environment: "staging"},
		EUID:                     func() int { return 1000 },
		NetworkIsolationEnforced: func() bool { return true },
		Runner: func(_ context.Context, bin string, args []string) ([]byte, error) {
			capturedBin = bin
			capturedArgs = args
			return []byte(`{"template-id":"missing-security-headers","info":{"severity":"medium"},"matched-at":"https://stg.example.test/","type":"http"}`), nil
		},
	}.Run(context.Background(), in)
	if mockRes.Status != CheckStatusWarning || len(mockRes.Findings) != 1 {
		t.Fatalf("unexpected mock Nuclei result: %+v", mockRes)
	}
	if capturedBin != "/usr/local/bin/nuclei" || len(capturedArgs) == 0 {
		t.Fatalf("unexpected binary/args: %q %v", capturedBin, capturedArgs)
	}
}

func TestNucleiHelperProcess(t *testing.T) {
	if len(os.Args) < 4 || os.Args[len(os.Args)-1] != "__kedavra_nuclei_env_probe__" {
		return
	}
	cwd, err := os.Getwd()
	if err != nil {
		fmt.Fprintf(os.Stderr, "getwd error: %v\n", err)
		os.Exit(2)
	}
	fmt.Printf("CWD=%s\n", cwd)
	for _, kv := range os.Environ() {
		fmt.Println(kv)
	}
	os.Exit(0)
}

func TestDefaultCommandRunner_MinimalEnvAndCwd(t *testing.T) {
	t.Setenv("DB_PASSWORD", "SYNTH_DB_SECRET")
	t.Setenv("JWT_SIGNING_KEY", "SYNTH_JWT_SECRET")
	t.Setenv("KEDAVRA_MASTER_KEY", "SYNTH_MASTER_SECRET")
	t.Setenv("REDIS_PASSWORD", "SYNTH_REDIS_SECRET")

	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable failed: %v", err)
	}
	out, err := DefaultCommandRunner(context.Background(), exe, []string{"-test.run=^TestNucleiHelperProcess$", "--", "__kedavra_nuclei_env_probe__"})
	if err != nil {
		t.Fatalf("DefaultCommandRunner stub failed: %v (out=%s)", err, string(out))
	}
	text := string(out)
	if !strings.Contains(text, "CWD=/tmp\n") {
		t.Fatalf("expected child cwd /tmp, got:\n%s", text)
	}
	for _, forbidden := range []string{"SYNTH_DB_SECRET", "SYNTH_JWT_SECRET", "SYNTH_MASTER_SECRET", "SYNTH_REDIS_SECRET", "DB_PASSWORD=", "JWT_SIGNING_KEY=", "KEDAVRA_MASTER_KEY=", "REDIS_PASSWORD="} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("child env leaked %q:\n%s", forbidden, text)
		}
	}
	for _, allowed := range []string{"PATH=/usr/local/bin:/usr/bin:/bin", "HOME=/tmp", "TMPDIR=/tmp"} {
		if !strings.Contains(text, allowed) {
			t.Fatalf("expected minimal env %q missing:\n%s", allowed, text)
		}
	}
}
