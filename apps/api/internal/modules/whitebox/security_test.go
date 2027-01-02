package whitebox

import (
	"archive/zip"
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"
)

func buildTestZip(t *testing.T, entries []struct {
	name string
	body string
	mode os.FileMode
}) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		h := &zip.FileHeader{Name: e.name, Method: zip.Deflate}
		if e.mode != 0 {
			h.SetMode(e.mode)
		}
		w, err := zw.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte(e.body))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestValidateGitRepoURL_BlocksSSRFAndNonHTTPS(t *testing.T) {
	allowed := []string{"git.internal.example"}
	if _, err := ValidateGitRepoURL("https://github.com/org/repo.git", nil); err != nil {
		t.Fatalf("expected public github URL allowed: %v", err)
	}
	if _, err := ValidateGitRepoURL("https://git.internal.example/team/app.git", allowed); err != nil {
		t.Fatalf("expected allowlisted internal URL allowed: %v", err)
	}
	for _, bad := range []string{
		"file:///etc/passwd",
		"ssh://git@github.com/org/repo.git",
		"git://github.com/org/repo.git",
		"http://github.com/org/repo.git",
		"https://127.0.0.1/repo.git",
		"https://169.254.169.254/latest/meta-data",
		"https://user:pass@github.com/org/repo.git",
		"https://github.com/org/repo;id",
		"-upload-pack=evil",
		"https://evil.internal.test/org/repo.git",
	} {
		if _, err := ValidateGitRepoURL(bad, nil); !errors.Is(err, ErrInvalidGitURL) {
			t.Fatalf("expected ErrInvalidGitURL for %q, got %v", bad, err)
		}
	}
	args := BuildGitCloneArgs("https://github.com/org/repo.git", "main", "/tmp/work")
	joined := strings.Join(args, " ")
	for _, req := range []string{"--depth 1", "--single-branch", "--no-tags", "core.hooksPath=/dev/null", "core.symlinks=false"} {
		if !strings.Contains(joined, req) {
			t.Fatalf("missing safe clone arg %q in %q", req, joined)
		}
	}
}

func TestSafeExtractZip_BlocksZipSlipSymlinkAndSkipsVendor(t *testing.T) {
	zipSlip := buildTestZip(t, []struct {
		name string
		body string
		mode os.FileMode
	}{{name: "../../evil.php", body: "<?php ?>"}})
	if _, err := SafeExtractZip(zipSlip, t.TempDir()); !errors.Is(err, ErrZipSlip) {
		t.Fatalf("expected ErrZipSlip, got %v", err)
	}

	symlinkZip := buildTestZip(t, []struct {
		name string
		body string
		mode os.FileMode
	}{{name: "link.txt", body: "/etc/passwd", mode: os.ModeSymlink | 0o777}})
	if _, err := SafeExtractZip(symlinkZip, t.TempDir()); !errors.Is(err, ErrZipSymlink) {
		t.Fatalf("expected ErrZipSymlink, got %v", err)
	}

	cleanZip := buildTestZip(t, []struct {
		name string
		body string
		mode os.FileMode
	}{
		{name: "vendor/lib/a.php", body: "<?php eval($x);"},
		{name: "node_modules/pkg/index.js", body: "eval(x)"},
		{name: "certs/server.pem", body: "SECRET"},
		{name: "resources/views/home.blade.php", body: "{!! $userInput !!}"},
		{name: "app/config.php", body: "<?php $tok = 'ghp_1234567890abcdefghijklmnop'; ?>"},
	})
	dir := t.TempDir()
	stats, err := SafeExtractZip(cleanZip, dir)
	if err != nil {
		t.Fatalf("clean zip extract failed: %v", err)
	}
	if stats.ExtractedFiles != 2 || stats.SkippedFiles != 2 || stats.RejectedSensitive != 1 {
		t.Fatalf("unexpected extract stats: %+v", stats)
	}
	findings, err := ScanDirectory(dir)
	if err != nil {
		t.Fatalf("ScanDirectory failed: %v", err)
	}
	if len(findings) != 2 {
		t.Fatalf("expected 2 findings (blade XSS + github token), got %d: %+v", len(findings), findings)
	}
	for _, f := range findings {
		if strings.Contains(f.SummaryPlain, "ghp_1234567890abcdefghijklmnop") {
			t.Fatalf("raw secret leaked into finding summary: %+v", f)
		}
	}
}

func TestValidateGitRepoURL_PreservesNonDefaultPortAndIPv6(t *testing.T) {
	allowed := []string{"git.internal.example", "[2001:db8::1]", "::1"}

	cases := []struct {
		raw  string
		want string
	}{
		{"https://git.internal.example:8443/org/repo.git", "https://git.internal.example:8443/org/repo.git"},
		{"https://git.internal.example:443/org/repo.git", "https://git.internal.example/org/repo.git"},
		{"https://[2001:db8::1]:8443/org/repo.git", "https://[2001:db8::1]:8443/org/repo.git"},
		{"https://[2001:db8::1]/org/repo.git", "https://[2001:db8::1]/org/repo.git"},
		{"https://[::1]:9443/team/app.git", "https://[::1]:9443/team/app.git"},
	}
	for _, tc := range cases {
		got, err := ValidateGitRepoURL(tc.raw, allowed)
		if err != nil {
			t.Fatalf("expected %q valid, got err=%v", tc.raw, err)
		}
		if got != tc.want {
			t.Fatalf("URL normalization mismatch for %q: got %q, want %q", tc.raw, got, tc.want)
		}
	}

	// Allowlist must remain strict: unallowlisted IPv6 and invalid port must be rejected.
	for _, bad := range []string{
		"https://[2001:db8::2]:8443/org/repo.git",
		"https://git.internal.example:99999/org/repo.git",
		"https://git.internal.example:0/org/repo.git",
	} {
		if _, err := ValidateGitRepoURL(bad, allowed); err == nil {
			t.Fatalf("expected rejection for %q", bad)
		}
	}
}

func TestSafeExtractZip_BlocksRawEnvAndIDRSA(t *testing.T) {
	z := buildTestZip(t, []struct {
		name string
		body string
		mode os.FileMode
	}{
		{name: ".env", body: "DB_PASSWORD=SYNTH"},
		{name: "sub/.env.production", body: "APP_KEY=SYNTH"},
		{name: ".ssh/id_rsa", body: "SYNTH_KEY"},
		{name: ".ssh/id_ed25519", body: "SYNTH_KEY"},
		{name: "src/app.php", body: "<?php echo 'ok'; ?>"},
	})
	dir := t.TempDir()
	stats, err := SafeExtractZip(z, dir)
	if err != nil {
		t.Fatalf("SafeExtractZip failed: %v", err)
	}
	if stats.ExtractedFiles != 1 || stats.RejectedSensitive != 4 {
		t.Fatalf("expected 1 extracted and 4 rejected sensitive files, got %+v", stats)
	}
	for _, forbidden := range []string{".env", "sub/.env.production", ".ssh/id_rsa", ".ssh/id_ed25519"} {
		if _, err := os.Stat(dir + "/" + forbidden); !os.IsNotExist(err) {
			t.Fatalf("sensitive file %q MUST NOT be extracted", forbidden)
		}
	}
}

func TestScanDirectory_RedactsSecretPathsAndHandlesLongLines(t *testing.T) {
	dir := t.TempDir()
	synthTok := "ghp_SYNTHPATH1234567890abcdefghij"
	synthAws := "AKIA1234567890ABCDEF"
	subDir := dir + "/" + synthTok
	if err := os.MkdirAll(subDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Single line > 256 KB (old buffer cap) but well under MaxSingleFileBytes (5 MB).
	longLine := "<?php // " + strings.Repeat("a", 600*1024) + "\n$k = '" + synthAws + "';\n"
	if err := os.WriteFile(subDir+"/long.php", []byte(longLine), 0o600); err != nil {
		t.Fatal(err)
	}
	findings, err := ScanDirectory(dir)
	if err != nil {
		t.Fatalf("ScanDirectory failed on long line: %v", err)
	}
	if len(findings) != 1 || findings[0].LineNumber != 2 {
		t.Fatalf("expected 1 finding on line 2, got %+v", findings)
	}
	if strings.Contains(findings[0].FilePath, synthTok) || !strings.Contains(findings[0].FilePath, "[REDACTED]") {
		t.Fatalf("expected secret in FilePath to be redacted, got %q", findings[0].FilePath)
	}
}
