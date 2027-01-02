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
