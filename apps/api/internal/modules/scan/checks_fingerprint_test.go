package scan

import (
	"net/http"
	"strings"
	"testing"
)

func TestDetectTechnologiesFromResponseAndEOL(t *testing.T) {
	headers := http.Header{
		"Server":       []string{"nginx/1.20.1"},
		"X-Powered-By": []string{"PHP/7.4.33"},
		"Set-Cookie":   []string{"laravel_session=SYNTH_SECRET_VAL; HttpOnly", "ci_session=SYNTH_CI_VAL"},
	}
	body := []byte(`<html><head><meta name="generator" content="WordPress 6.2.1"></head><body><script src="/wp-content/themes/x/a.js"></script></body></html>`)

	detected := DetectTechnologiesFromResponse(headers, body)
	byName := map[string]DetectedTechnology{}
	for _, tech := range detected {
		byName[tech.Name] = tech
	}

	checks := []struct {
		name    string
		version string
		wantEOL bool
	}{
		{"Nginx", "1.20.1", true},
		{"PHP", "7.4.33", true},
		{"Laravel", "", false},
		{"CodeIgniter 3", "", true},
		{"WordPress", "6.2.1", true},
	}
	for _, tc := range checks {
		got, ok := byName[tc.name]
		if !ok {
			t.Fatalf("expected technology %q to be detected, got %+v", tc.name, detected)
		}
		if got.Version != tc.version {
			t.Fatalf("%s version = %q, want %q", tc.name, got.Version, tc.version)
		}
		if got.IsEOL != tc.wantEOL {
			t.Fatalf("%s isEOL = %v, want %v", tc.name, got.IsEOL, tc.wantEOL)
		}
	}

	// Ensure OJS & Express detection works cleanly.
	ojsHeaders := http.Header{"X-Powered-By": []string{"Express"}, "Server": []string{"Apache/2.4.57"}}
	ojsBody := []byte(`<html><head><meta name="generator" content="Open Journal Systems 3.2.1.4"></head></html>`)
	ojsFound := DetectTechnologiesFromResponse(ojsHeaders, ojsBody)
	ojsMap := map[string]DetectedTechnology{}
	for _, tech := range ojsFound {
		ojsMap[tech.Name] = tech
	}
	if !ojsMap["Express"].IsEOL == false || ojsMap["Express"].Category != "framework" {
		t.Fatalf("unexpected Express detection: %+v", ojsMap["Express"])
	}
	if ojsMap["Apache"].Version != "2.4.57" || ojsMap["Apache"].IsEOL {
		t.Fatalf("unexpected Apache 2.4.57 detection: %+v", ojsMap["Apache"])
	}
	if !ojsMap["Open Journal Systems (OJS)"].IsEOL || ojsMap["Open Journal Systems (OJS)"].Version != "3.2.1.4" {
		t.Fatalf("unexpected OJS detection: %+v", ojsMap["Open Journal Systems (OJS)"])
	}

	// Numeric-only version extraction must strip arbitrary synthetic suffixes.
	suffixHeaders := http.Header{
		"Server":       []string{"nginx/1.26.2-SYNTH_NGINX_MARKER"},
		"X-Powered-By": []string{"PHP/8.2.28-SYNTH_PHP_MARKER"},
	}
	suffixFound := DetectTechnologiesFromResponse(suffixHeaders, nil)
	suffixMap := map[string]DetectedTechnology{}
	for _, tech := range suffixFound {
		suffixMap[tech.Name] = tech
	}
	if suffixMap["Nginx"].Version != "1.26.2" || suffixMap["PHP"].Version != "8.2.28" {
		t.Fatalf("expected strictly numeric versions, got %+v", suffixMap)
	}
	if sanitizeVersion("8.2.28-SYNTH") != "" || sanitizeVersion("1.2-beta") != "" {
		t.Fatal("sanitizeVersion must reject non-numeric suffixes")
	}

	// PHP 8.2 vs 8.3 EOL boundary.
	if isEOL, reason := EvaluateStackEOL("PHP", "8.2.28"); !isEOL || reason == "" {
		t.Fatalf("expected PHP 8.2.28 to be EOL, got %v %q", isEOL, reason)
	}
	if isEOL, _ := EvaluateStackEOL("PHP", "8.3.15"); isEOL {
		t.Fatal("expected PHP 8.3.15 to be supported (not EOL)")
	}

	// Overlong numeric version (> 80 chars) must be cleared while keeping the detected technology.
	overlong := "1." + strings.Repeat("9", 90)
	if sanitizeVersion(overlong) != "" {
		t.Fatal("sanitizeVersion must drop numeric version > 80 chars")
	}
	overFound := DetectTechnologiesFromResponse(http.Header{"Server": []string{"nginx/" + overlong}}, nil)
	if len(overFound) != 1 || overFound[0].Name != "Nginx" || overFound[0].Version != "" {
		t.Fatalf("expected Nginx with empty version for >80 char input, got %+v", overFound)
	}
}
