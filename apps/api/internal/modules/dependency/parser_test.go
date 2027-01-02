package dependency

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestParseManifestFixtures(t *testing.T) {
	// 1. composer.lock
	eco, name, hash, pkgs, err := ParseManifest("composer.lock", []byte(`{"packages":[{"name":"laravel/framework","version":"v10.48.0"}],"packages-dev":[{"name":"phpunit/phpunit","version":"10.5.0"}]}`))
	if err != nil || eco != EcosystemComposer || name != "composer.lock" || len(hash) != 64 || len(pkgs) != 2 {
		t.Fatalf("composer.lock parse failed: eco=%s name=%s pkgs=%+v err=%v", eco, name, pkgs, err)
	}

	// 2. package-lock.json v2/v3
	eco, _, _, pkgs, err = ParseManifest("package-lock.json", []byte(`{"lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/lodash":{"version":"4.17.20"},"node_modules/foo/node_modules/axios":{"version":"0.21.1"}}}`))
	if err != nil || eco != EcosystemNPM || len(pkgs) != 2 {
		t.Fatalf("package-lock.json parse failed: eco=%s pkgs=%+v err=%v", eco, pkgs, err)
	}

	// 3. go.sum
	eco, _, _, pkgs, err = ParseManifest("go.sum", []byte("golang.org/x/net v0.10.0 h1:abc=\ngolang.org/x/net v0.10.0/go.mod h1:def=\n"))
	if err != nil || eco != EcosystemGo || len(pkgs) != 1 || pkgs[0].Version != "v0.10.0" {
		t.Fatalf("go.sum parse failed: eco=%s pkgs=%+v err=%v", eco, pkgs, err)
	}

	// 4. requirements.txt
	eco, _, _, pkgs, err = ParseManifest("requirements.txt", []byte("# comment\nrequests[security]==2.28.1; python_version>='3.8'\n-r other.txt\ndjango>=4.0\nurllib3==1.26.5 # inline\n"))
	if err != nil || eco != EcosystemPip || len(pkgs) != 2 {
		t.Fatalf("requirements.txt parse failed: eco=%s pkgs=%+v err=%v", eco, pkgs, err)
	}
}

func TestParseManifestRejectsInvalidAndOversized(t *testing.T) {
	if _, _, _, _, err := ParseManifest("evil.php", []byte("<?php ?>")); err == nil {
		t.Fatal("unsupported filename must fail")
	}
	if _, _, _, _, err := ParseManifest("package-lock.json", bytes.Repeat([]byte("a"), MaxManifestBytes+1)); err == nil {
		t.Fatal("oversized manifest must fail")
	}
	if _, _, _, _, err := ParseManifest("composer.lock", []byte("not-json")); err == nil {
		t.Fatal("invalid json must fail")
	}
	if _, _, _, _, err := ParseManifest("requirements.txt", []byte("flask>=2.0\n")); err == nil {
		t.Fatal("unpinned requirements must fail")
	}
}

func TestHTTPOSVClient_BatchAndGuards(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"results":[{"vulns":[{"id":"GHSA-1234-abcd-5678","summary":"Prototype pollution","database_specific":{"severity":"HIGH"}}]}]}`))
	}))
	defer srv.Close()

	// Disabled fails closed without making network call
	disabled := NewHTTPOSVClient(false, srv.URL, 2*time.Second)
	if _, err := disabled.QueryBatch(context.Background(), []Package{{Ecosystem: EcosystemNPM, Name: "lodash", Version: "4.17.20"}}); err == nil {
		t.Fatal("disabled OSV client must fail")
	}

	// Enabled queries batch & parses severity
	client := NewHTTPOSVClient(true, srv.URL, 2*time.Second)
	res, err := client.QueryBatch(context.Background(), []Package{{Ecosystem: EcosystemNPM, Name: "lodash", Version: "4.17.20"}})
	if err != nil || len(res) != 1 || len(res[0].Vulns) != 1 || res[0].Vulns[0].Severity != "high" {
		t.Fatalf("unexpected OSV batch result: %+v err=%v", res, err)
	}

	// Oversized response rejected
	client.MaxRespLen = 10
	if _, err := client.QueryBatch(context.Background(), []Package{{Ecosystem: EcosystemNPM, Name: "lodash", Version: "4.17.20"}}); err == nil {
		t.Fatal("oversized OSV response must be rejected")
	}
}
