package whitebox

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/bmafazi/kedavra/apps/api/internal/modules/auditlog"
	platformcrypto "github.com/bmafazi/kedavra/apps/api/internal/platform/crypto"
	"github.com/google/uuid"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

func TestRedactLogLine_ScrubsSecretsAndPII(t *testing.T) {
	line := `10.0.0.1 - user@example.org "GET /login?token=SYNTH_TOK&password=SYNTH_PASS HTTP/1.1" 401 "Authorization: Bearer SYNTH_BEARER" "Cookie: session=SYNTH_COOKIE" ghp_SYNTHGH1234567890123456`
	clean, cnt := RedactLogLine(line)
	if cnt < 4 {
		t.Fatalf("expected >=4 redactions, got %d (%s)", cnt, clean)
	}
	for _, secret := range []string{"SYNTH_TOK", "SYNTH_PASS", "SYNTH_BEARER", "SYNTH_COOKIE", "user@example.org", "ghp_SYNTHGH1234567890123456"} {
		if strings.Contains(clean, secret) {
			t.Fatalf("secret/PII %q leaked after RedactLogLine: %s", secret, clean)
		}
	}
}

func TestRedactLogLine_JSONAndHTTPCredentials(t *testing.T) {
	jsonLines := []string{
		`{"note":"İİİ 🔒","headers":{"authorization":"Bearer \"SYNTH_JSON_BEARER\"","proxy-authorization":"Basic SYNTH_JSON_PROXY","cookie":"sid=\"SYNTH_JSON_COOKIE\""},"set-cookie":["s=\"SYNTH_SC1]Q\"","t=SYNTH_SC2"],"path":"/uploads/shell.php","status":500}`,
		`{"level":"warn","set-cookie":"sid=SYNTH_SC_STR; Path=/","path":"/search?q=1+union+select+1,2","status":404}`,
	}
	for _, ln := range jsonLines {
		stage1, c1 := RedactLogLine(ln)
		if c1 == 0 {
			t.Fatalf("expected stage1 redactions for %s", ln)
		}
		if !json.Valid([]byte(stage1)) {
			t.Fatalf("stage1 output is not valid JSON: %s", stage1)
		}
		stage2, c2 := RedactLogLine(stage1)
		if stage2 != stage1 || c2 != 0 {
			t.Fatalf("expected idempotent stage2 (c2=0), got c2=%d stage1=%s stage2=%s", c2, stage1, stage2)
		}
	}

	// Escaped JSON with Unicode prefix ('İ' expands under lowercasing) and embedded quotes inside values.
	innerObj := map[string]any{
		"headers": map[string]string{
			"authorization": `Bearer "SYNTH_ESC_QBEARER"`,
			"cookie":        `c="SYNTH_ESC_QCOOKIE"`,
		},
		"set-cookie": []string{`s="SYNTH_ESC_QSC1]X"`, `t=SYNTH_ESC_SC2`},
		"path":       "/uploads/c99.php",
		"status":     500,
	}
	innerBytes, err := json.Marshal(innerObj)
	if err != nil {
		t.Fatal(err)
	}
	outerBytes, err := json.Marshal(map[string]string{
		"note": "İİİ 🔒 unicode before header",
		"msg":  string(innerBytes),
	})
	if err != nil {
		t.Fatal(err)
	}
	wrapped := string(outerBytes)
	stage1, c1 := RedactLogLine(wrapped)
	if c1 == 0 || !json.Valid([]byte(stage1)) {
		t.Fatalf("stage1 escaped JSON invalid or unredacted (c1=%d): %s", c1, stage1)
	}
	for _, leaked := range []string{"SYNTH_ESC_QBEARER", "SYNTH_ESC_QCOOKIE", "SYNTH_ESC_QSC1", "SYNTH_ESC_SC2"} {
		if strings.Contains(stage1, leaked) {
			t.Fatalf("secret %q leaked in escaped JSON stage1: %s", leaked, stage1)
		}
	}
	var outer map[string]string
	if err := json.Unmarshal([]byte(stage1), &outer); err != nil {
		t.Fatalf("outer JSON parse failed: %v (%s)", err, stage1)
	}
	if !json.Valid([]byte(outer["msg"])) {
		t.Fatalf("inner unescaped JSON invalid after stage1: %s", outer["msg"])
	}
	var innerParsed map[string]any
	if err := json.Unmarshal([]byte(outer["msg"]), &innerParsed); err != nil {
		t.Fatalf("inner JSON unmarshal failed: %v", err)
	}
	if innerParsed["path"] != "/uploads/c99.php" || innerParsed["status"] != float64(500) {
		t.Fatalf("inner path/status corrupted: %+v", innerParsed)
	}
	stage2, c2 := RedactLogLine(stage1)
	if stage2 != stage1 || c2 != 0 {
		t.Fatalf("expected idempotent escaped JSON stage2 (c2=0), got c2=%d stage1=%s stage2=%s", c2, stage1, stage2)
	}

	// HTTP(S) credential URLs
	urlLine := `198.51.100.8 - - "GET http://SYNTH_USER:SYNTH_PASS2@internal.example.test/admin HTTP/1.1" 200`
	cleanURL, cntURL := RedactLogLine(urlLine)
	if cntURL == 0 || strings.Contains(cleanURL, "SYNTH_USER") || strings.Contains(cleanURL, "SYNTH_PASS2") {
		t.Fatalf("HTTP cred URL leaked: %s", cleanURL)
	}
	cleanURL2, cntURL2 := RedactLogLine(cleanURL)
	if cleanURL2 != cleanURL || cntURL2 != 0 {
		t.Fatalf("HTTP cred URL not idempotent: c2=%d %s", cntURL2, cleanURL2)
	}

	// Plain-text Cookie/Set-Cookie inside JSON message fields must preserve closing delimiter and trailing path/status.
	msgCookieJSON, err := json.Marshal(map[string]any{
		"msg":    `Header Cookie: sid=SYNTH_MSG_CK; Set-Cookie: s="SYNTH_MSG_SC"`,
		"path":   "/uploads/msg-shell.php",
		"status": 500,
	})
	if err != nil {
		t.Fatal(err)
	}
	msgInner, err := json.Marshal(map[string]any{
		"note":   `Cookie: sid=SYNTH_ESC_MSG_CK`,
		"path":   "/uploads/esc-msg.php",
		"status": 500,
	})
	if err != nil {
		t.Fatal(err)
	}
	msgEscJSON, err := json.Marshal(map[string]any{
		"msg":    string(msgInner),
		"path":   "/uploads/outer-shell.php",
		"status": 500,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, ln := range []string{string(msgCookieJSON), string(msgEscJSON)} {
		s1, c1 := RedactLogLine(ln)
		if c1 == 0 || !json.Valid([]byte(s1)) {
			t.Fatalf("inline Cookie/Set-Cookie broke JSON syntax or was unredacted (c1=%d): %s", c1, s1)
		}
		for _, leaked := range []string{"SYNTH_MSG_CK", "SYNTH_MSG_SC", "SYNTH_ESC_MSG_CK"} {
			if strings.Contains(s1, leaked) {
				t.Fatalf("secret %q leaked in %s", leaked, s1)
			}
		}
		s2, c2 := RedactLogLine(s1)
		if s2 != s1 || c2 != 0 {
			t.Fatalf("inline Cookie/Set-Cookie not idempotent (c2=%d): %s", c2, s2)
		}
	}
	msgStage1, _ := RedactLogLine(string(msgCookieJSON))
	msgRes, _, err := AnalyzeLogs([]byte(msgStage1), "app_log")
	if err != nil {
		t.Fatalf("AnalyzeLogs inline Cookie JSON failed: %v", err)
	}
	if msgRes.Status500Count != 1 {
		t.Fatalf("expected status 500 preserved after inline Cookie redaction, got %d", msgRes.Status500Count)
	}
	hasWebshell := false
	for _, a := range msgRes.Anomalies {
		if a.RuleCode == "log_webshell_probe" {
			hasWebshell = true
		}
	}
	if !hasWebshell {
		t.Fatalf("expected log_webshell_probe after inline Cookie redaction, got %+v", msgRes.Anomalies)
	}

	// Regression: odd literal \" inside JSON message and second cookie after already-[REDACTED] cookie.
	oddQuoteJSON := `{"msg":"size 10\" Cookie: sid=SYNTH_ODD_Q","path":"/uploads/odd-quote.php","status":500}`
	oddQuotePrefixed := `LOG {"msg":"size 10\" Cookie: sid=SYNTH_ODD_PRE","path":"/uploads/odd-pre.php","status":500}`
	secondCookieJSON := `{"a":"Cookie: [REDACTED]","b":"Cookie: sid=SYNTH_SECOND_CK","path":"/uploads/second-ck.php","status":500}`
	secondCookiePrefixed := `LOG {"a":"Cookie: [REDACTED]","b":"Cookie: sid=SYNTH_SECOND_PRE","path":"/uploads/second-pre.php","status":500}`
	for _, tc := range []struct {
		raw     string
		secret  string
		prefixed bool
	}{
		{oddQuoteJSON, "SYNTH_ODD_Q", false},
		{oddQuotePrefixed, "SYNTH_ODD_PRE", true},
		{secondCookieJSON, "SYNTH_SECOND_CK", false},
		{secondCookiePrefixed, "SYNTH_SECOND_PRE", true},
	} {
		s1, c1 := RedactLogLine(tc.raw)
		if c1 == 0 || strings.Contains(s1, tc.secret) {
			t.Fatalf("secret %q leaked or unredacted (c1=%d): %s", tc.secret, c1, s1)
		}
		jsonPart := s1
		if tc.prefixed {
			idx := strings.IndexByte(s1, '{')
			if idx < 0 {
				t.Fatalf("JSON payload lost after redaction: %s", s1)
			}
			jsonPart = s1[idx:]
		}
		if !json.Valid([]byte(jsonPart)) {
			t.Fatalf("JSON corrupted after redaction: %s", s1)
		}
		if !strings.Contains(jsonPart, `"status":500`) || !strings.Contains(jsonPart, `/uploads/`) {
			t.Fatalf("path/status lost after redaction: %s", s1)
		}
		s2, c2 := RedactLogLine(s1)
		if s2 != s1 || c2 != 0 {
			t.Fatalf("redaction not idempotent (c2=%d): %s vs %s", c2, s1, s2)
		}
	}

	// Regression: JSON nested deeper than max depth (depth > 6) must fail closed as [REDACTED].
	deep := map[string]any{"secret": "SYNTH_DEEP_SECRET"}
	for i := 0; i < 8; i++ {
		deep = map[string]any{"nested": deep}
	}
	deep["path"] = "/uploads/deep.php"
	deep["status"] = 500
	deepBytes, err := json.Marshal(deep)
	if err != nil {
		t.Fatal(err)
	}
	deep1, deepC1 := RedactLogLine(string(deepBytes))
	if deepC1 == 0 || strings.Contains(deep1, "SYNTH_DEEP_SECRET") || !json.Valid([]byte(deep1)) {
		t.Fatalf("deep JSON leaked secret or became invalid (c1=%d): %s", deepC1, deep1)
	}
	if !strings.Contains(deep1, `"/uploads/deep.php"`) || !strings.Contains(deep1, `"status":500`) {
		t.Fatalf("deep JSON lost top-level path/status: %s", deep1)
	}
	deep2, deepC2 := RedactLogLine(deep1)
	if deep2 != deep1 || deepC2 != 0 {
		t.Fatalf("deep JSON redaction not idempotent (c2=%d): %s", deepC2, deep2)
	}

	// Regression: embedded JSON string crossing max depth (msg string at depth 6, decoded inner object at depth 7).
	embeddedInner, err := json.Marshal(map[string]any{"secret": "SYNTH_EMBED_DEEP_SECRET"})
	if err != nil {
		t.Fatal(err)
	}
	embeddedDeep := map[string]any{"msg": string(embeddedInner)}
	for i := 0; i < 5; i++ {
		embeddedDeep = map[string]any{"nested": embeddedDeep}
	}
	embeddedDeep["path"] = "/uploads/embed-deep.php"
	embeddedDeep["status"] = 500
	embeddedDeepBytes, err := json.Marshal(embeddedDeep)
	if err != nil {
		t.Fatal(err)
	}
	ed1, edC1 := RedactLogLine(string(embeddedDeepBytes))
	if edC1 == 0 || strings.Contains(ed1, "SYNTH_EMBED_DEEP_SECRET") || !json.Valid([]byte(ed1)) {
		t.Fatalf("embedded deep JSON leaked secret or became invalid (c1=%d): %s", edC1, ed1)
	}
	if !strings.Contains(ed1, `"/uploads/embed-deep.php"`) || !strings.Contains(ed1, `"status":500`) {
		t.Fatalf("embedded deep JSON lost top-level path/status: %s", ed1)
	}
	ed2, edC2 := RedactLogLine(ed1)
	if ed2 != ed1 || edC2 != 0 {
		t.Fatalf("embedded deep JSON redaction not idempotent (c2=%d): %s", edC2, ed2)
	}

	// Cross-stage analysis test: feed Unicode + quoted-secret JSON lines directly through AnalyzeLogs.
	// Set-Cookie redacted, path/status preserved, expected anomalies detected.
	preRedacted1, _ := RedactLogLine(jsonLines[0])
	preRedacted2, _ := RedactLogLine(jsonLines[1])
	res, _, err := AnalyzeLogs([]byte(strings.Join([]string{preRedacted1, preRedacted2, stage1}, "\n")), "app_log")
	if err != nil {
		t.Fatalf("AnalyzeLogs two-stage failed: %v", err)
	}
	if res.Status404Count != 1 || res.Status500Count != 1 {
		t.Fatalf("expected 404=1 and 5xx=1 preserved after two-stage redaction, got 404=%d 5xx=%d", res.Status404Count, res.Status500Count)
	}
	codes := map[string]bool{}
	for _, a := range res.Anomalies {
		codes[a.RuleCode] = true
	}
	if !codes["log_webshell_probe"] || !codes["log_sqli_pattern"] {
		t.Fatalf("expected webshell and sqli anomalies after two-stage redaction, got %+v", codes)
	}
	jb, _ := json.Marshal(res)
	for _, leaked := range []string{"SYNTH_JSON_BEARER", "SYNTH_JSON_PROXY", "SYNTH_JSON_COOKIE", "SYNTH_SC1", "SYNTH_SC2", "SYNTH_ESC_QBEARER", "SYNTH_ESC_QCOOKIE", "SYNTH_ESC_QSC1", "SYNTH_ESC_SC2"} {
		if strings.Contains(string(jb), leaked) {
			t.Fatalf("secret %q leaked into analysis output: %s", leaked, string(jb))
		}
	}
}

func TestAnalyzeLogs_DetectsWebshellAndAnomalies(t *testing.T) {
	lines := []string{
		`198.51.100.1 - - [02/Jan/2027:10:00:00 +0000] "GET /uploads/shell.php?cmd=id&token=SYNTH_QTOK HTTP/1.1" 200 123`,
		`198.51.100.2 - - [02/Jan/2027:10:00:01 +0000] "GET /search?q=1+union+select+1,2 HTTP/1.1" 404 50`,
		`198.51.100.3 - - [02/Jan/2027:10:00:02 +0000] "GET /../../.env HTTP/1.1" 403 10`,
		`198.51.100.4 - - [02/Jan/2027:10:00:03 +0000] "GET /xmlrpc.php HTTP/1.1" 404 10`,
	}
	for i := 0; i < 12; i++ {
		lines = append(lines, `198.51.100.9 - - [02/Jan/2027:10:01:00 +0000] "POST /wp-login.php HTTP/1.1" 401 10`)
	}
	res, hashHex, err := AnalyzeLogs([]byte(strings.Join(lines, "\n")), "access_log")
	if err != nil {
		t.Fatalf("AnalyzeLogs failed: %v", err)
	}
	if len(hashHex) != 64 || res.TotalLines != len(lines) {
		t.Fatalf("unexpected analysis header: hash=%s lines=%d", hashHex, res.TotalLines)
	}
	codes := map[string]bool{}
	for _, a := range res.Anomalies {
		codes[a.RuleCode] = true
	}
	for _, want := range []string{"log_webshell_probe", "log_sqli_pattern", "log_path_traversal", "log_rce_pattern", "log_bruteforce_login", "log_spam_bot_activity"} {
		if !codes[want] {
			t.Fatalf("expected anomaly %q in %+v", want, codes)
		}
	}
	b, _ := json.Marshal(res)
	if strings.Contains(string(b), "SYNTH_QTOK") {
		t.Fatalf("raw query token leaked into analysis result: %s", string(b))
	}
}

func TestAnalyzeLogs_HAProxySignedBytesAndBruteforceAuthFailuresOnly(t *testing.T) {
	// 12x 200 OK to /wp-login.php must NOT trigger brute-force.
	var okLines []string
	for i := 0; i < 12; i++ {
		okLines = append(okLines, `Feb  6 12:14:14 gw haproxy[14389]: 198.51.100.20:33317 [06/Feb/2027:12:14:14.655] fe be/srv1 10/0/30/69/109 200 +2750 - - ---- 1/1/1/1/0 0/0 "POST /wp-login.php HTTP/1.1"`)
	}
	okRes, _, err := AnalyzeLogs([]byte(strings.Join(okLines, "\n")), "access_log")
	if err != nil {
		t.Fatalf("AnalyzeLogs okLines failed: %v", err)
	}
	for _, a := range okRes.Anomalies {
		if a.RuleCode == "log_bruteforce_login" {
			t.Fatalf("200 OK login hits must not trigger log_bruteforce_login: %+v", okRes.Anomalies)
		}
	}

	// HAProxy with +bytes, -1, and - must detect webshell, 404, and brute-force on 401.
	var lines []string
	lines = append(lines,
		`Feb  6 12:14:15 gw haproxy[14389]: 198.51.100.21:44110 [06/Feb/2027:12:14:15.100] fe be/srv1 1/0/1/1/3 200 +512 - - ---- 1/1/1/1/0 0/0 "GET https://u:SYNTH_HP_PASS@site.test/uploads/c99.php HTTP/1.1"`,
		`Feb  6 12:14:16 gw haproxy[14389]: 198.51.100.22:44111 [06/Feb/2027:12:14:16.100] fe be/srv1 1/0/1/1/3 404 -1 - - ---- 1/1/1/1/0 0/0 "GET /not-found HTTP/1.1"`,
		`Feb  6 12:14:17 gw haproxy[14389]: 198.51.100.23:44112 [06/Feb/2027:12:14:17.100] fe be/srv1 1/0/1/1/3 503 - - - ---- 1/1/1/1/0 0/0 "GET /boom HTTP/1.1"`,
	)
	for i := 0; i < 10; i++ {
		lines = append(lines, `Feb  6 12:14:18 gw haproxy[14389]: 198.51.100.24:44113 [06/Feb/2027:12:14:18.100] fe be/srv1 1/0/1/1/3 401 +128 - - ---- 1/1/1/1/0 0/0 "POST /wp-login.php HTTP/1.1"`)
	}
	res, _, err := AnalyzeLogs([]byte(strings.Join(lines, "\n")), "access_log")
	if err != nil {
		t.Fatalf("AnalyzeLogs HAProxy failed: %v", err)
	}
	if res.Status404Count != 1 || res.Status500Count != 1 {
		t.Fatalf("expected 404=1 and 5xx=1, got 404=%d 5xx=%d", res.Status404Count, res.Status500Count)
	}
	codes := map[string]bool{}
	for _, a := range res.Anomalies {
		codes[a.RuleCode] = true
	}
	if !codes["log_webshell_probe"] || !codes["log_bruteforce_login"] {
		t.Fatalf("expected webshell and bruteforce anomalies, got %+v", codes)
	}
	b, _ := json.Marshal(res)
	if strings.Contains(string(b), "SYNTH_HP_PASS") {
		t.Fatalf("HTTP credential leaked into HAProxy TopPaths/summary: %s", string(b))
	}
}

func TestAnalyzeLogs_StructuredAppLogTargets(t *testing.T) {
	lines := []string{
		`{"level":"error","req":{"method":"GET","url":"/uploads/alfa.php?cmd=id","ip":"198.51.100.30"},"res":{"statusCode":200},"headers":{"authorization":"Bearer SYNTH_APP_TOK"}}`,
		`[2027-01-02 10:00:00] production.ERROR: bad query {"path":"/search?q=1+union+select+1,2","status":500,"client_ip":"198.51.100.31"} []`,
		`POST /wp-login.php 401 4.12 ms - 22`,
	}
	for i := 0; i < 10; i++ {
		lines = append(lines, `{"level":"warn","path":"/login","status":401,"ip":"198.51.100.32"}`)
	}
	res, _, err := AnalyzeLogs([]byte(strings.Join(lines, "\n")), "app_log")
	if err != nil {
		t.Fatalf("AnalyzeLogs structured app_log failed: %v", err)
	}
	if res.Status500Count != 1 {
		t.Fatalf("expected 5xx=1 from embedded Laravel JSON, got %d", res.Status500Count)
	}
	codes := map[string]bool{}
	for _, a := range res.Anomalies {
		codes[a.RuleCode] = true
	}
	for _, want := range []string{"log_webshell_probe", "log_rce_pattern", "log_sqli_pattern", "log_bruteforce_login"} {
		if !codes[want] {
			t.Fatalf("expected anomaly %q in structured app_log, got %+v", want, codes)
		}
	}
	b, _ := json.Marshal(res)
	if strings.Contains(string(b), "SYNTH_APP_TOK") {
		t.Fatalf("token leaked from structured app_log: %s", string(b))
	}
}

func TestAnalyzeLogs_OversizedLineReturnsEmptyNonNilSlices(t *testing.T) {
	raw := "198.51.100.1 - - \"GET /uploads/shell.php HTTP/1.1\" 200 1\n" + strings.Repeat("A", MaxLogLineBytes+1024)
	res, _, err := AnalyzeLogs([]byte(raw), "access_log")
	if err == nil {
		t.Fatal("expected error for line exceeding MaxLogLineBytes")
	}
	b, _ := json.Marshal(res)
	if strings.Contains(string(b), ":null") {
		t.Fatalf("failed analysis must serialize empty arrays, not null: %s", string(b))
	}
	if res.TotalLines != 0 || len(res.Anomalies) != 0 || len(res.TopIPs) != 0 || len(res.TopPaths) != 0 {
		t.Fatalf("expected empty analysis on error, got %+v", res)
	}
}

func TestLogAuditIntegration(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_DSN")
	if dsn == "" {
		t.Skip("TEST_DATABASE_DSN not set; skipping PostgreSQL integration test")
	}
	db, err := gorm.Open(postgres.Open(dsn), &gorm.Config{})
	if err != nil {
		t.Fatalf("open test db: %v", err)
	}
	userID := uuid.New()
	assetID := uuid.New()
	if err := db.Exec(`INSERT INTO users (id, name, username, email, password_hash, is_active) VALUES (?, 'LogTester', ?, ?, 'hash', true)`,
		userID, "lg_"+userID.String()[:8], "lg_"+userID.String()[:8]+"@example.test").Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Exec(`INSERT INTO assets (id, name, base_url, hostname, environment, app_stack, proxy_type, criticality, verification_status, owner_id)
		VALUES (?, 'Log Asset', 'https://log.example.test', 'log.example.test', 'production', 'laravel', 'nginx', 'high', 'verified', ?)`,
		assetID, userID).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Exec("UPDATE assets SET deleted_at = NOW() WHERE id = ?", assetID) })

	cipher, _ := platformcrypto.NewCipher(strings.Repeat("l", 32))
	svc := NewService(db, auditlog.NewService(auditlog.NewRepository(db)), cipher, nil)
	res, err := svc.AnalyzeLogUpload(context.Background(), assetID.String(), LogAuditRequest{
		InputType:        "access_log",
		Filename:         "access_SYNTH_FILENAME_SECRET.log",
		Content:          `198.51.100.1 - - [02/Jan/2027:10:00:00 +0000] "GET /uploads/c99.php?token=SYNTH_LOG_SECRET HTTP/1.1" 200 123` + "\n",
		IsClientRedacted: false,
		PersistFindings:  true,
	}, userID, "127.0.0.1")
	if err != nil {
		t.Fatalf("AnalyzeLogUpload failed: %v", err)
	}
	if res.Status != "completed" || !res.WorkspacePurged || res.PersistedCount == 0 {
		t.Fatalf("unexpected log audit response: %+v", res)
	}
	var dbText, origName string
	var purgedAt *string
	_ = db.Raw(`SELECT string_agg(title || ' ' || summary_plain, ' ') FROM findings WHERE asset_id = ? AND category = 'log_anomaly'`, assetID).Scan(&dbText)
	_ = db.Raw(`SELECT purged_at::text FROM whitebox_artifacts WHERE asset_id = ? ORDER BY created_at DESC LIMIT 1`, assetID).Scan(&purgedAt)
	_ = db.Raw(`SELECT original_name FROM whitebox_artifacts WHERE asset_id = ? ORDER BY created_at DESC LIMIT 1`, assetID).Scan(&origName)
	if purgedAt == nil || strings.Contains(dbText, "SYNTH_LOG_SECRET") || origName != "access.log" {
		t.Fatalf("unexpected DB persistence state: purgedAt=%v origName=%q dbText=%q", purgedAt, origName, dbText)
	}

	// Oversized line (> 256 KiB) on a separate asset: must record status=failed, persist 0 findings, empty arrays []
	failAssetID := uuid.New()
	if err := db.Exec(`INSERT INTO assets (id, name, base_url, hostname, environment, app_stack, proxy_type, criticality, verification_status, owner_id)
		VALUES (?, 'Log Fail Asset', 'https://logfail.example.test', 'logfail.example.test', 'production', 'laravel', 'nginx', 'high', 'verified', ?)`,
		failAssetID, userID).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Exec("UPDATE assets SET deleted_at = NOW() WHERE id = ?", failAssetID) })
	failRes, err := svc.AnalyzeLogUpload(context.Background(), failAssetID.String(), LogAuditRequest{
		InputType:        "app_log",
		Filename:         "app_SYNTH_FAIL_NAME.log",
		Content:          `{"path":"/uploads/shell.php","status":200}` + "\n" + strings.Repeat("B", MaxLogLineBytes+2048),
		IsClientRedacted: false,
		PersistFindings:  true,
	}, userID, "127.0.0.1")
	if err != nil {
		t.Fatalf("AnalyzeLogUpload oversized line returned unexpected error: %v", err)
	}
	if failRes.Status != "failed" || failRes.PersistedCount != 0 || failRes.ErrorMessage == nil {
		t.Fatalf("expected failed scan with 0 persisted findings, got %+v", failRes)
	}
	fb, _ := json.Marshal(failRes.Analysis)
	if strings.Contains(string(fb), ":null") {
		t.Fatalf("failed response must not contain null arrays: %s", string(fb))
	}
	var failFindingCount int64
	var failOrigName string
	_ = db.Raw(`SELECT COUNT(*) FROM findings WHERE asset_id = ?`, failAssetID).Scan(&failFindingCount)
	_ = db.Raw(`SELECT original_name FROM whitebox_artifacts WHERE asset_id = ? ORDER BY created_at DESC LIMIT 1`, failAssetID).Scan(&failOrigName)
	if failFindingCount != 0 || failOrigName != "app.log" {
		t.Fatalf("expected 0 findings and fixed original_name=app.log, got count=%d name=%q", failFindingCount, failOrigName)
	}
}
