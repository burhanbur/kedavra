package configaudit

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestDoubleRedactEnv_ZeroRawSecrets(t *testing.T) {
	raw := strings.Join([]string{
		"APP_ENV=local",
		"APP_DEBUG=true",
		"APP_KEY=base64:SYNTH_APP_KEY_456",
		"DB_PASSWORD=SYNTH_DB_PASS_123",
		"OPENAI_API_KEY=SYNTH_API_KEY_789",
		"DATABASE_URL=postgres://admin:SYNTH_DSN_PASS@db:5432/app",
		"SESSION_SECURE_COOKIE=false",
		"CORS_ALLOWED_ORIGINS=*",
	}, "\n")

	safeEnv, dropped := DoubleRedactEnv(raw)
	if dropped < 4 {
		t.Fatalf("expected at least 4 unredacted secrets dropped, got %d", dropped)
	}
	findings := AuditEnv(safeEnv, AssetContext{Environment: "production", AppStack: "laravel", ProxyType: "haproxy"}, dropped)
	if len(findings) < 4 {
		t.Fatalf("expected multiple findings for insecure prod env, got %d", len(findings))
	}
	blob, _ := json.Marshal(safeEnv)
	fBlob, _ := json.Marshal(findings)
	combined := string(blob) + " " + string(fBlob)
	for _, secret := range []string{"SYNTH_APP_KEY_456", "SYNTH_DB_PASS_123", "SYNTH_API_KEY_789", "SYNTH_DSN_PASS"} {
		if strings.Contains(combined, secret) {
			t.Fatalf("raw secret %q leaked into safeEnv or findings: %s", secret, combined)
		}
	}
}

func TestAuditGateway_HAProxyToNginxToLaravel(t *testing.T) {
	haproxyCfg := `
frontend http_in
    bind *:80
    stats enable
    default_backend nginx_be
`
	nginxCfg := `
server {
    listen 80;
    server_tokens on;
    autoindex on;
    location ~ \.php$ { fastcgi_pass php:9000; }
    location /api { proxy_pass http://app; }
}
`
	findings := AuditGatewayConfig(haproxyCfg+"\n"+nginxCfg, AssetContext{Environment: "production", AppStack: "laravel", ProxyType: "haproxy"})
	codes := map[string]bool{}
	for _, f := range findings {
		codes[f.RuleCode] = true
	}
	for _, want := range []string{
		"haproxy_missing_forwardfor",
		"haproxy_missing_forwarded_proto",
		"haproxy_http_no_https_redirect",
		"haproxy_stats_unprotected",
		"nginx_server_tokens_exposed",
		"nginx_autoindex_on",
		"nginx_missing_dotenv_deny",
		"nginx_missing_upload_php_block",
		"nginx_missing_forwarded_headers",
		"nginx_missing_real_ip_from",
	} {
		if !codes[want] {
			t.Fatalf("missing expected rule %q in %+v", want, codes)
		}
	}
}

func TestForbiddenExtensionsAndPlaybooks(t *testing.T) {
	for _, f := range []string{"server.pem", "id.key", "cert.pfx", "bundle.p12", "dump.sql"} {
		if !isForbiddenFilename(f) {
			t.Fatalf("expected %q to be forbidden", f)
		}
	}
	for _, stack := range []string{"laravel", "wordpress", "ojs", "codeigniter3"} {
		pb := BuildPlaybook(stack, "haproxy")
		if len(pb.Items) == 0 {
			t.Fatalf("expected hardening playbook items for %s", stack)
		}
	}
}
