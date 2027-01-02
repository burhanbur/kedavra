package config

import (
	"os"
	"strings"
	"testing"
	"time"
)

func validConfig() Config {
	return Config{
		App:      AppConfig{Port: 8080, BodyLimit: 4 * 1024 * 1024},
		Database: DatabaseConfig{Host: "localhost", Name: "test", User: "test"},
		Redis:    RedisConfig{Address: "localhost:6379"},
		JWT: JWTConfig{
			SigningKey: strings.Repeat("x", minimumJWTSigningKeyLength),
			AccessTTL:  15 * time.Minute,
			RefreshTTL: 24 * time.Hour,
		},
		CORS:      CORSConfig{AllowedOrigins: []string{"http://localhost:5173"}, AllowCredentials: true},
		RateLimit: RateLimitConfig{Requests: 120, Window: time.Minute},
		Queue:     QueueConfig{Concurrency: 5},
		Scanner:   ScannerConfig{Timeout: 10 * time.Second, MaxBodyBytes: 2 * 1024 * 1024, MaxRedirects: 5},
		AI:        AIConfig{Enabled: false, BaseURL: "http://127.0.0.1:11434", Model: "qwen4:35b", Timeout: 90 * time.Second, Concurrency: 1},
		Nuclei:    NucleiConfig{Enabled: false, BinaryPath: "/usr/local/bin/nuclei", TemplateDir: "/opt/kedavra/nuclei-templates", RateLimit: 5, Timeout: 90 * time.Second},
		Storage:   StorageConfig{EvidenceDir: "./storage/finding-evidences", EvidenceMaxBytes: 2 * 1024 * 1024, ReportDir: "./storage/reports", ReportMaxBytes: 5 * 1024 * 1024},
		OSV:       OSVConfig{Enabled: false, Endpoint: "https://api.osv.dev/v1/querybatch", Timeout: 15 * time.Second},
	}
}

func TestConfigValidate(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(*Config)
		wantErr bool
	}{
		{name: "valid", mutate: func(*Config) {}, wantErr: false},
		{name: "short signing key", mutate: func(c *Config) { c.JWT.SigningKey = "short" }, wantErr: true},
		{name: "wildcard credentials", mutate: func(c *Config) { c.CORS.AllowedOrigins = []string{"*"} }, wantErr: true},
		{name: "access ttl exceeds refresh", mutate: func(c *Config) { c.JWT.AccessTTL = c.JWT.RefreshTTL }, wantErr: true},
		{name: "zero queue concurrency", mutate: func(c *Config) { c.Queue.Concurrency = 0 }, wantErr: true},
		{name: "zero rate limit", mutate: func(c *Config) { c.RateLimit.Requests = 0 }, wantErr: true},
		{name: "zero rate window", mutate: func(c *Config) { c.RateLimit.Window = 0 }, wantErr: true},
		{name: "redirects 0 allowed", mutate: func(c *Config) { c.Scanner.MaxRedirects = 0 }, wantErr: false},
		{name: "redirects 5 allowed", mutate: func(c *Config) { c.Scanner.MaxRedirects = 5 }, wantErr: false},
		{name: "redirects 6 rejected", mutate: func(c *Config) { c.Scanner.MaxRedirects = 6 }, wantErr: true},
		{name: "redirects negative rejected", mutate: func(c *Config) { c.Scanner.MaxRedirects = -1 }, wantErr: true},
		{name: "lab allowed in lab with host", mutate: func(c *Config) {
			c.App.Environment = "lab"
			c.App.envExplicit = true
			c.Scanner.AllowLabTargets = true
			c.Scanner.LabAllowedHosts = []string{"127.0.0.1:8090"}
		}, wantErr: false},
		{name: "lab allowed in test with host", mutate: func(c *Config) {
			c.App.Environment = "test"
			c.App.envExplicit = true
			c.Scanner.AllowLabTargets = true
			c.Scanner.LabAllowedHosts = []string{"127.0.0.1:8090"}
		}, wantErr: false},
		{name: "lab forbidden in staging", mutate: func(c *Config) {
			c.App.Environment = "staging"
			c.Scanner.AllowLabTargets = true
			c.Scanner.LabAllowedHosts = []string{"127.0.0.1:8090"}
		}, wantErr: true},
		{name: "lab forbidden when env empty", mutate: func(c *Config) {
			c.App.Environment = ""
			c.Scanner.AllowLabTargets = true
			c.Scanner.LabAllowedHosts = []string{"127.0.0.1:8090"}
		}, wantErr: true},
		{name: "lab forbidden when env unknown", mutate: func(c *Config) {
			c.App.Environment = "qa"
			c.Scanner.AllowLabTargets = true
			c.Scanner.LabAllowedHosts = []string{"127.0.0.1:8090"}
		}, wantErr: true},
		{name: "lab allowed in dev with host", mutate: func(c *Config) {
			c.App.Environment = "development"
			c.App.envExplicit = true
			c.Scanner.AllowLabTargets = true
			c.Scanner.LabAllowedHosts = []string{"127.0.0.1:8090"}
		}, wantErr: false},
		{name: "lab forbidden in prod", mutate: func(c *Config) {
			c.App.Environment = "production"
			c.Scanner.AllowLabTargets = true
			c.Scanner.LabAllowedHosts = []string{"127.0.0.1:8090"}
		}, wantErr: true},
		{name: "lab requires allowlist", mutate: func(c *Config) {
			c.App.Environment = "development"
			c.App.envExplicit = true
			c.Scanner.AllowLabTargets = true
			c.Scanner.LabAllowedHosts = nil
		}, wantErr: true},
		{name: "lab rejects wildcard", mutate: func(c *Config) {
			c.App.Environment = "development"
			c.App.envExplicit = true
			c.Scanner.AllowLabTargets = true
			c.Scanner.LabAllowedHosts = []string{"*.local"}
		}, wantErr: true},
		{name: "invalid allow lab flag", mutate: func(c *Config) { c.Scanner.allowLabInvalid = true }, wantErr: true},
		{name: "invalid ai enabled flag", mutate: func(c *Config) { c.AI.enabledInvalid = true }, wantErr: true},
		{name: "ai concurrency 3 rejected", mutate: func(c *Config) { c.AI.Concurrency = 3 }, wantErr: true},
		{name: "ai enabled requires valid url", mutate: func(c *Config) { c.AI.Enabled = true; c.AI.BaseURL = "http://user:pw@127.0.0.1:11434" }, wantErr: true},
		{name: "ai enabled valid local url", mutate: func(c *Config) {
			c.AI.Enabled = true
			c.AI.BaseURL = "http://127.0.0.1:11434"
			c.AI.Model = "qwen4:35b"
		}, wantErr: false},
		{name: "invalid master key rejected", mutate: func(c *Config) { c.Crypto.MasterKey = "too-short" }, wantErr: true},
		{name: "valid 32-byte master key accepted", mutate: func(c *Config) { c.Crypto.MasterKey = strings.Repeat("m", 32) }, wantErr: false},
		{name: "production requires master key", mutate: func(c *Config) { c.App.Environment = "production"; c.Crypto.MasterKey = "" }, wantErr: true},
		{name: "nuclei enabled without fail_closed egress rejected", mutate: func(c *Config) { c.Nuclei.Enabled = true; c.Nuclei.EgressPolicy = "" }, wantErr: true},
		{name: "nuclei enabled with fail_closed egress still rejected", mutate: func(c *Config) { c.Nuclei.Enabled = true; c.Nuclei.EgressPolicy = "fail_closed" }, wantErr: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := validConfig()
			test.mutate(&cfg)
			if err := cfg.Validate(); (err != nil) != test.wantErr {
				t.Fatalf("Validate() error = %v, wantErr %v", err, test.wantErr)
			}
		})
	}
}

func TestLoadRequiresExplicitAppEnvWhenLabEnabled(t *testing.T) {
	baseEnv := func(t *testing.T) {
		t.Helper()
		t.Chdir(t.TempDir()) // avoid loading local apps/api/.env
		t.Setenv("JWT_SIGNING_KEY", strings.Repeat("k", minimumJWTSigningKeyLength))
		t.Setenv("DB_HOST", "localhost")
		t.Setenv("DB_NAME", "kedavra_test")
		t.Setenv("DB_USER", "postgres")
		t.Setenv("REDIS_ADDR", "localhost:6379")
	}

	t.Run("unset APP_ENV allowed when lab disabled", func(t *testing.T) {
		baseEnv(t)
		t.Setenv("APP_ENV", "")
		t.Setenv("ALLOW_LAB_TARGETS", "false")
		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load() unexpected error = %v", err)
		}
		if cfg.App.Environment != "development" || cfg.App.envExplicit {
			t.Fatalf("unexpected default env: %q explicit=%v", cfg.App.Environment, cfg.App.envExplicit)
		}
	})

	t.Run("unset APP_ENV rejected when lab enabled", func(t *testing.T) {
		baseEnv(t)
		// Ensure APP_ENV is truly unset (not present in environment).
		t.Setenv("APP_ENV", "")
		_ = os.Unsetenv("APP_ENV")
		t.Setenv("ALLOW_LAB_TARGETS", "true")
		t.Setenv("LAB_ALLOWED_HOSTS", "127.0.0.1:8090")
		if _, err := Load(); err == nil {
			t.Fatal("Load() must reject unset APP_ENV when ALLOW_LAB_TARGETS=true")
		}
	})

	t.Run("empty APP_ENV rejected when lab enabled", func(t *testing.T) {
		baseEnv(t)
		t.Setenv("APP_ENV", "   ")
		t.Setenv("ALLOW_LAB_TARGETS", "true")
		t.Setenv("LAB_ALLOWED_HOSTS", "127.0.0.1:8090")
		if _, err := Load(); err == nil {
			t.Fatal("Load() must reject blank APP_ENV when ALLOW_LAB_TARGETS=true")
		}
	})

	t.Run("explicit development APP_ENV allowed when lab enabled", func(t *testing.T) {
		baseEnv(t)
		t.Setenv("APP_ENV", "development")
		t.Setenv("ALLOW_LAB_TARGETS", "true")
		t.Setenv("LAB_ALLOWED_HOSTS", "127.0.0.1:8090")
		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load() unexpected error = %v", err)
		}
		if !cfg.App.envExplicit || !cfg.Scanner.AllowLabTargets {
			t.Fatalf("unexpected loaded lab config: %+v", cfg.Scanner)
		}
	})

	t.Run("explicit staging APP_ENV rejected when lab enabled", func(t *testing.T) {
		baseEnv(t)
		t.Setenv("APP_ENV", "staging")
		t.Setenv("ALLOW_LAB_TARGETS", "true")
		t.Setenv("LAB_ALLOWED_HOSTS", "127.0.0.1:8090")
		if _, err := Load(); err == nil {
			t.Fatal("Load() must reject staging APP_ENV when ALLOW_LAB_TARGETS=true")
		}
	})
}

func TestConfigSMTPAllowlistPairs(t *testing.T) {
	t.Run("bare host without port rejected", func(t *testing.T) {
		cfg := validConfig()
		cfg.Notification.SMTPAllowedHosts = []string{"smtp.example.test"}
		if err := cfg.Validate(); err == nil {
			t.Fatal("expected bare SMTP host without port to be rejected")
		}
	})
	t.Run("wildcard host rejected", func(t *testing.T) {
		cfg := validConfig()
		cfg.Notification.SMTPAllowedHosts = []string{"*.example.test:587"}
		if err := cfg.Validate(); err == nil {
			t.Fatal("expected wildcard SMTP host to be rejected")
		}
	})
	t.Run("valid host:port and ipv6 accepted", func(t *testing.T) {
		cfg := validConfig()
		cfg.Notification.SMTPAllowedHosts = []string{"smtp.example.test:587", "[::1]:2525"}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("expected valid host:port allowlist to pass, got %v", err)
		}
	})
}
