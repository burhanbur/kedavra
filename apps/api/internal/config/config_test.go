package config

import (
	"strings"
	"testing"
	"time"
)

func validConfig() Config {
	return Config{
		App:      AppConfig{Port: 8080, BodyLimit: 1024},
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
			c.Scanner.AllowLabTargets = true
			c.Scanner.LabAllowedHosts = []string{"127.0.0.1:8090"}
		}, wantErr: false},
		{name: "lab allowed in test with host", mutate: func(c *Config) {
			c.App.Environment = "test"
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
			c.Scanner.AllowLabTargets = true
			c.Scanner.LabAllowedHosts = nil
		}, wantErr: true},
		{name: "lab rejects wildcard", mutate: func(c *Config) {
			c.App.Environment = "development"
			c.Scanner.AllowLabTargets = true
			c.Scanner.LabAllowedHosts = []string{"*.local"}
		}, wantErr: true},
		{name: "invalid allow lab flag", mutate: func(c *Config) { c.Scanner.allowLabInvalid = true }, wantErr: true},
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
