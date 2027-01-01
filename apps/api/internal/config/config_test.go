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
		CORS:      CORSConfig{AllowedOrigins: []string{"http://localhost:3000"}, AllowCredentials: true},
		RateLimit: RateLimitConfig{Requests: 120, Window: time.Minute},
		Queue:     QueueConfig{Concurrency: 5},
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
