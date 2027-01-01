package config

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/joho/godotenv"
)

const minimumJWTSigningKeyLength = 32

// Config contains validated application configuration.
type Config struct {
	App       AppConfig
	Database  DatabaseConfig
	Redis     RedisConfig
	JWT       JWTConfig
	CORS      CORSConfig
	RateLimit RateLimitConfig
	Queue     QueueConfig
	Log       LogConfig
}

type AppConfig struct {
	Name            string
	Environment     string
	Host            string
	Port            int
	ReadTimeout     time.Duration
	WriteTimeout    time.Duration
	IdleTimeout     time.Duration
	ShutdownTimeout time.Duration
	BodyLimit       int
}

func (c AppConfig) Address() string {
	return fmt.Sprintf("%s:%d", c.Host, c.Port)
}

type DatabaseConfig struct {
	Host            string
	Port            int
	Name            string
	User            string
	Password        string
	SSLMode         string
	TimeZone        string
	ConnectTimeout  time.Duration
	MaxOpenConns    int
	MaxIdleConns    int
	ConnMaxLifetime time.Duration
}

func (c DatabaseConfig) DSN() string {
	return fmt.Sprintf(
		"host=%s port=%d user=%s password=%s dbname=%s sslmode=%s TimeZone=%s connect_timeout=%d",
		c.Host,
		c.Port,
		c.User,
		c.Password,
		c.Name,
		c.SSLMode,
		c.TimeZone,
		max(1, int(c.ConnectTimeout.Seconds())),
	)
}

type RedisConfig struct {
	Address      string
	Username     string
	Password     string
	DB           int
	UseTLS       bool
	DialTimeout  time.Duration
	ReadTimeout  time.Duration
	WriteTimeout time.Duration
}

type JWTConfig struct {
	Issuer     string
	Audience   string
	SigningKey string
	AccessTTL  time.Duration
	RefreshTTL time.Duration
}

type CORSConfig struct {
	AllowedOrigins   []string
	AllowCredentials bool
}

type RateLimitConfig struct {
	Requests int
	Window   time.Duration
}

type QueueConfig struct {
	Concurrency int
}

type LogConfig struct {
	Level string
}

// Load reads environment variables and validates the resulting configuration.
func Load() (Config, error) {
	if err := godotenv.Load(); err != nil && !errors.Is(err, os.ErrNotExist) {
		return Config{}, fmt.Errorf("load .env: %w", err)
	}

	cfg := Config{
		App: AppConfig{
			Name:            envString("APP_NAME", "fiber-starter-kit"),
			Environment:     envString("APP_ENV", "development"),
			Host:            envString("APP_HOST", "0.0.0.0"),
			Port:            envInt("APP_PORT", 8080),
			ReadTimeout:     envDuration("APP_READ_TIMEOUT", 10*time.Second),
			WriteTimeout:    envDuration("APP_WRITE_TIMEOUT", 10*time.Second),
			IdleTimeout:     envDuration("APP_IDLE_TIMEOUT", 30*time.Second),
			ShutdownTimeout: envDuration("APP_SHUTDOWN_TIMEOUT", 10*time.Second),
			BodyLimit:       envInt("APP_BODY_LIMIT", 4*1024*1024),
		},
		Database: DatabaseConfig{
			Host:            envString("DB_HOST", "localhost"),
			Port:            envInt("DB_PORT", 5432),
			Name:            envString("DB_NAME", "fiber_starter_kit"),
			User:            envString("DB_USER", "postgres"),
			Password:        os.Getenv("DB_PASSWORD"),
			SSLMode:         envString("DB_SSL_MODE", "disable"),
			TimeZone:        envString("DB_TIME_ZONE", "UTC"),
			ConnectTimeout:  envDuration("DB_CONNECT_TIMEOUT", 5*time.Second),
			MaxOpenConns:    envInt("DB_MAX_OPEN_CONNS", 25),
			MaxIdleConns:    envInt("DB_MAX_IDLE_CONNS", 5),
			ConnMaxLifetime: envDuration("DB_CONN_MAX_LIFETIME", 30*time.Minute),
		},
		Redis: RedisConfig{
			Address:      envString("REDIS_ADDR", "localhost:6379"),
			Username:     os.Getenv("REDIS_USERNAME"),
			Password:     os.Getenv("REDIS_PASSWORD"),
			DB:           envInt("REDIS_DB", 0),
			UseTLS:       envBool("REDIS_USE_TLS", false),
			DialTimeout:  envDuration("REDIS_DIAL_TIMEOUT", 5*time.Second),
			ReadTimeout:  envDuration("REDIS_READ_TIMEOUT", 3*time.Second),
			WriteTimeout: envDuration("REDIS_WRITE_TIMEOUT", 3*time.Second),
		},
		JWT: JWTConfig{
			Issuer:     envString("JWT_ISSUER", "fiber-starter-kit"),
			Audience:   envString("JWT_AUDIENCE", "fiber-starter-kit-api"),
			SigningKey: os.Getenv("JWT_SIGNING_KEY"),
			AccessTTL:  envDuration("JWT_ACCESS_TTL", 15*time.Minute),
			RefreshTTL: envDuration("JWT_REFRESH_TTL", 7*24*time.Hour),
		},
		CORS: CORSConfig{
			AllowedOrigins:   envList("CORS_ALLOWED_ORIGINS", []string{"http://localhost:3000"}),
			AllowCredentials: envBool("CORS_ALLOW_CREDENTIALS", true),
		},
		RateLimit: RateLimitConfig{
			Requests: envInt("RATE_LIMIT_REQUESTS", 120),
			Window:   envDuration("RATE_LIMIT_WINDOW", time.Minute),
		},
		Queue: QueueConfig{Concurrency: envInt("QUEUE_CONCURRENCY", 5)},
		Log:   LogConfig{Level: envString("LOG_LEVEL", "info")},
	}

	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}

	return cfg, nil
}

// Validate checks security-sensitive and operational configuration constraints.
func (c Config) Validate() error {
	problems := append([]string{}, c.validateApplication()...)
	problems = append(problems, c.validateInfrastructure()...)
	problems = append(problems, c.validateSecurity()...)
	if len(problems) > 0 {
		return fmt.Errorf("konfigurasi tidak valid: %s", strings.Join(problems, "; "))
	}
	return nil
}

func (c Config) validateApplication() []string {
	var problems []string
	if c.App.Port < 1 || c.App.Port > 65535 {
		problems = append(problems, "APP_PORT harus berada pada rentang 1-65535")
	}
	if c.App.BodyLimit < 1 {
		problems = append(problems, "APP_BODY_LIMIT harus lebih besar dari 0")
	}
	return problems
}

func (c Config) validateInfrastructure() []string {
	var problems []string
	if c.Database.Host == "" || c.Database.Name == "" || c.Database.User == "" {
		problems = append(problems, "konfigurasi database wajib diisi")
	}
	if c.Redis.Address == "" {
		problems = append(problems, "REDIS_ADDR wajib diisi")
	}
	if c.Queue.Concurrency < 1 {
		problems = append(problems, "QUEUE_CONCURRENCY harus lebih besar dari 0")
	}
	if c.RateLimit.Requests < 1 || c.RateLimit.Window <= 0 {
		problems = append(problems, "rate limit requests dan window harus lebih besar dari 0")
	}
	return problems
}

func (c Config) validateSecurity() []string {
	var problems []string
	if len(c.JWT.SigningKey) < minimumJWTSigningKeyLength {
		problems = append(problems, fmt.Sprintf("JWT_SIGNING_KEY minimal %d karakter", minimumJWTSigningKeyLength))
	}
	if c.JWT.AccessTTL <= 0 || c.JWT.RefreshTTL <= 0 || c.JWT.AccessTTL >= c.JWT.RefreshTTL {
		problems = append(problems, "JWT TTL tidak valid: access TTL harus positif dan lebih pendek dari refresh TTL")
	}
	if len(c.CORS.AllowedOrigins) == 0 {
		problems = append(problems, "CORS_ALLOWED_ORIGINS minimal berisi satu origin")
	}
	if c.CORS.AllowCredentials && contains(c.CORS.AllowedOrigins, "*") {
		problems = append(problems, "CORS origin wildcard tidak boleh digunakan bersama credentials")
	}
	return problems
}

func contains(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func envString(key, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(key)); value != "" {
		return value
	}
	return fallback
}

func envInt(key string, fallback int) int {
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" {
		return fallback
	}
	parsed, err := strconv.Atoi(value)
	if err != nil {
		return fallback
	}
	return parsed
}

func envBool(key string, fallback bool) bool {
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" {
		return fallback
	}
	parsed, err := strconv.ParseBool(value)
	if err != nil {
		return fallback
	}
	return parsed
}

func envDuration(key string, fallback time.Duration) time.Duration {
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" {
		return fallback
	}
	parsed, err := time.ParseDuration(value)
	if err != nil {
		return fallback
	}
	return parsed
}

func envList(key string, fallback []string) []string {
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" {
		return fallback
	}

	items := strings.Split(value, ",")
	result := make([]string, 0, len(items))
	for _, item := range items {
		if trimmed := strings.TrimSpace(item); trimmed != "" {
			result = append(result, trimmed)
		}
	}
	return result
}
