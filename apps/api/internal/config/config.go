package config

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	platformai "github.com/bmafazi/kedavra/apps/api/internal/platform/ai"
	platformcrypto "github.com/bmafazi/kedavra/apps/api/internal/platform/crypto"
	"github.com/bmafazi/kedavra/apps/api/internal/platform/safefetch"
	"github.com/joho/godotenv"
)

const minimumJWTSigningKeyLength = 32

// Config contains validated application configuration.
type Config struct {
	App          AppConfig
	Database     DatabaseConfig
	Redis        RedisConfig
	JWT          JWTConfig
	CORS         CORSConfig
	RateLimit    RateLimitConfig
	Queue        QueueConfig
	Log          LogConfig
	Scanner      ScannerConfig
	AI           AIConfig
	Crypto       CryptoConfig
	Nuclei       NucleiConfig
	Storage      StorageConfig
	OSV          OSVConfig
	WhiteBox     WhiteBoxConfig
	Scheduler    SchedulerConfig
	Notification NotificationConfig
}

type NotificationConfig struct {
	SMTPAllowedHosts []string
	SMTPTimeout      time.Duration
}

type SchedulerConfig struct {
	Enabled        bool
	enabledInvalid bool
	Interval       time.Duration
}

type WhiteBoxConfig struct {
	AllowedGitHosts []string
}

type OSVConfig struct {
	Enabled        bool
	enabledInvalid bool
	Endpoint       string
	Timeout        time.Duration
}

type StorageConfig struct {
	EvidenceDir      string
	EvidenceMaxBytes int64
	ReportDir        string
	ReportMaxBytes   int64
}

type AppConfig struct {
	Name            string
	Environment     string
	envExplicit     bool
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

type ScannerConfig struct {
	AllowLabTargets bool
	allowLabInvalid bool
	LabAllowedHosts []string
	Timeout         time.Duration
	MaxBodyBytes    int64
	MaxRedirects    int
}

type AIConfig struct {
	Enabled        bool
	enabledInvalid bool
	BaseURL        string
	Model          string
	Timeout        time.Duration
	Concurrency    int
}

type CryptoConfig struct {
	MasterKey string
}

type NucleiConfig struct {
	Enabled        bool
	enabledInvalid bool
	BinaryPath     string
	TemplateDir    string
	RateLimit      int
	Timeout        time.Duration
	EgressPolicy   string
}

// Load reads environment variables and validates the resulting configuration.
func Load() (Config, error) {
	if err := godotenv.Load(); err != nil && !errors.Is(err, os.ErrNotExist) {
		return Config{}, fmt.Errorf("load .env: %w", err)
	}

	cfg := Config{
		App: AppConfig{
			Name:            envString("APP_NAME", "kedavra"),
			Environment:     envString("APP_ENV", "development"),
			envExplicit:     strings.TrimSpace(os.Getenv("APP_ENV")) != "",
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
			Name:            envString("DB_NAME", "kedavra"),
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
			Issuer:     envString("JWT_ISSUER", "kedavra"),
			Audience:   envString("JWT_AUDIENCE", "kedavra-api"),
			SigningKey: os.Getenv("JWT_SIGNING_KEY"),
			AccessTTL:  envDuration("JWT_ACCESS_TTL", 15*time.Minute),
			RefreshTTL: envDuration("JWT_REFRESH_TTL", 7*24*time.Hour),
		},
		CORS: CORSConfig{
			AllowedOrigins:   envList("CORS_ALLOWED_ORIGINS", []string{"http://localhost:5173"}),
			AllowCredentials: envBool("CORS_ALLOW_CREDENTIALS", true),
		},
		RateLimit: RateLimitConfig{
			Requests: envInt("RATE_LIMIT_REQUESTS", 120),
			Window:   envDuration("RATE_LIMIT_WINDOW", time.Minute),
		},
		Queue: QueueConfig{Concurrency: envInt("QUEUE_CONCURRENCY", 5)},
		Log:   LogConfig{Level: envString("LOG_LEVEL", "info")},
		Scanner: func() ScannerConfig {
			allowLab, allowInvalid := envBoolStrict("ALLOW_LAB_TARGETS")
			return ScannerConfig{
				AllowLabTargets: allowLab,
				allowLabInvalid: allowInvalid,
				LabAllowedHosts: envList("LAB_ALLOWED_HOSTS", nil),
				Timeout:         envDuration("SCANNER_TIMEOUT", safefetch.DefaultTimeout),
				MaxBodyBytes:    envInt64("SCANNER_MAX_BODY_BYTES", safefetch.DefaultMaxBodyBytes),
				MaxRedirects:    envInt("SCANNER_MAX_REDIRECTS", safefetch.DefaultMaxRedirects),
			}
		}(),
		OSV: func() OSVConfig {
			en, inv := envBoolStrict("OSV_ENABLED")
			return OSVConfig{
				Enabled:        en,
				enabledInvalid: inv,
				Endpoint:       envString("OSV_API_URL", "https://api.osv.dev/v1/querybatch"),
				Timeout:        envDuration("OSV_TIMEOUT", 15*time.Second),
			}
		}(),
		WhiteBox: WhiteBoxConfig{
			AllowedGitHosts: envList("ALLOWED_GIT_HOSTS", nil),
		},
		Notification: NotificationConfig{
			SMTPAllowedHosts: envList("SMTP_ALLOWED_HOSTS", nil),
			SMTPTimeout:      envDuration("SMTP_TIMEOUT", 10*time.Second),
		},
		Scheduler: func() SchedulerConfig {
			raw := strings.TrimSpace(os.Getenv("SCHEDULER_ENABLED"))
			if raw == "" {
				return SchedulerConfig{
					Enabled:  true,
					Interval: envDuration("SCHEDULER_INTERVAL", time.Minute),
				}
			}
			en, inv := envBoolStrict("SCHEDULER_ENABLED")
			return SchedulerConfig{
				Enabled:        en,
				enabledInvalid: inv,
				Interval:       envDuration("SCHEDULER_INTERVAL", time.Minute),
			}
		}(),
		Storage: StorageConfig{
			EvidenceDir:      envString("EVIDENCE_STORAGE_DIR", "./storage/finding-evidences"),
			EvidenceMaxBytes: int64(envInt("EVIDENCE_MAX_BYTES", 2*1024*1024)),
			ReportDir:        envString("REPORT_STORAGE_DIR", "./storage/reports"),
			ReportMaxBytes:   int64(envInt("REPORT_MAX_BYTES", 5*1024*1024)),
		},
		Crypto: CryptoConfig{
			MasterKey: os.Getenv("KEDAVRA_MASTER_KEY"),
		},
		Nuclei: func() NucleiConfig {
			en, inv := envBoolStrict("NUCLEI_ENABLED")
			return NucleiConfig{
				Enabled:        en,
				enabledInvalid: inv,
				BinaryPath:     envString("NUCLEI_BINARY_PATH", "/usr/local/bin/nuclei"),
				TemplateDir:    envString("NUCLEI_TEMPLATE_DIR", "/opt/kedavra/nuclei-templates"),
				RateLimit:      envInt("NUCLEI_RATE_LIMIT", 5),
				Timeout:        envDuration("NUCLEI_TIMEOUT", 90*time.Second),
				EgressPolicy:   envString("NUCLEI_SANDBOX_EGRESS_POLICY", ""),
			}
		}(),
		AI: func() AIConfig {
			aiEnabled, aiInvalid := envBoolStrict("AI_ENABLED")
			return AIConfig{
				Enabled:        aiEnabled,
				enabledInvalid: aiInvalid,
				BaseURL:        envString("OLLAMA_BASE_URL", platformai.DefaultOllamaBaseURL),
				Model:          envString("OLLAMA_MODEL", platformai.DefaultOllamaModel),
				Timeout:        envDuration("AI_TIMEOUT", platformai.DefaultTimeout),
				Concurrency:    envInt("AI_CONCURRENCY", platformai.DefaultConcurrency),
			}
		}(),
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
	if strings.TrimSpace(c.Storage.EvidenceDir) == "" {
		problems = append(problems, "EVIDENCE_STORAGE_DIR wajib diisi")
	}
	if c.Storage.EvidenceMaxBytes < 1 || c.Storage.EvidenceMaxBytes > int64(c.App.BodyLimit) {
		problems = append(problems, "EVIDENCE_MAX_BYTES harus di antara 1 dan APP_BODY_LIMIT")
	}
	if strings.TrimSpace(c.Storage.ReportDir) == "" {
		problems = append(problems, "REPORT_STORAGE_DIR wajib diisi")
	}
	if c.Storage.ReportMaxBytes < 1 || c.Storage.ReportMaxBytes > 50*1024*1024 {
		problems = append(problems, "REPORT_MAX_BYTES harus berada pada rentang 1-52428800")
	}
	if c.OSV.enabledInvalid {
		problems = append(problems, "OSV_ENABLED harus berupa boolean valid (true/false)")
	}
	if c.OSV.Timeout < time.Second || c.OSV.Timeout > 60*time.Second {
		problems = append(problems, "OSV_TIMEOUT harus berada pada rentang 1s-60s")
	}
	if c.Scheduler.enabledInvalid {
		problems = append(problems, "SCHEDULER_ENABLED harus berupa boolean valid (true/false)")
	}
	if c.Scheduler.Interval != 0 && (c.Scheduler.Interval < 10*time.Second || c.Scheduler.Interval > time.Hour) {
		problems = append(problems, "SCHEDULER_INTERVAL harus berada pada rentang 10s-1h")
	}
	if c.Notification.SMTPTimeout != 0 && (c.Notification.SMTPTimeout < time.Second || c.Notification.SMTPTimeout > 60*time.Second) {
		problems = append(problems, "SMTP_TIMEOUT harus berada pada rentang 1s-60s")
	}
	for _, entry := range c.Notification.SMTPAllowedHosts {
		host, portStr, splitErr := net.SplitHostPort(strings.TrimSpace(entry))
		host = strings.TrimSpace(host)
		port, portErr := strconv.Atoi(portStr)
		if splitErr != nil || host == "" || strings.Contains(host, "*") || portErr != nil || port < 1 || port > 65535 {
			problems = append(problems, "SMTP_ALLOWED_HOSTS harus berupa daftar pasangan host:port yang valid")
			break
		}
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
	if strings.TrimSpace(c.Crypto.MasterKey) != "" {
		if _, err := platformcrypto.ParseKey(c.Crypto.MasterKey); err != nil {
			problems = append(problems, "KEDAVRA_MASTER_KEY harus tepat 32 byte (raw 32 char, 64 hex, atau base64 32 byte)")
		}
	} else if strings.EqualFold(c.App.Environment, "production") || strings.EqualFold(c.App.Environment, "staging") {
		problems = append(problems, "KEDAVRA_MASTER_KEY wajib diisi pada environment staging/production")
	}
	if c.Nuclei.enabledInvalid {
		problems = append(problems, "NUCLEI_ENABLED harus berupa boolean valid (true/false)")
	}
	if c.Nuclei.RateLimit < 1 || c.Nuclei.RateLimit > 20 {
		problems = append(problems, "NUCLEI_RATE_LIMIT harus berada pada rentang 1-20")
	}
	if c.Nuclei.Timeout < 10*time.Second || c.Nuclei.Timeout > 300*time.Second {
		problems = append(problems, "NUCLEI_TIMEOUT harus berada pada rentang 10s-300s")
	}
	if c.Nuclei.Enabled {
		problems = append(problems, "NUCLEI_ENABLED=true belum diizinkan karena isolasi jaringan egress fail-closed belum ditegakkan oleh runtime")
	}
	if c.AI.enabledInvalid {
		problems = append(problems, "AI_ENABLED harus berupa boolean valid (true/false)")
	}
	if c.AI.Timeout < 5*time.Second || c.AI.Timeout > 180*time.Second {
		problems = append(problems, "AI_TIMEOUT harus berada pada rentang 5s-180s")
	}
	if c.AI.Concurrency < 1 || c.AI.Concurrency > 2 {
		problems = append(problems, "AI_CONCURRENCY harus berada pada rentang 1-2")
	}
	if c.AI.Enabled {
		if _, err := platformai.ValidateBaseURL(c.AI.BaseURL); err != nil {
			problems = append(problems, err.Error())
		}
		if strings.TrimSpace(c.AI.Model) == "" {
			problems = append(problems, "OLLAMA_MODEL wajib diisi jika AI_ENABLED=true")
		}
	}
	if c.Scanner.allowLabInvalid {
		problems = append(problems, "ALLOW_LAB_TARGETS harus berupa boolean valid (true/false)")
	}
	if c.Scanner.Timeout <= 0 {
		problems = append(problems, "SCANNER_TIMEOUT harus lebih besar dari 0")
	}
	if c.Scanner.MaxBodyBytes < 1 || c.Scanner.MaxBodyBytes > 20*1024*1024 {
		problems = append(problems, "SCANNER_MAX_BODY_BYTES harus berada pada rentang 1-20971520")
	}
	if c.Scanner.MaxRedirects < 0 || c.Scanner.MaxRedirects > safefetch.DefaultMaxRedirects {
		problems = append(problems, "SCANNER_MAX_REDIRECTS harus berada pada rentang 0-5")
	}
	if c.Scanner.AllowLabTargets {
		if !c.App.envExplicit {
			problems = append(problems, "APP_ENV wajib disetel eksplisit (lab, development, atau test) jika ALLOW_LAB_TARGETS=true")
		} else if !safefetch.IsLabEnvironment(c.App.Environment) {
			problems = append(problems, "ALLOW_LAB_TARGETS hanya boleh aktif pada environment lab, development, atau test")
		}
		hosts, hostPorts, err := safefetch.ValidateLabHosts(c.Scanner.LabAllowedHosts)
		if err != nil {
			problems = append(problems, err.Error())
		} else if len(hosts) == 0 && len(hostPorts) == 0 {
			problems = append(problems, "LAB_ALLOWED_HOSTS wajib diisi jika ALLOW_LAB_TARGETS=true")
		}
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

func envBoolStrict(key string) (val bool, invalid bool) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return false, false
	}
	parsed, err := strconv.ParseBool(raw)
	if err != nil {
		return false, true
	}
	return parsed, false
}

func envInt64(key string, fallback int64) int64 {
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" {
		return fallback
	}
	parsed, err := strconv.ParseInt(value, 10, 64)
	if err != nil {
		return fallback
	}
	return parsed
}
