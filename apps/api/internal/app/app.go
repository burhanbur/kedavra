package app

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/bmafazi/kedavra/apps/api/internal/config"
	httptransport "github.com/bmafazi/kedavra/apps/api/internal/http"
	httpmiddleware "github.com/bmafazi/kedavra/apps/api/internal/http/middleware"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/ai"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/assessment"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/asset"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/auditlog"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/auth"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/configaudit"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/dependency"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/findingcollab"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/greybox"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/notification"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/rbac"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/report"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/scan"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/schedule"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/user"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/verification"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/whitebox"
	platformai "github.com/bmafazi/kedavra/apps/api/internal/platform/ai"
	platformcrypto "github.com/bmafazi/kedavra/apps/api/internal/platform/crypto"
	platformdatabase "github.com/bmafazi/kedavra/apps/api/internal/platform/database"
	platformqueue "github.com/bmafazi/kedavra/apps/api/internal/platform/queue"
	platformredis "github.com/bmafazi/kedavra/apps/api/internal/platform/redis"
	"github.com/bmafazi/kedavra/apps/api/internal/platform/safefetch"
	"github.com/bmafazi/kedavra/apps/api/internal/platform/storage"
	platformtoken "github.com/bmafazi/kedavra/apps/api/internal/platform/token"
	sharedvalidation "github.com/bmafazi/kedavra/apps/api/internal/shared/validation"
	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	redisclient "github.com/redis/go-redis/v9"
	"gorm.io/gorm"
)

type Application struct {
	HTTP   *fiber.App
	config config.Config
	logger *slog.Logger
	db     *gorm.DB
	redis  *redisclient.Client
	queue  *platformqueue.Client
}

func New(ctx context.Context, cfg config.Config, logger *slog.Logger) (*Application, error) {
	db, err := platformdatabase.Open(ctx, cfg.Database)
	if err != nil {
		return nil, err
	}

	redisClient, err := platformredis.Open(ctx, cfg.Redis)
	if err != nil {
		_ = platformdatabase.Close(db)
		return nil, err
	}

	fiberApp := fiber.New(fiber.Config{
		AppName:      cfg.App.Name,
		BodyLimit:    cfg.App.BodyLimit,
		ReadTimeout:  cfg.App.ReadTimeout,
		WriteTimeout: cfg.App.WriteTimeout,
		IdleTimeout:  cfg.App.IdleTimeout,
		ErrorHandler: httptransport.ErrorHandler(logger),
	})

	fiberApp.Use(httpmiddleware.Recovery(logger))
	fiberApp.Use(httpmiddleware.AccessLog(logger))

	validator := sharedvalidation.New()
	userRepository := user.NewRepository(db)
	rbacRepository := rbac.NewRepository(db)
	tokenManager := platformtoken.NewManager(cfg.JWT)
	sessionRegistry := auth.NewSessionRegistry(redisClient)
	authService := auth.NewService(userRepository, tokenManager, sessionRegistry)
	authHandler := auth.NewHandler(authService, validator)
	userHandler := user.NewHandler(user.NewService(userRepository, sessionRegistry, rbacRepository), validator)
	rbacHandler := rbac.NewHandler(rbac.NewService(rbacRepository), validator)
	auditLogService := auditlog.NewService(auditlog.NewRepository(db))
	auditLogHandler := auditlog.NewHandler(auditLogService)
	assetHandler := asset.NewHandler(asset.NewService(asset.NewRepository(db), auditLogService), validator)
	safeClient, err := safefetch.NewClient(safefetch.Config{
		Timeout:         cfg.Scanner.Timeout,
		MaxBodyBytes:    cfg.Scanner.MaxBodyBytes,
		MaxRedirects:    cfg.Scanner.MaxRedirects,
		AllowLabTargets: cfg.Scanner.AllowLabTargets,
		LabAllowedHosts: cfg.Scanner.LabAllowedHosts,
		Environment:     cfg.App.Environment,
	})
	if err != nil {
		_ = redisClient.Close()
		_ = platformdatabase.Close(db)
		return nil, err
	}
	var masterCipher *platformcrypto.Cipher
	if cfg.Crypto.MasterKey != "" {
		masterCipher, err = platformcrypto.NewCipher(cfg.Crypto.MasterKey)
		if err != nil {
			_ = redisClient.Close()
			_ = platformdatabase.Close(db)
			return nil, err
		}
	}
	greyboxService := greybox.NewService(greybox.NewRepository(db), auditLogService, masterCipher)
	greyboxHandler := greybox.NewHandler(greyboxService, validator)
	evidenceStore, err := storage.NewLocal(cfg.Storage.EvidenceDir, cfg.Storage.EvidenceMaxBytes, findingcollab.AllowedEvidenceMIMEs)
	if err != nil {
		_ = redisClient.Close()
		_ = platformdatabase.Close(db)
		return nil, err
	}
	findingCollabHandler := findingcollab.NewHandler(
		findingcollab.NewService(findingcollab.NewRepository(db), auditLogService, evidenceStore, logger),
		validator,
	)
	queueClient := platformqueue.NewClient(cfg.Redis)
	scanHandler := scan.NewHandler(
		scan.NewService(scan.NewRepository(db), auditLogService, queueClient, safeClient, nil, scan.PolicyFromConfig(cfg), logger).
			WithGreyBoxResolver(greyboxService).
			WithAlertPermissionCheck(func(checkCtx context.Context, userID uuid.UUID) (bool, error) {
				return rbacRepository.HasPermission(checkCtx, userID.String(), "notifications.read")
			}),
		validator,
	)
	aiClient, err := platformai.NewOllamaClient(platformai.Config{
		Enabled:     cfg.AI.Enabled,
		BaseURL:     cfg.AI.BaseURL,
		Model:       cfg.AI.Model,
		Timeout:     cfg.AI.Timeout,
		Concurrency: cfg.AI.Concurrency,
	})
	if err != nil {
		_ = queueClient.Close()
		_ = redisClient.Close()
		_ = platformdatabase.Close(db)
		return nil, err
	}
	assessmentService := assessment.NewService(assessment.NewRepository(db), auditLogService)
	assessmentHandler := assessment.NewHandler(assessmentService, validator)
	reportStore, err := storage.NewReportLocal(cfg.Storage.ReportDir, cfg.Storage.ReportMaxBytes)
	if err != nil {
		_ = queueClient.Close()
		_ = redisClient.Close()
		_ = platformdatabase.Close(db)
		return nil, err
	}
	reportHandler := report.NewHandler(
		report.NewService(report.NewRepository(db), auditLogService, assessmentService, reportStore, logger),
		validator,
	)
	osvClient := dependency.NewHTTPOSVClient(cfg.OSV.Enabled, cfg.OSV.Endpoint, cfg.OSV.Timeout)
	dependencyHandler := dependency.NewHandler(
		dependency.NewService(dependency.NewRepository(db), auditLogService, osvClient),
	)
	configAuditHandler := configaudit.NewHandler(
		configaudit.NewService(configaudit.NewRepository(db), auditLogService),
		validator,
	)
	whiteboxHandler := whitebox.NewHandler(
		whitebox.NewService(db, auditLogService, masterCipher, cfg.WhiteBox.AllowedGitHosts),
		validator,
	)
	scheduleHandler := schedule.NewHandler(
		schedule.NewService(db, auditLogService, queueClient, scan.PolicyFromConfig(cfg), logger).WithInspector(queueClient),
		validator,
	)
	notifSafeClient, notifClientErr := safefetch.NewClient(safefetch.Config{
		Timeout:         cfg.Scanner.Timeout,
		MaxBodyBytes:    1024 * 1024,
		MaxRedirects:    0, // fail-closed against redirect SSRF for webhooks
		AllowLabTargets: cfg.Scanner.AllowLabTargets,
		LabAllowedHosts: cfg.Scanner.LabAllowedHosts,
		Environment:     cfg.App.Environment,
	})
	if notifClientErr != nil {
		return nil, fmt.Errorf("create notification safefetch client: %w", notifClientErr)
	}
	notificationHandler := notification.NewHandler(
		notification.NewService(db, auditLogService, masterCipher, queueClient, notification.NewSafeSender(notifSafeClient).WithSMTPPolicy(cfg.Notification.SMTPAllowedHosts, cfg.Notification.SMTPTimeout), logger).WithAllowedSMTPHosts(cfg.Notification.SMTPAllowedHosts),
		validator,
	)
	aiHandler := ai.NewHandler(
		ai.NewService(ai.NewRepository(db), auditLogService, queueClient, aiClient, cfg.AI.Timeout, logger),
		validator,
	)
	verificationHandler := verification.NewHandler(
		verification.NewService(verification.NewRepository(db), auditLogService, verification.NewVerifier(safeClient, nil)),
		validator,
	)
	rateLimit := httpmiddleware.RateLimit(httpmiddleware.NewRedisRateLimitStore(redisClient), cfg.RateLimit)
	authenticate := httpmiddleware.Authenticate(tokenManager, sessionRegistry, userRepository)
	requirePermission := func(permissionCode string) fiber.Handler {
		return httpmiddleware.RequirePermission(rbacRepository, permissionCode)
	}

	health := httptransport.NewHealthHandler(map[string]httptransport.HealthChecker{
		"database": databaseChecker{db: db},
		"redis":    redisChecker{client: redisClient},
	}, 2*time.Second)
	httptransport.Register(fiberApp, cfg, httptransport.Routes{
		Health:            health,
		Auth:              authHandler,
		User:              userHandler,
		RBAC:              rbacHandler,
		AuditLog:          auditLogHandler,
		Asset:             assetHandler,
		Verification:      verificationHandler,
		Scan:              scanHandler,
		AI:                aiHandler,
		Assessment:        assessmentHandler,
		FindingCollab:     findingCollabHandler,
		GreyBox:           greyboxHandler,
		Report:            reportHandler,
		Dependency:        dependencyHandler,
		ConfigAudit:       configAuditHandler,
		WhiteBox:          whiteboxHandler,
		Schedule:          scheduleHandler,
		Notification:      notificationHandler,
		RateLimit:         rateLimit,
		Authenticate:      authenticate,
		RequirePermission: requirePermission,
	})

	return &Application{
		HTTP:   fiberApp,
		config: cfg,
		logger: logger,
		db:     db,
		redis:  redisClient,
		queue:  queueClient,
	}, nil
}

func (a *Application) Run() error {
	a.logger.Info("starting HTTP server",
		"address", a.config.App.Address(),
		"environment", a.config.App.Environment,
	)
	if err := a.HTTP.Listen(a.config.App.Address()); err != nil {
		return fmt.Errorf("listen HTTP server: %w", err)
	}
	return nil
}

func (a *Application) Shutdown(ctx context.Context) error {
	var shutdownErr error
	if err := a.HTTP.ShutdownWithContext(ctx); err != nil {
		shutdownErr = fmt.Errorf("shutdown HTTP server: %w", err)
	}
	if a.queue != nil {
		_ = a.queue.Close()
	}
	if err := a.redis.Close(); err != nil {
		a.logger.Error("failed to close Redis", "error", err)
		if shutdownErr == nil {
			shutdownErr = fmt.Errorf("close Redis: %w", err)
		}
	}
	if err := platformdatabase.Close(a.db); err != nil {
		a.logger.Error("failed to close database", "error", err)
		if shutdownErr == nil {
			shutdownErr = err
		}
	}
	return shutdownErr
}
