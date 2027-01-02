package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/bmafazi/kedavra/apps/api/internal/config"
	"github.com/bmafazi/kedavra/apps/api/internal/jobs"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/ai"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/auditlog"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/greybox"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/notification"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/scan"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/schedule"
	platformai "github.com/bmafazi/kedavra/apps/api/internal/platform/ai"
	platformcrypto "github.com/bmafazi/kedavra/apps/api/internal/platform/crypto"
	platformdatabase "github.com/bmafazi/kedavra/apps/api/internal/platform/database"
	platformlogger "github.com/bmafazi/kedavra/apps/api/internal/platform/logger"
	"github.com/bmafazi/kedavra/apps/api/internal/platform/queue"
	"github.com/bmafazi/kedavra/apps/api/internal/platform/safefetch"
	"github.com/hibiken/asynq"
)

func main() {
	logger := platformlogger.New(os.Stdout, os.Getenv("LOG_LEVEL"))
	if err := run(logger); err != nil {
		logger.Error("worker stopped", "error", err)
		os.Exit(1)
	}
}

func run(logger *slog.Logger) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	logger = platformlogger.New(os.Stdout, cfg.Log.Level)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	db, err := platformdatabase.Open(ctx, cfg.Database)
	if err != nil {
		return err
	}
	defer func() { _ = platformdatabase.Close(db) }()

	safeClient, err := safefetch.NewClient(safefetch.Config{
		Timeout:         cfg.Scanner.Timeout,
		MaxBodyBytes:    cfg.Scanner.MaxBodyBytes,
		MaxRedirects:    cfg.Scanner.MaxRedirects,
		AllowLabTargets: cfg.Scanner.AllowLabTargets,
		LabAllowedHosts: cfg.Scanner.LabAllowedHosts,
		Environment:     cfg.App.Environment,
	})
	if err != nil {
		return err
	}

	var masterCipher *platformcrypto.Cipher
	if cfg.Crypto.MasterKey != "" {
		masterCipher, err = platformcrypto.NewCipher(cfg.Crypto.MasterKey)
		if err != nil {
			return err
		}
	}
	auditService := auditlog.NewService(auditlog.NewRepository(db))
	greyboxService := greybox.NewService(greybox.NewRepository(db), auditService, masterCipher)
	scanService := scan.NewService(
		scan.NewRepository(db),
		auditService,
		nil,
		safeClient,
		append(scan.DefaultSafeChecks(), scan.NucleiCheck{
			Config: scan.NucleiConfig{
				Enabled:        cfg.Nuclei.Enabled,
				BinaryPath:     cfg.Nuclei.BinaryPath,
				TemplateDir:    cfg.Nuclei.TemplateDir,
				RateLimit:      cfg.Nuclei.RateLimit,
				Timeout:        cfg.Nuclei.Timeout,
				RequireNonRoot: true,
				EgressPolicy:   cfg.Nuclei.EgressPolicy,
			},
			Policy: scan.PolicyFromConfig(cfg),
		}),
		scan.PolicyFromConfig(cfg),
		logger,
	).WithGreyBoxResolver(greyboxService)

	aiClient, err := platformai.NewOllamaClient(platformai.Config{
		Enabled:     cfg.AI.Enabled,
		BaseURL:     cfg.AI.BaseURL,
		Model:       cfg.AI.Model,
		Timeout:     cfg.AI.Timeout,
		Concurrency: cfg.AI.Concurrency,
	})
	if err != nil {
		return err
	}
	aiService := ai.NewService(
		ai.NewRepository(db),
		auditlog.NewService(auditlog.NewRepository(db)),
		nil,
		aiClient,
		cfg.AI.Timeout,
		logger,
	)

	mux := asynq.NewServeMux()
	mux.HandleFunc(jobs.ExampleType, jobs.ExampleHandler(logger))
	notifSafeClient, err := safefetch.NewClient(safefetch.Config{
		Timeout:         cfg.Scanner.Timeout,
		MaxBodyBytes:    1024 * 1024,
		MaxRedirects:    0,
		AllowLabTargets: cfg.Scanner.AllowLabTargets,
		LabAllowedHosts: cfg.Scanner.LabAllowedHosts,
		Environment:     cfg.App.Environment,
	})
	if err != nil {
		return err
	}
	qClient := queue.NewClient(cfg.Redis)
	defer func() { _ = qClient.Close() }()
	notifService := notification.NewService(
		db, auditService, masterCipher, qClient,
		notification.NewSafeSender(notifSafeClient).WithSMTPPolicy(cfg.Notification.SMTPAllowedHosts, cfg.Notification.SMTPTimeout),
		logger,
	).WithAllowedSMTPHosts(cfg.Notification.SMTPAllowedHosts)
	scanService.WithOnCompleted(notifService.EnqueueForScanRun)
	mux.HandleFunc(scan.TaskScanRun, scanService.WorkerHandler())
	mux.HandleFunc(notification.TaskNotificationDeliver, notifService.WorkerHandler())

	worker := queue.NewWorker(cfg, logger)
	if err := worker.Start(mux); err != nil {
		return err
	}

	aiMux := asynq.NewServeMux()
	aiMux.HandleFunc(ai.TaskAIAnalyze, aiService.WorkerHandler())
	aiWorker := queue.NewAIWorker(cfg, logger)
	if err := aiWorker.Start(aiMux); err != nil {
		worker.Shutdown()
		return err
	}

	if cfg.Scheduler.Enabled {
		scheduler := schedule.NewService(db, auditService, qClient, scan.PolicyFromConfig(cfg), logger).WithInspector(qClient)
		go scheduler.StartLoop(ctx, cfg.Scheduler.Interval)
	}

	logger.Info("queue worker started", "queue", queue.Name, "concurrency", cfg.Queue.Concurrency, "ai_queue", queue.AIName, "ai_concurrency", cfg.AI.Concurrency, "ai_enabled", cfg.AI.Enabled, "scheduler_enabled", cfg.Scheduler.Enabled)
	<-ctx.Done()
	logger.Info("worker shutdown signal received")
	aiWorker.Shutdown()
	worker.Shutdown()
	return nil
}
