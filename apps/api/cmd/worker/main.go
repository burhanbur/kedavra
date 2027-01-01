package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/bmafazi/kedavra/apps/api/internal/config"
	"github.com/bmafazi/kedavra/apps/api/internal/jobs"
	platformlogger "github.com/bmafazi/kedavra/apps/api/internal/platform/logger"
	"github.com/bmafazi/kedavra/apps/api/internal/platform/queue"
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
	mux := asynq.NewServeMux()
	mux.HandleFunc(jobs.ExampleType, jobs.ExampleHandler(logger))
	worker := queue.NewWorker(cfg, logger)
	if err := worker.Start(mux); err != nil {
		return err
	}
	logger.Info("queue worker started", "queue", queue.Name, "concurrency", cfg.Queue.Concurrency)
	<-ctx.Done()
	logger.Info("worker shutdown signal received")
	worker.Shutdown()
	return nil
}
