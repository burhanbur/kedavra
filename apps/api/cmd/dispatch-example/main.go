package main

import (
	"context"
	"log/slog"
	"os"

	"github.com/bmafazi/kedavra/apps/api/internal/config"
	"github.com/bmafazi/kedavra/apps/api/internal/jobs"
	platformlogger "github.com/bmafazi/kedavra/apps/api/internal/platform/logger"
	"github.com/bmafazi/kedavra/apps/api/internal/platform/queue"
	"github.com/google/uuid"
)

func main() {
	logger := platformlogger.New(os.Stdout, os.Getenv("LOG_LEVEL"))
	if err := run(logger); err != nil {
		logger.Error("dispatch failed", "error", err)
		os.Exit(1)
	}
}

func run(logger *slog.Logger) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	logger = platformlogger.New(os.Stdout, cfg.Log.Level)
	client := queue.NewClient(cfg.Redis)
	defer client.Close()
	reference, err := uuid.NewV7()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), cfg.Redis.DialTimeout+cfg.Redis.WriteTimeout)
	defer cancel()
	id, err := client.Dispatch(ctx, jobs.ExampleType, jobs.ExamplePayload{ReferenceID: reference.String()})
	if err != nil {
		return err
	}
	logger.Info("example job queued", "job_id", id)
	return nil
}
