package main

import (
	"context"
	"log/slog"
	"os"
	"time"

	"github.com/bmafazi/kedavra/apps/api/internal/config"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/assessment"
	platformdatabase "github.com/bmafazi/kedavra/apps/api/internal/platform/database"
	platformlogger "github.com/bmafazi/kedavra/apps/api/internal/platform/logger"
)

func main() {
	logger := platformlogger.New(os.Stdout, os.Getenv("LOG_LEVEL"))
	if err := run(logger); err != nil {
		logger.Error("seed checklist templates failed", "error", err)
		os.Exit(1)
	}
}

func run(logger *slog.Logger) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	logger = platformlogger.New(os.Stdout, cfg.Log.Level)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	db, err := platformdatabase.Open(ctx, cfg.Database)
	if err != nil {
		return err
	}
	defer func() { _ = platformdatabase.Close(db) }()

	count, err := assessment.NewRepository(db).SeedDefaultTemplates(ctx)
	if err != nil {
		return err
	}
	logger.Info("default owasp-2025 checklist templates seeded", "count", count)
	return nil
}
