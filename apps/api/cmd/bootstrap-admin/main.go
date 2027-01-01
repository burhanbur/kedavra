package main

import (
	"context"
	"log/slog"
	"os"
	"strings"

	"github.com/bmafazi/kedavra/apps/api/internal/bootstrap"
	"github.com/bmafazi/kedavra/apps/api/internal/config"
	platformdatabase "github.com/bmafazi/kedavra/apps/api/internal/platform/database"
	platformlogger "github.com/bmafazi/kedavra/apps/api/internal/platform/logger"
)

func main() {
	logger := platformlogger.New(os.Stdout, os.Getenv("LOG_LEVEL"))
	if err := run(logger); err != nil {
		logger.Error("administrator bootstrap failed", "error", err)
		os.Exit(1)
	}
	logger.Info("administrator bootstrap completed")
}

func run(logger *slog.Logger) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), cfg.Database.ConnectTimeout)
	defer cancel()

	db, err := platformdatabase.Open(ctx, cfg.Database)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := platformdatabase.Close(db); closeErr != nil {
			logger.Error("failed to close database", "error", closeErr)
		}
	}()

	return bootstrap.Admin(ctx, db, bootstrap.AdminInput{
		Username: strings.TrimSpace(os.Getenv("BOOTSTRAP_ADMIN_USERNAME")),
		Email:    strings.TrimSpace(os.Getenv("BOOTSTRAP_ADMIN_EMAIL")),
		Password: os.Getenv("BOOTSTRAP_ADMIN_PASSWORD"),
		Name:     strings.TrimSpace(os.Getenv("BOOTSTRAP_ADMIN_NAME")),
	})
}
