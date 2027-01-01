package redis

import (
	"context"
	"crypto/tls"
	"fmt"

	"github.com/bmafazi/kedavra/apps/api/internal/config"
	redisclient "github.com/redis/go-redis/v9"
)

// Open creates and verifies a Redis client.
func Open(ctx context.Context, cfg config.RedisConfig) (*redisclient.Client, error) {
	options := &redisclient.Options{
		Addr:         cfg.Address,
		Username:     cfg.Username,
		Password:     cfg.Password,
		DB:           cfg.DB,
		DialTimeout:  cfg.DialTimeout,
		ReadTimeout:  cfg.ReadTimeout,
		WriteTimeout: cfg.WriteTimeout,
	}
	if cfg.UseTLS {
		options.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}

	client := redisclient.NewClient(options)
	if err := client.Ping(ctx).Err(); err != nil {
		_ = client.Close()
		return nil, fmt.Errorf("ping redis: %w", err)
	}
	return client, nil
}

// Ping verifies that Redis is reachable.
func Ping(ctx context.Context, client *redisclient.Client) error {
	if client == nil {
		return fmt.Errorf("redis client is nil")
	}
	if err := client.Ping(ctx).Err(); err != nil {
		return fmt.Errorf("ping redis: %w", err)
	}
	return nil
}
