package app

import (
	"context"

	platformdatabase "github.com/bmafazi/kedavra/apps/api/internal/platform/database"
	platformredis "github.com/bmafazi/kedavra/apps/api/internal/platform/redis"
	redisclient "github.com/redis/go-redis/v9"
	"gorm.io/gorm"
)

type databaseChecker struct {
	db *gorm.DB
}

func (c databaseChecker) Check(ctx context.Context) error {
	return platformdatabase.Ping(ctx, c.db)
}

type redisChecker struct {
	client *redisclient.Client
}

func (c redisChecker) Check(ctx context.Context) error {
	return platformredis.Ping(ctx, c.client)
}
