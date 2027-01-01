package middleware

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"time"

	"github.com/bmafazi/kedavra/apps/api/internal/config"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/apperror"
	"github.com/gofiber/fiber/v2"
	redisclient "github.com/redis/go-redis/v9"
)

const rateLimitKeyPrefix = "ratelimit:api:"

type rateLimitStore interface {
	Consume(ctx context.Context, key string, window time.Duration) (int64, time.Duration, error)
}

// RedisRateLimitStore atomically maintains fixed-window request counters in Redis.
type RedisRateLimitStore struct {
	client *redisclient.Client
}

func NewRedisRateLimitStore(client *redisclient.Client) *RedisRateLimitStore {
	return &RedisRateLimitStore{client: client}
}

func (s *RedisRateLimitStore) Consume(ctx context.Context, key string, window time.Duration) (int64, time.Duration, error) {
	result, err := consumeRateLimitScript.Run(ctx, s.client, []string{key}, window.Milliseconds()).Slice()
	if err != nil {
		return 0, 0, fmt.Errorf("consume rate limit: %w", err)
	}
	if len(result) != 2 {
		return 0, 0, fmt.Errorf("consume rate limit: unexpected Redis result")
	}
	count, ok := result[0].(int64)
	if !ok {
		return 0, 0, fmt.Errorf("consume rate limit: invalid counter result")
	}
	ttlMilliseconds, ok := result[1].(int64)
	if !ok || ttlMilliseconds < 1 {
		return 0, 0, fmt.Errorf("consume rate limit: invalid TTL result")
	}
	return count, time.Duration(ttlMilliseconds) * time.Millisecond, nil
}

// RateLimit limits API requests per client IP using a Redis-backed fixed window.
func RateLimit(store rateLimitStore, cfg config.RateLimitConfig) fiber.Handler {
	return func(c *fiber.Ctx) error {
		if c.Method() == fiber.MethodOptions {
			return c.Next()
		}

		key := rateLimitKeyPrefix + hashRateLimitIdentity(c.IP())
		count, ttl, err := store.Consume(c.UserContext(), key, cfg.Window)
		if err != nil {
			return apperror.Wrap(err, http.StatusServiceUnavailable, apperror.CodeServiceUnavailable, "Pembatasan request sementara tidak tersedia.")
		}

		resetSeconds := max(1, int(math.Ceil(ttl.Seconds())))
		remaining := max(int64(0), int64(cfg.Requests)-count)
		c.Set("X-RateLimit-Limit", strconv.Itoa(cfg.Requests))
		c.Set("X-RateLimit-Remaining", strconv.FormatInt(remaining, 10))
		c.Set("X-RateLimit-Reset", strconv.Itoa(resetSeconds))

		if count > int64(cfg.Requests) {
			c.Set(fiber.HeaderRetryAfter, strconv.Itoa(resetSeconds))
			return apperror.New(http.StatusTooManyRequests, apperror.CodeRateLimited, "Terlalu banyak request. Silakan coba lagi nanti.", nil)
		}
		return c.Next()
	}
}

func hashRateLimitIdentity(identity string) string {
	digest := sha256.Sum256([]byte(identity))
	return hex.EncodeToString(digest[:])
}

var consumeRateLimitScript = redisclient.NewScript(`
local count = redis.call('INCR', KEYS[1])
local ttl = redis.call('PTTL', KEYS[1])
if count == 1 or ttl < 0 then
    redis.call('PEXPIRE', KEYS[1], ARGV[1])
    ttl = tonumber(ARGV[1])
end
return {count, ttl}
`)
