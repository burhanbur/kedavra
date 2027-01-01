package middleware

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bmafazi/kedavra/apps/api/internal/config"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/apperror"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/response"
	"github.com/gofiber/fiber/v2"
)

type stubRateLimitStore struct {
	count  int64
	ttl    time.Duration
	err    error
	key    string
	window time.Duration
	calls  int
}

func (s *stubRateLimitStore) Consume(_ context.Context, key string, window time.Duration) (int64, time.Duration, error) {
	s.key = key
	s.window = window
	s.calls++
	return s.count, s.ttl, s.err
}

func TestRateLimitAllowsRequestAndSetsHeaders(t *testing.T) {
	store := &stubRateLimitStore{count: 2, ttl: 1500 * time.Millisecond}
	app := newRateLimitTestApp(store)
	request := httptest.NewRequest(http.MethodGet, "/api/v1/resource", nil)
	request.RemoteAddr = "192.0.2.10:1234"

	result, err := app.Test(request)
	if err != nil {
		t.Fatalf("app.Test() error = %v", err)
	}
	defer result.Body.Close()

	if result.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want %d", result.StatusCode, http.StatusOK)
	}
	if got := result.Header.Get("X-RateLimit-Limit"); got != "3" {
		t.Fatalf("X-RateLimit-Limit = %q, want 3", got)
	}
	if got := result.Header.Get("X-RateLimit-Remaining"); got != "1" {
		t.Fatalf("X-RateLimit-Remaining = %q, want 1", got)
	}
	if got := result.Header.Get("X-RateLimit-Reset"); got != "2" {
		t.Fatalf("X-RateLimit-Reset = %q, want 2", got)
	}
	if !strings.HasPrefix(store.key, rateLimitKeyPrefix) || strings.Contains(store.key, "192.0.2.10") {
		t.Fatalf("rate limit key %q must be namespaced and must not contain the raw IP", store.key)
	}
	if store.window != time.Minute {
		t.Fatalf("window = %s, want %s", store.window, time.Minute)
	}
}

func TestRateLimitRejectsExceededRequest(t *testing.T) {
	store := &stubRateLimitStore{count: 4, ttl: 30 * time.Second}
	app := newRateLimitTestApp(store)

	result, err := app.Test(httptest.NewRequest(http.MethodGet, "/api/v1/resource", nil))
	if err != nil {
		t.Fatalf("app.Test() error = %v", err)
	}
	defer result.Body.Close()

	if result.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want %d", result.StatusCode, http.StatusTooManyRequests)
	}
	if got := result.Header.Get(fiber.HeaderRetryAfter); got != "30" {
		t.Fatalf("Retry-After = %q, want 30", got)
	}
	var body response.Envelope
	if err := json.NewDecoder(result.Body).Decode(&body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if body.Error == nil || body.Error.Code != apperror.CodeRateLimited {
		t.Fatalf("error = %#v, want %s", body.Error, apperror.CodeRateLimited)
	}
}

func TestRateLimitFailsClosedWhenStoreUnavailable(t *testing.T) {
	store := &stubRateLimitStore{err: errors.New("redis unavailable")}
	app := newRateLimitTestApp(store)

	result, err := app.Test(httptest.NewRequest(http.MethodGet, "/api/v1/resource", nil))
	if err != nil {
		t.Fatalf("app.Test() error = %v", err)
	}
	defer result.Body.Close()

	if result.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want %d", result.StatusCode, http.StatusServiceUnavailable)
	}
	var body response.Envelope
	if err := json.NewDecoder(result.Body).Decode(&body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if body.Error == nil || body.Error.Code != apperror.CodeServiceUnavailable {
		t.Fatalf("error = %#v, want %s", body.Error, apperror.CodeServiceUnavailable)
	}
}

func TestRateLimitSkipsPreflightRequest(t *testing.T) {
	store := &stubRateLimitStore{}
	app := newRateLimitTestApp(store)

	result, err := app.Test(httptest.NewRequest(http.MethodOptions, "/api/v1/resource", nil))
	if err != nil {
		t.Fatalf("app.Test() error = %v", err)
	}
	defer result.Body.Close()

	if result.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want %d", result.StatusCode, http.StatusOK)
	}
	if store.calls != 0 {
		t.Fatalf("store calls = %d, want 0", store.calls)
	}
}

func newRateLimitTestApp(store rateLimitStore) *fiber.App {
	app := fiber.New(fiber.Config{ErrorHandler: func(c *fiber.Ctx, err error) error {
		appErr, ok := apperror.As(err)
		if !ok {
			return err
		}
		return response.Failure(c, appErr.Status, appErr.Message, appErr.Code, appErr.Details)
	}})
	app.Use(RateLimit(store, config.RateLimitConfig{Requests: 3, Window: time.Minute}))
	app.All("/api/v1/resource", func(c *fiber.Ctx) error {
		return response.Success(c, http.StatusOK, "OK", nil, nil)
	})
	return app
}
