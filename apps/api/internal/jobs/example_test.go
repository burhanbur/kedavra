package jobs

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"

	"github.com/hibiken/asynq"
)

func TestExampleHandler(t *testing.T) {
	handler := ExampleHandler(slog.New(slog.NewJSONHandler(io.Discard, nil)))
	for _, payload := range []string{`{`, `{}`, `{"reference_id":"invalid"}`} {
		if err := handler(context.Background(), asynq.NewTask(ExampleType, []byte(payload))); !errors.Is(err, asynq.SkipRetry) {
			t.Fatalf("expected permanent failure, got %v", err)
		}
	}
	task := asynq.NewTask(ExampleType, []byte(`{"reference_id":"01900000-0000-7000-8000-000000000000"}`))
	if err := handler(context.Background(), task); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := handler(ctx, task); !errors.Is(err, context.Canceled) {
		t.Fatalf("missing cancellation: %v", err)
	}
}
