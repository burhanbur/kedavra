// Package jobs contains example background tasks. Put business jobs near their module.
package jobs

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"

	"github.com/google/uuid"
	"github.com/hibiken/asynq"
)

const ExampleType = "example:ping"

type ExamplePayload struct {
	ReferenceID string `json:"reference_id"`
}

// ExampleHandler demonstrates a safe no-op job. It does not send notifications.
func ExampleHandler(logger *slog.Logger) asynq.HandlerFunc {
	return func(ctx context.Context, task *asynq.Task) error {
		var payload ExamplePayload
		if err := json.Unmarshal(task.Payload(), &payload); err != nil {
			return fmt.Errorf("invalid example payload: %w", asynq.SkipRetry)
		}
		if _, err := uuid.Parse(payload.ReferenceID); err != nil {
			return fmt.Errorf("invalid reference ID: %w", asynq.SkipRetry)
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		logger.InfoContext(ctx, "example job processed", "reference_id", payload.ReferenceID)
		return nil
	}
}
