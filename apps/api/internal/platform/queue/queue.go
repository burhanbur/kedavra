// Package queue provides Redis-backed job dispatch and worker construction.
package queue

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/bmafazi/kedavra/apps/api/internal/config"
	"github.com/hibiken/asynq"
)

const (
	Name   = "kedavra"
	AIName = "kedavra_ai"
)

type enqueuer interface {
	EnqueueContext(context.Context, *asynq.Task, ...asynq.Option) (*asynq.TaskInfo, error)
	Close() error
}

// Client dispatches JSON jobs and can inspect queued task state.
// Construct once and inject into business services.
type Client struct {
	client   enqueuer
	redisOpt asynq.RedisClientOpt
	hasRedis bool
}

func NewClient(cfg config.RedisConfig) *Client {
	opt := redisOptions(cfg)
	return &Client{
		client:   asynq.NewClient(opt),
		redisOpt: opt,
		hasRedis: true,
	}
}

// Dispatch enqueues a job with three retries and a one-minute execution timeout.
// A nil error means queued, not completed. Never include secrets in payloads.
func (c *Client) Dispatch(ctx context.Context, taskType string, payload any) (string, error) {
	return c.DispatchTo(ctx, Name, taskType, payload, time.Minute)
}

// DispatchWithID enqueues a job with a caller-supplied deterministic Asynq TaskID
// so retries or concurrent dispatchers cannot create duplicate jobs.
func (c *Client) DispatchWithID(ctx context.Context, taskType, taskID string, payload any) (string, error) {
	if taskType == "" {
		return "", fmt.Errorf("job type is required")
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("encode job: %w", err)
	}
	opts := []asynq.Option{asynq.Queue(Name), asynq.MaxRetry(3), asynq.Timeout(time.Minute)}
	if taskID != "" {
		opts = append(opts, asynq.TaskID(taskID))
	}
	info, err := c.client.EnqueueContext(ctx, asynq.NewTask(taskType, data), opts...)
	if err != nil {
		if taskID != "" && errors.Is(err, asynq.ErrTaskIDConflict) {
			return taskID, nil
		}
		return "", fmt.Errorf("dispatch job: %w", err)
	}
	return info.ID, nil
}

// HasTask checks whether a task with taskID is still pending, active, scheduled, retrying,
// or aggregating in queueName. Returns (false, nil) only when the task is definitively absent
// or already in a terminal queue state (archived/completed).
func (c *Client) HasTask(_ context.Context, queueName, taskID string) (bool, error) {
	if !c.hasRedis {
		return false, fmt.Errorf("queue inspector is not configured")
	}
	if queueName == "" {
		queueName = Name
	}
	if taskID == "" {
		return false, fmt.Errorf("task ID is required")
	}
	inspector := asynq.NewInspector(c.redisOpt)
	defer func() { _ = inspector.Close() }()

	info, err := inspector.GetTaskInfo(queueName, taskID)
	if err != nil {
		if errors.Is(err, asynq.ErrTaskNotFound) || errors.Is(err, asynq.ErrQueueNotFound) {
			return false, nil
		}
		return false, fmt.Errorf("inspect task %s: %w", taskID, err)
	}
	switch info.State {
	case asynq.TaskStatePending, asynq.TaskStateActive, asynq.TaskStateScheduled, asynq.TaskStateRetry, asynq.TaskStateAggregating:
		return true, nil
	default:
		return false, nil
	}
}

// DispatchTo enqueues a JSON job to a specific queue with a bounded execution timeout.
func (c *Client) DispatchTo(ctx context.Context, queueName, taskType string, payload any, timeout time.Duration) (string, error) {
	if taskType == "" {
		return "", fmt.Errorf("job type is required")
	}
	if queueName == "" {
		queueName = Name
	}
	if timeout <= 0 {
		timeout = time.Minute
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("encode job: %w", err)
	}
	info, err := c.client.EnqueueContext(ctx, asynq.NewTask(taskType, data), asynq.Queue(queueName), asynq.MaxRetry(3), asynq.Timeout(timeout))
	if err != nil {
		return "", fmt.Errorf("dispatch job: %w", err)
	}
	return info.ID, nil
}

func (c *Client) Close() error { return c.client.Close() }

// NewWorker constructs a worker without connecting until Start is called.
func NewWorker(cfg config.Config, logger *slog.Logger) *asynq.Server {
	return asynq.NewServer(redisOptions(cfg.Redis), asynq.Config{
		Concurrency:     cfg.Queue.Concurrency,
		Queues:          map[string]int{Name: 1},
		ShutdownTimeout: cfg.App.ShutdownTimeout,
		Logger:          workerLogger{logger},
	})
}

// NewAIWorker constructs a dedicated low-concurrency worker for optional Ollama jobs
// so slow LLM inference never blocks the main scan queue.
func NewAIWorker(cfg config.Config, logger *slog.Logger) *asynq.Server {
	concurrency := cfg.AI.Concurrency
	if concurrency < 1 {
		concurrency = 1
	}
	if concurrency > 2 {
		concurrency = 2
	}
	return asynq.NewServer(redisOptions(cfg.Redis), asynq.Config{
		Concurrency:     concurrency,
		Queues:          map[string]int{AIName: 1},
		ShutdownTimeout: cfg.App.ShutdownTimeout,
		Logger:          workerLogger{logger},
	})
}

func redisOptions(cfg config.RedisConfig) asynq.RedisClientOpt {
	options := asynq.RedisClientOpt{
		Addr: cfg.Address, Username: cfg.Username, Password: cfg.Password, DB: cfg.DB,
		DialTimeout: cfg.DialTimeout, ReadTimeout: cfg.ReadTimeout, WriteTimeout: cfg.WriteTimeout,
	}
	if cfg.UseTLS {
		options.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	return options
}

type workerLogger struct{ logger *slog.Logger }

func (l workerLogger) Debug(args ...interface{}) { l.logger.Debug(fmt.Sprint(args...)) }
func (l workerLogger) Info(args ...interface{})  { l.logger.Info(fmt.Sprint(args...)) }
func (l workerLogger) Warn(args ...interface{})  { l.logger.Warn(fmt.Sprint(args...)) }
func (l workerLogger) Error(args ...interface{}) { l.logger.Error(fmt.Sprint(args...)) }
func (l workerLogger) Fatal(args ...interface{}) { l.logger.Error(fmt.Sprint(args...)) }
