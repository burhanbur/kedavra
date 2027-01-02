// Package queue provides Redis-backed job dispatch and worker construction.
package queue

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/bmafazi/kedavra/apps/api/internal/config"
	"github.com/hibiken/asynq"
)

const (
	Name               = "kedavra"
	AIName             = "kedavra_ai"
	scheduledIDPrefix  = "schedule-scan:"
	legacyScanTaskType = "scan:run"
	legacyScanPageSize = 100
	legacyScanMaxPages = 10
)

// ErrTaskInspectionInconclusive indicates that a negative result from non-atomic
// per-state queue listings cannot definitively prove a legacy job is absent
// (for example, when a task transitions between retry and pending during inspection).
var ErrTaskInspectionInconclusive = errors.New("queue task inspection inconclusive")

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

func taskPayloadMatchesScanRunID(taskType string, payload []byte, runID string) bool {
	if taskType != legacyScanTaskType || runID == "" || len(payload) == 0 {
		return false
	}
	var body struct {
		ScanRunID string `json:"scan_run_id"`
	}
	if err := json.Unmarshal(payload, &body); err != nil {
		return false
	}
	return strings.TrimSpace(body.ScanRunID) == runID
}

type legacyTaskLister interface {
	ListPendingTasks(queue string, opts ...asynq.ListOption) ([]*asynq.TaskInfo, error)
	ListActiveTasks(queue string, opts ...asynq.ListOption) ([]*asynq.TaskInfo, error)
	ListScheduledTasks(queue string, opts ...asynq.ListOption) ([]*asynq.TaskInfo, error)
	ListRetryTasks(queue string, opts ...asynq.ListOption) ([]*asynq.TaskInfo, error)
	Groups(queue string) ([]*asynq.GroupInfo, error)
	ListAggregatingTasks(queue string, group string, opts ...asynq.ListOption) ([]*asynq.TaskInfo, error)
}

func findLegacyScanRunTask(inspector legacyTaskLister, queueName, runID string) (bool, error) {
	listFns := []func(string, ...asynq.ListOption) ([]*asynq.TaskInfo, error){
		inspector.ListPendingTasks,
		inspector.ListActiveTasks,
		inspector.ListScheduledTasks,
		inspector.ListRetryTasks,
	}
	for _, listFn := range listFns {
		for page := 1; page <= legacyScanMaxPages; page++ {
			items, err := listFn(queueName, asynq.PageSize(legacyScanPageSize), asynq.Page(page))
			if err != nil {
				if errors.Is(err, asynq.ErrQueueNotFound) {
					break
				}
				return false, fmt.Errorf("list legacy tasks: %w", err)
			}
			for _, item := range items {
				if taskPayloadMatchesScanRunID(item.Type, item.Payload, runID) {
					return true, nil
				}
			}
			if len(items) < legacyScanPageSize {
				break
			}
			if page == legacyScanMaxPages {
				// Fail-safe: queue exceeds bounded legacy scan cap; do not claim task is absent.
				return false, fmt.Errorf("%w: legacy task scan cap reached for queue %s", ErrTaskInspectionInconclusive, queueName)
			}
		}
	}
	groups, err := inspector.Groups(queueName)
	if err != nil && !errors.Is(err, asynq.ErrQueueNotFound) {
		return false, fmt.Errorf("list queue groups: %w", err)
	}
	for _, g := range groups {
		for page := 1; page <= legacyScanMaxPages; page++ {
			items, lErr := inspector.ListAggregatingTasks(queueName, g.Group, asynq.PageSize(legacyScanPageSize), asynq.Page(page))
			if lErr != nil {
				if errors.Is(lErr, asynq.ErrQueueNotFound) {
					break
				}
				return false, fmt.Errorf("list aggregating legacy tasks: %w", lErr)
			}
			for _, item := range items {
				if taskPayloadMatchesScanRunID(item.Type, item.Payload, runID) {
					return true, nil
				}
			}
			if len(items) < legacyScanPageSize {
				break
			}
			if page == legacyScanMaxPages {
				return false, fmt.Errorf("%w: legacy aggregating task scan cap reached for queue %s group %s", ErrTaskInspectionInconclusive, queueName, g.Group)
			}
		}
	}
	// Non-atomic per-state list reads cannot prove absence because a live task may transition
	// across states (e.g., retry -> pending) mid-inspection. Treat negative scans as inconclusive.
	return false, ErrTaskInspectionInconclusive
}

// HasExactTask performs an atomic single-key lookup for a task enqueued with a
// deterministic TaskID. Returns (false, nil) when the task is definitively absent
// (ErrTaskNotFound/ErrQueueNotFound) or already in a terminal state (archived/completed).
// Do NOT use this for legacy runs enqueued without a deterministic TaskID.
func (c *Client) HasExactTask(_ context.Context, queueName, taskID string) (bool, error) {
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
		return false, fmt.Errorf("inspect exact task %s: %w", taskID, err)
	}
	switch info.State {
	case asynq.TaskStatePending, asynq.TaskStateActive, asynq.TaskStateScheduled, asynq.TaskStateRetry, asynq.TaskStateAggregating:
		return true, nil
	default:
		return false, nil
	}
}

// HasTask checks whether a task with taskID is still pending, active, scheduled, retrying,
// or aggregating in queueName. For deterministic scheduled scan IDs ("schedule-scan:<runID>"),
// it also performs a bounded fail-safe scan for legacy pre-upgrade scan:run jobs carrying
// the matching scan_run_id payload. Returns (false, nil) only when the job is definitively absent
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
	if err == nil {
		switch info.State {
		case asynq.TaskStatePending, asynq.TaskStateActive, asynq.TaskStateScheduled, asynq.TaskStateRetry, asynq.TaskStateAggregating:
			return true, nil
		default:
			return false, nil
		}
	}
	if !errors.Is(err, asynq.ErrTaskNotFound) && !errors.Is(err, asynq.ErrQueueNotFound) {
		return false, fmt.Errorf("inspect task %s: %w", taskID, err)
	}
	// Legacy upgrade check: if deterministic TaskID is absent, check live scan:run payloads.
	if strings.HasPrefix(taskID, scheduledIDPrefix) {
		runID := strings.TrimPrefix(taskID, scheduledIDPrefix)
		if errors.Is(err, asynq.ErrQueueNotFound) {
			return false, nil
		}
		return findLegacyScanRunTask(inspector, queueName, runID)
	}
	return false, nil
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
