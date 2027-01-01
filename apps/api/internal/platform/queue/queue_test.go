package queue

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/bmafazi/kedavra/apps/api/internal/config"
	"github.com/hibiken/asynq"
)

type fakeEnqueuer struct {
	task    *asynq.Task
	options []asynq.Option
	err     error
	closed  bool
}

func (f *fakeEnqueuer) EnqueueContext(ctx context.Context, task *asynq.Task, options ...asynq.Option) (*asynq.TaskInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.task, f.options = task, options
	return &asynq.TaskInfo{ID: "job-1"}, f.err
}
func (f *fakeEnqueuer) Close() error { f.closed = true; return nil }

func TestDispatch(t *testing.T) {
	fake := &fakeEnqueuer{}
	client := &Client{client: fake}
	id, err := client.Dispatch(context.Background(), "test:job", struct {
		ID string `json:"id"`
	}{"123"})
	if err != nil || id != "job-1" {
		t.Fatalf("dispatch: %s, %v", id, err)
	}
	if fake.task.Type() != "test:job" || string(fake.task.Payload()) != `{"id":"123"}` {
		t.Fatalf("unexpected task: %v", fake.task)
	}
	want := []string{asynq.Queue(Name).String(), asynq.MaxRetry(3).String(), asynq.Timeout(time.Minute).String()}
	if len(fake.options) != len(want) {
		t.Fatal("missing job options")
	}
	for i, option := range fake.options {
		if option.String() != want[i] {
			t.Fatalf("unexpected option: %s", option)
		}
	}
	if err := client.Close(); err != nil || !fake.closed {
		t.Fatal("client not closed")
	}
}

func TestDispatchFailures(t *testing.T) {
	sentinel := errors.New("redis unavailable")
	fake := &fakeEnqueuer{err: sentinel}
	client := &Client{client: fake}
	if _, err := client.Dispatch(context.Background(), "test:job", nil); !errors.Is(err, sentinel) {
		t.Fatalf("missing error: %v", err)
	}
	fake.task = nil
	if _, err := client.Dispatch(context.Background(), "", nil); err == nil {
		t.Fatal("accepted empty type")
	}
	if _, err := client.Dispatch(context.Background(), "test:job", make(chan int)); err == nil {
		t.Fatal("accepted invalid payload")
	}
	if fake.task != nil {
		t.Fatal("invalid task was queued")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := client.Dispatch(ctx, "test:job", nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("missing cancellation: %v", err)
	}
}

func TestRedisOptions(t *testing.T) {
	cfg := config.RedisConfig{Address: "redis:6379", Username: "worker", Password: "secret", DB: 2, UseTLS: true, DialTimeout: time.Second, ReadTimeout: 2 * time.Second, WriteTimeout: 3 * time.Second}
	option := redisOptions(cfg)
	if option.Addr != cfg.Address || option.Username != cfg.Username || option.Password != cfg.Password || option.DB != cfg.DB || option.TLSConfig == nil || option.DialTimeout != cfg.DialTimeout || option.ReadTimeout != cfg.ReadTimeout || option.WriteTimeout != cfg.WriteTimeout {
		t.Fatal("redis configuration not preserved")
	}
	cfg.UseTLS = false
	if redisOptions(cfg).TLSConfig != nil {
		t.Fatal("unexpected TLS")
	}
}
