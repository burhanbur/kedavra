# Queue and worker

Redis-backed jobs use Asynq v0.26.0. The API and worker are separate processes; there is no in-process goroutine fallback.

## Run

- `make worker`: starts the worker (equivalent in purpose to Laravel's `queue:work`).
- `make dispatch-example`: explicitly enqueues one `example:ping` job. It only logs a generated reference ID; no email is sent.
- API startup does not automatically dispatch jobs or start a worker.

Both commands load the same validated `.env` configuration, including JWT settings even though the worker does not use JWTs. They connect to `REDIS_*`. `QUEUE_CONCURRENCY` defaults to 5 and must be positive. The queue name is `fiber-starter-kit`; isolate environments using separate Redis instances or DBs.

These commands write queue data to the configured Redis. Verify the target before running them. They have not been executed against development Redis automatically.

## Dispatch from a business service

Construct `queue.NewClient(cfg.Redis)` once at the composition root, defer/arrange `Close` during application shutdown, and inject it into the service that needs background work. No dispatcher is wired into existing HTTP services until a real business job needs it.

Call `client.Dispatch(ctx, taskType, payload)`. It returns the job ID or an error. A successful dispatch means queued, not completed. An error or canceled request can be ambiguous if Redis accepted the write before the connection failed; retries can duplicate jobs.

Define a small payload DTO containing IDs, not passwords, JWTs, arbitrary user text, or entire database entities. Put business job handlers near their module and register them on the worker's `asynq.ServeMux`. `internal/jobs/example.go` shows the minimal pattern.

## Execution and failures

- Jobs have a one-minute execution timeout and up to three retries after the initial attempt, using Asynq's default backoff.
- A handler returns nil on success, an error for retryable failures, or an error wrapping `asynq.SkipRetry` for invalid/permanent failures.
- Retry-exhausted jobs are archived by Asynq rather than silently treated as successful. Monitor and manage them with Asynq tooling; no dashboard or replay endpoint is added here.
- SIGINT/SIGTERM stops the worker gracefully. In-progress jobs get `APP_SHUTDOWN_TIMEOUT` to finish; unfinished tasks can run again. Handlers must honor context cancellation.
- Delivery is at least once, not exactly once. Real handlers must be idempotent, e.g. use a unique business operation ID enforced in PostgreSQL. The example log may appear more than once.
- Asynq worker logs are forwarded to the structured slog logger. Handler error messages must not contain secrets; errors are also retained in Redis by Asynq.

## Data consistency and production Redis

Dispatch only after the business transaction commits. If enqueue fails after commit, the database change remains committed: do not blindly retry the whole request. Handle that state explicitly. This starter does not implement a transactional outbox; add one only if guaranteed database-to-queue delivery is required.

Use persistence, backups, sufficient memory, and `noeviction` for Redis carrying durable jobs. A dedicated queue Redis instance is preferable in production: a different DB index does not isolate memory eviction from auth/cache traffic. Queue records are not auth/session records and follow Asynq's lifecycle rather than JWT TTL rules.

No schema migration, HTTP route, notification feature, cron scheduler, outbox, or generic job framework is introduced.
