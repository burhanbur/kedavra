package schedule

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/bmafazi/kedavra/apps/api/internal/modules/auditlog"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/scan"
	"github.com/bmafazi/kedavra/apps/api/internal/platform/queue"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/apperror"
	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type assetRow struct {
	ID                   uuid.UUID  `gorm:"column:id"`
	BaseURL              string     `gorm:"column:base_url"`
	Hostname             string     `gorm:"column:hostname"`
	Environment          string     `gorm:"column:environment"`
	VerificationStatus   string     `gorm:"column:verification_status"`
	ActiveScanApprovedBy *uuid.UUID `gorm:"column:active_scan_approved_by"`
	ActiveScanApprovedAt *time.Time `gorm:"column:active_scan_approved_at"`
}

// StaleQueuedRunTimeout defines the minimum age before the scheduler inspects
// its own queued scan runs against the queue backend to confirm whether a job
// was lost after DB commit. Age alone never marks a run failed.
const StaleQueuedRunTimeout = 15 * time.Minute

// ScheduledTaskID returns the deterministic queue task ID for a scheduler-owned scan run.
func ScheduledTaskID(runID uuid.UUID) string {
	return "schedule-scan:" + runID.String()
}

type idempotentDispatcher interface {
	DispatchWithID(ctx context.Context, taskType, taskID string, payload any) (string, error)
}

// QueueInspector checks whether a scheduled scan task still exists in the queue backend.
type QueueInspector interface {
	HasTask(ctx context.Context, queueName, taskID string) (bool, error)
}

type exactQueueInspector interface {
	HasExactTask(ctx context.Context, queueName, taskID string) (bool, error)
}

// Service manages per-asset scan schedules and idempotently dispatches due scan runs.
type Service struct {
	db               *gorm.DB
	audit            *auditlog.Service
	dispatcher       scan.Dispatcher
	inspector        QueueInspector
	policy           scan.ScanPolicy
	logger           *slog.Logger
	now              func() time.Time
	staleQueuedAfter time.Duration
}

func NewService(db *gorm.DB, audit *auditlog.Service, dispatcher scan.Dispatcher, policy scan.ScanPolicy, logger *slog.Logger) *Service {
	if logger == nil {
		logger = slog.Default()
	}
	return &Service{
		db:               db,
		audit:            audit,
		dispatcher:       dispatcher,
		policy:           policy,
		logger:           logger,
		now:              func() time.Time { return time.Now().UTC() },
		staleQueuedAfter: StaleQueuedRunTimeout,
	}
}

// WithInspector attaches a queue inspector used to verify whether aged scheduler-owned
// queued runs have truly lost their queue job before recovering them.
func (s *Service) WithInspector(inspector QueueInspector) *Service {
	s.inspector = inspector
	return s
}

func (s *Service) ListByAsset(ctx context.Context, rawAssetID string) ([]ScanSchedule, error) {
	assetID, err := uuid.Parse(strings.TrimSpace(rawAssetID))
	if err != nil {
		return nil, apperror.BadRequest("ID website tidak valid.")
	}
	var exists bool
	if err := s.db.WithContext(ctx).Raw(`SELECT EXISTS(SELECT 1 FROM assets WHERE id = ? AND deleted_at IS NULL)`, assetID).Scan(&exists).Error; err != nil {
		return nil, apperror.Internal(err)
	}
	if !exists {
		return nil, apperror.NotFound("Website tidak ditemukan.")
	}
	items := make([]ScanSchedule, 0)
	if err := s.db.WithContext(ctx).
		Where("asset_id = ?", assetID).
		Order("created_at DESC").
		Find(&items).Error; err != nil {
		return nil, apperror.Internal(err)
	}
	return items, nil
}

func (s *Service) loadVerifiedAsset(ctx context.Context, tx *gorm.DB, assetID uuid.UUID) (assetRow, error) {
	var row assetRow
	err := tx.WithContext(ctx).Raw(`
		SELECT id, base_url, hostname, environment, verification_status, active_scan_approved_by, active_scan_approved_at
		FROM assets
		WHERE id = ? AND deleted_at IS NULL
		LIMIT 1
	`, assetID).Scan(&row).Error
	if err != nil {
		return assetRow{}, apperror.Internal(err)
	}
	if row.ID == uuid.Nil {
		return assetRow{}, apperror.NotFound("Website tidak ditemukan.")
	}
	return row, nil
}

func (s *Service) Create(ctx context.Context, rawAssetID string, req CreateScheduleRequest, actorID uuid.UUID, ip string) (ScanSchedule, error) {
	assetID, err := uuid.Parse(strings.TrimSpace(rawAssetID))
	if err != nil {
		return ScanSchedule{}, apperror.BadRequest("ID website tidak valid.")
	}
	profile := strings.ToLower(strings.TrimSpace(req.Profile))
	if profile != "passive" && profile != "safe" && profile != "standard" {
		return ScanSchedule{}, apperror.New(http.StatusUnprocessableEntity, apperror.CodeValidation, "Profil jadwal hanya mendukung passive, safe, atau standard (active diblokir).", nil)
	}
	now := s.now()
	cronExpr := strings.TrimSpace(req.CronExpr)
	nextRun, cronErr := ValidateCronAndNext(cronExpr, now)
	if cronErr != nil {
		return ScanSchedule{}, apperror.New(http.StatusUnprocessableEntity, apperror.CodeValidation, cronErr.Error(), nil)
	}
	isEnabled := true
	if req.IsEnabled != nil {
		isEnabled = *req.IsEnabled
	}
	var nextPtr *time.Time
	if isEnabled {
		nextPtr = &nextRun
	}

	var created ScanSchedule
	err = s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		asset, txErr := s.loadVerifiedAsset(ctx, tx, assetID)
		if txErr != nil {
			return txErr
		}
		if asset.VerificationStatus != "verified" {
			return apperror.New(http.StatusForbidden, apperror.CodeForbidden, "Hanya website berstatus verified yang dapat dijadwalkan scan otomatis.", nil)
		}
		id, idErr := uuid.NewV7()
		if idErr != nil {
			return apperror.Internal(idErr)
		}
		created = ScanSchedule{
			ID:        id,
			AssetID:   assetID,
			CronExpr:  cronExpr,
			Profile:   profile,
			IsEnabled: isEnabled,
			NextRunAt: nextPtr,
			CreatedBy: &actorID,
			CreatedAt: now,
			UpdatedAt: now,
		}
		if txErr := tx.Select("*").Create(&created).Error; txErr != nil {
			return apperror.Internal(txErr)
		}
		return s.audit.RecordInTx(ctx, tx, auditlog.Entry{
			ActorID:      &actorID,
			Action:       "schedule.created",
			ResourceType: "scan_schedule",
			ResourceID:   &created.ID,
			Metadata: map[string]any{
				"profile":    created.Profile,
				"is_enabled": created.IsEnabled,
			},
			IPAddress: ip,
		})
	})
	if err != nil {
		return ScanSchedule{}, err
	}
	return created, nil
}

func (s *Service) Update(ctx context.Context, rawAssetID, rawScheduleID string, req UpdateScheduleRequest, actorID uuid.UUID, ip string) (ScanSchedule, error) {
	assetID, err := uuid.Parse(strings.TrimSpace(rawAssetID))
	if err != nil {
		return ScanSchedule{}, apperror.BadRequest("ID website tidak valid.")
	}
	scheduleID, err := uuid.Parse(strings.TrimSpace(rawScheduleID))
	if err != nil {
		return ScanSchedule{}, apperror.BadRequest("ID jadwal tidak valid.")
	}
	if req.CronExpr == nil && req.Profile == nil && req.IsEnabled == nil {
		return ScanSchedule{}, apperror.BadRequest("Tidak ada perubahan jadwal yang dikirim.")
	}
	now := s.now()

	var updated ScanSchedule
	err = s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		asset, txErr := s.loadVerifiedAsset(ctx, tx, assetID)
		if txErr != nil {
			return txErr
		}
		if txErr := tx.Clauses(clause.Locking{Strength: "UPDATE"}).
			Where("id = ? AND asset_id = ?", scheduleID, assetID).
			First(&updated).Error; txErr != nil {
			if errors.Is(txErr, gorm.ErrRecordNotFound) {
				return apperror.NotFound("Jadwal scan tidak ditemukan.")
			}
			return apperror.Internal(txErr)
		}

		if req.Profile != nil {
			p := strings.ToLower(strings.TrimSpace(*req.Profile))
			if p != "passive" && p != "safe" && p != "standard" {
				return apperror.New(http.StatusUnprocessableEntity, apperror.CodeValidation, "Profil jadwal hanya mendukung passive, safe, atau standard (active diblokir).", nil)
			}
			updated.Profile = p
		}
		if req.CronExpr != nil {
			expr := strings.TrimSpace(*req.CronExpr)
			if _, cronErr := ValidateCronAndNext(expr, now); cronErr != nil {
				return apperror.New(http.StatusUnprocessableEntity, apperror.CodeValidation, cronErr.Error(), nil)
			}
			updated.CronExpr = expr
		}
		if req.IsEnabled != nil {
			updated.IsEnabled = *req.IsEnabled
		}
		if updated.IsEnabled {
			if asset.VerificationStatus != "verified" {
				return apperror.New(http.StatusForbidden, apperror.CodeForbidden, "Hanya website berstatus verified yang dapat mengaktifkan jadwal scan.", nil)
			}
			nextRun, cronErr := ValidateCronAndNext(updated.CronExpr, now)
			if cronErr != nil {
				return apperror.New(http.StatusUnprocessableEntity, apperror.CodeValidation, cronErr.Error(), nil)
			}
			updated.NextRunAt = &nextRun
		} else {
			updated.NextRunAt = nil
		}
		updated.UpdatedAt = now
		if txErr := tx.Save(&updated).Error; txErr != nil {
			return apperror.Internal(txErr)
		}
		return s.audit.RecordInTx(ctx, tx, auditlog.Entry{
			ActorID:      &actorID,
			Action:       "schedule.updated",
			ResourceType: "scan_schedule",
			ResourceID:   &updated.ID,
			Metadata: map[string]any{
				"profile":    updated.Profile,
				"is_enabled": updated.IsEnabled,
			},
			IPAddress: ip,
		})
	})
	if err != nil {
		return ScanSchedule{}, err
	}
	return updated, nil
}

func (s *Service) Delete(ctx context.Context, rawAssetID, rawScheduleID string, actorID uuid.UUID, ip string) error {
	assetID, err := uuid.Parse(strings.TrimSpace(rawAssetID))
	if err != nil {
		return apperror.BadRequest("ID website tidak valid.")
	}
	scheduleID, err := uuid.Parse(strings.TrimSpace(rawScheduleID))
	if err != nil {
		return apperror.BadRequest("ID jadwal tidak valid.")
	}
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var existing ScanSchedule
		if txErr := tx.Where("id = ? AND asset_id = ?", scheduleID, assetID).First(&existing).Error; txErr != nil {
			if errors.Is(txErr, gorm.ErrRecordNotFound) {
				return apperror.NotFound("Jadwal scan tidak ditemukan.")
			}
			return apperror.Internal(txErr)
		}
		if txErr := tx.Delete(&existing).Error; txErr != nil {
			return apperror.Internal(txErr)
		}
		return s.audit.RecordInTx(ctx, tx, auditlog.Entry{
			ActorID:      &actorID,
			Action:       "schedule.deleted",
			ResourceType: "scan_schedule",
			ResourceID:   &scheduleID,
			Metadata: map[string]any{
				"profile":    existing.Profile,
				"is_enabled": existing.IsEnabled,
			},
			IPAddress: ip,
		})
	})
}

// DispatchDue finds all enabled schedules where next_run_at <= now, atomically claims
// each due slot with FOR UPDATE SKIP LOCKED (preventing duplicate enqueues), inserts a
// queued scan_runs record, and dispatches the scan:run job post-commit.
func (s *Service) DispatchDue(ctx context.Context, now time.Time) (DispatchSummary, error) {
	var summary DispatchSummary
	if s.dispatcher == nil {
		return summary, nil
	}
	utcNow := now.UTC()

	var dueIDs []uuid.UUID
	if err := s.db.WithContext(ctx).Raw(`
		SELECT id
		FROM scan_schedules
		WHERE is_enabled = true AND next_run_at IS NOT NULL AND next_run_at <= ?
		ORDER BY next_run_at ASC
		LIMIT 50
	`, utcNow).Scan(&dueIDs).Error; err != nil {
		return summary, err
	}

	var dispatchErrs []error
	for _, schedID := range dueIDs {
		summary.Checked++
		var claimedRunID uuid.UUID
		var shouldDispatch bool

		err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
			var sched ScanSchedule
			txErr := tx.Clauses(clause.Locking{Strength: "UPDATE", Options: "SKIP LOCKED"}).
				Where("id = ? AND is_enabled = true AND next_run_at IS NOT NULL AND next_run_at <= ?", schedID, utcNow).
				First(&sched).Error
			if txErr != nil {
				if errors.Is(txErr, gorm.ErrRecordNotFound) {
					return nil
				}
				return txErr
			}

			nextRun, cronErr := ValidateCronAndNext(sched.CronExpr, utcNow)
			if cronErr != nil {
				return tx.Model(&sched).Updates(map[string]any{
					"is_enabled":  false,
					"next_run_at": nil,
					"updated_at":  utcNow,
				}).Error
			}

			// Lock asset row to prevent racing with target edits or verification resets.
			var asset assetRow
			if txErr := tx.Raw(`
				SELECT id, base_url, hostname, environment, verification_status, active_scan_approved_by, active_scan_approved_at
				FROM assets
				WHERE id = ? AND deleted_at IS NULL
				FOR UPDATE
			`, sched.AssetID).Scan(&asset).Error; txErr != nil {
				return txErr
			}
			if asset.ID == uuid.Nil || asset.VerificationStatus != "verified" || sched.Profile == "active" {
				summary.Skipped++
				return tx.Model(&sched).Updates(map[string]any{
					"next_run_at": nextRun,
					"updated_at":  utcNow,
				}).Error
			}

			target := scan.AssetTarget{
				ID:                   asset.ID,
				BaseURL:              asset.BaseURL,
				Hostname:             asset.Hostname,
				Environment:          asset.Environment,
				VerificationStatus:   asset.VerificationStatus,
				ActiveScanApprovedBy: asset.ActiveScanApprovedBy,
				ActiveScanApprovedAt: asset.ActiveScanApprovedAt,
			}
			if sched.Profile == scan.ProfileStandard {
				if nErr := scan.ValidateNucleiAllowed(target, sched.Profile, s.policy); nErr != nil {
					summary.Skipped++
					return tx.Model(&sched).Updates(map[string]any{
						"next_run_at": nextRun,
						"updated_at":  utcNow,
					}).Error
				}
			}

			// Only inspect aged queued runs OWNED BY the scheduler:
			// either schedule_id IS NOT NULL, or audit_logs records action='schedule.dispatched'
			// (covers runs whose schedule was later deleted with ON DELETE SET NULL).
			// Manual runs and legitimate jobs still present in the queue are never modified.
			if s.inspector != nil {
				staleAfter := s.staleQueuedAfter
				if staleAfter <= 0 {
					staleAfter = StaleQueuedRunTimeout
				}
				staleCutoff := utcNow.Add(-staleAfter)
				type agedRunRow struct {
					ID              uuid.UUID `gorm:"column:id"`
					IsDeterministic bool      `gorm:"column:is_deterministic"`
				}
				var agedRuns []agedRunRow
				if txErr := tx.Raw(`
					SELECT sr.id,
					       EXISTS (
					           SELECT 1 FROM audit_logs al
					           WHERE al.resource_type = 'scan_run'
					             AND al.resource_id = sr.id
					             AND al.action = 'schedule.dispatched'
					             AND (al.metadata->>'deterministic_task_id') = 'true'
					       ) AS is_deterministic
					FROM scan_runs sr
					WHERE sr.asset_id = ?
					  AND sr.status = 'queued'::scan_run_status
					  AND sr.started_at IS NULL
					  AND sr.created_at <= ?
					  AND (
					      sr.schedule_id IS NOT NULL
					      OR EXISTS (
					          SELECT 1 FROM audit_logs al
					          WHERE al.resource_type = 'scan_run'
					            AND al.resource_id = sr.id
					            AND al.action = 'schedule.dispatched'
					      )
					  )
					ORDER BY sr.created_at ASC
				`, sched.AssetID, staleCutoff).Scan(&agedRuns).Error; txErr != nil {
					return txErr
				}
				for _, aged := range agedRuns {
					var exists bool
					var inspErr error
					if aged.IsDeterministic {
						if exactInsp, ok := s.inspector.(exactQueueInspector); ok {
							exists, inspErr = exactInsp.HasExactTask(ctx, queue.Name, ScheduledTaskID(aged.ID))
						} else {
							exists, inspErr = s.inspector.HasTask(ctx, queue.Name, ScheduledTaskID(aged.ID))
						}
					} else {
						exists, inspErr = s.inspector.HasTask(ctx, queue.Name, ScheduledTaskID(aged.ID))
					}
					if inspErr != nil {
						if errors.Is(inspErr, queue.ErrTaskInspectionInconclusive) {
							s.logger.Warn("queued scan task inspection inconclusive; leaving run untouched", "scan_run_id", aged.ID)
						} else {
							s.logger.Warn("unable to verify queued scan task; leaving run untouched", "scan_run_id", aged.ID, "error", inspErr)
						}
						continue
					}
					if exists {
						// Job is still legitimately queued/active in Asynq (deterministic or legacy ID); keep run intact.
						continue
					}
					recoverRes := tx.Exec(`
						UPDATE scan_runs
						SET status = 'failed'::scan_run_status,
						    error_message = 'Job scan terjadwal tidak ditemukan di antrean worker.',
						    finished_at = ?
						WHERE id = ?
						  AND status = 'queued'::scan_run_status
						  AND started_at IS NULL
						  AND (
						      schedule_id IS NOT NULL
						      OR EXISTS (
						          SELECT 1 FROM audit_logs al
						          WHERE al.resource_type = 'scan_run'
						            AND al.resource_id = scan_runs.id
						            AND al.action = 'schedule.dispatched'
						      )
						  )
					`, utcNow, aged.ID)
					if recoverRes.Error != nil {
						return recoverRes.Error
					}
					if recoverRes.RowsAffected > 0 {
						s.logger.Warn("recovered orphaned scheduled scan run missing from queue", "asset_id", sched.AssetID, "scan_run_id", aged.ID, "deterministic", aged.IsDeterministic)
					}
				}
			}

			// Skip cleanly if another fresh queued or running scan already exists for this asset.
			var hasActive bool
			if txErr := tx.Raw(`
				SELECT EXISTS(
					SELECT 1 FROM scan_runs
					WHERE asset_id = ? AND status IN ('queued', 'running')
				)
			`, sched.AssetID).Scan(&hasActive).Error; txErr != nil {
				return txErr
			}
			if hasActive {
				summary.Skipped++
				return tx.Model(&sched).Updates(map[string]any{
					"next_run_at": nextRun,
					"updated_at":  utcNow,
				}).Error
			}

			runID, idErr := uuid.NewV7()
			if idErr != nil {
				return idErr
			}
			if txErr := tx.Exec(`
				INSERT INTO scan_runs (
					id, asset_id, schedule_id, mode, profile, status, target_url, created_by, created_at
				) VALUES (?, ?, ?, 'black_box', ?::scan_profile, 'queued'::scan_run_status, ?, ?, ?)
			`, runID, sched.AssetID, sched.ID, sched.Profile, asset.BaseURL, sched.CreatedBy, utcNow).Error; txErr != nil {
				return txErr
			}
			if txErr := tx.Model(&sched).Updates(map[string]any{
				"last_run_at": utcNow,
				"next_run_at": nextRun,
				"updated_at":  utcNow,
			}).Error; txErr != nil {
				return txErr
			}
			_, usesDeterministicID := s.dispatcher.(idempotentDispatcher)
			if txErr := s.audit.RecordInTx(ctx, tx, auditlog.Entry{
				ActorID:      sched.CreatedBy,
				Action:       "schedule.dispatched",
				ResourceType: "scan_run",
				ResourceID:   &runID,
				Metadata: map[string]any{
					"profile":               sched.Profile,
					"status":                "queued",
					"environment":           asset.Environment,
					"deterministic_task_id": usesDeterministicID,
				},
			}); txErr != nil {
				return txErr
			}

			claimedRunID = runID
			shouldDispatch = true
			return nil
		})
		if err != nil {
			summary.Failed++
			s.logger.Error("schedule claim failed", "schedule_id", schedID, "error", err)
			dispatchErrs = append(dispatchErrs, err)
			continue
		}
		if !shouldDispatch {
			continue
		}

		payload := scan.JobPayload{ScanRunID: claimedRunID.String()}
		var dispErr error
		if idDisp, ok := s.dispatcher.(idempotentDispatcher); ok {
			_, dispErr = idDisp.DispatchWithID(ctx, scan.TaskScanRun, ScheduledTaskID(claimedRunID), payload)
		} else {
			_, dispErr = s.dispatcher.Dispatch(ctx, scan.TaskScanRun, payload)
		}
		if dispErr != nil {
			summary.Failed++
			s.logger.Error("schedule dispatch enqueue failed", "scan_run_id", claimedRunID, "error", dispErr)
			if markErr := s.markRunFailedDetached(claimedRunID, "Gagal memasukkan scan terjadwal ke antrean worker."); markErr != nil {
				s.logger.Error("schedule mark failed error", "scan_run_id", claimedRunID, "error", markErr)
				dispatchErrs = append(dispatchErrs, markErr)
			}
			continue
		}
		summary.Dispatched++
	}
	return summary, errors.Join(dispatchErrs...)
}

func (s *Service) markRunFailedDetached(runID uuid.UUID, msg string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res := s.db.WithContext(ctx).Exec(`
		UPDATE scan_runs
		SET status = 'failed'::scan_run_status, error_message = ?, finished_at = ?
		WHERE id = ? AND status = 'queued'::scan_run_status
	`, msg, s.now(), runID)
	if res.Error != nil {
		return res.Error
	}
	return nil
}

// StartLoop runs DispatchDue periodically until ctx is cancelled.
func (s *Service) StartLoop(ctx context.Context, interval time.Duration) {
	if interval < 10*time.Second {
		interval = time.Minute
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case t := <-ticker.C:
			res, err := s.DispatchDue(ctx, t.UTC())
			if err != nil {
				s.logger.Error("scheduler tick failed", "error", err)
			} else if res.Dispatched > 0 || res.Failed > 0 {
				s.logger.Info("scheduler tick completed", "checked", res.Checked, "dispatched", res.Dispatched, "skipped", res.Skipped, "failed", res.Failed)
			}
		}
	}
}
