package scan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/bmafazi/kedavra/apps/api/internal/modules/auditlog"
	"github.com/bmafazi/kedavra/apps/api/internal/platform/safefetch"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/apperror"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/pagination"
	"github.com/google/uuid"
	"github.com/hibiken/asynq"
	"gorm.io/gorm"
)

const (
	perCheckTimeout = 20 * time.Second
	cleanupTimeout  = 5 * time.Second
)

type Dispatcher interface {
	Dispatch(ctx context.Context, taskType string, payload any) (string, error)
}

type authProfileIDContextKey struct{}

type auditRecorder interface {
	RecordInTx(ctx context.Context, tx *gorm.DB, entry auditlog.Entry) error
}

// GreyBoxResolver validates and resolves a temporary encrypted auth profile in memory only.
type GreyBoxResolver interface {
	ValidateUsable(ctx context.Context, assetID, profileID uuid.UUID) error
	ResolveAuthHeader(ctx context.Context, assetID, profileID uuid.UUID) (headerName string, headerValue string, boundOrigin string, expiresAt time.Time, err error)
}

// Service manages HTTP scan triggers, listing, cancellation, and worker execution.
type Service struct {
	repo                 *Repository
	audit                auditRecorder
	dispatcher           Dispatcher
	client               HTTPFetcher
	checks               []ScannerCheck
	policy               ScanPolicy
	greybox              GreyBoxResolver
	logger               *slog.Logger
	now                  func() time.Time
	isFinalAttempt       func(ctx context.Context, err error) bool
	onCompleted          func(ctx context.Context, scanRunID uuid.UUID) (int, error)
	alertPermissionCheck func(ctx context.Context, userID uuid.UUID) (bool, error)
}

func (s *Service) WithGreyBoxResolver(resolver GreyBoxResolver) *Service {
	s.greybox = resolver
	return s
}

// WithOnCompleted registers a post-commit callback invoked strictly when a scan run
// transitions to completed (never on skipped/reprocessed/failed/cancelled runs).
func (s *Service) WithOnCompleted(hook func(ctx context.Context, scanRunID uuid.UUID) (int, error)) *Service {
	s.onCompleted = hook
	return s
}

// WithAlertPermissionCheck registers an RBAC checker for notifications.read so
// dashboard trend queries only return alerting history to authorized callers.
func (s *Service) WithAlertPermissionCheck(fn func(ctx context.Context, userID uuid.UUID) (bool, error)) *Service {
	s.alertPermissionCheck = fn
	return s
}

func NewService(
	repo *Repository,
	audit auditRecorder,
	dispatcher Dispatcher,
	client HTTPFetcher,
	checks []ScannerCheck,
	policy ScanPolicy,
	logger *slog.Logger,
) *Service {
	if logger == nil {
		logger = slog.Default()
	}
	return &Service{
		repo:           repo,
		audit:          audit,
		dispatcher:     dispatcher,
		client:         client,
		checks:         checks,
		policy:         policy,
		logger:         logger,
		now:            func() time.Time { return time.Now().UTC() },
		isFinalAttempt: defaultIsFinalAttempt,
	}
}

func (s *Service) Trigger(ctx context.Context, rawAssetID string, req TriggerScanRequest, actorID uuid.UUID, ipAddress string) (RunResponse, error) {
	assetID, err := parseUUID(rawAssetID, "ID asset harus berupa UUID valid.")
	if err != nil {
		return RunResponse{}, err
	}
	mode := strings.TrimSpace(req.Mode)
	if mode == "" {
		mode = ModeBlackBox
	}
	if mode != ModeBlackBox && mode != "grey_box" {
		return RunResponse{}, apperror.BadRequest("Mode pengujian ini belum tersedia pada tahap saat ini.")
	}
	var authProfileID uuid.UUID
	if mode == "grey_box" {
		if req.Profile != ProfilePassive && req.Profile != ProfileSafe {
			return RunResponse{}, apperror.BadRequest("Mode grey_box hanya diizinkan pada profil scan passive atau safe.")
		}
		if req.AuthProfileID == nil || strings.TrimSpace(*req.AuthProfileID) == "" {
			return RunResponse{}, apperror.BadRequest("Profil auth grey-box wajib dipilih untuk mode grey_box.")
		}
		var perr error
		authProfileID, perr = parseUUID(*req.AuthProfileID, "ID profil auth grey-box harus berupa UUID valid.")
		if perr != nil {
			return RunResponse{}, perr
		}
		if s.greybox == nil {
			return RunResponse{}, apperror.New(http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Layanan profil auth grey-box belum tersedia.", nil)
		}
		if err := s.greybox.ValidateUsable(ctx, assetID, authProfileID); err != nil {
			return RunResponse{}, err
		}
	}
	if s.dispatcher == nil {
		return RunResponse{}, apperror.New(http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Antrean scan belum tersedia.", nil)
	}

	now := s.now()
	runID, err := uuid.NewV7()
	if err != nil {
		return RunResponse{}, fmt.Errorf("generate scan run ID: %w", err)
	}

	var created ScanRun
	err = s.repo.WithinTxWithDB(ctx, func(txRepo *Repository, tx *gorm.DB) error {
		asset, txErr := txRepo.GetAssetForUpdate(ctx, assetID)
		if txErr != nil {
			return txErr
		}
		if policyErr := ValidateTargetAllowed(asset, req.Profile, s.policy); policyErr != nil {
			return apperror.New(http.StatusForbidden, apperror.CodeForbidden, policyErr.Error(), nil)
		}
		if req.Profile == ProfileStandard || req.Profile == ProfileActive {
			if nErr := ValidateNucleiAllowed(asset, req.Profile, s.policy); nErr != nil {
				return apperror.New(http.StatusForbidden, apperror.CodeForbidden, nErr.Error(), nil)
			}
		}
		if mode == "grey_box" {
			if transportErr := ValidateGreyBoxTransport(asset, s.policy); transportErr != nil {
				return apperror.New(http.StatusForbidden, apperror.CodeForbidden, transportErr.Error(), nil)
			}
		}
		active, txErr := txRepo.HasActiveScanForAsset(ctx, assetID)
		if txErr != nil {
			return txErr
		}
		if active {
			return ErrActiveScanExists
		}

		var createdBy *uuid.UUID
		if actorID != uuid.Nil {
			createdBy = &actorID
		}
		created, txErr = txRepo.CreateScanRun(ctx, ScanRun{
			ID:        runID,
			AssetID:   assetID,
			Mode:      mode,
			Profile:   req.Profile,
			Status:    RunStatusQueued,
			TargetURL: asset.BaseURL,
			CreatedBy: createdBy,
			CreatedAt: now,
		})
		if txErr != nil {
			return txErr
		}

		return s.recordAuditInTx(ctx, tx, actorID, "scan.started", assetID, ipAddress, map[string]any{
			"mode":        mode,
			"profile":     req.Profile,
			"status":      RunStatusQueued,
			"environment": asset.Environment,
		})
	})
	if err != nil {
		return RunResponse{}, mapError(err)
	}

	payload := JobPayload{ScanRunID: created.ID.String()}
	if authProfileID != uuid.Nil {
		payload.AuthProfileID = authProfileID.String()
	}
	if _, dispErr := s.dispatcher.Dispatch(ctx, TaskScanRun, payload); dispErr != nil {
		msg := "Gagal memasukkan job scan ke antrean worker."
		s.markFailedDetached(ctx, created.ID, msg)
		return RunResponse{}, apperror.New(http.StatusServiceUnavailable, "QUEUE_UNAVAILABLE", msg, nil)
	}

	return toRunResponse(created, nil), nil
}

func (s *Service) ListByAsset(ctx context.Context, rawAssetID string, params pagination.Params) ([]RunResponse, int64, error) {
	assetID, err := parseUUID(rawAssetID, "ID asset harus berupa UUID valid.")
	if err != nil {
		return nil, 0, err
	}
	if _, err := s.repo.GetAssetTarget(ctx, assetID); err != nil {
		return nil, 0, mapError(err)
	}
	rows, total, err := s.repo.ListScanRunsByAsset(ctx, assetID, params)
	if err != nil {
		return nil, 0, err
	}
	out := make([]RunResponse, 0, len(rows))
	for _, r := range rows {
		out = append(out, toRunResponse(r, nil))
	}
	return out, total, nil
}

func (s *Service) Get(ctx context.Context, rawID string) (RunResponse, error) {
	id, err := parseUUID(rawID, "ID scan harus berupa UUID valid.")
	if err != nil {
		return RunResponse{}, err
	}
	run, err := s.repo.GetScanRunByID(ctx, id)
	if err != nil {
		return RunResponse{}, mapError(err)
	}
	checks, err := s.repo.ListScanChecksByRun(ctx, run.ID)
	if err != nil {
		return RunResponse{}, err
	}
	return toRunResponse(run, checks), nil
}

func (s *Service) Cancel(ctx context.Context, rawID string, actorID uuid.UUID, ipAddress string) (RunResponse, error) {
	id, err := parseUUID(rawID, "ID scan harus berupa UUID valid.")
	if err != nil {
		return RunResponse{}, err
	}
	var updated ScanRun
	err = s.repo.WithinTxWithDB(ctx, func(txRepo *Repository, tx *gorm.DB) error {
		run, txErr := txRepo.GetScanRunForUpdate(ctx, id)
		if txErr != nil {
			return txErr
		}
		if run.Status != RunStatusQueued && run.Status != RunStatusRunning {
			return ErrScanNotCancellable
		}
		prevStatus := run.Status
		now := s.now()
		msg := "Scan dibatalkan oleh pengguna."
		if txErr = txRepo.MarkScanRunCancelled(ctx, id, msg, now); txErr != nil {
			return txErr
		}
		updated, txErr = txRepo.GetScanRunByID(ctx, id)
		if txErr != nil {
			return txErr
		}
		return s.recordAuditInTx(ctx, tx, actorID, "scan.cancelled", run.AssetID, ipAddress, map[string]any{
			"profile":         run.Profile,
			"mode":            run.Mode,
			"previous_status": prevStatus,
			"new_status":      RunStatusCancelled,
		})
	})
	if err != nil {
		return RunResponse{}, mapError(err)
	}
	return toRunResponse(updated, nil), nil
}

// WorkerHandler adapts Execute for Asynq registration under TaskScanRun.
func (s *Service) WorkerHandler() asynq.HandlerFunc {
	return func(ctx context.Context, task *asynq.Task) error {
		var payload JobPayload
		if err := json.Unmarshal(task.Payload(), &payload); err != nil {
			return fmt.Errorf("invalid scan payload: %w", asynq.SkipRetry)
		}
		runID, err := uuid.Parse(strings.TrimSpace(payload.ScanRunID))
		if err != nil {
			return fmt.Errorf("invalid scan_run_id: %w", asynq.SkipRetry)
		}
		if strings.TrimSpace(payload.AuthProfileID) != "" {
			ctx = context.WithValue(ctx, authProfileIDContextKey{}, strings.TrimSpace(payload.AuthProfileID))
		}
		err = s.Execute(ctx, runID)
		if err != nil && s.isFinalAttempt(ctx, err) {
			s.markFailedDetached(ctx, runID, "Scan gagal setelah batas percobaan ulang habis.")
		}
		return err
	}
}

// Execute runs all registered checks for a queued scan run, re-verifying target authorization
// inside the worker before issuing any network request (anti-TOCTOU).
func (s *Service) Execute(ctx context.Context, runID uuid.UUID) error {
	var run ScanRun
	var asset AssetTarget
	var skip bool
	var permanentFailMsg string

	err := s.repo.WithinTxWithDB(ctx, func(txRepo *Repository, tx *gorm.DB) error {
		loadedRun, txErr := txRepo.GetScanRunByID(ctx, runID)
		if txErr != nil {
			return txErr
		}
		asset, txErr = txRepo.GetAssetForUpdate(ctx, loadedRun.AssetID)
		if txErr != nil {
			permanentFailMsg = "Asset target sudah tidak ditemukan."
			_ = txRepo.MarkScanRunFailed(ctx, runID, permanentFailMsg, s.now())
			return nil
		}
		run, txErr = txRepo.GetScanRunForUpdate(ctx, runID)
		if txErr != nil {
			return txErr
		}
		if run.Status == RunStatusCancelled || run.Status == RunStatusCompleted || run.Status == RunStatusFailed {
			skip = true
			return nil
		}
		if asset.BaseURL != run.TargetURL {
			permanentFailMsg = "Target website berubah saat scan dalam antrean."
			return txRepo.MarkScanRunFailed(ctx, runID, permanentFailMsg, s.now())
		}
		if policyErr := ValidateTargetAllowed(asset, run.Profile, s.policy); policyErr != nil {
			permanentFailMsg = policyErr.Error()
			return txRepo.MarkScanRunFailed(ctx, runID, permanentFailMsg, s.now())
		}
		now := s.now()
		if run.StartedAt == nil {
			run.StartedAt = &now
		}
		run.Status = RunStatusRunning
		return txRepo.UpdateScanRun(ctx, run)
	})
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return fmt.Errorf("scan run not found: %w", asynq.SkipRetry)
		}
		return err
	}
	if skip {
		return nil
	}
	if permanentFailMsg != "" {
		return fmt.Errorf("scan authorization failed: %s: %w", permanentFailMsg, asynq.SkipRetry)
	}

	var gbAuthID uuid.UUID
	var gbHeaderName, gbHeaderValue string
	var gbExpiresAt time.Time
	var gbSecrets []string
	var gbBoundOrigin string
	if run.Mode == "grey_box" {
		if transportErr := ValidateGreyBoxTransport(asset, s.policy); transportErr != nil {
			s.markFailedDetached(ctx, run.ID, transportErr.Error())
			return fmt.Errorf("greybox transport rejected: %w", asynq.SkipRetry)
		}
		rawAuthID, _ := ctx.Value(authProfileIDContextKey{}).(string)
		var perr error
		gbAuthID, perr = uuid.Parse(strings.TrimSpace(rawAuthID))
		if perr != nil || s.greybox == nil {
			s.markFailedDetached(ctx, run.ID, "Profil auth grey-box tidak tersedia atau tidak valid.")
			return fmt.Errorf("greybox profile unavailable: %w", asynq.SkipRetry)
		}
		gbHeaderName, gbHeaderValue, gbBoundOrigin, gbExpiresAt, perr = s.greybox.ResolveAuthHeader(ctx, asset.ID, gbAuthID)
		if perr != nil {
			s.markFailedDetached(ctx, run.ID, "Profil auth grey-box tidak aktif, kedaluwarsa, atau gagal didekripsi.")
			return fmt.Errorf("greybox auth resolution failed: %w", asynq.SkipRetry)
		}
		gbSecrets = extractSecretCandidates(gbHeaderValue)
	}

	keywordRules, kwErr := s.repo.ListActiveKeywordRules(ctx)
	keywordRulesErr := false
	if kwErr != nil {
		keywordRulesErr = true
		s.logger.Warn("failed to load active keyword rules for scan", "scan_run_id", run.ID, "error", kwErr)
	}
	var approvedBaseline *PageBaseline
	baselineErr := false
	if b, bErr := s.repo.GetApprovedPageBaseline(ctx, asset.ID, baselinePagePath(run.TargetURL)); bErr != nil {
		if !errors.Is(bErr, ErrNotFound) {
			baselineErr = true
			s.logger.Warn("failed to load approved baseline for scan", "scan_run_id", run.ID, "error", bErr)
		}
	} else {
		approvedBaseline = &b
	}

	var resolvedIP *string
	var completedCheckKeys []string
	seenFindingIDs := make([]uuid.UUID, 0)

	for _, chk := range s.checks {
		if !chk.SupportsProfile(run.Profile) {
			continue
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		current, gErr := s.repo.GetScanRunByID(ctx, run.ID)
		if gErr != nil {
			return gErr
		}
		if current.Status == RunStatusCancelled {
			return nil
		}

		checkTimeout := perCheckTimeout
		if run.Mode == "grey_box" {
			// Re-verify profile is still active and unexpired before every check.
			var rerr error
			gbHeaderName, gbHeaderValue, gbBoundOrigin, gbExpiresAt, rerr = s.greybox.ResolveAuthHeader(ctx, asset.ID, gbAuthID)
			if rerr != nil {
				s.markFailedDetached(ctx, run.ID, "Profil auth grey-box menjadi nonaktif atau kedaluwarsa saat scan berjalan.")
				return fmt.Errorf("greybox auth expired or deactivated mid-scan: %w", asynq.SkipRetry)
			}
			gbSecrets = extractSecretCandidates(gbHeaderValue)
			remaining := time.Until(gbExpiresAt)
			if remaining <= 0 {
				s.markFailedDetached(ctx, run.ID, "Profil auth grey-box sudah kedaluwarsa saat scan berjalan.")
				return fmt.Errorf("greybox auth expired before check: %w", asynq.SkipRetry)
			}
			if remaining < checkTimeout {
				checkTimeout = remaining
			}
		}
		if chk.Key() == CheckKeyNucleiCurated {
			var preOK bool
			var preFailMsg string
			preErr := s.repo.WithinTxWithDB(ctx, func(txRepo *Repository, _ *gorm.DB) error {
				var txErr error
				asset, _, preOK, preFailMsg, txErr = s.ensureRunValidTx(ctx, txRepo, asset.ID, run.ID)
				return txErr
			})
			if preErr != nil {
				return preErr
			}
			if !preOK {
				if preFailMsg != "" {
					return fmt.Errorf("nuclei pre-launch authorization failed: %s: %w", preFailMsg, asynq.SkipRetry)
				}
				return nil
			}
		}
		start := time.Now()
		checkCtx, cancel := context.WithTimeout(ctx, checkTimeout)
		checkCtx = safefetch.WithRedirectPolicy(checkCtx, safefetch.RedirectPolicy{SameOriginOnly: true})
		if gbHeaderName != "" && gbHeaderValue != "" {
			checkCtx = safefetch.WithSameOriginAuthHeader(checkCtx, gbHeaderName, gbHeaderValue, gbBoundOrigin)
		}
		res := chk.Run(checkCtx, CheckInput{
			Asset:             asset,
			ScanRun:           run,
			Client:            s.client,
			KeywordRules:      keywordRules,
			KeywordRulesError: keywordRulesErr,
			ApprovedBaseline:  approvedBaseline,
			BaselineError:     baselineErr,
		})
		cancel()
		durationMs := int(time.Since(start).Milliseconds())
		if durationMs < 0 {
			durationMs = 0
		}
		if len(gbSecrets) > 0 {
			res = redactCheckResultSecrets(res, gbSecrets)
		}

		// Re-validate run status, target URL, and authorization inside a locked transaction
		// before persisting check output or any finding/occurrence.
		var aborted bool
		var authFailMsg string
		var checkFindingIDs []uuid.UUID
		persistErr := s.repo.WithinTxWithDB(ctx, func(txRepo *Repository, _ *gorm.DB) error {
			var ok bool
			var txErr error
			_, _, ok, authFailMsg, txErr = s.ensureRunValidTx(ctx, txRepo, asset.ID, run.ID)
			if txErr != nil {
				return txErr
			}
			if !ok {
				aborted = true
				return nil
			}

			checkID, idErr := uuid.NewV7()
			if idErr != nil {
				return fmt.Errorf("generate check ID: %w", idErr)
			}
			var summaryPtr *string
			if res.Summary != "" {
				sum := res.Summary
				summaryPtr = &sum
			}
			if _, err := txRepo.UpsertScanCheck(ctx, ScanCheck{
				ID:         checkID,
				ScanRunID:  run.ID,
				CheckKey:   chk.Key(),
				Status:     res.Status,
				DurationMs: durationMs,
				Summary:    summaryPtr,
				Details:    res.Details,
				CreatedAt:  s.now(),
			}); err != nil {
				return err
			}
			if chk.Key() == CheckKeyTechFingerprint && len(res.Details) > 0 {
				var fpPayload struct {
					Detected []DetectedTechnology `json:"detected"`
				}
				if json.Unmarshal(res.Details, &fpPayload) == nil && len(fpPayload.Detected) > 0 {
					if uErr := txRepo.UpsertAssetTechnologies(ctx, asset.ID, fpPayload.Detected, s.now()); uErr != nil {
						return uErr
					}
				}
			}

			for _, cand := range res.Findings {
				finding, _, uErr := txRepo.upsertFindingAndOccurrence(ctx, UpsertFindingInput{
					AssetID:          asset.ID,
					ScanRunID:        run.ID,
					CheckKey:         chk.Key(),
					RuleCode:         cand.RuleCode,
					Category:         cand.Category,
					Severity:         cand.Severity,
					Source:           SourceAutomated,
					DetectionMode:    run.Mode,
					Title:            cand.Title,
					SummaryPlain:     cand.SummaryPlain,
					ImpactPlain:      cand.ImpactPlain,
					RemediationSteps: cand.RemediationSteps,
					OWASPCategory:    cand.OWASPCategory,
					CWEID:            cand.CWEID,
					AffectedURL:      cand.AffectedURL,
					Location:         cand.Location,
					EvidenceRedacted: cand.EvidenceRedacted,
					DetectedAt:       s.now(),
				})
				if uErr != nil {
					return uErr
				}
				checkFindingIDs = append(checkFindingIDs, finding.ID)
			}
			return nil
		})
		if persistErr != nil {
			return persistErr
		}
		if aborted {
			if authFailMsg != "" {
				return fmt.Errorf("scan invalidated during execution: %s: %w", authFailMsg, asynq.SkipRetry)
			}
			return nil
		}

		if resolvedIP == nil && res.ResolvedIP != "" {
			ip := res.ResolvedIP
			if len(ip) > 45 {
				ip = ip[:45]
			}
			resolvedIP = &ip
		}
		if res.Status == CheckStatusPassed || res.Status == CheckStatusWarning || res.Status == CheckStatusFailed {
			completedCheckKeys = append(completedCheckKeys, chk.Key())
		}
		seenFindingIDs = append(seenFindingIDs, checkFindingIDs...)
	}

	var finalAuthFailMsg string
	var transitionedCompleted bool
	commitErr := s.repo.WithinTxWithDB(ctx, func(txRepo *Repository, tx *gorm.DB) error {
		lockedAsset, lockedRun, ok, failMsg, txErr := s.ensureRunValidTx(ctx, txRepo, asset.ID, run.ID)
		if txErr != nil {
			return txErr
		}
		if !ok {
			finalAuthFailMsg = failMsg
			return nil
		}

		now := s.now()
		if len(completedCheckKeys) > 0 {
			if txErr = txRepo.ResolveMissingFindingsForChecks(ctx, lockedAsset.ID, completedCheckKeys, seenFindingIDs, now); txErr != nil {
				return txErr
			}
		}

		counts, txErr := txRepo.CountActiveFindingsBySeverity(ctx, lockedAsset.ID)
		if txErr != nil {
			return txErr
		}
		score := CalculateHealthScore(counts)
		lockedRun.Status = RunStatusCompleted
		lockedRun.ResolvedIP = resolvedIP
		lockedRun.HealthScore = &score
		lockedRun.CriticalCount = counts.Critical
		lockedRun.HighCount = counts.High
		lockedRun.MediumCount = counts.Medium
		lockedRun.LowCount = counts.Low
		lockedRun.InfoCount = counts.Info
		lockedRun.FinishedAt = &now
		if txErr = txRepo.UpdateScanRun(ctx, lockedRun); txErr != nil {
			return txErr
		}
		transitionedCompleted = true
		if lockedAsset.BaseURL == lockedRun.TargetURL {
			if txErr = txRepo.UpdateAssetHealth(ctx, lockedAsset.ID, score, now); txErr != nil {
				return txErr
			}
		}
		return s.recordAuditInTx(ctx, tx, uuid.Nil, "scan.completed", lockedAsset.ID, "", map[string]any{
			"profile":        lockedRun.Profile,
			"mode":           lockedRun.Mode,
			"status":         RunStatusCompleted,
			"health_score":   score,
			"findings_count": counts.Critical + counts.High + counts.Medium + counts.Low + counts.Info,
		})
	})
	if commitErr != nil {
		return commitErr
	}
	if finalAuthFailMsg != "" {
		return fmt.Errorf("scan invalidated before completion: %s: %w", finalAuthFailMsg, asynq.SkipRetry)
	}
	if transitionedCompleted && s.onCompleted != nil {
		if _, hookErr := s.onCompleted(ctx, runID); hookErr != nil {
			s.logger.Error("post-scan notification enqueue failed", "scan_run_id", runID, "error", hookErr)
		}
	}
	return nil
}

func (s *Service) ensureRunValidTx(ctx context.Context, txRepo *Repository, assetID, runID uuid.UUID) (AssetTarget, ScanRun, bool, string, error) {
	lockedAsset, txErr := txRepo.GetAssetForUpdate(ctx, assetID)
	if txErr != nil {
		if errors.Is(txErr, ErrNotFound) {
			msg := "Asset target sudah tidak ditemukan."
			_ = txRepo.MarkScanRunFailed(ctx, runID, msg, s.now())
			return AssetTarget{}, ScanRun{}, false, msg, nil
		}
		return AssetTarget{}, ScanRun{}, false, "", txErr
	}
	lockedRun, txErr := txRepo.GetScanRunForUpdate(ctx, runID)
	if txErr != nil {
		return AssetTarget{}, ScanRun{}, false, "", txErr
	}
	if lockedRun.Status != RunStatusRunning {
		return lockedAsset, lockedRun, false, "", nil
	}
	if lockedAsset.BaseURL != lockedRun.TargetURL {
		msg := "Target website berubah saat scan berjalan."
		if err := txRepo.MarkScanRunFailed(ctx, runID, msg, s.now()); err != nil {
			return AssetTarget{}, ScanRun{}, false, "", err
		}
		return lockedAsset, lockedRun, false, msg, nil
	}
	if lockedRun.Profile == ProfileStandard || lockedRun.Profile == ProfileActive {
		if nErr := ValidateNucleiAllowed(lockedAsset, lockedRun.Profile, s.policy); nErr != nil {
			msg := nErr.Error()
			if err := txRepo.MarkScanRunFailed(ctx, runID, msg, s.now()); err != nil {
				return AssetTarget{}, ScanRun{}, false, "", err
			}
			return AssetTarget{}, lockedRun, false, msg, nil
		}
	}
	if policyErr := ValidateTargetAllowed(lockedAsset, lockedRun.Profile, s.policy); policyErr != nil {
		msg := policyErr.Error()
		if err := txRepo.MarkScanRunFailed(ctx, runID, msg, s.now()); err != nil {
			return AssetTarget{}, ScanRun{}, false, "", err
		}
		return lockedAsset, lockedRun, false, msg, nil
	}
	return lockedAsset, lockedRun, true, "", nil
}

func (s *Service) markFailedDetached(ctx context.Context, runID uuid.UUID, msg string) {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
	defer cancel()
	if err := s.repo.MarkScanRunFailed(cleanupCtx, runID, msg, s.now()); err != nil {
		s.logger.Error("failed to mark scan run as failed during cleanup", "scan_run_id", runID, "error", err)
	}
}

func defaultIsFinalAttempt(ctx context.Context, err error) bool {
	if errors.Is(err, asynq.SkipRetry) {
		return true
	}
	retried, ok1 := asynq.GetRetryCount(ctx)
	maxRetry, ok2 := asynq.GetMaxRetry(ctx)
	return ok1 && ok2 && retried >= maxRetry
}

func (s *Service) recordAuditInTx(ctx context.Context, tx *gorm.DB, actorID uuid.UUID, action string, resourceID uuid.UUID, ip string, meta map[string]any) error {
	if s.audit == nil {
		return nil
	}
	var actorPtr *uuid.UUID
	if actorID != uuid.Nil {
		actorPtr = &actorID
	}
	return s.audit.RecordInTx(ctx, tx, auditlog.Entry{
		ActorID:      actorPtr,
		Action:       action,
		ResourceType: "asset",
		ResourceID:   &resourceID,
		Metadata:     meta,
		IPAddress:    ip,
	})
}

func parseUUID(raw, msg string) (uuid.UUID, error) {
	id, err := uuid.Parse(strings.TrimSpace(raw))
	if err != nil {
		return uuid.Nil, apperror.BadRequest(msg)
	}
	return id, nil
}

func mapError(err error) error {
	switch {
	case errors.Is(err, ErrNotFound):
		return apperror.New(http.StatusNotFound, apperror.CodeNotFound, "Data scan atau website tidak ditemukan.", nil)
	case errors.Is(err, ErrActiveScanExists):
		return apperror.New(http.StatusConflict, apperror.CodeConflict, "Scan untuk website ini sedang berjalan atau dalam antrean.", nil)
	case errors.Is(err, ErrScanNotCancellable):
		return apperror.New(http.StatusConflict, apperror.CodeConflict, "Scan sudah selesai atau dibatalkan.", nil)
	default:
		return err
	}
}

func extractSecretCandidates(headerValue string) []string {
	trimmed := strings.TrimSpace(headerValue)
	if trimmed == "" {
		return nil
	}
	seen := map[string]struct{}{}
	add := func(s string) {
		if s == "" {
			return
		}
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
		}
	}
	add(trimmed)
	if strings.HasPrefix(strings.ToLower(trimmed), "bearer ") {
		token := strings.TrimSpace(trimmed[7:])
		add(token)
		if esc := url.QueryEscape(token); esc != token {
			add(esc)
		}
	}
	// Include cookie pairs and individual values (including short components >= 2 chars).
	for _, part := range strings.Split(trimmed, ";") {
		kv := strings.TrimSpace(part)
		add(kv)
		if _, val, ok := strings.Cut(kv, "="); ok {
			v := strings.TrimSpace(val)
			if len(v) >= 2 {
				add(v)
				if esc := url.QueryEscape(v); esc != v {
					add(esc)
				}
			}
		}
	}
	if esc := url.QueryEscape(trimmed); esc != trimmed {
		add(esc)
	}
	out := make([]string, 0, len(seen))
	for s := range seen {
		out = append(out, s)
	}
	// Replace longest candidates first so composite headers collapse cleanly to [REDACTED].
	sort.Slice(out, func(i, j int) bool {
		if len(out[i]) != len(out[j]) {
			return len(out[i]) > len(out[j])
		}
		return out[i] < out[j]
	})
	return out
}

func redactSecretString(input string, secrets []string) string {
	out := input
	for _, s := range secrets {
		if s != "" && strings.Contains(out, s) {
			out = strings.ReplaceAll(out, s, "[REDACTED]")
		}
	}
	return out
}

func redactJSONValue(v any, secrets []string) any {
	switch val := v.(type) {
	case string:
		return redactSecretString(val, secrets)
	case []any:
		out := make([]any, len(val))
		for i, item := range val {
			out[i] = redactJSONValue(item, secrets)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(val))
		for k, item := range val {
			out[redactSecretString(k, secrets)] = redactJSONValue(item, secrets)
		}
		return out
	default:
		return v
	}
}

func redactSecretBytes(raw json.RawMessage, secrets []string) json.RawMessage {
	if len(raw) == 0 {
		return raw
	}
	var decoded any
	if err := json.Unmarshal(raw, &decoded); err == nil {
		cleaned := redactJSONValue(decoded, secrets)
		if encoded, merr := json.Marshal(cleaned); merr == nil {
			return json.RawMessage(encoded)
		}
	}
	return json.RawMessage(redactSecretString(string(raw), secrets))
}

func redactCheckResultSecrets(res CheckResult, secrets []string) CheckResult {
	res.Summary = redactSecretString(res.Summary, secrets)
	res.Details = redactSecretBytes(res.Details, secrets)
	for i := range res.Findings {
		f := &res.Findings[i]
		f.Title = redactSecretString(f.Title, secrets)
		f.SummaryPlain = redactSecretString(f.SummaryPlain, secrets)
		f.ImpactPlain = redactSecretString(f.ImpactPlain, secrets)
		f.RemediationSteps = redactSecretString(f.RemediationSteps, secrets)
		if f.AffectedURL != nil {
			red := redactSecretString(*f.AffectedURL, secrets)
			f.AffectedURL = &red
		}
		if f.Location != "" {
			f.Location = redactSecretString(f.Location, secrets)
		}
		f.EvidenceRedacted = redactSecretBytes(f.EvidenceRedacted, secrets)
	}
	return res
}
