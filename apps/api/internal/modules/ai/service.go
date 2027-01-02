package ai

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/bmafazi/kedavra/apps/api/internal/modules/auditlog"
	platformai "github.com/bmafazi/kedavra/apps/api/internal/platform/ai"
	platformqueue "github.com/bmafazi/kedavra/apps/api/internal/platform/queue"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/apperror"
	"github.com/google/uuid"
	"github.com/hibiken/asynq"
	"gorm.io/gorm"
)

const cleanupTimeout = 5 * time.Second

type Dispatcher interface {
	DispatchTo(ctx context.Context, queueName, taskType string, payload any, timeout time.Duration) (string, error)
}

type ChatClient interface {
	Enabled() bool
	Model() string
	Chat(ctx context.Context, systemPrompt, userPrompt string) (platformai.ChatResult, error)
}

type auditRecorder interface {
	RecordInTx(ctx context.Context, tx *gorm.DB, entry auditlog.Entry) error
}

type JobPayload struct {
	AnalysisID string `json:"analysis_id"`
}

type RequestAnalysisInput struct {
	Kind string `json:"kind" validate:"omitempty,oneof=finding_explain judol_second_opinion"`
}

type AnalysisResponse struct {
	ID                    uuid.UUID       `json:"id"`
	Kind                  string          `json:"kind"`
	Status                string          `json:"status"`
	FindingID             *uuid.UUID      `json:"finding_id"`
	ScanRunID             *uuid.UUID      `json:"scan_run_id"`
	Provider              string          `json:"provider"`
	ModelName             string          `json:"model_name"`
	PromptVersion         string          `json:"prompt_version"`
	Verdict               *string         `json:"verdict"`
	Confidence            *float64        `json:"confidence"`
	SummaryPlain          *string         `json:"summary_plain"`
	RemediationSuggestion *string         `json:"remediation_suggestion"`
	StructuredOutput      json.RawMessage `json:"structured_output"`
	InputTokens           *int            `json:"input_tokens"`
	OutputTokens          *int            `json:"output_tokens"`
	DurationMs            *int            `json:"duration_ms"`
	ErrorMessage          *string         `json:"error_message"`
	RequestedBy           *uuid.UUID      `json:"requested_by"`
	CreatedAt             time.Time       `json:"created_at"`
	FinishedAt            *time.Time      `json:"finished_at"`
}

type Service struct {
	repo       *Repository
	audit      auditRecorder
	dispatcher Dispatcher
	client     ChatClient
	timeout    time.Duration
	logger     *slog.Logger
}

func NewService(
	repo *Repository,
	audit auditRecorder,
	dispatcher Dispatcher,
	client ChatClient,
	timeout time.Duration,
	logger *slog.Logger,
) *Service {
	if timeout <= 0 {
		timeout = platformai.DefaultTimeout
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &Service{
		repo:       repo,
		audit:      audit,
		dispatcher: dispatcher,
		client:     client,
		timeout:    timeout,
		logger:     logger,
	}
}

func (s *Service) AIEnabled() bool {
	return s.client != nil && s.client.Enabled()
}

func (s *Service) RequestForFinding(ctx context.Context, findingIDStr string, req RequestAnalysisInput, actorID uuid.UUID, ipAddress string) (AnalysisResponse, error) {
	findingID, err := uuid.Parse(strings.TrimSpace(findingIDStr))
	if err != nil {
		return AnalysisResponse{}, apperror.BadRequest("ID temuan tidak valid.")
	}
	kind := strings.TrimSpace(req.Kind)
	if kind == "" {
		kind = KindFindingExplain
	}
	if kind != KindFindingExplain && kind != KindJudolSecondOpinion {
		return AnalysisResponse{}, apperror.BadRequest("Jenis analisis AI tidak didukung untuk temuan.")
	}
	if _, err := s.repo.LoadFindingContext(ctx, findingID); err != nil {
		if errors.Is(err, ErrNotFound) {
			return AnalysisResponse{}, apperror.NotFound("Temuan tidak ditemukan.")
		}
		return AnalysisResponse{}, apperror.Internal(err)
	}
	return s.createAndDispatch(ctx, kind, &findingID, nil, actorID, ipAddress)
}

func (s *Service) RequestForScan(ctx context.Context, scanRunIDStr string, req RequestAnalysisInput, actorID uuid.UUID, ipAddress string) (AnalysisResponse, error) {
	scanRunID, err := uuid.Parse(strings.TrimSpace(scanRunIDStr))
	if err != nil {
		return AnalysisResponse{}, apperror.BadRequest("ID scan tidak valid.")
	}
	kind := strings.TrimSpace(req.Kind)
	if kind == "" {
		kind = KindJudolSecondOpinion
	}
	if kind != KindJudolSecondOpinion {
		return AnalysisResponse{}, apperror.BadRequest("Jenis analisis AI untuk scan hanya mendukung judol_second_opinion.")
	}
	if _, err := s.repo.LoadScanContext(ctx, scanRunID); err != nil {
		if errors.Is(err, ErrNotFound) {
			return AnalysisResponse{}, apperror.NotFound("Riwayat scan tidak ditemukan.")
		}
		return AnalysisResponse{}, apperror.Internal(err)
	}
	return s.createAndDispatch(ctx, kind, nil, &scanRunID, actorID, ipAddress)
}

func (s *Service) createAndDispatch(ctx context.Context, kind string, findingID, scanRunID *uuid.UUID, actorID uuid.UUID, ipAddress string) (AnalysisResponse, error) {
	id, err := uuid.NewV7()
	if err != nil {
		return AnalysisResponse{}, apperror.Internal(err)
	}
	now := time.Now().UTC()
	promptVersion := platformai.PromptVersionFindingExplain
	if kind == KindJudolSecondOpinion {
		promptVersion = platformai.PromptVersionJudolOpinion
	}
	modelName := platformai.DefaultOllamaModel
	if s.client != nil && strings.TrimSpace(s.client.Model()) != "" {
		modelName = s.client.Model()
	}

	row := Analysis{
		ID:               id,
		Kind:             kind,
		Status:           StatusQueued,
		FindingID:        findingID,
		ScanRunID:        scanRunID,
		Provider:         "ollama",
		ModelName:        modelName,
		PromptVersion:    promptVersion,
		StructuredOutput: json.RawMessage(`{}`),
		RequestedBy:      &actorID,
		CreatedAt:        now,
	}

	enabled := s.AIEnabled()
	auditAction := "ai_analysis.requested"
	if !enabled {
		msg := "AI lokal (Ollama) belum diaktifkan (AI_ENABLED=false). Analisis dilewati tanpa mengganggu hasil scan."
		row.Status = StatusSkipped
		row.ErrorMessage = &msg
		row.FinishedAt = &now
		auditAction = "ai_analysis.skipped"
	}

	var created Analysis
	err = s.repo.WithinTxWithDB(ctx, func(txRepo *Repository, tx *gorm.DB) error {
		var createErr error
		created, createErr = txRepo.Create(ctx, row)
		if createErr != nil {
			return createErr
		}
		if s.audit != nil {
			resourceID := created.ID
			if auditErr := s.audit.RecordInTx(ctx, tx, auditlog.Entry{
				ActorID:      &actorID,
				Action:       auditAction,
				ResourceType: "ai_analysis",
				ResourceID:   &resourceID,
				IPAddress:    ipAddress,
				Metadata: map[string]any{
					"provider": "ollama",
					"status":   created.Status,
				},
			}); auditErr != nil {
				return auditErr
			}
		}
		return nil
	})
	if err != nil {
		return AnalysisResponse{}, apperror.Internal(err)
	}

	if !enabled {
		return toResponse(created), nil
	}

	if s.dispatcher == nil {
		s.markFailedDetached(ctx, created.ID, "Antrean worker AI belum tersedia.")
		return AnalysisResponse{}, apperror.New(http.StatusServiceUnavailable, "QUEUE_UNAVAILABLE", "Antrean worker AI belum tersedia.", nil)
	}

	jobTimeout := s.timeout + 15*time.Second
	if _, dispErr := s.dispatcher.DispatchTo(ctx, platformqueue.AIName, TaskAIAnalyze, JobPayload{AnalysisID: created.ID.String()}, jobTimeout); dispErr != nil {
		msg := "Gagal memasukkan job analisis AI ke antrean worker."
		s.markFailedDetached(ctx, created.ID, msg)
		return AnalysisResponse{}, apperror.New(http.StatusServiceUnavailable, "QUEUE_UNAVAILABLE", msg, nil)
	}

	return toResponse(created), nil
}

func (s *Service) ListByFinding(ctx context.Context, findingIDStr string) ([]AnalysisResponse, error) {
	findingID, err := uuid.Parse(strings.TrimSpace(findingIDStr))
	if err != nil {
		return nil, apperror.BadRequest("ID temuan tidak valid.")
	}
	if _, err := s.repo.LoadFindingContext(ctx, findingID); err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, apperror.NotFound("Temuan tidak ditemukan.")
		}
		return nil, apperror.Internal(err)
	}
	rows, err := s.repo.ListByFinding(ctx, findingID)
	if err != nil {
		return nil, apperror.Internal(err)
	}
	out := make([]AnalysisResponse, 0, len(rows))
	for _, row := range rows {
		out = append(out, toResponse(row))
	}
	return out, nil
}

func (s *Service) ListByScanRun(ctx context.Context, scanRunIDStr string) ([]AnalysisResponse, error) {
	scanRunID, err := uuid.Parse(strings.TrimSpace(scanRunIDStr))
	if err != nil {
		return nil, apperror.BadRequest("ID scan tidak valid.")
	}
	if _, err := s.repo.LoadScanContext(ctx, scanRunID); err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, apperror.NotFound("Riwayat scan tidak ditemukan.")
		}
		return nil, apperror.Internal(err)
	}
	rows, err := s.repo.ListByScanRun(ctx, scanRunID)
	if err != nil {
		return nil, apperror.Internal(err)
	}
	out := make([]AnalysisResponse, 0, len(rows))
	for _, row := range rows {
		out = append(out, toResponse(row))
	}
	return out, nil
}

func (s *Service) Get(ctx context.Context, idStr string) (AnalysisResponse, error) {
	id, err := uuid.Parse(strings.TrimSpace(idStr))
	if err != nil {
		return AnalysisResponse{}, apperror.BadRequest("ID analisis AI tidak valid.")
	}
	row, err := s.repo.GetByID(ctx, id)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return AnalysisResponse{}, apperror.NotFound("Analisis AI tidak ditemukan.")
		}
		return AnalysisResponse{}, apperror.Internal(err)
	}
	return toResponse(row), nil
}

// WorkerHandler processes queued AI analysis tasks strictly as read-only annotations.
// It never updates findings.status and never executes tools or target requests.
func (s *Service) WorkerHandler() func(context.Context, *asynq.Task) error {
	return func(ctx context.Context, task *asynq.Task) error {
		var payload JobPayload
		if err := json.Unmarshal(task.Payload(), &payload); err != nil {
			return fmt.Errorf("invalid ai job payload: %w", asynq.SkipRetry)
		}
		analysisID, err := uuid.Parse(strings.TrimSpace(payload.AnalysisID))
		if err != nil {
			return fmt.Errorf("invalid ai analysis id: %w", asynq.SkipRetry)
		}
		row, err := s.repo.GetByID(ctx, analysisID)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				return nil
			}
			return err
		}
		if row.Status != StatusQueued && row.Status != StatusRunning {
			return nil
		}
		if !s.AIEnabled() {
			s.markFailedDetached(ctx, row.ID, "AI lokal (Ollama) nonaktif saat job diproses.")
			return fmt.Errorf("ollama disabled: %w", asynq.SkipRetry)
		}

		ok, err := s.repo.MarkRunning(ctx, row.ID)
		if err != nil {
			return err
		}
		if !ok {
			return nil
		}

		systemPrompt, userPrompt, err := s.buildPrompt(ctx, row)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				s.markFailedDetached(ctx, row.ID, "Data sumber temuan atau scan tidak ditemukan.")
				return fmt.Errorf("source not found: %w", asynq.SkipRetry)
			}
			s.handleRetryableError(ctx, row.ID, "Gagal menyiapkan data analisis AI.")
			return err
		}

		callCtx, cancel := context.WithTimeout(ctx, s.timeout)
		defer cancel()

		res, err := s.client.Chat(callCtx, systemPrompt, userPrompt)
		if err != nil {
			if errors.Is(err, platformai.ErrDisabled) || errors.Is(err, platformai.ErrRedirectRejected) {
				s.markFailedDetached(ctx, row.ID, "Permintaan ke layanan Ollama ditolak oleh kebijakan keamanan.")
				return fmt.Errorf("ollama rejected: %w", asynq.SkipRetry)
			}
			if errors.Is(err, platformai.ErrInvalidOutput) {
				s.markFailedDetached(ctx, row.ID, "Respons Ollama tidak sesuai format JSON yang diharapkan.")
				return fmt.Errorf("ollama invalid envelope: %w", asynq.SkipRetry)
			}
			s.handleRetryableError(ctx, row.ID, "Layanan Ollama sedang offline atau gagal merespons.")
			return err
		}

		updates, err := buildCompletionUpdates(row.Kind, res)
		if err != nil {
			s.markFailedDetached(ctx, row.ID, "Output AI tidak lulus validasi schema ketat dan tidak disimpan.")
			return fmt.Errorf("ai output validation failed: %w", asynq.SkipRetry)
		}
		if err := s.repo.Complete(ctx, row.ID, updates); err != nil {
			s.handleRetryableError(ctx, row.ID, "Gagal menyimpan hasil anotasi AI.")
			return err
		}
		s.logger.Info("ai analysis completed", "analysis_id", row.ID.String(), "kind", row.Kind, "duration_ms", res.DurationMs)
		return nil
	}
}

func (s *Service) buildPrompt(ctx context.Context, row Analysis) (string, string, error) {
	if row.FindingID != nil {
		fc, err := s.repo.LoadFindingContext(ctx, *row.FindingID)
		if err != nil {
			return "", "", err
		}
		payload := strings.Join([]string{
			"rule_code: " + platformai.SanitizeUntrustedInput(fc.RuleCode, 80),
			"category: " + platformai.SanitizeUntrustedInput(fc.Category, 40),
			"severity: " + platformai.SanitizeUntrustedInput(fc.Severity, 20),
			"owasp: " + platformai.SanitizeUntrustedInput(fc.OWASPCategory, 40),
			"app_stack: " + platformai.SanitizeUntrustedInput(fc.AppStack, 40),
			"proxy_type: " + platformai.SanitizeUntrustedInput(fc.ProxyType, 40),
			"title: " + platformai.SanitizeUntrustedInput(fc.Title, 200),
			"summary: " + platformai.SanitizeUntrustedInput(fc.SummaryPlain, 600),
			"impact: " + platformai.SanitizeUntrustedInput(fc.ImpactPlain, 600),
			"evidence_redacted: " + platformai.SanitizeUntrustedInput(fc.EvidenceJSON, 1200),
		}, "\n")
		if row.Kind == KindJudolSecondOpinion {
			return platformai.JudolOpinionSystemPrompt, platformai.WrapUntrustedData("temuan_terkait_judol", payload), nil
		}
		return platformai.FindingExplainSystemPrompt, platformai.WrapUntrustedData("temuan_keamanan", payload), nil
	}

	if row.ScanRunID != nil {
		sc, err := s.repo.LoadScanContext(ctx, *row.ScanRunID)
		if err != nil {
			return "", "", err
		}
		payload := strings.Join([]string{
			"profile: " + platformai.SanitizeUntrustedInput(sc.Profile, 40),
			"status: " + platformai.SanitizeUntrustedInput(sc.Status, 40),
			fmt.Sprintf("critical_count: %d", sc.CriticalCount),
			fmt.Sprintf("high_count: %d", sc.HighCount),
			"checks_summary: " + platformai.SanitizeUntrustedInput(sc.ChecksSummary, 1000),
		}, "\n")
		return platformai.JudolOpinionSystemPrompt, platformai.WrapUntrustedData("ringkasan_scan", payload), nil
	}

	return "", "", ErrNotFound
}

func buildCompletionUpdates(kind string, res platformai.ChatResult) (map[string]any, error) {
	now := time.Now().UTC()
	updates := map[string]any{
		"status":        StatusCompleted,
		"input_tokens":  res.InputTokens,
		"output_tokens": res.OutputTokens,
		"duration_ms":   res.DurationMs,
		"error_message": nil,
		"finished_at":   now,
	}

	switch kind {
	case KindFindingExplain:
		parsed, err := platformai.ParseFindingExplainOutput(res.Content)
		if err != nil {
			return nil, err
		}
		rawJSON, err := json.Marshal(parsed)
		if err != nil {
			return nil, err
		}
		remediation := formatStepsPlain(parsed.RemediationSteps)
		updates["confidence"] = parsed.Confidence
		updates["summary_plain"] = parsed.SummaryPlain
		updates["remediation_suggestion"] = remediation
		updates["structured_output"] = rawJSON
		return updates, nil

	case KindJudolSecondOpinion:
		parsed, err := platformai.ParseJudolSecondOpinionOutput(res.Content)
		if err != nil {
			return nil, err
		}
		rawJSON, err := json.Marshal(parsed)
		if err != nil {
			return nil, err
		}
		updates["verdict"] = parsed.Verdict
		updates["confidence"] = parsed.Confidence
		updates["summary_plain"] = parsed.SummaryPlain
		updates["remediation_suggestion"] = parsed.RemediationSuggestion
		updates["structured_output"] = rawJSON
		return updates, nil

	default:
		return nil, platformai.ErrInvalidOutput
	}
}

func formatStepsPlain(steps []string) string {
	lines := make([]string, 0, len(steps))
	for i, step := range steps {
		lines = append(lines, fmt.Sprintf("%d. %s", i+1, step))
	}
	return strings.Join(lines, "\n")
}

func (s *Service) handleRetryableError(ctx context.Context, id uuid.UUID, message string) {
	retried, okRetry := asynq.GetRetryCount(ctx)
	maxRetry, okMax := asynq.GetMaxRetry(ctx)
	if okRetry && okMax && retried >= maxRetry {
		s.markFailedDetached(ctx, id, message)
	}
}

func (s *Service) markFailedDetached(ctx context.Context, id uuid.UUID, message string) {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
	defer cancel()
	if err := s.repo.MarkFailed(cleanupCtx, id, message, time.Now().UTC()); err != nil {
		s.logger.Error("failed to mark ai analysis failed", "analysis_id", id.String(), "error", err)
	}
}

func toResponse(row Analysis) AnalysisResponse {
	structured := row.StructuredOutput
	if len(structured) == 0 {
		structured = json.RawMessage(`{}`)
	}
	return AnalysisResponse{
		ID:                    row.ID,
		Kind:                  row.Kind,
		Status:                row.Status,
		FindingID:             row.FindingID,
		ScanRunID:             row.ScanRunID,
		Provider:              row.Provider,
		ModelName:             row.ModelName,
		PromptVersion:         row.PromptVersion,
		Verdict:               row.Verdict,
		Confidence:            row.Confidence,
		SummaryPlain:          row.SummaryPlain,
		RemediationSuggestion: row.RemediationSuggestion,
		StructuredOutput:      structured,
		InputTokens:           row.InputTokens,
		OutputTokens:          row.OutputTokens,
		DurationMs:            row.DurationMs,
		ErrorMessage:          row.ErrorMessage,
		RequestedBy:           row.RequestedBy,
		CreatedAt:             row.CreatedAt,
		FinishedAt:            row.FinishedAt,
	}
}
