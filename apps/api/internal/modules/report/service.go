package report

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"time"

	"github.com/bmafazi/kedavra/apps/api/internal/modules/assessment"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/auditlog"
	"github.com/bmafazi/kedavra/apps/api/internal/platform/storage"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/apperror"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

type Service struct {
	repo       *Repository
	audit      *auditlog.Service
	assessment *assessment.Service
	storage    *storage.Local
	logger     *slog.Logger
	now        func() time.Time
}

func NewService(repo *Repository, audit *auditlog.Service, assessmentSvc *assessment.Service, store *storage.Local, logger *slog.Logger) *Service {
	if logger == nil {
		logger = slog.Default()
	}
	return &Service{
		repo:       repo,
		audit:      audit,
		assessment: assessmentSvc,
		storage:    store,
		logger:     logger,
		now:        func() time.Time { return time.Now().UTC() },
	}
}

func buildHonestDisclaimer(cov assessment.OWASPCoverageSummary) (bool, string) {
	if cov.CanClaimSecure && cov.OpenFindingsTotal == 0 && cov.CategoriesCovered >= cov.CategoriesTotal {
		return true, fmt.Sprintf("Seluruh %d/%d kategori OWASP Top 10:2025 telah diperiksa dan tidak ada temuan terbuka saat laporan ini dibuat. Tetap lakukan monitoring berkala karena ancaman terus berkembang.", cov.CategoriesCovered, cov.CategoriesTotal)
	}
	return false, fmt.Sprintf("Cakupan baru %d/%d kategori OWASP Top 10:2025 dengan %d temuan terbuka. Laporan ini TIDAK menyatakan aplikasi 100%% aman; selesaikan perbaikan dan verifikasi kategori yang belum diperiksa.", cov.CategoriesCovered, cov.CategoriesTotal, cov.OpenFindingsTotal)
}

func formatContentType(format string) (string, string, error) {
	switch format {
	case FormatMarkdown:
		return "text/markdown", ".md", nil
	case FormatHTML:
		return "text/html", ".html", nil
	case FormatPDF:
		return "application/pdf", ".pdf", nil
	default:
		return "", "", apperror.BadRequest("Format laporan tidak didukung (pilih markdown, html, atau pdf).")
	}
}

func (s *Service) ListByAsset(ctx context.Context, assetIDRaw string) ([]ReportResponse, error) {
	assetID, err := uuid.Parse(strings.TrimSpace(assetIDRaw))
	if err != nil {
		return nil, apperror.BadRequest("ID website tidak valid.")
	}
	if _, err := s.repo.GetAsset(ctx, assetID); err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, apperror.NotFound("Website tidak ditemukan.")
		}
		return nil, apperror.Internal(err)
	}
	rows, err := s.repo.ListByAsset(ctx, assetID)
	if err != nil {
		return nil, apperror.Internal(err)
	}
	out := make([]ReportResponse, 0, len(rows))
	for _, r := range rows {
		out = append(out, toReportResponse(r))
	}
	return out, nil
}

func (s *Service) Generate(ctx context.Context, assetIDRaw string, req GenerateReportRequest, actorID uuid.UUID, ip string) (ReportResponse, error) {
	if s.storage == nil {
		return ReportResponse{}, apperror.Internal(errors.New("report storage is not configured"))
	}
	assetID, err := uuid.Parse(strings.TrimSpace(assetIDRaw))
	if err != nil {
		return ReportResponse{}, apperror.BadRequest("ID website tidak valid.")
	}
	format := strings.ToLower(strings.TrimSpace(req.Format))
	contentType, _, err := formatContentType(format)
	if err != nil {
		return ReportResponse{}, err
	}
	assetInfo, err := s.repo.GetAsset(ctx, assetID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return ReportResponse{}, apperror.NotFound("Website tidak ditemukan.")
		}
		return ReportResponse{}, apperror.Internal(err)
	}

	var scanRunID *uuid.UUID
	scoreSnapshot := assetInfo.HealthScore
	if req.ScanRunID != nil && strings.TrimSpace(*req.ScanRunID) != "" {
		parsed, pErr := uuid.Parse(strings.TrimSpace(*req.ScanRunID))
		if pErr != nil {
			return ReportResponse{}, apperror.BadRequest("ID scan tidak valid.")
		}
		ok, runScore, rErr := s.repo.ScanRunBelongsToAsset(ctx, assetID, parsed)
		if rErr != nil {
			return ReportResponse{}, apperror.Internal(rErr)
		}
		if !ok {
			return ReportResponse{}, apperror.NotFound("Scan run tidak ditemukan pada website ini.")
		}
		scanRunID = &parsed
		if runScore != nil {
			scoreSnapshot = runScore
		}
	}

	cov, err := s.assessment.GetAssetCoverage(ctx, assetID.String())
	if err != nil {
		return ReportResponse{}, err
	}
	findings, err := s.repo.ListFindings(ctx, assetID)
	if err != nil {
		return ReportResponse{}, apperror.Internal(err)
	}
	sevCounts := map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
	for _, f := range findings {
		if f.Status == "open" || f.Status == "in_progress" {
			sevCounts[f.Severity]++
		}
	}

	var aiSummary string
	if req.IncludeAI {
		aiSummary, err = s.repo.GetLatestExecutiveSummary(ctx, assetID, scanRunID)
		if err != nil {
			return ReportResponse{}, apperror.Internal(err)
		}
	}

	title := fmt.Sprintf("Laporan Keamanan - %s", assetInfo.Name)
	if req.Title != nil && strings.TrimSpace(*req.Title) != "" {
		title = strings.TrimSpace(*req.Title)
	}
	if len([]rune(title)) > 255 {
		title = string([]rune(title)[:255])
	}

	canClaim, disclaimer := buildHonestDisclaimer(cov)
	now := s.now()
	data := ReportData{
		Title:              title,
		GeneratedAt:        now,
		Asset:              assetInfo,
		ScanRunID:          scanRunID,
		Coverage:           cov,
		Findings:           findings,
		AIExecutiveSummary: aiSummary,
		CanClaimSecure:     canClaim,
		HonestDisclaimer:   disclaimer,
		SeverityCounts:     sevCounts,
	}

	var artifact []byte
	switch format {
	case FormatMarkdown:
		artifact = RenderMarkdown(data)
	case FormatHTML:
		artifact, err = RenderHTML(data)
		if err != nil {
			return ReportResponse{}, apperror.Internal(err)
		}
	case FormatPDF:
		artifact = RenderPDF(data)
	}

	stored, err := s.storage.SaveGenerated(ctx, contentType, artifact)
	if err != nil {
		return ReportResponse{}, err
	}

	reportID, err := uuid.NewV7()
	if err != nil {
		s.cleanupFile(ctx, stored.Key)
		return ReportResponse{}, apperror.Internal(err)
	}
	snapBytes, _ := json.Marshal(map[string]any{
		"categories_covered":  cov.CategoriesCovered,
		"categories_total":    cov.CategoriesTotal,
		"open_findings_total": cov.OpenFindingsTotal,
		"can_claim_secure":    canClaim,
		"include_ai":          aiSummary != "",
		"size_bytes":          stored.Size,
		"severity_counts":     sevCounts,
	})

	var saved Report
	dbErr := s.repo.WithinTx(ctx, func(txRepo *Repository, tx *gorm.DB) error {
		rec := Report{
			ID:              reportID,
			AssetID:         assetID,
			ScanRunID:       scanRunID,
			Format:          format,
			Title:           title,
			StorageKey:      stored.Key,
			ScoreSnapshot:   scoreSnapshot,
			SummarySnapshot: json.RawMessage(snapBytes),
			GeneratedBy:     &actorID,
			CreatedAt:       now,
		}
		if txErr := txRepo.Create(ctx, rec); txErr != nil {
			return apperror.Internal(txErr)
		}
		if txErr := s.audit.RecordInTx(ctx, tx, auditlog.Entry{
			ActorID:      &actorID,
			Action:       "report.generate",
			ResourceType: "report",
			ResourceID:   &reportID,
			Metadata:     map[string]any{"format": format, "size_bytes": int(stored.Size)},
			IPAddress:    ip,
		}); txErr != nil {
			return apperror.Internal(txErr)
		}
		loaded, txErr := txRepo.Get(ctx, assetID, reportID)
		if txErr != nil {
			return apperror.Internal(txErr)
		}
		saved = loaded
		return nil
	})
	if dbErr != nil {
		s.cleanupFile(ctx, stored.Key)
		return ReportResponse{}, dbErr
	}
	return toReportResponse(saved), nil
}

type DownloadResult struct {
	Reader      io.ReadCloser
	Filename    string
	ContentType string
}

func (s *Service) OpenDownload(ctx context.Context, assetIDRaw, reportIDRaw string) (DownloadResult, error) {
	if s.storage == nil {
		return DownloadResult{}, apperror.Internal(errors.New("report storage is not configured"))
	}
	assetID, err := uuid.Parse(strings.TrimSpace(assetIDRaw))
	if err != nil {
		return DownloadResult{}, apperror.BadRequest("ID website tidak valid.")
	}
	reportID, err := uuid.Parse(strings.TrimSpace(reportIDRaw))
	if err != nil {
		return DownloadResult{}, apperror.BadRequest("ID laporan tidak valid.")
	}
	rec, err := s.repo.Get(ctx, assetID, reportID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return DownloadResult{}, apperror.NotFound("Laporan tidak ditemukan.")
		}
		return DownloadResult{}, apperror.Internal(err)
	}
	ct, ext, err := formatContentType(rec.Format)
	if err != nil {
		return DownloadResult{}, err
	}
	rc, err := s.storage.Open(ctx, rec.StorageKey)
	if err != nil {
		return DownloadResult{}, err
	}
	if ct == "text/markdown" || ct == "text/html" {
		ct += "; charset=utf-8"
	}
	return DownloadResult{
		Reader:      rc,
		Filename:    fmt.Sprintf("kedavra-report-%s%s", rec.ID.String()[:8], ext),
		ContentType: ct,
	}, nil
}

func (s *Service) cleanupFile(ctx context.Context, key string) {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := s.storage.Delete(cleanupCtx, key); err != nil {
		s.logger.Error("failed to delete report artifact", "error", err)
	}
}
