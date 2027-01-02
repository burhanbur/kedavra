package dependency

import (
	"context"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"strings"
	"time"

	"github.com/bmafazi/kedavra/apps/api/internal/modules/auditlog"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/apperror"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

type Service struct {
	repo  *Repository
	audit *auditlog.Service
	osv   OSVClient
	now   func() time.Time
}

func NewService(repo *Repository, audit *auditlog.Service, osv OSVClient) *Service {
	return &Service{
		repo:  repo,
		audit: audit,
		osv:   osv,
		now:   func() time.Time { return time.Now().UTC() },
	}
}

func (s *Service) ListByAsset(ctx context.Context, assetIDRaw string) ([]DependencyScanResponse, error) {
	assetID, err := uuid.Parse(strings.TrimSpace(assetIDRaw))
	if err != nil {
		return nil, apperror.BadRequest("ID website tidak valid.")
	}
	exists, err := s.repo.AssetExists(ctx, assetID)
	if err != nil {
		return nil, apperror.Internal(err)
	}
	if !exists {
		return nil, apperror.NotFound("Website tidak ditemukan.")
	}
	rows, err := s.repo.ListScans(ctx, assetID)
	if err != nil {
		return nil, apperror.Internal(err)
	}
	out := make([]DependencyScanResponse, 0, len(rows))
	for _, r := range rows {
		out = append(out, toResponse(r))
	}
	return out, nil
}

func (s *Service) ScanManifest(ctx context.Context, assetIDRaw string, header *multipart.FileHeader, actorID uuid.UUID, ip string) (DependencyScanResponse, error) {
	assetID, err := uuid.Parse(strings.TrimSpace(assetIDRaw))
	if err != nil {
		return DependencyScanResponse{}, apperror.BadRequest("ID website tidak valid.")
	}
	exists, err := s.repo.AssetExists(ctx, assetID)
	if err != nil {
		return DependencyScanResponse{}, apperror.Internal(err)
	}
	if !exists {
		return DependencyScanResponse{}, apperror.NotFound("Website tidak ditemukan.")
	}
	if header == nil || header.Size <= 0 {
		return DependencyScanResponse{}, apperror.New(http.StatusUnprocessableEntity, apperror.CodeValidation, "File manifest wajib diunggah.", nil)
	}
	if header.Size > MaxManifestBytes {
		return DependencyScanResponse{}, apperror.New(http.StatusUnprocessableEntity, apperror.CodeValidation, ErrManifestTooLarge.Error(), nil)
	}

	f, err := header.Open()
	if err != nil {
		return DependencyScanResponse{}, apperror.Internal(err)
	}
	raw, readErr := io.ReadAll(io.LimitReader(f, MaxManifestBytes+1))
	_ = f.Close()
	if readErr != nil {
		return DependencyScanResponse{}, apperror.Internal(readErr)
	}

	ecosystem, manifestName, manifestHash, pkgs, parseErr := ParseManifest(header.Filename, raw)
	if parseErr != nil {
		return DependencyScanResponse{}, apperror.New(http.StatusUnprocessableEntity, apperror.CodeValidation, parseErr.Error(), nil)
	}

	scanID, err := uuid.NewV7()
	if err != nil {
		return DependencyScanResponse{}, apperror.Internal(err)
	}
	now := s.now()

	var vulnResults []PackageVulns
	var queryErr error
	if s.osv == nil {
		queryErr = errors.New("klien OSV belum dikonfigurasi")
	} else {
		vulnResults, queryErr = s.osv.QueryBatch(ctx, pkgs)
	}

	status := StatusCompleted
	var errMsg *string
	vulnCount := 0
	if queryErr != nil {
		status = StatusFailed
		msg := queryErr.Error()
		if len(msg) > 500 {
			msg = msg[:500]
		}
		errMsg = &msg
	} else {
		for _, pv := range vulnResults {
			vulnCount += len(pv.Vulns)
		}
	}

	finished := s.now()
	var saved DependencyScan
	dbErr := s.repo.WithinTx(ctx, func(txRepo *Repository, tx *gorm.DB) error {
		rec := DependencyScan{
			ID:              scanID,
			AssetID:         assetID,
			Ecosystem:       ecosystem,
			ManifestName:    manifestName,
			ManifestHash:    manifestHash,
			Status:          status,
			TotalPackages:   len(pkgs),
			VulnerableCount: vulnCount,
			ErrorMessage:    errMsg,
			UploadedBy:      &actorID,
			CreatedAt:       now,
			FinishedAt:      &finished,
		}
		if txErr := txRepo.CreateScan(ctx, rec); txErr != nil {
			return apperror.Internal(txErr)
		}
		if status == StatusCompleted {
			for _, pv := range vulnResults {
				for _, v := range pv.Vulns {
					if txErr := txRepo.UpsertSupplyChainFinding(ctx, assetID, pv.Package, v, finished); txErr != nil {
						return apperror.Internal(txErr)
					}
				}
			}
		}
		if txErr := s.audit.RecordInTx(ctx, tx, auditlog.Entry{
			ActorID:      &actorID,
			Action:       "dependency_scan.completed",
			ResourceType: "dependency_scan",
			ResourceID:   &scanID,
			Metadata: map[string]any{
				"ecosystem":      ecosystem,
				"status":         status,
				"count":          len(pkgs),
				"findings_count": vulnCount,
			},
			IPAddress: ip,
		}); txErr != nil {
			return apperror.Internal(txErr)
		}
		loaded, txErr := txRepo.GetScan(ctx, assetID, scanID)
		if txErr != nil {
			return apperror.Internal(txErr)
		}
		saved = loaded
		return nil
	})
	if dbErr != nil {
		return DependencyScanResponse{}, dbErr
	}
	return toResponse(saved), nil
}
