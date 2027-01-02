package whitebox

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"path"
	"strings"
	"time"

	"github.com/bmafazi/kedavra/apps/api/internal/modules/auditlog"
	platformcrypto "github.com/bmafazi/kedavra/apps/api/internal/platform/crypto"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/apperror"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

type Service struct {
	db              *gorm.DB
	audit           *auditlog.Service
	cipher          *platformcrypto.Cipher
	allowedGitHosts []string
	removeAll       func(string) error
	scanDir         func(string) ([]SASTFinding, error)
	now             func() time.Time
}

func NewService(db *gorm.DB, audit *auditlog.Service, cipher *platformcrypto.Cipher, allowedGitHosts []string) *Service {
	return &Service{
		db:              db,
		audit:           audit,
		cipher:          cipher,
		allowedGitHosts: allowedGitHosts,
		removeAll:       os.RemoveAll,
		scanDir:         ScanDirectory,
		now:             func() time.Time { return time.Now().UTC() },
	}
}

func (s *Service) assetExists(ctx context.Context, assetID uuid.UUID) (bool, error) {
	var cnt int64
	err := s.db.WithContext(ctx).Table("assets").Where("id = ? AND deleted_at IS NULL", assetID).Count(&cnt).Error
	return cnt > 0, err
}

func (s *Service) ListRepositories(ctx context.Context, assetIDRaw string) ([]RepositoryResponse, error) {
	assetID, err := uuid.Parse(strings.TrimSpace(assetIDRaw))
	if err != nil {
		return nil, apperror.BadRequest("ID website tidak valid.")
	}
	ok, err := s.assetExists(ctx, assetID)
	if err != nil {
		return nil, apperror.Internal(err)
	}
	if !ok {
		return nil, apperror.NotFound("Website tidak ditemukan.")
	}
	var rows []AssetRepository
	if err := s.db.WithContext(ctx).Where("asset_id = ?", assetID).Order("created_at DESC").Find(&rows).Error; err != nil {
		return nil, apperror.Internal(err)
	}
	out := make([]RepositoryResponse, 0, len(rows))
	for _, r := range rows {
		out = append(out, toRepoResponse(r))
	}
	return out, nil
}

func (s *Service) AddRepository(ctx context.Context, assetIDRaw string, req CreateRepositoryRequest, actorID uuid.UUID, ip string) (RepositoryResponse, error) {
	assetID, err := uuid.Parse(strings.TrimSpace(assetIDRaw))
	if err != nil {
		return RepositoryResponse{}, apperror.BadRequest("ID website tidak valid.")
	}
	ok, err := s.assetExists(ctx, assetID)
	if err != nil {
		return RepositoryResponse{}, apperror.Internal(err)
	}
	if !ok {
		return RepositoryResponse{}, apperror.NotFound("Website tidak ditemukan.")
	}
	safeURL, err := ValidateGitRepoURL(req.RepoURL, s.allowedGitHosts)
	if err != nil {
		return RepositoryResponse{}, apperror.New(http.StatusUnprocessableEntity, apperror.CodeValidation, err.Error(), nil)
	}
	branch, err := ValidateGitBranch(req.DefaultBranch)
	if err != nil {
		return RepositoryResponse{}, apperror.New(http.StatusUnprocessableEntity, apperror.CodeValidation, err.Error(), nil)
	}
	var encToken *string
	if strings.TrimSpace(req.Token) != "" {
		if s.cipher == nil {
			return RepositoryResponse{}, apperror.New(http.StatusUnprocessableEntity, apperror.CodeValidation, "KEDAVRA_MASTER_KEY belum dikonfigurasi untuk mengenkripsi token Git.", nil)
		}
		ct, cErr := s.cipher.Encrypt(strings.TrimSpace(req.Token))
		if cErr != nil {
			return RepositoryResponse{}, apperror.Internal(cErr)
		}
		encToken = &ct
	}
	id, err := uuid.NewV7()
	if err != nil {
		return RepositoryResponse{}, apperror.Internal(err)
	}
	now := s.now()
	rec := AssetRepository{
		ID:             id,
		AssetID:        assetID,
		Provider:       req.Provider,
		RepoURL:        safeURL,
		DefaultBranch:  branch,
		TokenEncrypted: encToken,
		IsActive:       true,
		CreatedBy:      &actorID,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	err = s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if txErr := tx.Create(&rec).Error; txErr != nil {
			return apperror.Internal(txErr)
		}
		return s.audit.RecordInTx(ctx, tx, auditlog.Entry{
			ActorID:      &actorID,
			Action:       "asset_repository.create",
			ResourceType: "asset_repository",
			ResourceID:   &id,
			Metadata:     map[string]any{"provider": req.Provider, "is_active": true},
			IPAddress:    ip,
		})
	})
	if err != nil {
		return RepositoryResponse{}, err
	}
	return toRepoResponse(rec), nil
}

func (s *Service) DeleteRepository(ctx context.Context, assetIDRaw, repoIDRaw string, actorID uuid.UUID, ip string) error {
	assetID, err := uuid.Parse(strings.TrimSpace(assetIDRaw))
	if err != nil {
		return apperror.BadRequest("ID website tidak valid.")
	}
	repoID, err := uuid.Parse(strings.TrimSpace(repoIDRaw))
	if err != nil {
		return apperror.BadRequest("ID repository tidak valid.")
	}
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		res := tx.Where("id = ? AND asset_id = ?", repoID, assetID).Delete(&AssetRepository{})
		if res.Error != nil {
			return apperror.Internal(res.Error)
		}
		if res.RowsAffected == 0 {
			return apperror.NotFound("Repository tidak ditemukan.")
		}
		return s.audit.RecordInTx(ctx, tx, auditlog.Entry{
			ActorID:      &actorID,
			Action:       "asset_repository.delete",
			ResourceType: "asset_repository",
			ResourceID:   &repoID,
			IPAddress:    ip,
		})
	})
}

func (s *Service) ListScans(ctx context.Context, assetIDRaw string) ([]WhiteboxScan, error) {
	assetID, err := uuid.Parse(strings.TrimSpace(assetIDRaw))
	if err != nil {
		return nil, apperror.BadRequest("ID website tidak valid.")
	}
	ok, err := s.assetExists(ctx, assetID)
	if err != nil {
		return nil, apperror.Internal(err)
	}
	if !ok {
		return nil, apperror.NotFound("Website tidak ditemukan.")
	}
	var rows []WhiteboxScan
	if err := s.db.WithContext(ctx).Where("asset_id = ?", assetID).Order("created_at DESC").Find(&rows).Error; err != nil {
		return nil, apperror.Internal(err)
	}
	return rows, nil
}

func (s *Service) ScanZipUpload(ctx context.Context, assetIDRaw string, header *multipart.FileHeader, actorID uuid.UUID, ip string) (WhiteboxScan, error) {
	assetID, err := uuid.Parse(strings.TrimSpace(assetIDRaw))
	if err != nil {
		return WhiteboxScan{}, apperror.BadRequest("ID website tidak valid.")
	}
	ok, err := s.assetExists(ctx, assetID)
	if err != nil {
		return WhiteboxScan{}, apperror.Internal(err)
	}
	if !ok {
		return WhiteboxScan{}, apperror.NotFound("Website tidak ditemukan.")
	}
	if header == nil || header.Size <= 0 {
		return WhiteboxScan{}, apperror.New(http.StatusUnprocessableEntity, apperror.CodeValidation, "File ZIP wajib diunggah.", nil)
	}
	if header.Size > MaxZipCompressedBytes {
		return WhiteboxScan{}, apperror.New(http.StatusUnprocessableEntity, apperror.CodeValidation, ErrZipBomb.Error(), nil)
	}
	baseName := path.Base(strings.ReplaceAll(strings.TrimSpace(header.Filename), "\\", "/"))
	if !strings.HasSuffix(strings.ToLower(baseName), ".zip") {
		return WhiteboxScan{}, apperror.New(http.StatusUnprocessableEntity, apperror.CodeValidation, "Hanya file arsip .zip yang diizinkan.", nil)
	}
	safeArchiveName := redactSecretValues(baseName)
	if len(safeArchiveName) > 255 {
		safeArchiveName = safeArchiveName[:255]
	}

	f, err := header.Open()
	if err != nil {
		return WhiteboxScan{}, apperror.Internal(err)
	}
	zipBytes, readErr := io.ReadAll(io.LimitReader(f, MaxZipCompressedBytes+1))
	_ = f.Close()
	if readErr != nil {
		return WhiteboxScan{}, apperror.Internal(readErr)
	}
	if int64(len(zipBytes)) > MaxZipCompressedBytes {
		return WhiteboxScan{}, apperror.New(http.StatusUnprocessableEntity, apperror.CodeValidation, ErrZipBomb.Error(), nil)
	}
	sum := sha256.Sum256(zipBytes)
	hashHex := hex.EncodeToString(sum[:])

	workDir, err := os.MkdirTemp("", "kedavra-wb-*")
	if err != nil {
		return WhiteboxScan{}, apperror.Internal(err)
	}
	removeAllFn := s.removeAll
	if removeAllFn == nil {
		removeAllFn = os.RemoveAll
	}
	scanDirFn := s.scanDir
	if scanDirFn == nil {
		scanDirFn = ScanDirectory
	}
	workspacePurged := false
	defer func() {
		if !workspacePurged {
			_ = removeAllFn(workDir) // backup cleanup on early returns OR failed explicit purge
		}
	}()

	stats, extractErr := SafeExtractZip(zipBytes, workDir)
	if extractErr != nil {
		if errors.Is(extractErr, ErrZipSlip) || errors.Is(extractErr, ErrZipSymlink) || errors.Is(extractErr, ErrZipBomb) || errors.Is(extractErr, ErrZipInvalid) {
			return WhiteboxScan{}, apperror.New(http.StatusUnprocessableEntity, apperror.CodeValidation, extractErr.Error(), nil)
		}
		return WhiteboxScan{}, apperror.Internal(extractErr)
	}

	findings, scanErr := scanDirFn(workDir)

	// Explicitly purge workspace BEFORE persisting purged_at / workspace_purged.
	if purgeErr := removeAllFn(workDir); purgeErr == nil {
		workspacePurged = true
	}
	now := s.now()
	var purgedAt *time.Time
	if workspacePurged {
		pNow := now
		purgedAt = &pNow
	}

	scanStatus := "completed"
	var errMsg *string
	if scanErr != nil {
		scanStatus = "failed"
		msg := "Pemindaian source code tidak lengkap karena gagal membaca salah satu file."
		errMsg = &msg
		findings = nil
	}

	artifactID, _ := uuid.NewV7()
	scanID, _ := uuid.NewV7()
	summaryBytes, _ := json.Marshal(map[string]any{
		"extracted_files":    stats.ExtractedFiles,
		"skipped_files":      stats.SkippedFiles,
		"rejected_sensitive": stats.RejectedSensitive,
		"extracted_bytes":    stats.ExtractedBytes,
		"findings_count":     len(findings),
		"workspace_purged":   workspacePurged,
	})

	artifact := WhiteboxArtifact{
		ID:               artifactID,
		AssetID:          assetID,
		InputType:        "source_zip",
		OriginalName:     safeArchiveName,
		ContentHash:      hashHex,
		SizeBytes:        int64(len(zipBytes)),
		IsClientRedacted: false,
		StorageKey:       nil, // ZIP is never retained on disk after scan.
		PurgedAt:         purgedAt,
		UploadedBy:       &actorID,
		CreatedAt:        now,
	}
	scanRec := WhiteboxScan{
		ID:            scanID,
		AssetID:       assetID,
		ArtifactID:    &artifactID,
		InputType:     "source_zip",
		Status:        scanStatus,
		FindingsCount: len(findings),
		SummaryJSON:   json.RawMessage(summaryBytes),
		ErrorMessage:  errMsg,
		CreatedBy:     &actorID,
		CreatedAt:     now,
		FinishedAt:    &now,
	}

	err = s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if txErr := tx.Create(&artifact).Error; txErr != nil {
			return apperror.Internal(txErr)
		}
		if txErr := tx.Create(&scanRec).Error; txErr != nil {
			return apperror.Internal(txErr)
		}
		for _, sf := range findings {
			fpKey := sf.PathHash
			if fpKey == "" {
				fpKey = sf.FilePath
			}
			fpSum := sha256.Sum256([]byte(fmt.Sprintf("wb|%s|%s|%s|%d", assetID.String(), sf.RuleCode, fpKey, sf.LineNumber)))
			fp := hex.EncodeToString(fpSum[:])
			fid, _ := uuid.NewV7()
			loc := fmt.Sprintf("%s:%d", sf.FilePath, sf.LineNumber)
			if len(loc) > 255 {
				loc = loc[:255]
			}
			// Never store matched secret lines — file path & line number only!
			summary := fmt.Sprintf("%s (lokasi: %s)", sf.SummaryPlain, loc)
			if txErr := tx.Exec(`
				INSERT INTO findings (
					id, asset_id, fingerprint, rule_code, category, severity, status, source, detection_mode,
					owasp_category, title, summary_plain, impact_plain, remediation_steps,
					first_seen_at, last_seen_at, occurrence_count, created_at, updated_at
				)
				VALUES (?, ?, ?, ?, ?::finding_category, ?::severity_level, 'open', 'automated', 'white_box',
					?, ?, ?, ?, ?,
					?, ?, 1, ?, ?)
				ON CONFLICT (asset_id, fingerprint) DO UPDATE SET
					last_seen_at = GREATEST(findings.last_seen_at, EXCLUDED.last_seen_at),
					updated_at = EXCLUDED.updated_at
			`, fid, assetID, fp, sf.RuleCode, sf.Category, sf.Severity, sf.OWASPCategory,
				sf.Title, summary, sf.ImpactPlain, sf.RemediationSteps, now, now, now, now).Error; txErr != nil {
				return apperror.Internal(txErr)
			}
		}
		return s.audit.RecordInTx(ctx, tx, auditlog.Entry{
			ActorID:      &actorID,
			Action:       "whitebox_sast.zip_scan",
			ResourceType: "whitebox_scan",
			ResourceID:   &scanID,
			Metadata: map[string]any{
				"input_type":     "source_zip",
				"status":         scanStatus,
				"findings_count": len(findings),
				"size_bytes":     len(zipBytes),
			},
			IPAddress: ip,
		})
	})
	if err != nil {
		return WhiteboxScan{}, err
	}
	return scanRec, nil
}
