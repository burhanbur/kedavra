package configaudit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/bmafazi/kedavra/apps/api/internal/modules/auditlog"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/apperror"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

type Repository struct {
	db *gorm.DB
}

func NewRepository(db *gorm.DB) *Repository {
	return &Repository{db: db}
}

func (r *Repository) WithinTx(ctx context.Context, fn func(txRepo *Repository, tx *gorm.DB) error) error {
	return r.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		return fn(&Repository{db: tx}, tx)
	})
}

func (r *Repository) GetAsset(ctx context.Context, assetID uuid.UUID) (AssetContext, error) {
	var row AssetContext
	tx := r.db.WithContext(ctx).
		Table("assets").
		Select("id, environment, app_stack, proxy_type").
		Where("id = ? AND deleted_at IS NULL", assetID).
		Limit(1).
		Scan(&row)
	if tx.Error != nil {
		return AssetContext{}, tx.Error
	}
	if row.ID == uuid.Nil {
		return AssetContext{}, errors.New("not found")
	}
	return row, nil
}

func (r *Repository) UpsertFinding(ctx context.Context, assetID uuid.UUID, f AuditFinding, now time.Time) error {
	fpSum := sha256.Sum256([]byte("cfg|" + assetID.String() + "|" + f.RuleCode))
	fp := hex.EncodeToString(fpSum[:])
	ruleCode := f.RuleCode
	if len(ruleCode) > 100 {
		ruleCode = ruleCode[:100]
	}
	id, err := uuid.NewV7()
	if err != nil {
		return err
	}
	return r.db.WithContext(ctx).Exec(`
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
			detection_mode = CASE WHEN EXCLUDED.last_seen_at >= findings.last_seen_at THEN EXCLUDED.detection_mode ELSE findings.detection_mode END,
			updated_at = EXCLUDED.updated_at
	`, id, assetID, fp, ruleCode, f.Category, f.Severity, f.OWASPCategory,
		f.Title, f.SummaryPlain, f.ImpactPlain, f.RemediationSteps, now, now, now, now).Error
}

type Service struct {
	repo  *Repository
	audit *auditlog.Service
	now   func() time.Time
}

func NewService(repo *Repository, audit *auditlog.Service) *Service {
	return &Service{repo: repo, audit: audit, now: func() time.Time { return time.Now().UTC() }}
}

func isForbiddenFilename(raw string) bool {
	base := strings.ToLower(path.Base(strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/")))
	for _, ext := range forbiddenExtensions {
		if strings.HasSuffix(base, ext) {
			return true
		}
	}
	return false
}

func (s *Service) GetPlaybook(ctx context.Context, assetIDRaw string) (PlaybookResponse, error) {
	assetID, err := uuid.Parse(strings.TrimSpace(assetIDRaw))
	if err != nil {
		return PlaybookResponse{}, apperror.BadRequest("ID website tidak valid.")
	}
	asset, err := s.repo.GetAsset(ctx, assetID)
	if err != nil {
		return PlaybookResponse{}, apperror.NotFound("Website tidak ditemukan.")
	}
	return BuildPlaybook(asset.AppStack, asset.ProxyType), nil
}

func (s *Service) Audit(ctx context.Context, assetIDRaw string, req AuditRequest, actorID uuid.UUID, ip string) (AuditResponse, error) {
	assetID, err := uuid.Parse(strings.TrimSpace(assetIDRaw))
	if err != nil {
		return AuditResponse{}, apperror.BadRequest("ID website tidak valid.")
	}
	if isForbiddenFilename(req.Filename) {
		return AuditResponse{}, apperror.New(http.StatusUnprocessableEntity, apperror.CodeValidation, "File sensitif (.pem, .key, .pfx, .p12, .sql) ditolak keras.", nil)
	}
	if len(req.Content) > MaxConfigBytes {
		return AuditResponse{}, apperror.New(http.StatusUnprocessableEntity, apperror.CodeValidation, "Ukuran konfigurasi melebihi batas 512 KB.", nil)
	}
	if containsPrivateKeyMaterial(req.Content) {
		return AuditResponse{}, apperror.New(http.StatusUnprocessableEntity, apperror.CodeValidation, "Konten terdeteksi mengandung private key dan langsung ditolak.", nil)
	}
	asset, err := s.repo.GetAsset(ctx, assetID)
	if err != nil {
		return AuditResponse{}, apperror.NotFound("Website tidak ditemukan.")
	}

	var findings []AuditFinding
	redactedCount := 0
	if req.InputType == InputTypeEnvRedacted {
		safeEnv, dropped := DoubleRedactEnv(req.Content)
		redactedCount = dropped
		findings = AuditEnv(safeEnv, asset, dropped)
	} else {
		findings = AuditGatewayConfig(req.Content, asset)
	}

	persisted := 0
	now := s.now()
	err = s.repo.WithinTx(ctx, func(txRepo *Repository, tx *gorm.DB) error {
		if req.PersistFindings {
			for _, f := range findings {
				if txErr := txRepo.UpsertFinding(ctx, assetID, f, now); txErr != nil {
					return apperror.Internal(txErr)
				}
				persisted++
			}
		}
		if txErr := s.audit.RecordInTx(ctx, tx, auditlog.Entry{
			ActorID:      &actorID,
			Action:       "whitebox_config.audit",
			ResourceType: "asset",
			ResourceID:   &assetID,
			Metadata: map[string]any{
				"input_type":         req.InputType,
				"is_client_redacted": req.IsClientRedacted,
				"findings_count":     len(findings),
				"size_bytes":         len(req.Content),
			},
			IPAddress: ip,
		}); txErr != nil {
			return apperror.Internal(txErr)
		}
		return nil
	})
	if err != nil {
		return AuditResponse{}, err
	}

	return AuditResponse{
		InputType:        req.InputType,
		AppStack:         asset.AppStack,
		ProxyType:        asset.ProxyType,
		FindingsCount:    len(findings),
		PersistedCount:   persisted,
		RedactedKeyCount: redactedCount,
		Findings:         findings,
		Playbook:         BuildPlaybook(asset.AppStack, asset.ProxyType),
	}, nil
}
