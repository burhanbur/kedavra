package verification

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/bmafazi/kedavra/apps/api/internal/modules/auditlog"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/apperror"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

const (
	defaultChallengeTTL = 24 * time.Hour
	defaultCheckTimeout = 15 * time.Second
)

type store interface {
	WithinTx(ctx context.Context, fn func(txStore store, tx *gorm.DB) error) error
	GetAssetByID(ctx context.Context, assetID uuid.UUID) (AssetSnapshot, error)
	GetAssetForUpdate(ctx context.Context, assetID uuid.UUID) (AssetSnapshot, error)
	UpdateAssetStatusIfTargetMatches(ctx context.Context, assetID uuid.UUID, expectedBaseURL, expectedHostname, expectedEnv, status string, verifiedAt *time.Time, updatedAt time.Time) error
	ListByAssetID(ctx context.Context, assetID uuid.UUID) ([]AssetVerification, error)
	GetByID(ctx context.Context, assetID, verificationID uuid.UUID) (AssetVerification, error)
	GetByIDForUpdate(ctx context.Context, assetID, verificationID uuid.UUID) (AssetVerification, error)
	ExpirePendingForAsset(ctx context.Context, assetID uuid.UUID) error
	Create(ctx context.Context, item AssetVerification) (AssetVerification, error)
	UpdateIfActive(ctx context.Context, item AssetVerification) (AssetVerification, error)
}

type auditRecorder interface {
	RecordInTx(ctx context.Context, tx *gorm.DB, entry auditlog.Entry) error
}

type checker interface {
	Check(ctx context.Context, asset AssetSnapshot, method, expectedHash string) (bool, string)
}

type Service struct {
	store        store
	audit        auditRecorder
	verifier     checker
	challengeTTL time.Duration
	now          func() time.Time
}

func NewService(s store, audit auditRecorder, v checker) *Service {
	return &Service{
		store:        s,
		audit:        audit,
		verifier:     v,
		challengeTTL: defaultChallengeTTL,
		now:          func() time.Time { return time.Now().UTC() },
	}
}

func (s *Service) List(ctx context.Context, rawAssetID string) ([]Response, error) {
	assetID, err := parseUUID(rawAssetID, "ID asset harus berupa UUID valid.")
	if err != nil {
		return nil, err
	}
	if _, err := s.store.GetAssetByID(ctx, assetID); err != nil {
		return nil, mapStoreError(err)
	}
	rows, err := s.store.ListByAssetID(ctx, assetID)
	if err != nil {
		return nil, err
	}
	items := make([]Response, 0, len(rows))
	for _, row := range rows {
		items = append(items, toResponse(row))
	}
	return items, nil
}

func (s *Service) CreateChallenge(ctx context.Context, rawAssetID string, req CreateRequest, actorID uuid.UUID, ipAddress string) (ChallengeResponse, error) {
	assetID, err := parseUUID(rawAssetID, "ID asset harus berupa UUID valid.")
	if err != nil {
		return ChallengeResponse{}, err
	}
	if req.Method != MethodDNSTXT && req.Method != MethodHTTPWellKnown && req.Method != MethodMetaTag {
		return ChallengeResponse{}, apperror.BadRequest("Metode verifikasi tidak valid.")
	}

	rawToken, tokenHash, err := GenerateChallengeToken()
	if err != nil {
		return ChallengeResponse{}, err
	}
	id, err := uuid.NewV7()
	if err != nil {
		return ChallengeResponse{}, fmt.Errorf("generate verification ID: %w", err)
	}
	now := s.now()
	expiresAt := now.Add(s.challengeTTL)

	var created AssetVerification
	var instructions Instructions

	if err := s.store.WithinTx(ctx, func(txStore store, tx *gorm.DB) error {
		// Consistent lock order: assets row before asset_verifications rows.
		asset, txErr := txStore.GetAssetForUpdate(ctx, assetID)
		if txErr != nil {
			return txErr
		}
		instructions, txErr = buildInstructions(asset, req.Method, rawToken)
		if txErr != nil {
			return apperror.BadRequest(txErr.Error())
		}
		if txErr = txStore.ExpirePendingForAsset(ctx, assetID); txErr != nil {
			return txErr
		}

		var createdBy *uuid.UUID
		if actorID != uuid.Nil {
			createdBy = &actorID
		}
		created, txErr = txStore.Create(ctx, AssetVerification{
			ID:        id,
			AssetID:   assetID,
			Method:    req.Method,
			TokenHash: tokenHash,
			Status:    StatusPending,
			ExpiresAt: expiresAt,
			CreatedBy: createdBy,
			CreatedAt: now,
		})
		if txErr != nil {
			return txErr
		}

		prevAssetStatus := asset.VerificationStatus
		newAssetStatus := prevAssetStatus
		if prevAssetStatus != StatusVerified {
			newAssetStatus = StatusPending
			if txErr = txStore.UpdateAssetStatusIfTargetMatches(
				ctx, assetID, asset.BaseURL, asset.Hostname, asset.Environment, StatusPending, nil, now,
			); txErr != nil {
				return txErr
			}
		}

		return s.recordAuditInTx(ctx, tx, actorID, "asset.verification_requested", assetID, ipAddress, map[string]any{
			"method":          req.Method,
			"status":          StatusPending,
			"previous_status": prevAssetStatus,
			"new_status":      newAssetStatus,
			"environment":     asset.Environment,
		})
	}); err != nil {
		return ChallengeResponse{}, mapStoreError(err)
	}

	return ChallengeResponse{
		Response:     toResponse(created),
		Token:        rawToken,
		Instructions: instructions,
	}, nil
}

func (s *Service) Check(ctx context.Context, rawAssetID, rawVerificationID string, actorID uuid.UUID, ipAddress string) (Response, error) {
	assetID, err := parseUUID(rawAssetID, "ID asset harus berupa UUID valid.")
	if err != nil {
		return Response{}, err
	}
	verificationID, err := parseUUID(rawVerificationID, "ID verifikasi harus berupa UUID valid.")
	if err != nil {
		return Response{}, err
	}

	asset, err := s.store.GetAssetByID(ctx, assetID)
	if err != nil {
		return Response{}, mapStoreError(err)
	}
	record, err := s.store.GetByID(ctx, assetID, verificationID)
	if err != nil {
		return Response{}, mapStoreError(err)
	}

	if record.Status == StatusVerified || record.Status == StatusExpired {
		return toResponse(record), nil
	}

	now := s.now()
	if !now.Before(record.ExpiresAt) {
		msg := "Token verifikasi sudah kedaluwarsa. Silakan buat kode verifikasi baru."
		updated, txErr := s.persistOutcome(ctx, assetID, verificationID, asset, StatusExpired, &msg, nil, actorID, ipAddress, "asset.verification_failed")
		if txErr != nil {
			return Response{}, txErr
		}
		return toResponse(updated), nil
	}

	// Execute network I/O outside any database transaction.
	checkCtx, cancel := context.WithTimeout(ctx, defaultCheckTimeout)
	defer cancel()
	ok, failMsg := s.verifier.Check(checkCtx, asset, record.Method, record.TokenHash)

	if ok {
		verifiedAt := s.now()
		updated, txErr := s.persistOutcome(ctx, assetID, verificationID, asset, StatusVerified, nil, &verifiedAt, actorID, ipAddress, "asset.verified")
		if txErr != nil {
			return Response{}, txErr
		}
		return toResponse(updated), nil
	}

	if failMsg == "" {
		failMsg = "Verifikasi kepemilikan gagal. Pastikan kode sudah terpasang dengan benar lalu coba lagi."
	}
	updated, txErr := s.persistOutcome(ctx, assetID, verificationID, asset, StatusFailed, &failMsg, nil, actorID, ipAddress, "asset.verification_failed")
	if txErr != nil {
		return Response{}, txErr
	}
	return toResponse(updated), nil
}

func (s *Service) persistOutcome(
	ctx context.Context,
	assetID, verificationID uuid.UUID,
	snapshot AssetSnapshot,
	desiredStatus string,
	lastError *string,
	verifiedAt *time.Time,
	actorID uuid.UUID,
	ipAddress string,
	auditAction string,
) (AssetVerification, error) {
	var updated AssetVerification
	if err := s.store.WithinTx(ctx, func(txStore store, tx *gorm.DB) error {
		// Consistent lock order: lock assets row before asset_verifications row.
		currentAsset, txErr := txStore.GetAssetForUpdate(ctx, assetID)
		if txErr != nil {
			return txErr
		}
		currentRecord, txErr := txStore.GetByIDForUpdate(ctx, assetID, verificationID)
		if txErr != nil {
			return txErr
		}

		// Do not overwrite terminal states mutated concurrently (e.g., superseded/expired or already verified).
		if currentRecord.Status == StatusVerified || currentRecord.Status == StatusExpired {
			updated = currentRecord
			return nil
		}

		commitNow := s.now()
		finalStatus := desiredStatus
		finalError := lastError
		finalVerifiedAt := verifiedAt
		action := auditAction
		targetChanged := currentAsset.BaseURL != snapshot.BaseURL ||
			currentAsset.Hostname != snapshot.Hostname ||
			currentAsset.Environment != snapshot.Environment

		// Re-validate expiry and target inside the locked commit transaction.
		if !commitNow.Before(currentRecord.ExpiresAt) {
			msg := "Token verifikasi sudah kedaluwarsa. Silakan buat kode verifikasi baru."
			finalStatus = StatusExpired
			finalError = &msg
			finalVerifiedAt = nil
			action = "asset.verification_failed"
		} else if targetChanged {
			msg := "Target website berubah saat verifikasi berjalan. Silakan buat kode baru dan ulangi."
			finalStatus = StatusFailed
			finalError = &msg
			finalVerifiedAt = nil
			action = "asset.verification_failed"
		} else if finalStatus == StatusVerified && finalVerifiedAt == nil {
			finalVerifiedAt = &commitNow
		}

		currentRecord.Status = finalStatus
		currentRecord.LastError = finalError
		currentRecord.VerifiedAt = finalVerifiedAt
		updated, txErr = txStore.UpdateIfActive(ctx, currentRecord)
		if txErr != nil {
			return txErr
		}

		prevAssetStatus := currentAsset.VerificationStatus
		newAssetStatus := prevAssetStatus
		if finalStatus == StatusVerified {
			newAssetStatus = StatusVerified
			if txErr = txStore.UpdateAssetStatusIfTargetMatches(
				ctx, assetID, snapshot.BaseURL, snapshot.Hostname, snapshot.Environment, StatusVerified, finalVerifiedAt, commitNow,
			); txErr != nil {
				return txErr
			}
		} else if !targetChanged && prevAssetStatus != StatusVerified {
			newAssetStatus = StatusFailed
			if txErr = txStore.UpdateAssetStatusIfTargetMatches(
				ctx, assetID, snapshot.BaseURL, snapshot.Hostname, snapshot.Environment, StatusFailed, nil, commitNow,
			); txErr != nil {
				return txErr
			}
		}

		return s.recordAuditInTx(ctx, tx, actorID, action, assetID, ipAddress, map[string]any{
			"method":          updated.Method,
			"status":          finalStatus,
			"previous_status": prevAssetStatus,
			"new_status":      newAssetStatus,
			"environment":     currentAsset.Environment,
		})
	}); err != nil {
		return AssetVerification{}, mapStoreError(err)
	}
	return updated, nil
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

func parseUUID(raw, message string) (uuid.UUID, error) {
	id, err := uuid.Parse(strings.TrimSpace(raw))
	if err != nil {
		return uuid.Nil, apperror.BadRequest(message)
	}
	return id, nil
}

func mapStoreError(err error) error {
	switch {
	case errors.Is(err, ErrAssetNotFound):
		return apperror.New(http.StatusNotFound, apperror.CodeNotFound, "Asset tidak ditemukan.", nil)
	case errors.Is(err, ErrVerificationNotFound):
		return apperror.New(http.StatusNotFound, apperror.CodeNotFound, "Challenge verifikasi tidak ditemukan.", nil)
	case errors.Is(err, ErrVerificationStale), errors.Is(err, ErrTargetChanged):
		return apperror.New(http.StatusConflict, apperror.CodeConflict, "Status atau target verifikasi telah berubah. Silakan muat ulang dan coba lagi.", nil)
	default:
		return err
	}
}
