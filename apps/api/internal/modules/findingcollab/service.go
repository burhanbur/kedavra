package findingcollab

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"mime/multipart"
	"path"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/bmafazi/kedavra/apps/api/internal/modules/auditlog"
	"github.com/bmafazi/kedavra/apps/api/internal/platform/storage"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/apperror"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

type Service struct {
	repo    *Repository
	audit   *auditlog.Service
	storage *storage.Local
	logger  *slog.Logger
	now     func() time.Time
}

func NewService(repo *Repository, audit *auditlog.Service, store *storage.Local, logger *slog.Logger) *Service {
	if logger == nil {
		logger = slog.Default()
	}
	return &Service{
		repo:    repo,
		audit:   audit,
		storage: store,
		logger:  logger,
		now:     func() time.Time { return time.Now().UTC() },
	}
}

func parseUUID(raw, label string) (uuid.UUID, error) {
	id, err := uuid.Parse(strings.TrimSpace(raw))
	if err != nil {
		return uuid.Nil, apperror.BadRequest(fmt.Sprintf("%s tidak valid.", label))
	}
	return id, nil
}

func validateCommentBody(raw string) (string, error) {
	body := strings.TrimSpace(raw)
	if body == "" {
		return "", apperror.BadRequest("Isi komentar wajib diisi.")
	}
	if utf8.RuneCountInString(body) > MaxCommentRunes {
		return "", apperror.BadRequest(fmt.Sprintf("Komentar maksimal %d karakter.", MaxCommentRunes))
	}
	return body, nil
}

// SanitizeOriginalFilename strips directories, quotes, CR/LF, and control chars
// so filenames are safe for DB display and Content-Disposition headers.
func SanitizeOriginalFilename(raw string) string {
	name := strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/")
	name = path.Base(name)
	var b strings.Builder
	for _, r := range name {
		if r == '"' || r == '\'' || r == ';' || r == '\r' || r == '\n' || unicode.IsControl(r) {
			continue
		}
		if r >= 0x20 && r <= 0x7E {
			b.WriteRune(r)
		} else {
			b.WriteRune('_')
		}
	}
	clean := strings.TrimSpace(b.String())
	if clean == "" || clean == "." || clean == ".." {
		return "bukti"
	}
	if len(clean) > 200 {
		clean = clean[:200]
	}
	return clean
}

func (s *Service) ListComments(ctx context.Context, findingIDRaw string) ([]CommentResponse, error) {
	findingID, err := parseUUID(findingIDRaw, "ID temuan")
	if err != nil {
		return nil, err
	}
	exists, err := s.repo.FindingExists(ctx, findingID)
	if err != nil {
		return nil, apperror.Internal(err)
	}
	if !exists {
		return nil, apperror.NotFound("Temuan tidak ditemukan.")
	}
	rows, err := s.repo.ListComments(ctx, findingID)
	if err != nil {
		return nil, apperror.Internal(err)
	}
	out := make([]CommentResponse, 0, len(rows))
	for _, row := range rows {
		out = append(out, toCommentResponse(row))
	}
	return out, nil
}

func (s *Service) CreateComment(ctx context.Context, findingIDRaw string, req CreateCommentRequest, actorID uuid.UUID, ip string) (CommentResponse, error) {
	findingID, err := parseUUID(findingIDRaw, "ID temuan")
	if err != nil {
		return CommentResponse{}, err
	}
	body, err := validateCommentBody(req.Body)
	if err != nil {
		return CommentResponse{}, err
	}
	commentID, err := uuid.NewV7()
	if err != nil {
		return CommentResponse{}, apperror.Internal(err)
	}
	now := s.now()
	var saved FindingComment

	err = s.repo.WithinTx(ctx, func(txRepo *Repository, tx *gorm.DB) error {
		exists, txErr := txRepo.FindingExists(ctx, findingID)
		if txErr != nil {
			return apperror.Internal(txErr)
		}
		if !exists {
			return apperror.NotFound("Temuan tidak ditemukan.")
		}
		rec := FindingComment{
			ID:        commentID,
			FindingID: findingID,
			AuthorID:  &actorID,
			Body:      body,
			CreatedAt: now,
			UpdatedAt: now,
		}
		if txErr := txRepo.CreateComment(ctx, rec); txErr != nil {
			return apperror.Internal(txErr)
		}
		if txErr := s.audit.RecordInTx(ctx, tx, auditlog.Entry{
			ActorID:      &actorID,
			Action:       "finding_comment.create",
			ResourceType: "finding_comment",
			ResourceID:   &commentID,
			Metadata:     map[string]any{"size_bytes": len(body)},
			IPAddress:    ip,
		}); txErr != nil {
			return apperror.Internal(txErr)
		}
		loaded, txErr := txRepo.GetComment(ctx, findingID, commentID)
		if txErr != nil {
			return apperror.Internal(txErr)
		}
		saved = loaded
		return nil
	})
	if err != nil {
		return CommentResponse{}, err
	}
	return toCommentResponse(saved), nil
}

func (s *Service) UpdateComment(ctx context.Context, findingIDRaw, commentIDRaw string, req UpdateCommentRequest, actorID uuid.UUID, ip string) (CommentResponse, error) {
	findingID, err := parseUUID(findingIDRaw, "ID temuan")
	if err != nil {
		return CommentResponse{}, err
	}
	commentID, err := parseUUID(commentIDRaw, "ID komentar")
	if err != nil {
		return CommentResponse{}, err
	}
	body, err := validateCommentBody(req.Body)
	if err != nil {
		return CommentResponse{}, err
	}
	var updated FindingComment
	err = s.repo.WithinTx(ctx, func(txRepo *Repository, tx *gorm.DB) error {
		existing, txErr := txRepo.GetComment(ctx, findingID, commentID)
		if txErr != nil {
			if errors.Is(txErr, ErrNotFound) {
				return apperror.NotFound("Komentar tidak ditemukan.")
			}
			return apperror.Internal(txErr)
		}
		if existing.AuthorID == nil || *existing.AuthorID != actorID {
			return apperror.New(http.StatusForbidden, apperror.CodeForbidden, "Hanya penulis yang dapat mengubah komentar ini.", nil)
		}
		if _, txErr := txRepo.UpdateCommentBody(ctx, findingID, commentID, body, s.now()); txErr != nil {
			return apperror.Internal(txErr)
		}
		if txErr := s.audit.RecordInTx(ctx, tx, auditlog.Entry{
			ActorID:      &actorID,
			Action:       "finding_comment.update",
			ResourceType: "finding_comment",
			ResourceID:   &commentID,
			Metadata:     map[string]any{"size_bytes": len(body)},
			IPAddress:    ip,
		}); txErr != nil {
			return apperror.Internal(txErr)
		}
		loaded, txErr := txRepo.GetComment(ctx, findingID, commentID)
		if txErr != nil {
			return apperror.Internal(txErr)
		}
		updated = loaded
		return nil
	})
	if err != nil {
		return CommentResponse{}, err
	}
	return toCommentResponse(updated), nil
}

func (s *Service) DeleteComment(ctx context.Context, findingIDRaw, commentIDRaw string, actorID uuid.UUID, ip string) error {
	findingID, err := parseUUID(findingIDRaw, "ID temuan")
	if err != nil {
		return err
	}
	commentID, err := parseUUID(commentIDRaw, "ID komentar")
	if err != nil {
		return err
	}
	return s.repo.WithinTx(ctx, func(txRepo *Repository, tx *gorm.DB) error {
		existing, txErr := txRepo.GetComment(ctx, findingID, commentID)
		if txErr != nil {
			if errors.Is(txErr, ErrNotFound) {
				return apperror.NotFound("Komentar tidak ditemukan.")
			}
			return apperror.Internal(txErr)
		}
		if existing.AuthorID == nil || *existing.AuthorID != actorID {
			return apperror.New(http.StatusForbidden, apperror.CodeForbidden, "Hanya penulis yang dapat menghapus komentar ini.", nil)
		}
		if _, txErr := txRepo.SoftDeleteComment(ctx, findingID, commentID, s.now()); txErr != nil {
			return apperror.Internal(txErr)
		}
		if txErr := s.audit.RecordInTx(ctx, tx, auditlog.Entry{
			ActorID:      &actorID,
			Action:       "finding_comment.delete",
			ResourceType: "finding_comment",
			ResourceID:   &commentID,
			IPAddress:    ip,
		}); txErr != nil {
			return apperror.Internal(txErr)
		}
		return nil
	})
}

func (s *Service) ListEvidences(ctx context.Context, findingIDRaw string) ([]EvidenceResponse, error) {
	findingID, err := parseUUID(findingIDRaw, "ID temuan")
	if err != nil {
		return nil, err
	}
	exists, err := s.repo.FindingExists(ctx, findingID)
	if err != nil {
		return nil, apperror.Internal(err)
	}
	if !exists {
		return nil, apperror.NotFound("Temuan tidak ditemukan.")
	}
	rows, err := s.repo.ListEvidences(ctx, findingID)
	if err != nil {
		return nil, apperror.Internal(err)
	}
	out := make([]EvidenceResponse, 0, len(rows))
	for _, row := range rows {
		out = append(out, toEvidenceResponse(row))
	}
	return out, nil
}

func (s *Service) UploadEvidence(ctx context.Context, findingIDRaw string, header *multipart.FileHeader, actorID uuid.UUID, ip string) (EvidenceResponse, error) {
	if s.storage == nil {
		return EvidenceResponse{}, apperror.Internal(errors.New("evidence storage is not configured"))
	}
	findingID, err := parseUUID(findingIDRaw, "ID temuan")
	if err != nil {
		return EvidenceResponse{}, err
	}
	exists, err := s.repo.FindingExists(ctx, findingID)
	if err != nil {
		return EvidenceResponse{}, apperror.Internal(err)
	}
	if !exists {
		return EvidenceResponse{}, apperror.NotFound("Temuan tidak ditemukan.")
	}

	stored, err := s.storage.Save(ctx, header)
	if err != nil {
		return EvidenceResponse{}, err
	}

	evidenceID, err := uuid.NewV7()
	if err != nil {
		s.cleanupFile(ctx, stored.Key)
		return EvidenceResponse{}, apperror.Internal(err)
	}
	safeName := SanitizeOriginalFilename(header.Filename)
	var saved FindingEvidence

	dbErr := s.repo.WithinTx(ctx, func(txRepo *Repository, tx *gorm.DB) error {
		rec := FindingEvidence{
			ID:           evidenceID,
			FindingID:    findingID,
			StorageKey:   stored.Key,
			OriginalName: safeName,
			MimeType:     stored.ContentType,
			SizeBytes:    stored.Size,
			UploadedBy:   &actorID,
			CreatedAt:    s.now(),
		}
		if txErr := txRepo.CreateEvidence(ctx, rec); txErr != nil {
			return apperror.Internal(txErr)
		}
		if txErr := s.audit.RecordInTx(ctx, tx, auditlog.Entry{
			ActorID:      &actorID,
			Action:       "finding_evidence.upload",
			ResourceType: "finding_evidence",
			ResourceID:   &evidenceID,
			Metadata:     map[string]any{"size_bytes": int(stored.Size)},
			IPAddress:    ip,
		}); txErr != nil {
			return apperror.Internal(txErr)
		}
		loaded, txErr := txRepo.GetEvidence(ctx, findingID, evidenceID)
		if txErr != nil {
			return apperror.Internal(txErr)
		}
		saved = loaded
		return nil
	})
	if dbErr != nil {
		s.cleanupFile(ctx, stored.Key)
		return EvidenceResponse{}, dbErr
	}
	return toEvidenceResponse(saved), nil
}

type DownloadResult struct {
	Reader       io.ReadCloser
	OriginalName string
	MimeType     string
	SizeBytes    int64
}

func (s *Service) OpenEvidenceDownload(ctx context.Context, findingIDRaw, evidenceIDRaw string) (DownloadResult, error) {
	if s.storage == nil {
		return DownloadResult{}, apperror.Internal(errors.New("evidence storage is not configured"))
	}
	findingID, err := parseUUID(findingIDRaw, "ID temuan")
	if err != nil {
		return DownloadResult{}, err
	}
	evidenceID, err := parseUUID(evidenceIDRaw, "ID bukti")
	if err != nil {
		return DownloadResult{}, err
	}
	rec, err := s.repo.GetEvidence(ctx, findingID, evidenceID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return DownloadResult{}, apperror.NotFound("Bukti tidak ditemukan.")
		}
		return DownloadResult{}, apperror.Internal(err)
	}
	rc, err := s.storage.Open(ctx, rec.StorageKey)
	if err != nil {
		return DownloadResult{}, err
	}
	return DownloadResult{
		Reader:       rc,
		OriginalName: SanitizeOriginalFilename(rec.OriginalName),
		MimeType:     rec.MimeType,
		SizeBytes:    rec.SizeBytes,
	}, nil
}

func (s *Service) DeleteEvidence(ctx context.Context, findingIDRaw, evidenceIDRaw string, actorID uuid.UUID, ip string) error {
	if s.storage == nil {
		return apperror.Internal(errors.New("evidence storage is not configured"))
	}
	findingID, err := parseUUID(findingIDRaw, "ID temuan")
	if err != nil {
		return err
	}
	evidenceID, err := parseUUID(evidenceIDRaw, "ID bukti")
	if err != nil {
		return err
	}
	var storageKey string
	err = s.repo.WithinTx(ctx, func(txRepo *Repository, tx *gorm.DB) error {
		rec, txErr := txRepo.GetEvidence(ctx, findingID, evidenceID)
		if txErr != nil {
			if errors.Is(txErr, ErrNotFound) {
				return apperror.NotFound("Bukti tidak ditemukan.")
			}
			return apperror.Internal(txErr)
		}
		if rec.UploadedBy == nil || *rec.UploadedBy != actorID {
			return apperror.New(http.StatusForbidden, apperror.CodeForbidden, "Hanya pengunggah yang dapat menghapus bukti ini.", nil)
		}
		storageKey = rec.StorageKey
		if _, txErr := txRepo.DeleteEvidence(ctx, findingID, evidenceID); txErr != nil {
			return apperror.Internal(txErr)
		}
		if txErr := s.audit.RecordInTx(ctx, tx, auditlog.Entry{
			ActorID:      &actorID,
			Action:       "finding_evidence.delete",
			ResourceType: "finding_evidence",
			ResourceID:   &evidenceID,
			Metadata:     map[string]any{"size_bytes": int(rec.SizeBytes)},
			IPAddress:    ip,
		}); txErr != nil {
			return apperror.Internal(txErr)
		}
		return nil
	})
	if err != nil {
		return err
	}
	s.cleanupFile(ctx, storageKey)
	return nil
}

func (s *Service) cleanupFile(ctx context.Context, key string) {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := s.storage.Delete(cleanupCtx, key); err != nil {
		s.logger.Error("failed to delete evidence file from storage", "error", err)
	}
}
