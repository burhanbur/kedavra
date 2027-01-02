package greybox

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/bmafazi/kedavra/apps/api/internal/modules/auditlog"
	platformcrypto "github.com/bmafazi/kedavra/apps/api/internal/platform/crypto"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/apperror"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

const maxProfileTTL = 30 * 24 * time.Hour

var (
	headerNamePattern = regexp.MustCompile(`^[A-Za-z0-9-]+$`)
	blockedHeaders    = map[string]bool{
		"host": true, "content-length": true, "transfer-encoding": true,
		"connection": true, "proxy-authorization": true, "user-agent": true,
	}
)

type auditRecorder interface {
	RecordInTx(ctx context.Context, tx *gorm.DB, entry auditlog.Entry) error
}

type CreateProfileInput struct {
	Name      string `json:"name" validate:"required,min=2,max=120"`
	AuthType  string `json:"auth_type" validate:"required,oneof=bearer_token cookie custom_header"`
	Secret    string `json:"secret" validate:"required,min=4,max=4096"`
	RoleLabel string `json:"role_label" validate:"omitempty,min=2,max=60"`
	ExpiresAt string `json:"expires_at" validate:"required"`
}

type UpdateProfileInput struct {
	Name      *string `json:"name" validate:"omitempty,min=2,max=120"`
	Secret    *string `json:"secret" validate:"omitempty,min=4,max=4096"`
	RoleLabel *string `json:"role_label" validate:"omitempty,min=2,max=60"`
	IsActive  *bool   `json:"is_active"`
	ExpiresAt *string `json:"expires_at"`
}

type Service struct {
	repo   *Repository
	audit  auditRecorder
	cipher *platformcrypto.Cipher
	now    func() time.Time
}

func NewService(repo *Repository, audit auditRecorder, cipher *platformcrypto.Cipher) *Service {
	return &Service{
		repo:   repo,
		audit:  audit,
		cipher: cipher,
		now:    func() time.Time { return time.Now().UTC() },
	}
}

func (s *Service) ListByAsset(ctx context.Context, assetIDStr string) ([]AuthProfileResponse, error) {
	assetID, err := uuid.Parse(strings.TrimSpace(assetIDStr))
	if err != nil {
		return nil, apperror.BadRequest("ID aset tidak valid.")
	}
	if err := s.repo.EnsureAssetExists(ctx, assetID); err != nil {
		if errors.Is(err, ErrAssetMissing) {
			return nil, apperror.NotFound("Aset tidak ditemukan.")
		}
		return nil, apperror.Internal(err)
	}
	rows, err := s.repo.ListByAsset(ctx, assetID)
	if err != nil {
		return nil, apperror.Internal(err)
	}
	now := s.now()
	out := make([]AuthProfileResponse, 0, len(rows))
	for _, r := range rows {
		out = append(out, toResponse(r, now))
	}
	return out, nil
}

func (s *Service) Create(ctx context.Context, assetIDStr string, req CreateProfileInput, actorID uuid.UUID, ipAddress string) (AuthProfileResponse, error) {
	if s.cipher == nil {
		return AuthProfileResponse{}, apperror.New(http.StatusServiceUnavailable, "ENCRYPTION_UNAVAILABLE", "Kunci enkripsi server (KEDAVRA_MASTER_KEY) belum dikonfigurasi.", nil)
	}
	assetID, err := uuid.Parse(strings.TrimSpace(assetIDStr))
	if err != nil {
		return AuthProfileResponse{}, apperror.BadRequest("ID aset tidak valid.")
	}
	baseURL, err := s.repo.GetAssetBaseURL(ctx, assetID)
	if err != nil {
		if errors.Is(err, ErrAssetMissing) {
			return AuthProfileResponse{}, apperror.NotFound("Aset tidak ditemukan.")
		}
		return AuthProfileResponse{}, apperror.Internal(err)
	}
	origin, err := CanonicalOrigin(baseURL)
	if err != nil {
		return AuthProfileResponse{}, apperror.BadRequest("Origin aset tidak valid.")
	}
	now := s.now()
	expiresAt, err := parseFutureExpiry(req.ExpiresAt, now)
	if err != nil {
		return AuthProfileResponse{}, err
	}
	if _, _, err := BuildAuthHeader(req.AuthType, req.Secret); err != nil {
		return AuthProfileResponse{}, err
	}
	encrypted, err := s.cipher.Encrypt(strings.TrimSpace(req.Secret))
	if err != nil {
		return AuthProfileResponse{}, apperror.Internal(err)
	}
	roleLabel := strings.TrimSpace(req.RoleLabel)
	if roleLabel == "" {
		roleLabel = "standard_user"
	}
	id, err := uuid.NewV7()
	if err != nil {
		return AuthProfileResponse{}, apperror.Internal(err)
	}
	row := AuthProfile{
		ID:              id,
		AssetID:         assetID,
		BoundOrigin:     origin,
		Name:            strings.TrimSpace(req.Name),
		AuthType:        req.AuthType,
		SecretEncrypted: encrypted,
		RoleLabel:       roleLabel,
		IsActive:        true,
		ExpiresAt:       expiresAt,
		CreatedBy:       &actorID,
		CreatedAt:       now,
		UpdatedAt:       now,
	}

	var created AuthProfile
	err = s.repo.WithinTxWithDB(ctx, func(txRepo *Repository, tx *gorm.DB) error {
		var cerr error
		created, cerr = txRepo.Create(ctx, row)
		if cerr != nil {
			return cerr
		}
		if s.audit != nil {
			resID := created.ID
			return s.audit.RecordInTx(ctx, tx, auditlog.Entry{
				ActorID:      &actorID,
				Action:       "greybox_profile.created",
				ResourceType: "greybox_auth_profile",
				ResourceID:   &resID,
				IPAddress:    ipAddress,
				Metadata: map[string]any{
					"mode":      "grey_box",
					"is_active": true,
				},
			})
		}
		return nil
	})
	if err != nil {
		return AuthProfileResponse{}, apperror.Internal(err)
	}
	return toResponse(created, now), nil
}

func (s *Service) Update(ctx context.Context, assetIDStr, profileIDStr string, req UpdateProfileInput, actorID uuid.UUID, ipAddress string) (AuthProfileResponse, error) {
	assetID, err := uuid.Parse(strings.TrimSpace(assetIDStr))
	if err != nil {
		return AuthProfileResponse{}, apperror.BadRequest("ID aset tidak valid.")
	}
	profileID, err := uuid.Parse(strings.TrimSpace(profileIDStr))
	if err != nil {
		return AuthProfileResponse{}, apperror.BadRequest("ID profil auth tidak valid.")
	}
	existing, err := s.repo.GetByAssetAndID(ctx, assetID, profileID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return AuthProfileResponse{}, apperror.NotFound("Profil auth grey-box tidak ditemukan.")
		}
		return AuthProfileResponse{}, apperror.Internal(err)
	}

	now := s.now()
	updates := map[string]any{"updated_at": now}
	if req.Name != nil {
		updates["name"] = strings.TrimSpace(*req.Name)
	}
	if req.RoleLabel != nil {
		updates["role_label"] = strings.TrimSpace(*req.RoleLabel)
	}
	if req.IsActive != nil {
		if *req.IsActive {
			baseURL, berr := s.repo.GetAssetBaseURL(ctx, assetID)
			if berr != nil {
				return AuthProfileResponse{}, apperror.Internal(berr)
			}
			curOrigin, oerr := CanonicalOrigin(baseURL)
			if oerr != nil || existing.BoundOrigin == "" || existing.BoundOrigin != curOrigin {
				return AuthProfileResponse{}, apperror.BadRequest("Profil auth lama tidak dapat diaktifkan kembali karena origin aset sudah berubah.")
			}
		}
		updates["is_active"] = *req.IsActive
	}
	if req.ExpiresAt != nil {
		exp, perr := parseFutureExpiry(*req.ExpiresAt, now)
		if perr != nil {
			return AuthProfileResponse{}, perr
		}
		updates["expires_at"] = exp
	}
	if req.Secret != nil {
		if s.cipher == nil {
			return AuthProfileResponse{}, apperror.New(http.StatusServiceUnavailable, "ENCRYPTION_UNAVAILABLE", "Kunci enkripsi server (KEDAVRA_MASTER_KEY) belum dikonfigurasi.", nil)
		}
		if _, _, verr := BuildAuthHeader(existing.AuthType, *req.Secret); verr != nil {
			return AuthProfileResponse{}, verr
		}
		enc, eerr := s.cipher.Encrypt(strings.TrimSpace(*req.Secret))
		if eerr != nil {
			return AuthProfileResponse{}, apperror.Internal(eerr)
		}
		updates["secret_encrypted"] = enc
	}

	err = s.repo.WithinTxWithDB(ctx, func(txRepo *Repository, tx *gorm.DB) error {
		if uerr := txRepo.Update(ctx, assetID, profileID, updates); uerr != nil {
			return uerr
		}
		if s.audit != nil {
			resID := profileID
			activeVal := existing.IsActive
			if req.IsActive != nil {
				activeVal = *req.IsActive
			}
			return s.audit.RecordInTx(ctx, tx, auditlog.Entry{
				ActorID:      &actorID,
				Action:       "greybox_profile.updated",
				ResourceType: "greybox_auth_profile",
				ResourceID:   &resID,
				IPAddress:    ipAddress,
				Metadata: map[string]any{
					"mode":      "grey_box",
					"is_active": activeVal,
				},
			})
		}
		return nil
	})
	if err != nil {
		return AuthProfileResponse{}, apperror.Internal(err)
	}
	updated, err := s.repo.GetByAssetAndID(ctx, assetID, profileID)
	if err != nil {
		return AuthProfileResponse{}, apperror.Internal(err)
	}
	return toResponse(updated, now), nil
}

func (s *Service) Delete(ctx context.Context, assetIDStr, profileIDStr string, actorID uuid.UUID, ipAddress string) error {
	assetID, err := uuid.Parse(strings.TrimSpace(assetIDStr))
	if err != nil {
		return apperror.BadRequest("ID aset tidak valid.")
	}
	profileID, err := uuid.Parse(strings.TrimSpace(profileIDStr))
	if err != nil {
		return apperror.BadRequest("ID profil auth tidak valid.")
	}
	err = s.repo.WithinTxWithDB(ctx, func(txRepo *Repository, tx *gorm.DB) error {
		if derr := txRepo.Delete(ctx, assetID, profileID); derr != nil {
			return derr
		}
		if s.audit != nil {
			resID := profileID
			return s.audit.RecordInTx(ctx, tx, auditlog.Entry{
				ActorID:      &actorID,
				Action:       "greybox_profile.deleted",
				ResourceType: "greybox_auth_profile",
				ResourceID:   &resID,
				IPAddress:    ipAddress,
				Metadata: map[string]any{
					"mode": "grey_box",
				},
			})
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return apperror.NotFound("Profil auth grey-box tidak ditemukan.")
		}
		return apperror.Internal(err)
	}
	return nil
}

// ValidateUsable checks that profile belongs to assetID, is active, and is not expired.
func (s *Service) ValidateUsable(ctx context.Context, assetID, profileID uuid.UUID) error {
	if s.cipher == nil {
		return apperror.New(http.StatusServiceUnavailable, "ENCRYPTION_UNAVAILABLE", "Kunci enkripsi server (KEDAVRA_MASTER_KEY) belum dikonfigurasi.", nil)
	}
	row, err := s.repo.GetByAssetAndID(ctx, assetID, profileID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return apperror.BadRequest("Profil auth grey-box tidak ditemukan untuk aset ini.")
		}
		return apperror.Internal(err)
	}
	if !row.IsActive {
		return apperror.BadRequest("Profil auth grey-box sedang nonaktif.")
	}
	baseURL, berr := s.repo.GetAssetBaseURL(ctx, assetID)
	if berr != nil {
		return apperror.Internal(berr)
	}
	curOrigin, oerr := CanonicalOrigin(baseURL)
	if oerr != nil || row.BoundOrigin == "" || row.BoundOrigin != curOrigin {
		return apperror.BadRequest("Profil auth grey-box tidak cocok dengan origin aset saat ini. Buat profil baru untuk origin baru.")
	}
	if !row.ExpiresAt.After(s.now()) {
		return apperror.BadRequest("Profil auth grey-box sudah kedaluwarsa. Perbarui masa berlaku atau buat profil baru.")
	}
	return nil
}

// ResolveAuthHeader decrypts the profile secret in memory only for an active grey-box scan.
// Callers MUST never log, store, or include the returned value in errors or findings.
func (s *Service) ResolveAuthHeader(ctx context.Context, assetID, profileID uuid.UUID) (string, string, string, time.Time, error) {
	if s.cipher == nil {
		return "", "", "", time.Time{}, errors.New("kunci enkripsi server belum dikonfigurasi")
	}
	row, err := s.repo.GetByAssetAndID(ctx, assetID, profileID)
	if err != nil {
		return "", "", "", time.Time{}, errors.New("profil auth grey-box tidak ditemukan")
	}
	if !row.IsActive {
		return "", "", "", time.Time{}, errors.New("profil auth grey-box nonaktif")
	}
	baseURL, berr := s.repo.GetAssetBaseURL(ctx, assetID)
	if berr != nil {
		return "", "", "", time.Time{}, errors.New("gagal memeriksa origin aset")
	}
	curOrigin, oerr := CanonicalOrigin(baseURL)
	if oerr != nil || row.BoundOrigin == "" || row.BoundOrigin != curOrigin {
		return "", "", "", time.Time{}, errors.New("profil auth grey-box tidak terikat ke origin aset saat ini")
	}
	if !row.ExpiresAt.After(s.now()) {
		return "", "", "", time.Time{}, errors.New("profil auth grey-box sudah kedaluwarsa")
	}
	plain, err := s.cipher.Decrypt(row.SecretEncrypted)
	if err != nil {
		return "", "", "", time.Time{}, errors.New("gagal mendekripsi profil auth grey-box")
	}
	name, val, err := BuildAuthHeader(row.AuthType, plain)
	if err != nil {
		return "", "", "", time.Time{}, err
	}
	return name, val, row.BoundOrigin, row.ExpiresAt.UTC(), nil
}

func BuildAuthHeader(authType, rawSecret string) (string, string, error) {
	secret := strings.TrimSpace(rawSecret)
	if secret == "" || strings.ContainsAny(secret, "\r\n") {
		return "", "", apperror.BadRequest("Nilai kredensial tidak valid.")
	}
	switch authType {
	case AuthTypeBearerToken:
		if strings.HasPrefix(strings.ToLower(secret), "bearer ") {
			return "Authorization", secret, nil
		}
		return "Authorization", "Bearer " + secret, nil
	case AuthTypeCookie:
		return "Cookie", secret, nil
	case AuthTypeCustomHeader:
		name, val, ok := strings.Cut(secret, ":")
		name = strings.TrimSpace(name)
		val = strings.TrimSpace(val)
		if !ok || !headerNamePattern.MatchString(name) || val == "" || blockedHeaders[strings.ToLower(name)] {
			return "", "", apperror.BadRequest("Format custom_header harus 'Nama-Header: nilai' dengan nama header yang aman.")
		}
		return name, val, nil
	default:
		return "", "", apperror.BadRequest("Tipe autentikasi grey-box tidak didukung.")
	}
}

func parseFutureExpiry(raw string, now time.Time) (time.Time, error) {
	trimmed := strings.TrimSpace(raw)
	parsed, err := time.Parse(time.RFC3339, trimmed)
	if err != nil {
		return time.Time{}, apperror.BadRequest("Format expires_at harus RFC3339 valid.")
	}
	parsed = parsed.UTC()
	if !parsed.After(now) {
		return time.Time{}, apperror.BadRequest("Masa berlaku (expires_at) harus di masa depan.")
	}
	if parsed.After(now.Add(maxProfileTTL)) {
		return time.Time{}, apperror.BadRequest("Masa berlaku profil auth sementara maksimal 30 hari.")
	}
	return parsed, nil
}

func toResponse(r AuthProfile, now time.Time) AuthProfileResponse {
	return AuthProfileResponse{
		ID:               r.ID,
		AssetID:          r.AssetID,
		BoundOrigin:      r.BoundOrigin,
		Name:             r.Name,
		AuthType:         r.AuthType,
		RoleLabel:        r.RoleLabel,
		IsActive:         r.IsActive,
		ExpiresAt:        r.ExpiresAt,
		IsExpired:        !r.ExpiresAt.After(now),
		SecretConfigured: r.SecretEncrypted != "",
		SecretMask:       platformcrypto.MaskedSentinel,
		CreatedBy:        r.CreatedBy,
		CreatedAt:        r.CreatedAt,
		UpdatedAt:        r.UpdatedAt,
	}
}

// CanonicalOrigin normalizes a URL to scheme://lowercase-host[:non-default-port].
func CanonicalOrigin(rawURL string) (string, error) {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || parsed.Host == "" {
		return "", errors.New("invalid origin URL")
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", errors.New("unsupported origin scheme")
	}
	host := strings.ToLower(parsed.Hostname())
	port := parsed.Port()
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port != "" {
		return scheme + "://" + host + ":" + port, nil
	}
	return scheme + "://" + host, nil
}
