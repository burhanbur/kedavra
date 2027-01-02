package notification

import (
	"context"
	"encoding/json"
	"errors"
	"hash/fnv"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/bmafazi/kedavra/apps/api/internal/modules/auditlog"
	platformcrypto "github.com/bmafazi/kedavra/apps/api/internal/platform/crypto"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/apperror"
	"github.com/google/uuid"
	"github.com/hibiken/asynq"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type Dispatcher interface {
	Dispatch(ctx context.Context, taskType string, payload any) (string, error)
}

type idempotentDispatcher interface {
	DispatchWithID(ctx context.Context, taskType, taskID string, payload any) (string, error)
}

type Service struct {
	db               *gorm.DB
	audit            *auditlog.Service
	cipher           *platformcrypto.Cipher
	dispatcher       Dispatcher
	sender           Sender
	allowedSMTPHosts map[string]struct{}
	logger           *slog.Logger
	now              func() time.Time
}

func NewService(db *gorm.DB, audit *auditlog.Service, cipher *platformcrypto.Cipher, dispatcher Dispatcher, sender Sender, logger *slog.Logger) *Service {
	if logger == nil {
		logger = slog.Default()
	}
	return &Service{
		db:               db,
		audit:            audit,
		cipher:           cipher,
		dispatcher:       dispatcher,
		sender:           sender,
		allowedSMTPHosts: make(map[string]struct{}),
		logger:           logger,
		now:              func() time.Time { return time.Now().UTC() },
	}
}

// WithAllowedSMTPHosts enforces the operator SMTP relay host:port allowlist during channel create/update.
func (s *Service) WithAllowedSMTPHosts(relays []string) *Service {
	s.allowedSMTPHosts = buildSMTPRelayAllowlist(relays)
	return s
}

func deliveryAdvisoryKey(id uuid.UUID) int64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte("notif-delivery:" + id.String()))
	return int64(h.Sum64())
}

func maskLastTail(s string) string {
	s = strings.TrimSpace(s)
	if len(s) <= 4 {
		return "****"
	}
	return "****" + s[len(s)-4:]
}

func maskEmail(s string) string {
	s = strings.TrimSpace(s)
	at := strings.IndexByte(s, '@')
	if at <= 0 {
		return "****"
	}
	return s[:1] + "***" + s[at:]
}

func buildMaskedSummary(channelType string, cfg ChannelConfig) map[string]any {
	switch channelType {
	case "telegram":
		return map[string]any{
			"chat_id":       maskLastTail(cfg.ChatID),
			"has_bot_token": strings.TrimSpace(cfg.BotToken) != "",
		}
	case "email":
		return map[string]any{
			"smtp_host":    strings.TrimSpace(cfg.SMTPHost),
			"smtp_port":    cfg.SMTPPort,
			"to_email":     maskEmail(cfg.ToEmail),
			"has_password": strings.TrimSpace(cfg.Password) != "",
		}
	case "webhook":
		host := ""
		if u, err := url.Parse(strings.TrimSpace(cfg.URL)); err == nil {
			host = u.Hostname()
		}
		return map[string]any{
			"webhook_host": host,
			"has_secret":   strings.TrimSpace(cfg.SecretHeader) != "",
		}
	default:
		return map[string]any{}
	}
}

func (s *Service) validateChannelConfig(channelType string, cfg ChannelConfig) error {
	switch channelType {
	case "telegram":
		if strings.TrimSpace(cfg.BotToken) == "" || strings.TrimSpace(cfg.ChatID) == "" {
			return apperror.New(http.StatusUnprocessableEntity, apperror.CodeValidation, "Bot token dan chat ID Telegram wajib diisi.", nil)
		}
		if strings.ContainsAny(cfg.BotToken, "\r\n ") {
			return apperror.New(http.StatusUnprocessableEntity, apperror.CodeValidation, "Format bot token Telegram tidak valid.", nil)
		}
	case "email":
		host := strings.ToLower(strings.TrimSpace(cfg.SMTPHost))
		if host == "" || cfg.SMTPPort < 1 || cfg.SMTPPort > 65535 || strings.TrimSpace(cfg.FromEmail) == "" || strings.TrimSpace(cfg.ToEmail) == "" {
			return apperror.New(http.StatusUnprocessableEntity, apperror.CodeValidation, "Konfigurasi SMTP (host, port, pengirim, penerima) wajib lengkap.", nil)
		}
		if strings.ContainsAny(cfg.FromEmail+cfg.ToEmail+cfg.SMTPHost, "\r\n") {
			return apperror.New(http.StatusUnprocessableEntity, apperror.CodeValidation, "Header atau host email tidak boleh mengandung karakter baris baru.", nil)
		}
		if len(s.allowedSMTPHosts) == 0 {
			return apperror.New(http.StatusUnprocessableEntity, apperror.CodeValidation, "Relay SMTP belum diizinkan oleh operator (SMTP_ALLOWED_HOSTS kosong).", nil)
		}
		if !isSMTPRelayAllowed(s.allowedSMTPHosts, host, cfg.SMTPPort) {
			return apperror.New(http.StatusUnprocessableEntity, apperror.CodeValidation, "Pasangan host:port relay SMTP tidak termasuk daftar SMTP_ALLOWED_HOSTS.", nil)
		}
	case "webhook":
		if err := ValidateWebhookURL(cfg.URL); err != nil {
			return apperror.New(http.StatusUnprocessableEntity, apperror.CodeValidation, err.Error(), nil)
		}
	default:
		return apperror.New(http.StatusUnprocessableEntity, apperror.CodeValidation, "Tipe channel tidak valid.", nil)
	}
	return nil
}

func (s *Service) toMaskedResponse(rec ChannelRecord) MaskedChannelResponse {
	summary := map[string]any{}
	if s.cipher != nil {
		if raw, err := s.cipher.Decrypt(rec.ConfigEncrypted); err == nil {
			var cfg ChannelConfig
			if json.Unmarshal([]byte(raw), &cfg) == nil {
				summary = buildMaskedSummary(rec.ChannelType, cfg)
			}
		}
	}
	return MaskedChannelResponse{
		ID:          rec.ID,
		Name:        rec.Name,
		ChannelType: rec.ChannelType,
		MinSeverity: rec.MinSeverity,
		IsActive:    rec.IsActive,
		Summary:     summary,
		CreatedBy:   rec.CreatedBy,
		CreatedAt:   rec.CreatedAt,
		UpdatedAt:   rec.UpdatedAt,
	}
}

func (s *Service) ListChannels(ctx context.Context) ([]MaskedChannelResponse, error) {
	rows := make([]ChannelRecord, 0)
	if err := s.db.WithContext(ctx).Order("created_at DESC").Find(&rows).Error; err != nil {
		return nil, apperror.Internal(err)
	}
	out := make([]MaskedChannelResponse, 0, len(rows))
	for _, r := range rows {
		out = append(out, s.toMaskedResponse(r))
	}
	return out, nil
}

func (s *Service) CreateChannel(ctx context.Context, req CreateChannelRequest, actorID uuid.UUID, ip string) (MaskedChannelResponse, error) {
	if s.cipher == nil {
		return MaskedChannelResponse{}, apperror.New(http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "APP_MASTER_KEY belum dikonfigurasi untuk enkripsi notifikasi.", nil)
	}
	if err := s.validateChannelConfig(req.ChannelType, req.Config); err != nil {
		return MaskedChannelResponse{}, err
	}
	cfgBytes, err := json.Marshal(req.Config)
	if err != nil {
		return MaskedChannelResponse{}, apperror.Internal(err)
	}
	encrypted, err := s.cipher.Encrypt(string(cfgBytes))
	if err != nil {
		return MaskedChannelResponse{}, apperror.Internal(err)
	}
	isActive := true
	if req.IsActive != nil {
		isActive = *req.IsActive
	}
	id, err := uuid.NewV7()
	if err != nil {
		return MaskedChannelResponse{}, apperror.Internal(err)
	}
	now := s.now()
	rec := ChannelRecord{
		ID:              id,
		Name:            strings.TrimSpace(req.Name),
		ChannelType:     req.ChannelType,
		ConfigEncrypted: encrypted,
		MinSeverity:     req.MinSeverity,
		IsActive:        isActive,
		CreatedBy:       &actorID,
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	err = s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if txErr := tx.Select("*").Create(&rec).Error; txErr != nil {
			return apperror.Internal(txErr)
		}
		return s.audit.RecordInTx(ctx, tx, auditlog.Entry{
			ActorID:      &actorID,
			Action:       "notification_channel.created",
			ResourceType: "notification_channel",
			ResourceID:   &rec.ID,
			Metadata: map[string]any{
				"channel_type": rec.ChannelType,
				"severity":     rec.MinSeverity,
				"is_active":    rec.IsActive,
			},
			IPAddress: ip,
		})
	})
	if err != nil {
		return MaskedChannelResponse{}, err
	}
	return s.toMaskedResponse(rec), nil
}

func (s *Service) UpdateChannel(ctx context.Context, rawID string, req UpdateChannelRequest, actorID uuid.UUID, ip string) (MaskedChannelResponse, error) {
	id, err := uuid.Parse(strings.TrimSpace(rawID))
	if err != nil {
		return MaskedChannelResponse{}, apperror.BadRequest("ID channel tidak valid.")
	}
	if req.Name == nil && req.MinSeverity == nil && req.IsActive == nil && req.Config == nil {
		return MaskedChannelResponse{}, apperror.BadRequest("Tidak ada perubahan yang dikirim.")
	}
	now := s.now()
	var rec ChannelRecord
	err = s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if txErr := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("id = ?", id).First(&rec).Error; txErr != nil {
			if errors.Is(txErr, gorm.ErrRecordNotFound) {
				return apperror.NotFound("Channel notifikasi tidak ditemukan.")
			}
			return apperror.Internal(txErr)
		}
		if req.Name != nil {
			rec.Name = strings.TrimSpace(*req.Name)
		}
		if req.MinSeverity != nil {
			rec.MinSeverity = *req.MinSeverity
		}
		if req.IsActive != nil {
			rec.IsActive = *req.IsActive
		}
		if req.Config != nil {
			if s.cipher == nil {
				return apperror.New(http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "APP_MASTER_KEY belum dikonfigurasi.", nil)
			}
			if vErr := s.validateChannelConfig(rec.ChannelType, *req.Config); vErr != nil {
				return vErr
			}
			b, mErr := json.Marshal(*req.Config)
			if mErr != nil {
				return apperror.Internal(mErr)
			}
			enc, eErr := s.cipher.Encrypt(string(b))
			if eErr != nil {
				return apperror.Internal(eErr)
			}
			rec.ConfigEncrypted = enc
		}
		rec.UpdatedAt = now
		if txErr := tx.Save(&rec).Error; txErr != nil {
			return apperror.Internal(txErr)
		}
		return s.audit.RecordInTx(ctx, tx, auditlog.Entry{
			ActorID:      &actorID,
			Action:       "notification_channel.updated",
			ResourceType: "notification_channel",
			ResourceID:   &rec.ID,
			Metadata: map[string]any{
				"channel_type": rec.ChannelType,
				"severity":     rec.MinSeverity,
				"is_active":    rec.IsActive,
			},
			IPAddress: ip,
		})
	})
	if err != nil {
		return MaskedChannelResponse{}, err
	}
	return s.toMaskedResponse(rec), nil
}

func (s *Service) DeleteChannel(ctx context.Context, rawID string, actorID uuid.UUID, ip string) error {
	id, err := uuid.Parse(strings.TrimSpace(rawID))
	if err != nil {
		return apperror.BadRequest("ID channel tidak valid.")
	}
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var rec ChannelRecord
		if txErr := tx.Where("id = ?", id).First(&rec).Error; txErr != nil {
			if errors.Is(txErr, gorm.ErrRecordNotFound) {
				return apperror.NotFound("Channel notifikasi tidak ditemukan.")
			}
			return apperror.Internal(txErr)
		}
		if txErr := tx.Delete(&rec).Error; txErr != nil {
			return apperror.Internal(txErr)
		}
		return s.audit.RecordInTx(ctx, tx, auditlog.Entry{
			ActorID:      &actorID,
			Action:       "notification_channel.deleted",
			ResourceType: "notification_channel",
			ResourceID:   &id,
			Metadata: map[string]any{
				"channel_type": rec.ChannelType,
				"is_active":    rec.IsActive,
			},
			IPAddress: ip,
		})
	})
}

func (s *Service) SendTest(ctx context.Context, rawID string, actorID uuid.UUID, ip string) error {
	id, err := uuid.Parse(strings.TrimSpace(rawID))
	if err != nil {
		return apperror.BadRequest("ID channel tidak valid.")
	}
	if s.cipher == nil || s.sender == nil {
		return apperror.New(http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Layanan pengiriman notifikasi belum tersedia.", nil)
	}
	var rec ChannelRecord
	if err := s.db.WithContext(ctx).Where("id = ?", id).First(&rec).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return apperror.NotFound("Channel notifikasi tidak ditemukan.")
		}
		return apperror.Internal(err)
	}
	rawCfg, err := s.cipher.Decrypt(rec.ConfigEncrypted)
	if err != nil {
		return apperror.Internal(err)
	}
	var cfg ChannelConfig
	if err := json.Unmarshal([]byte(rawCfg), &cfg); err != nil {
		return apperror.Internal(err)
	}
	msg := BuildTestAlertMessage(rec.Name)
	sendErr := s.sender.Send(ctx, rec.ChannelType, cfg, msg)
	status := "sent"
	if sendErr != nil {
		status = "failed"
	}
	_ = s.audit.Record(ctx, auditlog.Entry{
		ActorID:      &actorID,
		Action:       "notification_channel.test",
		ResourceType: "notification_channel",
		ResourceID:   &rec.ID,
		Metadata: map[string]any{
			"channel_type": rec.ChannelType,
			"status":       status,
		},
		IPAddress: ip,
	})
	if sendErr != nil {
		return apperror.New(http.StatusBadGateway, "NOTIFICATION_FAILED", sanitizeDeliveryError(sendErr, cfg), nil)
	}
	return nil
}

func (s *Service) ListDeliveries(ctx context.Context, limit int) ([]DeliveryResponse, error) {
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	rows := make([]DeliveryResponse, 0)
	err := s.db.WithContext(ctx).Raw(`
		SELECT d.id, d.channel_id, c.name AS channel_name, c.channel_type,
		       d.scan_run_id, d.status::text AS status, d.attempt_count,
		       d.last_error, d.sent_at, d.created_at
		FROM notification_deliveries d
		JOIN notification_channels c ON c.id = d.channel_id
		ORDER BY d.created_at DESC
		LIMIT ?
	`, limit).Scan(&rows).Error
	if err != nil {
		return nil, apperror.Internal(err)
	}
	return rows, nil
}

// EnqueueForScanRun idempotently creates pending delivery rows for active channels whose
// min_severity threshold is met by scanRunID and dispatches async delivery jobs.
// Re-running for the same scanRunID never creates duplicate delivery rows.
func (s *Service) EnqueueForScanRun(ctx context.Context, scanRunID uuid.UUID) (int, error) {
	if s.dispatcher == nil {
		return 0, nil
	}

	var createdIDs []uuid.UUID
	now := s.now()
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var runInfo struct {
			ID            uuid.UUID `gorm:"column:id"`
			Status        string    `gorm:"column:status"`
			CriticalCount int       `gorm:"column:critical_count"`
			HighCount     int       `gorm:"column:high_count"`
			MediumCount   int       `gorm:"column:medium_count"`
		}
		if txErr := tx.Raw(`
			SELECT id, status::text AS status, critical_count, high_count, medium_count
			FROM scan_runs
			WHERE id = ?
			FOR UPDATE
		`, scanRunID).Scan(&runInfo).Error; txErr != nil {
			return txErr
		}
		if runInfo.ID == uuid.Nil || runInfo.Status != "completed" {
			return nil
		}
		highest := ""
		switch {
		case runInfo.CriticalCount > 0:
			highest = "critical"
		case runInfo.HighCount > 0:
			highest = "high"
		case runInfo.MediumCount > 0:
			highest = "medium"
		default:
			return nil
		}

		var channels []ChannelRecord
		if txErr := tx.Where("is_active = true").Find(&channels).Error; txErr != nil {
			return txErr
		}
		for _, ch := range channels {
			if severityRank(highest) < severityRank(ch.MinSeverity) {
				continue
			}
			var exists bool
			if txErr := tx.Raw(`
				SELECT EXISTS(
					SELECT 1 FROM notification_deliveries
					WHERE channel_id = ? AND scan_run_id = ?
				)
			`, ch.ID, scanRunID).Scan(&exists).Error; txErr != nil {
				return txErr
			}
			if exists {
				continue
			}
			delID, idErr := uuid.NewV7()
			if idErr != nil {
				return idErr
			}
			rec := DeliveryRecord{
				ID:           delID,
				ChannelID:    ch.ID,
				ScanRunID:    scanRunID,
				Status:       "pending",
				AttemptCount: 0,
				CreatedAt:    now,
			}
			if txErr := tx.Select("*").Create(&rec).Error; txErr != nil {
				return txErr
			}
			createdIDs = append(createdIDs, delID)
		}
		return nil
	})
	if err != nil {
		return 0, err
	}

	enqueued := 0
	for _, delID := range createdIDs {
		payload := NotificationJobPayload{DeliveryID: delID.String()}
		var dispErr error
		if idDisp, ok := s.dispatcher.(idempotentDispatcher); ok {
			_, dispErr = idDisp.DispatchWithID(ctx, TaskNotificationDeliver, "notification-deliver:"+delID.String(), payload)
		} else {
			_, dispErr = s.dispatcher.Dispatch(ctx, TaskNotificationDeliver, payload)
		}
		if dispErr != nil {
			msg := "Gagal memasukkan notifikasi ke antrean worker."
			_ = s.db.WithContext(ctx).Model(&DeliveryRecord{}).
				Where("id = ?", delID).
				Updates(map[string]any{"status": "failed", "last_error": msg}).Error
			continue
		}
		enqueued++
	}
	return enqueued, nil
}

// ProcessDelivery executes a single delivery row under a cross-process PostgreSQL advisory
// lock so two workers can never send the same delivery concurrently. Disabled channels are
// stopped cleanly without retrying; transient send failures return a sanitized error for retry.
func (s *Service) ProcessDelivery(ctx context.Context, deliveryID uuid.UUID) error {
	if s.cipher == nil || s.sender == nil {
		return errors.New("notification cipher or sender not configured")
	}

	// Pin the advisory lock and every query for this delivery attempt to a single
	// pool connection (without holding an open DB transaction during network I/O)
	// so pools with MaxOpenConns=1 never deadlock.
	return s.db.WithContext(ctx).Connection(func(scopedDB *gorm.DB) error {
		q := func() *gorm.DB {
			return scopedDB.Session(&gorm.Session{NewDB: true}).WithContext(ctx)
		}
		lockKey := deliveryAdvisoryKey(deliveryID)
		var acquired bool
		if err := q().Raw(`SELECT pg_try_advisory_lock($1)`, lockKey).Scan(&acquired).Error; err != nil {
			return err
		}
		if !acquired {
			// Another processor is currently sending this delivery; avoid duplicate send.
			return nil
		}
		defer func() {
			unlockCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = scopedDB.Session(&gorm.Session{NewDB: true}).WithContext(unlockCtx).Exec(`SELECT pg_advisory_unlock($1)`, lockKey).Error
		}()

		var del DeliveryRecord
		if err := q().Where("id = ?", deliveryID).First(&del).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return nil
			}
			return err
		}
		if del.Status == "sent" {
			return nil
		}
		var ch ChannelRecord
		if err := q().Where("id = ?", del.ChannelID).First(&ch).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				_ = s.failDeliveryWithDB(q(), del.ID, "Channel notifikasi sudah dihapus.")
				return nil
			}
			return err
		}
		if !ch.IsActive {
			_ = s.failDeliveryWithDB(q(), del.ID, "Channel notifikasi dinonaktifkan sebelum pengiriman.")
			return nil
		}

		rawCfg, err := s.cipher.Decrypt(ch.ConfigEncrypted)
		if err != nil {
			return s.failDeliveryWithDB(q(), del.ID, "gagal mendekripsi konfigurasi channel")
		}
		var cfg ChannelConfig
		if err := json.Unmarshal([]byte(rawCfg), &cfg); err != nil {
			return s.failDeliveryWithDB(q(), del.ID, "format konfigurasi channel tidak valid")
		}

		var runMeta struct {
			AssetName     string `gorm:"column:asset_name"`
			Hostname      string `gorm:"column:hostname"`
			CriticalCount int    `gorm:"column:critical_count"`
			HighCount     int    `gorm:"column:high_count"`
			MediumCount   int    `gorm:"column:medium_count"`
		}
		_ = q().Raw(`
		SELECT a.name AS asset_name, a.hostname, sr.critical_count, sr.high_count, sr.medium_count
		FROM scan_runs sr
		JOIN assets a ON a.id = sr.asset_id
		WHERE sr.id = ? LIMIT 1
	`, del.ScanRunID).Scan(&runMeta).Error

		var judolCount int64
		_ = q().Raw(`
		SELECT COUNT(*) FROM finding_occurrences fo
		JOIN findings f ON f.id = fo.finding_id
		WHERE fo.scan_run_id = ? AND f.category IN ('judol', 'cloaking', 'defacement')
	`, del.ScanRunID).Scan(&judolCount).Error

		highest := "medium"
		if runMeta.CriticalCount > 0 {
			highest = "critical"
		} else if runMeta.HighCount > 0 {
			highest = "high"
		}
		msg := BuildPlainAlertMessage(runMeta.AssetName, runMeta.Hostname, highest, runMeta.CriticalCount, runMeta.HighCount, runMeta.MediumCount, judolCount > 0)

		if err := q().Model(&DeliveryRecord{}).
			Where("id = ?", del.ID).
			UpdateColumn("attempt_count", gorm.Expr("attempt_count + 1")).Error; err != nil {
			return err
		}

		if sendErr := s.sender.Send(ctx, ch.ChannelType, cfg, msg); sendErr != nil {
			safeErr := sanitizeDeliveryError(sendErr, cfg)
			_ = s.failDeliveryWithDB(q(), del.ID, safeErr)
			return errors.New(safeErr)
		}

		now := s.now()
		return q().Model(&DeliveryRecord{}).
			Where("id = ?", del.ID).
			Updates(map[string]any{
				"status":     "sent",
				"sent_at":    now,
				"last_error": nil,
			}).Error
	})
}

func (s *Service) failDeliveryWithDB(db *gorm.DB, delID uuid.UUID, msg string) error {
	if len(msg) > 300 {
		msg = msg[:300]
	}
	return db.Model(&DeliveryRecord{}).
		Where("id = ?", delID).
		Updates(map[string]any{
			"status":     "failed",
			"last_error": msg,
		}).Error
}

func (s *Service) WorkerHandler() func(context.Context, *asynq.Task) error {
	return func(ctx context.Context, t *asynq.Task) error {
		var payload NotificationJobPayload
		if err := json.Unmarshal(t.Payload(), &payload); err != nil {
			return err
		}
		id, err := uuid.Parse(strings.TrimSpace(payload.DeliveryID))
		if err != nil {
			return err
		}
		return s.ProcessDelivery(ctx, id)
	}
}
