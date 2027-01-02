package notification

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/smtp"
	"net/url"
	"strconv"
	"strings"

	"github.com/bmafazi/kedavra/apps/api/internal/platform/safefetch"
)

// Sender delivers an AlertMessage over Telegram, Email, or Webhook.
type Sender interface {
	Send(ctx context.Context, channelType string, cfg ChannelConfig, msg AlertMessage) error
}

type SafeSender struct {
	safeClient *safefetch.Client
}

func NewSafeSender(safeClient *safefetch.Client) *SafeSender {
	return &SafeSender{safeClient: safeClient}
}

func sanitizeDeliveryError(err error, cfg ChannelConfig) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	for _, secret := range []string{cfg.BotToken, cfg.Password, cfg.SecretHeader, cfg.URL} {
		if len(secret) >= 4 {
			msg = strings.ReplaceAll(msg, secret, "[REDACTED]")
		}
	}
	msg = stripCRLF(msg)
	if len(msg) > 300 {
		msg = msg[:300]
	}
	return msg
}

func ValidateWebhookURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return errors.New("URL webhook tidak valid")
	}
	if u.Scheme != "https" {
		return errors.New("URL webhook wajib menggunakan HTTPS")
	}
	if u.User != nil {
		return errors.New("URL webhook tidak boleh mengandung kredensial")
	}
	host := strings.ToLower(u.Hostname())
	if host == "" || host == "localhost" {
		return errors.New("host webhook tidak diizinkan")
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
			return errors.New("alamat IP internal/privat tidak diizinkan untuk webhook")
		}
	}
	return nil
}

func (s *SafeSender) Send(ctx context.Context, channelType string, cfg ChannelConfig, msg AlertMessage) error {
	switch channelType {
	case "webhook":
		return s.sendWebhook(ctx, cfg, msg)
	case "telegram":
		return s.sendTelegram(ctx, cfg, msg)
	case "email":
		return s.sendEmail(cfg, msg)
	default:
		return errors.New("tipe channel notifikasi tidak didukung")
	}
}

func (s *SafeSender) sendWebhook(ctx context.Context, cfg ChannelConfig, msg AlertMessage) error {
	if s.safeClient == nil {
		return errors.New("safefetch client belum tersedia")
	}
	if err := ValidateWebhookURL(cfg.URL); err != nil {
		return err
	}
	body, err := json.Marshal(msg)
	if err != nil {
		return errors.New("gagal menyusun payload webhook")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSpace(cfg.URL), bytes.NewReader(body))
	if err != nil {
		return errors.New("gagal membuat request webhook")
	}
	req.Header.Set("Content-Type", "application/json")
	if strings.TrimSpace(cfg.SecretHeader) != "" {
		mac := hmac.New(sha256.New, []byte(cfg.SecretHeader))
		mac.Write(body)
		req.Header.Set("X-Kedavra-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}
	resp, err := s.safeClient.Do(ctx, req)
	if err != nil {
		return errors.New("gagal mengirim webhook (diblokir kebijakan keamanan atau timeout)")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("webhook menolak request dengan HTTP %d", resp.StatusCode)
	}
	return nil
}

func (s *SafeSender) sendTelegram(ctx context.Context, cfg ChannelConfig, msg AlertMessage) error {
	if s.safeClient == nil {
		return errors.New("safefetch client belum tersedia")
	}
	if strings.TrimSpace(cfg.BotToken) == "" || strings.TrimSpace(cfg.ChatID) == "" {
		return errors.New("konfigurasi Telegram tidak lengkap")
	}
	endpoint := "https://api.telegram.org/bot" + strings.TrimSpace(cfg.BotToken) + "/sendMessage"
	payload, err := json.Marshal(map[string]string{
		"chat_id": strings.TrimSpace(cfg.ChatID),
		"text":    msg.Title + "\n\n" + msg.Body,
	})
	if err != nil {
		return errors.New("gagal menyusun payload Telegram")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return errors.New("gagal membuat request Telegram")
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.safeClient.Do(ctx, req)
	if err != nil {
		return errors.New("gagal menghubungi API Telegram")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("API Telegram mengembalikan HTTP %d", resp.StatusCode)
	}
	return nil
}

func (s *SafeSender) sendEmail(cfg ChannelConfig, msg AlertMessage) error {
	host := strings.TrimSpace(cfg.SMTPHost)
	from := stripCRLF(cfg.FromEmail)
	to := stripCRLF(cfg.ToEmail)
	if host == "" || cfg.SMTPPort < 1 || cfg.SMTPPort > 65535 || from == "" || to == "" {
		return errors.New("konfigurasi SMTP email tidak lengkap")
	}
	addr := net.JoinHostPort(host, strconv.Itoa(cfg.SMTPPort))
	var auth smtp.Auth
	if strings.TrimSpace(cfg.Username) != "" {
		auth = smtp.PlainAuth("", cfg.Username, cfg.Password, host)
	}
	raw := fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: %s\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n%s\r\n",
		from, to, stripCRLF(msg.Title), msg.Body)
	if err := smtp.SendMail(addr, auth, from, []string{to}, []byte(raw)); err != nil {
		return errors.New("gagal mengirim email melalui server SMTP")
	}
	return nil
}
