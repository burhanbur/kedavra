package notification

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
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
	"time"

	"github.com/bmafazi/kedavra/apps/api/internal/platform/safefetch"
)

const DefaultSMTPTimeout = 10 * time.Second

// Sender delivers an AlertMessage over Telegram, Email, or Webhook.
type Sender interface {
	Send(ctx context.Context, channelType string, cfg ChannelConfig, msg AlertMessage) error
}

type SafeSender struct {
	safeClient       *safefetch.Client
	allowedSMTPHosts map[string]struct{}
	smtpTimeout      time.Duration
}

func NewSafeSender(safeClient *safefetch.Client) *SafeSender {
	return &SafeSender{
		safeClient:       safeClient,
		allowedSMTPHosts: make(map[string]struct{}),
		smtpTimeout:      DefaultSMTPTimeout,
	}
}

func normalizeSMTPRelayEntry(raw string) (string, bool) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(raw))
	if err != nil {
		return "", false
	}
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" || strings.Contains(host, "*") {
		return "", false
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", false
	}
	return net.JoinHostPort(host, strconv.Itoa(port)), true
}

func buildSMTPRelayAllowlist(entries []string) map[string]struct{} {
	set := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		if key, ok := normalizeSMTPRelayEntry(entry); ok {
			set[key] = struct{}{}
		}
	}
	return set
}

func isSMTPRelayAllowed(allowed map[string]struct{}, host string, port int) bool {
	if len(allowed) == 0 || port < 1 || port > 65535 {
		return false
	}
	host = strings.ToLower(strings.TrimSpace(host))
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if host == "" || strings.Contains(host, "*") {
		return false
	}
	_, ok := allowed[net.JoinHostPort(host, strconv.Itoa(port))]
	return ok
}

// WithSMTPPolicy restricts outbound email delivery strictly to operator-allowlisted
// SMTP relay host:port pairs (fail-closed when empty) and bounds dial/IO duration.
func (s *SafeSender) WithSMTPPolicy(allowedRelays []string, timeout time.Duration) *SafeSender {
	s.allowedSMTPHosts = buildSMTPRelayAllowlist(allowedRelays)
	if timeout > 0 {
		s.smtpTimeout = timeout
	}
	return s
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
		return s.sendEmail(ctx, cfg, msg)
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

func (s *SafeSender) sendEmail(ctx context.Context, cfg ChannelConfig, msg AlertMessage) error {
	host := strings.TrimSpace(cfg.SMTPHost)
	from := stripCRLF(cfg.FromEmail)
	to := stripCRLF(cfg.ToEmail)
	if host == "" || cfg.SMTPPort < 1 || cfg.SMTPPort > 65535 || from == "" || to == "" {
		return errors.New("konfigurasi SMTP email tidak lengkap")
	}
	if strings.ContainsAny(cfg.FromEmail+cfg.ToEmail+cfg.SMTPHost, "\r\n") {
		return errors.New("header atau host email tidak boleh mengandung karakter baris baru")
	}
	if !isSMTPRelayAllowed(s.allowedSMTPHosts, host, cfg.SMTPPort) {
		return errors.New("relay SMTP (host:port) tidak diizinkan oleh konfigurasi SMTP_ALLOWED_HOSTS")
	}

	timeout := s.smtpTimeout
	if timeout <= 0 {
		timeout = DefaultSMTPTimeout
	}
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	addr := net.JoinHostPort(host, strconv.Itoa(cfg.SMTPPort))
	dialer := &net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(dialCtx, "tcp", addr)
	if err != nil {
		return errors.New("gagal terhubung ke relay SMTP")
	}
	defer func() { _ = conn.Close() }()

	if deadline, ok := dialCtx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	stopCancel := context.AfterFunc(dialCtx, func() { _ = conn.Close() })
	defer stopCancel()

	client, err := smtp.NewClient(conn, host)
	if err != nil {
		return errors.New("gagal memulai sesi SMTP")
	}
	defer func() { _ = client.Close() }()

	if ok, _ := client.Extension("STARTTLS"); ok {
		if err := client.StartTLS(&tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}); err != nil {
			return errors.New("gagal mengaktifkan STARTTLS pada relay SMTP")
		}
	}
	if strings.TrimSpace(cfg.Username) != "" {
		auth := smtp.PlainAuth("", cfg.Username, cfg.Password, host)
		if err := client.Auth(auth); err != nil {
			return errors.New("autentikasi SMTP ditolak")
		}
	}
	if err := client.Mail(from); err != nil {
		return errors.New("alamat pengirim ditolak relay SMTP")
	}
	if err := client.Rcpt(to); err != nil {
		return errors.New("alamat penerima ditolak relay SMTP")
	}
	wc, err := client.Data()
	if err != nil {
		return errors.New("gagal memulai pengiriman isi email")
	}
	raw := fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: %s\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n%s\r\n",
		from, to, stripCRLF(msg.Title), msg.Body)
	if _, err := wc.Write([]byte(raw)); err != nil {
		_ = wc.Close()
		return errors.New("gagal menulis isi email ke relay SMTP")
	}
	if err := wc.Close(); err != nil {
		return errors.New("gagal menyelesaikan pengiriman email")
	}
	// Once the relay confirms DATA with 250 (wc.Close == nil), return immediately
	// without waiting for a QUIT reply that could stall until the job deadline.
	// Deferred client.Close()/conn.Close() tears down the TCP socket immediately.
	return nil
}
