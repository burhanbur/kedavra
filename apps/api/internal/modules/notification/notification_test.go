package notification

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bmafazi/kedavra/apps/api/internal/modules/auditlog"
	platformcrypto "github.com/bmafazi/kedavra/apps/api/internal/platform/crypto"
	"github.com/google/uuid"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

type fakeSender struct {
	mu      sync.Mutex
	sent    []AlertMessage
	err     error
	started chan struct{}
	release chan struct{}
	calls   atomic.Int32
}

func (f *fakeSender) Send(_ context.Context, _ string, _ ChannelConfig, msg AlertMessage) error {
	f.calls.Add(1)
	if f.started != nil {
		select {
		case f.started <- struct{}{}:
		default:
		}
	}
	if f.release != nil {
		<-f.release
	}
	if f.err != nil {
		return f.err
	}
	f.mu.Lock()
	f.sent = append(f.sent, msg)
	f.mu.Unlock()
	return nil
}

type fakeDisp struct {
	mu  sync.Mutex
	ids []string
}

func (f *fakeDisp) Dispatch(_ context.Context, _ string, payload any) (string, error) {
	return f.DispatchWithID(context.Background(), TaskNotificationDeliver, "", payload)
}

func (f *fakeDisp) DispatchWithID(_ context.Context, _ string, _ string, payload any) (string, error) {
	if jp, ok := payload.(NotificationJobPayload); ok {
		f.mu.Lock()
		f.ids = append(f.ids, jp.DeliveryID)
		f.mu.Unlock()
	}
	return "job-n1", nil
}

func TestValidateWebhookURL_BlocksSSRFAndHTTP(t *testing.T) {
	for _, bad := range []string{
		"http://hooks.example.test/alert",
		"https://127.0.0.1/hook",
		"https://10.0.0.5/hook",
		"https://192.168.1.10/hook",
		"https://169.254.169.254/latest/meta-data",
		"https://localhost/hook",
		"https://user:pass@hooks.example.test/alert",
	} {
		if err := ValidateWebhookURL(bad); err == nil {
			t.Fatalf("expected webhook URL %q to be rejected", bad)
		}
	}
	if err := ValidateWebhookURL("https://hooks.example.test/kedavra"); err != nil {
		t.Fatalf("expected valid HTTPS webhook URL to pass: %v", err)
	}
}

func TestBuildPlainAlertMessage_AndSecretSanitization(t *testing.T) {
	msg := BuildPlainAlertMessage("Portal Utama", "portal.example.test", "critical", 1, 2, 3, true)
	if !strings.Contains(msg.Title, "judol/cloaking/defacement") || !strings.Contains(msg.Body, "1 kritis, 2 tinggi, 3 sedang") {
		t.Fatalf("unexpected alert message: %+v", msg)
	}
	errText := sanitizeDeliveryError(errors.New("dial failed for SYNTH_BOT_TOKEN_123 and SYNTH_WH_SECRET"), ChannelConfig{
		BotToken:     "SYNTH_BOT_TOKEN_123",
		SecretHeader: "SYNTH_WH_SECRET",
	})
	if strings.Contains(errText, "SYNTH_BOT_TOKEN_123") || strings.Contains(errText, "SYNTH_WH_SECRET") {
		t.Fatalf("secret leaked in sanitized delivery error: %s", errText)
	}
}

func TestSafeSender_SMTPAllowlistAndDeadlineFixture(t *testing.T) {
	// Local minimal SMTP fixture (never sends real email).
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)

	var received atomic.Int32
	var hangMode atomic.Bool
	var dropAfterData atomic.Bool
	var gotData atomic.Value
	go func() {
		for {
			conn, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			received.Add(1)
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				if hangMode.Load() {
					time.Sleep(2 * time.Second)
					return
				}
				_, _ = c.Write([]byte("220 local-fixture ESMTP\r\n"))
				sc := bufio.NewScanner(c)
				inData := false
				var buf strings.Builder
				for sc.Scan() {
					line := sc.Text()
					if inData {
						if line == "." {
							gotData.Store(buf.String())
							inData = false
							_, _ = c.Write([]byte("250 OK\r\n"))
							if dropAfterData.Load() {
								return
							}
							continue
						}
						buf.WriteString(line + "\n")
						continue
					}
					up := strings.ToUpper(line)
					switch {
					case strings.HasPrefix(up, "EHLO"), strings.HasPrefix(up, "HELO"):
						_, _ = c.Write([]byte("250-local-fixture\r\n250 OK\r\n"))
					case strings.HasPrefix(up, "MAIL FROM"):
						_, _ = c.Write([]byte("250 OK\r\n"))
					case strings.HasPrefix(up, "RCPT TO"):
						_, _ = c.Write([]byte("250 OK\r\n"))
					case up == "DATA":
						inData = true
						_, _ = c.Write([]byte("354 End data with <CR><LF>.<CR><LF>\r\n"))
					case up == "QUIT":
						_, _ = c.Write([]byte("221 Bye\r\n"))
						return
					default:
						_, _ = c.Write([]byte("250 OK\r\n"))
					}
				}
			}(conn)
		}
	}()

	// 1. Disallowed host (empty allowlist) must be rejected BEFORE dialing.
	blockedSender := NewSafeSender(nil)
	err = blockedSender.Send(context.Background(), "email", ChannelConfig{
		SMTPHost:  "127.0.0.1",
		SMTPPort:  port,
		FromEmail: "sec@example.test",
		ToEmail:   "it@example.test",
	}, BuildTestAlertMessage("Blocked"))
	if err == nil || received.Load() != 0 {
		t.Fatalf("expected unallowlisted SMTP relay blocked before dial, err=%v received=%d", err, received.Load())
	}

	// 2a. Allowed host with DISALLOWED port must be rejected BEFORE dialing.
	allowedPair := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	otherLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = otherLn.Close() }()
	_, otherPortStr, _ := net.SplitHostPort(otherLn.Addr().String())
	otherPort, _ := strconv.Atoi(otherPortStr)
	var otherReceived atomic.Int32
	go func() {
		for {
			c, aErr := otherLn.Accept()
			if aErr != nil {
				return
			}
			otherReceived.Add(1)
			_ = c.Close()
		}
	}()
	okSender := NewSafeSender(nil).WithSMTPPolicy([]string{allowedPair}, 2*time.Second)
	err = okSender.Send(context.Background(), "email", ChannelConfig{
		SMTPHost:  "127.0.0.1",
		SMTPPort:  otherPort,
		FromEmail: "sec@example.test",
		ToEmail:   "it@example.test",
	}, BuildTestAlertMessage("WrongPort"))
	if err == nil || otherReceived.Load() != 0 {
		t.Fatalf("expected allowed host with disallowed port rejected before dial, err=%v received=%d", err, otherReceived.Load())
	}

	// 2b. Bare host entry without port must fail-closed.
	bareSender := NewSafeSender(nil).WithSMTPPolicy([]string{"127.0.0.1"}, 2*time.Second)
	err = bareSender.Send(context.Background(), "email", ChannelConfig{
		SMTPHost:  "127.0.0.1",
		SMTPPort:  port,
		FromEmail: "sec@example.test",
		ToEmail:   "it@example.test",
	}, BuildTestAlertMessage("BareHost"))
	if err == nil || received.Load() != 0 {
		t.Fatalf("expected bare host allowlist without port to fail-closed before dial, err=%v received=%d", err, received.Load())
	}

	// 2c. Allowlisted local fixture host:port succeeds and strips CRLF from headers.
	err = okSender.Send(context.Background(), "email", ChannelConfig{
		SMTPHost:  "127.0.0.1",
		SMTPPort:  port,
		FromEmail: "sec@example.test",
		ToEmail:   "it@example.test",
	}, AlertMessage{Title: "Judul\r\nBcc: evil@example.test", Body: "Isi tes"})
	if err != nil {
		t.Fatalf("expected allowlisted local SMTP fixture to succeed: %v", err)
	}

	// 2d. Relay confirms DATA 250 then drops connection before QUIT -> must succeed without retry error.
	dropAfterData.Store(true)
	err = okSender.Send(context.Background(), "email", ChannelConfig{
		SMTPHost:  "127.0.0.1",
		SMTPPort:  port,
		FromEmail: "sec@example.test",
		ToEmail:   "it@example.test",
	}, BuildTestAlertMessage("DropBeforeQuit"))
	if err != nil {
		t.Fatalf("expected nil error when relay drops connection after 250 DATA before QUIT, got: %v", err)
	}
	dropAfterData.Store(false)
	rawBody, _ := gotData.Load().(string)
	if strings.Contains(rawBody, "\r\nBcc:") || strings.Contains(rawBody, "\nBcc:") {
		t.Fatalf("CRLF injection not stripped from SMTP headers: %q", rawBody)
	}

	// 3. Context cancellation / short deadline aborts hanging SMTP fixture cleanly without leaking password.
	hangMode.Store(true)
	shortCtx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	start := time.Now()
	err = okSender.Send(shortCtx, "email", ChannelConfig{
		SMTPHost:  "127.0.0.1",
		SMTPPort:  port,
		Password:  "SYNTH_SMTP_PASS",
		FromEmail: "sec@example.test",
		ToEmail:   "it@example.test",
	}, BuildTestAlertMessage("Hang"))
	if err == nil || time.Since(start) > time.Second || strings.Contains(err.Error(), "SYNTH_SMTP_PASS") {
		t.Fatalf("expected quick deadline abort without secret leak, err=%v elapsed=%v", err, time.Since(start))
	}
}

func TestNotificationIntegration(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_DSN")
	if dsn == "" {
		t.Skip("TEST_DATABASE_DSN not set; skipping PostgreSQL integration test")
	}
	db, err := gorm.Open(postgres.Open(dsn), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	userID := uuid.New()
	assetID := uuid.New()
	runID := uuid.New()
	if err := db.Exec(`INSERT INTO users (id, name, username, email, password_hash, is_active) VALUES (?, 'NotifTester', ?, ?, 'hash', true)`,
		userID, "nf_"+userID.String()[:8], "nf_"+userID.String()[:8]+"@example.test").Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Exec(`INSERT INTO assets (id, name, base_url, hostname, environment, app_stack, proxy_type, criticality, verification_status, owner_id)
		VALUES (?, 'Notif Asset', 'https://notif.example.test', 'notif.example.test', 'production', 'laravel', 'nginx', 'high', 'verified', ?)`,
		assetID, userID).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Exec(`INSERT INTO scan_runs (id, asset_id, mode, profile, status, target_url, critical_count, high_count, medium_count, created_by)
		VALUES (?, ?, 'black_box', 'safe', 'completed', 'https://notif.example.test', 1, 2, 0, ?)`,
		runID, assetID, userID).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Exec("UPDATE assets SET deleted_at = NOW() WHERE id = ?", assetID) })

	cipher, _ := platformcrypto.NewCipher(strings.Repeat("n", 32))
	sender := &fakeSender{}
	disp := &fakeDisp{}
	svc := NewService(db, auditlog.NewService(auditlog.NewRepository(db)), cipher, disp, sender, nil)

	ch, err := svc.CreateChannel(context.Background(), CreateChannelRequest{
		Name:        "Telegram Security",
		ChannelType: "telegram",
		MinSeverity: "high",
		Config: ChannelConfig{
			BotToken: "123456:SYNTH_TG_SECRET_TOKEN",
			ChatID:   "987654321",
		},
	}, userID, "127.0.0.1")
	if err != nil {
		t.Fatalf("CreateChannel failed: %v", err)
	}
	rawResp, _ := json.Marshal(ch)
	if strings.Contains(string(rawResp), "SYNTH_TG_SECRET_TOKEN") || strings.Contains(string(rawResp), "987654321") {
		t.Fatalf("secret leaked in masked channel response: %s", string(rawResp))
	}

	// Verify config_encrypted at rest is actually ciphertext.
	var storedCipher string
	_ = db.Raw(`SELECT config_encrypted FROM notification_channels WHERE id = ?`, ch.ID).Scan(&storedCipher)
	if strings.Contains(storedCipher, "SYNTH_TG_SECRET_TOKEN") {
		t.Fatalf("plaintext secret stored in config_encrypted!")
	}

	// Blocker 1: EnqueueForScanRun is idempotent (calling twice creates only 1 delivery row & 1 job).
	count1, err := svc.EnqueueForScanRun(context.Background(), runID)
	if err != nil || count1 != 1 || len(disp.ids) != 1 {
		t.Fatalf("expected 1 enqueued delivery, got count=%d err=%v ids=%v", count1, err, disp.ids)
	}
	count2, err := svc.EnqueueForScanRun(context.Background(), runID)
	if err != nil || count2 != 0 || len(disp.ids) != 1 {
		t.Fatalf("expected 0 duplicate deliveries on repeat EnqueueForScanRun, got count=%d err=%v ids=%v", count2, err, disp.ids)
	}
	delID, _ := uuid.Parse(disp.ids[0])

	// Blocker 3a: Retry still works for transient failures without leaking secrets.
	sender.err = errors.New("boom 123456:SYNTH_TG_SECRET_TOKEN")
	if err := svc.ProcessDelivery(context.Background(), delID); err == nil {
		t.Fatal("expected first attempt to fail")
	}
	var status string
	var attempts int
	var lastErr string
	_ = db.Raw(`SELECT status::text, attempt_count, COALESCE(last_error,'') FROM notification_deliveries WHERE id = ?`, delID).Row().Scan(&status, &attempts, &lastErr)
	if status != "failed" || attempts != 1 || strings.Contains(lastErr, "SYNTH_TG_SECRET_TOKEN") {
		t.Fatalf("unexpected failed delivery state: status=%s attempts=%d err=%q", status, attempts, lastErr)
	}

	// Blocker 3b: Parallel processing must send AT MOST ONCE.
	sender.err = nil
	sender.calls.Store(0)
	sender.started = make(chan struct{}, 1)
	sender.release = make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)
	errs := make(chan error, 2)
	go func() {
		defer wg.Done()
		errs <- svc.ProcessDelivery(context.Background(), delID)
	}()
	<-sender.started
	// Second worker starts while first worker is inside sender.Send -> must NOT send concurrently.
	go func() {
		defer wg.Done()
		errs <- svc.ProcessDelivery(context.Background(), delID)
	}()
	time.Sleep(80 * time.Millisecond)
	close(sender.release)
	wg.Wait()
	close(errs)
	for e := range errs {
		if e != nil {
			t.Fatalf("unexpected parallel delivery error: %v", e)
		}
	}
	if sender.calls.Load() != 1 {
		t.Fatalf("expected exactly 1 send across concurrent workers, got %d", sender.calls.Load())
	}
	_ = db.Raw(`SELECT status::text, attempt_count, COALESCE(last_error,'') FROM notification_deliveries WHERE id = ?`, delID).Row().Scan(&status, &attempts, &lastErr)
	if status != "sent" || attempts != 2 || lastErr != "" {
		t.Fatalf("unexpected sent delivery state: status=%s attempts=%d err=%q", status, attempts, lastErr)
	}

	// Blocker 3c: Channel disabled after enqueue must NOT send automatically and returns nil (no retry).
	runID2 := uuid.New()
	if err := db.Exec(`INSERT INTO scan_runs (id, asset_id, mode, profile, status, target_url, critical_count, high_count, medium_count, created_by)
		VALUES (?, ?, 'black_box', 'safe', 'completed', 'https://notif.example.test', 1, 0, 0, ?)`,
		runID2, assetID, userID).Error; err != nil {
		t.Fatal(err)
	}
	if c, err := svc.EnqueueForScanRun(context.Background(), runID2); err != nil || c != 1 {
		t.Fatalf("expected 1 enqueued delivery for runID2, got c=%d err=%v", c, err)
	}
	delID2, _ := uuid.Parse(disp.ids[len(disp.ids)-1])
	disabled := false
	if _, err := svc.UpdateChannel(context.Background(), ch.ID.String(), UpdateChannelRequest{IsActive: &disabled}, userID, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	sender.started = nil
	sender.release = nil
	sender.calls.Store(0)
	if err := svc.ProcessDelivery(context.Background(), delID2); err != nil {
		t.Fatalf("expected disabled channel delivery to stop cleanly without retry, got err=%v", err)
	}
	if sender.calls.Load() != 0 {
		t.Fatalf("disabled channel must never send, got %d calls", sender.calls.Load())
	}
	_ = db.Raw(`SELECT status::text, COALESCE(last_error,'') FROM notification_deliveries WHERE id = ?`, delID2).Row().Scan(&status, &lastErr)
	if status != "failed" || !strings.Contains(lastErr, "dinonaktifkan") {
		t.Fatalf("expected failed delivery with disabled message, got status=%s err=%q", status, lastErr)
	}

	_ = svc.DeleteChannel(context.Background(), ch.ID.String(), userID, "127.0.0.1")
}

func TestProcessDelivery_SinglePoolConnAndDropBeforeQuit(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_DSN")
	if dsn == "" {
		t.Skip("TEST_DATABASE_DSN not set; skipping PostgreSQL integration test")
	}
	db, err := gorm.Open(postgres.Open(dsn), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	// Force strictly 1 open DB connection to prove ProcessDelivery never deadlocks holding the advisory lock.
	sqlDB.SetMaxOpenConns(1)
	sqlDB.SetMaxIdleConns(1)
	t.Cleanup(func() { _ = sqlDB.Close() })

	// Local SMTP fixture that accepts DATA with 250 OK and immediately closes before QUIT.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	var dataAccepts atomic.Int32
	go func() {
		for {
			conn, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				_, _ = c.Write([]byte("220 drop-fixture ESMTP\r\n"))
				sc := bufio.NewScanner(c)
				inData := false
				for sc.Scan() {
					line := sc.Text()
					if inData {
						if line == "." {
							dataAccepts.Add(1)
							_, _ = c.Write([]byte("250 OK\r\n"))
							return
						}
						continue
					}
					up := strings.ToUpper(line)
					switch {
					case strings.HasPrefix(up, "EHLO"), strings.HasPrefix(up, "HELO"):
						_, _ = c.Write([]byte("250-drop-fixture\r\n250 OK\r\n"))
					case strings.HasPrefix(up, "MAIL FROM"), strings.HasPrefix(up, "RCPT TO"):
						_, _ = c.Write([]byte("250 OK\r\n"))
					case up == "DATA":
						inData = true
						_, _ = c.Write([]byte("354 End data with <CR><LF>.<CR><LF>\r\n"))
					default:
						_, _ = c.Write([]byte("250 OK\r\n"))
					}
				}
			}(conn)
		}
	}()

	relay := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	userID := uuid.New()
	assetID := uuid.New()
	runID := uuid.New()
	if err := db.WithContext(ctx).Exec(`INSERT INTO users (id, name, username, email, password_hash, is_active) VALUES (?, 'PoolTester', ?, ?, 'hash', true)`,
		userID, "pl_"+userID.String()[:8], "pl_"+userID.String()[:8]+"@example.test").Error; err != nil {
		t.Fatal(err)
	}
	if err := db.WithContext(ctx).Exec(`INSERT INTO assets (id, name, base_url, hostname, environment, app_stack, proxy_type, criticality, verification_status, owner_id)
		VALUES (?, 'Pool Asset', 'https://pool.example.test', 'pool.example.test', 'production', 'laravel', 'nginx', 'high', 'verified', ?)`,
		assetID, userID).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.WithContext(ctx).Exec(`INSERT INTO scan_runs (id, asset_id, mode, profile, status, target_url, critical_count, high_count, medium_count, created_by)
		VALUES (?, ?, 'black_box', 'safe', 'completed', 'https://pool.example.test', 1, 0, 0, ?)`,
		runID, assetID, userID).Error; err != nil {
		t.Fatal(err)
	}

	cipher, _ := platformcrypto.NewCipher(strings.Repeat("p", 32))
	sender := NewSafeSender(nil).WithSMTPPolicy([]string{relay}, 2*time.Second)
	disp := &fakeDisp{}
	svc := NewService(db, auditlog.NewService(auditlog.NewRepository(db)), cipher, disp, sender, nil).
		WithAllowedSMTPHosts([]string{relay})

	chDrop, err := svc.CreateChannel(ctx, CreateChannelRequest{
		Name:        "Drop Quit Email",
		ChannelType: "email",
		MinSeverity: "high",
		Config: ChannelConfig{
			SMTPHost:  "127.0.0.1",
			SMTPPort:  port,
			FromEmail: "sec@example.test",
			ToEmail:   "it@example.test",
		},
	}, userID, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = svc.DeleteChannel(context.Background(), chDrop.ID.String(), userID, "127.0.0.1") })
	if n, err := svc.EnqueueForScanRun(ctx, runID); err != nil || n != 1 {
		t.Fatalf("expected 1 enqueued delivery, got n=%d err=%v", n, err)
	}
	delID, _ := uuid.Parse(disp.ids[0])

	if err := svc.ProcessDelivery(ctx, delID); err != nil {
		t.Fatalf("ProcessDelivery with MaxOpenConns=1 and drop-before-QUIT failed: %v", err)
	}
	var status, lastErr string
	var attempts int
	if err := db.WithContext(ctx).Raw(`SELECT status::text, attempt_count, COALESCE(last_error,'') FROM notification_deliveries WHERE id = ?`, delID).Row().Scan(&status, &attempts, &lastErr); err != nil {
		t.Fatal(err)
	}
	if status != "sent" || attempts != 1 || lastErr != "" || dataAccepts.Load() != 1 {
		t.Fatalf("expected sent with 1 attempt and 1 DATA accept, got status=%s attempts=%d err=%q accepts=%d", status, attempts, lastErr, dataAccepts.Load())
	}
	// Repeating ProcessDelivery must be a no-op without re-sending.
	if err := svc.ProcessDelivery(ctx, delID); err != nil || dataAccepts.Load() != 1 {
		t.Fatalf("expected no re-send after sent, err=%v accepts=%d", err, dataAccepts.Load())
	}
}

func TestProcessDelivery_HangOnQuitAfterData250MarksSent(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_DSN")
	if dsn == "" {
		t.Skip("TEST_DATABASE_DSN not set; skipping PostgreSQL integration test")
	}
	db, err := gorm.Open(postgres.Open(dsn), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })

	// Local SMTP fixture that replies 250 OK to DATA, then keeps the socket OPEN
	// without ever answering QUIT (simulating a stalled QUIT reply).
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	var dataAccepts atomic.Int32
	stopFixture := make(chan struct{})
	defer close(stopFixture)
	go func() {
		for {
			conn, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				_, _ = c.Write([]byte("220 hang-quit-fixture ESMTP\r\n"))
				sc := bufio.NewScanner(c)
				inData := false
				for sc.Scan() {
					line := sc.Text()
					if inData {
						if line == "." {
							dataAccepts.Add(1)
							_, _ = c.Write([]byte("250 OK\r\n"))
							// Keep connection open silently without replying to QUIT.
							select {
							case <-stopFixture:
							case <-time.After(5 * time.Second):
							}
							return
						}
						continue
					}
					up := strings.ToUpper(line)
					switch {
					case strings.HasPrefix(up, "EHLO"), strings.HasPrefix(up, "HELO"):
						_, _ = c.Write([]byte("250-hang-quit-fixture\r\n250 OK\r\n"))
					case strings.HasPrefix(up, "MAIL FROM"), strings.HasPrefix(up, "RCPT TO"):
						_, _ = c.Write([]byte("250 OK\r\n"))
					case up == "DATA":
						inData = true
						_, _ = c.Write([]byte("354 End data with <CR><LF>.<CR><LF>\r\n"))
					default:
						_, _ = c.Write([]byte("250 OK\r\n"))
					}
				}
			}(conn)
		}
	}()

	relay := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	userID := uuid.New()
	assetID := uuid.New()
	runID := uuid.New()
	if err := db.WithContext(ctx).Exec(`INSERT INTO users (id, name, username, email, password_hash, is_active) VALUES (?, 'QuitTester', ?, ?, 'hash', true)`,
		userID, "qt_"+userID.String()[:8], "qt_"+userID.String()[:8]+"@example.test").Error; err != nil {
		t.Fatal(err)
	}
	if err := db.WithContext(ctx).Exec(`INSERT INTO assets (id, name, base_url, hostname, environment, app_stack, proxy_type, criticality, verification_status, owner_id)
		VALUES (?, 'Quit Asset', 'https://quit.example.test', 'quit.example.test', 'production', 'laravel', 'nginx', 'high', 'verified', ?)`,
		assetID, userID).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.WithContext(ctx).Exec(`INSERT INTO scan_runs (id, asset_id, mode, profile, status, target_url, critical_count, high_count, medium_count, created_by)
		VALUES (?, ?, 'black_box', 'safe', 'completed', 'https://quit.example.test', 1, 0, 0, ?)`,
		runID, assetID, userID).Error; err != nil {
		t.Fatal(err)
	}

	cipher, _ := platformcrypto.NewCipher(strings.Repeat("q", 32))
	sender := NewSafeSender(nil).WithSMTPPolicy([]string{relay}, 2*time.Second)
	disp := &fakeDisp{}
	svc := NewService(db, auditlog.NewService(auditlog.NewRepository(db)), cipher, disp, sender, nil).
		WithAllowedSMTPHosts([]string{relay})

	ch, err := svc.CreateChannel(ctx, CreateChannelRequest{
		Name:        "Hang Quit Email",
		ChannelType: "email",
		MinSeverity: "high",
		Config: ChannelConfig{
			SMTPHost:  "127.0.0.1",
			SMTPPort:  port,
			FromEmail: "sec@example.test",
			ToEmail:   "it@example.test",
		},
	}, userID, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = svc.DeleteChannel(context.Background(), ch.ID.String(), userID, "127.0.0.1") })

	if n, err := svc.EnqueueForScanRun(ctx, runID); err != nil || n != 1 {
		t.Fatalf("expected 1 enqueued delivery, got n=%d err=%v", n, err)
	}
	delID, _ := uuid.Parse(disp.ids[0])

	start := time.Now()
	if err := svc.ProcessDelivery(ctx, delID); err != nil {
		t.Fatalf("ProcessDelivery must not stall on missing QUIT reply after 250 DATA: %v", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("ProcessDelivery waited too long on silent QUIT: %v", elapsed)
	}

	var status, lastErr string
	var attempts int
	if err := db.WithContext(context.Background()).Raw(`SELECT status::text, attempt_count, COALESCE(last_error,'') FROM notification_deliveries WHERE id = ?`, delID).Row().Scan(&status, &attempts, &lastErr); err != nil {
		t.Fatal(err)
	}
	if status != "sent" || attempts != 1 || lastErr != "" || dataAccepts.Load() != 1 {
		t.Fatalf("expected sent with attempt_count=1 and 1 DATA accept, got status=%s attempts=%d err=%q accepts=%d", status, attempts, lastErr, dataAccepts.Load())
	}

	// Replay must be a no-op and must never send DATA again.
	if err := svc.ProcessDelivery(context.Background(), delID); err != nil || dataAccepts.Load() != 1 {
		t.Fatalf("expected replay no-op without resending DATA, err=%v accepts=%d", err, dataAccepts.Load())
	}
}
