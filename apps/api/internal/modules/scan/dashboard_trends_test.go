package scan

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

func TestParseDashboardTrendsFilter(t *testing.T) {
	f, err := parseDashboardTrendsFilter("", "", "", "")
	if err != nil || f.Days != 30 || f.Environment != "" || f.AppStack != "" || f.AssetID != nil {
		t.Fatalf("unexpected default filter: %+v err=%v", f, err)
	}
	id := uuid.New()
	f, err = parseDashboardTrendsFilter("14", "Production", "Laravel", id.String())
	if err != nil || f.Days != 14 || f.Environment != "production" || f.AppStack != "laravel" || f.AssetID == nil || *f.AssetID != id {
		t.Fatalf("unexpected explicit filter: %+v err=%v", f, err)
	}
	for _, tc := range [][4]string{
		{"3", "", "", ""},
		{"365", "", "", ""},
		{"abc", "", "", ""},
		{"30", "invalid_env", "", ""},
		{"30", "", "ruby_rails", ""},
		{"30", "", "", "not-a-uuid"},
	} {
		if _, err := parseDashboardTrendsFilter(tc[0], tc[1], tc[2], tc[3]); err == nil {
			t.Fatalf("expected error for invalid filter %v", tc)
		}
	}
}

func TestDashboardTrendsIntegrationAndRBAC(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_DSN")
	if dsn == "" {
		t.Skip("TEST_DATABASE_DSN not set; skipping PostgreSQL integration test")
	}
	db, err := gorm.Open(postgres.Open(dsn), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	now := time.Now().UTC()

	userID := uuid.New()
	suffix := strings.ReplaceAll(userID.String(), "-", "")[:8]
	if err := db.Exec(`INSERT INTO users (id, name, username, email, password_hash, is_active) VALUES (?, 'TrendUser', ?, ?, 'hash', true)`,
		userID, "tr_"+suffix, "tr_"+suffix+"@example.test").Error; err != nil {
		t.Fatal(err)
	}

	assetProdLaravel := uuid.New()
	assetStagingGo := uuid.New()
	assetDeleted := uuid.New()
	for _, row := range []struct {
		id      uuid.UUID
		name    string
		host    string
		env     string
		stack   string
		score   int
		deleted bool
	}{
		{assetProdLaravel, "Portal Laravel", "portal.example.test", "production", "laravel", 55, false},
		{assetStagingGo, "API Fiber", "api-stg.example.test", "staging", "go_fiber", 90, false},
		{assetDeleted, "Deleted App", "del.example.test", "production", "laravel", 10, true},
	} {
		if err := db.Exec(`INSERT INTO assets (id, name, base_url, hostname, environment, app_stack, proxy_type, criticality, verification_status, health_score, owner_id)
			VALUES (?, ?, ?, ?, ?, ?, 'nginx', 'high', 'verified', ?, ?)`,
			row.id, row.name, "https://"+row.host, row.host, row.env, row.stack, row.score, userID).Error; err != nil {
			t.Fatal(err)
		}
		if row.deleted {
			_ = db.Exec(`UPDATE assets SET deleted_at = NOW() WHERE id = ?`, row.id)
		}
	}

	runDay1 := uuid.New()
	runDay2 := uuid.New()
	runOld := uuid.New()
	runStaging := uuid.New()
	runDeleted := uuid.New()
	for _, r := range []struct {
		id    uuid.UUID
		asset uuid.UUID
		score int
		crit  int
		high  int
		med   int
		when  time.Time
	}{
		{runDay1, assetProdLaravel, 40, 2, 1, 1, now.AddDate(0, 0, -5)},
		{runDay2, assetProdLaravel, 55, 1, 1, 0, now.AddDate(0, 0, -1)},
		{runOld, assetProdLaravel, 20, 5, 0, 0, now.AddDate(0, 0, -45)},
		{runStaging, assetStagingGo, 90, 0, 0, 1, now.AddDate(0, 0, -2)},
		{runDeleted, assetDeleted, 10, 9, 0, 0, now.AddDate(0, 0, -1)},
	} {
		if err := db.Exec(`INSERT INTO scan_runs (id, asset_id, mode, profile, status, target_url, health_score, critical_count, high_count, medium_count, created_by, created_at)
			VALUES (?, ?, 'black_box', 'safe', 'completed', 'https://trend.example.test', ?, ?, ?, ?, ?, ?)`,
			r.id, r.asset, r.score, r.crit, r.high, r.med, userID, r.when).Error; err != nil {
			t.Fatal(err)
		}
	}

	for _, f := range []struct {
		asset    uuid.UUID
		cat      string
		sev      string
		status   string
		lastSeen time.Time
	}{
		{assetProdLaravel, "judol", "critical", "open", now.AddDate(0, 0, -1)},
		{assetProdLaravel, "headers", "high", "open", now.AddDate(0, 0, -2)},
		{assetProdLaravel, "headers", "high", "resolved", now.AddDate(0, 0, -1)},
		{assetStagingGo, "headers", "medium", "open", now.AddDate(0, 0, -1)},
		{assetDeleted, "judol", "critical", "open", now.AddDate(0, 0, -1)},
	} {
		fid := uuid.New()
		fp := strings.Repeat("a", 32) + strings.ReplaceAll(fid.String(), "-", "")
		if err := db.Exec(`INSERT INTO findings (id, asset_id, fingerprint, rule_code, category, severity, status, source, detection_mode, title, summary_plain, impact_plain, remediation_steps, last_seen_at)
			VALUES (?, ?, ?, 'TREND_RULE', ?, ?, ?, 'automated', 'black_box', 'Trend Finding', 's', 'i', 'r', ?)`,
			fid, f.asset, fp, f.cat, f.sev, f.status, f.lastSeen).Error; err != nil {
			t.Fatal(err)
		}
	}

	chID := uuid.New()
	if err := db.Exec(`INSERT INTO notification_channels (id, name, channel_type, config_encrypted, min_severity, is_active, created_by)
		VALUES (?, 'Alert Telegram', 'telegram', 'ENCRYPTED_CIPHERTEXT_NEVER_EXPOSED', 'high', true, ?)`,
		chID, userID).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Exec(`INSERT INTO notification_deliveries (id, channel_id, scan_run_id, status, attempt_count, sent_at, created_at)
		VALUES (?, ?, ?, 'sent', 1, ?, ?)`, uuid.New(), chID, runDay2, now.AddDate(0, 0, -1), now.AddDate(0, 0, -1)).Error; err != nil {
		t.Fatal(err)
	}

	repo := NewRepository(db)
	filter := DashboardTrendsFilter{Days: 30, Environment: "production", AppStack: "laravel"}

	svcNoAlert := NewService(repo, nil, nil, nil, nil, ScanPolicy{}, nil).
		WithAlertPermissionCheck(func(context.Context, uuid.UUID) (bool, error) { return false, nil })
	resNoAlert, err := svcNoAlert.GetDashboardTrends(ctx, filter, userID)
	if err != nil {
		t.Fatal(err)
	}
	if resNoAlert.AlertsAccessible || len(resNoAlert.RecentAlerts) != 0 {
		t.Fatalf("expected alerts hidden without permission, got accessible=%v len=%d", resNoAlert.AlertsAccessible, len(resNoAlert.RecentAlerts))
	}
	if len(resNoAlert.HealthTrend) != 2 {
		t.Fatalf("expected 2 daily trend points (excluding >30d, staging, deleted), got %+v", resNoAlert.HealthTrend)
	}
	if len(resNoAlert.RiskiestAssets) != 1 || resNoAlert.RiskiestAssets[0].ID != assetProdLaravel || resNoAlert.RiskiestAssets[0].OpenCriticalCount != 1 {
		t.Fatalf("unexpected riskiest assets: %+v", resNoAlert.RiskiestAssets)
	}
	if len(resNoAlert.FindingsBySeverity) != 2 || resNoAlert.FindingsBySeverity[0].Key != "critical" || resNoAlert.FindingsBySeverity[0].Count != 1 {
		t.Fatalf("unexpected findings_by_severity: %+v", resNoAlert.FindingsBySeverity)
	}
	if len(resNoAlert.FindingsByCategory) != 2 {
		t.Fatalf("unexpected findings_by_category: %+v", resNoAlert.FindingsByCategory)
	}
	// Blocker 1: findings from -2d and -1d must land in separate UTC daily buckets with severity & category breakdowns.
	if len(resNoAlert.FindingsTrend) != 2 {
		t.Fatalf("expected 2 daily findings_trend buckets, got %+v", resNoAlert.FindingsTrend)
	}
	bOlder := resNoAlert.FindingsTrend[0]
	bNewer := resNoAlert.FindingsTrend[1]
	expOlder := now.AddDate(0, 0, -2).Format("2006-01-02")
	expNewer := now.AddDate(0, 0, -1).Format("2006-01-02")
	if bOlder.Date != expOlder || bOlder.HighCount != 1 || bOlder.Total != 1 || len(bOlder.ByCategory) != 1 || bOlder.ByCategory[0].Key != "headers" {
		t.Fatalf("unexpected older bucket %+v (want date=%s)", bOlder, expOlder)
	}
	if bNewer.Date != expNewer || bNewer.CriticalCount != 1 || bNewer.Total != 1 || len(bNewer.ByCategory) != 1 || bNewer.ByCategory[0].Key != "judol" {
		t.Fatalf("unexpected newer bucket %+v (want date=%s)", bNewer, expNewer)
	}

	svcWithAlert := NewService(repo, nil, nil, nil, nil, ScanPolicy{}, nil).
		WithAlertPermissionCheck(func(context.Context, uuid.UUID) (bool, error) { return true, nil })
	resWithAlert, err := svcWithAlert.GetDashboardTrends(ctx, filter, userID)
	if err != nil {
		t.Fatal(err)
	}
	if !resWithAlert.AlertsAccessible || len(resWithAlert.RecentAlerts) != 1 || resWithAlert.RecentAlerts[0].AssetID != assetProdLaravel {
		t.Fatalf("unexpected recent_alerts with permission: accessible=%v alerts=%+v", resWithAlert.AlertsAccessible, resWithAlert.RecentAlerts)
	}
}

func TestDashboardTrendsRiskiestAssetsCutoff7Vs90(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_DSN")
	if dsn == "" {
		t.Skip("TEST_DATABASE_DSN not set; skipping PostgreSQL integration test")
	}
	db, err := gorm.Open(postgres.Open(dsn), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	now := time.Now().UTC()

	userID := uuid.New()
	suffix := strings.ReplaceAll(userID.String(), "-", "")[:8]
	if err := db.Exec(`INSERT INTO users (id, name, username, email, password_hash, is_active) VALUES (?, 'RankUser', ?, ?, 'hash', true)`,
		userID, "rk_"+suffix, "rk_"+suffix+"@example.test").Error; err != nil {
		t.Fatal(err)
	}

	assetOldCrit := uuid.New()
	assetRecentHigh := uuid.New()
	for _, a := range []struct {
		id   uuid.UUID
		name string
		host string
	}{
		{assetOldCrit, "Old Critical App", "oldcrit-" + suffix + ".example.test"},
		{assetRecentHigh, "Recent High App", "rechigh-" + suffix + ".example.test"},
	} {
		if err := db.Exec(`INSERT INTO assets (id, name, base_url, hostname, environment, app_stack, proxy_type, criticality, verification_status, health_score, owner_id)
			VALUES (?, ?, ?, ?, 'production', 'go_fiber', 'nginx', 'high', 'verified', 70, ?)`,
			a.id, a.name, "https://"+a.host, a.host, userID).Error; err != nil {
			t.Fatal(err)
		}
	}

	// Critical finding 30 days ago on assetOldCrit; high finding 2 days ago on assetRecentHigh.
	for _, f := range []struct {
		asset    uuid.UUID
		sev      string
		lastSeen time.Time
	}{
		{assetOldCrit, "critical", now.AddDate(0, 0, -30)},
		{assetRecentHigh, "high", now.AddDate(0, 0, -2)},
	} {
		fid := uuid.New()
		fp := strings.Repeat("b", 32) + strings.ReplaceAll(fid.String(), "-", "")
		if err := db.Exec(`INSERT INTO findings (id, asset_id, fingerprint, rule_code, category, severity, status, source, detection_mode, title, summary_plain, impact_plain, remediation_steps, last_seen_at)
			VALUES (?, ?, ?, 'CUTOFF_RULE', 'headers', ?, 'open', 'automated', 'black_box', 'Cutoff Finding', 's', 'i', 'r', ?)`,
			fid, f.asset, fp, f.sev, f.lastSeen).Error; err != nil {
			t.Fatal(err)
		}
	}

	svc := NewService(NewRepository(db), nil, nil, nil, nil, ScanPolicy{}, nil)

	res7, err := svc.GetDashboardTrends(ctx, DashboardTrendsFilter{Days: 7, Environment: "production", AppStack: "go_fiber"}, userID)
	if err != nil {
		t.Fatal(err)
	}
	if len(res7.RiskiestAssets) < 2 || res7.RiskiestAssets[0].ID != assetRecentHigh || res7.RiskiestAssets[0].OpenHighCount != 1 {
		t.Fatalf("days=7 expected assetRecentHigh #1 (1 high), got %+v", res7.RiskiestAssets)
	}
	var oldCritAt7 DashboardRiskAssetRow
	for _, r := range res7.RiskiestAssets {
		if r.ID == assetOldCrit {
			oldCritAt7 = r
		}
	}
	if oldCritAt7.OpenCriticalCount != 0 || oldCritAt7.OpenTotalCount != 0 {
		t.Fatalf("days=7 expected assetOldCrit 0 findings in window, got %+v", oldCritAt7)
	}

	res90, err := svc.GetDashboardTrends(ctx, DashboardTrendsFilter{Days: 90, Environment: "production", AppStack: "go_fiber"}, userID)
	if err != nil {
		t.Fatal(err)
	}
	if len(res90.RiskiestAssets) < 2 || res90.RiskiestAssets[0].ID != assetOldCrit || res90.RiskiestAssets[0].OpenCriticalCount != 1 {
		t.Fatalf("days=90 expected assetOldCrit #1 (1 critical), got %+v", res90.RiskiestAssets)
	}
	if len(res90.FindingsTrend) != 2 {
		t.Fatalf("days=90 expected 2 distinct daily buckets (-30d and -2d), got %+v", res90.FindingsTrend)
	}
}
