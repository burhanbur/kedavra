package scan

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	httpprincipal "github.com/bmafazi/kedavra/apps/api/internal/http/principal"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/user"
	"github.com/bmafazi/kedavra/apps/api/internal/platform/safefetch"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/apperror"
	sharedvalidation "github.com/bmafazi/kedavra/apps/api/internal/shared/validation"
	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"github.com/hibiken/asynq"
)

func TestCalculateHealthScore(t *testing.T) {
	if got := CalculateHealthScore(SeverityCounts{}); got != 100 {
		t.Fatalf("clean score = %d, want 100", got)
	}
	if got := CalculateHealthScore(SeverityCounts{Critical: 1, High: 1, Medium: 1, Low: 1, Info: 5}); got != 50 {
		t.Fatalf("mixed score = %d, want 50", got)
	}
	if got := CalculateHealthScore(SeverityCounts{Critical: 10}); got != 0 {
		t.Fatalf("clamped score = %d, want 0", got)
	}
}

func TestValidateTargetAllowed(t *testing.T) {
	now := time.Now().UTC()
	approver := uuid.New()

	tests := []struct {
		name    string
		asset   AssetTarget
		profile string
		policy  ScanPolicy
		wantErr bool
	}{
		{
			name:    "unverified production denied",
			asset:   AssetTarget{BaseURL: "https://prod.example.test", Hostname: "prod.example.test", Environment: "production", VerificationStatus: "unverified"},
			profile: ProfileSafe,
			policy:  ScanPolicy{Environment: "production"},
			wantErr: true,
		},
		{
			name:    "unverified lab denied when lab mode off",
			asset:   AssetTarget{BaseURL: "http://127.0.0.1:8090", Hostname: "127.0.0.1", Environment: "lab", VerificationStatus: "unverified"},
			profile: ProfileSafe,
			policy:  ScanPolicy{Environment: "lab", AllowLabTargets: false, LabAllowedHosts: []string{"127.0.0.1:8090"}},
			wantErr: true,
		},
		{
			name:    "unverified lab denied when env is production",
			asset:   AssetTarget{BaseURL: "http://127.0.0.1:8090", Hostname: "127.0.0.1", Environment: "lab", VerificationStatus: "unverified"},
			profile: ProfileSafe,
			policy:  ScanPolicy{Environment: "production", AllowLabTargets: true, LabAllowedHosts: []string{"127.0.0.1:8090"}},
			wantErr: true,
		},
		{
			name:    "unverified lab denied when host not allowlisted",
			asset:   AssetTarget{BaseURL: "http://127.0.0.1:9999", Hostname: "127.0.0.1", Environment: "lab", VerificationStatus: "unverified"},
			profile: ProfileSafe,
			policy:  ScanPolicy{Environment: "lab", AllowLabTargets: true, LabAllowedHosts: []string{"127.0.0.1:8090"}},
			wantErr: true,
		},
		{
			name:    "unverified lab allowed with explicit env and host:port match",
			asset:   AssetTarget{BaseURL: "http://127.0.0.1:8090", Hostname: "127.0.0.1", Environment: "lab", VerificationStatus: "unverified"},
			profile: ProfileSafe,
			policy:  ScanPolicy{Environment: "lab", AllowLabTargets: true, LabAllowedHosts: []string{"127.0.0.1:8090"}},
			wantErr: false,
		},
		{
			name:    "active profile without approval denied even when verified",
			asset:   AssetTarget{BaseURL: "https://staging.example.test", Hostname: "staging.example.test", Environment: "staging", VerificationStatus: "verified"},
			profile: ProfileActive,
			policy:  ScanPolicy{Environment: "staging"},
			wantErr: true,
		},
		{
			name:    "active profile allowed when verified and approved",
			asset:   AssetTarget{BaseURL: "https://staging.example.test", Hostname: "staging.example.test", Environment: "staging", VerificationStatus: "verified", ActiveScanApprovedBy: &approver, ActiveScanApprovedAt: &now},
			profile: ProfileActive,
			policy:  ScanPolicy{Environment: "staging"},
			wantErr: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateTargetAllowed(tc.asset, tc.profile, tc.policy)
			if (err != nil) != tc.wantErr {
				t.Fatalf("ValidateTargetAllowed() err=%v wantErr=%v", err, tc.wantErr)
			}
		})
	}
}

func TestWorkerHandlerRejectsInvalidPayload(t *testing.T) {
	svc := NewService(nil, nil, nil, nil, nil, ScanPolicy{}, nil)
	handler := svc.WorkerHandler()
	for _, payload := range []string{`{`, `{}`, `{"scan_run_id":"not-a-uuid"}`} {
		err := handler(context.Background(), asynq.NewTask(TaskScanRun, []byte(payload)))
		if !errors.Is(err, asynq.SkipRetry) {
			t.Fatalf("payload %q expected SkipRetry, got %v", payload, err)
		}
	}
}

func TestHandlerValidationAndRBAC(t *testing.T) {
	actorID := uuid.New()
	handler := NewHandler(NewService(nil, nil, nil, nil, nil, ScanPolicy{}, nil), sharedvalidation.New())
	allow := false

	app := fiber.New(fiber.Config{ErrorHandler: func(c *fiber.Ctx, err error) error {
		var appErr *apperror.Error
		if errors.As(err, &appErr) {
			return c.Status(appErr.Status).JSON(fiber.Map{"success": false, "message": appErr.Message})
		}
		return c.Status(http.StatusInternalServerError).JSON(fiber.Map{"success": false})
	}})
	api := app.Group("/api/v1")
	RegisterRoutes(api, handler,
		func(c *fiber.Ctx) error {
			httpprincipal.Set(c, httpprincipal.Principal{User: user.User{ID: actorID}})
			return c.Next()
		},
		func(_ string) fiber.Handler {
			return func(c *fiber.Ctx) error {
				if !allow {
					return c.Status(http.StatusForbidden).JSON(fiber.Map{"success": false})
				}
				return c.Next()
			}
		},
	)

	body, _ := json.Marshal(TriggerScanRequest{Profile: "safe"})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/assets/"+uuid.NewString()+"/scans", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if resp, err := app.Test(req); err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 without permission, got %v / %v", resp, err)
	}

	allow = true
	badBody, _ := json.Marshal(TriggerScanRequest{Profile: "exploit"})
	req = httptest.NewRequest(http.MethodPost, "/api/v1/assets/"+uuid.NewString()+"/scans", bytes.NewReader(badBody))
	req.Header.Set("Content-Type", "application/json")
	if resp, err := app.Test(req); err != nil || resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 for invalid profile, got %v / %v", resp, err)
	}
}

func TestReachabilityCheckBlocksCrossOriginRedirect(t *testing.T) {
	var hitsB atomic.Int32
	fixtureB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hitsB.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer fixtureB.Close()

	fixtureA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, fixtureB.URL+"/", http.StatusFound)
	}))
	defer fixtureA.Close()

	pA, _ := url.Parse(fixtureA.URL)
	pB, _ := url.Parse(fixtureB.URL)
	client, err := safefetch.NewClient(safefetch.Config{
		Timeout:         3 * time.Second,
		MaxBodyBytes:    64 * 1024,
		MaxRedirects:    5,
		AllowLabTargets: true,
		LabAllowedHosts: []string{pA.Host, pB.Host},
		Environment:     "test",
	})
	if err != nil {
		t.Fatalf("safefetch client: %v", err)
	}

	res := ReachabilityCheck{}.Run(context.Background(), CheckInput{
		Asset:   AssetTarget{ID: uuid.New(), BaseURL: fixtureA.URL, Hostname: pA.Hostname(), Environment: "lab"},
		ScanRun: ScanRun{ID: uuid.New(), TargetURL: fixtureA.URL},
		Client:  client,
	})
	if res.Status != CheckStatusError || !strings.Contains(res.Summary, "lintas origin") {
		t.Fatalf("expected cross-origin redirect error, got %+v", res)
	}
	if hitsB.Load() != 0 {
		t.Fatalf("expected fixtureB never contacted (0 hits), got %d", hitsB.Load())
	}
}

func TestDefaultIsFinalAttempt(t *testing.T) {
	if !defaultIsFinalAttempt(context.Background(), asynq.SkipRetry) {
		t.Fatal("expected SkipRetry treated as final attempt")
	}
	if defaultIsFinalAttempt(context.Background(), errors.New("transient")) {
		t.Fatal("expected unknown retry count error not treated as final attempt")
	}
}
