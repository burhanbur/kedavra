package scan

import (
	"encoding/json"
	"time"

	"github.com/google/uuid"
)

type TriggerScanRequest struct {
	Profile       string  `json:"profile" validate:"required,oneof=passive safe standard active"`
	Mode          string  `json:"mode" validate:"omitempty,oneof=black_box grey_box"`
	AuthProfileID *string `json:"auth_profile_id" validate:"omitempty,uuid"`
}

type JobPayload struct {
	ScanRunID     string `json:"scan_run_id"`
	AuthProfileID string `json:"auth_profile_id,omitempty"`
}

type CheckResponse struct {
	ID         uuid.UUID       `json:"id"`
	CheckKey   string          `json:"check_key"`
	Status     string          `json:"status"`
	DurationMs int             `json:"duration_ms"`
	Summary    *string         `json:"summary"`
	Details    json.RawMessage `json:"details"`
	CreatedAt  time.Time       `json:"created_at"`
}

type RunResponse struct {
	ID            uuid.UUID       `json:"id"`
	AssetID       uuid.UUID       `json:"asset_id"`
	Mode          string          `json:"mode"`
	Profile       string          `json:"profile"`
	Status        string          `json:"status"`
	TargetURL     string          `json:"target_url"`
	ResolvedIP    *string         `json:"resolved_ip"`
	HealthScore   *int            `json:"health_score"`
	CriticalCount int             `json:"critical_count"`
	HighCount     int             `json:"high_count"`
	MediumCount   int             `json:"medium_count"`
	LowCount      int             `json:"low_count"`
	InfoCount     int             `json:"info_count"`
	ErrorMessage  *string         `json:"error_message"`
	StartedAt     *time.Time      `json:"started_at"`
	FinishedAt    *time.Time      `json:"finished_at"`
	CreatedBy     *uuid.UUID      `json:"created_by"`
	CreatedAt     time.Time       `json:"created_at"`
	Checks        []CheckResponse `json:"checks,omitempty"`
}

func toRunResponse(r ScanRun, checks []ScanCheck) RunResponse {
	out := RunResponse{
		ID:            r.ID,
		AssetID:       r.AssetID,
		Mode:          r.Mode,
		Profile:       r.Profile,
		Status:        r.Status,
		TargetURL:     r.TargetURL,
		ResolvedIP:    r.ResolvedIP,
		HealthScore:   r.HealthScore,
		CriticalCount: r.CriticalCount,
		HighCount:     r.HighCount,
		MediumCount:   r.MediumCount,
		LowCount:      r.LowCount,
		InfoCount:     r.InfoCount,
		ErrorMessage:  r.ErrorMessage,
		StartedAt:     r.StartedAt,
		FinishedAt:    r.FinishedAt,
		CreatedBy:     r.CreatedBy,
		CreatedAt:     r.CreatedAt,
	}
	if checks != nil {
		out.Checks = make([]CheckResponse, 0, len(checks))
		for _, c := range checks {
			details := c.Details
			if len(details) == 0 {
				details = json.RawMessage(`{}`)
			}
			out.Checks = append(out.Checks, CheckResponse{
				ID:         c.ID,
				CheckKey:   c.CheckKey,
				Status:     c.Status,
				DurationMs: c.DurationMs,
				Summary:    c.Summary,
				Details:    details,
				CreatedAt:  c.CreatedAt,
			})
		}
	}
	return out
}
