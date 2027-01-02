package queue

import (
	"errors"
	"testing"

	"github.com/hibiken/asynq"
)

type transitionLegacyLister struct {
	state      string // "retry" initially, transitions to "pending" before ListRetryTasks runs
	task       *asynq.TaskInfo
	pendingHit bool
}

func (l *transitionLegacyLister) ListPendingTasks(string, ...asynq.ListOption) ([]*asynq.TaskInfo, error) {
	l.pendingHit = true
	if l.state == "pending" && l.task != nil {
		return []*asynq.TaskInfo{l.task}, nil
	}
	return nil, nil
}

func (l *transitionLegacyLister) ListActiveTasks(string, ...asynq.ListOption) ([]*asynq.TaskInfo, error) {
	return nil, nil
}

func (l *transitionLegacyLister) ListScheduledTasks(string, ...asynq.ListOption) ([]*asynq.TaskInfo, error) {
	return nil, nil
}

func (l *transitionLegacyLister) ListRetryTasks(string, ...asynq.ListOption) ([]*asynq.TaskInfo, error) {
	if l.pendingHit && l.state == "retry" {
		// Simulate task transitioning from retry -> pending mid-inspection.
		l.state = "pending"
		return nil, nil
	}
	if l.state == "retry" && l.task != nil {
		return []*asynq.TaskInfo{l.task}, nil
	}
	return nil, nil
}

func (l *transitionLegacyLister) Groups(string) ([]*asynq.GroupInfo, error) {
	return nil, nil
}

func (l *transitionLegacyLister) ListAggregatingTasks(string, string, ...asynq.ListOption) ([]*asynq.TaskInfo, error) {
	return nil, nil
}

func TestTaskPayloadMatchesScanRunID(t *testing.T) {
	runID := "01a2d5b5-005b-7ce0-910c-ff6170206e9b"
	if !taskPayloadMatchesScanRunID("scan:run", []byte(`{"scan_run_id":"`+runID+`"}`), runID) {
		t.Fatal("expected matching legacy scan:run payload to return true")
	}
	if taskPayloadMatchesScanRunID("scan:run", []byte(`{"scan_run_id":"other-id"}`), runID) {
		t.Fatal("expected non-matching scan_run_id to return false")
	}
	if taskPayloadMatchesScanRunID("example:ping", []byte(`{"scan_run_id":"`+runID+`"}`), runID) {
		t.Fatal("expected non-scan:run task type to return false")
	}
	if taskPayloadMatchesScanRunID("scan:run", []byte(`not-json`), runID) {
		t.Fatal("expected invalid JSON payload to return false")
	}
	if taskPayloadMatchesScanRunID("scan:run", nil, runID) {
		t.Fatal("expected empty payload to return false")
	}
}

func TestFindLegacyScanRunTask_TransitionIsInconclusive(t *testing.T) {
	runID := "01a2d5b5-005b-7ce0-910c-ff6170206e9b"
	lister := &transitionLegacyLister{
		state: "retry",
		task: &asynq.TaskInfo{
			Type:    "scan:run",
			Payload: []byte(`{"scan_run_id":"` + runID + `"}`),
		},
	}

	found, err := findLegacyScanRunTask(lister, Name, runID)
	if found {
		t.Fatal("expected miss during retry->pending transition in single pass")
	}
	if !errors.Is(err, ErrTaskInspectionInconclusive) {
		t.Fatalf("expected ErrTaskInspectionInconclusive for non-atomic negative scan, got %v", err)
	}
	if lister.state != "pending" {
		t.Fatalf("expected simulated transition to pending, got %s", lister.state)
	}
}
