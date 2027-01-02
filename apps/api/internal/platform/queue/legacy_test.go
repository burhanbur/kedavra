package queue

import "testing"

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
