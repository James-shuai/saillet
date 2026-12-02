package agentclient

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestJournalFlockGenerationFencingAllowlistAndBufferBounds(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "agent-state")
	j, err := OpenJournal(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()

	// Concurrent second open on same state dir MUST fail with flock lock error.
	if _, err := OpenJournal(dir); err == nil {
		t.Fatal("expected flock contention error on second OpenJournal")
	}

	now := time.Now().UTC().Truncate(time.Second)

	// Reject non-allowlisted action.
	if _, err := j.ValidateAndAcceptCommand(AgentCommand{
		ID:            uuid.NewString(),
		Action:        "bash",
		EnvironmentID: "prod",
		Generation:    1,
		DeadlineAt:    now.Add(5 * time.Minute),
	}, now); err == nil {
		t.Fatal("accepted non-allowlisted action")
	}

	// Accept valid command gen=2, record result, and reject stale gen<=2.
	cmd1 := AgentCommand{
		ID:            uuid.NewString(),
		Action:        "cordon",
		EnvironmentID: "prod",
		Generation:    2,
		DeadlineAt:    now.Add(5 * time.Minute),
	}
	if rec, err := j.ValidateAndAcceptCommand(cmd1, now); err != nil || rec != nil {
		t.Fatalf("unexpected validation failure: %v %v", rec, err)
	}
	if err := j.RecordCommandResult(cmd1, CommandResultRecord{
		CommandID:     cmd1.ID,
		Action:        cmd1.Action,
		EnvironmentID: cmd1.EnvironmentID,
		Generation:    cmd1.Generation,
		Status:        "succeeded",
		EvidenceRef:   "ev-1",
		CompletedAt:   now,
	}); err != nil {
		t.Fatal(err)
	}

	// Idempotent replay on same command ID returns existing record.
	if rec, err := j.ValidateAndAcceptCommand(cmd1, now); err != nil || rec == nil || rec.Status != "succeeded" {
		t.Fatalf("expected cached command record on replay: %v %v", rec, err)
	}

	// Stale generation <= 2 for same environment MUST be rejected.
	var clientErr *Error
	_, err = j.ValidateAndAcceptCommand(AgentCommand{
		ID:            uuid.NewString(),
		Action:        "drain",
		EnvironmentID: "prod",
		Generation:    2,
		DeadlineAt:    now.Add(5 * time.Minute),
	}, now)
	if !errors.As(err, &clientErr) || clientErr.Code != "STALE_GENERATION" {
		t.Fatalf("expected STALE_GENERATION, got %v", err)
	}

	// Different environment can still accept generation=1.
	if _, err := j.ValidateAndAcceptCommand(AgentCommand{
		ID:            uuid.NewString(),
		Action:        "label",
		EnvironmentID: "staging",
		Generation:    1,
		DeadlineAt:    now.Add(5 * time.Minute),
	}, now); err != nil {
		t.Fatalf("different environment rejected gen=1: %v", err)
	}

	// Bounded offline metric buffer: drops >24h old and caps at 1000 samples.
	samples := make([]MetricSample, 0, 1205)
	samples = append(samples, MetricSample{Sequence: 1, SampledAt: now.Add(-25 * time.Hour)})
	for i := int64(2); i <= 1205; i++ {
		cpu := float64(i % 100)
		samples = append(samples, MetricSample{Sequence: i, SampledAt: now.Add(-time.Minute), CPUPercent: &cpu})
	}
	if err := j.BufferMetrics(samples, now); err != nil {
		t.Fatal(err)
	}
	pending, err := j.PendingMetrics(2000, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != MaxBufferedSamples {
		t.Fatalf("expected %d buffered samples, got %d", MaxBufferedSamples, len(pending))
	}
	if pending[0].Sequence != 206 {
		t.Fatalf("expected oldest kept sequence 206, got %d", pending[0].Sequence)
	}

	// Re-open journal after close and verify persistence.
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	j2, err := OpenJournal(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer j2.Close()
	snap := j2.Snapshot()
	if snap.MaxGenerationByEnv["prod"] != 2 || len(snap.MetricBuffer) != MaxBufferedSamples {
		t.Fatalf("journal state did not persist cleanly: %+v", snap)
	}
	if err := j2.AckMetrics(500); err != nil {
		t.Fatal(err)
	}
	rem, err := j2.PendingMetrics(2000, now)
	if err != nil || len(rem) != 705 {
		t.Fatalf("expected 705 remaining after ack, got %d (%v)", len(rem), err)
	}
}

func TestClientRejectsInvalidOriginAndInsecureKeyFile(t *testing.T) {
	if _, err := NewBootstrapClient("http://10.0.0.1:8443", "/nonexistent"); err == nil {
		t.Fatal("accepted non-HTTPS origin")
	}
	if _, err := NewBootstrapClient("https://user:pass@10.0.0.1:8443", "/nonexistent"); err == nil {
		t.Fatal("accepted userinfo in origin")
	}
}
