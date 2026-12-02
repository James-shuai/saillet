package runnerwork

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/uuid"
)

func TestOldJournalDefaultsToSourceOnly(t *testing.T) {
	s, dir := workFixture(t)
	m := snapshotFixture(goodArchive(t), 3)
	j := journalFixture(m)
	finishJournalPool(j)
	raw, _ := json.Marshal(j)
	var old map[string]any
	_ = json.Unmarshal(raw, &old)
	delete(old, "complete_checkout")
	delete(old, "complete_operation_id")
	raw, _ = json.Marshal(old)
	if err := os.WriteFile(filepath.Join(dir, "journal.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	got, err := s.Load()
	if err != nil || got.CompleteCheckout || got.CompleteOperationID != "" {
		t.Fatalf("old journal=%+v err=%v", got, err)
	}
}
func TestCheckoutJournalRequiresDurableModeOperationAndTerminalReason(t *testing.T) {
	s, _ := workFixture(t)
	m := snapshotFixture(goodArchive(t), 3)
	good := func() *Journal {
		j := journalFixture(m)
		finishJournalPool(j)
		j.CompleteCheckout = true
		j.CompleteOperationID = uuid.NewString()
		j.Phase = "completion_pending"
		j.DownloadedBytes = m.SizeBytes
		return j
	}
	if err := s.Save(good()); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*Journal){
		func(j *Journal) { j.CompleteCheckout = false },
		func(j *Journal) { j.CompleteOperationID = "" },
		func(j *Journal) { j.Phase = "checkout_completed" },
		func(j *Journal) { j.Phase = "released" },
		func(j *Journal) { j.Phase = "release_pending" },
		func(j *Journal) { j.DownloadedBytes-- },
		func(j *Journal) { j.Snapshot = nil },
	} {
		j := good()
		mutate(j)
		if workErrorCode(s.Save(j)) != "WORK_JOURNAL_INVALID" {
			t.Fatal("accepted invalid completion journal")
		}
	}
	j := good()
	j.Phase = "checkout_completed"
	j.Lease.Status = "released"
	j.Lease.EndReason = "checkout_completed"
	j.Lease.EndedAt = &j.UpdatedAt
	if err := s.Save(j); err != nil {
		t.Fatal(err)
	}
	j.Lease.EndReason = "not_executed"
	if workErrorCode(s.Save(j)) != "WORK_JOURNAL_INVALID" {
		t.Fatal("accepted wrong completion reason")
	}
}
