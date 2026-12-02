package runnerprepare

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"saillet/internal/domain"
	"saillet/internal/runnerclient"
)

type checkoutRunner struct {
	*fakeRunner
	completeOps []string
	receipts    map[string]*runnerclient.CheckoutResult
	lost        bool
	reject      bool
	corrupt     bool
}

func (f *checkoutRunner) CompleteCheckout(_ context.Context, s domain.RunnerSourceSnapshot, l domain.RunnerLease, p runnerclient.Proof) (*runnerclient.CheckoutResult, error) {
	f.completeOps = append(f.completeOps, p.OperationID)
	if f.receipts == nil {
		f.receipts = map[string]*runnerclient.CheckoutResult{}
	}
	if old := f.receipts[p.OperationID]; old != nil {
		if f.lost {
			return nil, &runnerclient.Error{Code: "TRANSPORT_UNAVAILABLE", Temporary: true}
		}
		return clone(old), nil
	}
	if err := f.check(p); err != nil {
		return nil, err
	}
	if f.reject {
		return nil, &runnerclient.Error{Code: "TRANSPORT_UNAVAILABLE", Temporary: true}
	}
	f.lease.Status = "released"
	f.lease.EndReason = "checkout_completed"
	f.lease.EndedAt = &f.now
	lease := clone(f.lease)
	output := &domain.RunnerCheckoutOutput{ID: uuid.NewString(), ProjectID: l.ProjectID, RunID: l.RunID, JobID: l.JobID, LeaseID: l.ID, RunnerID: l.RunnerID, SourceSnapshotID: s.ID, RepositoryID: l.RepositoryID, CommitSHA: l.CommitSHA, PipelineVersionID: l.PipelineVersionID, DefinitionHash: l.DefinitionHash, RunInputHash: l.RunInputHash, InputHash: l.InputHash, Attempt: l.Attempt, Generation: l.Generation, SourceSHA256: s.SHA256, SourceSizeBytes: s.SizeBytes, CreatedAt: f.now}
	result := &runnerclient.CheckoutResult{Lease: &lease, Output: output}
	f.receipts[p.OperationID] = clone(result)
	if f.lost {
		return nil, &runnerclient.Error{Code: "TRANSPORT_UNAVAILABLE", Temporary: true}
	}
	if f.corrupt {
		result.Output.SourceSHA256 = "wrong"
	}
	return result, nil
}
func TestCheckoutCompletesAndRechecksOffline(t *testing.T) {
	fake, w, c, dir := fixture(t, 2<<20)
	f := &checkoutRunner{fakeRunner: fake}
	c.CompleteCheckout = true
	result, err := prepare(context.Background(), f, w, c, func() time.Time { return f.now })
	if err != nil || result.Phase != "checkout_completed" || result.ExecutionPermitted || len(f.completeOps) != 1 || len(f.releaseOps) != 0 {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	j, _ := w.Load()
	if j.CompleteOperationID != f.completeOps[0] || !j.CompleteCheckout {
		t.Fatal("missing durable completion mode and operation")
	}
	calls := len(f.claimOps)
	f.identity.Status = "revoked"
	result, err = prepare(context.Background(), f, w, c, func() time.Time { return f.now })
	if err != nil || result.Phase != "checkout_completed" || len(f.claimOps) != calls {
		t.Fatalf("offline rerun=%+v err=%v", result, err)
	}
	assertNoTickets(t, dir, f.allTickets)
	if err := os.WriteFile(filepath.Join(dir, result.SourcePath, "source.txt"), []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := prepare(context.Background(), f, w, c, func() time.Time { return f.now }); err == nil {
		t.Fatal("modified source accepted")
	}
}
func TestCheckoutLostResponseObservesCommittedOriginalLease(t *testing.T) {
	for _, corrupt := range []bool{false, true} {
		t.Run(fmt.Sprint(corrupt), func(t *testing.T) {
			fake, w, c, dir := fixture(t, 10)
			f := &checkoutRunner{fakeRunner: fake, lost: !corrupt, corrupt: corrupt}
			c.CompleteCheckout = true
			result, err := prepare(context.Background(), f, w, c, func() time.Time { return f.now })
			if err == nil || result.Phase != "completion_pending" {
				t.Fatalf("result=%+v err=%v", result, err)
			}
			claims, complete := len(f.claimOps), len(f.completeOps)
			j, _ := w.Load()
			op := j.CompleteOperationID
			if op == "" {
				t.Fatal("missing operation before commit")
			}
			result, err = prepare(context.Background(), f, w, c, func() time.Time { return f.now })
			if err != nil || result.Phase != "checkout_completed" || len(f.claimOps) != claims || len(f.completeOps) != complete {
				t.Fatalf("recovery=%+v err=%v", result, err)
			}
			assertNoTickets(t, dir, f.allTickets)
		})
	}
}
func TestCheckoutPendingReservedRecoversSameClaimAndCompletion(t *testing.T) {
	fake, w, c, _ := fixture(t, 10)
	f := &checkoutRunner{fakeRunner: fake, reject: true}
	c.CompleteCheckout = true
	result, err := prepare(context.Background(), f, w, c, func() time.Time { return f.now })
	if err == nil || result.Phase != "completion_pending" {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	j, _ := w.Load()
	op, claim := j.CompleteOperationID, j.ClaimOperationID
	f.reject = false
	result, err = prepare(context.Background(), f, w, c, func() time.Time { return f.now })
	if err != nil || result.Phase != "checkout_completed" {
		t.Fatalf("recovery=%+v err=%v", result, err)
	}
	for _, got := range f.completeOps {
		if got != op {
			t.Fatal("completion operation changed")
		}
	}
	for _, got := range f.claimOps {
		if got != claim {
			t.Fatal("claimed a different job")
		}
	}
}
func TestCheckoutPendingNeverConvertsUnrelatedTerminalStateToSuccess(t *testing.T) {
	for _, state := range []string{"expired", "revoked", "released"} {
		t.Run(state, func(t *testing.T) {
			fake, w, c, _ := fixture(t, 10)
			f := &checkoutRunner{fakeRunner: fake, reject: true}
			c.CompleteCheckout = true
			_, _ = prepare(context.Background(), f, w, c, func() time.Time { return f.now })
			f.lease.Status = state
			f.lease.EndReason = "not_executed"
			f.lease.EndedAt = &f.now
			claims, complete := len(f.claimOps), len(f.completeOps)
			result, err := prepare(context.Background(), f, w, c, func() time.Time { return f.now })
			if err == nil || result.Phase == "checkout_completed" || len(f.claimOps) != claims || len(f.completeOps) != complete {
				t.Fatalf("result=%+v err=%v", result, err)
			}
		})
	}
}
func TestCheckoutModeCannotChangeExistingWorkspace(t *testing.T) {
	fake, w, c, _ := fixture(t, 10)
	if _, err := execute(t, fake, w, c); err != nil {
		t.Fatal(err)
	}
	c.CompleteCheckout = true
	_, err := prepare(context.Background(), &checkoutRunner{fakeRunner: fake}, w, c, func() time.Time { return fake.now })
	assertError(t, err, "WORKSPACE_SCOPE_MISMATCH")
}

func TestCheckoutRecoveryRejectsChangedImmutableLeaseBeforeClaim(t *testing.T) {
	fake, w, c, _ := fixture(t, 10)
	f := &checkoutRunner{fakeRunner: fake, reject: true}
	c.CompleteCheckout = true
	_, _ = prepare(context.Background(), f, w, c, func() time.Time { return f.now })
	claims, completions := len(f.claimOps), len(f.completeOps)
	f.lease.PoolID = uuid.NewString()
	result, err := prepare(context.Background(), f, w, c, func() time.Time { return f.now })
	assertError(t, err, "LEASE_SCOPE_MISMATCH")
	if result.Phase != "blocked" || len(f.claimOps) != claims || len(f.completeOps) != completions {
		t.Fatal("changed lease authorized recovery")
	}
}
