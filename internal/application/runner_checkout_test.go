package application

import (
	"crypto/x509"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
	"saillet/internal/domain"
)

type checkoutFixture struct {
	sourceFixture
	input RunnerCheckoutInput
}

func newCheckoutFixture(t *testing.T) checkoutFixture {
	t.Helper()
	f := newSourceFixture(t)
	snapshot := f.mustPrepare(t, leaseProof(f.reservation)).Snapshot
	return checkoutFixture{sourceFixture: f, input: RunnerCheckoutInput{RunnerLeaseProof: leaseProof(f.reservation), SourceSnapshotID: snapshot.ID, SourceSHA256: snapshot.SHA256, SourceSizeBytes: snapshot.SizeBytes}}
}
func (f checkoutFixture) complete(input RunnerCheckoutInput, leaf *x509.Certificate) (*RunnerCheckoutResult, error) {
	var result *RunnerCheckoutResult
	err := f.db.Transaction(func(tx *gorm.DB) error {
		var err error
		result, err = CompleteRunnerCheckout(tx, f.key, leaf, input)
		return err
	})
	return result, err
}
func (f checkoutFixture) cancelCurrent() error {
	var run domain.PipelineRun
	if err := f.db.First(&run, "id = ?", f.run.ID).Error; err != nil {
		return err
	}
	return f.db.Transaction(func(tx *gorm.DB) error {
		_, err := CancelPipelineRun(tx, CancelPipelineRunInput{ProjectID: f.project, RunID: run.ID, ActorID: f.pipeline.actor, RequestID: uuid.NewString(), Revision: run.Revision})
		return err
	})
}
func (f checkoutFixture) state(t *testing.T) (domain.PipelineRun, domain.PipelineJob, domain.PipelineJob, domain.RunnerLease) {
	t.Helper()
	var run domain.PipelineRun
	var checkout, build domain.PipelineJob
	var lease domain.RunnerLease
	for _, query := range []struct {
		model any
		where string
		args  []any
	}{
		{&run, "id = ?", []any{f.run.ID}}, {&checkout, "run_id = ? AND type = ?", []any{f.run.ID, "checkout"}}, {&build, "run_id = ? AND type = ?", []any{f.run.ID, "build"}}, {&lease, "id = ?", []any{f.reservation.Lease.ID}},
	} {
		if err := f.db.First(query.model, append([]any{query.where}, query.args...)...).Error; err != nil {
			t.Fatal(err)
		}
	}
	return run, checkout, build, lease
}
func TestRunnerCheckoutCompletionPersistsInputAndPreservesBuildBoundary(t *testing.T) {
	f := newCheckoutFixture(t)
	result, err := f.complete(f.input, f.leaf)
	if err != nil {
		t.Fatal(err)
	}
	if result.Replayed || result.ExecutionPermitted || result.Output.SourceSnapshotID != f.input.SourceSnapshotID || result.Output.SourceSHA256 != f.input.SourceSHA256 || result.Lease.Status != "released" || result.Lease.EndReason != "checkout_completed" {
		t.Fatalf("wrong completion: %+v", result)
	}
	run, checkout, build, lease := f.state(t)
	if run.Status != domain.RunPending || run.QueueReason != "runner_waiting_build_executor" || checkout.Status != "succeeded" || build.Status != "queued" || lease.EndReason != "checkout_completed" {
		t.Fatalf("incorrect status after completion: %+v %+v %+v %+v", run, checkout, build, lease)
	}
	if f.count(t, &domain.RunnerCheckoutOutput{}) != 1 || f.count(t, &domain.RunnerCheckoutCommand{}) != 1 {
		t.Fatal("missing or duplicate completion records")
	}
	var auditCount int64
	if err = f.db.Model(&domain.AuditEvent{}).Where("action = ? AND target_id = ?", "runner.checkout.completed", result.Output.ID).Count(&auditCount).Error; err != nil || auditCount != 1 {
		t.Fatal("completion audit count", auditCount, err)
	}
	var receipt domain.RunnerCheckoutCommand
	if err = f.db.First(&receipt, "output_id = ?", result.Output.ID).Error; err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal([]any{result.Output, receipt})
	if strings.Contains(string(raw), f.input.TaskTicket) || receipt.RequestHash == "" {
		t.Fatal("raw task credential persisted")
	}
	replay, err := f.complete(f.input, f.leaf)
	if err != nil || !replay.Replayed || replay.Output.ID != result.Output.ID {
		t.Fatal("lost response replay", replay, err)
	}
	empty, err := f.claim(RunnerClaimInput{OperationID: uuid.NewString(), Architecture: "arm64", FreeSlots: 1})
	if err != nil || empty.Lease != nil {
		t.Fatal("unsupported build was reserved", empty, err)
	}
	nextRun := f.leaseFixture.queue(t)
	next, err := f.claim(RunnerClaimInput{OperationID: uuid.NewString(), Architecture: "arm64", FreeSlots: 1})
	if err != nil || next.Lease == nil || next.Lease.RunID != nextRun.ID || next.Lease.Type != "checkout" {
		t.Fatal("build blocked scanning other checkout runs", next, err)
	}
}
func TestRunnerCheckoutCancelKeepsCompletedFactAndReplay(t *testing.T) {
	f := newCheckoutFixture(t)
	first, err := f.complete(f.input, f.leaf)
	if err != nil {
		t.Fatal(err)
	}
	if err = f.cancelCurrent(); err != nil {
		t.Fatal(err)
	}
	run, checkout, build, lease := f.state(t)
	if run.Status != domain.RunCanceled || checkout.Status != "succeeded" || build.Status != "canceled" || lease.EndReason != "checkout_completed" {
		t.Fatalf("cancellation erased completed source: %+v %+v %+v %+v", run, checkout, build, lease)
	}
	replay, err := f.complete(f.input, f.leaf)
	if err != nil || !replay.Replayed || replay.Output.ID != first.Output.ID {
		t.Fatal("canceled run lost historical replay", replay, err)
	}
	if f.count(t, &domain.RunnerCheckoutOutput{}) != 1 {
		t.Fatal("checkout history disappeared")
	}
	run, checkout, build, _ = f.state(t)
	if run.Status != domain.RunCanceled || checkout.Status != "succeeded" || build.Status != "canceled" {
		t.Fatal("late replay revived canceled run")
	}
}
func TestRunnerCheckoutRejectsInvalidScopeTicketAndExpiredLease(t *testing.T) {
	for _, kind := range []string{"ticket", "attempt", "generation", "snapshot", "sha256", "size", "expired", "actor", "runner"} {
		t.Run(kind, func(t *testing.T) {
			f := newCheckoutFixture(t)
			in := f.input
			leaf := f.leaf
			switch kind {
			case "ticket":
				in.TaskTicket = "bad"
			case "attempt":
				in.Attempt++
			case "generation":
				in.Generation++
			case "snapshot":
				in.SourceSnapshotID = uuid.NewString()
			case "sha256":
				in.SourceSHA256 = strings.Repeat("0", 64)
			case "size":
				in.SourceSizeBytes += 512
			case "expired":
				f.expire(t, f.reservation.Lease.ID)
			case "actor":
				if err := f.db.Model(&domain.User{}).Where("id = ?", f.pipeline.actor).Update("status", "disabled").Error; err != nil {
					t.Fatal(err)
				}
			case "runner":
				leaf, _ = f.newRunner(t, "other-checkout-runner")
			}
			if _, err := f.complete(in, leaf); err == nil {
				t.Fatal("invalid completion accepted", kind)
			}
			run, checkout, build, _ := f.state(t)
			if run.Status != domain.RunPending || checkout.Status != "queued" || build.Status != "queued" || f.count(t, &domain.RunnerCheckoutOutput{}) != 0 || f.count(t, &domain.RunnerCheckoutCommand{}) != 0 {
				t.Fatal("invalid completion mutated state", kind)
			}
		})
	}
}
func TestRunnerCheckoutReplayRequiresOriginalTicketAndCurrentAuthorization(t *testing.T) {
	f := newCheckoutFixture(t)
	if _, err := f.complete(f.input, f.leaf); err != nil {
		t.Fatal(err)
	}
	bad := f.input
	bad.TaskTicket = "invalid"
	if _, err := f.complete(bad, f.leaf); runnerCode(err) != "INVALID_CREDENTIAL" {
		t.Fatal("replay accepted wrong proof", err)
	}
	bad = f.input
	bad.SourceSHA256 = strings.Repeat("0", 64)
	if _, err := f.complete(bad, f.leaf); runnerCode(err) != "OPERATION_CONFLICT" {
		t.Fatal("same op changed digest", err)
	}
	if err := f.db.Model(&domain.User{}).Where("id = ?", f.pipeline.actor).Update("status", "disabled").Error; err != nil {
		t.Fatal(err)
	}
	if _, err := f.complete(f.input, f.leaf); runnerCode(err) != "INVALID_CREDENTIAL" {
		t.Fatal("replay ignored current authorization", err)
	}
}
func TestRunnerCheckoutHeartbeatRotationRequiresCurrentTicket(t *testing.T) {
	f := newCheckoutFixture(t)
	renewed, err := f.mutate(leaseProof(f.reservation), false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.complete(f.input, f.leaf); runnerCode(err) != "INVALID_CREDENTIAL" {
		t.Fatal("old ticket completed checkout", err)
	}
	in := f.input
	in.TaskTicket = renewed.TaskTicket
	if _, err = f.complete(in, f.leaf); err != nil {
		t.Fatal("new ticket failed completion", err)
	}
}
func TestRunnerCheckoutConcurrentSameOperationOneFact(t *testing.T) {
	f := newCheckoutFixture(t)
	const n = 6
	var wg sync.WaitGroup
	results := make(chan *RunnerCheckoutResult, n)
	errs := make(chan error, n)
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, err := f.complete(f.input, f.leaf)
			if err != nil {
				errs <- err
			} else {
				results <- r
			}
		}()
	}
	wg.Wait()
	close(errs)
	close(results)
	for err := range errs {
		t.Fatal(err)
	}
	id := ""
	first := 0
	for r := range results {
		if id == "" {
			id = r.Output.ID
		}
		if id != r.Output.ID {
			t.Fatal("duplicate outputs")
		}
		if !r.Replayed {
			first++
		}
	}
	if first != 1 || f.count(t, &domain.RunnerCheckoutOutput{}) != 1 || f.count(t, &domain.RunnerCheckoutCommand{}) != 1 {
		t.Fatal("concurrent completion was not idempotent")
	}
}
func TestRunnerCheckoutCancelCompletionRace(t *testing.T) {
	for range 3 {
		f := newCheckoutFixture(t)
		var run domain.PipelineRun
		if err := f.db.First(&run, "id = ?", f.run.ID).Error; err != nil {
			t.Fatal(err)
		}
		start := make(chan struct{})
		done := make(chan error, 2)
		go func() { <-start; _, err := f.complete(f.input, f.leaf); done <- err }()
		go func() {
			<-start
			done <- f.db.Transaction(func(tx *gorm.DB) error {
				_, err := CancelPipelineRun(tx, CancelPipelineRunInput{ProjectID: f.project, RunID: run.ID, ActorID: f.pipeline.actor, RequestID: uuid.NewString(), Revision: run.Revision})
				return err
			})
		}()
		close(start)
		a, b := <-done, <-done
		if (a == nil) == (b == nil) {
			t.Fatalf("expected exactly one initial winner: %v %v", a, b)
		}
		current, checkout, build, _ := f.state(t)
		if current.Status == domain.RunCanceled {
			if checkout.Status != "canceled" || build.Status != "canceled" || f.count(t, &domain.RunnerCheckoutOutput{}) != 0 {
				t.Fatal("cancel winner retained completion")
			}
		} else {
			if checkout.Status != "succeeded" || build.Status != "queued" {
				t.Fatal("completion winner state invalid")
			}
			if err := f.cancelCurrent(); err != nil {
				t.Fatal(err)
			}
			_, checkout, build, _ = f.state(t)
			if checkout.Status != "succeeded" || build.Status != "canceled" {
				t.Fatal("follow-up cancel erased output")
			}
		}
	}
}
func TestRunnerCheckoutCancelRejectsFabricatedSuccess(t *testing.T) {
	f := newCheckoutFixture(t)
	if err := f.db.Model(&domain.PipelineJob{}).Where("id = ?", f.reservation.Lease.JobID).Update("status", "succeeded").Error; err != nil {
		t.Fatal(err)
	}
	if err := f.cancelCurrent(); err == nil {
		t.Fatal("cancel trusted a succeeded status without an output")
	}
	run, _, _, _ := f.state(t)
	if run.Status != domain.RunPending {
		t.Fatal("fabricated success changed run")
	}
}

func TestRunnerCheckoutUsesCurrentProjectRole(t *testing.T) {
	t.Run("member_revoked", func(t *testing.T) {
		f := newCheckoutFixture(t)
		if err := f.db.Model(&domain.User{}).Where("id = ?", f.pipeline.actor).Update("role", "user").Error; err != nil {
			t.Fatal(err)
		}
		// Non-member fails immediately.
		if result, err := f.complete(f.input, f.leaf); runnerCode(err) != "INVALID_CREDENTIAL" || result != nil {
			t.Fatal("non-member completed build input", result, err)
		}
		// Joined project member succeeds regardless of legacy role label.
		if err := f.db.Create(&domain.ProjectMember{ProjectID: f.project, UserID: f.pipeline.actor, Role: "reporter"}).Error; err != nil {
			t.Fatal(err)
		}
		result, err := f.complete(f.input, f.leaf)
		if err != nil || result == nil {
			t.Fatal(err)
		}
		// Removing project membership revokes replay permission.
		if err = f.db.Delete(&domain.ProjectMember{}, "project_id = ? AND user_id = ?", f.project, f.pipeline.actor).Error; err != nil {
			t.Fatal(err)
		}
		if _, err = f.complete(f.input, f.leaf); runnerCode(err) != "INVALID_CREDENTIAL" {
			t.Fatal("replay ignored revoked membership", err)
		}
	})
}

// SQLite serializes writers through a single DB connection. These races verify
// atomic decisions and liveness there; PostgreSQL row-lock behavior needs an
// actual PostgreSQL integration environment.
func TestRunnerCheckoutConcurrentRevocation(t *testing.T) {
	for _, kind := range []string{"runner", "actor", "membership"} {
		t.Run(kind, func(t *testing.T) {
			f := newCheckoutFixture(t)
			if kind == "membership" {
				if err := f.db.Model(&domain.User{}).Where("id = ?", f.pipeline.actor).Update("role", "user").Error; err != nil {
					t.Fatal(err)
				}
				if err := f.db.Create(&domain.ProjectMember{ProjectID: f.project, UserID: f.pipeline.actor, Role: "developer"}).Error; err != nil {
					t.Fatal(err)
				}
			}
			var runner domain.RunnerIdentity
			if err := f.db.First(&runner, "id = ?", f.runnerID).Error; err != nil {
				t.Fatal(err)
			}
			start := make(chan struct{})
			completeDone := make(chan error, 1)
			revokeDone := make(chan error, 1)
			go func() { <-start; _, err := f.complete(f.input, f.leaf); completeDone <- err }()
			go func() {
				<-start
				revokeDone <- f.db.Transaction(func(tx *gorm.DB) error {
					switch kind {
					case "runner":
						_, err := RevokeRunner(tx, runner.ID, runner.Revision)
						return err
					case "actor":
						return tx.Model(&domain.User{}).Where("id = ?", f.pipeline.actor).Update("status", "disabled").Error
					default:
						return tx.Delete(&domain.ProjectMember{}, "project_id = ? AND user_id = ?", f.project, f.pipeline.actor).Error
					}
				})
			}()
			close(start)
			var completeErr, revokeErr error
			select {
			case completeErr = <-completeDone:
			case <-time.After(10 * time.Second):
				t.Fatal("completion blocked")
			}
			select {
			case revokeErr = <-revokeDone:
			case <-time.After(10 * time.Second):
				t.Fatal("revocation blocked")
			}
			if revokeErr != nil {
				t.Fatal(revokeErr)
			}
			_, checkout, _, _ := f.state(t)
			count := f.count(t, &domain.RunnerCheckoutOutput{})
			if completeErr == nil {
				if checkout.Status != "succeeded" || count != 1 {
					t.Fatal("successful completion lost its fact")
				}
			} else if checkout.Status != "queued" || count != 0 {
				t.Fatal("revoked completion wrote a partial fact", completeErr)
			}
			if _, err := f.complete(f.input, f.leaf); runnerCode(err) != "INVALID_CREDENTIAL" {
				t.Fatal("revoked identity/permission replay accepted", err)
			}
		})
	}
}

// A DB insert can wait after the first lease check (for example, on a
// PostgreSQL FK parent row). A completion that expires during that wait must
// roll back its receipt, output, job, lease and audit together.
func TestRunnerCheckoutExpiryDuringWriteRollsBack(t *testing.T) {
	f := newCheckoutFixture(t)
	var lease domain.RunnerLease
	if err := f.db.First(&lease, "id = ?", f.reservation.Lease.ID).Error; err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().UTC().Add(2 * time.Second).Truncate(time.Millisecond)
	if err := f.db.Model(&domain.RunnerLease{}).Where("id = ?", lease.ID).Update("expires_at", deadline).Error; err != nil {
		t.Fatal(err)
	}
	lease.ExpiresAt = deadline
	in := f.input
	in.TaskTicket = runnerTaskTicket(f.key, &lease)
	triggered := false
	callback := "test:checkout-expiry-during-fk-wait"
	err := f.db.Callback().Create().Before("gorm:create").Register(callback, func(tx *gorm.DB) {
		if tx.Statement.Table == "runner_checkout_outputs" {
			triggered = true
			if pause := time.Until(deadline) + 50*time.Millisecond; pause > 0 {
				time.Sleep(pause)
			}
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.db.Callback().Create().Remove(callback) })
	if _, err = f.complete(in, f.leaf); runnerCode(err) != "LEASE_EXPIRED" {
		t.Fatalf("late completion was not rejected: %v", err)
	}
	if !triggered {
		t.Fatal("test did not reach the delayed output write")
	}
	run, checkout, build, current := f.state(t)
	if run.Status != domain.RunPending || checkout.Status != "queued" || build.Status != "queued" || current.Status != "reserved" || f.count(t, &domain.RunnerCheckoutOutput{}) != 0 || f.count(t, &domain.RunnerCheckoutCommand{}) != 0 {
		t.Fatal("expired completion was partially committed")
	}
	var audits int64
	if err = f.db.Model(&domain.AuditEvent{}).Where("action = ?", "runner.checkout.completed").Count(&audits).Error; err != nil || audits != 0 {
		t.Fatal("expired completion committed audit", audits, err)
	}
}
