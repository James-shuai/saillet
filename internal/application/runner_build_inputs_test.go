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

func claimBuildFixture(f checkoutFixture, leaf *x509.Certificate, operation string) (*RunnerLeaseResult, error) {
	var result *RunnerLeaseResult
	err := f.db.Transaction(func(tx *gorm.DB) error {
		var e error
		result, e = ClaimRunnerBuildInput(tx, f.key, leaf, RunnerClaimInput{OperationID: operation, Architecture: "arm64", FreeSlots: 1})
		return e
	})
	return result, err
}
func authorizeBuildFixture(f checkoutFixture, leaf *x509.Certificate, proof RunnerLeaseProof) (*domain.RunnerBuildInput, error) {
	var result *domain.RunnerBuildInput
	err := f.db.Transaction(func(tx *gorm.DB) error {
		var e error
		result, e = AuthorizeRunnerBuildInput(tx, f.key, leaf, proof)
		return e
	})
	return result, err
}
func completeBuildFixture(t *testing.T) checkoutFixture {
	t.Helper()
	f := newCheckoutFixture(t)
	if _, err := f.complete(f.input, f.leaf); err != nil {
		t.Fatal(err)
	}
	return f
}
func mustClaimBuildFixture(t *testing.T, f checkoutFixture, leaf *x509.Certificate, operation string) *RunnerLeaseResult {
	t.Helper()
	result, err := claimBuildFixture(f, leaf, operation)
	if err != nil || result == nil || result.Lease == nil {
		t.Fatalf("missing build reservation: %+v %v", result, err)
	}
	return result
}
func TestRunnerBuildInputDistinctRunnerReceivesFixedSource(t *testing.T) {
	f := completeBuildFixture(t)
	other, runnerID := f.newRunner(t, "build-consumer")
	operation := uuid.NewString()
	claim := mustClaimBuildFixture(t, f, other, operation)
	if claim.ExecutionPermitted || claim.Lease.Type != "build" || claim.Lease.RunnerID != runnerID || claim.Lease.RunID != f.run.ID || claim.Lease.Status != "reserved" {
		t.Fatalf("incorrect consumer reservation: %+v", claim)
	}
	proof := leaseProof(claim)
	input, err := authorizeBuildFixture(f, other, proof)
	if err != nil {
		t.Fatal(err)
	}
	if input.ExecutionPermitted || input.LeaseID != claim.Lease.ID || input.RunnerID != runnerID || input.SourceSnapshotID != f.input.SourceSnapshotID || input.SourceSHA256 != f.input.SourceSHA256 || input.SourceSizeBytes != f.input.SourceSizeBytes || input.CommitSHA != f.run.CommitSHA || input.Step.Type != "build" || input.Step.Dockerfile == "" {
		t.Fatalf("incorrect fixed build input: %+v", input)
	}
	var snapshot domain.RunnerSourceSnapshot
	if err = f.db.First(&snapshot, "id = ?", input.SourceSnapshotID).Error; err != nil {
		t.Fatal(err)
	}
	if snapshot.RunnerID == input.RunnerID || snapshot.LeaseID == input.LeaseID {
		t.Fatal("consumer used producer identity or lease")
	}
	if _, err = authorizeBuildFixture(f, f.leaf, proof); runnerCode(err) != "NOT_FOUND" && runnerCode(err) != "INVALID_CREDENTIAL" {
		t.Fatal("producer used consumer ticket", err)
	}
	if _, err = authorizeBuildFixture(f, other, leaseProof(f.reservation)); runnerCode(err) != "NOT_FOUND" && runnerCode(err) != "LEASE_INACTIVE" && runnerCode(err) != "INVALID_CREDENTIAL" {
		t.Fatal("producer reservation granted build input", err)
	}
	run, checkout, build, _ := f.state(t)
	if run.Status != domain.RunPending || checkout.Status != "succeeded" || build.Status != "queued" {
		t.Fatal("input reservation advanced execution")
	}
	raw, _ := json.Marshal(input)
	if strings.Contains(string(raw), claim.TaskTicket) || strings.Contains(string(raw), f.input.TaskTicket) || strings.Contains(string(raw), "nonce") {
		t.Fatal("credentials appeared in input metadata")
	}
}

func TestRunnerBuildInputSeparateClaimReceiptsAndReplay(t *testing.T) {
	f := completeBuildFixture(t)
	operation := uuid.NewString()
	old, err := f.claim(RunnerClaimInput{OperationID: operation, Architecture: "arm64", FreeSlots: 1})
	if err != nil || old.Lease != nil {
		t.Fatal("checkout-only claim acquired build", old, err)
	}
	if _, err = claimBuildFixture(f, f.leaf, operation); runnerCode(err) != "OPERATION_CONFLICT" {
		t.Fatal("operation reused across protocol kinds", err)
	}
	operation = uuid.NewString()
	first := mustClaimBuildFixture(t, f, f.leaf, operation)
	replay, err := claimBuildFixture(f, f.leaf, operation)
	if err != nil || !replay.Replayed || replay.Lease.ID != first.Lease.ID || replay.TaskTicket != first.TaskTicket {
		t.Fatal("build claim replay changed assignment", replay, err)
	}
	if _, err = f.claim(RunnerClaimInput{OperationID: operation, Architecture: "arm64", FreeSlots: 1}); runnerCode(err) != "OPERATION_CONFLICT" {
		t.Fatal("build operation reused for checkout", err)
	}
	var receipt domain.RunnerLeaseCommand
	if err = f.db.First(&receipt, "runner_id = ? AND operation_id = ?", f.runnerID, operation).Error; err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(receipt)
	if receipt.Kind != "claim" || strings.Contains(string(raw), first.TaskTicket) {
		t.Fatal("unsafe build receipt")
	}
	if _, err = f.mutate(leaseProof(first), true); err != nil {
		t.Fatal(err)
	}
	if _, err = claimBuildFixture(f, f.leaf, operation); runnerCode(err) != "LEASE_INACTIVE" {
		t.Fatal("terminal build operation reallocated", err)
	}
}

func TestRunnerBuildInputRefusesForgedCheckoutAndChangedDependencies(t *testing.T) {
	t.Run("missing confirmation", func(t *testing.T) {
		f := newCheckoutFixture(t)
		if _, err := f.mutate(leaseProof(f.reservation), true); err != nil {
			t.Fatal(err)
		}
		if err := f.db.Model(&domain.PipelineJob{}).Where("run_id = ? AND type = ?", f.run.ID, "checkout").Update("status", "succeeded").Error; err != nil {
			t.Fatal(err)
		}
		result, err := claimBuildFixture(f, f.leaf, uuid.NewString())
		if err != nil || result.Lease != nil {
			t.Fatal("forged checkout enabled build", result, err)
		}
	})
	for _, kind := range []string{"dependency_status", "dependency_definition", "build_hash", "output_digest", "snapshot_digest", "repository_state", "actor_status", "expired", "wrong_ticket", "wrong_generation"} {
		t.Run(kind, func(t *testing.T) {
			f := completeBuildFixture(t)
			claim := mustClaimBuildFixture(t, f, f.leaf, uuid.NewString())
			proof := leaseProof(claim)
			var err error
			switch kind {
			case "dependency_status":
				err = f.db.Model(&domain.PipelineJob{}).Where("run_id = ? AND type = ?", f.run.ID, "checkout").Update("status", "queued").Error
			case "dependency_definition":
				err = f.db.Model(&domain.PipelineJob{}).Where("id = ?", claim.Lease.JobID).Update("depends_on", "[]").Error
			case "build_hash":
				err = f.db.Model(&domain.PipelineJob{}).Where("id = ?", claim.Lease.JobID).Update("input_hash", strings.Repeat("a", 64)).Error
			case "output_digest":
				err = f.db.Model(&domain.RunnerCheckoutOutput{}).Where("run_id = ?", f.run.ID).Update("source_sha256", strings.Repeat("0", 64)).Error
			case "snapshot_digest":
				err = f.db.Model(&domain.RunnerSourceSnapshot{}).Where("id = ?", f.input.SourceSnapshotID).Update("sha256", strings.Repeat("0", 64)).Error
			case "repository_state":
				err = f.db.Model(&domain.GitRepository{}).Where("id = ?", f.pipeline.repository).Update("status", "failed").Error
			case "actor_status":
				err = f.db.Model(&domain.User{}).Where("id = ?", f.pipeline.actor).Update("status", "disabled").Error
			case "expired":
				err = f.db.Model(&domain.RunnerLease{}).Where("id = ?", claim.Lease.ID).Update("expires_at", time.Now().UTC().Add(-time.Minute)).Error
			case "wrong_ticket":
				proof.TaskTicket = "invalid"
			case "wrong_generation":
				proof.Generation++
			}
			if err != nil {
				t.Fatal(err)
			}
			if result, err := authorizeBuildFixture(f, f.leaf, proof); err == nil || result != nil {
				t.Fatalf("%s accepted invalid input: %+v", kind, result)
			}
		})
	}
}

func TestRunnerBuildInputCancelAndRevocationStopAuthorization(t *testing.T) {
	for _, kind := range []string{"cancel", "runner_revoke", "pool_revoke"} {
		t.Run(kind, func(t *testing.T) {
			f := completeBuildFixture(t)
			claim := mustClaimBuildFixture(t, f, f.leaf, uuid.NewString())
			proof := leaseProof(claim)
			if _, err := authorizeBuildFixture(f, f.leaf, proof); err != nil {
				t.Fatal(err)
			}
			var err error
			switch kind {
			case "cancel":
				err = f.cancelCurrent()
			case "runner_revoke":
				var runner domain.RunnerIdentity
				f.db.First(&runner, "id = ?", f.runnerID)
				err = f.db.Transaction(func(tx *gorm.DB) error { _, e := RevokeRunner(tx, runner.ID, runner.Revision); return e })
			case "pool_revoke":
				var pool domain.RunnerPool
				f.db.First(&pool, "id = ?", f.pool.ID)
				err = f.db.Transaction(func(tx *gorm.DB) error { _, e := RevokeRunnerPool(tx, pool.ID, pool.Revision); return e })
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err = authorizeBuildFixture(f, f.leaf, proof); err == nil {
				t.Fatal("revoked source remained accessible")
			}
		})
	}
}

func TestRunnerBuildInputConcurrentClaimsAllocateOnlyOnce(t *testing.T) {
	f := completeBuildFixture(t)
	const n = 8
	results := make([]*RunnerLeaseResult, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func(i int) { defer wg.Done(); results[i], errs[i] = claimBuildFixture(f, f.leaf, uuid.NewString()) }(i)
	}
	wg.Wait()
	allocated := 0
	for i, r := range results {
		if errs[i] != nil {
			t.Fatal(errs[i])
		}
		if r.Lease != nil {
			allocated++
		} else if r.Reason != "no_available_job" {
			t.Fatal("unexpected empty reason", r.Reason)
		}
	}
	if allocated != 1 {
		t.Fatalf("concurrent claims allocated %d reservations", allocated)
	}
}

func TestRunnerBuildInputHonorsSharedProjectAndPoolCapacity(t *testing.T) {
	f := completeBuildFixture(t)
	f.leaseFixture.queue(t)
	f.leaseFixture.queue(t)
	first := f.mustClaim(t)
	second := f.mustClaim(t)
	if first.Lease.ID == second.Lease.ID {
		t.Fatal("duplicate checkout reservation")
	}
	result, err := claimBuildFixture(f, f.leaf, uuid.NewString())
	if err != nil || result.Lease != nil || result.Reason != "no_available_capacity" {
		t.Fatal("build input exceeded shared capacity", result, err)
	}
}

func TestRunnerBuildInputEmptyClaimDecisionSurvivesLaterCheckout(t *testing.T) {
	f := newCheckoutFixture(t)
	operation := uuid.NewString()
	first, err := claimBuildFixture(f, f.leaf, operation)
	if err != nil || first.Lease != nil || first.Reason != "no_available_job" {
		t.Fatal("invalid empty build decision", first, err)
	}
	if _, err = f.complete(f.input, f.leaf); err != nil {
		t.Fatal(err)
	}
	replay, err := claimBuildFixture(f, f.leaf, operation)
	if err != nil || replay.Lease != nil || !replay.Replayed || replay.Reason != "no_available_job" {
		t.Fatal("empty claim changed after checkout", replay, err)
	}
	fresh := mustClaimBuildFixture(t, f, f.leaf, uuid.NewString())
	if fresh.Lease.RunID != f.run.ID {
		t.Fatal("new operation did not select newly eligible build")
	}
}

func TestRunnerBuildInputOtherProjectCannotReadOrClaim(t *testing.T) {
	f := completeBuildFixture(t)
	claim := mustClaimBuildFixture(t, f, f.leaf, uuid.NewString())
	proof := leaseProof(claim)
	project := uuid.NewString()
	if err := f.db.Create(&domain.Project{ID: project, Name: "other project", Slug: "other-build-project", Revision: 1, CreatedAt: time.Now().UTC()}).Error; err != nil {
		t.Fatal(err)
	}
	other := f.runnerFixture
	other.project = project
	if err := f.db.Transaction(func(tx *gorm.DB) error {
		var e error
		other.pool, e = CreateRunnerPool(tx, RunnerPoolInput{ProjectID: project, Name: "other pool", OS: "linux", Architecture: "arm64", TrustLevel: "trusted", MaxConcurrent: 1, CPUMillis: 4000, MemoryBytes: 8 << 30, DiskBytes: 40 << 30})
		return e
	}); err != nil {
		t.Fatal(err)
	}
	otherLease := f.leaseFixture
	otherLease.runnerFixture = other
	leaf, _ := otherLease.newRunner(t, "other-project-runner")
	if _, err := authorizeBuildFixture(f, leaf, proof); runnerCode(err) != "NOT_FOUND" && runnerCode(err) != "INVALID_CREDENTIAL" {
		t.Fatal("cross-project source access accepted", err)
	}
	result, err := claimBuildFixture(f, leaf, uuid.NewString())
	if err != nil || result.Lease != nil {
		t.Fatal("cross-project build acquired", result, err)
	}
}

func TestRunnerBuildInputClaimExpiredDuringWriteRollsBack(t *testing.T) {
	f := completeBuildFixture(t)
	operation := uuid.NewString()
	name := "test:build-claim-expiry-" + uuid.NewString()
	if err := f.db.Callback().Create().Before("gorm:create").Register(name, func(tx *gorm.DB) {
		switch value := tx.Statement.Dest.(type) {
		case *domain.RunnerLease:
			if value.Type == "build" {
				value.ExpiresAt = time.Now().UTC().Add(100 * time.Millisecond)
			}
		case *domain.AuditEvent:
			if value.Action == "runner.lease.reserved" {
				time.Sleep(220 * time.Millisecond)
			}
		}
	}); err != nil {
		t.Fatal(err)
	}
	defer f.db.Callback().Create().Remove(name)
	if _, err := claimBuildFixture(f, f.leaf, operation); runnerCode(err) != "LEASE_EXPIRED" {
		t.Fatal("expired claim committed", err)
	}
	var leases, receipts, audits int64
	if err := f.db.Model(&domain.RunnerLease{}).Where("type = ? AND run_id = ?", "build", f.run.ID).Count(&leases).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.db.Model(&domain.RunnerLeaseCommand{}).Where("runner_id = ? AND operation_id = ?", f.runnerID, operation).Count(&receipts).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.db.Model(&domain.AuditEvent{}).Where("action = ? AND request_id = ?", "runner.lease.reserved", operation).Count(&audits).Error; err != nil {
		t.Fatal(err)
	}
	var job domain.PipelineJob
	if err := f.db.First(&job, "run_id = ? AND type = ?", f.run.ID, "build").Error; err != nil {
		t.Fatal(err)
	}
	if leases != 0 || receipts != 0 || audits != 0 || job.Generation != 0 || job.Status != "queued" {
		t.Fatalf("expired claim left changes: %d/%d/%d %+v", leases, receipts, audits, job)
	}
}
