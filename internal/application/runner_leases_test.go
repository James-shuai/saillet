package application

import (
	"bytes"
	"context"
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

type leaseFixture struct {
	runnerFixture
	pipeline pipelineFixture
	key      []byte
	leaf     *x509.Certificate
	runnerID string
}

func newLeaseFixture(t *testing.T) leaseFixture {
	t.Helper()
	f := leaseFixture{runnerFixture: newRunnerFixture(t), key: bytes.Repeat([]byte{7}, 32)}
	f.pipeline = pipelineFixture{db: f.db, actor: uuid.NewString(), project: f.project, repository: uuid.NewString()}
	for _, row := range []any{&domain.User{ID: f.pipeline.actor, Username: "lease-owner", DisplayName: "Lease Owner", PasswordHash: "unused", Role: "system_admin", Status: "active"}, &domain.GitRepository{ID: f.pipeline.repository, ProjectID: f.project, Name: "source", Provider: "internal", Status: "ready", DefaultBranch: "main", Visibility: "private"}} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	f.leaf, f.runnerID = f.newRunner(t, "lease-runner")
	return f
}
func (f leaseFixture) newRunner(t *testing.T, name string) (*x509.Certificate, string) {
	t.Helper()
	r := f.register(t, name, "")
	csr, _ := runnerCSR(t, nil)
	c := f.enroll(t, r.BootstrapToken, csr)
	return runnerLeaf(t, c.CertificatePEM), c.Runner.ID
}
func (f leaseFixture) queue(t *testing.T) *domain.PipelineRun {
	t.Helper()
	var p *domain.PipelineDefinition
	var v *domain.PipelineVersion
	err := f.db.Transaction(func(tx *gorm.DB) error {
		var err error
		p, v, err = CreatePipeline(tx, CreatePipelineInput{ProjectID: f.project, Name: "Lease " + uuid.NewString(), RepositoryID: f.pipeline.repository, ActorID: f.pipeline.actor, Definition: pipelineFixtureSpec})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	r, _ := f.pipeline.queue(t, p, v)
	return r
}
func (f leaseFixture) claim(in RunnerClaimInput) (*RunnerLeaseResult, error) {
	var result *RunnerLeaseResult
	err := f.db.Transaction(func(tx *gorm.DB) error {
		var err error
		result, err = ClaimRunnerLease(tx, f.key, f.leaf, in)
		return err
	})
	return result, err
}
func (f leaseFixture) mustClaim(t *testing.T) *RunnerLeaseResult {
	t.Helper()
	result, err := f.claim(RunnerClaimInput{OperationID: uuid.NewString(), Architecture: "arm64", FreeSlots: 1})
	if err != nil {
		t.Fatal(err)
	}
	if result.Lease == nil {
		t.Fatalf("no reservation: %+v", result)
	}
	return result
}
func leaseProof(r *RunnerLeaseResult) RunnerLeaseProof {
	return RunnerLeaseProof{OperationID: uuid.NewString(), LeaseID: r.Lease.ID, Attempt: r.Lease.Attempt, Generation: r.Lease.Generation, InputHash: r.Lease.InputHash, TaskTicket: r.TaskTicket}
}
func (f leaseFixture) mutate(proof RunnerLeaseProof, release bool) (*RunnerLeaseResult, error) {
	var result *RunnerLeaseResult
	err := f.db.Transaction(func(tx *gorm.DB) error {
		var err error
		if release {
			result, err = ReleaseRunnerLease(tx, f.key, f.leaf, proof)
		} else {
			result, err = HeartbeatRunnerLease(tx, f.key, f.leaf, proof)
		}
		return err
	})
	return result, err
}
func (f leaseFixture) validate(proof RunnerLeaseProof) error {
	return f.db.Transaction(func(tx *gorm.DB) error { _, err := ValidateRunnerLease(tx, f.key, f.leaf, proof); return err })
}
func (f leaseFixture) reconcile(t *testing.T) {
	t.Helper()
	if err := ReconcileRunnerLeases(context.Background(), f.db); err != nil {
		t.Fatal(err)
	}
}
func (f leaseFixture) expire(t *testing.T, id string) {
	t.Helper()
	if err := f.db.Model(&domain.RunnerLease{}).Where("id = ?", id).Update("expires_at", time.Now().UTC().Add(-time.Hour)).Error; err != nil {
		t.Fatal(err)
	}
}

func TestRunnerLeaseReservationReplayAndNoExecution(t *testing.T) {
	f := newLeaseFixture(t)
	run := f.queue(t)
	in := RunnerClaimInput{OperationID: uuid.NewString(), Architecture: "arm64", FreeSlots: 1}
	first, err := f.claim(in)
	if err != nil {
		t.Fatal(err)
	}
	if first.Lease == nil || first.Lease.StepID != "checkout" || first.Lease.Generation != 1 || first.Lease.Status != "reserved" || first.ExecutionPermitted || first.TaskTicket == "" {
		t.Fatalf("bad lease: %+v", first)
	}
	replay, err := f.claim(in)
	if err != nil {
		t.Fatal(err)
	}
	if !replay.Replayed || replay.Lease.ID != first.Lease.ID || replay.TaskTicket != first.TaskTicket || !replay.Lease.ExpiresAt.Equal(first.Lease.ExpiresAt) {
		t.Fatal("claim replay changed reservation")
	}
	var persisted domain.RunnerLease
	if err = f.db.First(&persisted, "id = ?", first.Lease.ID).Error; err != nil {
		t.Fatal(err)
	}
	if runnerTaskTicket(bytes.Clone(f.key), &persisted) != first.TaskTicket {
		t.Fatal("restart changed ticket")
	}
	raw, _ := json.Marshal(persisted)
	if strings.Contains(string(raw), persisted.Nonce) || strings.Contains(string(raw), first.TaskTicket) {
		t.Fatal("public metadata contains proof material")
	}
	var command domain.RunnerLeaseCommand
	f.db.First(&command, "operation_id = ?", in.OperationID)
	commandJSON, _ := json.Marshal(command)
	if strings.Contains(string(commandJSON), first.TaskTicket) {
		t.Fatal("stored raw ticket")
	}
	var got domain.PipelineRun
	f.db.First(&got, "id = ?", run.ID)
	if got.Status != domain.RunPending || got.QueueReason != "runner_reserved" {
		t.Fatalf("run executed: %+v", got)
	}
	var jobs []domain.PipelineJob
	f.db.Where("run_id = ?", run.ID).Find(&jobs)
	for _, job := range jobs {
		if job.Status != "queued" {
			t.Fatal("reservation executed a job")
		}
	}
	second, err := f.claim(RunnerClaimInput{OperationID: uuid.NewString(), Architecture: "arm64", FreeSlots: 1})
	if err != nil || second.Lease != nil || second.Reason != "no_available_job" {
		t.Fatalf("dependency reserved prematurely: %+v %v", second, err)
	}
	in.FreeSlots = 2
	if _, err = f.claim(in); runnerCode(err) != "OPERATION_CONFLICT" {
		t.Fatalf("operation rebound: %v", err)
	}
}

func TestRunnerLeaseEmptyDecisionAndSchedulerReceipts(t *testing.T) {
	f := newLeaseFixture(t)
	in := RunnerClaimInput{OperationID: uuid.NewString(), Architecture: "arm64", FreeSlots: 1}
	empty, err := f.claim(in)
	if err != nil || empty.Lease != nil || empty.Reason != "no_available_job" {
		t.Fatal(empty, err)
	}
	run := f.queue(t)
	f.reconcile(t)
	f.reconcile(t)
	replay, err := f.claim(in)
	if err != nil || replay.Lease != nil || !replay.Replayed {
		t.Fatal("empty claim allocated later", replay, err)
	}
	var receipts, audits int64
	f.db.Model(&domain.RunnerSchedulerReceipt{}).Where("run_id = ?", run.ID).Count(&receipts)
	f.db.Model(&domain.AuditEvent{}).Where("project_id = ? AND action = ?", f.project, "pipeline.scheduler.accepted").Count(&audits)
	if receipts != 1 || audits != 1 {
		t.Fatalf("duplicate scheduling receipt/audit: %d %d", receipts, audits)
	}
	var event domain.PipelineOutbox
	f.db.First(&event, "run_id = ?", run.ID)
	if event.Status != "processed" || event.ProcessedAt == nil {
		t.Fatal("outbox not consumed atomically")
	}
	f.mustClaim(t)
}

func TestRunnerLeaseHeartbeatFencingAndReleaseReplay(t *testing.T) {
	f := newLeaseFixture(t)
	f.queue(t)
	first := f.mustClaim(t)
	old := leaseProof(first)
	heartbeat, err := f.mutate(old, false)
	if err != nil {
		t.Fatal(err)
	}
	if heartbeat.TaskTicket == first.TaskTicket || heartbeat.ExecutionPermitted {
		t.Fatal("heartbeat did not rotate proof")
	}
	if err = f.validate(old); runnerCode(err) != "INVALID_CREDENTIAL" {
		t.Fatalf("old ticket survived: %v", err)
	}
	again, err := f.mutate(old, false)
	if err != nil || !again.Replayed || again.TaskTicket != heartbeat.TaskTicket || !again.Lease.ExpiresAt.Equal(heartbeat.Lease.ExpiresAt) {
		t.Fatal("heartbeat replay changed expiry", err)
	}
	conflict := old
	conflict.InputHash = "changed"
	if _, err = f.mutate(conflict, false); runnerCode(err) != "OPERATION_CONFLICT" {
		t.Fatal("operation changed input", err)
	}
	if _, err = f.mutate(old, true); runnerCode(err) != "OPERATION_CONFLICT" {
		t.Fatal("operation changed kind", err)
	}
	proof := leaseProof(heartbeat)
	for _, mutate := range []func(*RunnerLeaseProof){func(p *RunnerLeaseProof) { p.Attempt++ }, func(p *RunnerLeaseProof) { p.Generation++ }, func(p *RunnerLeaseProof) { p.InputHash = "wrong" }, func(p *RunnerLeaseProof) { p.TaskTicket += "x" }} {
		bad := proof
		mutate(&bad)
		if err = f.validate(bad); runnerCode(err) != "INVALID_CREDENTIAL" {
			t.Fatalf("bad fencing accepted: %v", err)
		}
	}
	other := f
	other.leaf, _ = f.newRunner(t, "other-runner")
	if err = other.validate(proof); runnerCode(err) != "NOT_FOUND" {
		t.Fatalf("other runner accepted ticket: %v", err)
	}
	release, err := f.mutate(proof, true)
	if err != nil {
		t.Fatal(err)
	}
	if release.Lease.Status != "released" || release.TaskTicket != "" || release.Lease.EndReason != "not_executed" {
		t.Fatal("release granted execution", release)
	}
	replay, err := f.mutate(proof, true)
	if err != nil || !replay.Replayed || replay.TaskTicket != "" {
		t.Fatal("release replay failed", err)
	}
	next := f.mustClaim(t)
	if next.Lease.JobID != first.Lease.JobID || next.Lease.Generation != first.Lease.Generation+1 {
		t.Fatal("release did not fence next generation")
	}
	if err = f.validate(proof); runnerCode(err) != "LEASE_INACTIVE" {
		t.Fatal("released proof active", err)
	}
}

func TestRunnerLeaseExpiryAndAtomicCancellation(t *testing.T) {
	f := newLeaseFixture(t)
	run := f.queue(t)
	first := f.mustClaim(t)
	proof := leaseProof(first)
	f.expire(t, first.Lease.ID)
	if err := f.validate(proof); runnerCode(err) != "LEASE_EXPIRED" {
		t.Fatal("expired ticket accepted", err)
	}
	f.reconcile(t)
	next := f.mustClaim(t)
	if next.Lease.Generation != first.Lease.Generation+1 {
		t.Fatal("expiry reused generation")
	}
	var old domain.RunnerLease
	f.db.First(&old, "id = ?", first.Lease.ID)
	if old.Status != "expired" || old.EndedAt == nil {
		t.Fatal("expiry not durable")
	}
	var fresh domain.PipelineRun
	f.db.First(&fresh, "id = ?", run.ID)
	err := f.db.Transaction(func(tx *gorm.DB) error {
		_, err := CancelPipelineRun(tx, CancelPipelineRunInput{ProjectID: f.project, RunID: run.ID, ActorID: f.pipeline.actor, RequestID: uuid.NewString(), Revision: fresh.Revision})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	var canceled domain.RunnerLease
	f.db.First(&canceled, "id = ?", next.Lease.ID)
	if canceled.Status != "revoked" || canceled.EndReason != "run_canceled" {
		t.Fatal("cancel left active lease")
	}
	if err = f.validate(leaseProof(next)); runnerCode(err) != "LEASE_INACTIVE" {
		t.Fatal("canceled ticket active", err)
	}
}

func TestRunnerLeaseAuthorizationAndIdentityRevocation(t *testing.T) {
	for _, kind := range []string{"actor", "runner", "pool"} {
		t.Run(kind, func(t *testing.T) {
			f := newLeaseFixture(t)
			run := f.queue(t)
			first := f.mustClaim(t)
			var err error
			switch kind {
			case "actor":
				err = f.db.Model(&domain.User{}).Where("id = ?", f.pipeline.actor).Update("status", "disabled").Error
			case "runner":
				err = f.db.Transaction(func(tx *gorm.DB) error {
					var r domain.RunnerIdentity
					if err := tx.First(&r, "id = ?", f.runnerID).Error; err != nil {
						return err
					}
					_, err := RevokeRunner(tx, r.ID, r.Revision)
					return err
				})
			case "pool":
				err = f.db.Transaction(func(tx *gorm.DB) error { _, err := RevokeRunnerPool(tx, f.pool.ID, f.pool.Revision); return err })
			}
			if err != nil {
				t.Fatal(err)
			}
			if err = f.validate(leaseProof(first)); runnerCode(err) != "INVALID_CREDENTIAL" {
				t.Fatalf("revoked authority still accepted: %v", err)
			}
			f.reconcile(t)
			var persisted domain.RunnerLease
			f.db.First(&persisted, "id = ?", first.Lease.ID)
			if persisted.Status != "revoked" {
				t.Fatal("revocation not durable")
			}
			if kind == "actor" {
				var got domain.PipelineRun
				f.db.First(&got, "id = ?", run.ID)
				if got.QueueReason != "authorization_changed" {
					t.Fatal("lost requester reason", got.QueueReason)
				}
			}
		})
	}
}

func TestRunnerLeaseCompetingClaimsAndCapacityAcrossPools(t *testing.T) {
	f := newLeaseFixture(t)
	f.queue(t)
	var wg sync.WaitGroup
	results := make(chan *RunnerLeaseResult, 6)
	errs := make(chan error, 6)
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, err := f.claim(RunnerClaimInput{OperationID: uuid.NewString(), Architecture: "arm64", FreeSlots: 1})
			if err != nil {
				errs <- err
			} else {
				results <- r
			}
		}()
	}
	wg.Wait()
	close(results)
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	reserved := 0
	for r := range results {
		if r.Lease != nil {
			reserved++
		}
	}
	if reserved != 1 {
		t.Fatalf("same job reserved %d times", reserved)
	}
	f.queue(t)
	f.queue(t)
	other := f
	err := f.db.Transaction(func(tx *gorm.DB) error {
		var err error
		other.pool, err = CreateRunnerPool(tx, RunnerPoolInput{ProjectID: f.project, Name: "Second pool", OS: "linux", Architecture: "arm64", TrustLevel: "trusted", MaxConcurrent: 1, CPUMillis: 4000, MemoryBytes: 8 << 30, DiskBytes: 40 << 30})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	other.leaf, other.runnerID = other.newRunner(t, "second-pool-runner")
	other.mustClaim(t)
	noCapacity, err := f.claim(RunnerClaimInput{OperationID: uuid.NewString(), Architecture: "arm64", FreeSlots: 1})
	if err != nil || noCapacity.Lease != nil || noCapacity.Reason != "no_available_capacity" {
		t.Fatalf("project cap not global: %+v %v", noCapacity, err)
	}
	noPool, err := other.claim(RunnerClaimInput{OperationID: uuid.NewString(), Architecture: "arm64", FreeSlots: 1})
	if err != nil || noPool.Reason != "no_available_capacity" {
		t.Fatal("pool exceeded cap", err)
	}
}

func TestRunnerLeaseImmutableInputsAndDependencies(t *testing.T) {
	for _, kind := range []string{"run_hash", "job_hash", "depends_on", "definition"} {
		t.Run(kind, func(t *testing.T) {
			f := newLeaseFixture(t)
			run := f.queue(t)
			var err error
			switch kind {
			case "run_hash":
				err = f.db.Model(&domain.PipelineRun{}).Where("id = ?", run.ID).Update("input_hash", "changed").Error
			case "job_hash":
				err = f.db.Model(&domain.PipelineJob{}).Where("run_id = ? AND step_id = ?", run.ID, "checkout").Update("input_hash", "changed").Error
			case "depends_on":
				err = f.db.Model(&domain.PipelineJob{}).Where("run_id = ? AND step_id = ?", run.ID, "build").Update("depends_on", "[]").Error
			case "definition":
				err = f.db.Model(&domain.PipelineVersion{}).Where("id = ?", run.PipelineVersionID).Update("input_hash", "changed").Error
			}
			if err != nil {
				t.Fatal(err)
			}
			_, err = f.claim(RunnerClaimInput{OperationID: uuid.NewString(), Architecture: "arm64", FreeSlots: 1})
			if runnerCode(err) != "INVALID_STATE" {
				t.Fatalf("%s mutation accepted: %v", kind, err)
			}
		})
	}
	f := newLeaseFixture(t)
	run := f.queue(t)
	// Isolated dependency fixture: no executor or result endpoint exists.
	if err := f.db.Model(&domain.PipelineJob{}).Where("run_id = ? AND step_id = ?", run.ID, "checkout").Update("status", "succeeded").Error; err != nil {
		t.Fatal(err)
	}
	result, err := f.claim(RunnerClaimInput{OperationID: uuid.NewString(), Architecture: "arm64", FreeSlots: 1})
	if err != nil || result.Lease != nil || result.Reason != "no_available_job" {
		t.Fatalf("build was assigned without a supported executor: %+v %v", result, err)
	}
}

func TestRunnerLeaseHeartbeatHardDeadlineAndRunRevision(t *testing.T) {
	f := newLeaseFixture(t)
	run := f.queue(t)
	first := f.mustClaim(t)
	var lease domain.RunnerLease
	f.db.First(&lease, "id = ?", first.Lease.ID)
	lease.DeadlineAt = time.Now().UTC().Add(10 * time.Second)
	lease.ExpiresAt = time.Now().UTC().Add(5 * time.Second)
	if err := f.db.Model(&domain.RunnerLease{}).Where("id = ?", lease.ID).Updates(map[string]any{"deadline_at": lease.DeadlineAt, "expires_at": lease.ExpiresAt}).Error; err != nil {
		t.Fatal(err)
	}
	// Build proof from the deliberately shortened isolated fixture.
	first.Lease = &lease
	first.TaskTicket = runnerTaskTicket(f.key, &lease)
	var before domain.PipelineRun
	f.db.First(&before, "id = ?", run.ID)
	heartbeat, err := f.mutate(leaseProof(first), false)
	if err != nil {
		t.Fatal(err)
	}
	if !heartbeat.Lease.ExpiresAt.Equal(lease.DeadlineAt) {
		t.Fatal("heartbeat exceeded hard deadline")
	}
	second, err := f.mutate(leaseProof(heartbeat), false)
	if err != nil {
		t.Fatal(err)
	}
	if !second.Lease.ExpiresAt.Equal(lease.DeadlineAt) || second.TaskTicket == heartbeat.TaskTicket {
		t.Fatal("capped heartbeat failed nonce fencing")
	}
	var after domain.PipelineRun
	f.db.First(&after, "id = ?", run.ID)
	if before.Revision != after.Revision {
		t.Fatal("heartbeat changed cancellation revision")
	}
}

func TestRunnerLeaseConfirmedCertificateRenewalPreservesReservation(t *testing.T) {
	f := newLeaseFixture(t)
	registration := f.register(t, "renewing-runner", "")
	csr, privateKey := runnerCSR(t, nil)
	enrolled := f.enroll(t, registration.BootstrapToken, csr)
	f.leaf = runnerLeaf(t, enrolled.CertificatePEM)
	f.runnerID = enrolled.Runner.ID
	f.queue(t)
	reserved := f.mustClaim(t)
	if err := f.db.Model(&domain.RunnerCertificate{}).Where("runner_id = ?", f.runnerID).Update("created_at", time.Now().UTC().Add(-13*time.Hour)).Error; err != nil {
		t.Fatal(err)
	}
	newCSR, _ := runnerCSR(t, privateKey)
	operation := uuid.NewString()
	var renewed *RunnerCertificateResult
	err := f.db.Transaction(func(tx *gorm.DB) error {
		var err error
		renewed, err = RenewRunner(tx, f.authority, f.leaf, RunnerRenewInput{OperationID: operation, CSRPEM: newCSR})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	nextLeaf := runnerLeaf(t, renewed.CertificatePEM)
	next := f
	next.leaf = nextLeaf
	if err = next.validate(leaseProof(reserved)); runnerCode(err) != "INVALID_CREDENTIAL" {
		t.Fatal("pending cert used lease", err)
	}
	err = f.db.Transaction(func(tx *gorm.DB) error { _, err := ConfirmRunnerCertificate(tx, nextLeaf, operation); return err })
	if err != nil {
		t.Fatal(err)
	}
	if err = next.validate(leaseProof(reserved)); err != nil {
		t.Fatal("confirmed cert lost Runner-owned reservation", err)
	}
	if err = f.validate(leaseProof(reserved)); runnerCode(err) != "INVALID_CREDENTIAL" {
		t.Fatal("replaced cert used lease", err)
	}
	heartbeat, err := next.mutate(leaseProof(reserved), false)
	if err != nil || heartbeat.Lease.ID != reserved.Lease.ID {
		t.Fatal("renewed runner cannot heartbeat", err)
	}
}
