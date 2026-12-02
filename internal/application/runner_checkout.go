package application

import (
	"crypto/subtle"
	"crypto/x509"
	"encoding/json"
	"errors"
	"regexp"

	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"saillet/internal/domain"
	"saillet/internal/runnerpki"
)

var checkoutSHA256 = regexp.MustCompile(`^[a-f0-9]{64}$`)

// RunnerCheckoutInput is an authenticated statement by the trusted Runner that
// it verified and safely materialized this exact source archive. It authorizes
// neither a build nor a remote execution command.
type RunnerCheckoutInput struct {
	RunnerLeaseProof
	SourceSnapshotID string `json:"source_snapshot_id"`
	SourceSHA256     string `json:"source_sha256"`
	SourceSizeBytes  int64  `json:"source_size_bytes"`
}
type RunnerCheckoutResult struct {
	Output             *domain.RunnerCheckoutOutput `json:"output"`
	Lease              *domain.RunnerLease          `json:"lease"`
	ExecutionPermitted bool                         `json:"execution_permitted"`
	Replayed           bool                         `json:"replayed"`
}

func checkoutCommandHash(key []byte, in RunnerCheckoutInput) string {
	// Do not persist or hash the rotating credential as a semantic parameter.
	// The current ticket is independently checked even for historical replays.
	raw, _ := json.Marshal([]any{"saillet.runner.checkout.complete.v1", in.LeaseID, in.Attempt, in.Generation, in.InputHash, in.SourceSnapshotID, in.SourceSHA256, in.SourceSizeBytes})
	return KeyedHash(key, string(raw))
}
func checkoutOutputMatches(out *domain.RunnerCheckoutOutput, lease *domain.RunnerLease, snapshot *domain.RunnerSourceSnapshot, run *domain.PipelineRun, job *domain.PipelineJob) bool {
	return out != nil && lease != nil && snapshot != nil && run != nil && job != nil &&
		sourceSnapshotMatches(snapshot, lease) && lease.Type == "checkout" && job.Type == "checkout" &&
		lease.ProjectID == run.ProjectID && job.ProjectID == run.ProjectID && lease.RunID == run.ID && job.RunID == run.ID && lease.JobID == job.ID &&
		lease.StepID == job.StepID && lease.Attempt == job.Attempt && lease.Generation == job.Generation && lease.InputHash == job.InputHash &&
		lease.RepositoryID == run.RepositoryID && lease.CommitSHA == run.CommitSHA && lease.PipelineVersionID == run.PipelineVersionID && lease.DefinitionHash == run.DefinitionHash && lease.RunInputHash == run.InputHash &&
		out.ProjectID == lease.ProjectID && out.RunID == lease.RunID && out.JobID == lease.JobID && out.LeaseID == lease.ID && out.RunnerID == lease.RunnerID && out.SourceSnapshotID == snapshot.ID &&
		out.RepositoryID == lease.RepositoryID && out.CommitSHA == lease.CommitSHA && out.PipelineVersionID == lease.PipelineVersionID && out.DefinitionHash == lease.DefinitionHash && out.RunInputHash == lease.RunInputHash && out.InputHash == lease.InputHash && out.Attempt == lease.Attempt && out.Generation == lease.Generation && out.SourceSHA256 == snapshot.SHA256 && out.SourceSizeBytes == snapshot.SizeBytes
}
func checkoutSnapshot(tx *gorm.DB, id string, lease *domain.RunnerLease) (*domain.RunnerSourceSnapshot, error) {
	var snapshot domain.RunnerSourceSnapshot
	if err := tx.First(&snapshot, "id = ? AND lease_id = ? AND project_id = ? AND runner_id = ?", id, lease.ID, lease.ProjectID, lease.RunnerID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, runnerError("NOT_FOUND", "源码快照不存在或不属于当前预留")
		}
		return nil, err
	}
	if !sourceSnapshotMatches(&snapshot, lease) {
		return nil, runnerError("INVALID_STATE", "源码快照与固定预留输入不一致")
	}
	return &snapshot, nil
}
func checkoutStepMatches(tx *gorm.DB, run *domain.PipelineRun, job *domain.PipelineJob, lease *domain.RunnerLease) error {
	step, err := leaseSnapshot(tx, run, job)
	if err != nil {
		return err
	}
	expected, _ := json.Marshal(step)
	recorded, _ := json.Marshal(lease.Step)
	if string(expected) != string(recorded) {
		return runnerError("INVALID_STATE", "预留与不可变步骤输入不一致")
	}
	return nil
}

// Resolve only the certificate's own lease/run using ordinary reads, then lock
// the triggering user and membership *before* Runner pool/identity and project.
// NO KEY UPDATE serializes status/role changes and deletion, while allowing
// FK KEY SHARE checks from a concurrent project membership insertion.
// Administrative Runner writes also lock their user before pool/project; taking
// the locks in the reverse order can deadlock on PostgreSQL. Every association
// observed here is checked again after the Run/job/lease locks are acquired.
type checkoutScope struct{ RunnerID, ProjectID, PoolID, RunID, ActorID string }

func checkoutLockActor(tx *gorm.DB, leaf *x509.Certificate, leaseID string) (*checkoutScope, error) {
	if leaf == nil {
		return nil, runnerError("INVALID_CREDENTIAL", "需要有效Runner客户端证书")
	}
	runnerID, err := runnerpki.Identity(leaf)
	if err != nil {
		return nil, runnerError("INVALID_CREDENTIAL", "客户端证书不是Runner身份")
	}
	var lease domain.RunnerLease
	if err = tx.First(&lease, "id = ? AND runner_id = ?", leaseID, runnerID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, runnerError("NOT_FOUND", "预留不存在或不属于当前Runner")
		}
		return nil, err
	}
	var run domain.PipelineRun
	if err = tx.First(&run, "id = ? AND project_id = ?", lease.RunID, lease.ProjectID).Error; err != nil {
		return nil, err
	}
	var actor domain.User
	if err = tx.Clauses(clause.Locking{Strength: "NO KEY UPDATE"}).First(&actor, "id = ?", run.RequestedBy).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, runnerError("INVALID_CREDENTIAL", "原触发主体权限已失效")
		}
		return nil, err
	}
	if actor.Status != "active" || actor.MustChangePassword {
		return nil, runnerError("INVALID_CREDENTIAL", "原触发主体权限已失效")
	}
	if actor.Role != "system_admin" {
		var member domain.ProjectMember
		if err = tx.Clauses(clause.Locking{Strength: "NO KEY UPDATE"}).First(&member, "project_id = ? AND user_id = ?", run.ProjectID, actor.ID).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return nil, runnerError("INVALID_CREDENTIAL", "原触发主体权限已失效")
			}
			return nil, err
		}
	}
	enforcer, err := NewEnforcer()
	if err != nil {
		return nil, err
	}
	if !Allowed(tx, enforcer, actor, run.ProjectID, "build:trigger") {
		return nil, runnerError("INVALID_CREDENTIAL", "原触发主体权限已失效")
	}
	return &checkoutScope{RunnerID: runnerID, ProjectID: lease.ProjectID, PoolID: lease.PoolID, RunID: lease.RunID, ActorID: actor.ID}, nil
}
func (scope *checkoutScope) matches(runner *domain.RunnerIdentity, lease *domain.RunnerLease, run *domain.PipelineRun) bool {
	return scope != nil && runner != nil && lease != nil && run != nil &&
		scope.RunnerID == runner.ID && scope.RunnerID == lease.RunnerID &&
		scope.ProjectID == runner.ProjectID && scope.ProjectID == lease.ProjectID && scope.ProjectID == run.ProjectID &&
		scope.PoolID == runner.PoolID && scope.PoolID == lease.PoolID && scope.RunID == lease.RunID && scope.RunID == run.ID && scope.ActorID == run.RequestedBy
}

// CompleteRunnerCheckout must be called inside the caller's DB transaction.
// It atomically records a reported source output and retires the unstarted
// checkout reservation; Run remains pending and execution remains disabled.
func CompleteRunnerCheckout(tx *gorm.DB, key []byte, leaf *x509.Certificate, in RunnerCheckoutInput) (*RunnerCheckoutResult, error) {
	if err := leaseSigningKey(key); err != nil {
		return nil, err
	}
	if !runnerUUID(in.OperationID) || !runnerUUID(in.LeaseID) || !runnerUUID(in.SourceSnapshotID) || in.Attempt < 1 || in.Generation < 1 || !checkoutSHA256.MatchString(in.SourceSHA256) || in.SourceSizeBytes < 1024 || in.SourceSizeBytes > 64<<20 {
		return nil, runnerError("VALIDATION_FAILED", "请提供有效的操作、预留、源码校验值和大小")
	}
	scope, err := checkoutLockActor(tx, leaf, in.LeaseID)
	if err != nil {
		return nil, err
	}
	runner, err := AuthenticateRunner(tx, leaf, false)
	if err != nil {
		return nil, err
	}
	if runner.ID != scope.RunnerID || runner.ProjectID != scope.ProjectID || runner.PoolID != scope.PoolID {
		return nil, runnerError("INVALID_CREDENTIAL", "Runner身份范围已变化")
	}
	if err = leaseProjectLock(tx, runner.ProjectID); err != nil {
		return nil, err
	}
	if _, err = AuthenticateRunner(tx, leaf, false); err != nil {
		return nil, err
	}
	requestHash := checkoutCommandHash(key, in)
	var command domain.RunnerCheckoutCommand
	err = tx.First(&command, "runner_id = ? AND operation_id = ?", runner.ID, in.OperationID).Error
	if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, err
	}
	if err == nil {
		if subtle.ConstantTimeCompare([]byte(command.RequestHash), []byte(requestHash)) != 1 {
			return nil, runnerError("OPERATION_CONFLICT", "操作ID已绑定其他源码结果")
		}
		return replayRunnerCheckout(tx, key, leaf, runner, scope, in, &command)
	}
	// Existing sourceLease acquires the same project lock and then run/job/lease,
	// validating the current certificate, ticket, deadline and complete snapshot.
	lease, err := sourceLease(tx, key, leaf, in.RunnerLeaseProof)
	if err != nil {
		return nil, err
	}
	snapshot, err := checkoutSnapshot(tx, in.SourceSnapshotID, lease)
	if err != nil {
		return nil, err
	}
	if snapshot.SHA256 != in.SourceSHA256 || snapshot.SizeBytes != in.SourceSizeBytes {
		return nil, runnerError("INVALID_CREDENTIAL", "源码校验值与固定快照不一致")
	}
	var run domain.PipelineRun
	var job domain.PipelineJob
	if err = tx.First(&run, "id = ? AND project_id = ?", lease.RunID, lease.ProjectID).Error; err != nil {
		return nil, err
	}
	if !scope.matches(runner, lease, &run) {
		return nil, runnerError("INVALID_STATE", "运行触发主体已变化")
	}
	if err = tx.First(&job, "id = ? AND run_id = ?", lease.JobID, run.ID).Error; err != nil {
		return nil, err
	}
	now, err := pipelineDBNow(tx)
	if err != nil {
		return nil, err
	}
	if !lease.ExpiresAt.After(now) || !lease.DeadlineAt.After(now) {
		return nil, runnerError("LEASE_EXPIRED", "预留已过期")
	}
	if _, err = AuthenticateRunner(tx, leaf, false); err != nil {
		return nil, err
	}
	allowed, err := leaseActorAllowed(tx, &run)
	if err != nil {
		return nil, err
	}
	if !allowed {
		return nil, runnerError("INVALID_CREDENTIAL", "原触发主体权限已失效")
	}
	// Refresh database time immediately before committing the decision, after
	// all potentially waiting authorization and object locks have been taken.
	now, err = pipelineDBNow(tx)
	if err != nil {
		return nil, err
	}
	if !lease.ExpiresAt.After(now) || !lease.DeadlineAt.After(now) {
		return nil, runnerError("LEASE_EXPIRED", "预留已过期")
	}
	if now.Before(leaf.NotBefore) || !leaf.NotAfter.After(now) {
		return nil, runnerError("INVALID_CREDENTIAL", "Runner证书已过期")
	}
	output := &domain.RunnerCheckoutOutput{ID: uuid.NewString(), ProjectID: lease.ProjectID, RunID: lease.RunID, JobID: lease.JobID, LeaseID: lease.ID, RunnerID: lease.RunnerID, SourceSnapshotID: snapshot.ID, RepositoryID: lease.RepositoryID, CommitSHA: lease.CommitSHA, PipelineVersionID: lease.PipelineVersionID, DefinitionHash: lease.DefinitionHash, RunInputHash: lease.RunInputHash, InputHash: lease.InputHash, Attempt: lease.Attempt, Generation: lease.Generation, SourceSHA256: snapshot.SHA256, SourceSizeBytes: snapshot.SizeBytes, CreatedAt: now}
	if !checkoutOutputMatches(output, lease, snapshot, &run, &job) {
		return nil, runnerError("INVALID_STATE", "完成结果与固定运行输入不一致")
	}
	if err = tx.Create(output).Error; err != nil {
		return nil, err
	}
	command = domain.RunnerCheckoutCommand{ID: uuid.NewString(), RunnerID: runner.ID, OperationID: in.OperationID, RequestHash: requestHash, OutputID: output.ID, CreatedAt: now}
	if err = tx.Create(&command).Error; err != nil {
		return nil, err
	}
	changed := tx.Model(&domain.PipelineJob{}).Where("id = ? AND run_id = ? AND status = 'queued' AND attempt = ? AND generation = ? AND input_hash = ?", job.ID, run.ID, lease.Attempt, lease.Generation, lease.InputHash).Updates(map[string]any{"status": "succeeded", "updated_at": now})
	if changed.Error != nil {
		return nil, changed.Error
	}
	if changed.RowsAffected != 1 {
		return nil, runnerError("OPERATION_CONFLICT", "步骤状态已变化")
	}
	if err = endRunnerLease(tx, lease, "released", "checkout_completed", runner.ID, in.OperationID, now); err != nil {
		return nil, err
	}
	if err = leaseRunReason(tx, run.ID, "", now); err != nil {
		return nil, err
	}
	if err = leaseAudit(tx, runner.ID, run.ProjectID, "runner.checkout.completed", output.ID, in.OperationID, now); err != nil {
		return nil, err
	}
	// Foreign-key checks and other writes can themselves wait on row locks.
	// Re-read wall clock after all of them; returning an error rolls the entire
	// caller transaction back instead of recording a completion after expiry.
	if _, err = AuthenticateRunner(tx, leaf, false); err != nil {
		return nil, err
	}
	allowed, err = leaseActorAllowed(tx, &run)
	if err != nil {
		return nil, err
	}
	if !allowed {
		return nil, runnerError("INVALID_CREDENTIAL", "原触发主体权限已失效")
	}
	finalNow, err := pipelineDBNow(tx)
	if err != nil {
		return nil, err
	}
	if !lease.ExpiresAt.After(finalNow) || !lease.DeadlineAt.After(finalNow) {
		return nil, runnerError("LEASE_EXPIRED", "预留已过期")
	}
	if finalNow.Before(leaf.NotBefore) || !leaf.NotAfter.After(finalNow) {
		return nil, runnerError("INVALID_CREDENTIAL", "Runner证书已过期")
	}
	current, err := leaseRunnerCurrent(tx, lease, finalNow)
	if err != nil {
		return nil, err
	}
	if !current {
		return nil, runnerError("INVALID_CREDENTIAL", "Runner身份或证书已失效")
	}
	return &RunnerCheckoutResult{Output: output, Lease: lease, ExecutionPermitted: false, Replayed: false}, nil
}

// A successful response can be replayed as historical evidence after release or
// a later Run cancellation. Current identity, original ticket and authorization
// are still checked; replay never changes the job or Run.
func replayRunnerCheckout(tx *gorm.DB, key []byte, leaf *x509.Certificate, runner *domain.RunnerIdentity, scope *checkoutScope, in RunnerCheckoutInput, command *domain.RunnerCheckoutCommand) (*RunnerCheckoutResult, error) {
	var output domain.RunnerCheckoutOutput
	if err := tx.First(&output, "id = ? AND runner_id = ? AND project_id = ?", command.OutputID, runner.ID, runner.ProjectID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, runnerError("NOT_FOUND", "完成记录不存在")
		}
		return nil, err
	}
	if output.LeaseID != in.LeaseID || output.SourceSnapshotID != in.SourceSnapshotID || output.SourceSHA256 != in.SourceSHA256 || output.SourceSizeBytes != in.SourceSizeBytes {
		return nil, runnerError("OPERATION_CONFLICT", "操作ID已绑定其他源码结果")
	}
	run, job, lease, err := lockLeaseObjects(tx, output.LeaseID)
	if err != nil {
		return nil, err
	}
	if !scope.matches(runner, lease, run) {
		return nil, runnerError("INVALID_STATE", "运行触发主体已变化")
	}
	if _, err = AuthenticateRunner(tx, leaf, false); err != nil {
		return nil, err
	}
	now, err := pipelineDBNow(tx)
	if err != nil {
		return nil, err
	}
	current, err := leaseRunnerCurrent(tx, lease, now)
	if err != nil {
		return nil, err
	}
	if !current || lease.RunnerID != runner.ID || lease.ProjectID != runner.ProjectID || lease.PoolID != runner.PoolID {
		return nil, runnerError("INVALID_CREDENTIAL", "Runner身份或证书已失效")
	}
	if err = validateLeaseProof(key, lease, in.RunnerLeaseProof); err != nil {
		return nil, err
	}
	allowed, err := leaseActorAllowed(tx, run)
	if err != nil {
		return nil, err
	}
	if !allowed {
		return nil, runnerError("INVALID_CREDENTIAL", "原触发主体权限已失效")
	}
	if lease.Status != "released" || lease.EndReason != "checkout_completed" || lease.EndedAt == nil || job.Status != "succeeded" || (run.Status != domain.RunPending && run.Status != domain.RunCanceled) {
		return nil, runnerError("INVALID_STATE", "完成记录状态不一致")
	}
	snapshot, err := checkoutSnapshot(tx, output.SourceSnapshotID, lease)
	if err != nil {
		return nil, err
	}
	if !checkoutOutputMatches(&output, lease, snapshot, run, job) {
		return nil, runnerError("INVALID_STATE", "完成记录与固定运行输入不一致")
	}
	if err = checkoutStepMatches(tx, run, job, lease); err != nil {
		return nil, err
	}
	return &RunnerCheckoutResult{Output: &output, Lease: lease, ExecutionPermitted: false, Replayed: true}, nil
}

// verifiedCheckoutOutput accepts only an internally consistent, committed
// checkout fact. It intentionally does not infer success from a job status.
func verifiedCheckoutOutput(tx *gorm.DB, run *domain.PipelineRun, job *domain.PipelineJob) (bool, error) {
	if job.Type != "checkout" || job.Status != "succeeded" {
		return false, nil
	}
	var output domain.RunnerCheckoutOutput
	if err := tx.First(&output, "job_id = ? AND run_id = ? AND project_id = ?", job.ID, run.ID, run.ProjectID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return false, nil
		}
		return false, err
	}
	var lease domain.RunnerLease
	if err := tx.First(&lease, "id = ? AND job_id = ? AND run_id = ? AND project_id = ?", output.LeaseID, job.ID, run.ID, run.ProjectID).Error; err != nil {
		return false, err
	}
	if lease.Status != "released" || lease.EndReason != "checkout_completed" || lease.EndedAt == nil {
		return false, runnerError("INVALID_STATE", "源码完成事实与预留状态不一致")
	}
	snapshot, err := checkoutSnapshot(tx, output.SourceSnapshotID, &lease)
	if err != nil {
		return false, err
	}
	if !checkoutOutputMatches(&output, &lease, snapshot, run, job) {
		return false, runnerError("INVALID_STATE", "源码完成事实与固定输入不一致")
	}
	if err = checkoutStepMatches(tx, run, job, &lease); err != nil {
		return false, err
	}
	return true, nil
}
