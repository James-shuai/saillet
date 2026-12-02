package application

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"saillet/internal/domain"
)

const RunnerLeaseSeconds = 60
const RunnerHeartbeatSeconds = 15

type RunnerClaimInput struct {
	OperationID  string `json:"operation_id"`
	Architecture string `json:"architecture"`
	FreeSlots    int    `json:"free_slots"`
}
type RunnerLeaseProof struct {
	OperationID string `json:"operation_id"`
	LeaseID     string `json:"lease_id"`
	Attempt     int    `json:"attempt"`
	Generation  int64  `json:"generation"`
	InputHash   string `json:"input_hash"`
	TaskTicket  string `json:"task_ticket"`
}
type RunnerLeaseResult struct {
	Lease                    *domain.RunnerLease `json:"lease"`
	TaskTicket               string              `json:"task_ticket,omitempty"`
	HeartbeatIntervalSeconds int                 `json:"heartbeat_interval_seconds"`
	ExecutionPermitted       bool                `json:"execution_permitted"`
	Reason                   string              `json:"reason,omitempty"`
	Replayed                 bool                `json:"replayed"`
}

func leaseSigningKey(key []byte) error {
	if len(key) != 32 {
		return runnerError("PKI_UNAVAILABLE", "任务票据签名配置不可用")
	}
	return nil
}
func runnerTaskTicket(key []byte, lease *domain.RunnerLease) string {
	raw, _ := json.Marshal([]any{"saillet.runner.reservation.ticket.v1", lease.ID, lease.RunnerID, lease.PoolID, lease.ProjectID, lease.RunID, lease.JobID, lease.Attempt, lease.Generation, lease.InputHash, lease.ExpiresAt.UTC().Format(time.RFC3339Nano), lease.Nonce})
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(raw)
	return "sltask_" + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}
func leaseCommandHash(key []byte, kind string, input any) string {
	raw, _ := json.Marshal(input)
	return KeyedHash(key, "saillet.runner.reservation.command.v1\x00"+kind+"\x00"+string(raw))
}
func leaseResult(key []byte, lease *domain.RunnerLease, reason string, replayed bool) *RunnerLeaseResult {
	result := &RunnerLeaseResult{Lease: lease, HeartbeatIntervalSeconds: RunnerHeartbeatSeconds, ExecutionPermitted: false, Reason: reason, Replayed: replayed}
	if lease != nil && lease.Status == "reserved" {
		result.TaskTicket = runnerTaskTicket(key, lease)
	}
	return result
}
func leaseAudit(tx *gorm.DB, actor, project, action, target, operation string, now time.Time) error {
	return tx.Create(&domain.AuditEvent{ID: uuid.NewString(), ActorID: actor, ProjectID: project, Action: action, TargetID: target, Result: "succeeded", RequestID: operation, CreatedAt: now}).Error
}
func leaseProjectLock(tx *gorm.DB, project string) error {
	var row domain.Project
	// NO KEY UPDATE still serializes all project capacity decisions and
	// conflicts with deletion, while permitting foreign-key KEY SHARE checks.
	// FOR UPDATE could deadlock with a concurrent repository/pipeline insert
	// that holds a repository lock before checking the project foreign key.
	if err := tx.Clauses(clause.Locking{Strength: "NO KEY UPDATE"}).First(&row, "id = ?", project).Error; err != nil {
		return err
	}
	return nil
}
func leaseActorAllowed(tx *gorm.DB, run *domain.PipelineRun) (bool, error) {
	var actor domain.User
	if err := tx.First(&actor, "id = ?", run.RequestedBy).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return false, nil
		}
		return false, err
	}
	if actor.Status != "active" || actor.MustChangePassword {
		return false, nil
	}
	enforcer, err := NewEnforcer()
	if err != nil {
		return false, err
	}
	return Allowed(tx, enforcer, actor, run.ProjectID, "build:trigger"), nil
}
func leaseRunReason(tx *gorm.DB, runID, preferred string, now time.Time) error {
	var count int64
	if err := tx.Model(&domain.RunnerLease{}).Where("run_id = ? AND status = 'reserved' AND expires_at > ? AND deadline_at > ?", runID, now, now).Count(&count).Error; err != nil {
		return err
	}
	reason := preferred
	if count > 0 {
		reason = "runner_reserved"
	} else if reason == "" {
		reason = "runner_waiting_reservation"
		var run domain.PipelineRun
		if err := tx.First(&run, "id = ?", runID).Error; err != nil {
			return err
		}
		var jobs []domain.PipelineJob
		if err := tx.Where("run_id = ? AND type = ? AND status = ?", runID, "checkout", "succeeded").Find(&jobs).Error; err != nil {
			return err
		}
		for i := range jobs {
			verified, err := verifiedCheckoutOutput(tx, &run, &jobs[i])
			if err != nil {
				return err
			}
			if verified {
				reason = "runner_waiting_build_executor"
				break
			}
		}
	}
	return tx.Model(&domain.PipelineRun{}).Where("id = ? AND status = ? AND queue_reason <> ?", runID, domain.RunPending, reason).Updates(map[string]any{"queue_reason": reason, "revision": gorm.Expr("revision + 1"), "updated_at": now}).Error
}
func leaseCommand(tx *gorm.DB, runner, operation, kind, hash string) (*domain.RunnerLeaseCommand, error) {
	var command domain.RunnerLeaseCommand
	err := tx.First(&command, "runner_id = ? AND operation_id = ?", runner, operation).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if command.Kind != kind || command.RequestHash != hash {
		return nil, runnerError("OPERATION_CONFLICT", "操作ID已绑定其他请求")
	}
	return &command, nil
}
func storeLeaseCommand(tx *gorm.DB, runner, operation, kind, hash, leaseID, reason string, now time.Time) error {
	return tx.Create(&domain.RunnerLeaseCommand{ID: uuid.NewString(), RunnerID: runner, OperationID: operation, Kind: kind, RequestHash: hash, LeaseID: leaseID, Reason: reason, CreatedAt: now}).Error
}
func leaseRunnerCurrent(tx *gorm.DB, lease *domain.RunnerLease, now time.Time) (bool, error) {
	var identity domain.RunnerIdentity
	if err := tx.First(&identity, "id = ? AND project_id = ? AND pool_id = ?", lease.RunnerID, lease.ProjectID, lease.PoolID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return false, nil
		}
		return false, err
	}
	if identity.Status != "active" || identity.RevokedAt != nil || identity.CertificateExpiresAt == nil || !identity.CertificateExpiresAt.After(now) {
		return false, nil
	}
	var pool domain.RunnerPool
	if err := tx.First(&pool, "id = ? AND project_id = ?", lease.PoolID, lease.ProjectID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return false, nil
		}
		return false, err
	}
	if pool.Status != "active" || pool.RevokedAt != nil || pool.TrustLevel != "trusted" || pool.OS != "linux" {
		return false, nil
	}
	var cert domain.RunnerCertificate
	if err := tx.First(&cert, "runner_id = ? AND serial = ? AND status = 'active'", identity.ID, identity.CertificateSerial).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return false, nil
		}
		return false, err
	}
	return !now.Before(cert.NotBefore) && cert.NotAfter.After(now), nil
}
func lockLeaseObjects(tx *gorm.DB, id string) (*domain.PipelineRun, *domain.PipelineJob, *domain.RunnerLease, error) {
	var found domain.RunnerLease
	if err := tx.First(&found, "id = ?", id).Error; err != nil {
		return nil, nil, nil, err
	}
	var run domain.PipelineRun
	if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&run, "id = ? AND project_id = ?", found.RunID, found.ProjectID).Error; err != nil {
		return nil, nil, nil, err
	}
	var job domain.PipelineJob
	if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&job, "id = ? AND run_id = ? AND project_id = ?", found.JobID, run.ID, run.ProjectID).Error; err != nil {
		return nil, nil, nil, err
	}
	var lease domain.RunnerLease
	if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&lease, "id = ?", id).Error; err != nil {
		return nil, nil, nil, err
	}
	return &run, &job, &lease, nil
}
func endRunnerLease(tx *gorm.DB, lease *domain.RunnerLease, status, reason, actor, operation string, now time.Time) error {
	if lease.Status != "reserved" {
		return nil
	}
	result := tx.Model(&domain.RunnerLease{}).Where("id = ? AND status = 'reserved' AND revision = ?", lease.ID, lease.Revision).Updates(map[string]any{"status": status, "end_reason": reason, "ended_at": now, "updated_at": now, "revision": gorm.Expr("revision + 1")})
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected != 1 {
		return runnerError("OPERATION_CONFLICT", "预留状态已变化")
	}
	lease.Status = status
	lease.EndReason = reason
	lease.EndedAt = &now
	lease.UpdatedAt = now
	lease.Revision++
	return leaseAudit(tx, actor, lease.ProjectID, "runner.lease."+status, lease.ID, operation, now)
}

// Caller holds the project row. Only non-executing reservations are reclaimable.
// Running user processes cannot be recovered by this algorithm.
func reconcileRunnerProject(tx *gorm.DB, project string, now time.Time) error {
	var leases []domain.RunnerLease
	if err := tx.Where("project_id = ? AND status = 'reserved'", project).Order("run_id, job_id, id").Find(&leases).Error; err != nil {
		return err
	}
	for _, candidate := range leases {
		run, job, lease, err := lockLeaseObjects(tx, candidate.ID)
		if err != nil {
			return err
		}
		if lease.Status != "reserved" {
			continue
		}
		now, err = pipelineDBNow(tx)
		if err != nil {
			return err
		}
		status, reason := "", ""
		allowed, err := leaseActorAllowed(tx, run)
		if err != nil {
			return err
		}
		current, err := leaseRunnerCurrent(tx, lease, now)
		if err != nil {
			return err
		}
		switch {
		case run.Status != domain.RunPending || job.Status != "queued":
			status, reason = "revoked", "run_not_pending"
		case job.Generation != lease.Generation || job.Attempt != lease.Attempt || job.InputHash != lease.InputHash:
			status, reason = "revoked", "generation_changed"
		case !allowed:
			status, reason = "revoked", "authorization_changed"
		case !current:
			status, reason = "revoked", "runner_unavailable"
		case !lease.ExpiresAt.After(now) || !lease.DeadlineAt.After(now):
			status, reason = "expired", "reservation_expired"
		}
		if status != "" {
			if err := endRunnerLease(tx, lease, status, reason, "system:scheduler", uuid.NewString(), now); err != nil {
				return err
			}
			preferred := ""
			if !allowed {
				preferred = "authorization_changed"
			}
			if err := leaseRunReason(tx, run.ID, preferred, now); err != nil {
				return err
			}
		}
	}
	var events []domain.PipelineOutbox
	if err := tx.Where("project_id = ? AND status = 'pending'", project).Order("created_at, id").Limit(256).Find(&events).Error; err != nil {
		return err
	}
	for _, event := range events {
		var run domain.PipelineRun
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&run, "id = ? AND project_id = ?", event.RunID, project).Error; err != nil {
			return err
		}
		raw, _ := json.Marshal([]string{"saillet.scheduler.receipt.v1", event.ID, event.RunID, event.ProjectID, event.Kind})
		receipt := domain.RunnerSchedulerReceipt{OutboxID: event.ID, RunID: run.ID, ProjectID: project, EventHash: Hash(string(raw)), CreatedAt: now}
		inserted := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&receipt)
		if inserted.Error != nil {
			return inserted.Error
		}
		if inserted.RowsAffected == 1 {
			if err := leaseAudit(tx, "system:scheduler", project, "pipeline.scheduler.accepted", event.ID, event.ID, now); err != nil {
				return err
			}
		}
		if err := tx.Model(&domain.PipelineOutbox{}).Where("id = ? AND status = 'pending'", event.ID).Updates(map[string]any{"status": "processed", "processed_at": now}).Error; err != nil {
			return err
		}
		if run.Status == domain.RunPending {
			allowed, err := leaseActorAllowed(tx, &run)
			if err != nil {
				return err
			}
			reason := ""
			if !allowed {
				reason = "authorization_changed"
			}
			if err := leaseRunReason(tx, run.ID, reason, now); err != nil {
				return err
			}
		}
	}
	return nil
}

// ReconcileRunnerLeases consumes persisted scheduling intent and retires only
// pre-execution reservations. Enabling its caller does not enable an executor.
func ReconcileRunnerLeases(ctx context.Context, db *gorm.DB) error {
	var projects []string
	if err := db.WithContext(ctx).Raw("SELECT project_id FROM runner_leases WHERE status = 'reserved' UNION SELECT project_id FROM pipeline_outboxes WHERE status = 'pending'").Scan(&projects).Error; err != nil {
		return err
	}
	for _, project := range projects {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
			if err := leaseProjectLock(tx, project); err != nil {
				return err
			}
			now, err := pipelineDBNow(tx)
			if err != nil {
				return err
			}
			return reconcileRunnerProject(tx, project, now)
		}); err != nil {
			return err
		}
	}
	return nil
}

func leaseSnapshot(tx *gorm.DB, run *domain.PipelineRun, job *domain.PipelineJob) (domain.PipelineStepSpec, error) {
	var version domain.PipelineVersion
	if err := tx.First(&version, "id = ? AND project_id = ? AND repository_id = ?", run.PipelineVersionID, run.ProjectID, run.RepositoryID).Error; err != nil {
		return domain.PipelineStepSpec{}, err
	}
	if version.PipelineID != run.PipelineID || version.Version != run.Version || version.InputHash != run.DefinitionHash || pipelineDefinitionHash(version.Definition) != run.DefinitionHash || pipelineRunHash(run.RepositoryID, run.CommitSHA, run.DefinitionHash) != run.InputHash {
		return domain.PipelineStepSpec{}, runnerError("INVALID_STATE", "不可变运行输入校验失败")
	}
	for _, step := range version.Definition.Steps {
		if step.ID != job.StepID {
			continue
		}
		raw, _ := json.Marshal(struct {
			RunInputHash string                  `json:"run_input_hash"`
			Step         domain.PipelineStepSpec `json:"step"`
		}{run.InputHash, step})
		if job.Type != step.Type || !slices.Equal(job.DependsOn, step.DependsOn) || job.InputHash != Hash(string(raw)) || step.TimeoutSeconds < 60 || step.TimeoutSeconds > 1800 {
			return domain.PipelineStepSpec{}, runnerError("INVALID_STATE", "不可变步骤输入校验失败")
		}
		return step, nil
	}
	return domain.PipelineStepSpec{}, runnerError("INVALID_STATE", "步骤不属于运行定义")
}
func leaseDependenciesReady(jobs []domain.PipelineJob, job domain.PipelineJob) bool {
	for _, dependency := range job.DependsOn {
		found := false
		for _, other := range jobs {
			if other.StepID == dependency && other.Status == "succeeded" {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// ClaimRunnerLease retains the original checkout-only protocol and receipt hash.
func ClaimRunnerLease(tx *gorm.DB, key []byte, leaf *x509.Certificate, in RunnerClaimInput) (*RunnerLeaseResult, error) {
	return claimRunnerLease(tx, key, leaf, in, "checkout")
}

// ClaimRunnerBuildInput reserves build input only; it never grants execution.
// Its independent receipt hash keeps old checkout operations stable.
func ClaimRunnerBuildInput(tx *gorm.DB, key []byte, leaf *x509.Certificate, in RunnerClaimInput) (*RunnerLeaseResult, error) {
	return claimRunnerLease(tx, key, leaf, in, "build")
}

func claimRunnerLease(tx *gorm.DB, key []byte, leaf *x509.Certificate, in RunnerClaimInput, wantedType string) (*RunnerLeaseResult, error) {
	if err := leaseSigningKey(key); err != nil {
		return nil, err
	}
	if !runnerUUID(in.OperationID) || in.FreeSlots < 1 || in.FreeSlots > 8 {
		return nil, runnerError("VALIDATION_FAILED", "请提供UUID操作ID与有效空闲槽数量")
	}
	runner, err := AuthenticateRunner(tx, leaf, false)
	if err != nil {
		return nil, err
	}
	var pool domain.RunnerPool
	if err := tx.First(&pool, "id = ? AND project_id = ?", runner.PoolID, runner.ProjectID).Error; err != nil {
		return nil, err
	}
	if in.Architecture != pool.Architecture || in.FreeSlots > pool.MaxConcurrent {
		return nil, runnerError("VALIDATION_FAILED", "Runner架构或空闲槽不符合登记池")
	}
	if err := leaseProjectLock(tx, runner.ProjectID); err != nil {
		return nil, err
	}
	if _, err := AuthenticateRunner(tx, leaf, false); err != nil {
		return nil, err
	}
	now, err := pipelineDBNow(tx)
	if err != nil {
		return nil, err
	}
	if err := reconcileRunnerProject(tx, runner.ProjectID, now); err != nil {
		return nil, err
	}
	hashKind := "claim"
	if wantedType == "build" {
		hashKind = "claim.build-input.v1"
	}
	hash := leaseCommandHash(key, hashKind, in)
	receipt, err := leaseCommand(tx, runner.ID, in.OperationID, "claim", hash)
	if err != nil {
		return nil, err
	}
	if receipt != nil {
		if receipt.LeaseID == "" {
			return leaseResult(key, nil, receipt.Reason, true), nil
		}
		lease, err := getActiveLease(tx, runner, receipt.LeaseID, now)
		if err != nil {
			return nil, err
		}
		if lease.Type != wantedType {
			return nil, runnerError("INVALID_STATE", "预留类型与领取操作不一致")
		}
		return leaseResult(key, lease, "executor_not_implemented", true), nil
	}
	var projectCount, poolCount int64
	if err := tx.Model(&domain.RunnerLease{}).Where("project_id = ? AND status = 'reserved' AND expires_at > ? AND deadline_at > ?", runner.ProjectID, now, now).Count(&projectCount).Error; err != nil {
		return nil, err
	}
	if err := tx.Model(&domain.RunnerLease{}).Where("pool_id = ? AND status = 'reserved' AND expires_at > ? AND deadline_at > ?", pool.ID, now, now).Count(&poolCount).Error; err != nil {
		return nil, err
	}
	if projectCount >= 2 || poolCount >= int64(pool.MaxConcurrent) {
		if err := storeLeaseCommand(tx, runner.ID, in.OperationID, "claim", hash, "", "no_available_capacity", now); err != nil {
			return nil, err
		}
		return leaseResult(key, nil, "no_available_capacity", false), nil
	}
	var runs []domain.PipelineRun
	if err := tx.Where("project_id = ? AND status = ? AND EXISTS (SELECT 1 FROM runner_scheduler_receipts s WHERE s.run_id = pipeline_runs.id)", runner.ProjectID, domain.RunPending).Order("created_at, id").Find(&runs).Error; err != nil {
		return nil, err
	}
	for _, candidate := range runs {
		// Read authorization before locking the run, avoiding a new actor↔run
		// lock inversion against existing browser cancellation transactions.
		allowed, err := leaseActorAllowed(tx, &candidate)
		if err != nil {
			return nil, err
		}
		if !allowed {
			if err := leaseRunReason(tx, candidate.ID, "authorization_changed", now); err != nil {
				return nil, err
			}
			continue
		}
		var run domain.PipelineRun
		lock := clause.Locking{Strength: "UPDATE"}
		if tx.Dialector.Name() == "postgres" {
			lock.Options = "SKIP LOCKED"
		}
		err = tx.Clauses(lock).First(&run, "id = ? AND status = ?", candidate.ID, domain.RunPending).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		var jobs []domain.PipelineJob
		if err := tx.Where("run_id = ? AND project_id = ?", run.ID, run.ProjectID).Order("step_id").Find(&jobs).Error; err != nil {
			return nil, err
		}
		// Validate every stored step before choosing one. Even unsupported build
		// steps are immutable parts of this run and cannot silently drift.
		for i := range jobs {
			if _, err := leaseSnapshot(tx, &run, &jobs[i]); err != nil {
				return nil, err
			}
		}
		for _, candidateJob := range jobs {
			// Separate claims are opt-in by job type. An original checkout-only
			// client must never acquire a build input reservation.
			if candidateJob.Type != wantedType {
				continue
			}
			if candidateJob.Status != "queued" || !leaseDependenciesReady(jobs, candidateJob) {
				continue
			}
			if wantedType == "build" {
				output, _, err := resolveBuildInputSource(tx, &run, jobs, &candidateJob)
				if err != nil {
					return nil, err
				}
				if output == nil {
					continue
				}
			}
			var count int64
			if err := tx.Model(&domain.RunnerLease{}).Where("job_id = ? AND status = 'reserved'", candidateJob.ID).Count(&count).Error; err != nil {
				return nil, err
			}
			if count != 0 {
				continue
			}
			var job domain.PipelineJob
			if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&job, "id = ? AND status = 'queued'", candidateJob.ID).Error; err != nil {
				return nil, err
			}
			step, err := leaseSnapshot(tx, &run, &job)
			if err != nil {
				return nil, err
			}
			// Current identity and actor are checked again at the authorization point.
			allowed, err = leaseActorAllowed(tx, &run)
			if err != nil {
				return nil, err
			}
			if !allowed {
				continue
			}
			now, err = pipelineDBNow(tx)
			if err != nil {
				return nil, err
			}
			current, err := leaseRunnerCurrent(tx, &domain.RunnerLease{RunnerID: runner.ID, ProjectID: runner.ProjectID, PoolID: runner.PoolID}, now)
			if err != nil {
				return nil, err
			}
			if !current {
				return nil, runnerError("INVALID_CREDENTIAL", "Runner身份或证书已失效")
			}
			generation := job.Generation + 1
			result := tx.Model(&domain.PipelineJob{}).Where("id = ? AND status = 'queued' AND generation = ? AND attempt = ?", job.ID, job.Generation, job.Attempt).Updates(map[string]any{"generation": generation, "updated_at": now})
			if result.Error != nil {
				return nil, result.Error
			}
			if result.RowsAffected != 1 {
				return nil, runnerError("OPERATION_CONFLICT", "步骤状态已变化")
			}
			deadline := now.Add(time.Duration(step.TimeoutSeconds) * time.Second)
			expires := now.Add(RunnerLeaseSeconds * time.Second)
			if deadline.Before(expires) {
				expires = deadline
			}
			lease := &domain.RunnerLease{ID: uuid.NewString(), ProjectID: run.ProjectID, PoolID: pool.ID, RunnerID: runner.ID, RunID: run.ID, JobID: job.ID, StepID: job.StepID, Type: job.Type, Status: "reserved", Attempt: job.Attempt, Generation: generation, InputHash: job.InputHash, Revision: 1, RepositoryID: run.RepositoryID, CommitSHA: run.CommitSHA, PipelineVersionID: run.PipelineVersionID, DefinitionHash: run.DefinitionHash, RunInputHash: run.InputHash, Step: step, Nonce: Token(), CreatedAt: now, UpdatedAt: now, ExpiresAt: expires, DeadlineAt: deadline, LastHeartbeatAt: now}
			if err := tx.Create(lease).Error; err != nil {
				return nil, err
			}
			if err := leaseRunReason(tx, run.ID, "", now); err != nil {
				return nil, err
			}
			if err := storeLeaseCommand(tx, runner.ID, in.OperationID, "claim", hash, lease.ID, "", now); err != nil {
				return nil, err
			}
			if err := leaseAudit(tx, runner.ID, run.ProjectID, "runner.lease.reserved", lease.ID, in.OperationID, now); err != nil {
				return nil, err
			}
			// Foreign-key checks and audit writes may wait. Recheck at the end
			// so a reservation cannot commit after its lease or certificate expires.
			latest, err := AuthenticateRunner(tx, leaf, false)
			if err != nil {
				return nil, err
			}
			if latest.ID != runner.ID || latest.PoolID != runner.PoolID || latest.ProjectID != runner.ProjectID {
				return nil, runnerError("INVALID_CREDENTIAL", "Runner身份范围已变化")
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
			current, err = leaseRunnerCurrent(tx, lease, finalNow)
			if err != nil {
				return nil, err
			}
			if !current || finalNow.Before(leaf.NotBefore) || !leaf.NotAfter.After(finalNow) {
				return nil, runnerError("INVALID_CREDENTIAL", "Runner身份或证书已失效")
			}
			if !lease.ExpiresAt.After(finalNow) || !lease.DeadlineAt.After(finalNow) {
				return nil, runnerError("LEASE_EXPIRED", "预留已过期")
			}
			return leaseResult(key, lease, "executor_not_implemented", false), nil
		}
	}
	if err := storeLeaseCommand(tx, runner.ID, in.OperationID, "claim", hash, "", "no_available_job", now); err != nil {
		return nil, err
	}
	return leaseResult(key, nil, "no_available_job", false), nil
}

func getActiveLease(tx *gorm.DB, runner *domain.RunnerIdentity, id string, now time.Time) (*domain.RunnerLease, error) {
	var initial domain.RunnerLease
	if err := tx.First(&initial, "id = ? AND runner_id = ? AND project_id = ? AND pool_id = ?", id, runner.ID, runner.ProjectID, runner.PoolID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, runnerError("NOT_FOUND", "预留不存在或不属于当前Runner")
		}
		return nil, err
	}
	run, job, lease, err := lockLeaseObjects(tx, id)
	if err != nil {
		return nil, err
	}
	now, err = pipelineDBNow(tx)
	if err != nil {
		return nil, err
	}
	current, err := leaseRunnerCurrent(tx, lease, now)
	if err != nil {
		return nil, err
	}
	if !current {
		return nil, runnerError("INVALID_CREDENTIAL", "Runner身份或证书已失效")
	}
	if lease.Status != "reserved" {
		return nil, runnerError("LEASE_INACTIVE", "预留已释放、过期或撤销")
	}
	if !lease.ExpiresAt.After(now) || !lease.DeadlineAt.After(now) {
		return nil, runnerError("LEASE_EXPIRED", "预留已过期")
	}
	if run.Status != domain.RunPending || job.Status != "queued" || job.Generation != lease.Generation || job.Attempt != lease.Attempt || job.InputHash != lease.InputHash {
		return nil, runnerError("LEASE_INACTIVE", "运行或步骤状态已变化")
	}
	allowed, err := leaseActorAllowed(tx, run)
	if err != nil {
		return nil, err
	}
	if !allowed {
		return nil, runnerError("INVALID_CREDENTIAL", "原触发主体权限已失效")
	}
	if lease.RunnerID != runner.ID || lease.ProjectID != runner.ProjectID || lease.PoolID != runner.PoolID || lease.RunID != run.ID || lease.JobID != job.ID || lease.ProjectID != run.ProjectID || lease.StepID != job.StepID || lease.Type != job.Type || lease.RepositoryID != run.RepositoryID || lease.CommitSHA != run.CommitSHA || lease.PipelineVersionID != run.PipelineVersionID || lease.DefinitionHash != run.DefinitionHash || lease.RunInputHash != run.InputHash {
		return nil, runnerError("INVALID_STATE", "预留与不可变运行输入不一致")
	}
	step, err := leaseSnapshot(tx, run, job)
	if err != nil {
		return nil, err
	}
	immutable, _ := json.Marshal(step)
	reserved, _ := json.Marshal(lease.Step)
	if string(immutable) != string(reserved) {
		return nil, runnerError("INVALID_STATE", "预留与不可变步骤输入不一致")
	}
	return lease, nil
}
func validateLeaseProof(key []byte, lease *domain.RunnerLease, proof RunnerLeaseProof) error {
	if proof.Attempt != lease.Attempt || proof.Generation != lease.Generation || proof.InputHash != lease.InputHash {
		return runnerError("INVALID_CREDENTIAL", "任务票据输入或执行代次不匹配")
	}
	expected := runnerTaskTicket(key, lease)
	if len(proof.TaskTicket) != len(expected) || subtle.ConstantTimeCompare([]byte(proof.TaskTicket), []byte(expected)) != 1 {
		return runnerError("INVALID_CREDENTIAL", "任务票据无效或已被续期替代")
	}
	return nil
}
func ValidateRunnerLease(tx *gorm.DB, key []byte, leaf *x509.Certificate, proof RunnerLeaseProof) (*domain.RunnerLease, error) {
	if err := leaseSigningKey(key); err != nil {
		return nil, err
	}
	runner, err := AuthenticateRunner(tx, leaf, false)
	if err != nil {
		return nil, err
	}
	if err := leaseProjectLock(tx, runner.ProjectID); err != nil {
		return nil, err
	}
	if _, err := AuthenticateRunner(tx, leaf, false); err != nil {
		return nil, err
	}
	now, err := pipelineDBNow(tx)
	if err != nil {
		return nil, err
	}
	lease, err := getActiveLease(tx, runner, proof.LeaseID, now)
	if err != nil {
		return nil, err
	}
	if err := validateLeaseProof(key, lease, proof); err != nil {
		return nil, err
	}
	return lease, nil
}
func GetRunnerLease(tx *gorm.DB, leaf *x509.Certificate, id string) (*domain.RunnerLease, error) {
	runner, err := AuthenticateRunner(tx, leaf, false)
	if err != nil {
		return nil, err
	}
	var lease domain.RunnerLease
	if err := tx.First(&lease, "id = ? AND runner_id = ? AND project_id = ? AND pool_id = ?", id, runner.ID, runner.ProjectID, runner.PoolID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, runnerError("NOT_FOUND", "预留不存在或不属于当前Runner")
		}
		return nil, err
	}
	return &lease, nil
}
func mutateRunnerLease(tx *gorm.DB, key []byte, leaf *x509.Certificate, proof RunnerLeaseProof, kind string) (*RunnerLeaseResult, error) {
	if err := leaseSigningKey(key); err != nil {
		return nil, err
	}
	if !runnerUUID(proof.OperationID) || !runnerUUID(proof.LeaseID) {
		return nil, runnerError("VALIDATION_FAILED", "请提供有效的预留及操作ID")
	}
	runner, err := AuthenticateRunner(tx, leaf, false)
	if err != nil {
		return nil, err
	}
	if err := leaseProjectLock(tx, runner.ProjectID); err != nil {
		return nil, err
	}
	if _, err := AuthenticateRunner(tx, leaf, false); err != nil {
		return nil, err
	}
	now, err := pipelineDBNow(tx)
	if err != nil {
		return nil, err
	}
	hash := leaseCommandHash(key, kind, proof)
	receipt, err := leaseCommand(tx, runner.ID, proof.OperationID, kind, hash)
	if err != nil {
		return nil, err
	}
	if receipt != nil {
		if kind == "release" {
			var lease domain.RunnerLease
			if err := tx.First(&lease, "id = ? AND runner_id = ? AND project_id = ? AND status = 'released'", receipt.LeaseID, runner.ID, runner.ProjectID).Error; err != nil {
				return nil, runnerError("LEASE_INACTIVE", "原释放记录已不可用")
			}
			return leaseResult(key, &lease, "not_executed", true), nil
		}
		lease, err := getActiveLease(tx, runner, receipt.LeaseID, now)
		if err != nil {
			return nil, err
		}
		return leaseResult(key, lease, "executor_not_implemented", true), nil
	}
	lease, err := getActiveLease(tx, runner, proof.LeaseID, now)
	if err != nil {
		return nil, err
	}
	if err := validateLeaseProof(key, lease, proof); err != nil {
		return nil, err
	}
	now, err = pipelineDBNow(tx)
	if err != nil {
		return nil, err
	}
	if !lease.ExpiresAt.After(now) || !lease.DeadlineAt.After(now) {
		return nil, runnerError("LEASE_EXPIRED", "预留已过期")
	}
	if kind == "release" {
		if err := endRunnerLease(tx, lease, "released", "not_executed", runner.ID, proof.OperationID, now); err != nil {
			return nil, err
		}
		if err := leaseRunReason(tx, lease.RunID, "", now); err != nil {
			return nil, err
		}
	} else {
		expires := now.Add(RunnerLeaseSeconds * time.Second)
		if expires.After(lease.DeadlineAt) {
			expires = lease.DeadlineAt
		}
		if expires.Before(lease.ExpiresAt) {
			expires = lease.ExpiresAt
		}
		// Rotate a nonce even when DB time is unchanged or the hard deadline caps
		// expiry, so a prior task ticket cannot act as the current heartbeat proof.
		nonce := Token()
		result := tx.Model(&domain.RunnerLease{}).Where("id = ? AND status = 'reserved' AND revision = ?", lease.ID, lease.Revision).Updates(map[string]any{"expires_at": expires, "last_heartbeat_at": now, "updated_at": now, "nonce": nonce, "revision": gorm.Expr("revision + 1")})
		if result.Error != nil {
			return nil, result.Error
		}
		if result.RowsAffected != 1 {
			return nil, runnerError("OPERATION_CONFLICT", "预留已变化")
		}
		lease.ExpiresAt = expires
		lease.LastHeartbeatAt = now
		lease.UpdatedAt = now
		lease.Nonce = nonce
		lease.Revision++
		if err := leaseAudit(tx, runner.ID, lease.ProjectID, "runner.lease.heartbeat", lease.ID, proof.OperationID, now); err != nil {
			return nil, err
		}
	}
	if err := storeLeaseCommand(tx, runner.ID, proof.OperationID, kind, hash, lease.ID, "", now); err != nil {
		return nil, err
	}
	reason := "executor_not_implemented"
	if kind == "release" {
		reason = "not_executed"
	}
	return leaseResult(key, lease, reason, false), nil
}
func HeartbeatRunnerLease(tx *gorm.DB, key []byte, leaf *x509.Certificate, proof RunnerLeaseProof) (*RunnerLeaseResult, error) {
	return mutateRunnerLease(tx, key, leaf, proof, "heartbeat")
}
func ReleaseRunnerLease(tx *gorm.DB, key []byte, leaf *x509.Certificate, proof RunnerLeaseProof) (*RunnerLeaseResult, error) {
	return mutateRunnerLease(tx, key, leaf, proof, "release")
}

// CancelRunRunnerLeases is invoked inside the existing run cancellation
// transaction, after the run/jobs locks. No ticket remains valid on commit.
func CancelRunRunnerLeases(tx *gorm.DB, runID string, now time.Time) error {
	var leases []domain.RunnerLease
	if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("run_id = ? AND status = 'reserved'", runID).Order("id").Find(&leases).Error; err != nil {
		return err
	}
	for i := range leases {
		if err := endRunnerLease(tx, &leases[i], "revoked", "run_canceled", "system:scheduler", uuid.NewString(), now); err != nil {
			return err
		}
	}
	return nil
}
