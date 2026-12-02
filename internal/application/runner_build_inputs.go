package application

import (
	"crypto/x509"
	"errors"

	"gorm.io/gorm"
	"saillet/internal/domain"
	"saillet/internal/sourcesnapshot"
)

// resolveBuildInputSource derives the source from the current Run's unique,
// successfully confirmed checkout, never from a client-selected snapshot ID.
// All callers already hold the Run lock when deciding or authorizing a lease.
func resolveBuildInputSource(tx *gorm.DB, run *domain.PipelineRun, jobs []domain.PipelineJob, build *domain.PipelineJob) (*domain.RunnerCheckoutOutput, *domain.RunnerSourceSnapshot, error) {
	if run == nil || build == nil || build.Type != "build" || build.RunID != run.ID || build.ProjectID != run.ProjectID || build.Status != "queued" {
		return nil, nil, runnerError("INVALID_STATE", "构建步骤不属于当前排队运行")
	}
	var version domain.PipelineVersion
	if err := tx.First(&version, "id = ? AND project_id = ? AND repository_id = ?", run.PipelineVersionID, run.ProjectID, run.RepositoryID).Error; err != nil {
		return nil, nil, err
	}
	if len(jobs) != len(version.Definition.Steps) {
		return nil, nil, runnerError("INVALID_STATE", "运行步骤与固定定义不一致")
	}
	var checkout *domain.PipelineJob
	seen := make(map[string]bool, len(jobs))
	for i := range jobs {
		job := &jobs[i]
		if job.RunID != run.ID || job.ProjectID != run.ProjectID || seen[job.StepID] {
			return nil, nil, runnerError("INVALID_STATE", "运行步骤与固定定义不一致")
		}
		seen[job.StepID] = true
		if _, err := leaseSnapshot(tx, run, job); err != nil {
			return nil, nil, err
		}
		if job.Type == "checkout" {
			if checkout != nil {
				return nil, nil, runnerError("INVALID_STATE", "运行包含多个源码步骤")
			}
			checkout = job
		}
	}
	for _, step := range version.Definition.Steps {
		if !seen[step.ID] {
			return nil, nil, runnerError("INVALID_STATE", "运行步骤与固定定义不一致")
		}
	}
	if checkout == nil {
		return nil, nil, runnerError("INVALID_STATE", "运行缺少固定源码步骤")
	}
	if !leaseDependenciesReady(jobs, *build) || checkout.Status != "succeeded" {
		return nil, nil, nil
	}
	valid, err := verifiedCheckoutOutput(tx, run, checkout)
	if err != nil {
		return nil, nil, err
	}
	if !valid {
		return nil, nil, nil
	}
	var output domain.RunnerCheckoutOutput
	if err = tx.First(&output, "job_id = ? AND run_id = ? AND project_id = ?", checkout.ID, run.ID, run.ProjectID).Error; err != nil {
		return nil, nil, err
	}
	var snapshot domain.RunnerSourceSnapshot
	if err = tx.First(&snapshot, "id = ? AND project_id = ? AND run_id = ?", output.SourceSnapshotID, run.ProjectID, run.ID).Error; err != nil {
		return nil, nil, err
	}
	if snapshot.RepositoryID != run.RepositoryID || snapshot.CommitSHA != run.CommitSHA || snapshot.PipelineVersionID != run.PipelineVersionID || snapshot.DefinitionHash != run.DefinitionHash || snapshot.RunInputHash != run.InputHash || snapshot.Status != "ready" || snapshot.Format != sourcesnapshot.Format || !checkoutSHA256.MatchString(snapshot.SHA256) || snapshot.SizeBytes < 1024 || snapshot.SizeBytes > sourcesnapshot.MaxArchiveBytes || snapshot.FileCount < 0 || snapshot.FileCount > sourcesnapshot.MaxFiles || output.SourceSHA256 != snapshot.SHA256 || output.SourceSizeBytes != snapshot.SizeBytes {
		return nil, nil, runnerError("INVALID_STATE", "固定源码输出与构建输入不一致")
	}
	var repository domain.GitRepository
	if err = tx.First(&repository, "id = ? AND project_id = ?", run.RepositoryID, run.ProjectID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil, runnerError("NOT_FOUND", "源码仓库不存在或不属于当前项目")
		}
		return nil, nil, err
	}
	if repository.Provider != "internal" || repository.Status != "ready" {
		return nil, nil, runnerError("INVALID_STATE", "固定源码仅支持已就绪的内置仓库")
	}
	return &output, &snapshot, nil
}

// AuthorizeRunnerBuildInput validates the current consumer's identity, lease,
// ticket and dependency-derived immutable input. Run in a short transaction
// before and after I/O; this function neither accesses files nor executes code.
func AuthorizeRunnerBuildInput(tx *gorm.DB, key []byte, leaf *x509.Certificate, proof RunnerLeaseProof) (*domain.RunnerBuildInput, error) {
	if !runnerUUID(proof.OperationID) || !runnerUUID(proof.LeaseID) {
		return nil, runnerError("VALIDATION_FAILED", "请提供有效的预留与操作ID")
	}
	lease, err := ValidateRunnerLease(tx, key, leaf, proof)
	if err != nil {
		return nil, err
	}
	if lease.Type != "build" {
		return nil, runnerError("SOURCE_UNSUPPORTED", "当前预留不是构建输入预留")
	}
	var run domain.PipelineRun
	if err = tx.First(&run, "id = ? AND project_id = ?", lease.RunID, lease.ProjectID).Error; err != nil {
		return nil, err
	}
	var jobs []domain.PipelineJob
	if err = tx.Where("run_id = ? AND project_id = ?", run.ID, run.ProjectID).Order("step_id").Find(&jobs).Error; err != nil {
		return nil, err
	}
	var build *domain.PipelineJob
	for i := range jobs {
		if jobs[i].ID == lease.JobID {
			build = &jobs[i]
			break
		}
	}
	if build == nil {
		return nil, runnerError("INVALID_STATE", "构建步骤不存在")
	}
	output, snapshot, err := resolveBuildInputSource(tx, &run, jobs, build)
	if err != nil {
		return nil, err
	}
	if output == nil || snapshot == nil {
		return nil, runnerError("INVALID_STATE", "构建依赖尚未获得已确认源码")
	}
	// Queries above may wait; refresh identity, current policy and DB wall clock
	// before handing the immutable scope to the caller.
	runner, err := AuthenticateRunner(tx, leaf, false)
	if err != nil {
		return nil, err
	}
	if runner.ID != lease.RunnerID || runner.PoolID != lease.PoolID || runner.ProjectID != lease.ProjectID {
		return nil, runnerError("INVALID_CREDENTIAL", "Runner身份范围已变化")
	}
	allowed, err := leaseActorAllowed(tx, &run)
	if err != nil {
		return nil, err
	}
	if !allowed {
		return nil, runnerError("INVALID_CREDENTIAL", "原触发主体权限已失效")
	}
	now, err := pipelineDBNow(tx)
	if err != nil {
		return nil, err
	}
	current, err := leaseRunnerCurrent(tx, lease, now)
	if err != nil {
		return nil, err
	}
	if !current || now.Before(leaf.NotBefore) || !leaf.NotAfter.After(now) {
		return nil, runnerError("INVALID_CREDENTIAL", "Runner身份或证书已失效")
	}
	if !lease.ExpiresAt.After(now) || !lease.DeadlineAt.After(now) {
		return nil, runnerError("LEASE_EXPIRED", "预留已过期")
	}
	return &domain.RunnerBuildInput{LeaseID: lease.ID, ProjectID: lease.ProjectID, PoolID: lease.PoolID, RunnerID: lease.RunnerID, RunID: lease.RunID, JobID: lease.JobID, StepID: lease.StepID, Attempt: lease.Attempt, Generation: lease.Generation, InputHash: lease.InputHash, RunInputHash: lease.RunInputHash, DefinitionHash: lease.DefinitionHash, PipelineVersionID: lease.PipelineVersionID, RepositoryID: lease.RepositoryID, CommitSHA: lease.CommitSHA, CheckoutOutputID: output.ID, SourceSnapshotID: snapshot.ID, SourceSHA256: snapshot.SHA256, SourceSizeBytes: snapshot.SizeBytes, SourceFileCount: snapshot.FileCount, SourceFormat: snapshot.Format, SourceSnapshot: *snapshot, CheckoutOutput: *output, Step: lease.Step, ExecutionPermitted: false}, nil
}
