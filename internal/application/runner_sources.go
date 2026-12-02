package application

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"

	"github.com/google/uuid"
	"gorm.io/gorm"
	"saillet/internal/domain"
	"saillet/internal/sourcesnapshot"
)

type RunnerSourceResult struct {
	Snapshot           *domain.RunnerSourceSnapshot `json:"snapshot"`
	ExecutionPermitted bool                         `json:"execution_permitted"`
	Replayed           bool                         `json:"replayed"`
}

func sourceStorageError(err error) error {
	var storage *sourcesnapshot.Error
	if errors.As(err, &storage) {
		return runnerError(storage.Code, storage.Message)
	}
	return runnerError("SOURCE_UNAVAILABLE", "固定源码快照暂时不可用")
}
func sourceLease(tx *gorm.DB, key []byte, leaf *x509.Certificate, proof RunnerLeaseProof) (*domain.RunnerLease, error) {
	if !runnerUUID(proof.OperationID) || !runnerUUID(proof.LeaseID) {
		return nil, runnerError("VALIDATION_FAILED", "请提供有效的预留与操作ID")
	}
	lease, err := ValidateRunnerLease(tx, key, leaf, proof)
	if err != nil {
		return nil, err
	}
	if lease.Type != "checkout" {
		return nil, runnerError("SOURCE_UNSUPPORTED", "当前仅支持为checkout预留准备固定源码")
	}
	// Read current repository availability without adding a repository row lock
	// after run/lease locks (queueing locks repositories before creating runs).
	var repository domain.GitRepository
	if err = tx.First(&repository, "id = ? AND project_id = ?", lease.RepositoryID, lease.ProjectID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, runnerError("NOT_FOUND", "仓库不存在或不属于当前项目")
		}
		return nil, err
	}
	if repository.Provider != "internal" || repository.Status != "ready" {
		return nil, runnerError("INVALID_STATE", "固定源码仅支持已就绪的内置仓库")
	}
	return lease, nil
}
func sourceCommandHash(key []byte, lease *domain.RunnerLease) string {
	raw, _ := json.Marshal([]any{"saillet.runner.source.prepare.v1", lease.RunnerID, lease.ProjectID, lease.PoolID, lease.ID, lease.RunID, lease.JobID, lease.RepositoryID, lease.CommitSHA, lease.Attempt, lease.Generation, lease.InputHash, lease.RunInputHash, lease.DefinitionHash, lease.PipelineVersionID})
	return KeyedHash(key, string(raw))
}
func sourceCommand(tx *gorm.DB, key []byte, lease *domain.RunnerLease, operation string) (*domain.RunnerSourceCommand, error) {
	var command domain.RunnerSourceCommand
	err := tx.First(&command, "runner_id = ? AND operation_id = ?", lease.RunnerID, operation).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if command.RequestHash != sourceCommandHash(key, lease) || command.LeaseID != lease.ID {
		return nil, runnerError("OPERATION_CONFLICT", "源码操作ID已绑定其他预留或不可变输入")
	}
	return &command, nil
}
func sourceSnapshotMatches(snapshot *domain.RunnerSourceSnapshot, lease *domain.RunnerLease) bool {
	return snapshot.Status == "ready" && snapshot.Format == "saillet-source-tar-v1" && snapshot.LeaseID == lease.ID && snapshot.ProjectID == lease.ProjectID && snapshot.RunID == lease.RunID && snapshot.JobID == lease.JobID && snapshot.RunnerID == lease.RunnerID && snapshot.RepositoryID == lease.RepositoryID && snapshot.CommitSHA == lease.CommitSHA && snapshot.Attempt == lease.Attempt && snapshot.Generation == lease.Generation && snapshot.InputHash == lease.InputHash && snapshot.RunInputHash == lease.RunInputHash && snapshot.DefinitionHash == lease.DefinitionHash && snapshot.PipelineVersionID == lease.PipelineVersionID
}
func lookupRunnerSource(tx *gorm.DB, lease *domain.RunnerLease) (*domain.RunnerSourceSnapshot, error) {
	var snapshot domain.RunnerSourceSnapshot
	if err := tx.First(&snapshot, "lease_id = ?", lease.ID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil
		}
		return nil, err
	}
	if !sourceSnapshotMatches(&snapshot, lease) {
		return nil, runnerError("INVALID_STATE", "源码快照与当前预留输入不一致")
	}
	return &snapshot, nil
}
func sourceMetadataMatches(snapshot *domain.RunnerSourceSnapshot, metadata sourcesnapshot.Metadata) bool {
	return snapshot.Format == metadata.Format && snapshot.SHA256 == metadata.SHA256 && snapshot.SizeBytes == metadata.SizeBytes && snapshot.FileCount == metadata.FileCount
}
func storeRunnerSource(tx *gorm.DB, key []byte, lease *domain.RunnerLease, operation string, metadata sourcesnapshot.Metadata) (*RunnerSourceResult, error) {
	command, err := sourceCommand(tx, key, lease, operation)
	if err != nil {
		return nil, err
	}
	snapshot, err := lookupRunnerSource(tx, lease)
	if err != nil {
		return nil, err
	}
	replayed := snapshot != nil
	now, err := pipelineDBNow(tx)
	if err != nil {
		return nil, err
	}
	if snapshot != nil {
		if !sourceMetadataMatches(snapshot, metadata) {
			return nil, runnerError("SOURCE_CORRUPT", "固定源码快照校验失败")
		}
	} else {
		if command != nil {
			return nil, runnerError("INVALID_STATE", "源码操作记录缺少对应快照")
		}
		if metadata.Format != "saillet-source-tar-v1" || len(metadata.SHA256) != 64 || metadata.SizeBytes < 1 || metadata.SizeBytes > 64<<20 || metadata.FileCount < 0 || metadata.FileCount > 10000 {
			return nil, runnerError("SOURCE_CORRUPT", "固定源码快照元数据无效")
		}
		snapshot = &domain.RunnerSourceSnapshot{ID: uuid.NewString(), ProjectID: lease.ProjectID, RunID: lease.RunID, JobID: lease.JobID, LeaseID: lease.ID, RunnerID: lease.RunnerID, RepositoryID: lease.RepositoryID, CommitSHA: lease.CommitSHA, Attempt: lease.Attempt, Generation: lease.Generation, InputHash: lease.InputHash, RunInputHash: lease.RunInputHash, DefinitionHash: lease.DefinitionHash, PipelineVersionID: lease.PipelineVersionID, Format: metadata.Format, SHA256: metadata.SHA256, SizeBytes: metadata.SizeBytes, FileCount: metadata.FileCount, Status: "ready", CreatedAt: now}
		if err = tx.Create(snapshot).Error; err != nil {
			return nil, err
		}
		if err = leaseAudit(tx, lease.RunnerID, lease.ProjectID, "runner.source.ready", snapshot.ID, operation, now); err != nil {
			return nil, err
		}
	}
	if command != nil {
		if command.SnapshotID != snapshot.ID {
			return nil, runnerError("OPERATION_CONFLICT", "源码操作记录与快照不一致")
		}
	} else if err = tx.Create(&domain.RunnerSourceCommand{ID: uuid.NewString(), RunnerID: lease.RunnerID, OperationID: operation, RequestHash: sourceCommandHash(key, lease), LeaseID: lease.ID, SnapshotID: snapshot.ID, CreatedAt: now}).Error; err != nil {
		return nil, err
	}
	return &RunnerSourceResult{Snapshot: snapshot, ExecutionPermitted: false, Replayed: replayed}, nil
}

// PrepareRunnerSource performs bounded Git/file work between short authorization
// transactions. A lost lease can leave only an inaccessible cache file; it can
// never commit ready metadata, execute code, or complete a checkout step.
func PrepareRunnerSource(ctx context.Context, db *gorm.DB, dataDir string, key []byte, leaf *x509.Certificate, proof RunnerLeaseProof) (*RunnerSourceResult, error) {
	var lease *domain.RunnerLease
	var existing *domain.RunnerSourceSnapshot
	err := db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var err error
		lease, err = sourceLease(tx, key, leaf, proof)
		if err != nil {
			return err
		}
		if _, err = sourceCommand(tx, key, lease, proof.OperationID); err != nil {
			return err
		}
		existing, err = lookupRunnerSource(tx, lease)
		return err
	})
	if err != nil {
		return nil, err
	}
	spec := sourcesnapshot.Spec{DataDir: dataDir, ProjectID: lease.ProjectID, RepositoryID: lease.RepositoryID, CommitSHA: lease.CommitSHA}
	metadata, err := sourcesnapshot.Materialize(ctx, spec)
	if err != nil {
		return nil, sourceStorageError(err)
	}
	if existing != nil && !sourceMetadataMatches(existing, metadata) {
		return nil, runnerError("SOURCE_CORRUPT", "固定源码快照校验失败")
	}
	var result *RunnerSourceResult
	err = db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		current, err := sourceLease(tx, key, leaf, proof)
		if err != nil {
			return err
		}
		// Compare both authorizations explicitly even if persisted immutable input
		// drift were accompanied by a matching ticket or manually changed DB rows.
		if sourceCommandHash(key, current) != sourceCommandHash(key, lease) {
			return runnerError("INVALID_STATE", "源码准备期间预留输入发生变化")
		}
		result, err = storeRunnerSource(tx, key, current, proof.OperationID, metadata)
		return err
	})
	return result, err
}

// AuthorizeRunnerSource must run before and after each bounded read. Authorization
// does not itself open a file, and the caller must not hold this transaction over IO.
func AuthorizeRunnerSource(tx *gorm.DB, key []byte, leaf *x509.Certificate, proof RunnerLeaseProof, snapshotID string) (*domain.RunnerSourceSnapshot, error) {
	if !runnerUUID(snapshotID) {
		return nil, runnerError("VALIDATION_FAILED", "请提供有效的源码快照ID")
	}
	lease, err := sourceLease(tx, key, leaf, proof)
	if err != nil {
		return nil, err
	}
	var snapshot domain.RunnerSourceSnapshot
	if err = tx.First(&snapshot, "id = ? AND lease_id = ? AND runner_id = ? AND project_id = ?", snapshotID, lease.ID, lease.RunnerID, lease.ProjectID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, runnerError("NOT_FOUND", "源码快照不存在或不属于当前预留")
		}
		return nil, err
	}
	if !sourceSnapshotMatches(&snapshot, lease) {
		return nil, runnerError("INVALID_STATE", "源码快照与当前预留输入不一致")
	}
	return &snapshot, nil
}
