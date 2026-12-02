package application

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"path"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"saillet/internal/domain"
	"saillet/internal/sourcesnapshot"
)

type PipelineError struct{ Code, Message string }

func (e *PipelineError) Error() string         { return e.Message }
func pipelineError(code, message string) error { return &PipelineError{Code: code, Message: message} }

var pipelineStepID = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,47}$`)

// Reject duplicate keys before decoding so the immutable definition has one
// interpretation in clients, validation and its canonical input hash.
func pipelineJSONValue(dec *json.Decoder, depth int) error {
	if depth > 16 {
		return errors.New("JSON nesting exceeds limit")
	}
	token, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		keys := map[string]bool{}
		for dec.More() {
			key, err := dec.Token()
			if err != nil {
				return err
			}
			name, ok := key.(string)
			if !ok || keys[name] {
				return errors.New("duplicate JSON key")
			}
			keys[name] = true
			if err := pipelineJSONValue(dec, depth+1); err != nil {
				return err
			}
		}
	case '[':
		for dec.More() {
			if err := pipelineJSONValue(dec, depth+1); err != nil {
				return err
			}
		}
	default:
		return errors.New("invalid JSON value")
	}
	_, err = dec.Token()
	return err
}
func canonicalPipelinePath(value string, allowDot bool) bool {
	if value == "" || len(value) > 512 || !utf8.ValidString(value) || strings.HasPrefix(value, "/") || strings.ContainsAny(value, "\\:") {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return false
		}
	}
	if value == "." {
		return allowDot
	}
	if path.Clean(value) != value || strings.HasSuffix(value, "/") {
		return false
	}
	parts := strings.Split(value, "/")
	if len(parts) > sourcesnapshot.MaxPathDepth {
		return false
	}
	for _, part := range parts {
		if part == "" || part == "." || part == ".." || strings.EqualFold(part, ".git") {
			return false
		}
	}
	return true
}
func ValidatePipelineSpec(raw json.RawMessage) (domain.PipelineSpec, error) {
	invalid := func(message string) (domain.PipelineSpec, error) {
		return domain.PipelineSpec{}, pipelineError("VALIDATION_FAILED", message)
	}
	if len(raw) == 0 || len(raw) > 65536 {
		return invalid("流水线定义须为不超过64KiB的JSON对象")
	}
	check := json.NewDecoder(bytes.NewReader(raw))
	if pipelineJSONValue(check, 0) != nil {
		return invalid("流水线JSON包含重复字段、无效内容或过深嵌套")
	}
	if _, err := check.Token(); err != io.EOF {
		return invalid("流水线定义只能包含一个JSON对象")
	}
	var spec domain.PipelineSpec
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&spec) != nil || decoder.Decode(new(any)) != io.EOF || spec.SchemaVersion != 1 || len(spec.Steps) < 2 || len(spec.Steps) > 32 {
		return invalid("请使用schema_version=1、2至32个checkout/build节点，且不包含未知字段")
	}
	byID := map[string]int{}
	checkout := ""
	builds := 0
	for i := range spec.Steps {
		step := &spec.Steps[i]
		if !pipelineStepID.MatchString(step.ID) {
			return invalid("节点ID须为小写字母开头、最多48位字母数字下划线或连字符")
		}
		if _, exists := byID[step.ID]; exists {
			return invalid("流水线节点ID不能重复")
		}
		byID[step.ID] = i
		if step.DependsOn == nil {
			step.DependsOn = []string{}
		}
		if step.TimeoutSeconds == 0 {
			step.TimeoutSeconds = 1800
		}
		if step.TimeoutSeconds < 60 || step.TimeoutSeconds > 1800 {
			return invalid("节点超时须为60至1800秒")
		}
		switch step.Type {
		case "checkout":
			if checkout != "" || len(step.DependsOn) != 0 || step.Context != "" || step.Dockerfile != "" {
				return invalid("唯一checkout节点不得依赖其他节点或包含构建路径")
			}
			checkout = step.ID
		case "build":
			builds++
			if step.Context == "" {
				step.Context = "."
			}
			if step.Dockerfile == "" {
				step.Dockerfile = "Dockerfile"
			}
			if !canonicalPipelinePath(step.Context, true) || !canonicalPipelinePath(step.Dockerfile, false) || len(strings.Split(path.Join(step.Context, step.Dockerfile), "/")) > sourcesnapshot.MaxPathDepth {
				return invalid("构建目录与Dockerfile须为规范相对路径，禁止路径穿越、.git目录和外部地址，路径最多128层")
			}
		default:
			return invalid("当前仅支持checkout和Dockerfile build定义，尚不支持其他执行步骤")
		}
	}
	if checkout == "" || builds == 0 {
		return invalid("流水线须包含唯一checkout和至少一个build节点")
	}
	for _, step := range spec.Steps {
		seen := map[string]bool{}
		for _, dep := range step.DependsOn {
			if _, exists := byID[dep]; !exists || dep == step.ID || seen[dep] {
				return invalid("节点依赖无效、重复或自引用")
			}
			seen[dep] = true
		}
	}
	state := map[string]int{}
	hasCheckout := map[string]bool{}
	var visit func(string) (bool, error)
	visit = func(id string) (bool, error) {
		if state[id] == 1 {
			return false, pipelineError("VALIDATION_FAILED", "流水线依赖不能成环")
		}
		if state[id] == 2 {
			return hasCheckout[id], nil
		}
		state[id] = 1
		found := id == checkout
		for _, dep := range spec.Steps[byID[id]].DependsOn {
			ancestor, err := visit(dep)
			if err != nil {
				return false, err
			}
			found = found || ancestor
		}
		state[id] = 2
		hasCheckout[id] = found
		return found, nil
	}
	for _, step := range spec.Steps {
		found, err := visit(step.ID)
		if err != nil {
			return domain.PipelineSpec{}, err
		}
		if step.Type == "build" && !found {
			return invalid("每个build节点必须依赖checkout节点")
		}
	}
	return spec, nil
}
func pipelineDBNow(tx *gorm.DB) (time.Time, error) {
	if tx.Dialector.Name() == "sqlite" {
		var raw string
		if err := tx.Raw("SELECT strftime('%Y-%m-%dT%H:%M:%fZ','now')").Scan(&raw).Error; err != nil {
			return time.Time{}, err
		}
		return time.Parse(time.RFC3339Nano, raw)
	}
	var now time.Time
	err := tx.Raw("SELECT clock_timestamp()").Scan(&now).Error
	return now.UTC(), err
}
func pipelineDefinitionHash(spec domain.PipelineSpec) string {
	raw, _ := json.Marshal(spec)
	return Hash(string(raw))
}
func pipelineRunHash(repository, commit, definitionHash string) string {
	raw, _ := json.Marshal([]string{"saillet.pipeline.input.v1", repository, commit, definitionHash})
	return Hash(string(raw))
}
func pipelineRepository(tx *gorm.DB, project, id string) error {
	var repository domain.GitRepository
	if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&repository, "id = ? AND project_id = ?", id, project).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return pipelineError("NOT_FOUND", "仓库不存在或不属于当前项目")
		}
		return err
	}
	if repository.Provider != "internal" || repository.Status != "ready" {
		return pipelineError("INVALID_STATE", "当前仅支持已就绪的内置仓库")
	}
	return nil
}
func pipelineActor(tx *gorm.DB, id string) error {
	var actor domain.User
	if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&actor, "id = ?", id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return pipelineError("NOT_FOUND", "触发主体不存在")
		}
		return err
	}
	if actor.Status != "active" || actor.MustChangePassword {
		return pipelineError("INVALID_STATE", "触发主体当前不可用")
	}
	return nil
}

type CreatePipelineInput struct {
	ProjectID, Name, RepositoryID, ActorID string
	Definition                             json.RawMessage
}

// All write functions require the caller's transaction. HTTP authorization,
// request idempotency and audit are committed in that same transaction.
func CreatePipeline(tx *gorm.DB, in CreatePipelineInput) (*domain.PipelineDefinition, *domain.PipelineVersion, error) {
	spec, err := ValidatePipelineSpec(in.Definition)
	if err != nil {
		return nil, nil, err
	}
	name := strings.TrimSpace(in.Name)
	if name == "" || len(name) > 100 || strings.IndexFunc(name, unicode.IsControl) >= 0 {
		return nil, nil, pipelineError("VALIDATION_FAILED", "流水线名称须为1至100字节且不含控制字符")
	}
	if err := pipelineActor(tx, in.ActorID); err != nil {
		return nil, nil, err
	}
	if err := pipelineRepository(tx, in.ProjectID, in.RepositoryID); err != nil {
		return nil, nil, err
	}
	now, err := pipelineDBNow(tx)
	if err != nil {
		return nil, nil, err
	}
	pipeline := &domain.PipelineDefinition{ID: uuid.NewString(), ProjectID: in.ProjectID, Name: name, RepositoryID: in.RepositoryID, Revision: 1, LatestVersion: 1, CreatedAt: now, UpdatedAt: now}
	version := &domain.PipelineVersion{ID: uuid.NewString(), PipelineID: pipeline.ID, ProjectID: in.ProjectID, RepositoryID: in.RepositoryID, Version: 1, SchemaVersion: 1, Definition: spec, InputHash: pipelineDefinitionHash(spec), CreatedBy: in.ActorID, CreatedAt: now}
	if err := tx.Create(pipeline).Error; err != nil {
		return nil, nil, err
	}
	if err := tx.Create(version).Error; err != nil {
		return nil, nil, err
	}
	return pipeline, version, nil
}

type PublishPipelineVersionInput struct {
	ProjectID, PipelineID, ActorID string
	Revision                       int64
	Definition                     json.RawMessage
}

func PublishPipelineVersion(tx *gorm.DB, in PublishPipelineVersionInput) (*domain.PipelineDefinition, *domain.PipelineVersion, error) {
	spec, err := ValidatePipelineSpec(in.Definition)
	if err != nil {
		return nil, nil, err
	}
	if err := pipelineActor(tx, in.ActorID); err != nil {
		return nil, nil, err
	}
	var pipeline domain.PipelineDefinition
	if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&pipeline, "id = ? AND project_id = ?", in.PipelineID, in.ProjectID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil, pipelineError("NOT_FOUND", "流水线不存在")
		}
		return nil, nil, err
	}
	if in.Revision < 1 || pipeline.Revision != in.Revision {
		return nil, nil, pipelineError("REVISION_CONFLICT", "流水线已更新，请刷新后重试")
	}
	if err := pipelineRepository(tx, in.ProjectID, pipeline.RepositoryID); err != nil {
		return nil, nil, err
	}
	now, err := pipelineDBNow(tx)
	if err != nil {
		return nil, nil, err
	}
	version := &domain.PipelineVersion{ID: uuid.NewString(), PipelineID: pipeline.ID, ProjectID: pipeline.ProjectID, RepositoryID: pipeline.RepositoryID, Version: pipeline.LatestVersion + 1, SchemaVersion: 1, Definition: spec, InputHash: pipelineDefinitionHash(spec), CreatedBy: in.ActorID, CreatedAt: now}
	update := tx.Model(&domain.PipelineDefinition{}).Where("id = ? AND revision = ?", pipeline.ID, in.Revision).Updates(map[string]any{"revision": pipeline.Revision + 1, "latest_version": version.Version, "updated_at": now})
	if update.Error != nil {
		return nil, nil, update.Error
	}
	if update.RowsAffected != 1 {
		return nil, nil, pipelineError("REVISION_CONFLICT", "流水线已更新，请刷新后重试")
	}
	if err := tx.Create(version).Error; err != nil {
		return nil, nil, err
	}
	pipeline.Revision++
	pipeline.LatestVersion = version.Version
	pipeline.UpdatedAt = now
	return &pipeline, version, nil
}

type QueuePipelineRunInput struct{ ProjectID, PipelineID, PipelineVersionID, RepositoryID, SourceRef, CommitSHA, ActorID, RequestID string }

func QueuePipelineRun(tx *gorm.DB, in QueuePipelineRunInput) (*domain.PipelineRun, []domain.PipelineJob, error) {
	if !gitObjectID.MatchString(in.CommitSHA) || validateGitBrowseRef(in.SourceRef) != nil || in.RequestID == "" {
		return nil, nil, pipelineError("VALIDATION_FAILED", "请提供有效来源引用、完整commit SHA及请求ID")
	}
	if err := pipelineActor(tx, in.ActorID); err != nil {
		return nil, nil, err
	}
	var pipeline domain.PipelineDefinition
	if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&pipeline, "id = ? AND project_id = ?", in.PipelineID, in.ProjectID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil, pipelineError("NOT_FOUND", "流水线不存在")
		}
		return nil, nil, err
	}
	var version domain.PipelineVersion
	if err := tx.First(&version, "id = ? AND pipeline_id = ? AND project_id = ?", in.PipelineVersionID, pipeline.ID, in.ProjectID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil, pipelineError("NOT_FOUND", "定义版本不存在")
		}
		return nil, nil, err
	}
	if pipeline.RepositoryID != in.RepositoryID || version.RepositoryID != in.RepositoryID {
		return nil, nil, pipelineError("NOT_FOUND", "版本来源仓库不匹配")
	}
	if err := pipelineRepository(tx, in.ProjectID, in.RepositoryID); err != nil {
		return nil, nil, err
	}
	if version.InputHash != pipelineDefinitionHash(version.Definition) {
		return nil, nil, pipelineError("INVALID_STATE", "定义快照校验失败")
	}
	if raw, err := json.Marshal(version.Definition); err != nil {
		return nil, nil, err
	} else if _, err = ValidatePipelineSpec(raw); err != nil {
		return nil, nil, err
	}
	now, err := pipelineDBNow(tx)
	if err != nil {
		return nil, nil, err
	}
	run := &domain.PipelineRun{ID: uuid.NewString(), ProjectID: in.ProjectID, PipelineID: pipeline.ID, PipelineVersionID: version.ID, Version: version.Version, RepositoryID: in.RepositoryID, SourceRef: in.SourceRef, CommitSHA: strings.ToLower(in.CommitSHA), DefinitionHash: version.InputHash, Status: domain.RunPending, RequestedBy: in.ActorID, Revision: 1, QueueReason: "runner_not_configured", CreatedAt: now, UpdatedAt: now}
	run.InputHash = pipelineRunHash(run.RepositoryID, run.CommitSHA, run.DefinitionHash)
	steps, err := persistPipelineRun(tx, run, version.Definition, "manual", in.RequestID, now)
	return run, steps, err
}
func persistPipelineRun(tx *gorm.DB, run *domain.PipelineRun, spec domain.PipelineSpec, kind, requestID string, now time.Time) ([]domain.PipelineJob, error) {
	if err := tx.Create(run).Error; err != nil {
		return nil, err
	}
	steps := make([]domain.PipelineJob, 0, len(spec.Steps))
	for _, step := range spec.Steps {
		raw, _ := json.Marshal(struct {
			RunInputHash string                  `json:"run_input_hash"`
			Step         domain.PipelineStepSpec `json:"step"`
		}{run.InputHash, step})
		steps = append(steps, domain.PipelineJob{ID: uuid.NewString(), ProjectID: run.ProjectID, RunID: run.ID, StepID: step.ID, Type: step.Type, DependsOn: append([]string{}, step.DependsOn...), Status: "queued", Attempt: 1, Generation: 0, InputHash: Hash(string(raw)), CreatedAt: now, UpdatedAt: now})
	}
	if err := tx.Create(&steps).Error; err != nil {
		return nil, err
	}
	if err := persistPipelineIntent(tx, run, kind, requestID, "pipeline.run.queued", now); err != nil {
		return nil, err
	}
	return steps, nil
}
func persistPipelineIntent(tx *gorm.DB, run *domain.PipelineRun, kind, requestID, event string, now time.Time) error {
	if requestID == "" {
		return pipelineError("VALIDATION_FAILED", "请求ID不可为空")
	}
	if err := tx.Create(&domain.PipelineInbox{ID: uuid.NewString(), ProjectID: run.ProjectID, RunID: run.ID, Kind: kind, ActorID: run.RequestedBy, RequestID: requestID, CreatedAt: now}).Error; err != nil {
		return err
	}
	return tx.Create(&domain.PipelineOutbox{ID: uuid.NewString(), ProjectID: run.ProjectID, RunID: run.ID, Kind: event, Status: "pending", CreatedAt: now}).Error
}

type CancelPipelineRunInput struct {
	ProjectID, RunID, ActorID, RequestID string
	Revision                             int64
}

func CancelPipelineRun(tx *gorm.DB, in CancelPipelineRunInput) (*domain.PipelineRun, error) {
	if err := pipelineActor(tx, in.ActorID); err != nil {
		return nil, err
	}
	var run domain.PipelineRun
	if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&run, "id = ? AND project_id = ?", in.RunID, in.ProjectID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, pipelineError("NOT_FOUND", "运行不存在")
		}
		return nil, err
	}
	if in.Revision < 1 || run.Revision != in.Revision {
		return nil, pipelineError("REVISION_CONFLICT", "运行已更新，请刷新后重试")
	}
	if run.Status != domain.RunPending {
		return nil, pipelineError("INVALID_STATE", "当前仅可取消尚未执行的pending运行")
	}
	var jobs []domain.PipelineJob
	if err := tx.Where("run_id = ? AND project_id = ?", run.ID, run.ProjectID).Find(&jobs).Error; err != nil {
		return nil, err
	}
	for i := range jobs {
		if jobs[i].Status == "queued" {
			continue
		}
		verified, err := verifiedCheckoutOutput(tx, &run, &jobs[i])
		if err != nil {
			return nil, err
		}
		if !verified {
			return nil, pipelineError("INVALID_STATE", "步骤已有未确认执行状态，不能将取消意图当作停止证据")
		}
	}
	now, err := pipelineDBNow(tx)
	if err != nil {
		return nil, err
	}
	updated := tx.Model(&domain.PipelineRun{}).Where("id = ? AND revision = ? AND status = ?", run.ID, in.Revision, domain.RunPending).Updates(map[string]any{"status": domain.RunCanceled, "revision": in.Revision + 1, "queue_reason": "", "canceled_at": now, "updated_at": now})
	if updated.Error != nil {
		return nil, updated.Error
	}
	if updated.RowsAffected != 1 {
		return nil, pipelineError("REVISION_CONFLICT", "运行已更新，请刷新后重试")
	}
	if err := tx.Model(&domain.PipelineJob{}).Where("run_id = ? AND status = ?", run.ID, "queued").Updates(map[string]any{"status": "canceled", "updated_at": now}).Error; err != nil {
		return nil, err
	}
	if err := CancelRunRunnerLeases(tx, run.ID, now); err != nil {
		return nil, err
	}
	run.Status = domain.RunCanceled
	run.Revision++
	run.QueueReason = ""
	run.CanceledAt = &now
	run.UpdatedAt = now
	intentRun := run
	intentRun.RequestedBy = in.ActorID
	if err := persistPipelineIntent(tx, &intentRun, "cancel", in.RequestID, "pipeline.run.canceled", now); err != nil {
		return nil, err
	}
	return &run, nil
}

type RetryPipelineRunInput struct{ ProjectID, RunID, ActorID, RequestID string }

func RetryPipelineRun(tx *gorm.DB, in RetryPipelineRunInput) (*domain.PipelineRun, []domain.PipelineJob, error) {
	if err := pipelineActor(tx, in.ActorID); err != nil {
		return nil, nil, err
	}
	var original domain.PipelineRun
	if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&original, "id = ? AND project_id = ?", in.RunID, in.ProjectID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil, pipelineError("NOT_FOUND", "原运行不存在")
		}
		return nil, nil, err
	}
	if original.Status != domain.RunFailed && original.Status != domain.RunCanceled {
		return nil, nil, pipelineError("INVALID_STATE", "仅可重试failed或canceled运行")
	}
	if err := pipelineRepository(tx, in.ProjectID, original.RepositoryID); err != nil {
		return nil, nil, err
	}
	var version domain.PipelineVersion
	if err := tx.First(&version, "id = ? AND pipeline_id = ? AND project_id = ? AND repository_id = ?", original.PipelineVersionID, original.PipelineID, in.ProjectID, original.RepositoryID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil, pipelineError("NOT_FOUND", "原定义版本不可用")
		}
		return nil, nil, err
	}
	if version.InputHash != original.DefinitionHash || version.InputHash != pipelineDefinitionHash(version.Definition) || original.InputHash != pipelineRunHash(original.RepositoryID, original.CommitSHA, original.DefinitionHash) {
		return nil, nil, pipelineError("INVALID_STATE", "原输入快照校验失败")
	}
	now, err := pipelineDBNow(tx)
	if err != nil {
		return nil, nil, err
	}
	run := original
	run.ID = uuid.NewString()
	run.Status = domain.RunPending
	run.RequestedBy = in.ActorID
	run.RetryOf = original.ID
	run.Revision = 1
	run.QueueReason = "runner_not_configured"
	run.CreatedAt = now
	run.UpdatedAt = now
	run.CanceledAt = nil
	steps, err := persistPipelineRun(tx, &run, version.Definition, "retry", in.RequestID, now)
	return &run, steps, err
}

// ResolvePipelineCommit freezes a branch, tag or full object ID without reading
// its tree; queueing must not inherit the UI directory-preview size limit.
func ResolvePipelineCommit(ctx context.Context, dataDir, repositoryID, ref string) (string, error) {
	commit, empty, err := resolveGitCommit(ctx, dataDir, repositoryID, ref)
	if err != nil {
		return "", err
	}
	if empty {
		return "", pipelineError("EMPTY_REPOSITORY", "空仓库没有可运行的提交")
	}
	return commit, nil
}
