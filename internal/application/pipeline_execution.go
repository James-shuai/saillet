package application

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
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

const MaxArtifactTarBytes int64 = 32 << 20
const maxArtifactUncompressedBytes int64 = 64 << 20
const maxArtifactEntries = 4096

var (
	exprWrapperPattern = regexp.MustCompile(`\$\{\{[^}]*\}\}`)
	outputRefPattern   = regexp.MustCompile(`^\$\{\{\s*steps\.([a-z][a-z0-9_-]{0,47})\.outputs\.([A-Za-z0-9_.-]{1,64})\s*\}\}$`)
	logSecretBearer    = regexp.MustCompile(`(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{6,}`)
	logSecretToken     = regexp.MustCompile(`\b(?:slt|sltask)_[A-Za-z0-9_-]{8,}\b`)
	logSecretPEMBlock  = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)`)
)

type outputRef struct {
	stepID string
	key    string
}

func dockerfileHasFROM(content string) bool {
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(strings.ToUpper(line), "FROM ") {
			return true
		}
	}
	return false
}

func collectOutputRefsFromValue(v any, out *[]outputRef) error {
	switch val := v.(type) {
	case string:
		if strings.Contains(val, "${{") {
			rest := exprWrapperPattern.ReplaceAllStringFunc(val, func(match string) string {
				m := outputRefPattern.FindStringSubmatch(match)
				if m == nil {
					return "\x00INVALID\x00"
				}
				*out = append(*out, outputRef{stepID: m[1], key: m[2]})
				return ""
			})
			if strings.Contains(rest, "${{") || strings.Contains(rest, "\x00INVALID\x00") {
				return pipelineError("VALIDATION_FAILED", "仅支持 ${{ steps.<id>.outputs.<key> }} 输出引用，禁止脚本表达式")
			}
		}
	case []any:
		for _, item := range val {
			if err := collectOutputRefsFromValue(item, out); err != nil {
				return err
			}
		}
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			if err := collectOutputRefsFromValue(val[k], out); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateShortField(value, field string, maxLen int, allowSpace bool) error {
	if len(value) > maxLen || !utf8.ValidString(value) {
		return pipelineError("VALIDATION_FAILED", fmt.Sprintf("%s 长度或编码无效", field))
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return pipelineError("VALIDATION_FAILED", fmt.Sprintf("%s 不得包含控制字符", field))
		}
		if !allowSpace && unicode.IsSpace(r) {
			return pipelineError("VALIDATION_FAILED", fmt.Sprintf("%s 不得包含空白字符", field))
		}
	}
	return nil
}

// ValidatePipelineSpecV2 validates a schema_version=2 7-step DAG pipeline definition,
// enforcing step schemas, acyclic dependencies, ancestor-only output references, and build template safety.
func ValidatePipelineSpecV2(raw json.RawMessage) (domain.PipelineSpecV2, error) {
	invalid := func(message string) (domain.PipelineSpecV2, error) {
		return domain.PipelineSpecV2{}, pipelineError("VALIDATION_FAILED", message)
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
	var spec domain.PipelineSpecV2
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&spec) != nil || decoder.Decode(new(any)) != io.EOF || spec.SchemaVersion != 2 || len(spec.Steps) < 1 || len(spec.Steps) > 32 {
		return invalid("请使用 schema_version=2、1至32个有效步骤且不包含未知字段")
	}

	byID := make(map[string]int, len(spec.Steps))
	stepRefs := make(map[string][]outputRef, len(spec.Steps))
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
			if len(step.DependsOn) != 0 || step.Context != "" || step.Dockerfile != "" || step.DockerfileContent != "" || step.Template != "" || step.TemplateInput != nil || step.EnvironmentID != "" || step.PlanFrom != "" {
				return invalid("checkout 节点不得依赖其他节点或包含构建、部署或审批配置")
			}
		case "build":
			if step.EnvironmentID != "" || step.PlanFrom != "" {
				return invalid("build 节点不得包含审批或部署环境字段")
			}
			if step.Template != "" {
				if step.Dockerfile != "" || step.DockerfileContent != "" {
					return invalid("build 节点使用 template 时不得同时指定 dockerfile 或 dockerfile_content")
				}
				if step.Context == "" {
					step.Context = "."
				}
				if !canonicalPipelinePath(step.Context, true) {
					return invalid("构建目录须为规范相对路径")
				}
				tplIn := domain.BuildTemplateInput{Template: step.Template}
				if step.TemplateInput != nil {
					if step.TemplateInput.Template != "" && step.TemplateInput.Template != step.Template {
						return invalid("template_input.template 与 step.template 不一致")
					}
					tplIn = *step.TemplateInput
					tplIn.Template = step.Template
				}
				if _, err := RenderBuildTemplate(tplIn); err != nil {
					return domain.PipelineSpecV2{}, err
				}
			} else if strings.TrimSpace(step.DockerfileContent) != "" {
				if step.TemplateInput != nil {
					return invalid("未指定 template 时不得提供 template_input")
				}
				if !utf8.ValidString(step.DockerfileContent) || len(step.DockerfileContent) > 32768 {
					return invalid("内联 dockerfile_content 长度不能超过 32 KiB 且须为有效 UTF-8")
				}
				if !dockerfileHasFROM(step.DockerfileContent) {
					return invalid("内联 dockerfile_content 必须包含有效的 FROM 指令")
				}
				if step.Context == "" {
					step.Context = "."
				}
				if !canonicalPipelinePath(step.Context, true) {
					return invalid("构建目录须为规范相对路径")
				}
				if step.Dockerfile != "" && (!canonicalPipelinePath(step.Dockerfile, false) || len(strings.Split(path.Join(step.Context, step.Dockerfile), "/")) > sourcesnapshot.MaxPathDepth) {
					return invalid("Dockerfile 路径须为规范相对路径")
				}
			} else {
				if step.TemplateInput != nil {
					return invalid("未指定 template 时不得提供 template_input")
				}
				if step.Context == "" {
					step.Context = "."
				}
				if step.Dockerfile == "" {
					step.Dockerfile = "Dockerfile"
				}
				if !canonicalPipelinePath(step.Context, true) || !canonicalPipelinePath(step.Dockerfile, false) || len(strings.Split(path.Join(step.Context, step.Dockerfile), "/")) > sourcesnapshot.MaxPathDepth {
					return invalid("构建目录与Dockerfile须为规范相对路径，禁止路径穿越和.git目录")
				}
			}
		case "approval":
			if step.Template != "" || step.TemplateInput != nil || step.Context != "" || step.Dockerfile != "" || step.DockerfileContent != "" {
				return invalid("approval 节点不得包含构建配置")
			}
			if strings.TrimSpace(step.EnvironmentID) == "" {
				return invalid("approval 节点必须指定 environment_id")
			}
			if err := validateShortField(step.EnvironmentID, "environment_id", 128, false); err != nil {
				return domain.PipelineSpecV2{}, err
			}
			if step.PlanFrom != "" && !pipelineStepID.MatchString(step.PlanFrom) {
				return invalid("approval.plan_from 必须是有效的步骤ID")
			}
		case "push", "scan", "deploy", "verify":
			if step.Template != "" || step.TemplateInput != nil || step.Context != "" || step.Dockerfile != "" || step.PlanFrom != "" {
				return invalid("push/scan/deploy/verify 节点不得包含构建模板或审批来源字段")
			}
			if step.EnvironmentID != "" {
				if err := validateShortField(step.EnvironmentID, "environment_id", 128, false); err != nil {
					return domain.PipelineSpecV2{}, err
				}
			}
			if step.ImageRef != "" {
				if err := validateShortField(step.ImageRef, "image_ref", 512, false); err != nil {
					return domain.PipelineSpecV2{}, err
				}
			}
			if step.Target != "" {
				if err := validateShortField(step.Target, "target", 256, false); err != nil {
					return domain.PipelineSpecV2{}, err
				}
			}
		default:
			return invalid("不支持的步骤类型，仅支持 checkout、build、push、scan、approval、deploy、verify")
		}

		var refs []outputRef
		if err := collectOutputRefsFromValue(step.Inputs, &refs); err != nil {
			return domain.PipelineSpecV2{}, err
		}
		if err := collectOutputRefsFromValue(step.ImageRef, &refs); err != nil {
			return domain.PipelineSpecV2{}, err
		}
		if err := collectOutputRefsFromValue(step.Target, &refs); err != nil {
			return domain.PipelineSpecV2{}, err
		}
		stepRefs[step.ID] = refs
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

	state := make(map[string]int, len(spec.Steps))
	ancestors := make(map[string]map[string]bool, len(spec.Steps))
	var visit func(string) (map[string]bool, error)
	visit = func(id string) (map[string]bool, error) {
		if state[id] == 1 {
			return nil, pipelineError("VALIDATION_FAILED", "流水线依赖不能成环")
		}
		if state[id] == 2 {
			return ancestors[id], nil
		}
		state[id] = 1
		anc := map[string]bool{}
		for _, dep := range spec.Steps[byID[id]].DependsOn {
			anc[dep] = true
			sub, err := visit(dep)
			if err != nil {
				return nil, err
			}
			for k := range sub {
				anc[k] = true
			}
		}
		state[id] = 2
		ancestors[id] = anc
		return anc, nil
	}

	for _, step := range spec.Steps {
		anc, err := visit(step.ID)
		if err != nil {
			return domain.PipelineSpecV2{}, err
		}
		if step.Type == "approval" && step.PlanFrom != "" {
			if _, exists := byID[step.PlanFrom]; !exists || !anc[step.PlanFrom] {
				return invalid("approval.plan_from 必须引用当前节点的严格上游祖先步骤，禁止引用未来或无关步骤")
			}
		}
		for _, ref := range stepRefs[step.ID] {
			if _, exists := byID[ref.stepID]; !exists || !anc[ref.stepID] {
				return invalid(fmt.Sprintf("步骤 %s 的输出引用 ${{ steps.%s.outputs.%s }} 必须指向严格上游祖先步骤", step.ID, ref.stepID, ref.key))
			}
		}
	}
	return spec, nil
}

func pipelineV2DefinitionHash(spec domain.PipelineSpecV2) string {
	raw, _ := json.Marshal(spec)
	return Hash(string(raw))
}

func pipelineV2StepInputsJSON(step domain.PipelineStepSpecV2) string {
	if len(step.Inputs) == 0 {
		return "{}"
	}
	raw, _ := json.Marshal(step.Inputs)
	return string(raw)
}

func pipelineV2StepHash(runInputHash string, step domain.PipelineStepSpecV2) string {
	raw, _ := json.Marshal(struct {
		RunInputHash string                    `json:"run_input_hash"`
		Step         domain.PipelineStepSpecV2 `json:"step"`
	}{runInputHash, step})
	return Hash(string(raw))
}

// CreatePipelineV2 creates a pipeline definition and its initial schema_version=2 version.
func CreatePipelineV2(tx *gorm.DB, in CreatePipelineInput) (*domain.PipelineDefinition, *domain.PipelineV2Version, error) {
	spec, err := ValidatePipelineSpecV2(in.Definition)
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
	pipeline := &domain.PipelineDefinition{
		ID: uuid.NewString(), ProjectID: in.ProjectID, Name: name, RepositoryID: in.RepositoryID,
		Revision: 1, LatestVersion: 1, CreatedAt: now, UpdatedAt: now,
	}
	version := &domain.PipelineV2Version{
		ID: uuid.NewString(), PipelineID: pipeline.ID, ProjectID: in.ProjectID, RepositoryID: in.RepositoryID,
		Version: 1, SchemaVersion: 2, Definition: spec, InputHash: pipelineV2DefinitionHash(spec),
		CreatedBy: in.ActorID, CreatedAt: now,
	}
	if err := tx.Create(pipeline).Error; err != nil {
		return nil, nil, err
	}
	if err := tx.Create(version).Error; err != nil {
		return nil, nil, err
	}
	return pipeline, version, nil
}

// PublishPipelineV2Version appends an immutable schema_version=2 version using optimistic revision CAS.
func PublishPipelineV2Version(tx *gorm.DB, in PublishPipelineVersionInput) (*domain.PipelineDefinition, *domain.PipelineV2Version, error) {
	spec, err := ValidatePipelineSpecV2(in.Definition)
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
	var v1Count int64
	if err := tx.Model(&domain.PipelineVersion{}).Where("pipeline_id = ?", pipeline.ID).Count(&v1Count).Error; err != nil {
		return nil, nil, err
	}
	if v1Count > 0 {
		return nil, nil, pipelineError("INVALID_STATE", "v1 流水线不能混用 v2 版本定义")
	}
	if err := pipelineRepository(tx, in.ProjectID, pipeline.RepositoryID); err != nil {
		return nil, nil, err
	}
	now, err := pipelineDBNow(tx)
	if err != nil {
		return nil, nil, err
	}
	version := &domain.PipelineV2Version{
		ID: uuid.NewString(), PipelineID: pipeline.ID, ProjectID: pipeline.ProjectID, RepositoryID: pipeline.RepositoryID,
		Version: pipeline.LatestVersion + 1, SchemaVersion: 2, Definition: spec,
		InputHash: pipelineV2DefinitionHash(spec), CreatedBy: in.ActorID, CreatedAt: now,
	}
	update := tx.Model(&domain.PipelineDefinition{}).
		Where("id = ? AND revision = ?", pipeline.ID, in.Revision).
		Updates(map[string]any{"revision": pipeline.Revision + 1, "latest_version": version.Version, "updated_at": now})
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

// QueuePipelineV2Run creates a pending v2 pipeline run and its queued step rows pinned to commit and version hashes.
func QueuePipelineV2Run(tx *gorm.DB, in QueuePipelineRunInput) (*domain.PipelineV2Run, []domain.PipelineV2Step, error) {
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
	var version domain.PipelineV2Version
	if err := tx.First(&version, "id = ? AND pipeline_id = ? AND project_id = ?", in.PipelineVersionID, pipeline.ID, in.ProjectID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil, pipelineError("NOT_FOUND", "v2 定义版本不存在")
		}
		return nil, nil, err
	}
	if pipeline.RepositoryID != in.RepositoryID || version.RepositoryID != in.RepositoryID {
		return nil, nil, pipelineError("NOT_FOUND", "版本来源仓库不匹配")
	}
	if err := pipelineRepository(tx, in.ProjectID, in.RepositoryID); err != nil {
		return nil, nil, err
	}
	if version.InputHash != pipelineV2DefinitionHash(version.Definition) {
		return nil, nil, pipelineError("INVALID_STATE", "定义快照校验失败")
	}
	if raw, err := json.Marshal(version.Definition); err != nil {
		return nil, nil, err
	} else if _, err = ValidatePipelineSpecV2(raw); err != nil {
		return nil, nil, err
	}
	now, err := pipelineDBNow(tx)
	if err != nil {
		return nil, nil, err
	}
	run := &domain.PipelineV2Run{
		ID: uuid.NewString(), ProjectID: in.ProjectID, PipelineID: pipeline.ID, PipelineVersionID: version.ID,
		Version: version.Version, RepositoryID: in.RepositoryID, SourceRef: in.SourceRef,
		CommitSHA: strings.ToLower(in.CommitSHA), DefinitionHash: version.InputHash,
		Status: domain.RunPending, RequestedBy: in.ActorID, Revision: 1, QueueReason: "runner_waiting",
		CreatedAt: now, UpdatedAt: now,
	}
	run.InputHash = pipelineRunHash(run.RepositoryID, run.CommitSHA, run.DefinitionHash)
	steps, err := persistPipelineV2Run(tx, run, version.Definition, now)
	return run, steps, err
}

func persistPipelineV2Run(tx *gorm.DB, run *domain.PipelineV2Run, spec domain.PipelineSpecV2, now time.Time) ([]domain.PipelineV2Step, error) {
	if err := tx.Create(run).Error; err != nil {
		return nil, err
	}
	steps := make([]domain.PipelineV2Step, 0, len(spec.Steps))
	for _, step := range spec.Steps {
		steps = append(steps, domain.PipelineV2Step{
			ID: uuid.NewString(), ProjectID: run.ProjectID, RunID: run.ID, StepID: step.ID,
			Type: step.Type, Template: step.Template, DependsOn: append([]string{}, step.DependsOn...),
			InputsJSON: pipelineV2StepInputsJSON(step), OutputsJSON: "{}",
			Status: "queued", Attempt: 1, Generation: 0,
			InputHash: pipelineV2StepHash(run.InputHash, step), CreatedAt: now, UpdatedAt: now,
		})
	}
	if err := tx.Create(&steps).Error; err != nil {
		return nil, err
	}
	return steps, nil
}

// CancelPipelineV2Run cancels a v2 run when no runner execution is currently active,
// invalidating any pending approvals and canceling queued steps.
func CancelPipelineV2Run(tx *gorm.DB, in CancelPipelineRunInput) (*domain.PipelineV2Run, error) {
	if err := pipelineActor(tx, in.ActorID); err != nil {
		return nil, err
	}
	var run domain.PipelineV2Run
	if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&run, "id = ? AND project_id = ?", in.RunID, in.ProjectID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, pipelineError("NOT_FOUND", "运行不存在")
		}
		return nil, err
	}
	if in.Revision < 1 || run.Revision != in.Revision {
		return nil, pipelineError("REVISION_CONFLICT", "运行已更新，请刷新后重试")
	}
	if !domain.CanTransition(run.Status, domain.RunCanceled) {
		return nil, pipelineError("INVALID_STATE", "当前状态不可取消")
	}
	var activeExecs int64
	if err := tx.Model(&domain.RunnerExecution{}).Where("run_id = ? AND project_id = ? AND status = 'running'", run.ID, run.ProjectID).Count(&activeExecs).Error; err != nil {
		return nil, err
	}
	if activeExecs > 0 {
		return nil, pipelineError("INVALID_STATE", "步骤正在执行中，不能将取消意图当作停止证据")
	}
	now, err := pipelineDBNow(tx)
	if err != nil {
		return nil, err
	}
	updated := tx.Model(&domain.PipelineV2Run{}).
		Where("id = ? AND revision = ? AND status = ?", run.ID, in.Revision, run.Status).
		Updates(map[string]any{"status": domain.RunCanceled, "revision": in.Revision + 1, "queue_reason": "", "canceled_at": now, "updated_at": now})
	if updated.Error != nil {
		return nil, updated.Error
	}
	if updated.RowsAffected != 1 {
		return nil, pipelineError("REVISION_CONFLICT", "运行已更新，请刷新后重试")
	}
	if err := tx.Model(&domain.PipelineV2Step{}).Where("run_id = ? AND status IN ('queued','retrying')", run.ID).Updates(map[string]any{"status": "canceled", "updated_at": now}).Error; err != nil {
		return nil, err
	}
	if err := tx.Model(&domain.PipelineApproval{}).Where("run_id = ? AND status = 'pending'", run.ID).Updates(map[string]any{"status": "invalidated", "decided_by": in.ActorID, "decided_at": now, "reason": "run_canceled", "revision": gorm.Expr("revision + 1")}).Error; err != nil {
		return nil, err
	}
	run.Status = domain.RunCanceled
	run.Revision++
	run.QueueReason = ""
	run.CanceledAt = &now
	run.UpdatedAt = now
	return &run, nil
}

// RetryPipelineV2Run creates a fresh v2 run referencing a failed or canceled run's immutable version and commit.
func RetryPipelineV2Run(tx *gorm.DB, in RetryPipelineRunInput) (*domain.PipelineV2Run, []domain.PipelineV2Step, error) {
	if err := pipelineActor(tx, in.ActorID); err != nil {
		return nil, nil, err
	}
	var original domain.PipelineV2Run
	if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&original, "id = ? AND project_id = ?", in.RunID, in.ProjectID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil, pipelineError("NOT_FOUND", "原运行不存在")
		}
		return nil, nil, err
	}
	if original.Status != domain.RunFailed && original.Status != domain.RunCanceled {
		return nil, nil, pipelineError("INVALID_STATE", "仅可重试 failed 或 canceled 运行")
	}
	if err := pipelineRepository(tx, in.ProjectID, original.RepositoryID); err != nil {
		return nil, nil, err
	}
	var version domain.PipelineV2Version
	if err := tx.First(&version, "id = ? AND pipeline_id = ? AND project_id = ? AND repository_id = ?", original.PipelineVersionID, original.PipelineID, in.ProjectID, original.RepositoryID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil, pipelineError("NOT_FOUND", "原定义版本不可用")
		}
		return nil, nil, err
	}
	if version.InputHash != original.DefinitionHash || version.InputHash != pipelineV2DefinitionHash(version.Definition) || original.InputHash != pipelineRunHash(original.RepositoryID, original.CommitSHA, original.DefinitionHash) {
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
	run.QueueReason = "runner_waiting"
	run.CreatedAt = now
	run.UpdatedAt = now
	run.CanceledAt = nil
	steps, err := persistPipelineV2Run(tx, &run, version.Definition, now)
	return &run, steps, err
}

// StartRunnerExecutionInput identifies the queued step a runner is starting to execute.
type StartRunnerExecutionInput struct {
	OperationID string `json:"operation_id"`
	LeaseID     string `json:"lease_id,omitempty"`
	RunID       string `json:"run_id"`
	JobID       string `json:"job_id"`
	StepID      string `json:"step_id,omitempty"`
	Attempt     int    `json:"attempt,omitempty"`
	TTLSeconds  int    `json:"ttl_seconds,omitempty"`
}

// StartRunnerExecutionResult returns the persisted execution fact, updated run/step, and resolved inputs.
type StartRunnerExecutionResult struct {
	Execution      *domain.RunnerExecution `json:"execution"`
	Run            *domain.PipelineV2Run   `json:"run"`
	Step           *domain.PipelineV2Step  `json:"step"`
	ResolvedInputs map[string]any          `json:"resolved_inputs"`
}

func v2RunActorAllowed(tx *gorm.DB, run *domain.PipelineV2Run) (bool, error) {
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

func resolveV2StepInputs(raw string, steps []domain.PipelineV2Step) (map[string]any, error) {
	if strings.TrimSpace(raw) == "" {
		raw = "{}"
	}
	var inputs map[string]any
	if err := json.Unmarshal([]byte(raw), &inputs); err != nil {
		return nil, runnerError("INVALID_STATE", "步骤输入格式损坏")
	}
	if inputs == nil {
		inputs = map[string]any{}
	}
	outputsByStep := make(map[string]map[string]any, len(steps))
	for _, s := range steps {
		var parsed map[string]any
		if strings.TrimSpace(s.OutputsJSON) != "" {
			_ = json.Unmarshal([]byte(s.OutputsJSON), &parsed)
		}
		if parsed == nil {
			parsed = map[string]any{}
		}
		outputsByStep[s.StepID] = parsed
	}
	var resolve func(any) (any, error)
	resolve = func(v any) (any, error) {
		switch val := v.(type) {
		case string:
			if !strings.Contains(val, "${{") {
				return val, nil
			}
			var resolveErr error
			out := exprWrapperPattern.ReplaceAllStringFunc(val, func(match string) string {
				m := outputRefPattern.FindStringSubmatch(match)
				if m == nil {
					resolveErr = runnerError("VALIDATION_FAILED", "非法的输出引用语法")
					return ""
				}
				stepOutputs, ok := outputsByStep[m[1]]
				if !ok {
					resolveErr = runnerError("INVALID_STATE", "引用的上游步骤不存在")
					return ""
				}
				valOut, ok := stepOutputs[m[2]]
				if !ok {
					resolveErr = runnerError("INVALID_STATE", fmt.Sprintf("上游步骤 %s 缺少输出 %s", m[1], m[2]))
					return ""
				}
				return fmt.Sprint(valOut)
			})
			if resolveErr != nil {
				return nil, resolveErr
			}
			return out, nil
		case []any:
			res := make([]any, len(val))
			for i, item := range val {
				r, err := resolve(item)
				if err != nil {
					return nil, err
				}
				res[i] = r
			}
			return res, nil
		case map[string]any:
			res := make(map[string]any, len(val))
			for k, item := range val {
				r, err := resolve(item)
				if err != nil {
					return nil, err
				}
				res[k] = r
			}
			return res, nil
		default:
			return v, nil
		}
	}
	resolved, err := resolve(inputs)
	if err != nil {
		return nil, err
	}
	return resolved.(map[string]any), nil
}

// StartRunnerExecution authenticates the runner, validates project/actor authorization,
// verifies DAG dependencies, CAS-transitions the run and step to running, and records a runner_executions row.
func StartRunnerExecution(tx *gorm.DB, key []byte, leaf *x509.Certificate, in StartRunnerExecutionInput) (*StartRunnerExecutionResult, error) {
	if strings.TrimSpace(in.OperationID) == "" || len(in.OperationID) > 128 || strings.TrimSpace(in.RunID) == "" || strings.TrimSpace(in.JobID) == "" {
		return nil, runnerError("VALIDATION_FAILED", "请提供有效的 operation_id、run_id 与 job_id")
	}
	ttl := in.TTLSeconds
	if ttl == 0 {
		ttl = 300
	}
	if ttl < 60 || ttl > 1800 {
		return nil, runnerError("VALIDATION_FAILED", "ttl_seconds 须为 60 至 1800 秒")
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
	var run domain.PipelineV2Run
	if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&run, "id = ? AND project_id = ?", in.RunID, runner.ProjectID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, runnerError("NOT_FOUND", "运行不存在或不属于当前 Runner 项目")
		}
		return nil, err
	}
	var step domain.PipelineV2Step
	if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&step, "id = ? AND run_id = ? AND project_id = ?", in.JobID, run.ID, runner.ProjectID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, runnerError("NOT_FOUND", "运行步骤不存在")
		}
		return nil, err
	}
	if in.StepID != "" && in.StepID != step.StepID {
		return nil, runnerError("VALIDATION_FAILED", "step_id 与 job_id 不匹配")
	}
	if in.Attempt > 0 && in.Attempt != step.Attempt {
		return nil, runnerError("STALE_GENERATION", "执行 attempt 与当前步骤不一致")
	}
	allowed, err := v2RunActorAllowed(tx, &run)
	if err != nil {
		return nil, err
	}
	if !allowed {
		return nil, runnerError("INVALID_CREDENTIAL", "原触发主体当前未授权")
	}
	if run.Status != domain.RunPending && run.Status != domain.RunRunning {
		return nil, runnerError("INVALID_STATE", "当前运行状态不允许启动步骤执行")
	}
	if step.Type == "approval" {
		return nil, runnerError("INVALID_STATE", "审批节点不可由 Runner 执行")
	}
	if step.Status != "queued" && step.Status != "retrying" {
		return nil, runnerError("STALE_GENERATION", "步骤不是可启动状态")
	}
	var allSteps []domain.PipelineV2Step
	if err := tx.Where("run_id = ? AND project_id = ?", run.ID, run.ProjectID).Find(&allSteps).Error; err != nil {
		return nil, err
	}
	stepStatus := make(map[string]string, len(allSteps))
	for _, s := range allSteps {
		stepStatus[s.StepID] = s.Status
	}
	for _, dep := range step.DependsOn {
		if stepStatus[dep] != "succeeded" {
			return nil, runnerError("INVALID_STATE", fmt.Sprintf("前置依赖步骤 %s 尚未成功", dep))
		}
	}
	resolvedInputs, err := resolveV2StepInputs(step.InputsJSON, allSteps)
	if err != nil {
		return nil, err
	}
	var runningCount int64
	if err := tx.Model(&domain.RunnerExecution{}).Where("run_id = ? AND job_id = ? AND status = 'running'", run.ID, step.ID).Count(&runningCount).Error; err != nil {
		return nil, err
	}
	if runningCount > 0 {
		return nil, runnerError("STALE_GENERATION", "步骤已有正在进行的执行")
	}
	now, err := pipelineDBNow(tx)
	if err != nil {
		return nil, err
	}
	if run.Status == domain.RunPending {
		res := tx.Model(&domain.PipelineV2Run{}).
			Where("id = ? AND status = ? AND revision = ?", run.ID, domain.RunPending, run.Revision).
			Updates(map[string]any{"status": domain.RunRunning, "queue_reason": "", "revision": run.Revision + 1, "updated_at": now})
		if res.Error != nil {
			return nil, res.Error
		}
		if res.RowsAffected != 1 {
			return nil, runnerError("REVISION_CONFLICT", "运行状态并发变更")
		}
		run.Status = domain.RunRunning
		run.QueueReason = ""
		run.Revision++
		run.UpdatedAt = now
	}
	newGeneration := step.Generation + 1
	stepRes := tx.Model(&domain.PipelineV2Step{}).
		Where("id = ? AND status IN ('queued','retrying') AND generation = ?", step.ID, step.Generation).
		Updates(map[string]any{"status": "running", "generation": newGeneration, "updated_at": now})
	if stepRes.Error != nil {
		return nil, stepRes.Error
	}
	if stepRes.RowsAffected != 1 {
		return nil, runnerError("STALE_GENERATION", "步骤代次并发变更")
	}
	step.Status = "running"
	step.Generation = newGeneration
	step.UpdatedAt = now

	execRow := &domain.RunnerExecution{
		ID: uuid.NewString(), ProjectID: run.ProjectID, RunnerID: runner.ID, LeaseID: in.LeaseID,
		RunID: run.ID, JobID: step.ID, StepID: step.StepID, Attempt: step.Attempt,
		Generation: newGeneration, InputHash: step.InputHash, Status: "running",
		StartedAt: now, HeartbeatAt: now, ExpiresAt: now.Add(time.Duration(ttl) * time.Second),
	}
	if err := tx.Create(execRow).Error; err != nil {
		return nil, err
	}
	if err := leaseAudit(tx, runner.ID, run.ProjectID, "runner.execution.start", execRow.ID, in.OperationID, now); err != nil {
		return nil, err
	}
	return &StartRunnerExecutionResult{
		Execution: execRow, Run: &run, Step: &step, ResolvedInputs: resolvedInputs,
	}, nil
}

// AppendPipelineLogInput carries one ordered log segment for an active execution.
type AppendPipelineLogInput struct {
	RunID      string `json:"run_id"`
	JobID      string `json:"job_id"`
	Attempt    int    `json:"attempt"`
	Generation int64  `json:"generation"`
	Sequence   int64  `json:"sequence"`
	Stream     string `json:"stream"`
	Content    string `json:"content"`
}

// RedactLogSecrets scrubs common bearer tokens, Saillet tokens, and PEM private keys from log content.
func RedactLogSecrets(content string) string {
	out := logSecretPEMBlock.ReplaceAllString(content, "[REDACTED_PRIVATE_KEY]")
	out = logSecretToken.ReplaceAllString(out, "[REDACTED_TOKEN]")
	out = logSecretBearer.ReplaceAllString(out, "Bearer [REDACTED]")
	return out
}

func loadActiveExecution(tx *gorm.DB, runner *domain.RunnerIdentity, runID, jobID string, attempt int, generation int64) (*domain.RunnerExecution, error) {
	var execRow domain.RunnerExecution
	err := tx.First(&execRow, "run_id = ? AND job_id = ? AND attempt = ? AND generation = ?", runID, jobID, attempt, generation).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		var anyCount int64
		if tx.Model(&domain.RunnerExecution{}).Where("run_id = ? AND job_id = ? AND project_id = ?", runID, jobID, runner.ProjectID).Count(&anyCount).Error == nil && anyCount > 0 {
			return nil, runnerError("STALE_GENERATION", "执行代次不存在或已过期")
		}
		return nil, runnerError("NOT_FOUND", "执行记录不存在")
	}
	if err != nil {
		return nil, err
	}
	if execRow.ProjectID != runner.ProjectID || execRow.RunnerID != runner.ID {
		return nil, runnerError("NOT_FOUND", "执行记录不存在或不属于当前 Runner")
	}
	if execRow.Status != "running" {
		return nil, runnerError("STALE_GENERATION", "执行已结束或不再处于运行态")
	}
	return &execRow, nil
}

// AppendPipelineLogSegment verifies an active runner execution, redacts secret patterns,
// and idempotently persists a log segment keyed by (run_id, job_id, attempt, sequence).
func AppendPipelineLogSegment(tx *gorm.DB, leaf *x509.Certificate, in AppendPipelineLogInput) (*domain.PipelineLogSegment, bool, error) {
	if strings.TrimSpace(in.RunID) == "" || strings.TrimSpace(in.JobID) == "" || in.Attempt < 1 || in.Generation < 1 || in.Sequence < 0 {
		return nil, false, runnerError("VALIDATION_FAILED", "请提供有效的 run_id、job_id、attempt、generation 与非负 sequence")
	}
	if in.Stream != "stdout" && in.Stream != "stderr" && in.Stream != "system" {
		return nil, false, runnerError("VALIDATION_FAILED", "stream 仅支持 stdout、stderr 或 system")
	}
	if len(in.Content) > 65536 || !utf8.ValidString(in.Content) {
		return nil, false, runnerError("VALIDATION_FAILED", "日志内容须为有效 UTF-8 且不超过 64 KiB")
	}
	runner, err := AuthenticateRunner(tx, leaf, false)
	if err != nil {
		return nil, false, err
	}
	execRow, err := loadActiveExecution(tx, runner, in.RunID, in.JobID, in.Attempt, in.Generation)
	if err != nil {
		return nil, false, err
	}
	redacted := RedactLogSecrets(in.Content)
	var existing domain.PipelineLogSegment
	err = tx.First(&existing, "run_id = ? AND job_id = ? AND attempt = ? AND sequence = ?", in.RunID, in.JobID, in.Attempt, in.Sequence).Error
	if err == nil {
		if existing.Stream == in.Stream && existing.Content == redacted {
			return &existing, true, nil
		}
		return nil, false, runnerError("OPERATION_CONFLICT", "日志序号已存在且内容不一致")
	}
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, false, err
	}
	now, err := pipelineDBNow(tx)
	if err != nil {
		return nil, false, err
	}
	seg := &domain.PipelineLogSegment{
		ID: uuid.NewString(), ProjectID: execRow.ProjectID, RunID: execRow.RunID, JobID: execRow.JobID,
		Attempt: in.Attempt, Sequence: in.Sequence, Stream: in.Stream, Content: redacted, CreatedAt: now,
	}
	if err := tx.Create(seg).Error; err != nil {
		return nil, false, err
	}
	_ = tx.Model(&domain.RunnerExecution{}).Where("id = ? AND status = 'running'", execRow.ID).Update("heartbeat_at", now).Error
	return seg, false, nil
}

// StorePipelineArtifactInput identifies the execution producing an OCI-layout tar artifact.
type StorePipelineArtifactInput struct {
	RunID      string `json:"run_id"`
	JobID      string `json:"job_id"`
	Attempt    int    `json:"attempt"`
	Generation int64  `json:"generation"`
	MediaType  string `json:"media_type,omitempty"`
	Format     string `json:"format,omitempty"`
}

func verifyOCILayoutTar(tarBytes []byte) error {
	tr := tar.NewReader(bytes.NewReader(tarBytes))
	hasOCILayout := false
	hasIndexJSON := false
	var totalSize int64
	entries := 0
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return runnerError("VALIDATION_FAILED", "无效的 tar 归档")
		}
		entries++
		if entries > maxArtifactEntries {
			return runnerError("VALIDATION_FAILED", "归档条目数量超出上限")
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeDir {
			return runnerError("VALIDATION_FAILED", "OCI-layout 归档禁止符号链接、硬链接或特殊设备文件")
		}
		if hdr.Size < 0 || totalSize+hdr.Size > maxArtifactUncompressedBytes {
			return runnerError("ARTIFACT_TOO_LARGE", "归档解压后体积超出限制")
		}
		totalSize += hdr.Size

		name := hdr.Name
		if name == "" || strings.HasPrefix(name, "/") || strings.Contains(name, "\\") || strings.IndexFunc(name, unicode.IsControl) >= 0 {
			return runnerError("VALIDATION_FAILED", "归档包含非法路径")
		}
		clean := strings.TrimPrefix(name, "./")
		clean = strings.TrimSuffix(clean, "/")
		for _, seg := range strings.Split(clean, "/") {
			if seg == ".." {
				return runnerError("VALIDATION_FAILED", "归档禁止路径穿越 ..")
			}
		}
		if hdr.Typeflag == tar.TypeReg && (clean == "oci-layout" || clean == "index.json") {
			if hdr.Size > 1<<20 {
				return runnerError("VALIDATION_FAILED", "OCI 元数据文件过大")
			}
			buf, err := io.ReadAll(io.LimitReader(tr, hdr.Size+1))
			if err != nil || int64(len(buf)) != hdr.Size {
				return runnerError("VALIDATION_FAILED", "读取 OCI 元数据失败")
			}
			var obj map[string]any
			if err := json.Unmarshal(buf, &obj); err != nil || obj == nil {
				return runnerError("VALIDATION_FAILED", fmt.Sprintf("%s 必须为有效 JSON 对象", clean))
			}
			if clean == "oci-layout" {
				ver, _ := obj["imageLayoutVersion"].(string)
				if ver == "" {
					return runnerError("VALIDATION_FAILED", "oci-layout 缺少 imageLayoutVersion")
				}
				hasOCILayout = true
			}
			if clean == "index.json" {
				hasIndexJSON = true
			}
		}
	}
	if !hasOCILayout || !hasIndexJSON {
		return runnerError("VALIDATION_FAILED", "OCI-layout 归档必须包含 oci-layout 与 index.json")
	}
	return nil
}

// StorePipelineArtifact validates an active runner execution, verifies the OCI-layout tar bytes
// (requiring oci-layout and index.json, rejecting links/traversal, bounding <= 32 MiB), writes the
// tar atomically to disk, and records its metadata in pipeline_artifacts.
func StorePipelineArtifact(ctx context.Context, db *gorm.DB, dataDir string, leaf *x509.Certificate, in StorePipelineArtifactInput, tarBytes []byte) (*domain.PipelineArtifact, error) {
	if int64(len(tarBytes)) == 0 {
		return nil, runnerError("VALIDATION_FAILED", "归档内容不能为空")
	}
	if int64(len(tarBytes)) > MaxArtifactTarBytes {
		return nil, runnerError("ARTIFACT_TOO_LARGE", "归档大小不得超过 32 MiB")
	}
	if strings.TrimSpace(in.RunID) == "" || strings.TrimSpace(in.JobID) == "" || in.Attempt < 1 || in.Generation < 1 || dataDir == "" {
		return nil, runnerError("VALIDATION_FAILED", "缺少有效的执行标识或存储目录")
	}
	mediaType := firstNonEmpty(in.MediaType, "application/vnd.oci.image.layout.v1+tar")
	format := firstNonEmpty(in.Format, "oci-layout")
	if format != "oci-layout" || len(mediaType) > 128 {
		return nil, runnerError("VALIDATION_FAILED", "仅支持 oci-layout 格式归档")
	}
	sum := sha256.Sum256(tarBytes)
	digestHex := hex.EncodeToString(sum[:])

	var execRow *domain.RunnerExecution
	var existing *domain.PipelineArtifact
	err := db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		runner, err := AuthenticateRunner(tx, leaf, false)
		if err != nil {
			return err
		}
		execRow, err = loadActiveExecution(tx, runner, in.RunID, in.JobID, in.Attempt, in.Generation)
		if err != nil {
			return err
		}
		var found domain.PipelineArtifact
		qerr := tx.First(&found, "run_id = ? AND job_id = ? AND attempt = ? AND generation = ?", in.RunID, in.JobID, in.Attempt, in.Generation).Error
		if qerr == nil {
			if found.SHA256 == digestHex && found.SizeBytes == int64(len(tarBytes)) {
				existing = &found
				return nil
			}
			return runnerError("OPERATION_CONFLICT", "当前执行代次已上传不同归档")
		}
		if !errors.Is(qerr, gorm.ErrRecordNotFound) {
			return qerr
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if existing != nil {
		return existing, nil
	}

	if err := verifyOCILayoutTar(tarBytes); err != nil {
		return nil, err
	}

	artifactID := uuid.NewString()
	relPath := filepath.ToSlash(filepath.Join("artifacts", execRow.ProjectID, artifactID+".tar"))
	dirPath := filepath.Join(dataDir, "artifacts", execRow.ProjectID)
	if err := os.MkdirAll(dirPath, 0o750); err != nil {
		return nil, err
	}
	tmpFile, err := os.CreateTemp(dirPath, artifactID+".tmp-*")
	if err != nil {
		return nil, err
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmpFile.Write(tarBytes); err != nil {
		_ = tmpFile.Close()
		return nil, err
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return nil, err
	}
	if err := tmpFile.Chmod(0o640); err != nil {
		_ = tmpFile.Close()
		return nil, err
	}
	if err := tmpFile.Close(); err != nil {
		return nil, err
	}
	finalPath := filepath.Join(dirPath, artifactID+".tar")
	if err := os.Rename(tmpPath, finalPath); err != nil {
		return nil, err
	}
	cleanupTmp = false

	var created *domain.PipelineArtifact
	err = db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		runner, err := AuthenticateRunner(tx, leaf, false)
		if err != nil {
			return err
		}
		if _, err := loadActiveExecution(tx, runner, in.RunID, in.JobID, in.Attempt, in.Generation); err != nil {
			return err
		}
		now, err := pipelineDBNow(tx)
		if err != nil {
			return err
		}
		art := &domain.PipelineArtifact{
			ID: artifactID, ProjectID: execRow.ProjectID, RunID: execRow.RunID, JobID: execRow.JobID,
			Attempt: in.Attempt, Generation: in.Generation, MediaType: mediaType, Format: format,
			SHA256: digestHex, SizeBytes: int64(len(tarBytes)), StorageRelPath: relPath, CreatedAt: now,
		}
		if err := tx.Create(art).Error; err != nil {
			return err
		}
		created = art
		return leaseAudit(tx, runner.ID, execRow.ProjectID, "runner.artifact.store", art.ID, execRow.ID, now)
	})
	if err != nil {
		_ = os.Remove(finalPath)
		return nil, err
	}
	return created, nil
}

// CompleteRunnerExecutionInput records step execution outcome and outputs with CAS generation fencing.
type CompleteRunnerExecutionInput struct {
	RunID      string         `json:"run_id"`
	JobID      string         `json:"job_id"`
	Attempt    int            `json:"attempt"`
	Generation int64          `json:"generation"`
	Status     string         `json:"status"`
	ExitCode   *int           `json:"exit_code,omitempty"`
	Error      string         `json:"error,omitempty"`
	Outputs    map[string]any `json:"outputs,omitempty"`
}

// CompleteRunnerExecutionResult returns the updated execution, step, run, and any newly opened approval gates.
type CompleteRunnerExecutionResult struct {
	Execution *domain.RunnerExecution   `json:"execution"`
	Run       *domain.PipelineV2Run     `json:"run"`
	Step      *domain.PipelineV2Step    `json:"step"`
	Approvals []domain.PipelineApproval `json:"approvals,omitempty"`
}

func skipDownstreamDependents(tx *gorm.DB, steps []domain.PipelineV2Step, failedStepID string, now time.Time) error {
	skipped := map[string]bool{failedStepID: true}
	changed := true
	for changed {
		changed = false
		for i := range steps {
			if steps[i].Status != "queued" {
				continue
			}
			for _, dep := range steps[i].DependsOn {
				if skipped[dep] {
					if err := tx.Model(&domain.PipelineV2Step{}).Where("id = ? AND status = 'queued'", steps[i].ID).Updates(map[string]any{"status": "skipped", "updated_at": now}).Error; err != nil {
						return err
					}
					steps[i].Status = "skipped"
					steps[i].UpdatedAt = now
					skipped[steps[i].StepID] = true
					changed = true
					break
				}
			}
		}
	}
	return nil
}

func recomputeV2RunStatus(steps []domain.PipelineV2Step, approvals []domain.PipelineApproval) domain.RunState {
	stepStatus := make(map[string]string, len(steps))
	for _, s := range steps {
		stepStatus[s.StepID] = s.Status
	}
	pendingApprovals := make(map[string]bool)
	for _, a := range approvals {
		if a.Status == "pending" {
			pendingApprovals[a.StepID] = true
		}
	}
	hasActiveOrRunnable := false
	hasFailed := false
	hasPendingApproval := len(pendingApprovals) > 0
	for _, s := range steps {
		switch s.Status {
		case "running", "retrying":
			hasActiveOrRunnable = true
		case "failed":
			hasFailed = true
		case "queued":
			if s.Type == "approval" {
				continue
			}
			ready := true
			for _, dep := range s.DependsOn {
				if stepStatus[dep] != "succeeded" {
					ready = false
					break
				}
			}
			if ready {
				hasActiveOrRunnable = true
			}
		}
	}
	if hasActiveOrRunnable {
		return domain.RunRunning
	}
	if hasPendingApproval {
		return domain.RunWaitingApproval
	}
	if hasFailed {
		return domain.RunFailed
	}
	for _, s := range steps {
		if s.Status == "queued" {
			// Remaining queued steps that cannot become ready imply an unresolved/blocked graph.
			return domain.RunFailed
		}
	}
	return domain.RunSucceeded
}

// CompleteRunnerExecution validates the execution generation CAS, records terminal step facts,
// propagates DAG skips, opens ready production approval gates, and advances the run status.
func CompleteRunnerExecution(tx *gorm.DB, leaf *x509.Certificate, in CompleteRunnerExecutionInput) (*CompleteRunnerExecutionResult, error) {
	if strings.TrimSpace(in.RunID) == "" || strings.TrimSpace(in.JobID) == "" || in.Attempt < 1 || in.Generation < 1 {
		return nil, runnerError("VALIDATION_FAILED", "请提供有效的 run_id、job_id、attempt 与 generation")
	}
	if in.Status != "succeeded" && in.Status != "failed" {
		return nil, runnerError("VALIDATION_FAILED", "完成状态仅支持 succeeded 或 failed")
	}
	if len(in.Error) > 1024 || !utf8.ValidString(in.Error) {
		return nil, runnerError("VALIDATION_FAILED", "错误信息无效或过长")
	}
	outputsJSON := "{}"
	if len(in.Outputs) > 0 {
		raw, err := json.Marshal(in.Outputs)
		if err != nil || len(raw) > 32768 {
			return nil, runnerError("VALIDATION_FAILED", "步骤输出无效或超过 32 KiB")
		}
		outputsJSON = string(raw)
	}
	runner, err := AuthenticateRunner(tx, leaf, false)
	if err != nil {
		return nil, err
	}
	if err := leaseProjectLock(tx, runner.ProjectID); err != nil {
		return nil, err
	}
	var run domain.PipelineV2Run
	if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&run, "id = ? AND project_id = ?", in.RunID, runner.ProjectID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, runnerError("NOT_FOUND", "运行不存在或不属于当前 Runner 项目")
		}
		return nil, err
	}
	var step domain.PipelineV2Step
	if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&step, "id = ? AND run_id = ? AND project_id = ?", in.JobID, run.ID, runner.ProjectID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, runnerError("NOT_FOUND", "运行步骤不存在")
		}
		return nil, err
	}
	now, err := pipelineDBNow(tx)
	if err != nil {
		return nil, err
	}
	var execRow domain.RunnerExecution
	err = tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&execRow, "run_id = ? AND job_id = ? AND attempt = ? AND generation = ?", run.ID, step.ID, in.Attempt, in.Generation).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		_ = tx.Create(&domain.AuditEvent{ID: uuid.NewString(), ActorID: runner.ID, ProjectID: run.ProjectID, Action: "runner.execution.stale_rejected", TargetID: step.ID, Result: "denied", RequestID: uuid.NewString(), CreatedAt: now}).Error
		return nil, runnerError("STALE_GENERATION", "执行代次不存在或已过期")
	}
	if err != nil {
		return nil, err
	}
	if execRow.RunnerID != runner.ID || execRow.ProjectID != runner.ProjectID {
		return nil, runnerError("NOT_FOUND", "执行记录不属于当前 Runner")
	}
	if execRow.Status != "running" || step.Status != "running" || step.Generation != in.Generation || step.Attempt != in.Attempt {
		_ = tx.Create(&domain.AuditEvent{ID: uuid.NewString(), ActorID: runner.ID, ProjectID: run.ProjectID, Action: "runner.execution.stale_rejected", TargetID: step.ID, Result: "denied", RequestID: execRow.ID, CreatedAt: now}).Error
		return nil, runnerError("STALE_GENERATION", "执行代次已过期或执行已结束")
	}

	execRes := tx.Model(&domain.RunnerExecution{}).
		Where("id = ? AND status = 'running'", execRow.ID).
		Updates(map[string]any{"status": in.Status, "exit_code": in.ExitCode, "error": in.Error, "heartbeat_at": now, "ended_at": now})
	if execRes.Error != nil {
		return nil, execRes.Error
	}
	if execRes.RowsAffected != 1 {
		return nil, runnerError("STALE_GENERATION", "执行状态并发变更")
	}
	execRow.Status = in.Status
	execRow.ExitCode = in.ExitCode
	execRow.Error = in.Error
	execRow.HeartbeatAt = now
	execRow.EndedAt = &now

	stepRes := tx.Model(&domain.PipelineV2Step{}).
		Where("id = ? AND status = 'running' AND generation = ?", step.ID, in.Generation).
		Updates(map[string]any{"status": in.Status, "outputs_json": outputsJSON, "updated_at": now})
	if stepRes.Error != nil {
		return nil, stepRes.Error
	}
	if stepRes.RowsAffected != 1 {
		return nil, runnerError("STALE_GENERATION", "步骤状态并发变更")
	}
	step.Status = in.Status
	step.OutputsJSON = outputsJSON
	step.UpdatedAt = now

	var version domain.PipelineV2Version
	if err := tx.First(&version, "id = ? AND project_id = ?", run.PipelineVersionID, run.ProjectID).Error; err != nil {
		return nil, err
	}
	var allSteps []domain.PipelineV2Step
	if err := tx.Where("run_id = ? AND project_id = ?", run.ID, run.ProjectID).Find(&allSteps).Error; err != nil {
		return nil, err
	}
	if in.Status == "failed" {
		if err := skipDownstreamDependents(tx, allSteps, step.StepID, now); err != nil {
			return nil, err
		}
	}

	stepStatus := make(map[string]string, len(allSteps))
	for _, s := range allSteps {
		stepStatus[s.StepID] = s.Status
	}

	// Platform-wide no-approval mode: auto-complete any queued legacy approval step whose dependencies succeeded.
	var openedApprovals []domain.PipelineApproval
	for i := range allSteps {
		s := &allSteps[i]
		if s.Type != "approval" || s.Status != "queued" {
			continue
		}
		depsReady := true
		for _, dep := range s.DependsOn {
			if stepStatus[dep] != "succeeded" {
				depsReady = false
				break
			}
		}
		if !depsReady {
			continue
		}
		res := tx.Model(&domain.PipelineV2Step{}).
			Where("id = ? AND status = 'queued'", s.ID).
			Updates(map[string]any{"status": "succeeded", "updated_at": now})
		if res.Error != nil {
			return nil, res.Error
		}
		s.Status = "succeeded"
		s.UpdatedAt = now
		stepStatus[s.StepID] = "succeeded"
	}

	_ = version
	var allApprovals []domain.PipelineApproval
	if err := tx.Where("run_id = ? AND project_id = ?", run.ID, run.ProjectID).Find(&allApprovals).Error; err != nil {
		return nil, err
	}
	nextStatus := recomputeV2RunStatus(allSteps, allApprovals)
	if nextStatus != run.Status {
		if err := tx.Model(&domain.PipelineV2Run{}).Where("id = ? AND revision = ?", run.ID, run.Revision).Updates(map[string]any{"status": nextStatus, "revision": run.Revision + 1, "updated_at": now}).Error; err != nil {
			return nil, err
		}
		run.Status = nextStatus
		run.Revision++
		run.UpdatedAt = now
	}
	if err := leaseAudit(tx, runner.ID, run.ProjectID, "runner.execution.complete", execRow.ID, execRow.ID, now); err != nil {
		return nil, err
	}
	return &CompleteRunnerExecutionResult{
		Execution: &execRow, Run: &run, Step: &step, Approvals: openedApprovals,
	}, nil
}

// ReconcileLostExecutions marks expired running executions as unknown without assuming the runner stopped.
func ReconcileLostExecutions(tx *gorm.DB, now time.Time) ([]domain.RunnerExecution, error) {
	if now.IsZero() {
		var err error
		now, err = pipelineDBNow(tx)
		if err != nil {
			return nil, err
		}
	}
	var expired []domain.RunnerExecution
	if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("status = 'running' AND expires_at <= ?", now).Order("started_at ASC, id ASC").Find(&expired).Error; err != nil {
		return nil, err
	}
	updated := make([]domain.RunnerExecution, 0, len(expired))
	for i := range expired {
		row := expired[i]
		res := tx.Model(&domain.RunnerExecution{}).
			Where("id = ? AND status = 'running'", row.ID).
			Updates(map[string]any{"status": "unknown", "ended_at": now, "error": "runner_heartbeat_expired"})
		if res.Error != nil {
			return nil, res.Error
		}
		if res.RowsAffected == 1 {
			row.Status = "unknown"
			row.EndedAt = &now
			row.Error = "runner_heartbeat_expired"
			updated = append(updated, row)
			if err := leaseAudit(tx, "system:reconciler", row.ProjectID, "runner.execution.unknown", row.ID, row.ID, now); err != nil {
				return nil, err
			}
		}
	}
	return updated, nil
}

// DecideApprovalInput holds a production approval or rejection command with plan-hash verification.
type DecideApprovalInput struct {
	ProjectID  string
	ApprovalID string
	ActorID    string
	Decision   string
	PlanHash   string
	Reason     string
	Revision   int64
}

// DecidePipelineApproval enforces non-author approval, optimistic revision CAS, and plan-hash binding,
// transitioning waiting_approval runs to running (or succeeded) on approval or failed on rejection.
func DecidePipelineApproval(tx *gorm.DB, in DecideApprovalInput) (*domain.PipelineApproval, *domain.PipelineV2Run, error) {
	if in.Decision != "approved" && in.Decision != "rejected" {
		return nil, nil, pipelineError("VALIDATION_FAILED", "审批决定仅支持 approved 或 rejected")
	}
	if strings.TrimSpace(in.PlanHash) == "" || len(in.Reason) > 1000 || !utf8.ValidString(in.Reason) {
		return nil, nil, pipelineError("VALIDATION_FAILED", "请提供有效 plan_hash 且 reason 不超过 1000 字节")
	}
	if err := pipelineActor(tx, in.ActorID); err != nil {
		return nil, nil, err
	}
	var approval domain.PipelineApproval
	if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&approval, "id = ? AND project_id = ?", in.ApprovalID, in.ProjectID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil, pipelineError("NOT_FOUND", "审批单不存在")
		}
		return nil, nil, err
	}
	if in.Revision < 1 || approval.Revision != in.Revision {
		return nil, nil, pipelineError("REVISION_CONFLICT", "审批单已更新，请刷新后重试")
	}
	if approval.Status != "pending" {
		return nil, nil, pipelineError("INVALID_STATE", "审批单已处理或已失效")
	}
	if in.ActorID == approval.RequestedBy {
		return nil, nil, pipelineError("SELF_APPROVAL_DENIED", "触发人不能审批自己的生产发布")
	}
	if subtle.ConstantTimeCompare([]byte(in.PlanHash), []byte(approval.PlanHash)) != 1 {
		return nil, nil, pipelineError("PLAN_HASH_MISMATCH", "发布计划摘要已变化，请重新核对计划后再审批")
	}
	var run domain.PipelineV2Run
	if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&run, "id = ? AND project_id = ?", approval.RunID, in.ProjectID).Error; err != nil {
		return nil, nil, err
	}
	if run.Status != domain.RunWaitingApproval && run.Status != domain.RunRunning {
		return nil, nil, pipelineError("INVALID_STATE", "当前运行状态不允许处理审批")
	}
	var step domain.PipelineV2Step
	if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&step, "run_id = ? AND step_id = ? AND project_id = ?", run.ID, approval.StepID, in.ProjectID).Error; err != nil {
		return nil, nil, err
	}
	if step.Status != "queued" {
		return nil, nil, pipelineError("INVALID_STATE", "审批步骤已不在待审批状态")
	}
	now, err := pipelineDBNow(tx)
	if err != nil {
		return nil, nil, err
	}
	appRes := tx.Model(&domain.PipelineApproval{}).
		Where("id = ? AND revision = ? AND status = 'pending'", approval.ID, in.Revision).
		Updates(map[string]any{"status": in.Decision, "decided_by": in.ActorID, "reason": in.Reason, "decided_at": now, "revision": in.Revision + 1})
	if appRes.Error != nil {
		return nil, nil, appRes.Error
	}
	if appRes.RowsAffected != 1 {
		return nil, nil, pipelineError("REVISION_CONFLICT", "审批单已更新，请刷新后重试")
	}
	approval.Status = in.Decision
	approval.DecidedBy = in.ActorID
	approval.Reason = in.Reason
	approval.DecidedAt = &now
	approval.Revision++

	stepNextStatus := "succeeded"
	stepOutputs := `{"decision":"approved"}`
	if in.Decision == "rejected" {
		stepNextStatus = "failed"
		stepOutputs = `{"decision":"rejected"}`
	}
	if err := tx.Model(&domain.PipelineV2Step{}).Where("id = ?", step.ID).Updates(map[string]any{"status": stepNextStatus, "outputs_json": stepOutputs, "updated_at": now}).Error; err != nil {
		return nil, nil, err
	}
	var allSteps []domain.PipelineV2Step
	if err := tx.Where("run_id = ? AND project_id = ?", run.ID, run.ProjectID).Find(&allSteps).Error; err != nil {
		return nil, nil, err
	}
	if in.Decision == "rejected" {
		if err := skipDownstreamDependents(tx, allSteps, approval.StepID, now); err != nil {
			return nil, nil, err
		}
	}
	var allApprovals []domain.PipelineApproval
	if err := tx.Where("run_id = ? AND project_id = ?", run.ID, run.ProjectID).Find(&allApprovals).Error; err != nil {
		return nil, nil, err
	}
	nextRunStatus := recomputeV2RunStatus(allSteps, allApprovals)
	if nextRunStatus != run.Status {
		if err := tx.Model(&domain.PipelineV2Run{}).Where("id = ? AND revision = ?", run.ID, run.Revision).Updates(map[string]any{"status": nextRunStatus, "revision": run.Revision + 1, "updated_at": now}).Error; err != nil {
			return nil, nil, err
		}
		run.Status = nextRunStatus
		run.Revision++
		run.UpdatedAt = now
	}
	return &approval, &run, nil
}
