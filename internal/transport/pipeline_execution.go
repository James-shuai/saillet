package transport

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
	"saillet/internal/application"
	"saillet/internal/domain"
	"saillet/internal/runnerpki"
)

// RunnerExecutionOptions configures runner execution-fact endpoints on the Runner mTLS listener.
type RunnerExecutionOptions struct {
	Enabled  bool
	LeaseKey []byte
	DataDir  string
}

func (a *API) registerPipelineExecutionRoutes(auth *gin.RouterGroup) {
	auth.GET("/pipeline-templates", a.listBuildTemplates)
	auth.POST("/pipeline-templates/render", a.renderBuildTemplate)
	auth.POST("/projects/:id/pipelines/v2", a.createPipelineV2)
	auth.POST("/pipelines/v2/:id/versions", a.publishPipelineV2Version)
	auth.POST("/pipelines/v2/:id/runs", a.queuePipelineV2Run)
	auth.GET("/runs/v2/:id", a.pipelineV2Run)
	auth.POST("/runs/v2/:id/cancel", a.cancelPipelineV2Run)
	auth.POST("/runs/v2/:id/retry", a.retryPipelineV2Run)
	auth.GET("/runs/:id/logs", a.runLogs)
	auth.GET("/runs/:id/artifacts", a.runArtifacts)
	auth.GET("/artifacts/:id/download", a.downloadArtifact)
	auth.GET("/projects/:id/approvals", a.projectApprovals)
	auth.POST("/approvals/:id/approve", a.approvePipelineApproval)
	auth.POST("/approvals/:id/reject", a.rejectPipelineApproval)
}

func (a *API) registerRunnerExecutionRoutes(r *gin.Engine, opts RunnerExecutionOptions) {
	r.POST("/runner/v1/executions/start", func(c *gin.Context) {
		a.startRunnerExecution(c, opts)
	})
	r.POST("/runner/v1/executions/logs", func(c *gin.Context) {
		a.appendRunnerExecutionLogs(c, opts)
	})
	r.POST("/runner/v1/executions/artifacts", func(c *gin.Context) {
		a.uploadRunnerExecutionArtifact(c, opts)
	})
	r.POST("/runner/v1/executions/complete", func(c *gin.Context) {
		a.completeRunnerExecution(c, opts)
	})
}

func pipelineExecAPIError(err error) error {
	var pErr *application.PipelineError
	if errors.As(err, &pErr) {
		status := 422
		switch pErr.Code {
		case "NOT_FOUND":
			status = 404
		case "SELF_APPROVAL_DENIED", "FORBIDDEN":
			status = 403
		case "REVISION_CONFLICT", "INVALID_STATE", "PLAN_HASH_MISMATCH", "OPERATION_CONFLICT", "STALE_GENERATION":
			status = 409
		}
		return problem(status, pErr.Code, pErr.Message)
	}
	var rErr *application.RunnerError
	if errors.As(err, &rErr) {
		status := 422
		switch rErr.Code {
		case "NOT_FOUND":
			status = 404
		case "INVALID_CREDENTIAL", "UNAUTHORIZED", "CERTIFICATE_INVALID", "BOOTSTRAP_INVALID":
			status = 401
		case "FORBIDDEN":
			status = 403
		case "REVISION_CONFLICT", "INVALID_STATE", "OPERATION_CONFLICT", "STALE_GENERATION":
			status = 409
		case "ARTIFACT_TOO_LARGE", "SOURCE_TOO_LARGE":
			status = 413
		case "PKI_UNAVAILABLE", "SOURCE_UNAVAILABLE":
			status = 503
		}
		return problem(status, rErr.Code, rErr.Message)
	}
	return err
}

func (a *API) runnerExecError(c *gin.Context, err error) {
	mapped := pipelineExecAPIError(err)
	var p *apiError
	if errors.As(mapped, &p) {
		a.fail(c, p.Status, p.Code, p.Message)
		return
	}
	a.fail(c, 503, "RUNNER_UNAVAILABLE", "Runner 执行服务暂不可用")
}

func (a *API) listBuildTemplates(c *gin.Context) {
	a.ok(c, http.StatusOK, gin.H{"items": application.ListBuildTemplates()})
}

func (a *API) renderBuildTemplate(c *gin.Context) {
	var input application.BuildTemplateInput
	if !a.bindPipeline(c, &input) {
		return
	}
	rendered, err := application.RenderBuildTemplate(input)
	if err != nil {
		a.runnerExecError(c, err)
		return
	}
	a.ok(c, http.StatusOK, rendered)
}

func (a *API) createPipelineV2(c *gin.Context) {
	project := c.Param("id")
	if !a.pipelineProject(c, project, "pipeline:manage") {
		return
	}
	var input struct {
		Name         string          `json:"name"`
		RepositoryID string          `json:"repository_id"`
		Definition   json.RawMessage `json:"definition"`
	}
	if !a.bindPipeline(c, &input) {
		return
	}
	a.mutate(c, input, func(tx *gorm.DB) (any, int, error) {
		if err := a.pipelineTransaction(tx, c, project, "pipeline:manage"); err != nil {
			return nil, 0, err
		}
		pipeline, version, err := application.CreatePipelineV2(tx, application.CreatePipelineInput{
			ProjectID: project, Name: input.Name, RepositoryID: input.RepositoryID,
			ActorID: user(c).ID, Definition: input.Definition,
		})
		if err != nil {
			return nil, 0, pipelineExecAPIError(err)
		}
		return gin.H{"pipeline": pipeline, "version": version}, http.StatusCreated, audit(tx, c, user(c).ID, project, "pipeline.v2.create", pipeline.ID, "succeeded")
	})
}

func (a *API) publishPipelineV2Version(c *gin.Context) {
	item, ok := a.pipelineByID(c, "pipeline:manage")
	if !ok {
		return
	}
	revision, ok := a.pipelineRevision(c)
	if !ok {
		return
	}
	var input struct {
		Definition json.RawMessage `json:"definition"`
	}
	if !a.bindPipeline(c, &input) {
		return
	}
	a.mutate(c, gin.H{"input": input, "revision": revision}, func(tx *gorm.DB) (any, int, error) {
		if err := a.pipelineTransaction(tx, c, item.ProjectID, "pipeline:manage"); err != nil {
			return nil, 0, err
		}
		pipeline, version, err := application.PublishPipelineV2Version(tx, application.PublishPipelineVersionInput{
			ProjectID: item.ProjectID, PipelineID: item.ID, ActorID: user(c).ID,
			Revision: revision, Definition: input.Definition,
		})
		if err != nil {
			return nil, 0, pipelineExecAPIError(err)
		}
		return gin.H{"pipeline": pipeline, "version": version}, http.StatusCreated, audit(tx, c, user(c).ID, item.ProjectID, "pipeline.v2.version.publish", version.ID, "succeeded")
	})
}

func (a *API) queuePipelineV2Run(c *gin.Context) {
	pipeline, ok := a.pipelineByID(c, "build:trigger")
	if !ok {
		return
	}
	var input struct {
		VersionID string `json:"version_id"`
		Ref       string `json:"ref"`
	}
	if !a.bindPipeline(c, &input) {
		return
	}
	if input.VersionID == "" || input.Ref == "" || len(input.Ref) > 255 {
		a.fail(c, 422, "VALIDATION_FAILED", "请选择流水线版本和有效 Git 引用")
		return
	}
	if a.replayPipelineCommand(c, input) {
		return
	}
	var version domain.PipelineV2Version
	var repository domain.GitRepository
	if a.DB.First(&version, "id = ? AND pipeline_id = ? AND project_id = ?", input.VersionID, pipeline.ID, pipeline.ProjectID).Error != nil ||
		a.DB.First(&repository, "id = ? AND project_id = ?", pipeline.RepositoryID, pipeline.ProjectID).Error != nil {
		a.fail(c, 404, "NOT_FOUND", "版本或仓库不存在或无权访问")
		return
	}
	if repository.Status != "ready" {
		a.fail(c, 409, "REPOSITORY_NOT_READY", "仓库尚未就绪")
		return
	}
	commit, err := application.ResolvePipelineCommit(c.Request.Context(), a.DataDir, repository.ID, input.Ref)
	if err != nil {
		var typed *application.PipelineError
		if errors.As(err, &typed) {
			a.fail(c, 422, typed.Code, typed.Message)
		} else {
			a.browseResponse(c, nil, err)
		}
		return
	}
	a.mutate(c, input, func(tx *gorm.DB) (any, int, error) {
		if err := a.pipelineTransaction(tx, c, pipeline.ProjectID, "build:trigger"); err != nil {
			return nil, 0, err
		}
		run, steps, err := application.QueuePipelineV2Run(tx, application.QueuePipelineRunInput{
			ProjectID: pipeline.ProjectID, PipelineID: pipeline.ID, PipelineVersionID: version.ID,
			RepositoryID: repository.ID, SourceRef: input.Ref, CommitSHA: commit,
			ActorID: user(c).ID, RequestID: c.GetString("request_id"),
		})
		if err != nil {
			return nil, 0, pipelineExecAPIError(err)
		}
		return gin.H{"run": run, "steps": steps}, http.StatusAccepted, audit(tx, c, user(c).ID, pipeline.ProjectID, "pipeline.v2.run.queue", run.ID, "pending")
	})
}

func (a *API) runV2ByID(c *gin.Context, action string) (domain.PipelineV2Run, bool) {
	var item domain.PipelineV2Run
	if a.DB.First(&item, "id = ?", c.Param("id")).Error != nil {
		a.fail(c, 404, "NOT_FOUND", "运行不存在或无权访问")
		return item, false
	}
	return item, a.pipelineProject(c, item.ProjectID, action)
}

func orderedPipelineV2Steps(db *gorm.DB, run domain.PipelineV2Run) ([]domain.PipelineV2Step, error) {
	var version domain.PipelineV2Version
	if err := db.First(&version, "id = ? AND project_id = ? AND pipeline_id = ?", run.PipelineVersionID, run.ProjectID, run.PipelineID).Error; err != nil {
		return nil, err
	}
	steps := []domain.PipelineV2Step{}
	if err := db.Where("run_id = ? AND project_id = ?", run.ID, run.ProjectID).Find(&steps).Error; err != nil {
		return nil, err
	}
	positions := make(map[string]int, len(version.Definition.Steps))
	for i, step := range version.Definition.Steps {
		positions[step.ID] = i
	}
	sort.SliceStable(steps, func(i, j int) bool { return positions[steps[i].StepID] < positions[steps[j].StepID] })
	return steps, nil
}

func (a *API) pipelineV2Run(c *gin.Context) {
	run, ok := a.runV2ByID(c, "read")
	if !ok {
		return
	}
	steps, err := orderedPipelineV2Steps(a.DB, run)
	if err != nil {
		a.fail(c, 503, "DATABASE_UNAVAILABLE", "运行步骤暂不可用")
		return
	}
	executions := []domain.RunnerExecution{}
	_ = a.DB.Where("run_id = ? AND project_id = ?", run.ID, run.ProjectID).Order("started_at ASC, id ASC").Find(&executions).Error
	approvals := []domain.PipelineApproval{}
	_ = a.DB.Where("run_id = ? AND project_id = ?", run.ID, run.ProjectID).Order("created_at ASC, id ASC").Find(&approvals).Error
	a.ok(c, http.StatusOK, gin.H{"run": run, "steps": steps, "executions": executions, "approvals": approvals})
}

func (a *API) pipelineV2CanCancel(db *gorm.DB, current domain.User, run domain.PipelineV2Run) bool {
	if application.Allowed(db, a.Enforcer, current, run.ProjectID, "pipeline:manage") && application.Allowed(db, a.Enforcer, current, run.ProjectID, "build:cancel") {
		return true
	}
	return current.ID == run.RequestedBy && application.Allowed(db, a.Enforcer, current, run.ProjectID, "build:trigger") && application.Allowed(db, a.Enforcer, current, run.ProjectID, "build:cancel")
}

func (a *API) cancelPipelineV2Run(c *gin.Context) {
	run, ok := a.runV2ByID(c, "read")
	if !ok {
		return
	}
	if !a.pipelineV2CanCancel(a.DB, user(c), run) {
		a.fail(c, 404, "NOT_FOUND", "运行不存在或无权取消")
		return
	}
	revision, ok := a.pipelineRevision(c)
	if !ok {
		return
	}
	var input struct{}
	if !a.bindPipeline(c, &input) {
		return
	}
	a.mutate(c, gin.H{"id": run.ID, "revision": revision}, func(tx *gorm.DB) (any, int, error) {
		if err := a.pipelineTransaction(tx, c, run.ProjectID, "read"); err != nil {
			return nil, 0, err
		}
		var current domain.User
		if tx.First(&current, "id = ?", user(c).ID).Error != nil || !a.pipelineV2CanCancel(tx, current, run) {
			return nil, 0, problem(404, "NOT_FOUND", "运行不存在或无权取消")
		}
		canceled, err := application.CancelPipelineV2Run(tx, application.CancelPipelineRunInput{
			ProjectID: run.ProjectID, RunID: run.ID, ActorID: user(c).ID,
			RequestID: c.GetString("request_id"), Revision: revision,
		})
		if err != nil {
			return nil, 0, pipelineExecAPIError(err)
		}
		steps, err := orderedPipelineV2Steps(tx, *canceled)
		if err != nil {
			return nil, 0, err
		}
		return gin.H{"run": canceled, "steps": steps}, http.StatusOK, audit(tx, c, user(c).ID, run.ProjectID, "pipeline.v2.run.cancel", run.ID, "succeeded")
	})
}

func (a *API) retryPipelineV2Run(c *gin.Context) {
	run, ok := a.runV2ByID(c, "build:trigger")
	if !ok {
		return
	}
	var input struct{}
	if !a.bindPipeline(c, &input) {
		return
	}
	a.mutate(c, gin.H{"id": run.ID}, func(tx *gorm.DB) (any, int, error) {
		if err := a.pipelineTransaction(tx, c, run.ProjectID, "build:trigger"); err != nil {
			return nil, 0, err
		}
		retried, steps, err := application.RetryPipelineV2Run(tx, application.RetryPipelineRunInput{
			ProjectID: run.ProjectID, RunID: run.ID, ActorID: user(c).ID, RequestID: c.GetString("request_id"),
		})
		if err != nil {
			return nil, 0, pipelineExecAPIError(err)
		}
		return gin.H{"run": retried, "steps": steps}, http.StatusAccepted, audit(tx, c, user(c).ID, run.ProjectID, "pipeline.v2.run.retry", retried.ID, "pending")
	})
}

func (a *API) resolveAnyRunProject(runID string) (string, bool) {
	var v2 domain.PipelineV2Run
	if a.DB.Select("project_id").First(&v2, "id = ?", runID).Error == nil {
		return v2.ProjectID, true
	}
	var v1 domain.PipelineRun
	if a.DB.Select("project_id").First(&v1, "id = ?", runID).Error == nil {
		return v1.ProjectID, true
	}
	return "", false
}

func (a *API) runLogs(c *gin.Context) {
	runID := c.Param("id")
	projectID, found := a.resolveAnyRunProject(runID)
	if !found || !a.pipelineProject(c, projectID, "read") {
		if !found {
			a.fail(c, 404, "NOT_FOUND", "运行不存在或无权访问")
		}
		return
	}
	q := a.DB.Where("run_id = ? AND project_id = ?", runID, projectID)
	if jobID := c.Query("job_id"); jobID != "" {
		q = q.Where("job_id = ?", jobID)
	}
	if rawAttempt := c.Query("attempt"); rawAttempt != "" {
		attempt, err := strconv.Atoi(rawAttempt)
		if err != nil || attempt < 1 {
			a.fail(c, 422, "VALIDATION_FAILED", "attempt 须为正整数")
			return
		}
		q = q.Where("attempt = ?", attempt)
	}
	if rawAfter := c.Query("after_sequence"); rawAfter != "" {
		afterSeq, err := strconv.ParseInt(rawAfter, 10, 64)
		if err != nil || afterSeq < 0 {
			a.fail(c, 422, "VALIDATION_FAILED", "after_sequence 须为非负整数")
			return
		}
		q = q.Where("sequence > ?", afterSeq)
	}
	limit := 200
	if rawLimit := c.Query("limit"); rawLimit != "" {
		parsed, err := strconv.Atoi(rawLimit)
		if err != nil || parsed < 1 || parsed > 500 {
			a.fail(c, 422, "VALIDATION_FAILED", "limit 须为 1 至 500")
			return
		}
		limit = parsed
	}
	items := []domain.PipelineLogSegment{}
	if err := q.Order("attempt ASC, sequence ASC").Limit(limit).Find(&items).Error; err != nil {
		a.fail(c, 503, "DATABASE_UNAVAILABLE", "运行日志暂不可用")
		return
	}
	var nextAfter *int64
	if len(items) > 0 {
		seq := items[len(items)-1].Sequence
		nextAfter = &seq
	}
	a.ok(c, http.StatusOK, gin.H{"items": items, "next_after_sequence": nextAfter})
}

func (a *API) runArtifacts(c *gin.Context) {
	runID := c.Param("id")
	projectID, found := a.resolveAnyRunProject(runID)
	if !found || !a.pipelineProject(c, projectID, "read") {
		if !found {
			a.fail(c, 404, "NOT_FOUND", "运行不存在或无权访问")
		}
		return
	}
	items := []domain.PipelineArtifact{}
	if err := a.DB.Where("run_id = ? AND project_id = ?", runID, projectID).Order("created_at ASC, id ASC").Find(&items).Error; err != nil {
		a.fail(c, 503, "DATABASE_UNAVAILABLE", "构建产物列表暂不可用")
		return
	}
	a.ok(c, http.StatusOK, gin.H{"items": items})
}

func (a *API) downloadArtifact(c *gin.Context) {
	var artifact domain.PipelineArtifact
	if a.DB.First(&artifact, "id = ?", c.Param("id")).Error != nil {
		a.fail(c, 404, "NOT_FOUND", "构建产物不存在或无权访问")
		return
	}
	if !a.pipelineProject(c, artifact.ProjectID, "read") {
		return
	}
	// Re-check project read authorization inside a fresh transaction before serving bytes.
	err := a.DB.Transaction(func(tx *gorm.DB) error {
		if err := a.pipelineTransaction(tx, c, artifact.ProjectID, "read"); err != nil {
			return err
		}
		return tx.First(&artifact, "id = ? AND project_id = ?", artifact.ID, artifact.ProjectID).Error
	})
	if err != nil {
		a.runnerExecError(c, err)
		return
	}
	if a.DataDir == "" {
		a.fail(c, 503, "ARTIFACT_UNAVAILABLE", "产物存储目录未配置")
		return
	}
	baseDir := filepath.Clean(filepath.Join(a.DataDir, "artifacts", artifact.ProjectID))
	targetPath := filepath.Clean(filepath.Join(a.DataDir, filepath.FromSlash(artifact.StorageRelPath)))
	if !strings.HasPrefix(targetPath, baseDir+string(filepath.Separator)) {
		a.fail(c, 404, "NOT_FOUND", "构建产物路径无效")
		return
	}
	f, err := os.Open(targetPath)
	if err != nil {
		a.fail(c, 404, "NOT_FOUND", "构建产物文件不存在")
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() != artifact.SizeBytes {
		a.fail(c, 503, "ARTIFACT_UNAVAILABLE", "构建产物文件校验失败")
		return
	}
	c.Header("Content-Type", artifact.MediaType)
	c.Header("Content-Disposition", `attachment; filename="`+artifact.ID+`.tar"`)
	c.Header("X-Content-Type-Options", "nosniff")
	c.Header("X-Saillet-Artifact-SHA256", artifact.SHA256)
	http.ServeContent(c.Writer, c.Request, artifact.ID+".tar", artifact.CreatedAt, f)
}

func (a *API) projectApprovals(c *gin.Context) {
	project := c.Param("id")
	if !a.pipelineProject(c, project, "read") {
		return
	}
	q := a.DB.Where("project_id = ?", project).Order("id")
	if status := c.Query("status"); status != "" {
		if status != "pending" && status != "approved" && status != "rejected" && status != "invalidated" {
			a.fail(c, 422, "VALIDATION_FAILED", "无效的审批状态过滤参数")
			return
		}
		q = q.Where("status = ?", status)
	}
	if cursor := c.Query("cursor"); cursor != "" {
		q = q.Where("id > ?", cursor)
	}
	items := []domain.PipelineApproval{}
	if err := q.Limit(101).Find(&items).Error; err != nil {
		a.fail(c, 503, "DATABASE_UNAVAILABLE", "审批列表暂不可用")
		return
	}
	next := ""
	if len(items) > 100 {
		next = items[99].ID
		items = items[:100]
	}
	a.ok(c, http.StatusOK, gin.H{"items": items, "next_cursor": next})
}

func (a *API) approvePipelineApproval(c *gin.Context) {
	a.decidePipelineApproval(c, "approved")
}

func (a *API) rejectPipelineApproval(c *gin.Context) {
	a.decidePipelineApproval(c, "rejected")
}

func (a *API) decidePipelineApproval(c *gin.Context, decision string) {
	var approval domain.PipelineApproval
	if a.DB.First(&approval, "id = ?", c.Param("id")).Error != nil {
		a.fail(c, 404, "NOT_FOUND", "审批单不存在或无权访问")
		return
	}
	if !a.pipelineProject(c, approval.ProjectID, "pipeline:manage") {
		return
	}
	revision, ok := a.pipelineRevision(c)
	if !ok {
		return
	}
	var input struct {
		PlanHash string `json:"plan_hash"`
		Reason   string `json:"reason,omitempty"`
	}
	if !a.bindPipeline(c, &input) {
		return
	}
	a.mutate(c, gin.H{"id": approval.ID, "decision": decision, "revision": revision, "input": input}, func(tx *gorm.DB) (any, int, error) {
		if err := a.pipelineTransaction(tx, c, approval.ProjectID, "pipeline:manage"); err != nil {
			return nil, 0, err
		}
		updatedApproval, updatedRun, err := application.DecidePipelineApproval(tx, application.DecideApprovalInput{
			ProjectID: approval.ProjectID, ApprovalID: approval.ID, ActorID: user(c).ID,
			Decision: decision, PlanHash: input.PlanHash, Reason: input.Reason, Revision: revision,
		})
		if err != nil {
			return nil, 0, pipelineExecAPIError(err)
		}
		return gin.H{"approval": updatedApproval, "run": updatedRun}, http.StatusOK, audit(tx, c, user(c).ID, approval.ProjectID, "pipeline.approval."+decision, approval.ID, "succeeded")
	})
}

func (a *API) executionProtocolPeer(c *gin.Context, opts RunnerExecutionOptions) (*x509.Certificate, bool) {
	if !opts.Enabled {
		a.fail(c, http.StatusServiceUnavailable, "RUNNER_EXECUTION_FACTS_DISABLED", "Runner 执行事实接收未启用")
		return nil, false
	}
	if a.RunnerAuthority == nil {
		a.fail(c, http.StatusServiceUnavailable, "PKI_UNAVAILABLE", "Runner CA 未配置")
		return nil, false
	}
	cert, err := a.runnerPeer(c)
	if err != nil {
		a.runnerExecError(c, err)
		return nil, false
	}
	return cert, true
}

func (a *API) startRunnerExecution(c *gin.Context, opts RunnerExecutionOptions) {
	cert, ok := a.executionProtocolPeer(c, opts)
	if !ok {
		return
	}
	var input application.StartRunnerExecutionInput
	if !a.bindPipeline(c, &input) {
		return
	}
	var result *application.StartRunnerExecutionResult
	err := a.DB.WithContext(c.Request.Context()).Transaction(func(tx *gorm.DB) error {
		var err error
		result, err = application.StartRunnerExecution(tx, opts.LeaseKey, cert, input)
		return err
	})
	if err != nil {
		a.runnerExecError(c, err)
		return
	}
	a.ok(c, http.StatusOK, result)
}

func (a *API) appendRunnerExecutionLogs(c *gin.Context, opts RunnerExecutionOptions) {
	cert, ok := a.executionProtocolPeer(c, opts)
	if !ok {
		return
	}
	var input application.AppendPipelineLogInput
	if !a.bindPipeline(c, &input) {
		return
	}
	var seg *domain.PipelineLogSegment
	var replayed bool
	err := a.DB.WithContext(c.Request.Context()).Transaction(func(tx *gorm.DB) error {
		var err error
		seg, replayed, err = application.AppendPipelineLogSegment(tx, cert, input)
		return err
	})
	if err != nil {
		a.runnerExecError(c, err)
		return
	}
	a.ok(c, http.StatusOK, gin.H{"segment": seg, "replayed": replayed})
}

func (a *API) uploadRunnerExecutionArtifact(c *gin.Context, opts RunnerExecutionOptions) {
	cert, ok := a.executionProtocolPeer(c, opts)
	if !ok {
		return
	}
	dataDir := opts.DataDir
	if dataDir == "" {
		dataDir = a.DataDir
	}
	if dataDir == "" {
		a.fail(c, http.StatusServiceUnavailable, "ARTIFACT_UNAVAILABLE", "产物存储目录未配置")
		return
	}

	var in application.StorePipelineArtifactInput
	var tarBytes []byte
	ct := strings.ToLower(c.GetHeader("Content-Type"))
	switch {
	case strings.HasPrefix(ct, "application/json"):
		const maxJSONBytes = (32<<20)*4/3 + 16384
		raw, err := io.ReadAll(io.LimitReader(c.Request.Body, maxJSONBytes+1))
		if err != nil {
			a.fail(c, http.StatusBadRequest, "INVALID_REQUEST", "读取请求体失败")
			return
		}
		if int64(len(raw)) > maxJSONBytes {
			a.fail(c, http.StatusRequestEntityTooLarge, "ARTIFACT_TOO_LARGE", "归档大小不得超过 32 MiB")
			return
		}
		var payload struct {
			RunID      string `json:"run_id"`
			JobID      string `json:"job_id"`
			Attempt    int    `json:"attempt"`
			Generation int64  `json:"generation"`
			MediaType  string `json:"media_type,omitempty"`
			Format     string `json:"format,omitempty"`
			TarBase64  string `json:"tar_base64"`
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if dec.Decode(&payload) != nil || dec.Decode(new(any)) != io.EOF {
			a.fail(c, http.StatusBadRequest, "INVALID_REQUEST", "请求格式无效或含未支持的字段")
			return
		}
		decoded, err := base64.StdEncoding.DecodeString(payload.TarBase64)
		if err != nil {
			a.fail(c, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "tar_base64 编码无效")
			return
		}
		in = application.StorePipelineArtifactInput{
			RunID: payload.RunID, JobID: payload.JobID, Attempt: payload.Attempt,
			Generation: payload.Generation, MediaType: payload.MediaType, Format: payload.Format,
		}
		tarBytes = decoded

	case strings.HasPrefix(ct, "multipart/form-data"):
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, application.MaxArtifactTarBytes+65536)
		if err := c.Request.ParseMultipartForm(application.MaxArtifactTarBytes + 65536); err != nil {
			a.fail(c, http.StatusRequestEntityTooLarge, "ARTIFACT_TOO_LARGE", "归档大小不得超过 32 MiB")
			return
		}
		if meta := c.PostForm("metadata"); meta != "" {
			dec := json.NewDecoder(strings.NewReader(meta))
			dec.DisallowUnknownFields()
			if dec.Decode(&in) != nil || dec.Decode(new(any)) != io.EOF {
				a.fail(c, http.StatusBadRequest, "INVALID_REQUEST", "metadata 格式无效")
				return
			}
		} else {
			attempt, _ := strconv.Atoi(c.PostForm("attempt"))
			generation, _ := strconv.ParseInt(c.PostForm("generation"), 10, 64)
			in = application.StorePipelineArtifactInput{
				RunID: c.PostForm("run_id"), JobID: c.PostForm("job_id"),
				Attempt: attempt, Generation: generation,
				MediaType: c.PostForm("media_type"), Format: c.PostForm("format"),
			}
		}
		fh, err := c.FormFile("artifact")
		if err != nil {
			fh, err = c.FormFile("file")
		}
		if err != nil {
			a.fail(c, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "缺少 artifact 文件字段")
			return
		}
		f, err := fh.Open()
		if err != nil {
			a.fail(c, http.StatusBadRequest, "INVALID_REQUEST", "无法读取上传文件")
			return
		}
		defer f.Close()
		tarBytes, err = io.ReadAll(io.LimitReader(f, application.MaxArtifactTarBytes+1))
		if err != nil {
			a.fail(c, http.StatusBadRequest, "INVALID_REQUEST", "读取归档失败")
			return
		}

	default:
		attempt, _ := strconv.Atoi(c.GetHeader("X-Saillet-Attempt"))
		generation, _ := strconv.ParseInt(c.GetHeader("X-Saillet-Generation"), 10, 64)
		in = application.StorePipelineArtifactInput{
			RunID: c.GetHeader("X-Saillet-Run-ID"), JobID: c.GetHeader("X-Saillet-Job-ID"),
			Attempt: attempt, Generation: generation,
			MediaType: c.GetHeader("X-Saillet-Media-Type"), Format: c.GetHeader("X-Saillet-Format"),
		}
		var err error
		tarBytes, err = io.ReadAll(io.LimitReader(c.Request.Body, application.MaxArtifactTarBytes+1))
		if err != nil {
			a.fail(c, http.StatusBadRequest, "INVALID_REQUEST", "读取归档失败")
			return
		}
	}

	art, err := application.StorePipelineArtifact(c.Request.Context(), a.DB, dataDir, cert, in, tarBytes)
	if err != nil {
		a.runnerExecError(c, err)
		return
	}
	a.ok(c, http.StatusCreated, art)
}

func (a *API) completeRunnerExecution(c *gin.Context, opts RunnerExecutionOptions) {
	cert, ok := a.executionProtocolPeer(c, opts)
	if !ok {
		return
	}
	var input application.CompleteRunnerExecutionInput
	if !a.bindPipeline(c, &input) {
		return
	}
	var result *application.CompleteRunnerExecutionResult
	err := a.DB.WithContext(c.Request.Context()).Transaction(func(tx *gorm.DB) error {
		var err error
		result, err = application.CompleteRunnerExecution(tx, cert, input)
		return err
	})
	if err != nil {
		var rErr *application.RunnerError
		if errors.As(err, &rErr) && rErr.Code == "STALE_GENERATION" {
			// Persist rejection audit event even though the domain transaction rolled back.
			if id, idErr := runnerpki.Identity(cert); idErr == nil {
				var step domain.PipelineV2Step
				projectID := ""
				if a.DB.Select("project_id").First(&step, "id = ?", input.JobID).Error == nil {
					projectID = step.ProjectID
				}
				_ = audit(a.DB, c, id, projectID, "runner.execution.stale_rejected", input.JobID, "denied")
			}
		}
		a.runnerExecError(c, err)
		return
	}
	a.ok(c, http.StatusOK, result)
}
