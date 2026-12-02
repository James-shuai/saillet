package transport

import (
	"encoding/json"
	"errors"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"saillet/internal/application"
	"saillet/internal/domain"
)

func (a *API) registerPipelineRoutes(auth *gin.RouterGroup) {
	auth.GET("/projects/:id/pipelines", a.pipelines)
	auth.POST("/projects/:id/pipelines", a.createPipeline)
	auth.GET("/pipelines/:id", a.pipeline)
	auth.DELETE("/pipelines/:id", a.deletePipeline)
	auth.GET("/pipelines/:id/versions", a.pipelineVersions)
	auth.POST("/pipelines/:id/versions", a.publishPipelineVersion)
	auth.GET("/pipeline-versions/:id", a.pipelineVersion)
	auth.GET("/pipelines/:id/runs", a.pipelineRuns)
	auth.POST("/pipelines/:id/runs", a.queuePipelineRun)
	auth.GET("/projects/:id/runs", a.projectPipelineRuns)
	auth.GET("/runs/:id", a.pipelineRun)
	auth.POST("/runs/:id/cancel", a.cancelPipelineRun)
	auth.POST("/runs/:id/retry", a.retryPipelineRun)
}

// Definitions and commands have a deliberately closed schema. Unknown fields
// must not silently turn an unsupported execution or secret option into a run.
func (a *API) bindPipeline(c *gin.Context, input any) bool {
	decoder := json.NewDecoder(c.Request.Body)
	decoder.DisallowUnknownFields()
	if decoder.Decode(input) != nil || decoder.Decode(new(any)) != io.EOF {
		a.fail(c, 400, "INVALID_REQUEST", "请求格式无效或含未支持的字段")
		return false
	}
	return true
}
func (a *API) pipelineProject(c *gin.Context, project, action string) bool {
	if !a.guard(c, project, action) {
		return false
	}
	var count int64
	if a.DB.Model(&domain.Project{}).Where("id = ?", project).Count(&count).Error != nil || count != 1 {
		a.fail(c, 404, "NOT_FOUND", "项目不存在或无权访问")
		return false
	}
	return true
}
func (a *API) pipelineTransaction(tx *gorm.DB, c *gin.Context, project, action string) error {
	var current domain.User
	if tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&current, "id = ?", user(c).ID).Error != nil || current.Status != "active" || current.MustChangePassword {
		return problem(401, "SESSION_EXPIRED", "账号状态已变更，请重新登录")
	}
	session, ok := c.MustGet("session").(domain.Session)
	var validSession int64
	if !ok || tx.Model(&domain.Session{}).Where("id = ? AND user_id = ? AND revoked_at IS NULL AND access_expires > ?", session.ID, current.ID, time.Now().UTC()).Count(&validSession).Error != nil || validSession != 1 {
		return problem(401, "SESSION_EXPIRED", "会话已失效，请重新登录")
	}
	var count int64
	if tx.Model(&domain.Project{}).Where("id = ?", project).Count(&count).Error != nil || count != 1 || !application.Allowed(tx, a.Enforcer, current, project, action) {
		return problem(404, "NOT_FOUND", "项目不存在或无权访问")
	}
	return nil
}
func pipelineAPIError(err error) error {
	var typed *application.PipelineError
	if !errors.As(err, &typed) {
		return err
	}
	status := 422
	switch typed.Code {
	case "NOT_FOUND":
		status = 404
	case "REVISION_CONFLICT", "INVALID_STATE":
		status = 409
	}
	return problem(status, typed.Code, typed.Message)
}
func (a *API) pipelineRevision(c *gin.Context) (int64, bool) {
	raw := strings.TrimSpace(c.GetHeader("If-Match"))
	if len(raw) >= 2 && raw[0] == '"' && raw[len(raw)-1] == '"' {
		raw = raw[1 : len(raw)-1]
	}
	revision, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || revision < 1 || strconv.FormatInt(revision, 10) != raw {
		a.fail(c, 409, "REVISION_REQUIRED", "请提供当前版本 If-Match")
		return 0, false
	}
	return revision, true
}
func (a *API) pipelineByID(c *gin.Context, action string) (domain.PipelineDefinition, bool) {
	var item domain.PipelineDefinition
	if a.DB.First(&item, "id = ?", c.Param("id")).Error != nil {
		a.fail(c, 404, "NOT_FOUND", "流水线不存在或无权访问")
		return item, false
	}
	return item, a.pipelineProject(c, item.ProjectID, action)
}
func (a *API) runByID(c *gin.Context, action string) (domain.PipelineRun, bool) {
	var item domain.PipelineRun
	if a.DB.First(&item, "id = ?", c.Param("id")).Error != nil {
		a.fail(c, 404, "NOT_FOUND", "运行不存在或无权访问")
		return item, false
	}
	return item, a.pipelineProject(c, item.ProjectID, action)
}
func (a *API) pipelines(c *gin.Context) {
	project := c.Param("id")
	if !a.pipelineProject(c, project, "read") {
		return
	}
	query := a.DB.Where("project_id = ?", project).Order("id")
	if cursor := c.Query("cursor"); cursor != "" {
		query = query.Where("id > ?", cursor)
	}
	items := []domain.PipelineDefinition{}
	if query.Limit(101).Find(&items).Error != nil {
		a.fail(c, 503, "DATABASE_UNAVAILABLE", "流水线暂不可用")
		return
	}
	next := ""
	if len(items) > 100 {
		next = items[99].ID
		items = items[:100]
	}
	a.ok(c, 200, gin.H{"items": items, "next_cursor": next})
}
func (a *API) createPipeline(c *gin.Context) {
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
		pipeline, version, err := application.CreatePipeline(tx, application.CreatePipelineInput{ProjectID: project, Name: input.Name, RepositoryID: input.RepositoryID, ActorID: user(c).ID, Definition: input.Definition})
		if err != nil {
			return nil, 0, pipelineAPIError(err)
		}
		return gin.H{"pipeline": pipeline, "version": version}, 201, audit(tx, c, user(c).ID, project, "pipeline.create", pipeline.ID, "succeeded")
	})
}
func (a *API) pipeline(c *gin.Context) {
	item, ok := a.pipelineByID(c, "read")
	if !ok {
		return
	}
	var version domain.PipelineVersion
	err := a.DB.First(&version, "pipeline_id = ? AND project_id = ? AND version = ?", item.ID, item.ProjectID, item.LatestVersion).Error
	if err == nil {
		a.ok(c, 200, gin.H{"pipeline": item, "latest_version": version})
		return
	}
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		a.fail(c, 503, "DATABASE_UNAVAILABLE", "流水线版本暂不可用")
		return
	}
	var v2Version domain.PipelineV2Version
	if a.DB.First(&v2Version, "pipeline_id = ? AND project_id = ? AND version = ?", item.ID, item.ProjectID, item.LatestVersion).Error != nil {
		a.fail(c, 503, "DATABASE_UNAVAILABLE", "流水线版本暂不可用")
		return
	}
	a.ok(c, 200, gin.H{"pipeline": item, "latest_version": v2Version})
}
func (a *API) pipelineVersions(c *gin.Context) {
	item, ok := a.pipelineByID(c, "read")
	if !ok {
		return
	}
	var cursorVersion int64
	if cursor := c.Query("cursor"); cursor != "" {
		version, err := strconv.ParseInt(cursor, 10, 64)
		if err != nil || version < 1 {
			a.fail(c, 422, "INVALID_CURSOR", "版本分页游标无效")
			return
		}
		cursorVersion = version
	}
	query := a.DB.Where("pipeline_id = ? AND project_id = ?", item.ID, item.ProjectID).Order("version DESC")
	if cursorVersion > 0 {
		query = query.Where("version < ?", cursorVersion)
	}
	items := []domain.PipelineVersion{}
	if query.Limit(101).Find(&items).Error != nil {
		a.fail(c, 503, "DATABASE_UNAVAILABLE", "流水线版本暂不可用")
		return
	}
	if len(items) > 0 {
		next := ""
		if len(items) > 100 {
			next = strconv.FormatInt(items[99].Version, 10)
			items = items[:100]
		}
		a.ok(c, 200, gin.H{"items": items, "next_cursor": next})
		return
	}
	v2Query := a.DB.Where("pipeline_id = ? AND project_id = ?", item.ID, item.ProjectID).Order("version DESC")
	if cursorVersion > 0 {
		v2Query = v2Query.Where("version < ?", cursorVersion)
	}
	v2Items := []domain.PipelineV2Version{}
	if v2Query.Limit(101).Find(&v2Items).Error != nil {
		a.fail(c, 503, "DATABASE_UNAVAILABLE", "流水线版本暂不可用")
		return
	}
	next := ""
	if len(v2Items) > 100 {
		next = strconv.FormatInt(v2Items[99].Version, 10)
		v2Items = v2Items[:100]
	}
	a.ok(c, 200, gin.H{"items": v2Items, "next_cursor": next})
}
func (a *API) publishPipelineVersion(c *gin.Context) {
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
		pipeline, version, err := application.PublishPipelineVersion(tx, application.PublishPipelineVersionInput{ProjectID: item.ProjectID, PipelineID: item.ID, ActorID: user(c).ID, Revision: revision, Definition: input.Definition})
		if err != nil {
			return nil, 0, pipelineAPIError(err)
		}
		return gin.H{"pipeline": pipeline, "version": version}, 201, audit(tx, c, user(c).ID, item.ProjectID, "pipeline.version.publish", version.ID, "succeeded")
	})
}
func (a *API) pipelineVersion(c *gin.Context) {
	var version domain.PipelineVersion
	err := a.DB.First(&version, "id = ?", c.Param("id")).Error
	if err == nil {
		if !a.pipelineProject(c, version.ProjectID, "read") {
			return
		}
		a.ok(c, 200, version)
		return
	}
	if errors.Is(err, gorm.ErrRecordNotFound) {
		var v2Version domain.PipelineV2Version
		if a.DB.First(&v2Version, "id = ?", c.Param("id")).Error == nil {
			if !a.pipelineProject(c, v2Version.ProjectID, "read") {
				return
			}
			a.ok(c, 200, v2Version)
			return
		}
	}
	a.fail(c, 404, "NOT_FOUND", "流水线版本不存在或无权访问")
}

type pipelineRunListItem struct {
	domain.PipelineRun
	SchemaVersion int `json:"schema_version"`
}

func v2RunAsListItem(r domain.PipelineV2Run) pipelineRunListItem {
	return pipelineRunListItem{
		PipelineRun: domain.PipelineRun{
			ID:                r.ID,
			ProjectID:         r.ProjectID,
			PipelineID:        r.PipelineID,
			PipelineVersionID: r.PipelineVersionID,
			Version:           r.Version,
			RepositoryID:      r.RepositoryID,
			SourceRef:         r.SourceRef,
			CommitSHA:         r.CommitSHA,
			DefinitionHash:    r.DefinitionHash,
			InputHash:         r.InputHash,
			Status:            r.Status,
			RequestedBy:       r.RequestedBy,
			RetryOf:           r.RetryOf,
			Revision:          r.Revision,
			QueueReason:       r.QueueReason,
			CreatedAt:         r.CreatedAt,
			UpdatedAt:         r.UpdatedAt,
			CanceledAt:        r.CanceledAt,
		},
		SchemaVersion: 2,
	}
}

func (a *API) pipelineRuns(c *gin.Context) {
	pipeline, ok := a.pipelineByID(c, "read")
	if !ok {
		return
	}
	a.listPipelineRuns(c, pipeline.ProjectID, pipeline.ID)
}
func (a *API) projectPipelineRuns(c *gin.Context) {
	project := c.Param("id")
	if !a.pipelineProject(c, project, "read") {
		return
	}
	a.listPipelineRuns(c, project, "")
}
func (a *API) listPipelineRuns(c *gin.Context, project, pipeline string) {
	var hasAnchor bool
	var anchorCreatedAt time.Time
	var anchorID string
	if cursor := c.Query("cursor"); cursor != "" {
		var v1Anchor domain.PipelineRun
		v1AnchorQuery := a.DB.Where("id = ? AND project_id = ?", cursor, project)
		if pipeline != "" {
			v1AnchorQuery = v1AnchorQuery.Where("pipeline_id = ?", pipeline)
		}
		if v1AnchorQuery.First(&v1Anchor).Error == nil {
			hasAnchor, anchorCreatedAt, anchorID = true, v1Anchor.CreatedAt, v1Anchor.ID
		} else {
			var v2Anchor domain.PipelineV2Run
			v2AnchorQuery := a.DB.Where("id = ? AND project_id = ?", cursor, project)
			if pipeline != "" {
				v2AnchorQuery = v2AnchorQuery.Where("pipeline_id = ?", pipeline)
			}
			if v2AnchorQuery.First(&v2Anchor).Error == nil {
				hasAnchor, anchorCreatedAt, anchorID = true, v2Anchor.CreatedAt, v2Anchor.ID
			}
		}
		if !hasAnchor {
			a.fail(c, 422, "INVALID_CURSOR", "运行分页游标无效")
			return
		}
	}

	buildQuery := func(q *gorm.DB) *gorm.DB {
		q = q.Where("project_id = ?", project)
		if pipeline != "" {
			q = q.Where("pipeline_id = ?", pipeline)
		}
		if hasAnchor {
			q = q.Where("created_at < ? OR (created_at = ? AND id < ?)", anchorCreatedAt, anchorCreatedAt, anchorID)
		}
		return q.Order("created_at DESC, id DESC").Limit(101)
	}

	v1Items := []domain.PipelineRun{}
	if buildQuery(a.DB.Model(&domain.PipelineRun{})).Find(&v1Items).Error != nil {
		a.fail(c, 503, "DATABASE_UNAVAILABLE", "运行记录暂不可用")
		return
	}
	v2Items := []domain.PipelineV2Run{}
	if buildQuery(a.DB.Model(&domain.PipelineV2Run{})).Find(&v2Items).Error != nil {
		a.fail(c, 503, "DATABASE_UNAVAILABLE", "运行记录暂不可用")
		return
	}

	combined := make([]pipelineRunListItem, 0, len(v1Items)+len(v2Items))
	for _, r := range v1Items {
		combined = append(combined, pipelineRunListItem{PipelineRun: r, SchemaVersion: 1})
	}
	for _, r := range v2Items {
		combined = append(combined, v2RunAsListItem(r))
	}
	sort.Slice(combined, func(i, j int) bool {
		if !combined[i].CreatedAt.Equal(combined[j].CreatedAt) {
			return combined[i].CreatedAt.After(combined[j].CreatedAt)
		}
		return combined[i].ID > combined[j].ID
	})

	next := ""
	if len(combined) > 100 {
		next = combined[99].ID
		combined = combined[:100]
	}
	a.ok(c, 200, gin.H{"items": combined, "next_cursor": next})
}

// Preserve the published node order across trigger responses and subsequent reads.
func orderedPipelineSteps(db *gorm.DB, run domain.PipelineRun) ([]domain.PipelineJob, error) {
	var version domain.PipelineVersion
	if err := db.First(&version, "id = ? AND project_id = ? AND pipeline_id = ?", run.PipelineVersionID, run.ProjectID, run.PipelineID).Error; err != nil {
		return nil, err
	}
	steps := []domain.PipelineJob{}
	if err := db.Where("run_id = ? AND project_id = ?", run.ID, run.ProjectID).Find(&steps).Error; err != nil {
		return nil, err
	}
	positions := map[string]int{}
	for index, step := range version.Definition.Steps {
		positions[step.ID] = index
	}
	sort.SliceStable(steps, func(i, j int) bool { return positions[steps[i].StepID] < positions[steps[j].StepID] })
	return steps, nil
}

func (a *API) pipelineRun(c *gin.Context) {
	var run domain.PipelineRun
	err := a.DB.First(&run, "id = ?", c.Param("id")).Error
	if err == nil {
		if !a.pipelineProject(c, run.ProjectID, "read") {
			return
		}
		steps, stepErr := orderedPipelineSteps(a.DB, run)
		if stepErr != nil {
			a.fail(c, 503, "DATABASE_UNAVAILABLE", "运行步骤暂不可用")
			return
		}
		a.ok(c, 200, gin.H{"run": run, "steps": steps, "schema_version": 1})
		return
	}
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		a.fail(c, 503, "DATABASE_UNAVAILABLE", "运行暂不可用")
		return
	}
	var v2Run domain.PipelineV2Run
	if v2Err := a.DB.First(&v2Run, "id = ?", c.Param("id")).Error; v2Err != nil {
		if errors.Is(v2Err, gorm.ErrRecordNotFound) {
			a.fail(c, 404, "NOT_FOUND", "运行不存在或无权访问")
			return
		}
		a.fail(c, 503, "DATABASE_UNAVAILABLE", "运行暂不可用")
		return
	}
	if !a.pipelineProject(c, v2Run.ProjectID, "read") {
		return
	}
	v2Steps, stepErr := orderedPipelineV2Steps(a.DB, v2Run)
	if stepErr != nil {
		a.fail(c, 503, "DATABASE_UNAVAILABLE", "运行步骤暂不可用")
		return
	}
	a.ok(c, 200, gin.H{"run": v2Run, "steps": v2Steps, "schema_version": 2})
}

// A replay is historical queue evidence. Reauthorize before looking it up, then
// avoid resolving a moving/deleted branch again for a command already stored.
func (a *API) replayPipelineCommand(c *gin.Context, input any) bool {
	key := c.GetHeader("Idempotency-Key")
	if len(key) < 8 || len(key) > 128 {
		return false
	}
	var record domain.IdempotencyRecord
	if a.DB.Where("actor_id = ? AND route = ? AND key = ?", user(c).ID, c.Request.Method+" "+c.Request.URL.Path, key).First(&record).Error != nil {
		return false
	}
	encoded, _ := json.Marshal(input)
	if record.RequestHash != application.KeyedHash(a.RequestHashKey, string(encoded)) {
		a.fail(c, 409, "IDEMPOTENCY_CONFLICT", "同一幂等键不能用于不同请求")
		return true
	}
	c.Header("X-Idempotent-Replayed", "true")
	a.ok(c, record.Status, json.RawMessage(record.Response))
	return true
}
func (a *API) queuePipelineRun(c *gin.Context) {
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
	var version domain.PipelineVersion
	var repository domain.GitRepository
	if a.DB.First(&version, "id = ? AND pipeline_id = ? AND project_id = ?", input.VersionID, pipeline.ID, pipeline.ProjectID).Error != nil || a.DB.First(&repository, "id = ? AND project_id = ?", pipeline.RepositoryID, pipeline.ProjectID).Error != nil {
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
		run, steps, err := application.QueuePipelineRun(tx, application.QueuePipelineRunInput{ProjectID: pipeline.ProjectID, PipelineID: pipeline.ID, PipelineVersionID: version.ID, RepositoryID: repository.ID, SourceRef: input.Ref, CommitSHA: commit, ActorID: user(c).ID, RequestID: c.GetString("request_id")})
		if err != nil {
			return nil, 0, pipelineAPIError(err)
		}
		return gin.H{"run": run, "steps": steps}, 202, audit(tx, c, user(c).ID, pipeline.ProjectID, "pipeline.run.queue", run.ID, "pending")
	})
}
func (a *API) pipelineCanCancel(db *gorm.DB, current domain.User, run domain.PipelineRun) bool {
	if application.Allowed(db, a.Enforcer, current, run.ProjectID, "pipeline:manage") && application.Allowed(db, a.Enforcer, current, run.ProjectID, "build:cancel") {
		return true
	}
	return current.ID == run.RequestedBy && application.Allowed(db, a.Enforcer, current, run.ProjectID, "build:trigger") && application.Allowed(db, a.Enforcer, current, run.ProjectID, "build:cancel")
}
func (a *API) cancelPipelineRun(c *gin.Context) {
	run, ok := a.runByID(c, "read")
	if !ok {
		return
	}
	if !a.pipelineCanCancel(a.DB, user(c), run) {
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
		if tx.First(&current, "id = ?", user(c).ID).Error != nil || !a.pipelineCanCancel(tx, current, run) {
			return nil, 0, problem(404, "NOT_FOUND", "运行不存在或无权取消")
		}
		canceled, err := application.CancelPipelineRun(tx, application.CancelPipelineRunInput{ProjectID: run.ProjectID, RunID: run.ID, ActorID: user(c).ID, RequestID: c.GetString("request_id"), Revision: revision})
		if err != nil {
			return nil, 0, pipelineAPIError(err)
		}
		steps, err := orderedPipelineSteps(tx, *canceled)
		if err != nil {
			return nil, 0, err
		}
		return gin.H{"run": canceled, "steps": steps}, 200, audit(tx, c, user(c).ID, run.ProjectID, "pipeline.run.cancel", run.ID, "succeeded")
	})
}
func (a *API) retryPipelineRun(c *gin.Context) {
	run, ok := a.runByID(c, "build:trigger")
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
		retried, steps, err := application.RetryPipelineRun(tx, application.RetryPipelineRunInput{ProjectID: run.ProjectID, RunID: run.ID, ActorID: user(c).ID, RequestID: c.GetString("request_id")})
		if err != nil {
			return nil, 0, pipelineAPIError(err)
		}
		return gin.H{"run": retried, "steps": steps}, 202, audit(tx, c, user(c).ID, run.ProjectID, "pipeline.run.retry", retried.ID, "pending")
	})
}

func (a *API) deletePipeline(c *gin.Context) {
	item, ok := a.pipelineByID(c, "pipeline:manage")
	if !ok {
		return
	}
	a.mutate(c, gin.H{"pipeline_id": item.ID}, func(tx *gorm.DB) (any, int, error) {
		if err := a.pipelineTransaction(tx, c, item.ProjectID, "pipeline:manage"); err != nil {
			return nil, 0, err
		}
		var activeV2 int64
		if err := tx.Model(&domain.PipelineV2Run{}).Where("pipeline_id = ? AND status = ?", item.ID, domain.RunRunning).Count(&activeV2).Error; err != nil {
			return nil, 0, err
		}
		var activeV1 int64
		if err := tx.Model(&domain.PipelineRun{}).Where("pipeline_id = ? AND status = ?", item.ID, domain.RunRunning).Count(&activeV1).Error; err != nil {
			return nil, 0, err
		}
		if activeV2 > 0 || activeV1 > 0 {
			return nil, 0, problem(409, "INVALID_STATE", "流水线仍有正在执行中的运行实例，请先取消后再删除")
		}

		var v2RunIDs []string
		_ = tx.Model(&domain.PipelineV2Run{}).Where("pipeline_id = ?", item.ID).Pluck("id", &v2RunIDs).Error
		if len(v2RunIDs) > 0 {
			_ = tx.Where("run_id IN ?", v2RunIDs).Delete(&domain.RunnerExecution{}).Error
			_ = tx.Where("run_id IN ?", v2RunIDs).Delete(&domain.PipelineApproval{}).Error
			_ = tx.Where("run_id IN ?", v2RunIDs).Delete(&domain.PipelineArtifact{}).Error
			_ = tx.Where("run_id IN ?", v2RunIDs).Delete(&domain.PipelineLogSegment{}).Error
			_ = tx.Where("run_id IN ?", v2RunIDs).Delete(&domain.PipelineV2Step{}).Error
			_ = tx.Where("run_id IN ?", v2RunIDs).Delete(&domain.RunnerLease{}).Error
		}
		_ = tx.Where("pipeline_id = ?", item.ID).Delete(&domain.PipelineV2Run{}).Error
		_ = tx.Where("pipeline_id = ?", item.ID).Delete(&domain.PipelineV2Version{}).Error

		var v1RunIDs []string
		_ = tx.Model(&domain.PipelineRun{}).Where("pipeline_id = ?", item.ID).Pluck("id", &v1RunIDs).Error
		if len(v1RunIDs) > 0 {
			_ = tx.Where("run_id IN ?", v1RunIDs).Delete(&domain.PipelineJob{}).Error
			_ = tx.Where("run_id IN ?", v1RunIDs).Delete(&domain.RunnerLease{}).Error
		}
		_ = tx.Where("pipeline_id = ?", item.ID).Delete(&domain.PipelineRun{}).Error
		_ = tx.Where("pipeline_id = ?", item.ID).Delete(&domain.PipelineVersion{}).Error
		if err := tx.Where("id = ?", item.ID).Delete(&domain.PipelineDefinition{}).Error; err != nil {
			return nil, 0, err
		}
		return gin.H{"deleted_id": item.ID, "name": item.Name}, 200, audit(tx, c, user(c).ID, item.ProjectID, "pipeline.delete", item.ID, "succeeded")
	})
}
