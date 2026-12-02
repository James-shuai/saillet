package transport

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"saillet/internal/application"
	"saillet/internal/domain"
)

func (a *API) registerMergeRequestRoutes(auth *gin.RouterGroup) {
	auth.GET("/repositories/:id/branch-rules", a.listBranchRules)
	auth.POST("/repositories/:id/branch-rules", a.createBranchRule)
	auth.GET("/repositories/:id/merge-requests", a.listMergeRequests)
	auth.POST("/repositories/:id/merge-requests", a.createMergeRequest)
	auth.GET("/merge-requests/:id", a.getMergeRequest)
	auth.POST("/merge-requests/:id/check", a.checkMergeRequest)
	auth.POST("/merge-requests/:id/reviews", a.submitMRReview)
	auth.POST("/merge-requests/:id/checks", a.reportMRCheck)
	auth.POST("/merge-requests/:id/merge", a.mergeMergeRequest)
	auth.POST("/merge-requests/:id/close", a.closeMergeRequest)
}

func mrAPIError(err error) error {
	var typed *application.MergeRequestError
	if !errors.As(err, &typed) {
		return err
	}
	status := 422
	switch typed.Code {
	case "NOT_FOUND", "REF_NOT_FOUND":
		status = 404
	case "FORBIDDEN":
		status = 403
	case "REVISION_REQUIRED", "REVISION_CONFLICT", "INVALID_STATE", "SHA_MOVED", "IDEMPOTENCY_CONFLICT", "CHANGES_REQUESTED", "APPROVAL_REQUIRED", "CHECKS_FAILED", "CHECKS_PENDING", "CHECKS_REQUIRED":
		status = 409
	case "GIT_UNAVAILABLE":
		status = 503
	}
	return problem(status, typed.Code, typed.Message)
}

func (a *API) mrRepository(c *gin.Context, action string) (*domain.GitRepository, bool) {
	var repo domain.GitRepository
	if a.DB.First(&repo, "id = ?", c.Param("id")).Error != nil {
		a.fail(c, 404, "NOT_FOUND", "仓库不存在或无权访问")
		return nil, false
	}
	if !a.guard(c, repo.ProjectID, action) {
		return nil, false
	}
	return &repo, true
}

func (a *API) mrByID(c *gin.Context, action string) (*domain.MergeRequest, bool) {
	var mr domain.MergeRequest
	if a.DB.First(&mr, "id = ?", c.Param("id")).Error != nil {
		a.fail(c, 404, "NOT_FOUND", "合并请求不存在或无权访问")
		return nil, false
	}
	if !a.guard(c, mr.ProjectID, action) {
		return nil, false
	}
	return &mr, true
}

func (a *API) mrRevision(c *gin.Context) (int64, bool) {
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

func (a *API) bindOptionalEmpty(c *gin.Context) bool {
	if c.Request.Body == nil {
		return true
	}
	raw, err := io.ReadAll(io.LimitReader(c.Request.Body, 65537))
	if err != nil || len(raw) > 65536 {
		a.fail(c, 400, "INVALID_REQUEST", "请求体过大或不可读")
		return false
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return true
	}
	var empty struct{}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&empty) != nil || dec.Decode(new(any)) != io.EOF {
		a.fail(c, 400, "INVALID_REQUEST", "请求格式无效或包含未知字段")
		return false
	}
	return true
}

func (a *API) mrTransaction(tx *gorm.DB, c *gin.Context, project, action string) error {
	var current domain.User
	if tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&current, "id = ?", user(c).ID).Error != nil || current.Status != "active" || current.MustChangePassword {
		return problem(401, "SESSION_EXPIRED", "账号状态已变更，请重新登录")
	}
	session, ok := c.MustGet("session").(domain.Session)
	var validSession int64
	if !ok || tx.Model(&domain.Session{}).Where("id = ? AND user_id = ? AND revoked_at IS NULL AND access_expires > ?", session.ID, current.ID, time.Now().UTC()).Count(&validSession).Error != nil || validSession != 1 {
		return problem(401, "SESSION_EXPIRED", "会话已失效，请重新登录")
	}
	if !application.Allowed(tx, a.Enforcer, current, project, action) {
		return problem(404, "NOT_FOUND", "资源不存在或无权访问")
	}
	return nil
}

// mrIdempotent reserves an Idempotency-Key before running Git-locked operations
// outside a SQLite transaction, then commits the response and audit event.
func (a *API) mrIdempotent(c *gin.Context, input any, projectID, auditAction string, fn func(key string) (any, int, string, error)) {
	key := c.GetHeader("Idempotency-Key")
	if len(key) < 8 || len(key) > 128 {
		a.fail(c, 400, "IDEMPOTENCY_KEY_REQUIRED", "请提供 8–128 字符的 Idempotency-Key")
		return
	}
	b, _ := json.Marshal(input)
	route := c.Request.Method + " " + c.Request.URL.Path
	hash := application.KeyedHash(a.RequestHashKey, string(b))

	var rec domain.IdempotencyRecord
	replayed := false
	err := a.DB.Transaction(func(tx *gorm.DB) error {
		rec = domain.IdempotencyRecord{
			ID:          uuid.NewString(),
			ActorID:     user(c).ID,
			Route:       route,
			Key:         key,
			RequestHash: hash,
			Response:    "",
			Status:      0,
			CreatedAt:   time.Now().UTC(),
		}
		res := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&rec)
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			rec = domain.IdempotencyRecord{}
			if e := tx.Where("actor_id = ? AND route = ? AND key = ?", user(c).ID, route, key).First(&rec).Error; e != nil {
				return e
			}
			if rec.RequestHash != hash {
				return problem(409, "IDEMPOTENCY_CONFLICT", "同一幂等键不能用于不同请求")
			}
			if rec.Status == 0 {
				return problem(409, "REQUEST_IN_PROGRESS", "相同幂等键请求正在处理中")
			}
			replayed = true
		}
		return nil
	})
	if err != nil {
		var p *apiError
		if errors.As(err, &p) {
			a.fail(c, p.Status, p.Code, p.Message)
		} else {
			a.fail(c, 503, "DATABASE_UNAVAILABLE", "请求处理暂不可用")
		}
		return
	}
	if replayed {
		c.Header("X-Idempotent-Replayed", "true")
		a.ok(c, rec.Status, json.RawMessage(rec.Response))
		return
	}

	data, status, targetID, opErr := fn(key)
	if opErr != nil {
		_ = a.DB.Where("id = ? AND status = 0", rec.ID).Delete(&domain.IdempotencyRecord{}).Error
		var p *apiError
		if errors.As(opErr, &p) {
			a.fail(c, p.Status, p.Code, p.Message)
		} else {
			a.fail(c, 409, "WRITE_CONFLICT", "操作失败，请刷新后重试")
		}
		return
	}
	encoded, encErr := json.Marshal(data)
	if encErr != nil {
		_ = a.DB.Where("id = ? AND status = 0", rec.ID).Delete(&domain.IdempotencyRecord{}).Error
		a.fail(c, 500, "INTERNAL_ERROR", "响应编码失败")
		return
	}
	saveErr := a.DB.Transaction(func(tx *gorm.DB) error {
		if e := tx.Model(&domain.IdempotencyRecord{}).Where("id = ?", rec.ID).Updates(map[string]any{
			"response": string(encoded),
			"status":   status,
		}).Error; e != nil {
			return e
		}
		return audit(tx, c, user(c).ID, projectID, auditAction, targetID, "succeeded")
	})
	if saveErr != nil {
		a.fail(c, 503, "DATABASE_UNAVAILABLE", "保存结果失败")
		return
	}
	a.ok(c, status, json.RawMessage(encoded))
}

func (a *API) listBranchRules(c *gin.Context) {
	repo, ok := a.mrRepository(c, "read")
	if !ok {
		return
	}
	rules, err := application.ListBranchRules(a.DB, repo.ProjectID, repo.ID)
	if err != nil {
		var p *apiError
		if errors.As(mrAPIError(err), &p) {
			a.fail(c, p.Status, p.Code, p.Message)
			return
		}
		a.fail(c, 503, "DATABASE_UNAVAILABLE", "分支规则暂不可用")
		return
	}
	a.ok(c, 200, list(rules))
}

func (a *API) createBranchRule(c *gin.Context) {
	repo, ok := a.mrRepository(c, "repo:protect")
	if !ok {
		return
	}
	var input struct {
		BranchPattern     string `json:"branch_pattern"`
		ProtectPush       *bool  `json:"protect_push"`
		AllowForcePush    *bool  `json:"allow_force_push"`
		AllowDelete       *bool  `json:"allow_delete"`
		RequiredApprovals *int   `json:"required_approvals"`
		RequireChecks     *bool  `json:"require_checks"`
	}
	if !a.bind(c, &input) {
		return
	}
	a.mutate(c, input, func(tx *gorm.DB) (any, int, error) {
		if err := a.mrTransaction(tx, c, repo.ProjectID, "repo:protect"); err != nil {
			return nil, 0, err
		}
		rule, err := application.CreateBranchRule(tx, application.CreateBranchRuleInput{
			ProjectID:         repo.ProjectID,
			RepositoryID:      repo.ID,
			BranchPattern:     input.BranchPattern,
			ProtectPush:       input.ProtectPush,
			AllowForcePush:    input.AllowForcePush,
			AllowDelete:       input.AllowDelete,
			RequiredApprovals: input.RequiredApprovals,
			RequireChecks:     input.RequireChecks,
			ActorID:           user(c).ID,
		})
		if err != nil {
			return nil, 0, mrAPIError(err)
		}
		return rule, 201, audit(tx, c, user(c).ID, repo.ProjectID, "branch_rule.create", rule.ID, "succeeded")
	})
}

func (a *API) listMergeRequests(c *gin.Context) {
	repo, ok := a.mrRepository(c, "read")
	if !ok {
		return
	}
	q := a.DB.Where("repository_id = ? AND project_id = ?", repo.ID, repo.ProjectID)
	if status := c.Query("status"); status != "" {
		switch status {
		case "open", "checking", "mergeable", "conflicted", "merged", "closed":
			q = q.Where("status = ?", status)
		default:
			a.fail(c, 422, "VALIDATION_FAILED", "无效的合并请求状态筛选")
			return
		}
	}
	if cursor := c.Query("cursor"); cursor != "" {
		num, err := strconv.ParseInt(cursor, 10, 64)
		if err != nil || num < 1 {
			a.fail(c, 422, "INVALID_CURSOR", "分页游标无效")
			return
		}
		q = q.Where("mr_number < ?", num)
	}
	items := []domain.MergeRequest{}
	if q.Order("mr_number DESC").Limit(101).Find(&items).Error != nil {
		a.fail(c, 503, "DATABASE_UNAVAILABLE", "合并请求列表暂不可用")
		return
	}
	next := ""
	if len(items) > 100 {
		next = strconv.FormatInt(items[99].MRNumber, 10)
		items = items[:100]
	}
	a.ok(c, 200, gin.H{"items": items, "next_cursor": next})
}

func (a *API) createMergeRequest(c *gin.Context) {
	repo, ok := a.mrRepository(c, "repo:write")
	if !ok {
		return
	}
	var input struct {
		Title        string `json:"title"`
		Description  string `json:"description"`
		SourceBranch string `json:"source_branch"`
		TargetBranch string `json:"target_branch"`
	}
	if !a.bind(c, &input) {
		return
	}
	a.mrIdempotent(c, input, repo.ProjectID, "mr.create", func(string) (any, int, string, error) {
		mr, err := application.CreateMergeRequest(c.Request.Context(), a.DB, a.DataDir, application.CreateMergeRequestInput{
			ProjectID:    repo.ProjectID,
			RepositoryID: repo.ID,
			Title:        input.Title,
			Description:  input.Description,
			SourceBranch: input.SourceBranch,
			TargetBranch: input.TargetBranch,
			AuthorID:     user(c).ID,
		})
		if err != nil {
			return nil, 0, "", mrAPIError(err)
		}
		return mr, 201, mr.ID, nil
	})
}

func (a *API) getMergeRequest(c *gin.Context) {
	mr, ok := a.mrByID(c, "read")
	if !ok {
		return
	}
	reviews := []domain.MRReview{}
	if a.DB.Where("mr_id = ? AND project_id = ?", mr.ID, mr.ProjectID).Order("created_at DESC, id DESC").Find(&reviews).Error != nil {
		a.fail(c, 503, "DATABASE_UNAVAILABLE", "审批记录暂不可用")
		return
	}
	checks := []domain.MRCheck{}
	if a.DB.Where("mr_id = ? AND project_id = ?", mr.ID, mr.ProjectID).Order("updated_at DESC, id DESC").Find(&checks).Error != nil {
		a.fail(c, 503, "DATABASE_UNAVAILABLE", "检查记录暂不可用")
		return
	}
	a.ok(c, 200, gin.H{"merge_request": mr, "reviews": reviews, "checks": checks})
}

func (a *API) checkMergeRequest(c *gin.Context) {
	mr, ok := a.mrByID(c, "repo:write")
	if !ok {
		return
	}
	if !a.bindOptionalEmpty(c) {
		return
	}
	a.mrIdempotent(c, gin.H{"mr_id": mr.ID, "action": "check"}, mr.ProjectID, "mr.check", func(string) (any, int, string, error) {
		updated, err := application.CheckMergeRequest(c.Request.Context(), a.DB, a.DataDir, mr.ID, user(c).ID)
		if err != nil {
			return nil, 0, "", mrAPIError(err)
		}
		return updated, 200, updated.ID, nil
	})
}

func (a *API) submitMRReview(c *gin.Context) {
	mr, ok := a.mrByID(c, "repo:write")
	if !ok {
		return
	}
	var input struct {
		Decision string `json:"decision"`
		Comment  string `json:"comment"`
	}
	if !a.bind(c, &input) {
		return
	}
	a.mutate(c, input, func(tx *gorm.DB) (any, int, error) {
		if err := a.mrTransaction(tx, c, mr.ProjectID, "repo:write"); err != nil {
			return nil, 0, err
		}
		review, err := application.SubmitMRReview(tx, application.SubmitMRReviewInput{
			ProjectID:  mr.ProjectID,
			MRID:       mr.ID,
			ReviewerID: user(c).ID,
			Decision:   input.Decision,
			Comment:    input.Comment,
		})
		if err != nil {
			return nil, 0, mrAPIError(err)
		}
		return review, 201, audit(tx, c, user(c).ID, mr.ProjectID, "mr.review", mr.ID, "succeeded")
	})
}

func (a *API) reportMRCheck(c *gin.Context) {
	mr, ok := a.mrByID(c, "repo:write")
	if !ok {
		return
	}
	var input struct {
		Name          string `json:"name"`
		Status        string `json:"status"`
		SourceHeadSHA string `json:"source_head_sha"`
		TargetBaseSHA string `json:"target_base_sha"`
		CandidateSHA  string `json:"candidate_sha"`
	}
	if !a.bind(c, &input) {
		return
	}
	a.mutate(c, input, func(tx *gorm.DB) (any, int, error) {
		if err := a.mrTransaction(tx, c, mr.ProjectID, "repo:write"); err != nil {
			return nil, 0, err
		}
		check, err := application.ReportMRCheck(tx, application.ReportMRCheckInput{
			ProjectID:     mr.ProjectID,
			MRID:          mr.ID,
			ActorID:       user(c).ID,
			Name:          input.Name,
			Status:        input.Status,
			SourceHeadSHA: input.SourceHeadSHA,
			TargetBaseSHA: input.TargetBaseSHA,
			CandidateSHA:  input.CandidateSHA,
		})
		if err != nil {
			return nil, 0, mrAPIError(err)
		}
		return check, 200, audit(tx, c, user(c).ID, mr.ProjectID, "mr.check.report", mr.ID, "succeeded")
	})
}

func (a *API) mergeMergeRequest(c *gin.Context) {
	mr, ok := a.mrByID(c, "repo:protect")
	if !ok {
		return
	}
	role := a.gitProjectRole(user(c), mr.ProjectID)
	if role != "system_admin" && role != "project_owner" && role != "maintainer" && role != "developer" && role != "reporter" {
		_ = audit(a.DB, c, user(c).ID, mr.ProjectID, "mr.merge", mr.ID, "denied")
		a.fail(c, 403, "FORBIDDEN", "只有项目成员或系统管理员可以合并")
		return
	}
	revision, ok := a.mrRevision(c)
	if !ok {
		return
	}
	if !a.bindOptionalEmpty(c) {
		return
	}
	a.mrIdempotent(c, gin.H{"mr_id": mr.ID, "revision": revision}, mr.ProjectID, "mr.merge", func(key string) (any, int, string, error) {
		merged, err := application.MergeMergeRequest(c.Request.Context(), a.DB, a.DataDir, application.MergeMergeRequestInput{
			ProjectID:      mr.ProjectID,
			MRID:           mr.ID,
			ActorID:        user(c).ID,
			Revision:       revision,
			IdempotencyKey: key,
		})
		if err != nil {
			return nil, 0, "", mrAPIError(err)
		}
		return merged, 200, merged.ID, nil
	})
}

func (a *API) closeMergeRequest(c *gin.Context) {
	mr, ok := a.mrByID(c, "repo:write")
	if !ok {
		return
	}
	revision, ok := a.mrRevision(c)
	if !ok {
		return
	}
	if !a.bindOptionalEmpty(c) {
		return
	}
	a.mutate(c, gin.H{"mr_id": mr.ID, "revision": revision}, func(tx *gorm.DB) (any, int, error) {
		if err := a.mrTransaction(tx, c, mr.ProjectID, "repo:write"); err != nil {
			return nil, 0, err
		}
		closed, err := application.CloseMergeRequest(tx, application.CloseMergeRequestInput{
			ProjectID: mr.ProjectID,
			MRID:      mr.ID,
			ActorID:   user(c).ID,
			Revision:  revision,
		})
		if err != nil {
			return nil, 0, mrAPIError(err)
		}
		return closed, 200, audit(tx, c, user(c).ID, mr.ProjectID, "mr.close", mr.ID, "succeeded")
	})
}
