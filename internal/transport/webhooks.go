package transport

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"saillet/internal/application"
	"saillet/internal/domain"
)

func (a *API) registerWebhookRoutes(r *gin.Engine, auth *gin.RouterGroup) {
	auth.GET("/projects/:id/webhooks", a.webhooks)
	auth.POST("/projects/:id/webhooks", a.createWebhook)
	auth.POST("/webhooks-config/:id/revoke", a.revokeWebhook)
	auth.GET("/projects/:id/event-inbox", a.eventInbox)
	auth.POST("/event-inbox/:id/replay", a.replayEventInbox)

	// Inbound provider delivery endpoint relies on per-registration signature/token
	// verification rather than browser cookies or Origin/CSRF checks.
	r.POST("/api/v1/webhooks/:provider/:registration_id", a.receiveWebhook)
}

func (a *API) webhookProject(c *gin.Context, projectID, action string) bool {
	if !a.guard(c, projectID, action) {
		return false
	}
	var count int64
	if a.DB.Model(&domain.Project{}).Where("id = ?", projectID).Count(&count).Error != nil || count != 1 {
		a.fail(c, http.StatusNotFound, "NOT_FOUND", "项目不存在或无权访问")
		return false
	}
	return true
}

func (a *API) webhookTransaction(tx *gorm.DB, c *gin.Context, projectID, action string) error {
	var current domain.User
	if tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&current, "id = ?", user(c).ID).Error != nil || current.Status != "active" || current.MustChangePassword {
		return problem(http.StatusUnauthorized, "SESSION_EXPIRED", "账号状态已变更，请重新登录")
	}
	session, ok := c.MustGet("session").(domain.Session)
	var validSession int64
	if !ok || tx.Model(&domain.Session{}).Where("id = ? AND user_id = ? AND revoked_at IS NULL AND access_expires > ?", session.ID, current.ID, time.Now().UTC()).Count(&validSession).Error != nil || validSession != 1 {
		return problem(http.StatusUnauthorized, "SESSION_EXPIRED", "会话已失效，请重新登录")
	}
	var count int64
	if tx.Model(&domain.Project{}).Where("id = ?", projectID).Count(&count).Error != nil || count != 1 || !application.Allowed(tx, a.Enforcer, current, projectID, action) {
		return problem(http.StatusNotFound, "NOT_FOUND", "项目不存在或无权访问")
	}
	return nil
}

func webhookAPIError(err error) error {
	if errors.Is(err, application.ErrSecretUnavailable) {
		return problem(http.StatusServiceUnavailable, "SECRET_VAULT_UNAVAILABLE", "外部凭证加密未配置")
	}
	var we *application.WebhookError
	if errors.As(err, &we) {
		status := http.StatusUnprocessableEntity
		switch we.Code {
		case "NOT_FOUND":
			status = http.StatusNotFound
		case "INVALID_SIGNATURE":
			status = http.StatusUnauthorized
		case "INVALID_STATE", "ALREADY_DISPATCHED":
			status = http.StatusConflict
		}
		return problem(status, we.Code, we.Message)
	}
	var pe *application.PipelineError
	if errors.As(err, &pe) {
		return pipelineAPIError(err)
	}
	return err
}

func (a *API) bindWebhookOptionalEmpty(c *gin.Context) bool {
	if c.Request.Body == nil {
		return true
	}
	var empty struct{}
	dec := json.NewDecoder(c.Request.Body)
	dec.DisallowUnknownFields()
	err := dec.Decode(&empty)
	if errors.Is(err, io.EOF) {
		return true
	}
	if err != nil || dec.Decode(new(any)) != io.EOF {
		a.fail(c, http.StatusBadRequest, "INVALID_REQUEST", "请求格式无效或包含未知字段")
		return false
	}
	return true
}

func (a *API) webhooks(c *gin.Context) {
	projectID := c.Param("id")
	if !a.webhookProject(c, projectID, "read") {
		return
	}
	q := a.DB.Where("project_id = ?", projectID).Order("id")
	if cursor := c.Query("cursor"); cursor != "" {
		q = q.Where("id > ?", cursor)
	}
	items := []domain.WebhookRegistration{}
	if q.Limit(101).Find(&items).Error != nil {
		a.fail(c, http.StatusServiceUnavailable, "DATABASE_UNAVAILABLE", "Webhook 配置暂不可用")
		return
	}
	next := ""
	if len(items) > 100 {
		next = items[99].ID
		items = items[:100]
	}
	a.ok(c, http.StatusOK, gin.H{"items": items, "next_cursor": next})
}

func (a *API) createWebhook(c *gin.Context) {
	projectID := c.Param("id")
	if !a.webhookProject(c, projectID, "integration:manage") {
		return
	}
	if a.SecretVault == nil {
		a.fail(c, http.StatusServiceUnavailable, "SECRET_VAULT_UNAVAILABLE", "外部凭证加密未配置，请由管理员初始化主密钥文件并重启服务")
		return
	}
	var in struct {
		Provider      string `json:"provider"`
		RepositoryID  string `json:"repository_id"`
		IntegrationID string `json:"integration_id"`
		PipelineID    string `json:"pipeline_id"`
		TargetRef     string `json:"target_ref"`
		Secret        string `json:"secret"`
	}
	if !a.bind(c, &in) {
		return
	}
	key := c.GetHeader("Idempotency-Key")
	if len(key) < 8 || len(key) > 128 {
		a.fail(c, http.StatusBadRequest, "IDEMPOTENCY_KEY_REQUIRED", "请提供 8–128 字符的 Idempotency-Key")
		return
	}
	encodedInput, _ := json.Marshal(in)
	requestHash := application.KeyedHash(a.RequestHashKey, string(encodedInput))
	route := c.Request.Method + " " + c.Request.URL.Path

	var reg domain.WebhookRegistration
	webhookSecret := ""
	replayed := false

	// Store only registration metadata in idempotency_records so webhook_secret
	// is never persisted in plaintext and never re-exposed on idempotent replays.
	err := a.DB.Transaction(func(tx *gorm.DB) error {
		if err := a.webhookTransaction(tx, c, projectID, "integration:manage"); err != nil {
			return err
		}
		now := time.Now().UTC()
		rec := domain.IdempotencyRecord{
			ID:          uuid.NewString(),
			ActorID:     user(c).ID,
			Route:       route,
			Key:         key,
			RequestHash: requestHash,
			Response:    "",
			Status:      0,
			CreatedAt:   now,
		}
		res := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&rec)
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			rec = domain.IdempotencyRecord{}
			if err := tx.Where("actor_id = ? AND route = ? AND key = ?", user(c).ID, route, key).First(&rec).Error; err != nil {
				return err
			}
			if rec.RequestHash != requestHash {
				return problem(http.StatusConflict, "IDEMPOTENCY_CONFLICT", "同一幂等键不能用于不同请求")
			}
			if err := json.Unmarshal([]byte(rec.Response), &reg); err != nil {
				return err
			}
			if err := tx.First(&reg, "id = ? AND project_id = ?", reg.ID, projectID).Error; err != nil {
				return err
			}
			replayed = true
			return nil
		}
		created, err := application.CreateWebhookRegistration(tx, a.SecretVault, application.CreateWebhookRegistrationInput{
			ProjectID:     projectID,
			Provider:      in.Provider,
			RepositoryID:  in.RepositoryID,
			IntegrationID: in.IntegrationID,
			PipelineID:    in.PipelineID,
			TargetRef:     in.TargetRef,
			Secret:        in.Secret,
			ActorID:       user(c).ID,
		})
		if err != nil {
			return webhookAPIError(err)
		}
		reg = created.Registration
		webhookSecret = created.WebhookSecret
		if err := audit(tx, c, user(c).ID, projectID, "webhook.create", reg.ID, "succeeded"); err != nil {
			return err
		}
		metadata, err := json.Marshal(reg)
		if err != nil {
			return err
		}
		return tx.Model(&rec).Updates(map[string]any{"response": string(metadata), "status": http.StatusCreated}).Error
	})
	if err != nil {
		var p *apiError
		if errors.As(err, &p) {
			a.fail(c, p.Status, p.Code, p.Message)
		} else {
			a.fail(c, http.StatusConflict, "WRITE_CONFLICT", "创建 Webhook 失败，请重试")
		}
		return
	}
	c.Header("Cache-Control", "no-store")
	c.Header("Pragma", "no-cache")
	if replayed {
		c.Header("X-Idempotent-Replayed", "true")
		a.ok(c, http.StatusCreated, gin.H{"registration": reg})
		return
	}
	a.ok(c, http.StatusCreated, gin.H{"registration": reg, "webhook_secret": webhookSecret})
}

func (a *API) revokeWebhook(c *gin.Context) {
	var reg domain.WebhookRegistration
	if a.DB.First(&reg, "id = ?", c.Param("id")).Error != nil {
		a.fail(c, http.StatusNotFound, "NOT_FOUND", "Webhook 注册不存在或无权访问")
		return
	}
	if !a.webhookProject(c, reg.ProjectID, "integration:manage") {
		return
	}
	if !a.bindWebhookOptionalEmpty(c) {
		return
	}
	a.mutate(c, gin.H{"id": reg.ID}, func(tx *gorm.DB) (any, int, error) {
		if err := a.webhookTransaction(tx, c, reg.ProjectID, "integration:manage"); err != nil {
			return nil, 0, err
		}
		revoked, err := application.RevokeWebhookRegistration(tx, reg.ProjectID, reg.ID, user(c).ID)
		if err != nil {
			return nil, 0, webhookAPIError(err)
		}
		return revoked, http.StatusOK, nil
	})
}

func (a *API) eventInbox(c *gin.Context) {
	projectID := c.Param("id")
	if !a.webhookProject(c, projectID, "read") {
		return
	}
	q := a.DB.Where("project_id = ?", projectID)
	if regID := strings.TrimSpace(c.Query("registration_id")); regID != "" {
		q = q.Where("registration_id = ?", regID)
	}
	if status := strings.TrimSpace(c.Query("status")); status != "" {
		q = q.Where("status = ?", status)
	}
	if cursor := c.Query("cursor"); cursor != "" {
		var anchor domain.EventInbox
		if a.DB.Where("id = ? AND project_id = ?", cursor, projectID).First(&anchor).Error != nil {
			a.fail(c, http.StatusUnprocessableEntity, "INVALID_CURSOR", "事件分页游标无效")
			return
		}
		q = q.Where("received_at < ? OR (received_at = ? AND id < ?)", anchor.ReceivedAt, anchor.ReceivedAt, anchor.ID)
	}
	items := []domain.EventInbox{}
	if q.Order("received_at DESC, id DESC").Limit(101).Find(&items).Error != nil {
		a.fail(c, http.StatusServiceUnavailable, "DATABASE_UNAVAILABLE", "事件收件箱暂不可用")
		return
	}
	next := ""
	if len(items) > 100 {
		next = items[99].ID
		items = items[:100]
	}
	a.ok(c, http.StatusOK, gin.H{"items": items, "next_cursor": next})
}

func (a *API) replayEventInbox(c *gin.Context) {
	var event domain.EventInbox
	if a.DB.First(&event, "id = ?", c.Param("id")).Error != nil {
		a.fail(c, http.StatusNotFound, "NOT_FOUND", "事件记录不存在或无权访问")
		return
	}
	if !a.webhookProject(c, event.ProjectID, "build:trigger") {
		return
	}
	if !a.bindWebhookOptionalEmpty(c) {
		return
	}
	a.mutate(c, gin.H{"id": event.ID}, func(tx *gorm.DB) (any, int, error) {
		if err := a.webhookTransaction(tx, c, event.ProjectID, "build:trigger"); err != nil {
			return nil, 0, err
		}
		replayed, err := application.ReplayEventInbox(c.Request.Context(), tx, a.DataDir, event.ProjectID, event.ID, user(c).ID)
		if err != nil {
			return nil, 0, webhookAPIError(err)
		}
		return replayed, http.StatusOK, audit(tx, c, user(c).ID, event.ProjectID, "webhook.event.replay", event.ID, "succeeded")
	})
}

func (a *API) receiveWebhook(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, application.MaxWebhookBodyBytes)
	body, err := io.ReadAll(c.Request.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			a.fail(c, http.StatusRequestEntityTooLarge, "PAYLOAD_TOO_LARGE", "Webhook 请求体超过 256 KiB 限制")
			return
		}
		a.fail(c, http.StatusBadRequest, "INVALID_REQUEST", "读取 Webhook 请求体失败")
		return
	}
	headers := make(map[string]string, len(c.Request.Header))
	for k, vals := range c.Request.Header {
		if len(vals) > 0 {
			headers[k] = vals[0]
		}
	}
	res, err := application.ReceiveWebhookEvent(c.Request.Context(), a.DB, a.SecretVault, a.DataDir, application.ReceiveWebhookEventInput{
		Provider:       c.Param("provider"),
		RegistrationID: c.Param("registration_id"),
		Headers:        headers,
		Body:           body,
	})
	if err != nil {
		mapped := webhookAPIError(err)
		var p *apiError
		if errors.As(mapped, &p) {
			a.fail(c, p.Status, p.Code, p.Message)
			return
		}
		a.fail(c, http.StatusInternalServerError, "INTERNAL_ERROR", "处理 Webhook 事件失败")
		return
	}
	a.ok(c, http.StatusAccepted, gin.H{
		"event_id":     res.Event.ID,
		"status":       res.Event.Status,
		"deduplicated": res.Deduplicated,
		"run_id":       res.Event.RunID,
	})
}
