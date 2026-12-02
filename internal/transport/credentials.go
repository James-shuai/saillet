package transport

import (
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"saillet/internal/application"
	"saillet/internal/domain"
)

func (a *API) registerCredentialRoutes(auth *gin.RouterGroup) {
	auth.GET("/auth/tokens", a.tokens)
	auth.POST("/auth/tokens", a.createToken)
	auth.POST("/auth/tokens/:id/revoke", a.revokeToken)
}

func (a *API) tokens(c *gin.Context) {
	items := []domain.PersonalAccessToken{}
	q := a.DB.Where("user_id = ?", user(c).ID).Order("id")
	if cursor := c.Query("cursor"); cursor != "" {
		q = q.Where("id > ?", cursor)
	}
	if q.Limit(101).Find(&items).Error != nil {
		a.fail(c, 503, "DATABASE_UNAVAILABLE", "访问令牌暂不可用")
		return
	}
	next := ""
	if len(items) > 100 {
		next, items = items[99].ID, items[:100]
	}
	a.ok(c, 200, gin.H{"items": items, "next_cursor": next})
}

func (a *API) createToken(c *gin.Context) {
	var in struct {
		Name      string    `json:"name"`
		ProjectID string    `json:"project_id"`
		Scopes    []string  `json:"scopes"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	if !a.bind(c, &in) {
		return
	}
	in.Name = strings.TrimSpace(in.Name)
	now := time.Now().UTC()
	scopes, err := application.NormalizePATScopes(in.Scopes)
	if err != nil || in.Name == "" || len(in.Name) > 100 || !in.ExpiresAt.After(now) || in.ExpiresAt.After(now.Add(365*24*time.Hour)) {
		a.fail(c, 422, "VALIDATION_FAILED", "填写令牌名称、Git 权限及未来 365 天内的到期时间")
		return
	}
	in.Scopes = scopes
	in.ExpiresAt = in.ExpiresAt.UTC()
	var project domain.Project
	if a.DB.First(&project, "id = ?", in.ProjectID).Error != nil {
		a.fail(c, 404, "NOT_FOUND", "项目不存在或无权访问")
		return
	}
	action := "read"
	if len(scopes) == 2 {
		action = "repo:write"
	}
	if !a.guard(c, in.ProjectID, action) {
		return
	}
	key := c.GetHeader("Idempotency-Key")
	if len(key) < 8 || len(key) > 128 {
		a.fail(c, 400, "IDEMPOTENCY_KEY_REQUIRED", "请提供 8–128 字符的 Idempotency-Key")
		return
	}
	input, _ := json.Marshal(in)
	requestHash := application.KeyedHash(a.RequestHashKey, string(input))
	route := c.Request.Method + " " + c.Request.URL.Path
	var token domain.PersonalAccessToken
	raw, replayed := "", false
	// The idempotency response contains metadata only. An interrupted first response requires a new token.
	err = a.DB.Transaction(func(tx *gorm.DB) error {
		// Lock the principal against concurrent disable/re-enable operations. A disable
		// serialized after this transaction revokes the newly created credential too.
		var current domain.User
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&current, "id = ?", user(c).ID).Error; err != nil || current.Status != "active" || current.MustChangePassword {
			return problem(401, "SESSION_EXPIRED", "账号状态已变更，请重新登录")
		}
		var projectCount int64
		if err := tx.Model(&domain.Project{}).Where("id = ?", in.ProjectID).Count(&projectCount).Error; err != nil {
			return err
		}
		if projectCount != 1 || !application.Allowed(tx, a.Enforcer, current, in.ProjectID, action) {
			return problem(404, "NOT_FOUND", "项目不存在或无权访问")
		}
		record := domain.IdempotencyRecord{ID: uuid.NewString(), ActorID: user(c).ID, Route: route, Key: key, RequestHash: requestHash, CreatedAt: now}
		result := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&record)
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected == 0 {
			record = domain.IdempotencyRecord{}
			if err := tx.Where("actor_id = ? AND route = ? AND key = ?", user(c).ID, route, key).First(&record).Error; err != nil {
				return err
			}
			if record.RequestHash != requestHash {
				return problem(409, "IDEMPOTENCY_CONFLICT", "同一幂等键不能用于不同请求")
			}
			if err := json.Unmarshal([]byte(record.Response), &token); err != nil {
				return err
			}
			// A revoked token remains revoked on replay; never repeat an old raw credential.
			if err := tx.Where("id = ? AND user_id = ?", token.ID, user(c).ID).First(&token).Error; err != nil {
				return err
			}
			replayed = true
			return nil
		}
		raw = "slt_" + application.Token()
		token = domain.PersonalAccessToken{ID: uuid.NewString(), UserID: user(c).ID, ProjectID: in.ProjectID, Name: in.Name, TokenHash: application.Hash(raw), Scopes: scopes, ExpiresAt: in.ExpiresAt, CreatedAt: now}
		if err := tx.Create(&token).Error; err != nil {
			return err
		}
		if err := audit(tx, c, user(c).ID, in.ProjectID, "credential.pat.create", token.ID, "succeeded"); err != nil {
			return err
		}
		metadata, err := json.Marshal(token)
		if err != nil {
			return err
		}
		return tx.Model(&record).Updates(map[string]any{"response": string(metadata), "status": 201}).Error
	})
	if err != nil {
		var p *apiError
		if errors.As(err, &p) {
			a.fail(c, p.Status, p.Code, p.Message)
		} else {
			a.fail(c, 409, "WRITE_CONFLICT", "创建令牌失败，请重试")
		}
		return
	}
	c.Header("Cache-Control", "no-store")
	c.Header("Pragma", "no-cache")
	if replayed {
		c.Header("X-Idempotent-Replayed", "true")
	}
	var secret any
	if !replayed {
		secret = raw
	}
	a.ok(c, 201, gin.H{"credential": token, "token": secret, "secret_available": !replayed})
}

func (a *API) revokeToken(c *gin.Context) {
	var token domain.PersonalAccessToken
	if a.DB.Where("id = ? AND user_id = ?", c.Param("id"), user(c).ID).First(&token).Error != nil {
		a.fail(c, 404, "NOT_FOUND", "访问令牌不存在")
		return
	}
	a.mutate(c, gin.H{"id": token.ID}, func(tx *gorm.DB) (any, int, error) {
		now := time.Now().UTC()
		result := tx.Model(&domain.PersonalAccessToken{}).Where("id = ? AND user_id = ? AND revoked_at IS NULL", token.ID, user(c).ID).Update("revoked_at", now)
		if result.Error != nil {
			return nil, 0, result.Error
		}
		if result.RowsAffected == 1 {
			if err := audit(tx, c, user(c).ID, token.ProjectID, "credential.pat.revoke", token.ID, "succeeded"); err != nil {
				return nil, 0, err
			}
		}
		var current domain.PersonalAccessToken
		if err := tx.Where("id = ? AND user_id = ?", token.ID, user(c).ID).First(&current).Error; err != nil {
			return nil, 0, err
		}
		return current, 200, nil
	})
}
