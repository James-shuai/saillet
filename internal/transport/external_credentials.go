package transport

import (
	"encoding/json"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"saillet/internal/application"
	"saillet/internal/domain"
)

func (a *API) registerExternalCredentialRoutes(auth *gin.RouterGroup) {
	auth.GET("/projects/:id/external-credentials", a.externalCredentials)
	auth.POST("/projects/:id/external-credentials", a.createExternalCredential)
	auth.POST("/external-credentials/:id/rotate", a.rotateExternalCredential)
	auth.POST("/external-credentials/:id/revoke", a.revokeExternalCredential)
}
func externalProviderValid(provider string) bool {
	switch provider {
	case "github", "gitlab", "gitee", "codeup", "generic":
		return true
	}
	return false
}
func validSecretInput(secret, username string, expiry *time.Time) bool {
	if len(secret) == 0 || len(secret) > 16384 || strings.TrimSpace(secret) != secret || len(username) > 256 {
		return false
	}
	for _, r := range secret + username {
		if unicode.IsControl(r) {
			return false
		}
	}
	return expiry == nil || expiry.After(time.Now().UTC())
}
func (a *API) externalCredentialWritable(c *gin.Context) bool {
	if a.SecretVault == nil {
		a.fail(c, 503, "SECRET_VAULT_UNAVAILABLE", "外部凭证加密未配置，请由管理员初始化主密钥文件并重启服务")
		return false
	}
	return true
}
func (a *API) externalCredentialProject(c *gin.Context, id string) bool {
	if !a.guard(c, id, "credential:manage") {
		return false
	}
	var count int64
	if a.DB.Model(&domain.Project{}).Where("id = ?", id).Count(&count).Error != nil || count != 1 {
		a.fail(c, 404, "NOT_FOUND", "项目不存在或无权访问")
		return false
	}
	return true
}
func (a *API) externalCredentialTransaction(tx *gorm.DB, c *gin.Context, projectID string) error {
	var current domain.User
	if tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&current, "id = ?", user(c).ID).Error != nil || current.Status != "active" || current.MustChangePassword {
		return problem(401, "SESSION_EXPIRED", "账号状态已变更，请重新登录")
	}
	var count int64
	if err := tx.Model(&domain.Project{}).Where("id = ?", projectID).Count(&count).Error; err != nil {
		return err
	}
	if count != 1 || !application.Allowed(tx, a.Enforcer, current, projectID, "credential:manage") {
		return problem(404, "NOT_FOUND", "项目不存在或无权访问")
	}
	return nil
}
func (a *API) externalCredentials(c *gin.Context) {
	projectID := c.Param("id")
	if !a.externalCredentialProject(c, projectID) {
		return
	}
	items := []domain.ExternalCredential{}
	q := a.DB.Where("project_id = ?", projectID).Order("id")
	if cursor := c.Query("cursor"); cursor != "" {
		q = q.Where("id > ?", cursor)
	}
	if q.Limit(101).Find(&items).Error != nil {
		a.fail(c, 503, "DATABASE_UNAVAILABLE", "外部凭证暂不可用")
		return
	}
	next := ""
	if len(items) > 100 {
		next = items[99].ID
		items = items[:100]
	}
	a.ok(c, 200, gin.H{"items": items, "next_cursor": next})
}
func (a *API) createExternalCredential(c *gin.Context) {
	projectID := c.Param("id")
	if !a.externalCredentialProject(c, projectID) || !a.externalCredentialWritable(c) {
		return
	}
	var in struct {
		Name      string     `json:"name"`
		Provider  string     `json:"provider"`
		Kind      string     `json:"kind"`
		Username  string     `json:"username"`
		Secret    string     `json:"secret"`
		ExpiresAt *time.Time `json:"expires_at"`
	}
	if !a.bind(c, &in) {
		return
	}
	in.Name = strings.TrimSpace(in.Name)
	if in.Kind == "" {
		in.Kind = "http_token"
	}
	if in.Name == "" || len(in.Name) > 100 || !externalProviderValid(in.Provider) || in.Kind != "http_token" || !validSecretInput(in.Secret, in.Username, in.ExpiresAt) {
		a.fail(c, 422, "VALIDATION_FAILED", "请填写名称、受支持提供方及有效 HTTP Token 和到期时间")
		return
	}
	// mutate hashes the write-only input with a separate HMAC key. Only the
	// returned metadata, never the input secret or ciphertext, is persisted.
	a.mutate(c, in, func(tx *gorm.DB) (any, int, error) {
		if err := a.externalCredentialTransaction(tx, c, projectID); err != nil {
			return nil, 0, err
		}
		now := time.Now().UTC()
		metadata := domain.ExternalCredential{ID: uuid.NewString(), ProjectID: projectID, Name: in.Name, Provider: in.Provider, Kind: in.Kind, Username: in.Username, Revision: 1, CurrentVersion: 1, ExpiresAt: in.ExpiresAt, CreatedAt: now, UpdatedAt: now}
		envelope, err := a.SecretVault.Seal(projectID, metadata.ID, in.Provider+":"+in.Kind, 1, application.SecretValue{Username: in.Username, Secret: in.Secret})
		if err != nil {
			return nil, 0, problem(503, "SECRET_VAULT_UNAVAILABLE", "外部凭证加密不可用")
		}
		if err := tx.Create(&metadata).Error; err != nil {
			return nil, 0, err
		}
		version := domain.ExternalCredentialVersion{ID: uuid.NewString(), CredentialID: metadata.ID, Version: 1, KeyVersion: envelope.KeyVersion, Nonce: envelope.Nonce, Ciphertext: envelope.Ciphertext, CreatedAt: now}
		if err := tx.Create(&version).Error; err != nil {
			return nil, 0, err
		}
		return metadata, 201, audit(tx, c, user(c).ID, projectID, "credential.external.create", metadata.ID, "succeeded")
	})
}
func (a *API) externalCredentialByID(c *gin.Context) (domain.ExternalCredential, bool) {
	var metadata domain.ExternalCredential
	if a.DB.First(&metadata, "id = ?", c.Param("id")).Error != nil {
		a.fail(c, 404, "NOT_FOUND", "外部凭证不存在或无权访问")
		return metadata, false
	}
	if !a.externalCredentialProject(c, metadata.ProjectID) {
		return metadata, false
	}
	return metadata, true
}
func (a *API) rotateExternalCredential(c *gin.Context) {
	metadata, ok := a.externalCredentialByID(c)
	if !ok || !a.externalCredentialWritable(c) {
		return
	}
	var in struct {
		Secret    string          `json:"secret"`
		ExpiresAt json.RawMessage `json:"expires_at"`
	}
	if !a.bind(c, &in) {
		return
	}
	// Omission preserves the current expiry. Clearing it requires explicit null.
	expiry := metadata.ExpiresAt
	if len(in.ExpiresAt) > 0 {
		expiry = nil
		if string(in.ExpiresAt) != "null" {
			var parsed time.Time
			if json.Unmarshal(in.ExpiresAt, &parsed) != nil {
				a.fail(c, 422, "VALIDATION_FAILED", "到期时间格式无效")
				return
			}
			expiry = &parsed
		}
	}
	revision, err := strconv.ParseInt(c.GetHeader("If-Match"), 10, 64)
	if err != nil || revision < 1 || !validSecretInput(in.Secret, metadata.Username, expiry) {
		a.fail(c, 422, "VALIDATION_FAILED", "请提供有效 Secret 和 If-Match revision")
		return
	}
	a.mutate(c, gin.H{"input": in, "revision": revision}, func(tx *gorm.DB) (any, int, error) {
		if err := a.externalCredentialTransaction(tx, c, metadata.ProjectID); err != nil {
			return nil, 0, err
		}
		var current domain.ExternalCredential
		if tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&current, "id = ?", metadata.ID).Error != nil {
			return nil, 0, problem(404, "NOT_FOUND", "外部凭证不存在")
		}
		if current.RevokedAt != nil {
			return nil, 0, problem(409, "CREDENTIAL_REVOKED", "已撤销的外部凭证不能轮换")
		}
		if current.Revision != revision {
			return nil, 0, problem(409, "REVISION_CONFLICT", "凭证已更新，请刷新后重试")
		}
		nextVersion := current.CurrentVersion + 1
		now := time.Now().UTC()
		envelope, err := a.SecretVault.Seal(current.ProjectID, current.ID, current.Provider+":"+current.Kind, nextVersion, application.SecretValue{Username: current.Username, Secret: in.Secret})
		if err != nil {
			return nil, 0, problem(503, "SECRET_VAULT_UNAVAILABLE", "外部凭证加密不可用")
		}
		result := tx.Model(&domain.ExternalCredential{}).Where("id = ? AND revision = ? AND revoked_at IS NULL", current.ID, revision).Updates(map[string]any{"revision": revision + 1, "current_version": nextVersion, "expires_at": expiry, "updated_at": now})
		if result.Error != nil {
			return nil, 0, result.Error
		}
		if result.RowsAffected != 1 {
			return nil, 0, problem(409, "REVISION_CONFLICT", "凭证已更新，请刷新后重试")
		}
		version := domain.ExternalCredentialVersion{ID: uuid.NewString(), CredentialID: current.ID, Version: nextVersion, KeyVersion: envelope.KeyVersion, Nonce: envelope.Nonce, Ciphertext: envelope.Ciphertext, CreatedAt: now}
		if err := tx.Create(&version).Error; err != nil {
			return nil, 0, err
		}
		current.Revision = revision + 1
		current.CurrentVersion = nextVersion
		current.ExpiresAt = expiry
		current.UpdatedAt = now
		return current, 200, audit(tx, c, user(c).ID, current.ProjectID, "credential.external.rotate", current.ID, "succeeded")
	})
}
func (a *API) revokeExternalCredential(c *gin.Context) {
	metadata, ok := a.externalCredentialByID(c)
	if !ok {
		return
	}
	a.mutate(c, gin.H{"id": metadata.ID}, func(tx *gorm.DB) (any, int, error) {
		if err := a.externalCredentialTransaction(tx, c, metadata.ProjectID); err != nil {
			return nil, 0, err
		}
		now := time.Now().UTC()
		result := tx.Model(&domain.ExternalCredential{}).Where("id = ? AND revoked_at IS NULL", metadata.ID).Updates(map[string]any{"revoked_at": now, "updated_at": now, "revision": gorm.Expr("revision + 1")})
		if result.Error != nil {
			return nil, 0, result.Error
		}
		if result.RowsAffected == 1 {
			if err := audit(tx, c, user(c).ID, metadata.ProjectID, "credential.external.revoke", metadata.ID, "succeeded"); err != nil {
				return nil, 0, err
			}
		}
		var current domain.ExternalCredential
		if err := tx.First(&current, "id = ?", metadata.ID).Error; err != nil {
			return nil, 0, err
		}
		return current, 200, nil
	})
}
