package transport

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"saillet/internal/application"
	"saillet/internal/domain"
	"saillet/internal/providers"
)

type integrationProvider interface {
	Capabilities() providers.CapabilitySet
	ValidateCredential(context.Context) error
	ListRepositories(context.Context, string) (providers.RepositoryPage, error)
	ListRefs(context.Context, string, string) (providers.RefPage, error)
	ResolveCommit(context.Context, string, string) (string, error)
}

// This internal factory supports deterministic transport tests, never an HTTP
// option to bypass the production provider client's network policy.
var newIntegrationProvider = func(config providers.Config, credential providers.Credential) (integrationProvider, error) {
	return providers.NewClient(config, credential)
}

func (a *API) registerIntegrationRoutes(auth *gin.RouterGroup) {
	auth.GET("/provider-endpoints", a.providerEndpoints)
	auth.POST("/provider-endpoints", a.createProviderEndpoint)
	auth.GET("/projects/:id/integrations", a.integrations)
	auth.POST("/projects/:id/integrations", a.createIntegration)
	auth.GET("/integrations/:id/capabilities", a.integrationCapabilities)
	auth.POST("/integrations/:id/test", a.testIntegration)
	auth.GET("/integrations/:id/repositories", a.integrationRepositories)
	auth.GET("/integrations/:id/refs", a.integrationRefs)
	auth.GET("/integrations/:id/resolve", a.integrationResolve)
	auth.POST("/integrations/:id/revoke", a.revokeIntegration)
}
func (a *API) integrationProject(c *gin.Context, id, action string) bool {
	if !a.guard(c, id, action) {
		return false
	}
	var n int64
	if a.DB.Model(&domain.Project{}).Where("id = ?", id).Count(&n).Error != nil || n != 1 {
		a.fail(c, 404, "NOT_FOUND", "项目不存在或无权访问")
		return false
	}
	return true
}
func (a *API) integrationTransaction(tx *gorm.DB, c *gin.Context, id, action string) error {
	var current domain.User
	if tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&current, "id = ?", user(c).ID).Error != nil || current.Status != "active" || current.MustChangePassword {
		return problem(401, "SESSION_EXPIRED", "账号状态已变更，请重新登录")
	}
	var n int64
	if tx.Model(&domain.Project{}).Where("id = ?", id).Count(&n).Error != nil || n != 1 || !application.Allowed(tx, a.Enforcer, current, id, action) {
		return problem(404, "NOT_FOUND", "项目不存在或无权访问")
	}
	return nil
}
func (a *API) providerEndpoints(c *gin.Context) {
	project := c.Query("project_id")
	if user(c).Role != "system_admin" && project == "" {
		a.fail(c, 403, "FORBIDDEN", "需要指定有管理权限的项目")
		return
	}
	if project != "" && !a.integrationProject(c, project, "integration:manage") {
		return
	}
	q := a.DB.Order("id")
	if project != "" {
		q = q.Where("project_id = ?", project)
	}
	if cursor := c.Query("cursor"); cursor != "" {
		q = q.Where("id > ?", cursor)
	}
	items := []domain.ProviderEndpoint{}
	if q.Limit(101).Find(&items).Error != nil {
		a.fail(c, 503, "DATABASE_UNAVAILABLE", "代码源端点暂不可用")
		return
	}
	next := ""
	if len(items) > 100 {
		next = items[99].ID
		items = items[:100]
	}
	a.ok(c, 200, gin.H{"items": items, "next_cursor": next})
}
func (a *API) createProviderEndpoint(c *gin.Context) {
	if user(c).Role != "system_admin" {
		a.fail(c, 403, "FORBIDDEN", "仅系统管理员可登记外部访问端点")
		return
	}
	var in struct {
		ProjectID      string   `json:"project_id"`
		Name           string   `json:"name"`
		Provider       string   `json:"provider"`
		BaseURL        string   `json:"base_url"`
		AllowedCIDRs   []string `json:"allowed_cidrs"`
		OrganizationID string   `json:"organization_id"`
	}
	if !a.bind(c, &in) {
		return
	}
	in.Name = strings.TrimSpace(in.Name)
	if !externalProviderValid(in.Provider) || in.Name == "" || len(in.Name) > 100 || len(in.OrganizationID) > 256 || len(in.AllowedCIDRs) > 32 || len(in.BaseURL) > 2048 || len(in.ProjectID) > 36 {
		a.fail(c, 422, "VALIDATION_FAILED", "请填写有效的项目、名称、代码源类型及 HTTPS 地址")
		return
	}
	if in.AllowedCIDRs == nil {
		in.AllowedCIDRs = []string{}
	}
	if err := providers.ValidateEndpoint(providers.EndpointPolicy{BaseURL: in.BaseURL, AllowedCIDRs: in.AllowedCIDRs}); err != nil {
		a.providerFailure(c, err)
		return
	}
	a.mutate(c, in, func(tx *gorm.DB) (any, int, error) {
		if err := a.integrationTransaction(tx, c, in.ProjectID, "integration:manage"); err != nil {
			return nil, 0, err
		}
		endpoint := domain.ProviderEndpoint{ID: uuid.NewString(), ProjectID: in.ProjectID, Name: in.Name, Provider: in.Provider, BaseURL: strings.TrimSuffix(in.BaseURL, "/"), AllowedCIDRs: in.AllowedCIDRs, OrganizationID: in.OrganizationID, CreatedAt: time.Now().UTC()}
		if err := tx.Create(&endpoint).Error; err != nil {
			return nil, 0, err
		}
		return endpoint, 201, audit(tx, c, user(c).ID, in.ProjectID, "provider_endpoint.create", endpoint.ID, "succeeded")
	})
}
func (a *API) integrationView(integration domain.GitIntegration) domain.GitIntegration {
	if integration.RevokedAt != nil {
		integration.Status = "revoked"
		return integration
	}
	var credential domain.ExternalCredential
	if a.DB.First(&credential, "id = ? AND project_id = ? AND provider = ?", integration.CredentialID, integration.ProjectID, integration.Provider).Error != nil || credential.RevokedAt != nil || credential.ExpiresAt != nil && !credential.ExpiresAt.After(time.Now().UTC()) {
		integration.Status = "failed"
		integration.LastErrorCode = "credential_unavailable"
	} else if integration.CredentialVersion > 0 && integration.CredentialVersion != credential.CurrentVersion {
		integration.Status = "unverified"
		integration.LastErrorCode = "credential_changed"
	}
	return integration
}
func (a *API) integrations(c *gin.Context) {
	project := c.Param("id")
	if !a.integrationProject(c, project, "read") {
		return
	}
	items := []domain.GitIntegration{}
	q := a.DB.Where("project_id = ?", project).Order("id")
	if cur := c.Query("cursor"); cur != "" {
		q = q.Where("id > ?", cur)
	}
	if q.Limit(101).Find(&items).Error != nil {
		a.fail(c, 503, "DATABASE_UNAVAILABLE", "代码源连接暂不可用")
		return
	}
	next := ""
	if len(items) > 100 {
		next = items[99].ID
		items = items[:100]
	}
	for i := range items {
		items[i] = a.integrationView(items[i])
	}
	a.ok(c, 200, gin.H{"items": items, "next_cursor": next})
}
func (a *API) createIntegration(c *gin.Context) {
	project := c.Param("id")
	if !a.integrationProject(c, project, "integration:manage") {
		return
	}
	var in struct {
		Name          string `json:"name"`
		EndpointID    string `json:"endpoint_id"`
		CredentialID  string `json:"credential_id"`
		RepositoryURL string `json:"repository_url"`
	}
	if !a.bind(c, &in) {
		return
	}
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len(in.Name) > 100 || len(in.RepositoryURL) > 2048 {
		a.fail(c, 422, "VALIDATION_FAILED", "请输入连接名称和有效仓库地址")
		return
	}
	a.mutate(c, in, func(tx *gorm.DB) (any, int, error) {
		if err := a.integrationTransaction(tx, c, project, "integration:manage"); err != nil {
			return nil, 0, err
		}
		var endpoint domain.ProviderEndpoint
		var credential domain.ExternalCredential
		if tx.First(&endpoint, "id = ? AND project_id = ?", in.EndpointID, project).Error != nil || tx.First(&credential, "id = ? AND project_id = ? AND provider = ? AND revoked_at IS NULL", in.CredentialID, project, endpoint.Provider).Error != nil || credential.ExpiresAt != nil && !credential.ExpiresAt.After(time.Now().UTC()) {
			return nil, 0, problem(404, "NOT_FOUND", "端点或凭证不存在、已失效或不属于当前项目")
		}
		config := providers.Config{Provider: endpoint.Provider, OrganizationID: endpoint.OrganizationID, RepositoryURL: in.RepositoryURL, Endpoint: providers.EndpointPolicy{BaseURL: endpoint.BaseURL, AllowedCIDRs: endpoint.AllowedCIDRs}}
		if _, err := providers.NewClient(config, providers.Credential{}); err != nil {
			return nil, 0, problem(422, "INVALID_INTEGRATION", "代码源端点或仓库配置无效")
		}
		if endpoint.Provider != "generic" && in.RepositoryURL != "" {
			return nil, 0, problem(422, "INVALID_INTEGRATION", "平台代码源通过仓库发现选择仓库，不接受额外地址")
		}
		now := time.Now().UTC()
		integration := domain.GitIntegration{ID: uuid.NewString(), ProjectID: project, Name: in.Name, Provider: endpoint.Provider, EndpointID: endpoint.ID, CredentialID: credential.ID, RepositoryURL: in.RepositoryURL, Revision: 1, Status: "unverified", CreatedAt: now, UpdatedAt: now}
		if err := tx.Create(&integration).Error; err != nil {
			return nil, 0, err
		}
		return integration, 201, audit(tx, c, user(c).ID, project, "integration.create", integration.ID, "succeeded")
	})
}
func (a *API) integrationByID(c *gin.Context, action string) (domain.GitIntegration, bool) {
	var integration domain.GitIntegration
	if a.DB.First(&integration, "id = ?", c.Param("id")).Error != nil {
		a.fail(c, 404, "NOT_FOUND", "代码源连接不存在或无权访问")
		return integration, false
	}
	if !a.integrationProject(c, integration.ProjectID, action) {
		return integration, false
	}
	if integration.RevokedAt != nil {
		a.fail(c, 409, "INTEGRATION_REVOKED", "此代码源连接已停用")
		return integration, false
	}
	return integration, true
}
func integrationConfig(integration domain.GitIntegration, endpoint domain.ProviderEndpoint) providers.Config {
	return providers.Config{Provider: integration.Provider, OrganizationID: endpoint.OrganizationID, RepositoryURL: integration.RepositoryURL, Endpoint: providers.EndpointPolicy{BaseURL: endpoint.BaseURL, AllowedCIDRs: endpoint.AllowedCIDRs}}
}
func (a *API) remoteIntegration(c *gin.Context, action string) (domain.GitIntegration, integrationProvider, int64, bool) {
	integration, ok := a.integrationByID(c, action)
	if !ok {
		return integration, nil, 0, false
	}
	if a.SecretVault == nil {
		a.fail(c, 503, "SECRET_VAULT_UNAVAILABLE", "外部凭证加密未配置")
		return integration, nil, 0, false
	}
	fresh, endpoint, secret, version, err := application.ReadIntegrationCredential(a.DB, a.SecretVault, integration.ID)
	if err != nil {
		a.fail(c, 409, "CREDENTIAL_UNAVAILABLE", "连接凭证已失效，请轮换或重新选择凭证")
		return integration, nil, 0, false
	}
	client, err := newIntegrationProvider(integrationConfig(fresh, endpoint), providers.Credential{Username: secret.Username, Secret: secret.Secret})
	secret.Secret = ""
	if err != nil {
		a.providerFailure(c, err)
		return fresh, nil, version, false
	}
	return fresh, client, version, true
}
func (a *API) integrationCapabilities(c *gin.Context) {
	integration, ok := a.integrationByID(c, "read")
	if !ok {
		return
	}
	var endpoint domain.ProviderEndpoint
	if a.DB.First(&endpoint, "id = ? AND project_id = ?", integration.EndpointID, integration.ProjectID).Error != nil {
		a.fail(c, 404, "NOT_FOUND", "端点不存在")
		return
	}
	client, err := providers.NewClient(integrationConfig(integration, endpoint), providers.Credential{})
	if err != nil {
		a.providerFailure(c, err)
		return
	}
	a.ok(c, 200, client.Capabilities())
}

// Persist only known error identifiers; remote text never enters metadata,
// idempotency responses or audit records, even if an adapter returns bad data.
func integrationProviderErrorCode(err error) string {
	var external *providers.Error
	if errors.As(err, &external) {
		switch external.Code {
		case "capability_not_supported", "invalid_endpoint", "invalid_repository", "invalid_ref", "invalid_cursor", "endpoint_denied", "provider_authentication_failed", "provider_rate_limited", "response_too_large", "provider_unavailable":
			return external.Code
		}
	}
	return "provider_unavailable"
}
func (a *API) providerFailure(c *gin.Context, err error) {
	code, message := integrationProviderErrorCode(err), "代码源暂不可用，请稍后重试"
	status := 503
	switch code {
	case "capability_not_supported":
		status = 422
		message = "此代码源适配器尚不支持该能力"
	case "invalid_endpoint", "invalid_repository", "invalid_ref", "invalid_cursor", "endpoint_denied":
		status = 422
		message = "代码源请求未通过端点或参数校验"
	case "provider_authentication_failed":
		status = 422
		message = "远端拒绝凭证，请检查权限和有效期"
	case "provider_rate_limited":
		status = 429
		message = "远端请求限流，请稍后重试"
	case "response_too_large":
		status = 422
		message = "代码源结果超出读取限制，请缩小查询范围"
	}
	a.fail(c, status, code, message)
}
func (a *API) integrationStillAuthorized(c *gin.Context, integration domain.GitIntegration, version int64, action string) bool {
	var current domain.User
	var fresh domain.GitIntegration
	var credential domain.ExternalCredential
	valid := a.DB.First(&current, "id = ?", user(c).ID).Error == nil && current.Status == "active" && !current.MustChangePassword && application.Allowed(a.DB, a.Enforcer, current, integration.ProjectID, action) &&
		a.DB.First(&fresh, "id = ? AND revision = ? AND revoked_at IS NULL", integration.ID, integration.Revision).Error == nil &&
		a.DB.First(&credential, "id = ? AND project_id = ? AND provider = ? AND current_version = ? AND revoked_at IS NULL", integration.CredentialID, integration.ProjectID, integration.Provider, version).Error == nil && (credential.ExpiresAt == nil || credential.ExpiresAt.After(time.Now().UTC()))
	if !valid {
		a.fail(c, 409, "INTEGRATION_CHANGED", "连接、凭证或当前权限已变化，请刷新后重试")
	}
	return valid
}
func (a *API) integrationRepositories(c *gin.Context) {
	integration, client, version, ok := a.remoteIntegration(c, "read")
	if !ok {
		return
	}
	result, err := client.ListRepositories(c.Request.Context(), c.Query("cursor"))
	if !a.integrationStillAuthorized(c, integration, version, "read") {
		return
	}
	if err != nil {
		a.providerFailure(c, err)
		return
	}
	a.ok(c, 200, result)
}
func (a *API) integrationRefs(c *gin.Context) {
	integration, client, version, ok := a.remoteIntegration(c, "read")
	if !ok {
		return
	}
	result, err := client.ListRefs(c.Request.Context(), c.Query("repository"), c.Query("cursor"))
	if !a.integrationStillAuthorized(c, integration, version, "read") {
		return
	}
	if err != nil {
		a.providerFailure(c, err)
		return
	}
	a.ok(c, 200, result)
}
func (a *API) integrationResolve(c *gin.Context) {
	integration, client, version, ok := a.remoteIntegration(c, "read")
	if !ok {
		return
	}
	commit, err := client.ResolveCommit(c.Request.Context(), c.Query("repository"), c.Query("ref"))
	if !a.integrationStillAuthorized(c, integration, version, "read") {
		return
	}
	if err != nil {
		a.providerFailure(c, err)
		return
	}
	a.ok(c, 200, gin.H{"commit": commit})
}
func (a *API) revokeIntegration(c *gin.Context) {
	var integration domain.GitIntegration
	if a.DB.First(&integration, "id = ?", c.Param("id")).Error != nil {
		a.fail(c, 404, "NOT_FOUND", "代码源连接不存在")
		return
	}
	if !a.integrationProject(c, integration.ProjectID, "integration:manage") {
		return
	}
	revision, err := strconv.ParseInt(strings.Trim(c.GetHeader("If-Match"), "\""), 10, 64)
	if err != nil || revision < 1 {
		a.fail(c, 409, "REVISION_REQUIRED", "请提供当前连接版本 If-Match")
		return
	}
	a.mutate(c, gin.H{"id": integration.ID, "revision": revision}, func(tx *gorm.DB) (any, int, error) {
		if err := a.integrationTransaction(tx, c, integration.ProjectID, "integration:manage"); err != nil {
			return nil, 0, err
		}
		now := time.Now().UTC()
		result := tx.Model(&domain.GitIntegration{}).Where("id = ? AND revision = ? AND revoked_at IS NULL", integration.ID, revision).Updates(map[string]any{"revoked_at": now, "status": "revoked", "revision": revision + 1, "updated_at": now})
		if result.Error != nil {
			return nil, 0, result.Error
		}
		if result.RowsAffected != 1 {
			return nil, 0, problem(409, "REVISION_CONFLICT", "连接已变化，请刷新后重试")
		}
		var updated domain.GitIntegration
		if err := tx.First(&updated, "id = ?", integration.ID).Error; err != nil {
			return nil, 0, err
		}
		return updated, 200, audit(tx, c, user(c).ID, integration.ProjectID, "integration.revoke", integration.ID, "succeeded")
	})
}

// No remote response body, token or URL supplied by a remote error enters this
// stored result. Timestamp and credential version make old evidence explicit.
type integrationTestResult struct {
	Integration       domain.GitIntegration `json:"integration"`
	Status            string                `json:"status"`
	ErrorCode         string                `json:"error_code"`
	CheckedAt         time.Time             `json:"checked_at"`
	CredentialVersion int64                 `json:"credential_version"`
}

func (a *API) testIntegration(c *gin.Context) {
	integration, client, version, ok := a.remoteIntegration(c, "integration:manage")
	if !ok {
		return
	}
	key := c.GetHeader("Idempotency-Key")
	if len(key) < 8 || len(key) > 128 {
		a.fail(c, 400, "IDEMPOTENCY_KEY_REQUIRED", "请提供 8–128 字符的 Idempotency-Key")
		return
	}
	input := gin.H{"id": integration.ID}
	inputBytes, _ := json.Marshal(input)
	hash := application.KeyedHash(a.RequestHashKey, string(inputBytes))
	route := c.Request.Method + " " + c.Request.URL.Path
	if a.replayIntegrationTest(c, integration, version, key, hash, route) {
		return
	}
	// Validation is read-only and intentionally outside the transaction. If two
	// identical requests arrive concurrently, only the stored result/audit wins.
	err := client.ValidateCredential(c.Request.Context())
	// A concurrent duplicate may have saved its result and advanced revision.
	if a.replayIntegrationTest(c, integration, version, key, hash, route) {
		return
	}
	if !a.integrationStillAuthorized(c, integration, version, "integration:manage") {
		return
	}
	resultStatus, storedStatus, code := "succeeded", "ready", ""
	if err != nil {
		resultStatus, storedStatus, code = "failed", "failed", "provider_unavailable"
		code = integrationProviderErrorCode(err)
	}
	checked := time.Now().UTC()
	a.mutate(c, input, func(tx *gorm.DB) (any, int, error) {
		if err := a.integrationTransaction(tx, c, integration.ProjectID, "integration:manage"); err != nil {
			return nil, 0, err
		}
		var credential domain.ExternalCredential
		if tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&credential, "id = ? AND project_id = ? AND provider = ? AND current_version = ? AND revoked_at IS NULL", integration.CredentialID, integration.ProjectID, integration.Provider, version).Error != nil || credential.ExpiresAt != nil && !credential.ExpiresAt.After(checked) {
			return nil, 0, problem(409, "CREDENTIAL_CHANGED", "凭证已变化，请重试连接检查")
		}
		updated := tx.Model(&domain.GitIntegration{}).Where("id = ? AND revision = ? AND revoked_at IS NULL", integration.ID, integration.Revision).Updates(map[string]any{"status": storedStatus, "last_checked_at": checked, "last_error_code": code, "credential_version": version, "revision": integration.Revision + 1, "updated_at": checked})
		if updated.Error != nil {
			return nil, 0, updated.Error
		}
		if updated.RowsAffected != 1 {
			return nil, 0, problem(409, "REVISION_CONFLICT", "连接已变化，请刷新后重试")
		}
		var fresh domain.GitIntegration
		if err := tx.First(&fresh, "id = ?", integration.ID).Error; err != nil {
			return nil, 0, err
		}
		result := integrationTestResult{Integration: fresh, Status: resultStatus, ErrorCode: code, CheckedAt: checked, CredentialVersion: version}
		return result, 200, audit(tx, c, user(c).ID, integration.ProjectID, "integration.test", integration.ID, resultStatus)
	})
}

func (a *API) replayIntegrationTest(c *gin.Context, integration domain.GitIntegration, version int64, key, hash, route string) bool {
	var existing domain.IdempotencyRecord
	if a.DB.Where("actor_id = ? AND route = ? AND key = ?", user(c).ID, route, key).First(&existing).Error != nil {
		return false
	}
	if existing.RequestHash != hash {
		a.fail(c, 409, "IDEMPOTENCY_CONFLICT", "同一幂等键不能用于不同请求")
		return true
	}
	var fresh domain.GitIntegration
	if a.DB.First(&fresh, "id = ? AND revoked_at IS NULL", integration.ID).Error != nil {
		a.fail(c, 409, "INTEGRATION_CHANGED", "连接已变化，请刷新后重试")
		return true
	}
	var stored integrationTestResult
	if json.Unmarshal([]byte(existing.Response), &stored) != nil || stored.CredentialVersion != version || stored.Integration.Revision != fresh.Revision {
		a.fail(c, 409, "INTEGRATION_CHANGED", "已保存的检查结果已过期，请使用新的幂等键重新检查")
		return true
	}
	if !a.integrationStillAuthorized(c, fresh, version, "integration:manage") {
		return true
	}
	c.Header("X-Idempotent-Replayed", "true")
	a.ok(c, existing.Status, json.RawMessage(existing.Response))
	return true
}
