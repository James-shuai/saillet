package transport

import (
	"errors"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
	"saillet/internal/application"
	"saillet/internal/domain"
)

type oidcTestCtxKey struct{}

type oidcTestConfig struct {
	opts       []application.OIDCOption
	httpClient *http.Client
}

func withOIDCTestConfig(c *gin.Context, httpClient *http.Client, opts ...application.OIDCOption) {
	c.Set("oidc_test_config", oidcTestConfig{opts: opts, httpClient: httpClient})
}

func oidcOptsFromContext(c *gin.Context) []application.OIDCOption {
	if v, ok := c.Get("oidc_test_config"); ok {
		if cfg, ok := v.(oidcTestConfig); ok {
			return cfg.opts
		}
	}
	return nil
}

func oidcHTTPClientFromContext(c *gin.Context) *http.Client {
	if v, ok := c.Get("oidc_test_config"); ok {
		if cfg, ok := v.(oidcTestConfig); ok {
			return cfg.httpClient
		}
	}
	return nil
}

func (a *API) registerIAMPolicyRoutes(api *gin.RouterGroup, auth *gin.RouterGroup) {
	// Public OIDC login flow endpoints
	api.POST("/auth/oidc/:id/start", a.startOIDCLogin)
	api.GET("/auth/oidc/:id/callback", a.completeOIDCCallback)

	// Admin OIDC management endpoints
	auth.GET("/oidc/providers", a.listOIDCProviders)
	auth.POST("/oidc/providers", a.createOIDCProvider)
	auth.POST("/oidc/providers/:id/bind", a.bindOIDCIdentity)

	// Teams & Groups endpoints
	auth.GET("/projects/:id/teams", a.listProjectTeams)
	auth.POST("/projects/:id/teams", a.createProjectTeam)
	auth.POST("/teams/:id/members", a.addTeamMember)
	auth.GET("/groups", a.listGroups)
	auth.POST("/groups", a.createGroup)
	auth.POST("/groups/:id/members", a.addGroupMember)
	auth.POST("/teams/:id/groups", a.bindTeamGroup)

	// 5D Resource Policies & Admission endpoints
	auth.GET("/projects/:id/policies", a.listResourcePolicies)
	auth.POST("/projects/:id/policies", a.createResourcePolicy)
	auth.POST("/policies/:id/revoke", a.revokeResourcePolicy)
	auth.POST("/policies/evaluate", a.evaluateResourcePolicy)
	auth.POST("/admission/validate", a.validateAdmission)
}

func (a *API) listOIDCProviders(c *gin.Context) {
	if user(c).Role != "system_admin" {
		a.fail(c, 403, "FORBIDDEN", "需要系统管理权限")
		return
	}
	items := []domain.OIDCProvider{}
	if a.DB.Order("id").Limit(100).Find(&items).Error != nil {
		a.fail(c, 503, "DATABASE_UNAVAILABLE", "OIDC 提供方暂不可用")
		return
	}
	a.ok(c, 200, list(items))
}

func (a *API) createOIDCProvider(c *gin.Context) {
	if user(c).Role != "system_admin" {
		a.fail(c, 403, "FORBIDDEN", "需要系统管理权限")
		return
	}
	var in application.CreateOIDCProviderInput
	if !a.bind(c, &in) {
		return
	}
	opts := oidcOptsFromContext(c)
	if in.ClientSecret != "" && a.SecretVault == nil {
		a.fail(c, 503, "SECRET_VAULT_UNAVAILABLE", "外部凭证加密未配置，请先初始化主密钥")
		return
	}
	a.mutate(c, in, func(tx *gorm.DB) (any, int, error) {
		p, err := application.CreateOIDCProvider(tx, a.SecretVault, in, opts...)
		if err != nil {
			if errors.Is(err, application.ErrOIDCInvalidConfig) {
				return nil, 0, problem(422, "VALIDATION_FAILED", err.Error())
			}
			if errors.Is(err, application.ErrSecretUnavailable) {
				return nil, 0, problem(503, "SECRET_VAULT_UNAVAILABLE", "密钥库不可用")
			}
			return nil, 0, err
		}
		return p, 201, audit(tx, c, user(c).ID, "", "oidc.provider.create", p.ID, "succeeded")
	})
}

func (a *API) bindOIDCIdentity(c *gin.Context) {
	if user(c).Role != "system_admin" {
		a.fail(c, 403, "FORBIDDEN", "需要系统管理权限")
		return
	}
	providerID := c.Param("id")
	var in struct {
		Subject string `json:"subject"`
		UserID  string `json:"user_id"`
	}
	if !a.bind(c, &in) {
		return
	}
	a.mutate(c, gin.H{"provider_id": providerID, "subject": in.Subject, "user_id": in.UserID}, func(tx *gorm.DB) (any, int, error) {
		id, err := application.BindOIDCIdentity(tx, providerID, in.Subject, in.UserID)
		if err != nil {
			if errors.Is(err, application.ErrOIDCProviderDisabled) {
				return nil, 0, problem(404, "NOT_FOUND", "OIDC 提供方不存在或已停用")
			}
			if errors.Is(err, application.ErrOIDCInvalidConfig) || errors.Is(err, application.ErrOIDCIdentityUnbound) {
				return nil, 0, problem(422, "VALIDATION_FAILED", err.Error())
			}
			return nil, 0, err
		}
		return id, 201, audit(tx, c, user(c).ID, "", "oidc.identity.bind", id.ID, "succeeded")
	})
}

func (a *API) startOIDCLogin(c *gin.Context) {
	providerID := c.Param("id")
	var in struct {
		RedirectURI string `json:"redirect_uri"`
	}
	if c.Request.ContentLength != 0 {
		if !a.bind(c, &in) {
			return
		}
	}
	if strings.TrimSpace(in.RedirectURI) == "" {
		in.RedirectURI = a.PublicURL + "/api/v1/auth/oidc/" + providerID + "/callback"
	}
	authURL, err := application.StartOIDCLogin(a.DB, providerID, in.RedirectURI, oidcOptsFromContext(c)...)
	if err != nil {
		if errors.Is(err, application.ErrOIDCProviderDisabled) {
			a.fail(c, 404, "NOT_FOUND", "OIDC 提供方不存在或已停用")
			return
		}
		a.fail(c, 422, "VALIDATION_FAILED", err.Error())
		return
	}
	a.ok(c, 200, gin.H{"authorization_url": authURL})
}

func (a *API) completeOIDCCallback(c *gin.Context) {
	providerID := c.Param("id")
	state := c.Query("state")
	code := c.Query("code")
	u, err := application.CompleteOIDCCallback(
		c.Request.Context(),
		a.DB,
		a.SecretVault,
		providerID,
		state,
		code,
		oidcHTTPClientFromContext(c),
		oidcOptsFromContext(c)...,
	)
	if err != nil {
		_ = audit(a.DB, c, "", "", "auth.oidc.login", providerID, "denied")
		a.fail(c, 401, "OIDC_AUTH_FAILED", "OIDC 登录校验失败")
		return
	}
	if a.newSession(c, u) != nil {
		a.fail(c, 503, "DATABASE_UNAVAILABLE", "登录暂不可用")
		return
	}
	a.ok(c, 200, u)
}

func (a *API) listProjectTeams(c *gin.Context) {
	projectID := c.Param("id")
	if !a.guard(c, projectID, "read") {
		return
	}
	items := []domain.Team{}
	if a.DB.Where("project_id = ?", projectID).Order("id").Find(&items).Error != nil {
		a.fail(c, 503, "DATABASE_UNAVAILABLE", "团队暂不可用")
		return
	}
	a.ok(c, 200, list(items))
}

func (a *API) createProjectTeam(c *gin.Context) {
	projectID := c.Param("id")
	if !a.guard(c, projectID, "member:manage") {
		return
	}
	var in struct {
		Name string `json:"name"`
	}
	if !a.bind(c, &in) {
		return
	}
	a.mutate(c, gin.H{"project_id": projectID, "name": in.Name}, func(tx *gorm.DB) (any, int, error) {
		team, err := application.CreateProjectTeam(tx, projectID, in.Name)
		if err != nil {
			if errors.Is(err, application.ErrInvalidPolicyInput) {
				return nil, 0, problem(422, "VALIDATION_FAILED", err.Error())
			}
			return nil, 0, err
		}
		return team, 201, audit(tx, c, user(c).ID, projectID, "team.create", team.ID, "succeeded")
	})
}

func (a *API) addTeamMember(c *gin.Context) {
	teamID := c.Param("id")
	var team domain.Team
	if a.DB.First(&team, "id = ?", teamID).Error != nil {
		a.fail(c, 404, "NOT_FOUND", "团队不存在")
		return
	}
	if !a.guard(c, team.ProjectID, "member:manage") {
		return
	}
	var in struct {
		UserID string `json:"user_id"`
		Role   string `json:"role"`
	}
	if !a.bind(c, &in) {
		return
	}
	a.mutate(c, gin.H{"team_id": teamID, "user_id": in.UserID, "role": in.Role}, func(tx *gorm.DB) (any, int, error) {
		tm, err := application.AddTeamMember(tx, teamID, in.UserID, in.Role)
		if err != nil {
			if errors.Is(err, application.ErrNotProjectMember) || errors.Is(err, application.ErrInvalidPolicyInput) {
				return nil, 0, problem(422, "VALIDATION_FAILED", err.Error())
			}
			return nil, 0, err
		}
		return tm, 201, audit(tx, c, user(c).ID, team.ProjectID, "team.member.add", in.UserID, "succeeded")
	})
}

func (a *API) listGroups(c *gin.Context) {
	items := []domain.Group{}
	if a.DB.Order("id").Limit(100).Find(&items).Error != nil {
		a.fail(c, 503, "DATABASE_UNAVAILABLE", "用户组暂不可用")
		return
	}
	a.ok(c, 200, list(items))
}

func (a *API) createGroup(c *gin.Context) {
	if user(c).Role != "system_admin" {
		a.fail(c, 403, "FORBIDDEN", "需要系统管理权限")
		return
	}
	var in struct {
		Name        string `json:"name"`
		Description string `json:"description"`
	}
	if !a.bind(c, &in) {
		return
	}
	a.mutate(c, in, func(tx *gorm.DB) (any, int, error) {
		g, err := application.CreateGroup(tx, in.Name, in.Description)
		if err != nil {
			if errors.Is(err, application.ErrInvalidPolicyInput) {
				return nil, 0, problem(422, "VALIDATION_FAILED", err.Error())
			}
			return nil, 0, err
		}
		return g, 201, audit(tx, c, user(c).ID, "", "group.create", g.ID, "succeeded")
	})
}

func (a *API) addGroupMember(c *gin.Context) {
	if user(c).Role != "system_admin" {
		a.fail(c, 403, "FORBIDDEN", "需要系统管理权限")
		return
	}
	groupID := c.Param("id")
	var in struct {
		UserID string `json:"user_id"`
	}
	if !a.bind(c, &in) {
		return
	}
	a.mutate(c, gin.H{"group_id": groupID, "user_id": in.UserID}, func(tx *gorm.DB) (any, int, error) {
		gm, err := application.AddGroupMember(tx, groupID, in.UserID)
		if err != nil {
			if errors.Is(err, application.ErrInvalidPolicyInput) {
				return nil, 0, problem(422, "VALIDATION_FAILED", err.Error())
			}
			return nil, 0, err
		}
		return gm, 201, audit(tx, c, user(c).ID, "", "group.member.add", in.UserID, "succeeded")
	})
}

func (a *API) bindTeamGroup(c *gin.Context) {
	teamID := c.Param("id")
	var team domain.Team
	if a.DB.First(&team, "id = ?", teamID).Error != nil {
		a.fail(c, 404, "NOT_FOUND", "团队不存在")
		return
	}
	if !a.guard(c, team.ProjectID, "member:manage") {
		return
	}
	var in struct {
		GroupID string `json:"group_id"`
		Role    string `json:"role"`
	}
	if !a.bind(c, &in) {
		return
	}
	a.mutate(c, gin.H{"team_id": teamID, "group_id": in.GroupID, "role": in.Role}, func(tx *gorm.DB) (any, int, error) {
		b, err := application.BindTeamGroup(tx, teamID, in.GroupID, in.Role)
		if err != nil {
			if errors.Is(err, application.ErrInvalidPolicyInput) {
				return nil, 0, problem(422, "VALIDATION_FAILED", err.Error())
			}
			return nil, 0, err
		}
		return b, 201, audit(tx, c, user(c).ID, team.ProjectID, "team.group.bind", in.GroupID, "succeeded")
	})
}

func (a *API) listResourcePolicies(c *gin.Context) {
	projectID := c.Param("id")
	if !a.guard(c, projectID, "read") {
		return
	}
	items := []domain.ResourcePolicy{}
	if a.DB.Where("project_id = ?", projectID).Order("created_at, id").Find(&items).Error != nil {
		a.fail(c, 503, "DATABASE_UNAVAILABLE", "策略暂不可用")
		return
	}
	var pr domain.PolicyRevision
	var rev int64
	if a.DB.First(&pr, "project_id = ?", projectID).Error == nil {
		rev = pr.Revision
	}
	a.ok(c, 200, gin.H{"items": items, "next_cursor": "", "policy_revision": rev})
}

func (a *API) createResourcePolicy(c *gin.Context) {
	projectID := c.Param("id")
	if !a.guard(c, projectID, "policy:manage") {
		return
	}
	var in application.CreateResourcePolicyInput
	if !a.bind(c, &in) {
		return
	}
	if in.ProjectID != "" && in.ProjectID != projectID {
		a.fail(c, 422, "VALIDATION_FAILED", "project_id 与路径不一致")
		return
	}
	in.ProjectID = projectID
	a.mutate(c, in, func(tx *gorm.DB) (any, int, error) {
		p, err := application.CreateResourcePolicy(tx, user(c).ID, in)
		if err != nil {
			if errors.Is(err, application.ErrSystemAdminBlocked) {
				return nil, 0, problem(403, "FORBIDDEN", err.Error())
			}
			if errors.Is(err, application.ErrInvalidPolicyInput) {
				return nil, 0, problem(422, "VALIDATION_FAILED", err.Error())
			}
			return nil, 0, err
		}
		return p, 201, audit(tx, c, user(c).ID, projectID, "policy.create", p.ID, "succeeded")
	})
}

func (a *API) revokeResourcePolicy(c *gin.Context) {
	policyID := c.Param("id")
	var existing domain.ResourcePolicy
	if a.DB.First(&existing, "id = ?", policyID).Error != nil {
		a.fail(c, 404, "NOT_FOUND", "策略不存在")
		return
	}
	if !a.guard(c, existing.ProjectID, "policy:manage") {
		return
	}
	a.mutate(c, gin.H{"policy_id": policyID}, func(tx *gorm.DB) (any, int, error) {
		p, err := application.RevokeResourcePolicy(tx, policyID)
		if err != nil {
			if errors.Is(err, application.ErrPolicyNotFound) {
				return nil, 0, problem(404, "NOT_FOUND", "策略不存在")
			}
			if errors.Is(err, application.ErrInvalidPolicyInput) {
				return nil, 0, problem(409, "INVALID_STATE", err.Error())
			}
			return nil, 0, err
		}
		return p, 200, audit(tx, c, user(c).ID, p.ProjectID, "policy.revoke", p.ID, "succeeded")
	})
}

func (a *API) evaluateResourcePolicy(c *gin.Context) {
	var in domain.PolicyEvalInput
	if !a.bind(c, &in) {
		return
	}
	if in.UserID == "" {
		in.UserID = user(c).ID
	}
	if in.UserID != user(c).ID && user(c).Role != "system_admin" {
		if !a.guard(c, in.ProjectID, "policy:manage") {
			return
		}
	} else {
		if !a.guard(c, in.ProjectID, "read") {
			return
		}
	}
	res, err := application.EvaluateResourcePolicy(a.DB, in)
	if err != nil {
		a.fail(c, 503, "DATABASE_UNAVAILABLE", "策略评估暂不可用")
		return
	}
	a.ok(c, 200, res)
}

func (a *API) validateAdmission(c *gin.Context) {
	var in struct {
		Target string                       `json:"target"`
		K8s    *domain.K8sAdmissionInput    `json:"k8s,omitempty"`
		Docker *domain.DockerAdmissionInput `json:"docker,omitempty"`
	}
	if !a.bind(c, &in) {
		return
	}
	isAdmin := user(c).Role == "system_admin"
	switch strings.ToLower(strings.TrimSpace(in.Target)) {
	case "k8s":
		if in.K8s == nil {
			a.fail(c, 422, "VALIDATION_FAILED", "缺少 k8s 准入对象")
			return
		}
		if !a.guard(c, in.K8s.ProjectID, "read") {
			return
		}
		k8sIn := *in.K8s
		k8sIn.IsClusterAdmin = isAdmin
		a.ok(c, 200, application.ValidateK8sAdmission(k8sIn))
	case "docker":
		if in.Docker == nil {
			a.fail(c, 422, "VALIDATION_FAILED", "缺少 docker 准入对象")
			return
		}
		if !a.guard(c, in.Docker.ProjectID, "read") {
			return
		}
		dockerIn := *in.Docker
		dockerIn.IsAdmin = isAdmin
		a.ok(c, 200, application.ValidateDockerAdmission(dockerIn))
	default:
		a.fail(c, 422, "VALIDATION_FAILED", "target 必须为 k8s 或 docker")
	}
}
