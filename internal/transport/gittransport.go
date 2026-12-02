package transport

import (
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"gorm.io/gorm"

	"saillet/internal/application"
	"saillet/internal/domain"
)

var gitTransportSlots = make(chan struct{}, 8)

func (a *API) registerGitTransportRoutes(r *gin.Engine, auth *gin.RouterGroup) {
	git := r.Group("/git")
	git.Use(func(c *gin.Context) {
		if c.Request.Method != "GET" && c.Request.Method != "HEAD" {
			if origin := c.GetHeader("Origin"); origin != "" && origin != a.PublicURL {
				gitFailure(c, 403, "ORIGIN_DENIED", "Git 请求来源无效")
				return
			}
		}
		c.Next()
	})
	git.GET("/:project/:repository/info/refs", a.gitHTTP)
	git.POST("/:project/:repository/git-upload-pack", a.gitHTTP)
	git.POST("/:project/:repository/git-receive-pack", a.gitHTTP)
	auth.GET("/repositories/:id/transport", a.gitTransportInfo)
}

func (a *API) gitTransportInfo(c *gin.Context) {
	var repo domain.GitRepository
	var project domain.Project
	if a.DB.First(&repo, "id = ?", c.Param("id")).Error != nil || !a.guard(c, repo.ProjectID, "read") {
		if !c.IsAborted() {
			a.fail(c, 404, "NOT_FOUND", "仓库不存在或无权访问")
		}
		return
	}
	if a.DB.First(&project, "id = ?", repo.ProjectID).Error != nil {
		a.fail(c, 404, "NOT_FOUND", "仓库不存在或无权访问")
		return
	}
	role := a.gitProjectRole(user(c), repo.ProjectID)
	a.ok(c, 200, gin.H{
		"clone_url": a.PublicURL + "/git/" + project.Slug + "/" + repo.Name + ".git",
		"username":  user(c).Username, "auth_method": "personal_access_token",
		"max_push_bytes": application.MaxGitPushBytes, "protected_branch": repo.DefaultBranch,
		"push_allowed":                  application.Allowed(a.DB, a.Enforcer, user(c), repo.ProjectID, "repo:write"),
		"protected_branch_push_allowed": role == "system_admin" || role == "project_owner" || role == "maintainer" || role == "developer" || role == "reporter",
		"protection_description":        "项目成员与系统管理员均可在授权项目内推送分支；默认分支保护规则仍防误删强推。",
	})
}

func (a *API) gitProjectRole(u domain.User, projectID string) string {
	if u.Role == "system_admin" {
		return u.Role
	}
	var member domain.ProjectMember
	if a.DB.Where("project_id = ? AND user_id = ?", projectID, u.ID).First(&member).Error != nil {
		return ""
	}
	return member.Role
}

func (a *API) gitHTTP(c *gin.Context) {
	defer boundGitRequest(c, 5*time.Minute)()
	c.Header("Cache-Control", "no-store")
	username, token, basic := c.Request.BasicAuth()
	if !basic || username == "" || token == "" {
		c.Header("WWW-Authenticate", `Basic realm="Saillet Git", charset="UTF-8"`)
		gitFailure(c, 401, "GIT_AUTHENTICATION_REQUIRED", "Git 访问需要用户名与有效的项目访问令牌")
		return
	}
	projectSlug, name := c.Param("project"), c.Param("repository")
	if !slugPattern.MatchString(projectSlug) || !strings.HasSuffix(name, ".git") || !slugPattern.MatchString(strings.TrimSuffix(name, ".git")) {
		gitFailure(c, 404, "NOT_FOUND", "仓库不存在或无权访问")
		return
	}
	var project domain.Project
	var repo domain.GitRepository
	if a.DB.First(&project, "slug = ?", projectSlug).Error != nil || a.DB.First(&repo, "project_id = ? AND name = ?", project.ID, strings.TrimSuffix(name, ".git")).Error != nil {
		gitFailure(c, 404, "NOT_FOUND", "仓库不存在或无权访问")
		return
	}
	service := "git-upload-pack"
	if c.Request.Method == "GET" {
		query := c.Request.URL.Query()
		if len(query) != 1 || len(query["service"]) != 1 {
			gitFailure(c, 400, "INVALID_GIT_SERVICE", "仅支持显式 Git Smart HTTP 服务")
			return
		}
		service = query.Get("service")
	} else if strings.HasSuffix(c.Request.URL.Path, "/git-receive-pack") {
		service = "git-receive-pack"
	}
	if service != "git-upload-pack" && service != "git-receive-pack" {
		gitFailure(c, 400, "INVALID_GIT_SERVICE", "不支持的 Git 服务")
		return
	}
	scope := "git:read"
	if service == "git-receive-pack" {
		scope = "git:write"
	}
	u, err := application.AuthenticatePAT(a.DB, token, project.ID, scope)
	if err != nil || u.Username != username {
		if c.Request.Method == "POST" && service == "git-receive-pack" {
			// Unauthenticated input is never recorded as a trusted actor identity.
			_ = audit(a.DB, c, "", project.ID, "git.push.denied", repo.ID, "denied")
		}
		// A credential failure and an unknown private repository look identical.
		gitFailure(c, 404, "NOT_FOUND", "仓库不存在或无权访问")
		return
	}
	if repo.Status != "ready" || repo.Provider != "internal" || repo.Visibility != "private" {
		gitFailure(c, 409, "REPOSITORY_NOT_READY", "仓库尚未就绪")
		return
	}
	if c.Request.Method == "POST" {
		kind, _, e := mime.ParseMediaType(c.GetHeader("Content-Type"))
		if e != nil || kind != "application/x-"+service+"-request" {
			gitFailure(c, 415, "INVALID_GIT_CONTENT_TYPE", "Git 请求类型不匹配")
			return
		}
		if encoding := c.GetHeader("Content-Encoding"); encoding != "" && encoding != "identity" && encoding != "gzip" {
			gitFailure(c, 415, "UNSUPPORTED_GIT_ENCODING", "Git 请求仅支持 identity 或 gzip 编码")
			return
		}
		if c.Request.ContentLength > application.MaxGitPushBytes {
			gitFailure(c, 413, "GIT_REQUEST_TOO_LARGE", "单次 Git 传输最多 256 MiB")
			return
		}
	}
	select {
	case gitTransportSlots <- struct{}{}:
		defer func() { <-gitTransportSlots }()
	default:
		c.Header("Retry-After", "5")
		gitFailure(c, 429, "GIT_BUSY", "Git 传输并发已满，请稍后重试")
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, application.MaxGitPushBytes)
	var requestBody io.Reader = c.Request.Body
	if c.GetHeader("Content-Encoding") == "gzip" {
		decoded, e := gzip.NewReader(c.Request.Body)
		if e != nil {
			gitFailure(c, 400, "INVALID_GIT_ENCODING", "Git gzip 请求体无效")
			return
		}
		defer decoded.Close()
		requestBody = decoded
	}
	var operation domain.Operation
	push := c.Request.Method == "POST" && service == "git-receive-pack"
	if push {
		operation = domain.Operation{ID: uuid.NewString(), ProjectID: project.ID, ActorID: u.ID, Kind: "git.push", TargetID: repo.ID, Status: "running", Stage: "git.receive-pack", Revision: 1, CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()}
		err = a.DB.Transaction(func(tx *gorm.DB) error {
			if e := tx.Create(&operation).Error; e != nil {
				return e
			}
			return audit(tx, c, u.ID, project.ID, "git.push.started", repo.ID, "running")
		})
		if err != nil {
			gitFailure(c, 503, "DATABASE_UNAVAILABLE", "无法保存推送意图")
			return
		}
		c.Header("X-Operation-ID", operation.ID)
	}
	response, err := application.GitHTTP(c.Request.Context(), application.GitHTTPInput{DataDir: a.DataDir, RepositoryID: repo.ID, ActorID: u.ID, Role: a.gitProjectRole(u, project.ID), DefaultBranch: repo.DefaultBranch, Method: c.Request.Method, Service: service, Query: c.Request.URL.RawQuery, ContentType: c.GetHeader("Content-Type"), Protocol: c.GetHeader("Git-Protocol"), Body: requestBody, Authorize: func(ctx context.Context) (string, error) {
		fresh, e := application.AuthenticatePAT(a.DB.WithContext(ctx), token, project.ID, "git:write")
		if e != nil || fresh.Username != username {
			return "", fmt.Errorf("credential no longer authorized")
		}
		role := a.gitProjectRole(fresh, project.ID)
		if role == "" {
			return "", fmt.Errorf("project membership revoked")
		}
		return role, nil
	}})
	result, message := "succeeded", ""
	if err != nil {
		result, message = "unknown", "Git 传输未完成；请拉取并核对远端引用后重试"
	} else if push && response.PushResult != "succeeded" {
		result, message = "failed", "推送被保护规则拒绝或引用未按预期更新"
	}
	if response != nil {
		defer response.Body.Close()
	}
	if push {
		finalErr := a.DB.Transaction(func(tx *gorm.DB) error {
			r := tx.Model(&domain.Operation{}).Where("id = ? AND revision = ?", operation.ID, operation.Revision).Updates(map[string]any{"status": result, "error": message, "revision": operation.Revision + 1, "updated_at": time.Now().UTC()})
			if r.Error != nil || r.RowsAffected != 1 {
				return fmt.Errorf("unable to persist Git push result")
			}
			return audit(tx, c, u.ID, project.ID, "git.push."+result, repo.ID, result)
		})
		if finalErr != nil {
			gitFailure(c, 503, "GIT_RESULT_UNCONFIRMED", "Git 结果未能持久化；请拉取远端核对引用")
			return
		}
	}
	if err != nil {
		gitFailure(c, 503, "GIT_TRANSPORT_FAILED", message)
		return
	}
	for _, name := range []string{"Content-Type", "Expires", "Pragma"} {
		if value := response.Headers.Get(name); value != "" {
			c.Header(name, value)
		}
	}
	c.Status(response.Status)
	_, _ = io.Copy(c.Writer, response.Body)
}

func gitFailure(c *gin.Context, status int, code, message string) {
	c.Header("X-Saillet-Error", code)
	c.String(status, "%s\n", message)
	c.Abort()
}

// A context timeout alone cannot interrupt net/http request-body reads. Bind
// the same deadline to the socket and wake blocked reads on early cancellation.
func boundGitRequest(c *gin.Context, timeout time.Duration) func() {
	ctx, cancel := context.WithTimeout(c.Request.Context(), timeout)
	c.Request = c.Request.WithContext(ctx)
	controller := http.NewResponseController(c.Writer)
	deadline, _ := ctx.Deadline()
	_ = controller.SetReadDeadline(deadline)
	callbackDone := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(callbackDone)
		_ = controller.SetReadDeadline(time.Now())
	})
	return func() {
		// Wait for an already-running cancellation callback before resetting the
		// connection deadline, otherwise it could poison a later keepalive request.
		if !stop() {
			<-callbackDone
		}
		cancel()
		_ = controller.SetReadDeadline(time.Time{})
	}
}
