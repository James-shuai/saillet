package transport

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/casbin/casbin/v2"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"saillet/internal/agentpki"
	"saillet/internal/application"
	"saillet/internal/domain"
	"saillet/internal/runnerpki"
	"saillet/internal/webassets"
	"saillet/migrations"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

type API struct {
	RunnerAuthority             *runnerpki.Authority
	AgentAuthority              *agentpki.Authority
	RunnerLeaseKey              []byte
	RunnerLeasesEnabled      bool
	RunnerSourcesEnabled     bool
	RunnerCheckoutEnabled       bool
	RunnerBuildInputsEnabled    bool
	RunnerExecutionFactsEnabled bool
	RequestHashKey              []byte
	SecretVault              *application.SecretKeyring
	DB                       *gorm.DB
	Enforcer                 *casbin.Enforcer
	DataDir                  string
	PublicURL                string
	RegistryUpstreamURL      string
	RegistryHTTPClient       *http.Client
	Secure                   bool
	loginMu                  sync.Mutex
	failures                 map[string]failure
	dummyHash                string
}
type failure struct {
	N     int
	Until time.Time
}
type apiError struct {
	Status        int
	Code, Message string
}

func (e *apiError) Error() string                  { return e.Message }
func problem(code int, name, message string) error { return &apiError{code, name, message} }
func (a *API) fail(c *gin.Context, status int, code, message string) {
	c.AbortWithStatusJSON(status, gin.H{"error": gin.H{"code": code, "message": message, "request_id": c.GetString("request_id")}})
}
func (a *API) ok(c *gin.Context, status int, data any) {
	c.JSON(status, gin.H{"data": data, "request_id": c.GetString("request_id")})
}
func user(c *gin.Context) domain.User { return c.MustGet("user").(domain.User) }
func list(items any) gin.H            { return gin.H{"items": items, "next_cursor": ""} }
func (a *API) bind(c *gin.Context, v any) bool {
	dec := json.NewDecoder(c.Request.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		a.fail(c, 400, "INVALID_REQUEST", "请求格式无效或包含未知字段")
		return false
	}
	if dec.Decode(new(any)) != io.EOF {
		a.fail(c, 400, "INVALID_REQUEST", "仅接受一个 JSON 对象")
		return false
	}
	return true
}
func New(db *gorm.DB, dataDir, publicURL string) (*gin.Engine, error) {
	en, e := application.NewEnforcer()
	if e != nil {
		return nil, e
	}
	parsed, e := url.Parse(publicURL)
	if e != nil || parsed.Host == "" || parsed.Path != "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return nil, fmt.Errorf("SAILLET_PUBLIC_URL must be an origin without trailing slash")
	}
	if parsed.Scheme == "http" && parsed.Hostname() != "localhost" && parsed.Hostname() != "127.0.0.1" {
		return nil, fmt.Errorf("HTTP is only allowed on loopback")
	}
	requestKey, e := application.LoadRequestHashKey(dataDir)
	if e != nil {
		return nil, e
	}
	keyringPath := os.Getenv("SAILLET_MASTER_KEY_FILE")
	explicitKeyring := keyringPath != ""
	if !explicitKeyring {
		keyringPath = filepath.Join(dataDir, "keys", "master-keyring.json")
	}
	keyringPath, keyringPathError := filepath.Abs(keyringPath)
	if keyringPathError != nil {
		return nil, fmt.Errorf("invalid master key path")
	}
	secretVault, vaultError := application.LoadSecretKeyring(keyringPath)
	if vaultError != nil {
		if !errors.Is(vaultError, os.ErrNotExist) || explicitKeyring {
			return nil, fmt.Errorf("external credential keyring is unavailable or invalid; check SAILLET_MASTER_KEY_FILE")
		}
		secretVault = nil
	}
	runnerAuthority, runnerCAError := LoadRunnerAuthority(dataDir)
	if runnerCAError != nil {
		return nil, runnerCAError
	}
	agentAuthority, agentCAError := LoadAgentAuthority(dataDir)
	if agentCAError != nil {
		return nil, agentCAError
	}
	a := &API{RunnerLeaseKey: requestKey, RunnerLeasesEnabled: os.Getenv("SAILLET_RUNNER_LEASES_ENABLED") == "1" && runnerAuthority != nil && os.Getenv("SAILLET_RUNNER_ADDR") != "", RunnerAuthority: runnerAuthority, AgentAuthority: agentAuthority, SecretVault: secretVault, RequestHashKey: requestKey, DB: db, Enforcer: en, DataDir: dataDir, PublicURL: publicURL, Secure: parsed.Scheme == "https", failures: map[string]failure{}, dummyHash: application.PasswordHash(application.Token())}
	a.RunnerSourcesEnabled = a.RunnerLeasesEnabled && os.Getenv("SAILLET_RUNNER_SOURCES_ENABLED") == "1"
	a.RunnerCheckoutEnabled = a.RunnerSourcesEnabled && os.Getenv("SAILLET_RUNNER_CHECKOUT_ENABLED") == "1"
	a.RunnerBuildInputsEnabled = a.RunnerCheckoutEnabled && os.Getenv("SAILLET_RUNNER_BUILD_INPUTS_ENABLED") == "1"
	a.RunnerExecutionFactsEnabled = a.RunnerBuildInputsEnabled && os.Getenv("SAILLET_RUNNER_EXECUTION_FACTS_ENABLED") == "1"
	var registrySigningKey *application.RegistrySigningKey
	if dataDir != "" {
		if rk, rkErr := application.LoadOrInitRegistrySigningKey(dataDir); rkErr == nil {
			registrySigningKey = rk
		}
	}
	gin.SetMode(gin.ReleaseMode)
	r := gin.New()
	_ = r.SetTrustedProxies(nil)
	r.Use(gin.Recovery(), func(c *gin.Context) {
		c.Set("request_id", uuid.NewString())
		c.Header("X-Request-ID", c.GetString("request_id"))
		c.Header("X-Content-Type-Options", "nosniff")
		c.Header("Referrer-Policy", "same-origin")
		c.Header("X-Frame-Options", "DENY")
		if strings.HasPrefix(c.Request.URL.Path, "/api/") {
			c.Header("Cache-Control", "no-store")
		}
		if strings.HasPrefix(c.Request.URL.Path, "/api/") && !strings.HasPrefix(c.Request.URL.Path, "/api/v1/webhooks/") {
			c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 65536)
		}
		c.Next()
	})
	r.GET("/healthz", func(c *gin.Context) { c.JSON(200, gin.H{"status": "alive"}) })
	r.GET("/readyz", func(c *gin.Context) {
		conn, e := db.DB()
		if e != nil || conn.PingContext(c.Request.Context()) != nil {
			a.fail(c, 503, "DATABASE_UNAVAILABLE", "数据库暂不可用")
			return
		}
		if migrations.Verify(db, db.Dialector.Name()) != nil {
			a.fail(c, 503, "MIGRATION_REQUIRED", "请先运行 migrate")
			return
		}
		a.ok(c, 200, gin.H{"status": "ready"})
	})
	api := r.Group("/api/v1")
	api.Use(a.origin)
	api.POST("/auth/login", a.login)
	api.POST("/auth/refresh", a.refresh)
	auth := api.Group("")
	auth.Use(a.session)
	auth.GET("/auth/me", func(c *gin.Context) { a.ok(c, 200, user(c)) })
	auth.POST("/auth/logout", a.logout)
	auth.POST("/auth/password", a.password)
	auth.Use(func(c *gin.Context) {
		if user(c).MustChangePassword {
			a.fail(c, 403, "PASSWORD_CHANGE_REQUIRED", "首次登录请更换密码")
			return
		}
		c.Next()
	})
	auth.GET("/auth/menus", a.menus)
	auth.GET("/system/capabilities", a.capabilities)
	auth.GET("/projects", a.projects)
	auth.POST("/projects", a.createProject)
	auth.PATCH("/projects/:id", a.updateProject)
	auth.DELETE("/projects/:id", a.deleteProject)
	auth.GET("/projects/:id/members", a.members)
	auth.POST("/projects/:id/members", a.addMember)
	auth.PATCH("/projects/:id/members/:user_id", a.updateMember)
	auth.DELETE("/projects/:id/members/:user_id", a.removeMember)
	auth.GET("/users", a.users)
	auth.POST("/users", a.createUser)
	auth.PATCH("/users/:id", a.updateUser)
	auth.GET("/users/:id/memberships", a.userMemberships)
	auth.PUT("/users/:id/memberships", a.replaceUserMemberships)
	auth.GET("/dashboard", a.dashboard)
	auth.GET("/audits", a.audits)
	auth.GET("/projects/:id/repositories", a.repositories)
	auth.POST("/projects/:id/repositories", a.createRepository)
	auth.DELETE("/repositories/:id", a.deleteRepository)
	auth.GET("/repositories/:id/refs", a.refs)
	auth.GET("/operations/:id", a.operation)
	a.registerCredentialRoutes(auth)
	a.registerGitBrowseRoutes(auth)
	a.registerGitTransportRoutes(r, auth)
	a.registerExternalCredentialRoutes(auth)
	a.registerIntegrationRoutes(auth)
	a.registerPipelineRoutes(auth)
	a.registerRunnerRoutes(auth)
	a.registerLeaseReadRoutes(auth)
	a.registerMergeRequestRoutes(auth)
	a.registerSSHKeyRoutes(auth)
	a.registerIAMPolicyRoutes(api, auth)
	a.registerWebhookRoutes(r, auth)
	a.registerPipelineExecutionRoutes(auth)
	a.registerRegistryRoutes(auth)
	a.registerOCIGatewayRoutes(r, OCIGatewayOptions{UpstreamURL: os.Getenv("SAILLET_OCI_UPSTREAM_URL"), PublicURL: publicURL, TokenSigningKey: registrySigningKey})
	a.registerReleaseRoutes(auth)
	a.registerClusterRoutes(auth)
	a.registerDeliveryRoutes(auth)
	r.GET("/downloads/saillet-agent", a.downloadSailletAgent)
	// Unknown API routes must never return the SPA or pretend that an external operation succeeded.
	r.NoRoute(func(c *gin.Context) {
		if strings.HasPrefix(c.Request.URL.Path, "/git/") {
			c.Data(404, "text/plain; charset=utf-8", []byte("repository not found\n"))
			return
		}
		if strings.HasPrefix(c.Request.URL.Path, "/api/") || strings.HasPrefix(c.Request.URL.Path, "/runner/") {
			a.fail(c, 404, "NOT_FOUND", "接口不存在")
			return
		}
		if c.Request.Method != "GET" {
			c.Status(405)
			return
		}
		sub, _ := fs.Sub(webassets.Files, "dist")
		path := strings.TrimPrefix(c.Request.URL.Path, "/")
		b, err := fs.ReadFile(sub, path)
		if err != nil {
			b, err = fs.ReadFile(sub, "index.html")
			path = "index.html"
		}
		if err != nil {
			c.Status(404)
			return
		}
		contentType := "application/octet-stream"
		switch {
		case strings.HasSuffix(path, ".html"):
			contentType = "text/html; charset=utf-8"
		case strings.HasSuffix(path, ".js"):
			contentType = "text/javascript"
		case strings.HasSuffix(path, ".css"):
			contentType = "text/css"
		case strings.HasSuffix(path, ".svg"):
			contentType = "image/svg+xml"
		}
		c.Data(200, contentType, b)
	})
	return r, nil
}
func (a *API) origin(c *gin.Context) {
	if c.Request.Method != "GET" && c.Request.Method != "HEAD" {
		if origin := c.GetHeader("Origin"); origin != "" && origin != a.PublicURL {
			a.fail(c, 403, "ORIGIN_DENIED", "请求来源无效")
			return
		}
	}
	c.Next()
}
func (a *API) session(c *gin.Context) {
	token, e := c.Cookie("saillet_access")
	if e != nil {
		a.fail(c, 401, "UNAUTHENTICATED", "请先登录")
		return
	}
	var s domain.Session
	now := time.Now().UTC()
	if a.DB.Where("access_hash = ? AND revoked_at IS NULL AND access_expires > ?", application.Hash(token), now).First(&s).Error != nil {
		a.fail(c, 401, "SESSION_EXPIRED", "会话已过期，请重新登录")
		return
	}
	var u domain.User
	if a.DB.Where("id = ? AND status = ?", s.UserID, "active").First(&u).Error != nil {
		a.fail(c, 401, "SESSION_REVOKED", "账号或会话已停用")
		return
	}
	if c.Request.Method != "GET" && c.Request.Method != "HEAD" && !csrf(c, s) {
		a.fail(c, 403, "CSRF_INVALID", "请求校验失败，请刷新页面")
		return
	}
	c.Set("user", u)
	c.Set("session", s)
	c.Next()
}
func csrf(c *gin.Context, s domain.Session) bool {
	return subtle.ConstantTimeCompare([]byte(application.Hash(c.GetHeader("X-CSRF-Token"))), []byte(s.CSRFHash)) == 1
}
func (a *API) cookies(c *gin.Context, access, refresh, csrf string) {
	c.SetSameSite(http.SameSiteStrictMode)
	if access == "" {
		c.SetCookie("saillet_access", "", -1, "/", "", a.Secure, true)
		c.SetCookie("saillet_refresh", "", -1, "/api/v1/auth", "", a.Secure, true)
		c.SetCookie("saillet_csrf", "", -1, "/", "", a.Secure, false)
		return
	}
	c.SetCookie("saillet_access", access, 900, "/", "", a.Secure, true)
	c.SetCookie("saillet_refresh", refresh, 604800, "/api/v1/auth", "", a.Secure, true)
	c.SetCookie("saillet_csrf", csrf, 604800, "/", "", a.Secure, false)
}
func (a *API) newSession(c *gin.Context, u domain.User) error {
	access, refresh, csrf := application.Token(), application.Token(), application.Token()
	s := domain.Session{ID: uuid.NewString(), UserID: u.ID, AccessHash: application.Hash(access), RefreshHash: application.Hash(refresh), CSRFHash: application.Hash(csrf), AccessExpires: time.Now().UTC().Add(15 * time.Minute), RefreshExpires: time.Now().UTC().Add(7 * 24 * time.Hour)}
	if e := a.DB.Transaction(func(tx *gorm.DB) error {
		if e := tx.Create(&s).Error; e != nil {
			return e
		}
		return audit(tx, c, u.ID, "", "auth.login", u.ID, "succeeded")
	}); e != nil {
		return e
	}
	a.cookies(c, access, refresh, csrf)
	return nil
}
func (a *API) login(c *gin.Context) {
	var in struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if !a.bind(c, &in) {
		return
	}
	if len(in.Username) > 64 || len(in.Password) > 1024 {
		a.fail(c, 400, "INVALID_REQUEST", "账号或密码长度无效")
		return
	}
	key := c.ClientIP() + ":" + strings.ToLower(in.Username)
	a.loginMu.Lock()
	f := a.failures[key]
	if time.Now().After(f.Until) {
		f = failure{Until: time.Now().Add(15 * time.Minute)}
	}
	if f.N >= 5 {
		a.loginMu.Unlock()
		a.fail(c, 429, "LOGIN_RATE_LIMIT", "登录尝试过多，请 15 分钟后重试")
		return
	}
	f.N++
	if len(a.failures) > 10000 {
		for k, v := range a.failures {
			if time.Now().After(v.Until) {
				delete(a.failures, k)
			}
		}
	}
	a.failures[key] = f
	a.loginMu.Unlock()
	var u domain.User
	err := a.DB.Where("username = ?", in.Username).First(&u).Error
	hash := u.PasswordHash
	if err != nil {
		hash = a.dummyHash
	}
	valid := application.VerifyPassword(hash, in.Password)
	if err != nil || !valid || u.Status != "active" {
		_ = audit(a.DB, c, u.ID, "", "auth.login", u.ID, "denied")
		a.fail(c, 401, "INVALID_CREDENTIALS", "账号或密码错误")
		return
	}
	if a.newSession(c, u) != nil {
		a.fail(c, 503, "DATABASE_UNAVAILABLE", "登录暂不可用")
		return
	}
	a.loginMu.Lock()
	delete(a.failures, key)
	a.loginMu.Unlock()
	a.ok(c, 200, u)
}
func (a *API) refresh(c *gin.Context) {
	token, e := c.Cookie("saillet_refresh")
	if e != nil {
		a.fail(c, 401, "SESSION_EXPIRED", "请重新登录")
		return
	}
	var s domain.Session
	if a.DB.Where("refresh_hash = ? AND revoked_at IS NULL AND refresh_expires > ?", application.Hash(token), time.Now().UTC()).First(&s).Error != nil || !csrf(c, s) {
		a.fail(c, 401, "SESSION_EXPIRED", "刷新会话已失效")
		return
	}
	var u domain.User
	if a.DB.Where("id = ? AND status = ?", s.UserID, "active").First(&u).Error != nil {
		a.fail(c, 401, "SESSION_REVOKED", "账号已停用")
		return
	}
	access, refresh, cs := application.Token(), application.Token(), application.Token()
	res := a.DB.Model(&domain.Session{}).Where("id = ? AND refresh_hash = ? AND revoked_at IS NULL", s.ID, s.RefreshHash).Updates(map[string]any{"access_hash": application.Hash(access), "refresh_hash": application.Hash(refresh), "csrf_hash": application.Hash(cs), "access_expires": time.Now().UTC().Add(15 * time.Minute)})
	if res.Error != nil || res.RowsAffected != 1 {
		a.fail(c, 401, "SESSION_EXPIRED", "刷新会话已失效")
		return
	}
	a.cookies(c, access, refresh, cs)
	a.ok(c, 200, u)
}
func (a *API) logout(c *gin.Context) {
	s := c.MustGet("session").(domain.Session)
	e := a.DB.Transaction(func(tx *gorm.DB) error {
		if e := tx.Model(&domain.Session{}).Where("id = ?", s.ID).Update("revoked_at", time.Now().UTC()).Error; e != nil {
			return e
		}
		return audit(tx, c, user(c).ID, "", "auth.logout", s.ID, "succeeded")
	})
	if e != nil {
		a.fail(c, 503, "DATABASE_UNAVAILABLE", "退出失败，请重试")
		return
	}
	a.cookies(c, "", "", "")
	a.ok(c, 200, gin.H{"revoked": true})
}
func (a *API) password(c *gin.Context) {
	var in struct {
		Current string `json:"current_password"`
		Next    string `json:"new_password"`
	}
	if !a.bind(c, &in) {
		return
	}
	u := user(c)
	if len(in.Next) < 12 || len(in.Next) > 128 || in.Next == in.Current {
		a.fail(c, 422, "PASSWORD_POLICY", "新密码须为 12–128 个字符，且不能与原密码相同")
		return
	}
	if !application.VerifyPassword(u.PasswordHash, in.Current) {
		a.fail(c, 403, "INVALID_CREDENTIALS", "原密码错误")
		return
	}
	hash := application.PasswordHash(in.Next)
	e := a.DB.Transaction(func(tx *gorm.DB) error {
		r := tx.Model(&domain.User{}).Where("id = ? AND password_hash = ?", u.ID, u.PasswordHash).Updates(map[string]any{"password_hash": hash, "must_change_password": false})
		if r.Error != nil {
			return r.Error
		}
		if r.RowsAffected != 1 {
			return fmt.Errorf("conflict")
		}
		if e := tx.Model(&domain.Session{}).Where("user_id = ? AND revoked_at IS NULL", u.ID).Update("revoked_at", time.Now().UTC()).Error; e != nil {
			return e
		}
		return audit(tx, c, u.ID, "", "auth.password", u.ID, "succeeded")
	})
	if e != nil {
		a.fail(c, 409, "REVISION_CONFLICT", "密码已变更，请重新登录")
		return
	}
	a.cookies(c, "", "", "")
	a.ok(c, 200, gin.H{"reauthenticate": true})
}
func audit(db *gorm.DB, c *gin.Context, actor, project, action, target, result string) error {
	return db.Create(&domain.AuditEvent{ID: uuid.NewString(), ActorID: actor, ProjectID: project, Action: action, TargetID: target, Result: result, RequestID: c.GetString("request_id"), CreatedAt: time.Now().UTC()}).Error
}
func (a *API) guard(c *gin.Context, project, action string) bool {
	if !application.Allowed(a.DB, a.Enforcer, user(c), project, action) {
		_ = audit(a.DB, c, user(c).ID, project, action, project, "denied")
		a.fail(c, 404, "NOT_FOUND", "资源不存在或无权访问")
		return false
	}
	return true
}

// A reservation and its domain writes commit together; concurrent duplicates receive the committed response.
func (a *API) mutate(c *gin.Context, input any, fn func(*gorm.DB) (any, int, error)) {
	key := c.GetHeader("Idempotency-Key")
	if len(key) < 8 || len(key) > 128 {
		a.fail(c, 400, "IDEMPOTENCY_KEY_REQUIRED", "请提供 8–128 字符的 Idempotency-Key")
		return
	}
	b, _ := json.Marshal(input)
	route := c.Request.Method + " " + c.Request.URL.Path
	hash := application.KeyedHash(a.RequestHashKey, string(b))
	var body string
	status := 200
	replayed := false
	err := a.DB.Transaction(func(tx *gorm.DB) error {
		rec := domain.IdempotencyRecord{ID: uuid.NewString(), ActorID: user(c).ID, Route: route, Key: key, RequestHash: hash, Response: "", Status: 0, CreatedAt: time.Now().UTC()}
		result := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&rec)
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected == 0 {
			rec = domain.IdempotencyRecord{}
			if e := tx.Where("actor_id = ? AND route = ? AND key = ?", user(c).ID, route, key).First(&rec).Error; e != nil {
				return e
			}
			if rec.RequestHash != hash {
				return problem(409, "IDEMPOTENCY_CONFLICT", "同一幂等键不能用于不同请求")
			}
			body, status, replayed = rec.Response, rec.Status, true
			return nil
		}
		data, s, e := fn(tx)
		if e != nil {
			return e
		}
		encoded, e := json.Marshal(data)
		if e != nil {
			return e
		}
		body, status = string(encoded), s
		return tx.Model(&rec).Updates(map[string]any{"response": body, "status": status}).Error
	})
	if err != nil {
		var p *apiError
		if errors.As(err, &p) {
			a.fail(c, p.Status, p.Code, p.Message)
		} else {
			a.fail(c, 409, "WRITE_CONFLICT", "写入失败，名称可能已存在；请刷新后重试")
		}
		return
	}
	if replayed {
		c.Header("X-Idempotent-Replayed", "true")
	}
	a.ok(c, status, json.RawMessage(body))
}

var slugPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{1,47}$`)

func (a *API) projects(c *gin.Context) {
	items := []domain.Project{}
	q := a.DB
	if user(c).Role != "system_admin" {
		q = q.Where("id IN (?)", a.DB.Model(&domain.ProjectMember{}).Select("project_id").Where("user_id = ?", user(c).ID))
	}
	if s := c.Query("search"); s != "" {
		q = q.Where("LOWER(name) LIKE ?", "%"+strings.ToLower(s)+"%")
	}
	q = q.Order("id")
	if cursor := c.Query("cursor"); cursor != "" {
		q = q.Where("id > ?", cursor)
	}
	if q.Limit(101).Find(&items).Error != nil {
		a.fail(c, 503, "DATABASE_UNAVAILABLE", "项目暂不可用")
		return
	}
	next := ""
	if len(items) > 100 {
		next = items[99].ID
		items = items[:100]
	}
	a.ok(c, 200, gin.H{"items": items, "next_cursor": next})
}
func (a *API) createProject(c *gin.Context) {
	if user(c).Status != "active" {
		a.fail(c, 403, "FORBIDDEN", "账号未激活")
		return
	}
	var in struct {
		Name        string `json:"name"`
		Slug        string `json:"slug"`
		Description string `json:"description"`
	}
	if !a.bind(c, &in) {
		return
	}
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len(in.Name) > 100 || !slugPattern.MatchString(in.Slug) || len(in.Description) > 1000 {
		a.fail(c, 422, "VALIDATION_FAILED", "请填写项目名称，标识使用 2–48 位小写字母、数字或连字符")
		return
	}
	a.mutate(c, in, func(tx *gorm.DB) (any, int, error) {
		p := domain.Project{ID: uuid.NewString(), Name: in.Name, Slug: in.Slug, Description: in.Description, Revision: 1, CreatedAt: time.Now().UTC()}
		if e := tx.Create(&p).Error; e != nil {
			return nil, 0, e
		}
		if e := tx.Create(&domain.ProjectMember{ProjectID: p.ID, UserID: user(c).ID, Role: "project_owner"}).Error; e != nil {
			return nil, 0, e
		}
		if e := tx.Create(&domain.Team{ID: uuid.NewString(), ProjectID: p.ID, Name: "默认团队"}).Error; e != nil {
			return nil, 0, e
		}
		return p, 201, audit(tx, c, user(c).ID, p.ID, "project.create", p.ID, "succeeded")
	})
}
func (a *API) updateProject(c *gin.Context) {
	id := c.Param("id")
	if !a.guard(c, id, "project:edit") {
		return
	}
	var in struct {
		Name        string `json:"name"`
		Description string `json:"description"`
	}
	if !a.bind(c, &in) {
		return
	}
	rev, revisionErr := strconv.ParseInt(c.GetHeader("If-Match"), 10, 64)
	if revisionErr != nil || rev < 1 || strings.TrimSpace(in.Name) == "" || len(in.Name) > 100 || len(in.Description) > 1000 {
		a.fail(c, 422, "VALIDATION_FAILED", "请填写有效名称和 If-Match revision")
		return
	}
	a.mutate(c, gin.H{"input": in, "revision": rev}, func(tx *gorm.DB) (any, int, error) {
		r := tx.Model(&domain.Project{}).Where("id = ? AND revision = ?", id, rev).Updates(map[string]any{"name": in.Name, "description": in.Description, "revision": rev + 1})
		if r.Error != nil {
			return nil, 0, r.Error
		}
		if r.RowsAffected != 1 {
			return nil, 0, problem(409, "REVISION_CONFLICT", "项目已更新，请刷新后重试")
		}
		var p domain.Project
		if e := tx.First(&p, "id = ?", id).Error; e != nil {
			return nil, 0, e
		}
		return p, 200, audit(tx, c, user(c).ID, id, "project.update", id, "succeeded")
	})
}

func (a *API) deleteProject(c *gin.Context) {
	id := c.Param("id")
	if !a.guard(c, id, "project:edit") {
		return
	}
	a.mutate(c, gin.H{"project_id": id}, func(tx *gorm.DB) (any, int, error) {
		var p domain.Project
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&p, "id = ?", id).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return nil, 0, problem(404, "NOT_FOUND", "项目不存在")
			}
			return nil, 0, err
		}
		for _, guardCheck := range []struct {
			table string
			label string
		}{
			{"clusters", "Kubernetes 集群 / Docker 主机池"},
			{"applications", "应用"},
			{"pipeline_definitions", "流水线"},
			{"registry_repositories", "镜像仓库"},
			{"git_repositories", "代码仓库"},
		} {
			var n int64
			if err := tx.Table(guardCheck.table).Where("project_id = ?", id).Count(&n).Error; err != nil {
				return nil, 0, err
			}
			if n > 0 {
				return nil, 0, problem(409, "PROJECT_NOT_EMPTY", fmt.Sprintf("项目下仍有 %d 个%s，请先清理后再删除项目", n, guardCheck.label))
			}
		}
		teamIDs := tx.Model(&domain.Team{}).Select("id").Where("project_id = ?", id)
		credIDs := tx.Model(&domain.ExternalCredential{}).Select("id").Where("project_id = ?", id)
		ruleIDs := tx.Model(&domain.AlertRule{}).Select("id").Where("project_id = ?", id)
		envIDs := tx.Table("environments").Select("id").Where("project_id = ?", id)
		runnerIDs := tx.Table("runner_identities").Select("id").Where("project_id = ?", id)
		for _, stmt := range []func(*gorm.DB) error{
			func(d *gorm.DB) error { return d.Table("release_resources").Where("environment_id IN (?)", envIDs).Delete(nil).Error },
			func(d *gorm.DB) error { return d.Table("environment_permissions").Where("environment_id IN (?)", envIDs).Delete(nil).Error },
			func(d *gorm.DB) error { return d.Table("runner_checkout_commands").Where("runner_id IN (?)", runnerIDs).Delete(nil).Error },
			func(d *gorm.DB) error { return d.Table("runner_source_commands").Where("runner_id IN (?)", runnerIDs).Delete(nil).Error },
			func(d *gorm.DB) error { return d.Table("runner_lease_commands").Where("runner_id IN (?)", runnerIDs).Delete(nil).Error },
			func(d *gorm.DB) error { return d.Where("team_id IN (?)", teamIDs).Delete(&domain.TeamGroupBinding{}).Error },
			func(d *gorm.DB) error { return d.Where("team_id IN (?)", teamIDs).Delete(&domain.TeamMember{}).Error },
			func(d *gorm.DB) error { return d.Where("credential_id IN (?)", credIDs).Delete(&domain.ExternalCredentialVersion{}).Error },
			func(d *gorm.DB) error { return d.Where("rule_id IN (?)", ruleIDs).Delete(&domain.AlertEvent{}).Error },
		} {
			if err := stmt(tx); err != nil {
				return nil, 0, err
			}
		}
		cleanupTables := []string{
			"resource_references", "resource_ownerships", "app_releases", "environments",
			"runner_checkout_outputs", "runner_source_snapshots", "runner_leases",
			"runner_scheduler_receipts", "runner_certificates",
			"runner_bootstraps", "runner_executions", "runner_identities", "runner_pools",
			"pipeline_log_segments", "pipeline_artifacts", "pipeline_approvals", "pipeline_v2_steps",
			"pipeline_v2_runs", "pipeline_v2_versions", "pipeline_inboxes", "pipeline_outboxes",
			"pipeline_jobs", "pipeline_runs", "pipeline_versions",
			"event_inbox", "webhook_registrations", "git_integrations", "external_credentials", "provider_endpoints",
			"git_branch_rules", "mr_reviews", "mr_checks", "merge_requests", "git_ref_operations",
			"node_commands", "docker_port_allocations", "docker_mount_grants", "docker_resources", "alert_rules",
			"project_object_refs", "oci_uploads", "quota_reservations", "registry_operations",
			"artifact_pins", "retention_policies", "scan_reports", "scan_exceptions", "registry_namespaces", "registry_robots",
			"config_versions", "secret_versions", "resource_policies", "policy_revisions",
			"personal_access_tokens", "operations", "teams", "project_members",
		}
		for _, tbl := range cleanupTables {
			if err := tx.Table(tbl).Where("project_id = ?", id).Delete(nil).Error; err != nil {
				return nil, 0, err
			}
		}
		if err := tx.Where("id = ?", id).Delete(&domain.Project{}).Error; err != nil {
			return nil, 0, err
		}
		return gin.H{"deleted_id": id, "name": p.Name}, 200, audit(tx, c, user(c).ID, "", "project.delete", id, "succeeded")
	})
}
type projectRoleInput struct {
	ProjectID string `json:"project_id"`
	Role      string `json:"role"`
}

func validProjectRole(role string) bool {
	switch role {
	case "project_owner", "maintainer", "developer", "reporter":
		return true
	}
	return false
}

func normalizeProjectRoles(items []projectRoleInput) ([]projectRoleInput, bool) {
	order := make([]string, 0, len(items))
	byProject := make(map[string]string, len(items))
	for _, item := range items {
		if strings.TrimSpace(item.ProjectID) == "" || !validProjectRole(item.Role) {
			return nil, false
		}
		if _, exists := byProject[item.ProjectID]; !exists {
			order = append(order, item.ProjectID)
		}
		byProject[item.ProjectID] = item.Role
	}
	sort.Strings(order)
	out := make([]projectRoleInput, 0, len(order))
	for _, pid := range order {
		out = append(out, projectRoleInput{ProjectID: pid, Role: byProject[pid]})
	}
	return out, true
}

func verifyProjectsExist(tx *gorm.DB, items []projectRoleInput) error {
	if len(items) == 0 {
		return nil
	}
	ids := make([]string, len(items))
	for i, item := range items {
		ids[i] = item.ProjectID
	}
	var count int64
	if err := tx.Model(&domain.Project{}).Where("id IN ?", ids).Count(&count).Error; err != nil {
		return err
	}
	if count != int64(len(ids)) {
		return problem(422, "VALIDATION_FAILED", "部分项目不存在")
	}
	return nil
}

func (a *API) members(c *gin.Context) {
	if !a.guard(c, c.Param("id"), "read") {
		return
	}
	items := []domain.ProjectMember{}
	if a.DB.Where("project_id = ?", c.Param("id")).Order("user_id").Find(&items).Error != nil {
		a.fail(c, 503, "DATABASE_UNAVAILABLE", "成员暂不可用")
		return
	}
	a.ok(c, 200, list(items))
}
func (a *API) addMember(c *gin.Context) {
	id := c.Param("id")
	if !a.guard(c, id, "member:manage") {
		return
	}
	var in struct {
		UserID string `json:"user_id"`
		Role   string `json:"role"`
	}
	if !a.bind(c, &in) {
		return
	}
	if strings.TrimSpace(in.Role) == "" {
		in.Role = "project_owner"
	}
	if !validProjectRole(in.Role) {
		a.fail(c, 422, "VALIDATION_FAILED", "项目角色无效")
		return
	}
	a.mutate(c, in, func(tx *gorm.DB) (any, int, error) {
		var u domain.User
		if tx.First(&u, "id = ? AND status = ?", in.UserID, "active").Error != nil {
			return nil, 0, problem(422, "USER_UNAVAILABLE", "用户不存在或已停用")
		}
		m := domain.ProjectMember{ProjectID: id, UserID: in.UserID, Role: in.Role}
		if e := tx.Create(&m).Error; e != nil {
			return nil, 0, e
		}
		return m, 201, audit(tx, c, user(c).ID, id, "member.add", in.UserID, "succeeded")
	})
}
func (a *API) updateMember(c *gin.Context) {
	projectID := c.Param("id")
	memberUserID := c.Param("user_id")
	if !a.guard(c, projectID, "member:manage") {
		return
	}
	var in struct {
		Role string `json:"role"`
	}
	if !a.bind(c, &in) {
		return
	}
	if strings.TrimSpace(in.Role) == "" {
		in.Role = "project_owner"
	}
	if !validProjectRole(in.Role) {
		a.fail(c, 422, "VALIDATION_FAILED", "项目角色无效")
		return
	}
	a.mutate(c, gin.H{"project_id": projectID, "user_id": memberUserID, "role": in.Role}, func(tx *gorm.DB) (any, int, error) {
		var projectCount int64
		if err := tx.Model(&domain.Project{}).Where("id = ?", projectID).Count(&projectCount).Error; err != nil {
			return nil, 0, err
		}
		if projectCount != 1 {
			return nil, 0, problem(404, "NOT_FOUND", "项目不存在")
		}
		var u domain.User
		if err := tx.First(&u, "id = ?", memberUserID).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return nil, 0, problem(404, "NOT_FOUND", "用户不存在")
			}
			return nil, 0, err
		}
		var m domain.ProjectMember
		err := tx.Where("project_id = ? AND user_id = ?", projectID, memberUserID).First(&m).Error
		if err != nil {
			if !errors.Is(err, gorm.ErrRecordNotFound) {
				return nil, 0, err
			}
			if u.Status != "active" {
				return nil, 0, problem(422, "USER_UNAVAILABLE", "用户已停用")
			}
			m = domain.ProjectMember{ProjectID: projectID, UserID: memberUserID, Role: in.Role}
			if e := tx.Create(&m).Error; e != nil {
				return nil, 0, e
			}
		} else {
			if e := tx.Model(&domain.ProjectMember{}).Where("project_id = ? AND user_id = ?", projectID, memberUserID).Update("role", in.Role).Error; e != nil {
				return nil, 0, e
			}
			m.Role = in.Role
		}
		return m, 200, audit(tx, c, user(c).ID, projectID, "member.role.update", memberUserID, "succeeded")
	})
}
func (a *API) removeMember(c *gin.Context) {
	projectID := c.Param("id")
	memberUserID := c.Param("user_id")
	if !a.guard(c, projectID, "member:manage") {
		return
	}
	a.mutate(c, gin.H{"project_id": projectID, "user_id": memberUserID}, func(tx *gorm.DB) (any, int, error) {
		var proj domain.Project
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&proj, "id = ?", projectID).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return nil, 0, problem(404, "NOT_FOUND", "项目不存在")
			}
			return nil, 0, err
		}
		var m domain.ProjectMember
		if err := tx.Where("project_id = ? AND user_id = ?", projectID, memberUserID).First(&m).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return nil, 0, problem(404, "NOT_FOUND", "项目成员不存在")
			}
			return nil, 0, err
		}
		if m.Role == "project_owner" {
			var ownerCount int64
			if err := tx.Model(&domain.ProjectMember{}).Where("project_id = ? AND role = ?", projectID, "project_owner").Count(&ownerCount).Error; err != nil {
				return nil, 0, err
			}
			if ownerCount <= 1 {
				return nil, 0, problem(409, "LAST_OWNER_REQUIRED", "项目必须至少保留一名项目所有者")
			}
		}
		res := tx.Where("project_id = ? AND user_id = ?", projectID, memberUserID).Delete(&domain.ProjectMember{})
		if res.Error != nil {
			return nil, 0, res.Error
		}
		if res.RowsAffected != 1 {
			return nil, 0, problem(404, "NOT_FOUND", "项目成员不存在")
		}
		return gin.H{"removed": true, "project_id": projectID, "user_id": memberUserID}, 200, audit(tx, c, user(c).ID, projectID, "member.remove", memberUserID, "succeeded")
	})
}
func (a *API) users(c *gin.Context) {
	if user(c).Status != "active" {
		a.fail(c, 403, "FORBIDDEN", "账号未激活")
		return
	}
	items := []domain.User{}
	q := a.DB.Order("id").Limit(100)
	if user(c).Role != "system_admin" {
		q = q.Where("status = ?", "active")
	}
	if e := q.Find(&items).Error; e != nil {
		a.fail(c, 503, "DATABASE_UNAVAILABLE", "用户暂不可用")
		return
	}
	a.ok(c, 200, list(items))
}
func (a *API) createUser(c *gin.Context) {
	if user(c).Role != "system_admin" {
		a.fail(c, 403, "FORBIDDEN", "需要系统管理权限")
		return
	}
	var in struct {
		Username     string             `json:"username"`
		DisplayName  string             `json:"display_name"`
		Password     string             `json:"password"`
		Role         string             `json:"role"`
		ProjectRoles []projectRoleInput `json:"project_roles"`
	}
	if !a.bind(c, &in) {
		return
	}
	if !slugPattern.MatchString(in.Username) || len(in.Password) < 12 || len(in.Password) > 128 || len(in.DisplayName) > 100 || !utf8.ValidString(in.DisplayName) {
		a.fail(c, 422, "VALIDATION_FAILED", "用户名须为 2–48 位小写标识，初始密码须为 12–128 字符")
		return
	}
	role := in.Role
	if role == "" {
		role = "user"
	}
	if role != "user" && role != "system_admin" {
		a.fail(c, 422, "VALIDATION_FAILED", "系统角色无效")
		return
	}
	normalizedRoles, ok := normalizeProjectRoles(in.ProjectRoles)
	if !ok {
		a.fail(c, 422, "VALIDATION_FAILED", "项目或项目角色无效")
		return
	}
	hashed := application.PasswordHash(in.Password)
	idemIn := gin.H{
		"username":      in.Username,
		"display_name":  in.DisplayName,
		"password_hash": application.Hash(in.Password),
		"role":          role,
		"project_roles": normalizedRoles,
	}
	a.mutate(c, idemIn, func(tx *gorm.DB) (any, int, error) {
		if err := verifyProjectsExist(tx, normalizedRoles); err != nil {
			return nil, 0, err
		}
		u := domain.User{ID: uuid.NewString(), Username: in.Username, DisplayName: in.DisplayName, PasswordHash: hashed, Role: role, Status: "active", MustChangePassword: true, CreatedAt: time.Now().UTC()}
		if e := tx.Create(&u).Error; e != nil {
			return nil, 0, e
		}
		memberships := make([]domain.ProjectMember, 0, len(normalizedRoles))
		for _, pr := range normalizedRoles {
			memberships = append(memberships, domain.ProjectMember{ProjectID: pr.ProjectID, UserID: u.ID, Role: pr.Role})
		}
		if len(memberships) > 0 {
			if e := tx.Create(&memberships).Error; e != nil {
				return nil, 0, e
			}
		}
		return struct {
			domain.User
			Memberships []domain.ProjectMember `json:"memberships"`
		}{User: u, Memberships: memberships}, 201, audit(tx, c, user(c).ID, "", "user.create", u.ID, "succeeded")
	})
}
func (a *API) userMemberships(c *gin.Context) {
	if user(c).Role != "system_admin" {
		a.fail(c, 403, "FORBIDDEN", "需要系统管理权限")
		return
	}
	targetID := c.Param("id")
	var target domain.User
	if err := a.DB.First(&target, "id = ?", targetID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			a.fail(c, 404, "NOT_FOUND", "用户不存在")
			return
		}
		a.fail(c, 503, "DATABASE_UNAVAILABLE", "用户暂不可用")
		return
	}
	items := []domain.ProjectMember{}
	if a.DB.Where("user_id = ?", target.ID).Order("project_id").Find(&items).Error != nil {
		a.fail(c, 503, "DATABASE_UNAVAILABLE", "成员权限暂不可用")
		return
	}
	a.ok(c, 200, list(items))
}
func (a *API) replaceUserMemberships(c *gin.Context) {
	if user(c).Role != "system_admin" {
		a.fail(c, 403, "FORBIDDEN", "需要系统管理权限")
		return
	}
	targetID := c.Param("id")
	var in struct {
		Memberships []projectRoleInput `json:"memberships"`
	}
	if !a.bind(c, &in) {
		return
	}
	if in.Memberships == nil {
		a.fail(c, 422, "VALIDATION_FAILED", "请提供 memberships 列表")
		return
	}
	normalized, ok := normalizeProjectRoles(in.Memberships)
	if !ok {
		a.fail(c, 422, "VALIDATION_FAILED", "项目或项目角色无效")
		return
	}
	a.mutate(c, gin.H{"user_id": targetID, "memberships": normalized}, func(tx *gorm.DB) (any, int, error) {
		var target domain.User
		if err := tx.First(&target, "id = ?", targetID).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return nil, 0, problem(404, "NOT_FOUND", "用户不存在")
			}
			return nil, 0, err
		}
		if err := verifyProjectsExist(tx, normalized); err != nil {
			return nil, 0, err
		}
		if err := tx.Where("user_id = ?", targetID).Delete(&domain.ProjectMember{}).Error; err != nil {
			return nil, 0, err
		}
		updated := make([]domain.ProjectMember, 0, len(normalized))
		for _, pr := range normalized {
			updated = append(updated, domain.ProjectMember{ProjectID: pr.ProjectID, UserID: targetID, Role: pr.Role})
		}
		if len(updated) > 0 {
			if err := tx.Create(&updated).Error; err != nil {
				return nil, 0, err
			}
		}
		return gin.H{"items": updated}, 200, audit(tx, c, user(c).ID, "", "user.permissions.update", targetID, "succeeded")
	})
}
func (a *API) repositories(c *gin.Context) {
	id := c.Param("id")
	if !a.guard(c, id, "read") {
		return
	}
	items := []domain.GitRepository{}
	q := a.DB.Where("project_id = ?", id).Order("id")
	if cur := c.Query("cursor"); cur != "" {
		q = q.Where("id > ?", cur)
	}
	if q.Limit(101).Find(&items).Error != nil {
		a.fail(c, 503, "DATABASE_UNAVAILABLE", "仓库暂不可用")
		return
	}
	next := ""
	if len(items) > 100 {
		next = items[99].ID
		items = items[:100]
	}
	a.ok(c, 200, gin.H{"items": items, "next_cursor": next})
}
func (a *API) createRepository(c *gin.Context) {
	id := c.Param("id")
	if !a.guard(c, id, "repo:create") {
		return
	}
	var in struct {
		Name string `json:"name"`
	}
	if !a.bind(c, &in) {
		return
	}
	if !slugPattern.MatchString(in.Name) {
		a.fail(c, 422, "VALIDATION_FAILED", "仓库名称须为 2–48 位小写字母、数字或连字符")
		return
	}
	a.mutate(c, in, func(tx *gorm.DB) (any, int, error) {
		r := domain.GitRepository{ID: uuid.NewString(), ProjectID: id, Name: in.Name, Provider: "internal", DefaultBranch: "main", Visibility: "private", Status: "pending", CreatedAt: time.Now().UTC()}
		if e := tx.Create(&r).Error; e != nil {
			return nil, 0, e
		}
		o := domain.Operation{ID: uuid.NewString(), ProjectID: id, ActorID: user(c).ID, Kind: "repository.create", TargetID: r.ID, Status: "pending", Stage: "planned", Revision: 1, CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()}
		if e := tx.Create(&o).Error; e != nil {
			return nil, 0, e
		}
		if e := audit(tx, c, user(c).ID, id, "repository.create", r.ID, "pending"); e != nil {
			return nil, 0, e
		}
		return gin.H{"repository": r, "operation_id": o.ID, "query_url": "/api/v1/operations/" + o.ID}, 202, nil
	})
}

func (a *API) deleteRepository(c *gin.Context) {
	var r domain.GitRepository
	if a.DB.First(&r, "id = ?", c.Param("id")).Error != nil {
		a.fail(c, 404, "NOT_FOUND", "仓库不存在")
		return
	}
	if !a.guard(c, r.ProjectID, "repo:write") {
		return
	}
	var deletedRepoID string
	a.mutate(c, gin.H{"repository_id": r.ID}, func(tx *gorm.DB) (any, int, error) {
		var cur domain.GitRepository
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&cur, "id = ?", r.ID).Error; err != nil {
			return nil, 0, problem(404, "NOT_FOUND", "仓库不存在")
		}
		var pipelineCount int64
		if err := tx.Table("pipeline_definitions").Where("repository_id = ?", cur.ID).Count(&pipelineCount).Error; err != nil {
			return nil, 0, err
		}
		if pipelineCount > 0 {
			return nil, 0, problem(409, "REPOSITORY_IN_USE", "该仓库仍关联流水线，请先删除对应流水线")
		}
		mrIDs := tx.Table("merge_requests").Select("id").Where("repository_id = ?", cur.ID)
		for _, fn := range []func(*gorm.DB) error{
			func(d *gorm.DB) error { return d.Table("mr_reviews").Where("mr_id IN (?)", mrIDs).Delete(nil).Error },
			func(d *gorm.DB) error { return d.Table("mr_checks").Where("mr_id IN (?)", mrIDs).Delete(nil).Error },
			func(d *gorm.DB) error { return d.Table("merge_requests").Where("repository_id = ?", cur.ID).Delete(nil).Error },
			func(d *gorm.DB) error { return d.Table("git_branch_rules").Where("repository_id = ?", cur.ID).Delete(nil).Error },
			func(d *gorm.DB) error { return d.Table("git_ref_operations").Where("repository_id = ?", cur.ID).Delete(nil).Error },
			func(d *gorm.DB) error { return d.Table("runner_checkout_outputs").Where("repository_id = ?", cur.ID).Delete(nil).Error },
			func(d *gorm.DB) error { return d.Table("runner_source_snapshots").Where("repository_id = ?", cur.ID).Delete(nil).Error },
			func(d *gorm.DB) error { return d.Table("runner_leases").Where("repository_id = ?", cur.ID).Delete(nil).Error },
			func(d *gorm.DB) error { return d.Table("pipeline_v2_runs").Where("repository_id = ?", cur.ID).Delete(nil).Error },
			func(d *gorm.DB) error { return d.Table("pipeline_v2_versions").Where("repository_id = ?", cur.ID).Delete(nil).Error },
			func(d *gorm.DB) error { return d.Table("pipeline_runs").Where("repository_id = ?", cur.ID).Delete(nil).Error },
			func(d *gorm.DB) error { return d.Table("pipeline_versions").Where("repository_id = ?", cur.ID).Delete(nil).Error },
			func(d *gorm.DB) error { return d.Where("id = ?", cur.ID).Delete(&domain.GitRepository{}).Error },
		} {
			if err := fn(tx); err != nil {
				return nil, 0, err
			}
		}
		deletedRepoID = cur.ID
		return gin.H{"deleted_id": cur.ID, "name": cur.Name}, 200, audit(tx, c, user(c).ID, cur.ProjectID, "repository.delete", cur.ID, "succeeded")
	})
	if deletedRepoID != "" {
		if repoPath, err := application.RepositoryPath(a.DataDir, deletedRepoID); err == nil && repoPath != "" {
			_ = os.RemoveAll(repoPath)
		}
	}
}

func (a *API) downloadSailletAgent(c *gin.Context) {
	var candidates []string
	if p := strings.TrimSpace(os.Getenv("SAILLET_AGENT_BIN_PATH")); p != "" {
		candidates = append(candidates, p)
	}
	if exe, err := os.Executable(); err == nil {
		candidates = append(candidates, filepath.Join(filepath.Dir(exe), "saillet-agent"))
	}
	for _, p := range candidates {
		info, err := os.Lstat(p)
		if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() == 0 {
			continue
		}
		c.Header("Content-Disposition", `attachment; filename="saillet-agent"`)
		c.File(p)
		return
	}
	a.fail(c, 404, "NOT_FOUND", "当前节点未内置 saillet-agent 二进制下载")
}
func (a *API) refs(c *gin.Context) {
	var r domain.GitRepository
	if a.DB.First(&r, "id = ?", c.Param("id")).Error != nil {
		a.fail(c, 404, "NOT_FOUND", "仓库不存在")
		return
	}
	if !a.guard(c, r.ProjectID, "read") {
		return
	}
	if r.Status != "ready" {
		a.fail(c, 409, "REPOSITORY_NOT_READY", "仓库尚未就绪")
		return
	}
	out, e := application.GitRead(c.Request.Context(), a.DataDir, r.ID, "for-each-ref", "--format=%(refname) %(objectname)", "refs/heads", "refs/tags")
	if e != nil {
		a.fail(c, 503, "GIT_UNAVAILABLE", "Git 读取失败")
		return
	}
	items := []gin.H{}
	if out != "" {
		for _, line := range strings.Split(out, "\n") {
			parts := strings.SplitN(line, " ", 2)
			if len(parts) == 2 {
				items = append(items, gin.H{"name": parts[0], "commit": parts[1]})
			}
		}
	}
	a.ok(c, 200, list(items))
}
func (a *API) operation(c *gin.Context) {
	var o domain.Operation
	if a.DB.First(&o, "id = ?", c.Param("id")).Error != nil {
		a.fail(c, 404, "NOT_FOUND", "操作不存在")
		return
	}
	if !a.guard(c, o.ProjectID, "read") {
		return
	}
	a.ok(c, 200, o)
}
func (a *API) audits(c *gin.Context) {
	items := []domain.AuditEvent{}
	q := a.DB
	if user(c).Role != "system_admin" {
		q = q.Where("project_id IN (?)", a.DB.Model(&domain.ProjectMember{}).Select("project_id").Where("user_id = ?", user(c).ID))
	}
	if p := c.Query("project_id"); p != "" {
		if !a.guard(c, p, "read") {
			return
		}
		q = q.Where("project_id = ?", p)
	}
	if cur := c.Query("cursor"); cur != "" {
		q = q.Where("id > ?", cur)
	}
	if q.Order("id").Limit(101).Find(&items).Error != nil {
		a.fail(c, 503, "DATABASE_UNAVAILABLE", "审计暂不可用")
		return
	}
	next := ""
	if len(items) > 100 {
		next = items[99].ID
		items = items[:100]
	}
	a.ok(c, 200, gin.H{"items": items, "next_cursor": next})
}
func (a *API) dashboard(c *gin.Context) {
	p := c.Query("project_id")
	if p != "" && !a.guard(c, p, "read") {
		return
	}
	scopeProject := func(tx *gorm.DB) *gorm.DB {
		if p != "" {
			return tx.Where("project_id = ?", p)
		}
		if user(c).Role != "system_admin" {
			return tx.Where("project_id IN (?)", a.DB.Model(&domain.ProjectMember{}).Select("project_id").Where("user_id = ?", user(c).ID))
		}
		return tx
	}
	var count, envCount, v1RunsToday, v2RunsToday, dockerHostCount, clusterCount int64
	todayStart := time.Now().UTC().Truncate(24 * time.Hour)
	if scopeProject(a.DB.Model(&domain.GitRepository{})).Count(&count).Error != nil ||
		scopeProject(a.DB.Model(&domain.Environment{})).Count(&envCount).Error != nil ||
		scopeProject(a.DB.Model(&domain.PipelineRun{}).Where("created_at >= ?", todayStart)).Count(&v1RunsToday).Error != nil ||
		scopeProject(a.DB.Model(&domain.PipelineV2Run{}).Where("created_at >= ?", todayStart)).Count(&v2RunsToday).Error != nil ||
		scopeProject(a.DB.Model(&domain.Cluster{}).Where("runtime_kind = ?", "docker")).Count(&dockerHostCount).Error != nil ||
		scopeProject(a.DB.Model(&domain.Cluster{}).Where("runtime_kind = ?", "kubernetes")).Count(&clusterCount).Error != nil {
		a.fail(c, 503, "DATABASE_UNAVAILABLE", "工作台暂不可用")
		return
	}
	recentPipelines, err := a.loadDashboardRecentPipelines(scopeProject)
	if err != nil {
		a.fail(c, 503, "DATABASE_UNAVAILABLE", "工作台流水线摘要暂不可用")
		return
	}
	runtimeEnvs, telemetryConnected, telemetryLastSampledAt, err := a.loadDashboardRuntimeEnvironments(scopeProject)
	if err != nil {
		a.fail(c, 503, "DATABASE_UNAVAILABLE", "工作台运行环境摘要暂不可用")
		return
	}
	a.ok(c, 200, gin.H{
		"repositories":               count,
		"environments":               envCount,
		"runs_today":                 v1RunsToday + v2RunsToday,
		"docker_hosts":               dockerHostCount,
		"clusters":                   clusterCount,
		"recent_pipelines":           recentPipelines,
		"runtime_environments":       runtimeEnvs,
		"telemetry_connected":        telemetryConnected,
		"telemetry_last_sampled_at":  telemetryLastSampledAt,
		"updated_at":                 time.Now().UTC(),
	})
}
func (a *API) menus(c *gin.Context) {
	a.ok(c, 200, []gin.H{{"path": "/", "label": "工作台"}, {"path": "/projects", "label": "项目管理"}, {"path": "/repositories", "label": "代码仓库"}, {"path": "/audits", "label": "审计日志"}})
}
func (a *API) capabilities(c *gin.Context) {
	a.ok(c, 200, gin.H{"stage": "foundation", "local_auth": true, "project_management": true, "audit": true, "internal_repository_init": true, "personal_access_tokens": true, "repository_browsing": true, "git_smart_http": true, "git_branch_protection": true, "git_transport": true, "git_ssh": os.Getenv("SAILLET_GIT_SSH_ADDR") != "", "ssh_keys": true, "merge_requests": true, "oidc": true, "five_dim_policies": true, "admission_validation": true, "external_providers": true, "external_credentials": a.SecretVault != nil, "provider_endpoints": true, "external_webhooks": true, "external_codeup": false, "external_gitee": false, "external_ssh": false, "pipeline_definitions": true, "pipeline_queue": true, "pipeline_templates": true, "pipeline_dag_v2": true, "pipeline_approvals": false, "pipeline_execution": false, "runner_execution": false, "runner_execution_facts": a.RunnerExecutionFactsEnabled, "runner_identity_management": true, "runner_enrollment": a.RunnerAuthority != nil && os.Getenv("SAILLET_RUNNER_ADDR") != "", "runner_leases": a.RunnerLeasesEnabled, "runner_source_snapshots": a.RunnerSourcesEnabled, "runner_checkout_completion": a.RunnerCheckoutEnabled, "runner_build_inputs": a.RunnerBuildInputsEnabled, "oci_gateway": os.Getenv("SAILLET_OCI_UPSTREAM_URL") != "", "registry_governance": true, "applications_releases": true, "publisher_engine": true, "clusters_governance": true, "agent_identity": true, "agent_enrollment": a.AgentAuthority != nil && os.Getenv("SAILLET_AGENT_ADDR") != "", "metrics_alerts": true, "backup_restore": true, "offline_package_verify": true, "docker_management": true, "kubernetes_management": true, "offline_delivery": true})
}

func (a *API) updateUser(c *gin.Context) {
	if user(c).Role != "system_admin" {
		a.fail(c, 403, "FORBIDDEN", "需要系统管理权限")
		return
	}
	id := c.Param("id")
	var in struct {
		DisplayName *string `json:"display_name"`
		Role        *string `json:"role"`
		Status      *string `json:"status"`
		Password    *string `json:"password"`
	}
	if !a.bind(c, &in) {
		return
	}
	if in.DisplayName == nil && in.Role == nil && in.Status == nil && in.Password == nil {
		a.fail(c, 422, "VALIDATION_FAILED", "请提供需要更新的用户字段")
		return
	}
	if id == user(c).ID {
		if in.Status != nil && *in.Status == "disabled" {
			a.fail(c, 422, "SELF_DISABLE_DENIED", "不能停用当前管理员账号")
			return
		}
		if in.Role != nil && *in.Role != "system_admin" {
			a.fail(c, 422, "SELF_DEMOTE_DENIED", "不能降级当前管理员自己的系统角色")
			return
		}
	}
	if in.Status != nil && *in.Status != "active" && *in.Status != "disabled" {
		a.fail(c, 422, "VALIDATION_FAILED", "状态无效")
		return
	}
	if in.Role != nil && *in.Role != "user" && *in.Role != "system_admin" {
		a.fail(c, 422, "VALIDATION_FAILED", "系统角色无效")
		return
	}
	if in.DisplayName != nil && (len(*in.DisplayName) > 100 || !utf8.ValidString(*in.DisplayName)) {
		a.fail(c, 422, "VALIDATION_FAILED", "显示名称长度或编码无效")
		return
	}
	var hashed string
	if in.Password != nil {
		if len(*in.Password) < 12 || len(*in.Password) > 128 {
			a.fail(c, 422, "VALIDATION_FAILED", "密码须为 12–128 字符")
			return
		}
		hashed = application.PasswordHash(*in.Password)
	}
	idemIn := gin.H{
		"id":           id,
		"display_name": in.DisplayName,
		"role":         in.Role,
		"status":       in.Status,
	}
	if in.Password != nil {
		idemIn["password_hash"] = application.Hash(*in.Password)
	}
	a.mutate(c, idemIn, func(tx *gorm.DB) (any, int, error) {
		var existing domain.User
		if err := tx.First(&existing, "id = ?", id).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return nil, 0, problem(404, "NOT_FOUND", "用户不存在")
			}
			return nil, 0, err
		}
		updates := map[string]any{}
		if in.DisplayName != nil {
			updates["display_name"] = *in.DisplayName
		}
		if in.Role != nil {
			updates["role"] = *in.Role
		}
		if in.Status != nil {
			updates["status"] = *in.Status
		}
		if in.Password != nil {
			updates["password_hash"] = hashed
			updates["must_change_password"] = true
		}
		r := tx.Model(&domain.User{}).Where("id = ?", id).Updates(updates)
		if r.Error != nil {
			return nil, 0, r.Error
		}
		if r.RowsAffected != 1 {
			return nil, 0, problem(404, "NOT_FOUND", "用户不存在")
		}
		now := time.Now().UTC()
		if (in.Status != nil && *in.Status == "disabled") || in.Password != nil {
			if e := tx.Model(&domain.Session{}).Where("user_id = ? AND revoked_at IS NULL", id).Update("revoked_at", now).Error; e != nil {
				return nil, 0, e
			}
		}
		if in.Status != nil && *in.Status == "disabled" {
			if e := tx.Model(&domain.PersonalAccessToken{}).Where("user_id = ? AND revoked_at IS NULL", id).Update("revoked_at", now).Error; e != nil {
				return nil, 0, e
			}
		}
		var updated domain.User
		if err := tx.First(&updated, "id = ?", id).Error; err != nil {
			return nil, 0, err
		}
		action := "user.update"
		if in.Status != nil && in.DisplayName == nil && in.Role == nil && in.Password == nil {
			action = "user." + *in.Status
		}
		return updated, 200, audit(tx, c, user(c).ID, "", action, id, "succeeded")
	})
}
