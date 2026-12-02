package transport

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"saillet/internal/application"
	"saillet/internal/domain"
	"saillet/internal/runnerpki"
)

func (a *API) registerRunnerRoutes(auth *gin.RouterGroup) {
	auth.GET("/runner-pools", a.runnerPools)
	auth.POST("/runner-pools", a.createRunnerPool)
	auth.GET("/runner-pools/:id", a.runnerPool)
	auth.GET("/runner-pools/:id/runners", a.runnerIdentities)
	auth.POST("/runner-pools/:id/registrations", a.registerRunner)
	auth.POST("/runner-pools/:id/revoke", a.revokeRunnerPool)
	auth.POST("/runners/:id/revoke", a.revokeRunnerIdentity)
	auth.POST("/runners/:id/recovery", a.recoverRunnerIdentity)
}

func runnerFailure(err error) error {
	var typed *application.RunnerError
	if !errors.As(err, &typed) {
		return err
	}
	status := 422
	switch typed.Code {
	case "NOT_FOUND":
		status = 404
	case "INVALID_CREDENTIAL", "UNAUTHORIZED", "CERTIFICATE_INVALID", "BOOTSTRAP_INVALID":
		status = 401
	case "FORBIDDEN":
		status = 403
	case "REVISION_CONFLICT", "INVALID_STATE", "RENEWAL_NOT_DUE", "OPERATION_CONFLICT", "LEASE_EXPIRED", "LEASE_INACTIVE":
		status = 409
	case "SOURCE_TOO_LARGE":
		status = 413
	case "SOURCE_UNAVAILABLE", "SOURCE_CORRUPT", "PKI_UNAVAILABLE":
		status = 503
	}
	return problem(status, typed.Code, typed.Message)
}
func (a *API) runnerAdmin(c *gin.Context) bool {
	if user(c).Role != "system_admin" {
		a.fail(c, 403, "FORBIDDEN", "仅系统管理员可管理 Runner 身份")
		return false
	}
	return true
}
func runnerAdminTransaction(tx *gorm.DB, c *gin.Context) error {
	var current domain.User
	if tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&current, "id = ?", user(c).ID).Error != nil || current.Status != "active" || current.MustChangePassword {
		return problem(401, "SESSION_EXPIRED", "账号状态已变更，请重新登录")
	}
	if current.Role != "system_admin" {
		return problem(403, "FORBIDDEN", "仅系统管理员可管理 Runner 身份")
	}
	session, ok := c.Get("session")
	active, okSession := session.(domain.Session)
	var n int64
	if !ok || !okSession || tx.Model(&domain.Session{}).Where("id = ? AND user_id = ? AND revoked_at IS NULL AND access_expires > CURRENT_TIMESTAMP", active.ID, current.ID).Count(&n).Error != nil || n != 1 {
		return problem(401, "SESSION_EXPIRED", "会话已失效，请重新登录")
	}
	return nil
}
func (a *API) runnerWrite(c *gin.Context, input any, fn func(*gorm.DB) (any, int, error)) {
	key := c.GetHeader("Idempotency-Key")
	if len(key) < 8 || len(key) > 128 {
		a.fail(c, 400, "IDEMPOTENCY_KEY_REQUIRED", "请提供 8–128 字符的 Idempotency-Key")
		return
	}
	raw, _ := json.Marshal(input)
	hash := application.KeyedHash(a.RequestHashKey, string(raw))
	route := c.Request.Method + " " + c.Request.URL.Path
	var response any
	var status int
	var replay bool
	err := a.DB.Transaction(func(tx *gorm.DB) error {
		// Recheck authorization even on replay, before reading an old command response.
		if err := runnerAdminTransaction(tx, c); err != nil {
			return err
		}
		record := domain.IdempotencyRecord{ID: uuid.NewString(), ActorID: user(c).ID, Route: route, Key: key, RequestHash: hash, CreatedAt: time.Now().UTC()}
		inserted := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&record)
		if inserted.Error != nil {
			return inserted.Error
		}
		if inserted.RowsAffected == 0 {
			record = domain.IdempotencyRecord{}
			if err := tx.First(&record, "actor_id = ? AND route = ? AND key = ?", user(c).ID, route, key).Error; err != nil {
				return err
			}
			if record.RequestHash != hash {
				return problem(409, "IDEMPOTENCY_CONFLICT", "同一幂等键不能用于不同请求")
			}
			response, status, replay = json.RawMessage(record.Response), record.Status, true
			return nil
		}
		value, s, err := fn(tx)
		if err != nil {
			return runnerFailure(err)
		}
		response, status = value, s
		// Bootstrap values are returned once, never persisted in idempotency storage.
		stored := value
		if secret, ok := value.(*application.RunnerBootstrapResult); ok {
			safe := *secret
			safe.BootstrapToken = ""
			stored = &safe
		}
		encoded, err := json.Marshal(stored)
		if err != nil {
			return err
		}
		return tx.Model(&record).Updates(map[string]any{"response": string(encoded), "status": status}).Error
	})
	if err != nil {
		a.runnerError(c, err)
		return
	}
	c.Header("Cache-Control", "no-store")
	c.Header("Pragma", "no-cache")
	if replay {
		c.Header("X-Idempotent-Replayed", "true")
	}
	// The public shape also tells a retrying browser that the first secret is lost.
	var payload map[string]any
	encoded, _ := json.Marshal(response)
	if json.Unmarshal(encoded, &payload) == nil {
		if _, ok := payload["bootstrap_id"]; ok {
			payload["secret_available"] = !replay
			if replay {
				payload["bootstrap_token"] = nil
			}
			response = payload
		}
	}
	a.ok(c, status, response)
}
func (a *API) runnerError(c *gin.Context, err error) {
	err = runnerFailure(err)
	var p *apiError
	if errors.As(err, &p) {
		a.fail(c, p.Status, p.Code, p.Message)
	} else {
		a.fail(c, 503, "RUNNER_UNAVAILABLE", "Runner 身份服务暂不可用")
	}
}
func (a *API) runnerPools(c *gin.Context) {
	if !a.runnerAdmin(c) {
		return
	}
	q := a.DB.Order("id")
	if project := c.Query("project_id"); project != "" {
		q = q.Where("project_id = ?", project)
	}
	if cursor := c.Query("cursor"); cursor != "" {
		q = q.Where("id > ?", cursor)
	}
	items := []domain.RunnerPool{}
	if err := q.Limit(101).Find(&items).Error; err != nil {
		a.runnerError(c, err)
		return
	}
	next := ""
	if len(items) > 100 {
		next = items[99].ID
		items = items[:100]
	}
	a.ok(c, 200, gin.H{"items": items, "next_cursor": next})
}
func (a *API) createRunnerPool(c *gin.Context) {
	if !a.runnerAdmin(c) {
		return
	}
	var input application.RunnerPoolInput
	if !a.bind(c, &input) {
		return
	}
	a.runnerWrite(c, input, func(tx *gorm.DB) (any, int, error) {
		pool, err := application.CreateRunnerPool(tx, input)
		if err != nil {
			return nil, 0, err
		}
		return pool, 201, audit(tx, c, user(c).ID, pool.ProjectID, "runner_pool.create", pool.ID, "succeeded")
	})
}
func (a *API) runnerPool(c *gin.Context) {
	if !a.runnerAdmin(c) {
		return
	}
	var pool domain.RunnerPool
	if a.DB.First(&pool, "id = ?", c.Param("id")).Error != nil {
		a.fail(c, 404, "NOT_FOUND", "Runner 池不存在")
		return
	}
	a.ok(c, 200, pool)
}
func (a *API) runnerIdentities(c *gin.Context) {
	if !a.runnerAdmin(c) {
		return
	}
	var pool domain.RunnerPool
	if a.DB.First(&pool, "id = ?", c.Param("id")).Error != nil {
		a.fail(c, 404, "NOT_FOUND", "Runner 池不存在")
		return
	}
	q := a.DB.Where("pool_id = ? AND project_id = ?", pool.ID, pool.ProjectID).Order("id")
	if cursor := c.Query("cursor"); cursor != "" {
		q = q.Where("id > ?", cursor)
	}
	items := []domain.RunnerIdentity{}
	if err := q.Limit(101).Find(&items).Error; err != nil {
		a.runnerError(c, err)
		return
	}
	next := ""
	if len(items) > 100 {
		next = items[99].ID
		items = items[:100]
	}
	a.ok(c, 200, gin.H{"items": items, "next_cursor": next})
}
func (a *API) runnerIssuerReady(c *gin.Context) bool {
	if a.RunnerAuthority == nil {
		a.fail(c, 503, "PKI_UNAVAILABLE", "请先显式初始化并配置 Runner CA")
		return false
	}
	return true
}
func (a *API) registerRunner(c *gin.Context) {
	if !a.runnerAdmin(c) || !a.runnerIssuerReady(c) {
		return
	}
	var input struct {
		Name           string `json:"name"`
		KeyFingerprint string `json:"key_fingerprint"`
	}
	if !a.bind(c, &input) {
		return
	}
	request := struct {
		PoolID         string `json:"pool_id"`
		Name           string `json:"name"`
		KeyFingerprint string `json:"key_fingerprint"`
	}{c.Param("id"), input.Name, input.KeyFingerprint}
	a.runnerWrite(c, request, func(tx *gorm.DB) (any, int, error) {
		result, err := application.RegisterRunner(tx, application.RegisterRunnerInput{PoolID: request.PoolID, Name: request.Name, KeyFingerprint: request.KeyFingerprint})
		if err != nil {
			return nil, 0, err
		}
		return result, 201, audit(tx, c, user(c).ID, result.Runner.ProjectID, "runner.registration.create", result.Runner.ID, "succeeded")
	})
}
func (a *API) revokeRunnerPool(c *gin.Context) {
	if !a.runnerAdmin(c) {
		return
	}
	var input struct{}
	if !a.bind(c, &input) {
		return
	}
	revision, ok := a.pipelineRevision(c)
	if !ok {
		return
	}
	a.runnerWrite(c, gin.H{"id": c.Param("id"), "revision": revision}, func(tx *gorm.DB) (any, int, error) {
		pool, err := application.RevokeRunnerPool(tx, c.Param("id"), revision)
		if err != nil {
			return nil, 0, err
		}
		return pool, 200, audit(tx, c, user(c).ID, pool.ProjectID, "runner_pool.revoke", pool.ID, "succeeded")
	})
}
func (a *API) revokeRunnerIdentity(c *gin.Context) {
	if !a.runnerAdmin(c) {
		return
	}
	var input struct{}
	if !a.bind(c, &input) {
		return
	}
	revision, ok := a.pipelineRevision(c)
	if !ok {
		return
	}
	a.runnerWrite(c, gin.H{"id": c.Param("id"), "revision": revision}, func(tx *gorm.DB) (any, int, error) {
		identity, err := application.RevokeRunner(tx, c.Param("id"), revision)
		if err != nil {
			return nil, 0, err
		}
		return identity, 200, audit(tx, c, user(c).ID, identity.ProjectID, "runner.revoke", identity.ID, "succeeded")
	})
}
func (a *API) recoverRunnerIdentity(c *gin.Context) {
	if !a.runnerAdmin(c) || !a.runnerIssuerReady(c) {
		return
	}
	var input struct{}
	if !a.bind(c, &input) {
		return
	}
	revision, ok := a.pipelineRevision(c)
	if !ok {
		return
	}
	a.runnerWrite(c, gin.H{"id": c.Param("id"), "revision": revision}, func(tx *gorm.DB) (any, int, error) {
		result, err := application.RecoverRunner(tx, application.RecoverRunnerInput{RunnerID: c.Param("id"), Revision: revision})
		if err != nil {
			return nil, 0, err
		}
		return result, 201, audit(tx, c, user(c).ID, result.Runner.ProjectID, "runner.recovery.create", result.Runner.ID, "succeeded")
	})
}

// NewRunnerHandler exposes identity and explicitly enabled pre-execution
// reservations/source handoff on a separate TLS listener. It is never mounted
// on the browser/PAT listener; Runner gRPC and job execution remain unavailable.
func NewRunnerHandler(db *gorm.DB, authority *runnerpki.Authority, options ...RunnerProtocolOptions) http.Handler {
	api := &API{DB: db, RunnerAuthority: authority}
	if len(options) > 0 {
		api.RunnerLeaseKey = append([]byte(nil), options[0].LeaseKey...)
		api.RunnerLeasesEnabled = options[0].LeasesEnabled
		api.RunnerSourcesEnabled = options[0].SourcesEnabled
		api.RunnerCheckoutEnabled = options[0].CheckoutEnabled
		api.RunnerBuildInputsEnabled = options[0].BuildInputsEnabled
		api.RunnerExecutionFactsEnabled = options[0].ExecutionFactsEnabled
		api.DataDir = options[0].DataDir
	}
	r := gin.New()
	r.Use(gin.Recovery(), func(c *gin.Context) {
		c.Set("request_id", uuid.NewString())
		c.Header("X-Request-ID", c.GetString("request_id"))
		c.Header("Cache-Control", "no-store")
		c.Header("X-Content-Type-Options", "nosniff")
		isArtifactUpload := c.Request.URL.Path == "/runner/v1/executions/artifacts"
		if !isArtifactUpload {
			c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 65536)
		}
		if c.GetHeader("Origin") != "" {
			api.fail(c, 403, "ORIGIN_DENIED", "Runner 协议不接受浏览器来源")
			return
		}
		if c.Request.Method == http.MethodPost && !isArtifactUpload && !strings.HasPrefix(strings.ToLower(c.GetHeader("Content-Type")), "application/json") {
			api.fail(c, 415, "UNSUPPORTED_MEDIA_TYPE", "请使用 application/json")
			return
		}
		if c.Request.TLS == nil {
			api.fail(c, 403, "TLS_REQUIRED", "Runner 身份接口仅接受受信任 TLS 连接")
			return
		}
		if authority == nil {
			api.fail(c, 503, "PKI_UNAVAILABLE", "Runner CA 未配置")
			return
		}
		c.Next()
	})
	r.POST("/runner/v1/enroll", api.enrollRunner)
	r.GET("/runner/v1/identity", api.runnerIdentity)
	r.POST("/runner/v1/renew", api.renewRunner)
	r.POST("/runner/v1/confirm", api.confirmRunner)
	registerRunnerLeaseRoutes(r, api)
	api.registerRunnerExecutionRoutes(r, RunnerExecutionOptions{Enabled: api.RunnerExecutionFactsEnabled, LeaseKey: api.RunnerLeaseKey, DataDir: api.DataDir})
	r.NoRoute(func(c *gin.Context) { api.fail(c, 404, "NOT_FOUND", "Runner 接口不存在") })
	return r
}
func (a *API) runnerPeer(c *gin.Context) (*x509.Certificate, error) {
	state := c.Request.TLS
	if state == nil || len(state.PeerCertificates) == 0 || len(state.VerifiedChains) == 0 {
		return nil, problem(401, "MTLS_REQUIRED", "需要有效的 Runner 客户端证书")
	}
	leaf := state.PeerCertificates[0]
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(a.RunnerAuthority.CAPEM()) {
		return nil, problem(503, "PKI_UNAVAILABLE", "Runner CA 不可用")
	}
	intermediates := x509.NewCertPool()
	for _, cert := range state.PeerCertificates[1:] {
		intermediates.AddCert(cert)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return nil, problem(401, "CERTIFICATE_INVALID", "Runner 客户端证书无效")
	}
	if _, err := runnerpki.Identity(leaf); err != nil {
		return nil, problem(401, "CERTIFICATE_INVALID", "客户端证书不是 Runner 身份")
	}
	return leaf, nil
}
func runnerIdentityAudit(tx *gorm.DB, c *gin.Context, identity domain.RunnerIdentity, action, serial string) error {
	// A certificate transition is audited once despite response-loss retries.
	var n int64
	if err := tx.Model(&domain.AuditEvent{}).Where("actor_id = ? AND action = ? AND target_id = ?", identity.ID, action, serial).Count(&n).Error; err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	return audit(tx, c, identity.ID, identity.ProjectID, action, serial, "succeeded")
}
func (a *API) enrollRunner(c *gin.Context) {
	var input application.RunnerEnrollInput
	if !a.bind(c, &input) {
		return
	}
	var result *application.RunnerCertificateResult
	err := a.DB.Transaction(func(tx *gorm.DB) error {
		var err error
		result, err = application.EnrollRunner(tx, a.RunnerAuthority, input)
		if err != nil {
			return err
		}
		block, _ := pem.Decode([]byte(result.CertificatePEM))
		if block == nil {
			return errors.New("invalid issued certificate")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return err
		}
		return runnerIdentityAudit(tx, c, result.Runner, "runner.enroll", cert.SerialNumber.Text(16))
	})
	if err != nil {
		a.runnerError(c, err)
		return
	}
	a.ok(c, 200, result)
}
func (a *API) runnerIdentity(c *gin.Context) {
	cert, err := a.runnerPeer(c)
	if err != nil {
		a.runnerError(c, err)
		return
	}
	var identity *domain.RunnerIdentity
	err = a.DB.Transaction(func(tx *gorm.DB) error {
		var err error
		identity, err = application.AuthenticateRunner(tx, cert, false)
		return err
	})
	if err != nil {
		a.runnerError(c, err)
		return
	}
	a.ok(c, 200, identity)
}
func (a *API) renewRunner(c *gin.Context) {
	cert, err := a.runnerPeer(c)
	if err != nil {
		a.runnerError(c, err)
		return
	}
	var input application.RunnerRenewInput
	if !a.bind(c, &input) {
		return
	}
	var result *application.RunnerCertificateResult
	err = a.DB.Transaction(func(tx *gorm.DB) error {
		var err error
		result, err = application.RenewRunner(tx, a.RunnerAuthority, cert, input)
		if err != nil {
			return err
		}
		return runnerIdentityAudit(tx, c, result.Runner, "runner.certificate.renew", input.OperationID)
	})
	if err != nil {
		a.runnerError(c, err)
		return
	}
	a.ok(c, 200, result)
}
func (a *API) confirmRunner(c *gin.Context) {
	cert, err := a.runnerPeer(c)
	if err != nil {
		a.runnerError(c, err)
		return
	}
	var input struct {
		OperationID string `json:"operation_id"`
	}
	if !a.bind(c, &input) {
		return
	}
	if strings.TrimSpace(input.OperationID) == "" {
		a.fail(c, 422, "VALIDATION_FAILED", "请提供证书签发操作 ID")
		return
	}
	var identity *domain.RunnerIdentity
	err = a.DB.Transaction(func(tx *gorm.DB) error {
		var err error
		identity, err = application.ConfirmRunnerCertificate(tx, cert, input.OperationID)
		if err != nil {
			return err
		}
		return runnerIdentityAudit(tx, c, *identity, "runner.certificate.confirm", input.OperationID)
	})
	if err != nil {
		a.runnerError(c, err)
		return
	}
	a.ok(c, 200, identity)
}
