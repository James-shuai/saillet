package transport

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"saillet/internal/application"
	"saillet/internal/domain"
	"saillet/internal/infrastructure"
	"saillet/migrations"
)

func setupWebhookHarness(t *testing.T) (*harness, *API) {
	t.Helper()
	dir := t.TempDir()
	db, err := infrastructure.Open("sqlite", filepath.Join(dir, "webhook-http.db"))
	if err != nil {
		t.Fatal(err)
	}
	conn, _ := db.DB()
	t.Cleanup(func() { conn.Close() })
	if err := migrations.Apply(db, "sqlite"); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "master-keyring.json")
	if err := application.InitSecretKeyring(keyPath); err != nil {
		t.Fatal(err)
	}
	vault, err := application.LoadSecretKeyring(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	requestKey, err := application.LoadRequestHashKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	en, err := application.NewEnforcer()
	if err != nil {
		t.Fatal(err)
	}
	admin := domain.User{
		ID:           uuid.NewString(),
		Username:     "admin",
		DisplayName:  "admin",
		PasswordHash: application.PasswordHash("InitialPassword_123"),
		Role:         "system_admin",
		Status:       "active",
		CreatedAt:    time.Now().UTC(),
	}
	if err := db.Create(&admin).Error; err != nil {
		t.Fatal(err)
	}

	a := &API{
		SecretVault:    vault,
		RequestHashKey: requestKey,
		DB:             db,
		Enforcer:       en,
		DataDir:        dir,
		PublicURL:      "http://localhost:8080",
		failures:       map[string]failure{},
		dummyHash:      application.PasswordHash(application.Token()),
	}

	gin.SetMode(gin.ReleaseMode)
	r := gin.New()
	r.Use(gin.Recovery(), func(c *gin.Context) {
		c.Set("request_id", uuid.NewString())
		if strings.HasPrefix(c.Request.URL.Path, "/api/") && !strings.HasPrefix(c.Request.URL.Path, "/api/v1/webhooks/") {
			c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 65536)
		}
		c.Next()
	})
	api := r.Group("/api/v1")
	api.Use(a.origin)
	api.POST("/auth/login", a.login)
	auth := api.Group("")
	auth.Use(a.session)
	auth.POST("/projects", a.createProject)
	auth.POST("/projects/:id/members", a.addMember)
	auth.POST("/projects/:id/repositories", a.createRepository)
	a.registerPipelineRoutes(auth)
	a.registerWebhookRoutes(r, auth)

	h := &harness{t: t, db: db, handler: r, dir: dir, user: admin}
	h.login("admin", "InitialPassword_123")
	return h, a
}

func signHTTPWebhook(secret string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func sendInboundWebhook(h *harness, provider, regID string, headers map[string]string, body []byte) (int, map[string]any) {
	h.t.Helper()
	req := httptest.NewRequest("POST", "/api/v1/webhooks/"+provider+"/"+regID, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	// Deliberately include a cross-site Origin and omit cookies/CSRF to confirm
	// inbound provider deliveries are authenticated by provider signature only.
	req.Header.Set("Origin", "https://github.com")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.handler.ServeHTTP(w, req)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func assertNoWebhookSecretLeak(t *testing.T, v any, secret string) {
	t.Helper()
	encoded, _ := json.Marshal(v)
	for _, needle := range []string{secret, "secret_nonce", "secret_ciphertext", "secret_key_version"} {
		if needle != "" && strings.Contains(string(encoded), needle) {
			t.Fatalf("sensitive field/value %q leaked in payload: %s", needle, encoded)
		}
	}
}

func TestWebhookHTTPCreateListIdempotencyAndNoSecretLeak(t *testing.T) {
	h, _ := setupWebhookHarness(t)
	project := h.createProject()
	repo := gitBrowseHTTPFixture(t, h, project)
	status, pOut, _ := h.send("POST", "/api/v1/projects/"+project+"/pipelines", map[string]any{
		"name":          "Webhook Pipeline",
		"repository_id": repo,
		"definition":    pipelineTestDefinition(),
	}, "create-pipeline-wh", nil)
	if status != 201 {
		t.Fatalf("create pipeline: %d %v", status, pOut)
	}
	pipelineID := data(pOut)["pipeline"].(map[string]any)["id"].(string)

	// Unknown field must be rejected.
	status, _, _ = h.send("POST", "/api/v1/projects/"+project+"/webhooks", map[string]any{
		"provider":      "github",
		"unknown_field": true,
	}, "bad-field-key", nil)
	if status != 400 {
		t.Fatalf("expected 400 for unknown field, got %d", status)
	}

	createBody := map[string]any{
		"provider":      "github",
		"repository_id": repo,
		"pipeline_id":   pipelineID,
		"target_ref":    "refs/heads/main",
	}
	status, out, _ := h.send("POST", "/api/v1/projects/"+project+"/webhooks", createBody, "webhook-create-key-1", nil)
	if status != 201 {
		t.Fatalf("create webhook failed: %d %v", status, out)
	}
	secret, _ := data(out)["webhook_secret"].(string)
	reg := data(out)["registration"].(map[string]any)
	regID := reg["id"].(string)
	if len(secret) < 16 || reg["status"] != "active" {
		t.Fatalf("unexpected create response: %v", out)
	}

	// Idempotent replay must NOT return webhook_secret again and must NOT store it in idempotency_records.
	status, replayOut, headers := h.send("POST", "/api/v1/projects/"+project+"/webhooks", createBody, "webhook-create-key-1", nil)
	if status != 201 || headers.Get("X-Idempotent-Replayed") != "true" {
		t.Fatalf("expected idempotent replay 201, got %d headers=%v", status, headers)
	}
	assertNoWebhookSecretLeak(t, replayOut, secret)
	if _, hasSecret := data(replayOut)["webhook_secret"]; hasSecret {
		t.Fatalf("idempotent replay returned webhook_secret: %v", replayOut)
	}

	// Verify idempotency_records, audit_events, and GET /webhooks never contain plaintext secret.
	var idemRecords []domain.IdempotencyRecord
	if err := h.db.Find(&idemRecords).Error; err != nil {
		t.Fatal(err)
	}
	assertNoWebhookSecretLeak(t, idemRecords, secret)

	var audits []domain.AuditEvent
	if err := h.db.Find(&audits).Error; err != nil {
		t.Fatal(err)
	}
	assertNoWebhookSecretLeak(t, audits, secret)

	status, listOut, _ := h.send("GET", "/api/v1/projects/"+project+"/webhooks", nil, "", nil)
	if status != 200 {
		t.Fatalf("list webhooks failed: %d %v", status, listOut)
	}
	assertNoWebhookSecretLeak(t, listOut, secret)
	items := data(listOut)["items"].([]any)
	if len(items) != 1 || items[0].(map[string]any)["id"] != regID {
		t.Fatalf("unexpected webhook list: %v", listOut)
	}

	// Role checks: non-member cannot create/revoke webhooks; joined project member can.
	outsider := domain.User{
		ID:           uuid.NewString(),
		Username:     "wh-outsider",
		DisplayName:  "Outsider",
		PasswordHash: application.PasswordHash("OutsiderPassword_123"),
		Role:         "user",
		Status:       "active",
		CreatedAt:    time.Now().UTC(),
	}
	if err := h.db.Create(&outsider).Error; err != nil {
		t.Fatal(err)
	}
	h.login("wh-outsider", "OutsiderPassword_123")
	status, _, _ = h.send("POST", "/api/v1/projects/"+project+"/webhooks", createBody, "outsider-create-wh", nil)
	if status != 404 {
		t.Fatalf("outsider allowed to create webhook: %d", status)
	}
	status, _, _ = h.send("POST", "/api/v1/webhooks-config/"+regID+"/revoke", map[string]any{}, "outsider-revoke-wh", nil)
	if status != 404 {
		t.Fatalf("outsider allowed to revoke webhook: %d", status)
	}
	reporter := domain.User{
		ID:           uuid.NewString(),
		Username:     "wh-reporter",
		DisplayName:  "Reporter",
		PasswordHash: application.PasswordHash("ReporterPassword_123"),
		Role:         "user",
		Status:       "active",
		CreatedAt:    time.Now().UTC(),
	}
	if err := h.db.Create(&reporter).Error; err != nil {
		t.Fatal(err)
	}
	if err := h.db.Create(&domain.ProjectMember{ProjectID: project, UserID: reporter.ID, Role: "reporter"}).Error; err != nil {
		t.Fatal(err)
	}
	h.login("wh-reporter", "ReporterPassword_123")
	status, _, _ = h.send("POST", "/api/v1/projects/"+project+"/webhooks", createBody, "reporter-create-wh", nil)
	if status != 201 {
		t.Fatalf("project member denied creating webhook: %d", status)
	}
	status, _, _ = h.send("POST", "/api/v1/webhooks-config/"+regID+"/revoke", map[string]any{}, "reporter-revoke-wh", nil)
	if status != 200 {
		t.Fatalf("project member denied revoking webhook: %d", status)
	}
}

func TestWebhookHTTPInboundProvidersDeduplicationRevokeAndReplay(t *testing.T) {
	h, _ := setupWebhookHarness(t)
	project := h.createProject()
	repo := gitBrowseHTTPFixture(t, h, project)
	status, pOut, _ := h.send("POST", "/api/v1/projects/"+project+"/pipelines", map[string]any{
		"name":          "Inbound Pipeline",
		"repository_id": repo,
		"definition":    pipelineTestDefinition(),
	}, "pipeline-inbound-key", nil)
	if status != 201 {
		t.Fatalf("create pipeline: %d %v", status, pOut)
	}
	pipelineID := data(pOut)["pipeline"].(map[string]any)["id"].(string)

	createReg := func(provider, key string) (string, string) {
		st, out, _ := h.send("POST", "/api/v1/projects/"+project+"/webhooks", map[string]any{
			"provider":      provider,
			"repository_id": repo,
			"pipeline_id":   pipelineID,
			"target_ref":    "refs/heads/main",
		}, key, nil)
		if st != 201 {
			t.Fatalf("create %s webhook: %d %v", provider, st, out)
		}
		return data(out)["registration"].(map[string]any)["id"].(string), data(out)["webhook_secret"].(string)
	}

	ghID, ghSecret := createReg("github", "create-gh-wh")
	glID, glSecret := createReg("gitlab", "create-gl-wh")
	genID, genSecret := createReg("generic", "create-gen-wh")

	commit := strings.Repeat("12", 20)
	ghBody := []byte(fmt.Sprintf(`{"ref":"refs/heads/main","after":"%s"}`, commit))
	ghSig := signHTTPWebhook(ghSecret, ghBody)

	// Tampered body or wrong signature rejected with 401 and no secret/HMAC leakage.
	st, badOut := sendInboundWebhook(h, "github", ghID, map[string]string{
		"X-Hub-Signature-256": signHTTPWebhook(ghSecret, []byte(`{"ref":"refs/heads/main","after":"`+strings.Repeat("99", 20)+`"}`)),
		"X-GitHub-Delivery":   "gh-tampered-1",
		"X-GitHub-Event":      "push",
	}, ghBody)
	if st != 401 {
		t.Fatalf("expected 401 for tampered github payload, got %d %v", st, badOut)
	}
	assertNoWebhookSecretLeak(t, badOut, ghSecret)
	if strings.Contains(fmt.Sprint(badOut), strings.TrimPrefix(ghSig, "sha256=")) {
		t.Fatalf("expected HMAC leaked in error response: %v", badOut)
	}

	// Valid GitHub delivery -> 202 dispatched with run_id.
	st, okOut := sendInboundWebhook(h, "github", ghID, map[string]string{
		"X-Hub-Signature-256": ghSig,
		"X-GitHub-Delivery":   "gh-valid-1",
		"X-GitHub-Event":      "push",
	}, ghBody)
	if st != 202 || data(okOut)["status"] != "dispatched" || data(okOut)["deduplicated"] != false || data(okOut)["run_id"] == "" {
		t.Fatalf("expected 202 dispatched, got %d %v", st, okOut)
	}
	firstRunID := data(okOut)["run_id"].(string)

	// Duplicate GitHub delivery -> 202 deduplicated=true with same run_id.
	st, dupOut := sendInboundWebhook(h, "github", ghID, map[string]string{
		"X-Hub-Signature-256": ghSig,
		"X-GitHub-Delivery":   "gh-valid-1",
		"X-GitHub-Event":      "push",
	}, ghBody)
	if st != 202 || data(dupOut)["deduplicated"] != true || data(dupOut)["run_id"] != firstRunID {
		t.Fatalf("expected 202 deduplicated with same run_id, got %d %v", st, dupOut)
	}

	// GitLab token verification.
	glBody := []byte(fmt.Sprintf(`{"ref":"refs/heads/main","checkout_sha":"%s"}`, commit))
	st, _ = sendInboundWebhook(h, "gitlab", glID, map[string]string{
		"X-Gitlab-Token":      "wrong-token",
		"X-Gitlab-Event-UUID": "gl-bad-1",
		"X-Gitlab-Event":      "Push Hook",
	}, glBody)
	if st != 401 {
		t.Fatalf("expected 401 for wrong gitlab token, got %d", st)
	}
	st, glOut := sendInboundWebhook(h, "gitlab", glID, map[string]string{
		"X-Gitlab-Token":      glSecret,
		"X-Gitlab-Event-UUID": "gl-good-1",
		"X-Gitlab-Event":      "Push Hook",
	}, glBody)
	if st != 202 || data(glOut)["status"] != "dispatched" || data(glOut)["run_id"] == "" {
		t.Fatalf("expected 202 gitlab dispatched, got %d %v", st, glOut)
	}

	// Generic HMAC verification.
	genBody := []byte(fmt.Sprintf(`{"ref":"main","commit_sha":"%s"}`, commit))
	st, genOut := sendInboundWebhook(h, "generic", genID, map[string]string{
		"X-Saillet-Signature-256": signHTTPWebhook(genSecret, genBody),
		"X-Saillet-Delivery":      "gen-good-1",
		"X-Saillet-Event":         "push",
	}, genBody)
	if st != 202 || data(genOut)["status"] != "dispatched" || data(genOut)["run_id"] == "" {
		t.Fatalf("expected 202 generic dispatched, got %d %v", st, genOut)
	}

	// Oversized payload (> 256 KiB) rejected with 413.
	oversized := bytes.Repeat([]byte("a"), application.MaxWebhookBodyBytes+1)
	st, _ = sendInboundWebhook(h, "generic", genID, map[string]string{
		"X-Saillet-Signature-256": signHTTPWebhook(genSecret, oversized),
	}, oversized)
	if st != 413 {
		t.Fatalf("expected 413 for oversized webhook body, got %d", st)
	}

	// Failed event when repository is pending -> replay via POST /event-inbox/:id/replay after ready.
	if err := h.db.Model(&domain.GitRepository{}).Where("id = ?", repo).Update("status", "pending").Error; err != nil {
		t.Fatal(err)
	}
	failBody := []byte(fmt.Sprintf(`{"ref":"refs/heads/main","after":"%s"}`, strings.Repeat("34", 20)))
	st, failOut := sendInboundWebhook(h, "github", ghID, map[string]string{
		"X-Hub-Signature-256": signHTTPWebhook(ghSecret, failBody),
		"X-GitHub-Delivery":   "gh-fail-replay-1",
		"X-GitHub-Event":      "push",
	}, failBody)
	if st != 202 || data(failOut)["status"] != "failed" || data(failOut)["run_id"] != "" {
		t.Fatalf("expected 202 failed inbox record, got %d %v", st, failOut)
	}
	failedEventID := data(failOut)["event_id"].(string)

	// Event inbox listing shows the failed event without leaking secrets.
	st, inboxOut, _ := h.send("GET", "/api/v1/projects/"+project+"/event-inbox?status=failed", nil, "", nil)
	if st != 200 {
		t.Fatalf("list event-inbox failed: %d %v", st, inboxOut)
	}
	assertNoWebhookSecretLeak(t, inboxOut, ghSecret)
	if len(data(inboxOut)["items"].([]any)) != 1 {
		t.Fatalf("expected 1 failed inbox item, got %v", inboxOut)
	}

	// Replay once repo is ready.
	if err := h.db.Model(&domain.GitRepository{}).Where("id = ?", repo).Update("status", "ready").Error; err != nil {
		t.Fatal(err)
	}
	st, repOut, _ := h.send("POST", "/api/v1/event-inbox/"+failedEventID+"/replay", map[string]any{}, "replay-event-1", nil)
	if st != 200 || data(repOut)["status"] != "dispatched" || data(repOut)["run_id"] == "" {
		t.Fatalf("expected 200 dispatched on replay, got %d %v", st, repOut)
	}
	// Second replay with new idempotency key must be refused (409).
	st, _, _ = h.send("POST", "/api/v1/event-inbox/"+failedEventID+"/replay", map[string]any{}, "replay-event-2", nil)
	if st != 409 {
		t.Fatalf("expected 409 on replaying already-dispatched event, got %d", st)
	}

	// Revoke webhook registration -> future deliveries rejected with 404.
	st, revOut, _ := h.send("POST", "/api/v1/webhooks-config/"+ghID+"/revoke", map[string]any{}, "revoke-gh-wh", nil)
	if st != 200 || data(revOut)["status"] != "revoked" {
		t.Fatalf("revoke failed: %d %v", st, revOut)
	}
	st, _ = sendInboundWebhook(h, "github", ghID, map[string]string{
		"X-Hub-Signature-256": signHTTPWebhook(ghSecret, ghBody),
		"X-GitHub-Delivery":   "gh-after-revoke",
		"X-GitHub-Event":      "push",
	}, ghBody)
	if st != 404 {
		t.Fatalf("expected 404 after revoke, got %d", st)
	}
}
