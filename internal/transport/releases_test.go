package transport

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"gorm.io/gorm"
	"saillet/internal/application"
	"saillet/internal/domain"
	"saillet/internal/infrastructure"
	"saillet/migrations"
)

type releaseHTTPFixture struct {
	t          *testing.T
	db         *gorm.DB
	api        *API
	handler    http.Handler
	dir        string
	project    domain.Project
	admin      domain.User
	adminCk    []*http.Cookie
	adminCSRF  string
	rep        domain.User
	repCk      []*http.Cookie
	repCSRF    string
	outsider   domain.User
	outCk      []*http.Cookie
	outCSRF    string
}

func newReleaseHTTPFixture(t *testing.T, withVault bool) *releaseHTTPFixture {
	t.Helper()
	dir := t.TempDir()
	db, err := infrastructure.Open("sqlite", filepath.Join(dir, "rel-http.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := migrations.Apply(db, "sqlite"); err != nil {
		t.Fatal(err)
	}
	conn, _ := db.DB()
	t.Cleanup(func() { _ = conn.Close() })

	reqKey, err := application.LoadRequestHashKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	var vault *application.SecretKeyring
	if withVault {
		ringPath := filepath.Join(dir, "master-keyring.json")
		if err := application.InitSecretKeyring(ringPath); err != nil {
			t.Fatal(err)
		}
		vault, err = application.LoadSecretKeyring(ringPath)
		if err != nil {
			t.Fatal(err)
		}
	}
	enforcer, err := application.NewEnforcer()
	if err != nil {
		t.Fatal(err)
	}
	api := &API{
		RequestHashKey: reqKey,
		SecretVault:    vault,
		DB:             db,
		Enforcer:       enforcer,
		DataDir:        dir,
		PublicURL:      "http://localhost:8080",
	}

	gin.SetMode(gin.ReleaseMode)
	r := gin.New()
	r.Use(gin.Recovery(), func(c *gin.Context) {
		c.Set("request_id", uuid.NewString())
		c.Next()
	})
	apiGroup := r.Group("/api/v1")
	apiGroup.Use(api.origin)
	auth := apiGroup.Group("")
	auth.Use(api.session)
	api.registerReleaseRoutes(auth)

	now := time.Now().UTC()
	proj := domain.Project{ID: uuid.NewString(), Name: "Rel HTTP", Slug: "rel-http", Revision: 1, CreatedAt: now}
	_ = db.Create(&proj).Error
	_ = db.Create(&domain.Team{ID: uuid.NewString(), ProjectID: proj.ID, Name: "default"}).Error

	mkUser := func(username, sysRole, projRole string) (domain.User, []*http.Cookie, string) {
		u := domain.User{
			ID: uuid.NewString(), Username: username, DisplayName: username,
			PasswordHash: application.PasswordHash("Password_123456"), Role: sysRole, Status: "active", CreatedAt: now,
		}
		if err := db.Create(&u).Error; err != nil {
			t.Fatal(err)
		}
		if projRole != "" {
			if err := db.Create(&domain.ProjectMember{ProjectID: proj.ID, UserID: u.ID, Role: projRole}).Error; err != nil {
				t.Fatal(err)
			}
		}
		access, refresh, csrfTok := application.Token(), application.Token(), application.Token()
		sess := domain.Session{
			ID: uuid.NewString(), UserID: u.ID,
			AccessHash: application.Hash(access), RefreshHash: application.Hash(refresh), CSRFHash: application.Hash(csrfTok),
			AccessExpires: now.Add(time.Hour), RefreshExpires: now.Add(24 * time.Hour),
		}
		if err := db.Create(&sess).Error; err != nil {
			t.Fatal(err)
		}
		return u, []*http.Cookie{{Name: "saillet_access", Value: access}}, csrfTok
	}

	admin, adminCk, adminCSRF := mkUser("admin", "system_admin", "project_owner")
	rep, repCk, repCSRF := mkUser("reporter", "user", "reporter")
	outsider, outCk, outCSRF := mkUser("outsider", "user", "")

	return &releaseHTTPFixture{
		t: t, db: db, api: api, handler: r, dir: dir, project: proj,
		admin: admin, adminCk: adminCk, adminCSRF: adminCSRF,
		rep: rep, repCk: repCk, repCSRF: repCSRF,
		outsider: outsider, outCk: outCk, outCSRF: outCSRF,
	}
}

func (f *releaseHTTPFixture) req(cookies []*http.Cookie, csrf, method, path string, body any, key string) (int, map[string]any, http.Header) {
	f.t.Helper()
	var buf bytes.Buffer
	if body != nil {
		switch v := body.(type) {
		case string:
			buf.WriteString(v)
		default:
			_ = json.NewEncoder(&buf).Encode(v)
		}
	}
	r := httptest.NewRequest(method, path, &buf)
	for _, c := range cookies {
		r.AddCookie(c)
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", "http://localhost:8080")
	r.Header.Set("X-CSRF-Token", csrf)
	if key != "" {
		r.Header.Set("Idempotency-Key", key)
	}
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, r)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out, w.Header()
}

func TestCreateReleaseUnknownEnvironmentReturns404BeforeBodyValidation(t *testing.T) {
	f := newReleaseHTTPFixture(t, true)

	// Exact cli_smoke.py contract: POST /api/v1/environments/not-implemented/releases with {} -> 404.
	status, out, _ := f.req(f.adminCk, f.adminCSRF, "POST", "/api/v1/environments/not-implemented/releases", map[string]any{}, "not-real-release")
	if status != 404 {
		t.Fatalf("expected 404 for unknown environment, got %d (%v)", status, out)
	}

	// Even invalid JSON / unknown fields on non-existent environment must still return 404 first.
	status, out, _ = f.req(f.adminCk, f.adminCSRF, "POST", "/api/v1/environments/missing-env/releases", `{"bogus":true}`, "")
	if status != 404 {
		t.Fatalf("expected 404 before body/idempotency validation, got %d (%v)", status, out)
	}
}

func TestReleaseTransportLifecycleSecurityAndFaultPaths(t *testing.T) {
	f := newReleaseHTTPFixture(t, true)

	// 1. Unknown fields rejected on application creation.
	status, _, _ := f.req(f.adminCk, f.adminCSRF, "POST", "/api/v1/projects/"+f.project.ID+"/applications",
		map[string]any{"name": "Web", "slug": "web", "extra_field": 1}, "app-bad-1")
	if status != 400 {
		t.Fatalf("expected 400 on unknown field, got %d", status)
	}

	// 2. Outsider gets 404.
	status, _, _ = f.req(f.outCk, f.outCSRF, "GET", "/api/v1/projects/"+f.project.ID+"/applications", nil, "")
	if status != 404 {
		t.Fatalf("expected 404 for outsider, got %d", status)
	}

	// 3. Create Application + idempotent replay + conflict.
	appBody := map[string]any{"name": "Web App", "slug": "web-app", "description": "frontend"}
	status, out, _ := f.req(f.adminCk, f.adminCSRF, "POST", "/api/v1/projects/"+f.project.ID+"/applications", appBody, "create-app-key-1")
	if status != 201 {
		t.Fatalf("create app: %d %v", status, out)
	}
	appID := data(out)["id"].(string)

	status, outReplay, hdr := f.req(f.adminCk, f.adminCSRF, "POST", "/api/v1/projects/"+f.project.ID+"/applications", appBody, "create-app-key-1")
	if status != 201 || hdr.Get("X-Idempotent-Replayed") != "true" || data(outReplay)["id"].(string) != appID {
		t.Fatalf("expected idempotent replay, got %d hdr=%v out=%v", status, hdr, outReplay)
	}
	appBody["name"] = "Changed"
	status, _, _ = f.req(f.adminCk, f.adminCSRF, "POST", "/api/v1/projects/"+f.project.ID+"/applications", appBody, "create-app-key-1")
	if status != 409 {
		t.Fatalf("expected 409 idempotency conflict, got %d", status)
	}

	status, listApps, _ := f.req(f.adminCk, f.adminCSRF, "GET", "/api/v1/projects/"+f.project.ID+"/applications", nil, "")
	if status != 200 || len(data(listApps)["items"].([]any)) != 1 {
		t.Fatalf("list apps: %d %v", status, listApps)
	}

	// 4. Create Environment + list.
	status, envOut, _ := f.req(f.adminCk, f.adminCSRF, "POST", "/api/v1/applications/"+appID+"/environments", map[string]any{
		"name": "staging", "target_kind": "kubernetes", "cluster_id": "cls-1", "namespace": "web-stg", "deploy_strategy": "rolling",
	}, "create-env-key-1")
	if status != 201 {
		t.Fatalf("create env: %d %v", status, envOut)
	}
	envID := data(envOut)["id"].(string)

	status, listEnvs, _ := f.req(f.adminCk, f.adminCSRF, "GET", "/api/v1/applications/"+appID+"/environments", nil, "")
	if status != 200 || len(data(listEnvs)["items"].([]any)) != 1 {
		t.Fatalf("list envs: %d %v", status, listEnvs)
	}

	// 5. Create ConfigVersion + list.
	status, cfgOut, _ := f.req(f.adminCk, f.adminCSRF, "POST", "/api/v1/projects/"+f.project.ID+"/configs", map[string]any{
		"name": "web-cfg", "data": map[string]any{"PORT": "8080"},
	}, "create-cfg-key-1")
	if status != 201 {
		t.Fatalf("create cfg: %d %v", status, cfgOut)
	}
	cfgID := data(cfgOut)["id"].(string)

	status, listCfgs, _ := f.req(f.adminCk, f.adminCSRF, "GET", "/api/v1/projects/"+f.project.ID+"/configs", nil, "")
	if status != 200 || len(data(listCfgs)["items"].([]any)) != 1 {
		t.Fatalf("list cfgs: %d %v", status, listCfgs)
	}

	// 6. Create SecretVersion + verify NO plaintext or crypto envelope leaked anywhere.
	secretPlaintext := "ultra-secret-password-999"
	status, secOut, _ := f.req(f.adminCk, f.adminCSRF, "POST", "/api/v1/projects/"+f.project.ID+"/secrets", map[string]any{
		"name": "web-sec", "data": map[string]any{"API_KEY": secretPlaintext},
	}, "create-sec-key-1")
	if status != 201 {
		t.Fatalf("create secret: %d %v", status, secOut)
	}
	secID := data(secOut)["id"].(string)
	if hasSec, _ := data(secOut)["has_secret"].(bool); !hasSec {
		t.Fatalf("expected has_secret:true in %v", secOut)
	}
	secRaw, _ := json.Marshal(secOut)
	for _, forbidden := range []string{secretPlaintext, "ciphertext", "nonce", "key_version"} {
		if strings.Contains(string(secRaw), forbidden) {
			t.Fatalf("secret create response leaked %q: %s", forbidden, string(secRaw))
		}
	}

	status, listSecs, _ := f.req(f.adminCk, f.adminCSRF, "GET", "/api/v1/projects/"+f.project.ID+"/secrets", nil, "")
	if status != 200 {
		t.Fatalf("list secrets: %d %v", status, listSecs)
	}
	listSecsRaw, _ := json.Marshal(listSecs)
	if strings.Contains(string(listSecsRaw), secretPlaintext) {
		t.Fatalf("secret list leaked plaintext")
	}
	var idempRecs []domain.IdempotencyRecord
	_ = f.db.Find(&idempRecs).Error
	for _, rec := range idempRecs {
		if strings.Contains(rec.Response, secretPlaintext) || strings.Contains(rec.RequestHash, secretPlaintext) {
			t.Fatal("idempotency record leaked secret plaintext")
		}
	}

	// Outsider cannot create release; joined project member (rep) can create release directly without approvals.
	d1 := "sha256:" + strings.Repeat("1", 64)
	status, _, _ = f.req(f.outCk, f.outCSRF, "POST", "/api/v1/environments/"+envID+"/releases", map[string]any{
		"image_digest": d1, "config_version_id": cfgID, "secret_version_id": secID,
	}, "out-rel-1")
	if status != 403 && status != 404 {
		t.Fatalf("expected 403/404 for outsider release, got %d", status)
	}

	// 7. Create Release via HTTP as joined project member.
	status, relOut, _ := f.req(f.repCk, f.repCSRF, "POST", "/api/v1/environments/"+envID+"/releases", map[string]any{
		"image_digest": d1, "config_version_id": cfgID, "secret_version_id": secID,
	}, "rel-create-1")
	if status != 201 {
		t.Fatalf("create release: %d %v", status, relOut)
	}
	relID := data(relOut)["release"].(map[string]any)["id"].(string)

	// Concurrent second release while active_operation_id != '' returns 409 RELEASE_IN_PROGRESS.
	status, relConflict, _ := f.req(f.adminCk, f.adminCSRF, "POST", "/api/v1/environments/"+envID+"/releases", map[string]any{
		"image_digest": d1,
	}, "rel-create-2")
	if status != 409 {
		t.Fatalf("expected 409 RELEASE_IN_PROGRESS, got %d (%v)", status, relConflict)
	}

	// GET /environments/:id/releases and GET /releases/:id.
	status, relList, _ := f.req(f.adminCk, f.adminCSRF, "GET", "/api/v1/environments/"+envID+"/releases", nil, "")
	if status != 200 || len(data(relList)["items"].([]any)) != 1 {
		t.Fatalf("list releases: %d %v", status, relList)
	}
	status, relDetail, _ := f.req(f.adminCk, f.adminCSRF, "GET", "/api/v1/releases/"+relID, nil, "")
	if status != 200 || data(relDetail)["release"].(map[string]any)["id"].(string) != relID {
		t.Fatalf("get release: %d %v", status, relDetail)
	}

	// 8. Freeze environment as unknown_frozen -> POST release returns 409 ENV_FROZEN_UNKNOWN -> reconcile -> rollback!
	_ = f.db.Model(&domain.AppRelease{}).Where("id = ?", relID).Update("status", domain.ReleaseStatusUnknown).Error
	_ = f.db.Model(&domain.Environment{}).Where("id = ?", envID).Update("status", domain.EnvStatusUnknownFrozen).Error

	status, frozenOut, _ := f.req(f.adminCk, f.adminCSRF, "POST", "/api/v1/environments/"+envID+"/releases", map[string]any{
		"image_digest": d1,
	}, "rel-frozen-1")
	if status != 409 || frozenOut["error"].(map[string]any)["code"] != "ENV_FROZEN_UNKNOWN" {
		t.Fatalf("expected 409 ENV_FROZEN_UNKNOWN, got %d (%v)", status, frozenOut)
	}

	// Reconcile as healthy -> ready & current_release_id = relID.
	status, recOut, _ := f.req(f.adminCk, f.adminCSRF, "POST", "/api/v1/environments/"+envID+"/reconcile", map[string]any{
		"target_state_healthy": true,
	}, "reconcile-key-1")
	if status != 200 || data(recOut)["status"] != domain.EnvStatusReady || data(recOut)["current_release_id"] != relID {
		t.Fatalf("reconcile failed: %d %v", status, recOut)
	}

	// Create R2 healthy, then rollback to R1 via POST /releases/:id/rollback.
	d2 := "sha256:" + strings.Repeat("2", 64)
	status, rel2Out, _ := f.req(f.adminCk, f.adminCSRF, "POST", "/api/v1/environments/"+envID+"/releases", map[string]any{
		"image_digest": d2,
	}, "rel-create-r2")
	if status != 201 {
		t.Fatalf("create r2: %d %v", status, rel2Out)
	}
	rel2ID := data(rel2Out)["release"].(map[string]any)["id"].(string)
	_ = f.db.Model(&domain.AppRelease{}).Where("id = ?", rel2ID).Update("status", domain.ReleaseStatusHealthy).Error
	_ = f.db.Model(&domain.Environment{}).Where("id = ?", envID).Updates(map[string]any{
		"current_release_id": rel2ID, "active_operation_id": "",
	}).Error

	status, rbOut, _ := f.req(f.adminCk, f.adminCSRF, "POST", "/api/v1/releases/"+rel2ID+"/rollback", map[string]any{}, "rb-key-1")
	if status != 201 {
		t.Fatalf("rollback release: %d %v", status, rbOut)
	}
	rbRel := data(rbOut)["release"].(map[string]any)
	if int64(rbRel["generation"].(float64)) != 3 || rbRel["rollback_of_release_id"] != relID {
		t.Fatalf("unexpected rollback response: %v", rbRel)
	}
}

func TestSecretCreationFailsClosedWithoutVault(t *testing.T) {
	f := newReleaseHTTPFixture(t, false)
	status, out, _ := f.req(f.adminCk, f.adminCSRF, "POST", "/api/v1/projects/"+f.project.ID+"/secrets", map[string]any{
		"name": "web-sec", "data": map[string]any{"API_KEY": "secret"},
	}, "no-vault-key-1")
	if status != 503 {
		t.Fatalf("expected 503 SECRET_VAULT_UNAVAILABLE without vault, got %d (%v)", status, out)
	}
}
