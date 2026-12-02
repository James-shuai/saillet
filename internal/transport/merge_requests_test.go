package transport

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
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

type mrHarness struct {
	t       *testing.T
	db      *gorm.DB
	handler http.Handler
	dir     string
	cookies []*http.Cookie
	csrf    string
}

func setupMRRouter(t *testing.T) (*mrHarness, *API) {
	t.Helper()
	dir := t.TempDir()
	db, err := infrastructure.Open("sqlite", filepath.Join(dir, "mr-http.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := migrations.Apply(db, "sqlite"); err != nil {
		t.Fatal(err)
	}
	conn, _ := db.DB()
	t.Cleanup(func() { conn.Close() })

	en, err := application.NewEnforcer()
	if err != nil {
		t.Fatal(err)
	}
	requestKey, err := application.LoadRequestHashKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	a := &API{
		RequestHashKey: requestKey,
		DB:             db,
		Enforcer:       en,
		DataDir:        dir,
		PublicURL:      "http://localhost:8080",
		Secure:         false,
		failures:       map[string]failure{},
		dummyHash:      application.PasswordHash(application.Token()),
	}

	gin.SetMode(gin.ReleaseMode)
	r := gin.New()
	r.Use(gin.Recovery(), func(c *gin.Context) {
		c.Set("request_id", uuid.NewString())
		c.Header("X-Request-ID", c.GetString("request_id"))
		if strings.HasPrefix(c.Request.URL.Path, "/api/") {
			c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 65536)
		}
		c.Next()
	})
	api := r.Group("/api/v1")
	api.Use(a.origin)
	api.POST("/auth/login", a.login)
	auth := api.Group("")
	auth.Use(a.session)
	auth.Use(func(c *gin.Context) {
		if user(c).MustChangePassword {
			a.fail(c, 403, "PASSWORD_CHANGE_REQUIRED", "首次登录请更换密码")
			return
		}
		c.Next()
	})
	a.registerMergeRequestRoutes(auth)

	return &mrHarness{t: t, db: db, handler: r, dir: dir}, a
}

func (h *mrHarness) login(username, password string) {
	h.t.Helper()
	r := httptest.NewRequest("POST", "/api/v1/auth/login", bytes.NewBufferString(fmt.Sprintf(`{"username":%q,"password":%q}`, username, password)))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.handler.ServeHTTP(w, r)
	if w.Code != 200 {
		h.t.Fatalf("login %s: %d %s", username, w.Code, w.Body.String())
	}
	h.cookies = w.Result().Cookies()
	for _, c := range h.cookies {
		if c.Name == "saillet_csrf" {
			h.csrf = c.Value
		}
	}
}

func (h *mrHarness) send(method, path string, body any, key string, extra map[string]string) (int, map[string]any, http.Header) {
	var reader *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		reader = bytes.NewReader(b)
	} else {
		reader = bytes.NewReader(nil)
	}
	r := httptest.NewRequest(method, path, reader)
	for _, c := range h.cookies {
		r.AddCookie(c)
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", "http://localhost:8080")
	r.Header.Set("X-CSRF-Token", h.csrf)
	if key != "" {
		r.Header.Set("Idempotency-Key", key)
	}
	for k, v := range extra {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.handler.ServeHTTP(w, r)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out, w.Header()
}

func mrHTTPGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	if dir != "" {
		cmd.Dir = dir
	}
	cmd.Env = append(os.Environ(),
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_AUTHOR_NAME=HTTP Test",
		"GIT_AUTHOR_EMAIL=http@saillet.test",
		"GIT_COMMITTER_NAME=HTTP Test",
		"GIT_COMMITTER_EMAIL=http@saillet.test",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func mrHTTPCommitBranch(t *testing.T, bareRepo, branch, filename, content, msg string) string {
	t.Helper()
	work := t.TempDir()
	mrHTTPGit(t, "", "clone", bareRepo, work)
	chk := exec.Command("git", "rev-parse", "--verify", "refs/remotes/origin/"+branch)
	chk.Dir = work
	if chk.Run() == nil {
		mrHTTPGit(t, work, "checkout", "-B", branch, "origin/"+branch)
	} else {
		mrHTTPGit(t, work, "checkout", "-b", branch)
	}
	if err := os.WriteFile(filepath.Join(work, filename), []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	mrHTTPGit(t, work, "add", filename)
	mrHTTPGit(t, work, "commit", "-m", msg)
	mrHTTPGit(t, work, "push", "origin", branch)
	return mrHTTPGit(t, work, "rev-parse", "HEAD")
}

func TestMergeRequestHTTPWorkflowAndSecurity(t *testing.T) {
	h, _ := setupMRRouter(t)

	pass := "InitialPassword_123"
	maintUser := domain.User{ID: uuid.NewString(), Username: "maint", DisplayName: "Maintainer", PasswordHash: application.PasswordHash(pass), Role: "user", Status: "active", CreatedAt: time.Now().UTC()}
	devUser := domain.User{ID: uuid.NewString(), Username: "dev", DisplayName: "Developer", PasswordHash: application.PasswordHash(pass), Role: "user", Status: "active", CreatedAt: time.Now().UTC()}
	revUser := domain.User{ID: uuid.NewString(), Username: "rev", DisplayName: "Reviewer", PasswordHash: application.PasswordHash(pass), Role: "user", Status: "active", CreatedAt: time.Now().UTC()}
	repUser := domain.User{ID: uuid.NewString(), Username: "rep", DisplayName: "Reporter", PasswordHash: application.PasswordHash(pass), Role: "user", Status: "active", CreatedAt: time.Now().UTC()}
	outsider := domain.User{ID: uuid.NewString(), Username: "outsider", DisplayName: "Outsider", PasswordHash: application.PasswordHash(pass), Role: "user", Status: "active", CreatedAt: time.Now().UTC()}
	for _, u := range []domain.User{maintUser, devUser, revUser, repUser, outsider} {
		if err := h.db.Create(&u).Error; err != nil {
			t.Fatal(err)
		}
	}

	projectID := uuid.NewString()
	repoID := uuid.NewString()
	if err := h.db.Create(&domain.Project{ID: projectID, Name: "Core", Slug: "core", Revision: 1, CreatedAt: time.Now().UTC()}).Error; err != nil {
		t.Fatal(err)
	}
	for _, m := range []domain.ProjectMember{
		{ProjectID: projectID, UserID: maintUser.ID, Role: "maintainer"},
		{ProjectID: projectID, UserID: devUser.ID, Role: "developer"},
		{ProjectID: projectID, UserID: revUser.ID, Role: "developer"},
		{ProjectID: projectID, UserID: repUser.ID, Role: "reporter"},
	} {
		if err := h.db.Create(&m).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := h.db.Create(&domain.GitRepository{
		ID: repoID, ProjectID: projectID, Name: "service", Provider: "internal", DefaultBranch: "main", Visibility: "private", Status: "ready", CreatedAt: time.Now().UTC(),
	}).Error; err != nil {
		t.Fatal(err)
	}

	barePath, err := application.RepositoryPath(h.dir, repoID)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(barePath), 0700); err != nil {
		t.Fatal(err)
	}
	mrHTTPGit(t, h.dir, "init", "--bare", "--initial-branch=main", barePath)
	seed := t.TempDir()
	mrHTTPGit(t, seed, "init", "--initial-branch=main")
	if err := os.WriteFile(filepath.Join(seed, "README.md"), []byte("hello\n"), 0600); err != nil {
		t.Fatal(err)
	}
	mrHTTPGit(t, seed, "add", "README.md")
	mrHTTPGit(t, seed, "commit", "-m", "initial")
	mrHTTPGit(t, seed, "remote", "add", "origin", barePath)
	mrHTTPGit(t, seed, "push", "origin", "main")
	mrHTTPCommitBranch(t, barePath, "feature/http", "feat.txt", "feat1\n", "feat 1")
	mrHTTPCommitBranch(t, barePath, "feature/close", "close.txt", "close\n", "close")

	// 1. Branch rules: outsider forbidden, unknown fields rejected, project member creates rule.
	h.login("outsider", pass)
	status, out, _ := h.send("POST", "/api/v1/repositories/"+repoID+"/branch-rules", map[string]any{"branch_pattern": "main"}, "rule-out-1", nil)
	if status != 404 {
		t.Fatalf("outsider create branch rule expected 404, got %d %v", status, out)
	}

	h.login("dev", pass)
	status, out, _ = h.send("POST", "/api/v1/repositories/"+repoID+"/branch-rules", map[string]any{"branch_pattern": "main", "unknown": true}, "rule-bad-1", nil)
	if status != 400 {
		t.Fatalf("unknown field expected 400, got %d %v", status, out)
	}
	status, out, _ = h.send("POST", "/api/v1/repositories/"+repoID+"/branch-rules", map[string]any{"branch_pattern": "main", "protect_push": false}, "rule-weaken-1", nil)
	if status != 422 {
		t.Fatalf("weaken default branch expected 422, got %d %v", status, out)
	}
	status, out, _ = h.send("POST", "/api/v1/repositories/"+repoID+"/branch-rules", map[string]any{"branch_pattern": "main", "required_approvals": 1, "require_checks": true}, "rule-main-1", nil)
	if status != 201 {
		t.Fatalf("create branch rule expected 201, got %d %v", status, out)
	}
	h.login("maint", pass)
	status, out, _ = h.send("GET", "/api/v1/repositories/"+repoID+"/branch-rules", nil, "", nil)
	if status != 200 || len(data(out)["items"].([]any)) != 1 {
		t.Fatalf("list branch rules expected 1 item, got %d %v", status, out)
	}

	// 2. Outsider cannot create MR; joined members can create MR with idempotent replay.
	h.login("outsider", pass)
	status, _, _ = h.send("POST", "/api/v1/repositories/"+repoID+"/merge-requests", map[string]any{"title": "No", "source_branch": "feature/http", "target_branch": "main"}, "mr-out-1", nil)
	if status != 404 {
		t.Fatalf("outsider create MR expected 404, got %d", status)
	}

	h.login("dev", pass)
	mrBody := map[string]any{"title": "HTTP Feature", "description": "desc", "source_branch": "feature/http", "target_branch": "main"}
	status, out, _ = h.send("POST", "/api/v1/repositories/"+repoID+"/merge-requests", mrBody, "mr-create-1", nil)
	if status != 201 {
		t.Fatalf("create MR expected 201, got %d %v", status, out)
	}
	mrID := data(out)["id"].(string)

	status, replayOut, headers := h.send("POST", "/api/v1/repositories/"+repoID+"/merge-requests", mrBody, "mr-create-1", nil)
	if status != 201 || headers.Get("X-Idempotent-Replayed") != "true" || data(replayOut)["id"] != mrID {
		t.Fatalf("MR create replay failed: %d %v", status, replayOut)
	}

	// List & get MR.
	status, out, _ = h.send("GET", "/api/v1/repositories/"+repoID+"/merge-requests?status=open", nil, "", nil)
	if status != 200 || len(data(out)["items"].([]any)) != 1 {
		t.Fatalf("list MRs failed: %d %v", status, out)
	}
	status, out, _ = h.send("GET", "/api/v1/merge-requests/"+mrID, nil, "", nil)
	if status != 200 || data(out)["merge_request"].(map[string]any)["id"] != mrID {
		t.Fatalf("get MR failed: %d %v", status, out)
	}

	// Outsider cannot read MR.
	h.login("outsider", pass)
	status, _, _ = h.send("GET", "/api/v1/merge-requests/"+mrID, nil, "", nil)
	if status != 404 {
		t.Fatalf("outsider read MR expected 404, got %d", status)
	}

	// 3. Check MR -> mergeable.
	h.login("dev", pass)
	status, out, _ = h.send("POST", "/api/v1/merge-requests/"+mrID+"/check", map[string]any{"bad": 1}, "mr-check-bad", nil)
	if status != 400 {
		t.Fatalf("check unknown field expected 400, got %d", status)
	}
	status, out, _ = h.send("POST", "/api/v1/merge-requests/"+mrID+"/check", map[string]any{}, "mr-check-1", nil)
	if status != 200 || data(out)["status"] != "mergeable" {
		t.Fatalf("check MR expected 200 mergeable, got %d %v", status, out)
	}
	rev := int64(data(out)["revision"].(float64))

	// 4. Author cannot approve own MR; reviewer approves; developer reports check.
	status, out, _ = h.send("POST", "/api/v1/merge-requests/"+mrID+"/reviews", map[string]any{"decision": "approved", "comment": "self"}, "mr-self-rev", nil)
	if status != 403 {
		t.Fatalf("self-approval expected 403, got %d %v", status, out)
	}
	h.login("rev", pass)
	status, out, _ = h.send("POST", "/api/v1/merge-requests/"+mrID+"/reviews", map[string]any{"decision": "approved", "comment": "looks good"}, "mr-rev-1", nil)
	if status != 201 {
		t.Fatalf("reviewer approve expected 201, got %d %v", status, out)
	}

	h.login("dev", pass)
	status, out, _ = h.send("POST", "/api/v1/merge-requests/"+mrID+"/checks", map[string]any{"name": "ci/test", "status": "passed"}, "mr-chk-1", nil)
	if status != 200 {
		t.Fatalf("report check expected 200, got %d %v", status, out)
	}

	// Outsider cannot merge; joined members have full project access.
	h.login("outsider", pass)
	status, _, _ = h.send("POST", "/api/v1/merge-requests/"+mrID+"/merge", map[string]any{}, "mr-out-merge", map[string]string{"If-Match": fmt.Sprintf("%d", rev)})
	if status != 404 {
		t.Fatalf("outsider merge expected 404, got %d", status)
	}

	// Maintainer missing/stale If-Match gets 409.
	h.login("maint", pass)
	status, _, _ = h.send("POST", "/api/v1/merge-requests/"+mrID+"/merge", map[string]any{}, "mr-merge-no-rev", nil)
	if status != 409 {
		t.Fatalf("missing If-Match expected 409, got %d", status)
	}
	status, _, _ = h.send("POST", "/api/v1/merge-requests/"+mrID+"/merge", map[string]any{}, "mr-merge-stale-rev", map[string]string{"If-Match": "999"})
	if status != 409 {
		t.Fatalf("stale If-Match expected 409, got %d", status)
	}

	// Move source branch -> merge returns 409 SHA_MOVED and invalidates review/check.
	mrHTTPCommitBranch(t, barePath, "feature/http", "feat2.txt", "feat2\n", "feat 2")
	status, out, _ = h.send("POST", "/api/v1/merge-requests/"+mrID+"/merge", map[string]any{}, "mr-merge-moved", map[string]string{"If-Match": fmt.Sprintf("%d", rev)})
	if status != 409 {
		t.Fatalf("moved SHA merge expected 409, got %d %v", status, out)
	}

	// Re-check, re-approve, re-report check, and merge cleanly.
	h.login("dev", pass)
	status, out, _ = h.send("POST", "/api/v1/merge-requests/"+mrID+"/check", nil, "mr-check-2", nil)
	if status != 200 || data(out)["status"] != "mergeable" {
		t.Fatalf("re-check expected 200 mergeable, got %d %v", status, out)
	}
	rev = int64(data(out)["revision"].(float64))
	candidate := data(out)["candidate_sha"].(string)

	h.login("rev", pass)
	status, _, _ = h.send("POST", "/api/v1/merge-requests/"+mrID+"/reviews", map[string]any{"decision": "approved"}, "mr-rev-2", nil)
	if status != 201 {
		t.Fatalf("re-approve expected 201, got %d", status)
	}
	h.login("dev", pass)
	status, _, _ = h.send("POST", "/api/v1/merge-requests/"+mrID+"/checks", map[string]any{"name": "ci/test", "status": "passed"}, "mr-chk-2", nil)
	if status != 200 {
		t.Fatalf("re-check report expected 200, got %d", status)
	}

	h.login("maint", pass)
	status, out, _ = h.send("POST", "/api/v1/merge-requests/"+mrID+"/merge", map[string]any{}, "mr-merge-final", map[string]string{"If-Match": fmt.Sprintf("%d", rev)})
	if status != 200 || data(out)["status"] != "merged" {
		t.Fatalf("merge expected 200 merged, got %d %v", status, out)
	}
	if mainHead := mrHTTPGit(t, "", "--git-dir="+barePath, "rev-parse", "refs/heads/main"); mainHead != candidate {
		t.Fatalf("main ref %s != candidate %s", mainHead, candidate)
	}
	status, out, headers = h.send("POST", "/api/v1/merge-requests/"+mrID+"/merge", map[string]any{}, "mr-merge-final", map[string]string{"If-Match": fmt.Sprintf("%d", rev)})
	if status != 200 || headers.Get("X-Idempotent-Replayed") != "true" {
		t.Fatalf("merge replay expected 200 replayed, got %d %v", status, out)
	}

	// 5. Close MR workflow.
	h.login("dev", pass)
	status, out, _ = h.send("POST", "/api/v1/repositories/"+repoID+"/merge-requests", map[string]any{"title": "Close MR", "source_branch": "feature/close", "target_branch": "main"}, "mr-create-close", nil)
	if status != 201 {
		t.Fatalf("create close MR expected 201, got %d %v", status, out)
	}
	closeID := data(out)["id"].(string)
	closeRev := int64(data(out)["revision"].(float64))

	status, _, _ = h.send("POST", "/api/v1/merge-requests/"+closeID+"/close", nil, "mr-close-no-rev", nil)
	if status != 409 {
		t.Fatalf("close missing If-Match expected 409, got %d", status)
	}
	status, out, _ = h.send("POST", "/api/v1/merge-requests/"+closeID+"/close", nil, "mr-close-ok", map[string]string{"If-Match": fmt.Sprintf("%d", closeRev)})
	if status != 200 || data(out)["status"] != "closed" {
		t.Fatalf("close MR expected 200 closed, got %d %v", status, out)
	}
}
