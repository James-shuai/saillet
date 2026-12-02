package transport

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"github.com/google/uuid"
	"gorm.io/gorm"
	"saillet/internal/application"
	"saillet/internal/domain"
	"saillet/internal/infrastructure"
	"saillet/migrations"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

type harness struct {
	t       *testing.T
	db      *gorm.DB
	handler http.Handler
	dir     string
	cookies []*http.Cookie
	csrf    string
	user    domain.User
}

func setup(t *testing.T) *harness {
	t.Helper()
	dir := t.TempDir()
	db, e := infrastructure.Open("sqlite", filepath.Join(dir, "test.db"))
	if e != nil {
		t.Fatal(e)
	}
	if e = migrations.Apply(db, "sqlite"); e != nil {
		t.Fatal(e)
	}
	conn, _ := db.DB()
	t.Cleanup(func() { conn.Close() })
	u := domain.User{ID: uuid.NewString(), Username: "admin", DisplayName: "admin", PasswordHash: application.PasswordHash("InitialPassword_123"), Role: "system_admin", Status: "active", CreatedAt: time.Now().UTC()}
	if e = db.Create(&u).Error; e != nil {
		t.Fatal(e)
	}
	router, e := New(db, dir, "http://localhost:8080")
	if e != nil {
		t.Fatal(e)
	}
	h := &harness{t: t, db: db, handler: router, dir: dir, user: u}
	h.login("admin", "InitialPassword_123")
	return h
}
func (h *harness) send(method, path string, body any, key string, extra map[string]string) (int, map[string]any, http.Header) {
	b, _ := json.Marshal(body)
	r := httptest.NewRequest(method, path, bytes.NewReader(b))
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
func (h *harness) login(name, password string) {
	h.t.Helper()
	r := httptest.NewRequest("POST", "/api/v1/auth/login", bytes.NewBufferString(fmt.Sprintf(`{"username":%q,"password":%q}`, name, password)))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.handler.ServeHTTP(w, r)
	if w.Code != 200 {
		h.t.Fatalf("login: %d %s", w.Code, w.Body.String())
	}
	h.cookies = w.Result().Cookies()
	for _, c := range h.cookies {
		if c.Name == "saillet_csrf" {
			h.csrf = c.Value
		}
	}
}
func data(out map[string]any) map[string]any { return out["data"].(map[string]any) }
func (h *harness) createProject() string {
	h.t.Helper()
	status, out, _ := h.send("POST", "/api/v1/projects", map[string]any{"name": "订单中心", "slug": "order-center", "description": "测试"}, "project-key", nil)
	if status != 201 {
		h.t.Fatalf("create project: %d %v", status, out)
	}
	return data(out)["id"].(string)
}
func TestProjectAtomicIdempotencyAndRevision(t *testing.T) {
	h := setup(t)
	body := map[string]any{"name": "订单中心", "slug": "order-center", "description": "测试"}
	var wg sync.WaitGroup
	statuses := make(chan int, 8)
	ids := make(chan string, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s, o, _ := h.send("POST", "/api/v1/projects", body, "project-key", nil)
			statuses <- s
			if s == 201 {
				ids <- data(o)["id"].(string)
			}
		}()
	}
	wg.Wait()
	close(statuses)
	close(ids)
	for s := range statuses {
		if s != 201 {
			t.Fatalf("duplicate status %d", s)
		}
	}
	first := ""
	for id := range ids {
		if first != "" && first != id {
			t.Fatal("duplicate objects")
		}
		first = id
	}
	for _, table := range []string{"projects", "project_members", "teams"} {
		var n int64
		h.db.Table(table).Count(&n)
		if n != 1 {
			t.Fatalf("%s rows=%d", table, n)
		}
	}
	var n int64
	h.db.Model(&domain.AuditEvent{}).Where("action = ?", "project.create").Count(&n)
	if n != 1 {
		t.Fatal("audit duplicated")
	}
	body["name"] = "another"
	s, _, _ := h.send("POST", "/api/v1/projects", body, "project-key", nil)
	if s != 409 {
		t.Fatalf("expected conflict, got %d", s)
	}
	s, _, _ = h.send("PATCH", "/api/v1/projects/"+first, map[string]string{"name": "新名称", "description": "updated"}, "edit-one", map[string]string{"If-Match": "1"})
	if s != 200 {
		t.Fatal(s)
	}
	s, _, _ = h.send("PATCH", "/api/v1/projects/"+first, map[string]string{"name": "stale", "description": ""}, "edit-two", map[string]string{"If-Match": "1"})
	if s != 409 {
		t.Fatalf("stale revision %d", s)
	}
}
func TestAuthorizationCSRFAndRevocation(t *testing.T) {
	h := setup(t)
	pid := h.createProject()
	status, _, _ := h.send("POST", "/api/v1/projects", map[string]string{"name": "X", "slug": "xx"}, "csrf-test", map[string]string{"X-CSRF-Token": "bad"})
	if status != 403 {
		t.Fatal("CSRF not checked")
	}
	status, _, _ = h.send("POST", "/api/v1/projects", nil, "origin-test", map[string]string{"Origin": "https://evil.invalid"})
	if status != 403 {
		t.Fatal("Origin not checked")
	}
	u := domain.User{ID: uuid.NewString(), Username: "reader", DisplayName: "reader", PasswordHash: application.PasswordHash("ReaderPassword_123"), Role: "user", Status: "active", CreatedAt: time.Now().UTC()}
	if e := h.db.Create(&u).Error; e != nil {
		t.Fatal(e)
	}
	adminCookies, adminCSRF := h.cookies, h.csrf
	h.login("reader", "ReaderPassword_123")
	status, o, _ := h.send("GET", "/api/v1/projects", nil, "", nil)
	if status != 200 || len(data(o)["items"].([]any)) != 0 {
		t.Fatal("invisible projects leaked")
	}
	status, _, _ = h.send("GET", "/api/v1/projects/"+pid+"/repositories", nil, "", nil)
	if status != 404 {
		t.Fatal("cross-project resource leaked")
	}
	h.db.Create(&domain.ProjectMember{ProjectID: pid, UserID: u.ID, Role: "reporter"})
	status, _, _ = h.send("POST", "/api/v1/projects/"+pid+"/repositories", map[string]string{"name": "test-repo"}, "repo-test", nil)
	if status != 202 {
		t.Fatalf("joined member create repository expected 202, got %d", status)
	}
	status, o, _ = h.send("GET", "/api/v1/audits", nil, "", nil)
	if status != 200 {
		t.Fatal(status)
	}
	for _, ev := range data(o)["items"].([]any) {
		if ev.(map[string]any)["project_id"] != pid {
			t.Fatal("global audit leaked")
		}
	}
	readerCookies, readerCSRF := h.cookies, h.csrf
	h.cookies, h.csrf = adminCookies, adminCSRF
	status, _, _ = h.send("PATCH", "/api/v1/users/"+u.ID, map[string]string{"status": "disabled"}, "disable-user", nil)
	if status != 200 {
		t.Fatalf("disable user %d", status)
	}
	h.cookies, h.csrf = readerCookies, readerCSRF
	status, _, _ = h.send("GET", "/api/v1/auth/me", nil, "", nil)
	if status != 401 {
		t.Fatal("disabled session remains valid")
	}
	status, _, _ = h.send("POST", "/api/v1/auth/refresh", nil, "", nil)
	if status != 401 {
		t.Fatal("disabled refresh remains valid")
	}
}
func TestRefreshRotationAndFirstPassword(t *testing.T) {
	h := setup(t)
	oldCookies, oldCSRF := h.cookies, h.csrf
	status, _, headers := h.send("POST", "/api/v1/auth/refresh", nil, "", nil)
	if status != 200 {
		t.Fatal(status)
	}
	response := &http.Response{Header: headers}
	h.cookies = response.Cookies()
	for _, c := range h.cookies {
		if c.Name == "saillet_csrf" {
			h.csrf = c.Value
		}
	}
	status, _, _ = h.send("GET", "/api/v1/auth/me", nil, "", nil)
	if status != 200 {
		t.Fatal("rotated access invalid")
	}
	h.cookies, h.csrf = oldCookies, oldCSRF
	status, _, _ = h.send("POST", "/api/v1/auth/refresh", nil, "", nil)
	if status != 401 {
		t.Fatal("refresh replay accepted")
	}
	h.db.Model(&domain.User{}).Where("id = ?", h.user.ID).Update("must_change_password", true)
	h.login("admin", "InitialPassword_123")
	status, _, _ = h.send("GET", "/api/v1/projects", nil, "", nil)
	if status != 403 {
		t.Fatal("first password gate absent")
	}
	status, _, _ = h.send("POST", "/api/v1/auth/password", map[string]string{"current_password": "InitialPassword_123", "new_password": "ChangedPassword_123"}, "", nil)
	if status != 200 {
		t.Fatal(status)
	}
	status, _, _ = h.send("GET", "/api/v1/auth/me", nil, "", nil)
	if status != 401 {
		t.Fatal("password change didn't revoke sessions")
	}
	h.login("admin", "ChangedPassword_123")
	status, _, _ = h.send("GET", "/api/v1/projects", nil, "", nil)
	if status != 200 {
		t.Fatal(status)
	}
}
func TestNativeGitRecoveryAndPersistence(t *testing.T) {
	if _, e := exec.LookPath("git"); e != nil {
		t.Skip("native Git required")
	}
	h := setup(t)
	pid := h.createProject()
	status, o, _ := h.send("POST", "/api/v1/projects/"+pid+"/repositories", map[string]string{"name": "payment-api"}, "repo-key", nil)
	if status != 202 {
		t.Fatal(status, o)
	}
	payload := data(o)
	rid := payload["repository"].(map[string]any)["id"].(string)
	path, e := application.RepositoryPath(h.dir, rid)
	if e != nil {
		t.Fatal(e)
	}
	if out, e := exec.Command("git", "init", "--bare", "--initial-branch=main", path).CombinedOutput(); e != nil {
		t.Fatal(e, string(out))
	}
	application.ReconcileRepositories(context.Background(), h.db, h.dir)
	application.ReconcileRepositories(context.Background(), h.db, h.dir)
	var op domain.Operation
	h.db.First(&op, "id = ?", payload["operation_id"])
	if op.Status != "succeeded" || op.Revision != 2 {
		t.Fatalf("recovery failed %+v", op)
	}
	out, e := application.GitRead(context.Background(), h.dir, rid, "rev-parse", "--is-bare-repository")
	if e != nil || out != "true" {
		t.Fatal("not a real bare repository")
	}
	var n int64
	h.db.Model(&domain.AuditEvent{}).Where("action = ?", "repository.create.succeeded").Count(&n)
	if n != 1 {
		t.Fatal("duplicate recovery audit")
	}
	db, e := infrastructure.Open("sqlite", filepath.Join(h.dir, "test.db"))
	if e != nil {
		t.Fatal(e)
	}
	conn, _ := db.DB()
	defer conn.Close()
	var p domain.Project
	if e = db.First(&p, "id = ?", pid).Error; e != nil {
		t.Fatal("project not persisted")
	}
	var mode string
	db.Raw("PRAGMA journal_mode").Scan(&mode)
	if mode != "wal" {
		t.Fatal("WAL disabled")
	}
	if e = db.Create(&domain.Team{ID: uuid.NewString(), ProjectID: uuid.NewString(), Name: "invalid"}).Error; e == nil {
		t.Fatal("foreign keys disabled")
	}
	if _, e = application.RepositoryPath(h.dir, "../../etc"); e == nil {
		t.Fatal("path traversal allowed")
	}
	if e = migrations.Apply(db, "sqlite"); e != nil {
		t.Fatal("migration not idempotent")
	}
}
func TestUnknownAPIIsNotSPA(t *testing.T) {
	h := setup(t)
	status, o, _ := h.send("POST", "/api/v1/environments/x/releases", map[string]string{}, "future-route", nil)
	if status != 404 || o["error"] == nil {
		t.Fatal("unsupported capability claims success")
	}
}

func TestUserLifecycleMembershipsAndProjectMemberManagement(t *testing.T) {
	h := setup(t)
	pid1 := h.createProject()
	status, out, _ := h.send("POST", "/api/v1/projects", map[string]any{"name": "结算中心", "slug": "settlement", "description": "结算"}, "create-project-2", nil)
	if status != 201 {
		t.Fatalf("create project 2: %d %v", status, out)
	}
	pid2 := data(out)["id"].(string)

	// Invalid role / missing project on createUser returns 422.
	status, out, _ = h.send("POST", "/api/v1/users", map[string]any{
		"username": "badrole", "display_name": "Bad", "password": "ValidPassword_123", "role": "superadmin",
	}, uuid.NewString(), nil)
	if status != 422 {
		t.Fatalf("expected 422 for invalid role, got %d %v", status, out)
	}
	status, out, _ = h.send("POST", "/api/v1/users", map[string]any{
		"username": "badproj", "display_name": "Bad", "password": "ValidPassword_123",
		"project_roles": []map[string]any{{"project_id": uuid.NewString(), "role": "developer"}},
	}, uuid.NewString(), nil)
	if status != 422 {
		t.Fatalf("expected 422 for missing project, got %d %v", status, out)
	}

	// Create user with role and deduplicated project_roles in one transaction.
	status, out, _ = h.send("POST", "/api/v1/users", map[string]any{
		"username": "alice", "display_name": "Alice", "password": "AlicePassword_123",
		"role": "user",
		"project_roles": []map[string]any{
			{"project_id": pid1, "role": "reporter"},
			{"project_id": pid1, "role": "developer"},
			{"project_id": pid2, "role": "maintainer"},
		},
	}, "create-alice-with-roles", nil)
	if status != 201 {
		t.Fatalf("create user with roles: %d %v", status, out)
	}
	alicePayload := data(out)
	aliceID := alicePayload["id"].(string)
	if alicePayload["username"] != "alice" || alicePayload["role"] != "user" {
		t.Fatalf("unexpected user payload: %v", alicePayload)
	}
	if len(alicePayload["memberships"].([]any)) != 2 {
		t.Fatalf("expected 2 deduplicated memberships, got %v", alicePayload["memberships"])
	}

	// Create another system_admin using default empty role fallback vs explicit system_admin.
	status, out, _ = h.send("POST", "/api/v1/users", map[string]any{
		"username": "secadmin", "display_name": "Sec Admin", "password": "AdminPassword_123", "role": "system_admin",
	}, "create-secadmin", nil)
	if status != 201 || data(out)["role"] != "system_admin" {
		t.Fatalf("create system_admin: %d %v", status, out)
	}
	secAdminID := data(out)["id"].(string)

	// GET /users/:id/memberships ordered by project_id.
	status, out, _ = h.send("GET", "/api/v1/users/"+aliceID+"/memberships", nil, "", nil)
	if status != 200 {
		t.Fatalf("get memberships: %d %v", status, out)
	}
	items := data(out)["items"].([]any)
	if len(items) != 2 || items[0].(map[string]any)["project_id"].(string) > items[1].(map[string]any)["project_id"].(string) {
		t.Fatalf("unexpected memberships order: %v", items)
	}
	status, _, _ = h.send("GET", "/api/v1/users/"+uuid.NewString()+"/memberships", nil, "", nil)
	if status != 404 {
		t.Fatalf("expected 404 for unknown user memberships, got %d", status)
	}

	// PUT /users/:id/memberships validates and atomically replaces memberships.
	status, out, _ = h.send("PUT", "/api/v1/users/"+aliceID+"/memberships", map[string]any{
		"memberships": []map[string]any{{"project_id": pid1, "role": "maintainer"}, {"project_id": pid1, "role": "developer"}},
	}, "replace-alice-memberships", nil)
	if status != 200 || len(data(out)["items"].([]any)) != 1 || data(out)["items"].([]any)[0].(map[string]any)["role"] != "developer" {
		t.Fatalf("replace memberships: %d %v", status, out)
	}
	var auditCount int64
	h.db.Model(&domain.AuditEvent{}).Where("action = ? AND target_id = ?", "user.permissions.update", aliceID).Count(&auditCount)
	if auditCount != 1 {
		t.Fatalf("expected user.permissions.update audit, got %d", auditCount)
	}

	// Self-protection checks and admin edits on PATCH /users/:id.
	status, out, _ = h.send("PATCH", "/api/v1/users/"+h.user.ID, map[string]any{"status": "disabled"}, "self-disable", nil)
	if status != 422 || out["error"].(map[string]any)["code"] != "SELF_DISABLE_DENIED" {
		t.Fatalf("expected SELF_DISABLE_DENIED, got %d %v", status, out)
	}
	status, out, _ = h.send("PATCH", "/api/v1/users/"+h.user.ID, map[string]any{"role": "user"}, "self-demote", nil)
	if status != 422 || out["error"].(map[string]any)["code"] != "SELF_DEMOTE_DENIED" {
		t.Fatalf("expected SELF_DEMOTE_DENIED, got %d %v", status, out)
	}
	status, out, _ = h.send("PATCH", "/api/v1/users/"+h.user.ID, map[string]any{"display_name": "Primary Admin"}, "self-rename", nil)
	if status != 200 || data(out)["display_name"] != "Primary Admin" {
		t.Fatalf("expected self display_name update to succeed, got %d %v", status, out)
	}

	// Admin can edit another admin (display_name, role) and reset password (revoking sessions & forcing change).
	adminCookies, adminCSRF := h.cookies, h.csrf
	h.db.Model(&domain.User{}).Where("id = ?", aliceID).Update("must_change_password", false)
	h.login("alice", "AlicePassword_123")
	aliceCookies, aliceCSRF := h.cookies, h.csrf
	h.cookies, h.csrf = adminCookies, adminCSRF

	status, out, _ = h.send("PATCH", "/api/v1/users/"+secAdminID, map[string]any{"display_name": "Ops User", "role": "user"}, "demote-other-admin", nil)
	if status != 200 || data(out)["role"] != "user" || data(out)["display_name"] != "Ops User" {
		t.Fatalf("edit other admin: %d %v", status, out)
	}
	status, out, _ = h.send("PATCH", "/api/v1/users/"+aliceID, map[string]any{"display_name": "Alice Updated", "password": "AliceNewPass_456"}, "reset-alice-pass", nil)
	if status != 200 || data(out)["display_name"] != "Alice Updated" || data(out)["must_change_password"] != true {
		t.Fatalf("reset password: %d %v", status, out)
	}
	// Verify Alice's old session is revoked and new password works (requiring password change gate).
	h.cookies, h.csrf = aliceCookies, aliceCSRF
	status, _, _ = h.send("GET", "/api/v1/auth/me", nil, "", nil)
	if status != 401 {
		t.Fatalf("expected old session revoked after password reset, got %d", status)
	}
	// Non-system_admin cannot access /users/:id/memberships.
	h.db.Model(&domain.User{}).Where("id = ?", aliceID).Update("must_change_password", false)
	h.login("alice", "AliceNewPass_456")
	status, _, _ = h.send("GET", "/api/v1/users/"+aliceID+"/memberships", nil, "", nil)
	if status != 403 {
		t.Fatalf("expected 403 for non-admin userMemberships, got %d", status)
	}
	h.cookies, h.csrf = adminCookies, adminCSRF

	// Duplicate POST /projects/:id/members preserves 409 contract.
	status, _, _ = h.send("POST", "/api/v1/projects/"+pid1+"/members", map[string]any{"user_id": aliceID, "role": "developer"}, "dup-member", nil)
	if status != 409 {
		t.Fatalf("expected 409 for duplicate addMember, got %d", status)
	}

	// DELETE /projects/:id/members/:user_id protects last project_owner with 409 LAST_OWNER_REQUIRED.
	status, out, _ = h.send("DELETE", "/api/v1/projects/"+pid1+"/members/"+h.user.ID, nil, "del-last-owner", nil)
	if status != 409 || out["error"].(map[string]any)["code"] != "LAST_OWNER_REQUIRED" {
		t.Fatalf("expected 409 LAST_OWNER_REQUIRED, got %d %v", status, out)
	}

	// PATCH /projects/:id/members/:user_id updates existing and creates missing membership.
	status, out, _ = h.send("PATCH", "/api/v1/projects/"+pid1+"/members/"+aliceID, map[string]any{"role": "project_owner"}, "promote-alice-owner", nil)
	if status != 200 || data(out)["role"] != "project_owner" {
		t.Fatalf("patch existing member: %d %v", status, out)
	}
	status, out, _ = h.send("PATCH", "/api/v1/projects/"+pid2+"/members/"+aliceID, map[string]any{"role": "reporter"}, "upsert-alice-p2", nil)
	if status != 200 || data(out)["role"] != "reporter" {
		t.Fatalf("patch upsert member: %d %v", status, out)
	}

	// Now pid1 has two owners, so removing h.user.ID succeeds; removing missing membership returns 404.
	status, out, _ = h.send("DELETE", "/api/v1/projects/"+pid1+"/members/"+h.user.ID, nil, "del-first-owner", nil)
	if status != 200 || data(out)["removed"] != true {
		t.Fatalf("delete owner with co-owner present: %d %v", status, out)
	}
	status, _, _ = h.send("DELETE", "/api/v1/projects/"+pid1+"/members/"+h.user.ID, nil, "del-missing-member", nil)
	if status != 404 {
		t.Fatalf("expected 404 deleting absent member, got %d", status)
	}
}

func TestNonAdminProjectCreatorAndMemberFullAccess(t *testing.T) {
	h := setup(t)
	adminProjID := h.createProject()

	now := time.Now().UTC()
	creator := domain.User{ID: uuid.NewString(), Username: "creator-user", DisplayName: "Creator", PasswordHash: application.PasswordHash("CreatorPassword_123"), Role: "user", Status: "active", CreatedAt: now}
	teammate := domain.User{ID: uuid.NewString(), Username: "teammate-user", DisplayName: "Teammate", PasswordHash: application.PasswordHash("TeammatePassword_123"), Role: "user", Status: "active", CreatedAt: now}
	outsider := domain.User{ID: uuid.NewString(), Username: "outsider-user", DisplayName: "Outsider", PasswordHash: application.PasswordHash("OutsiderPassword_123"), Role: "user", Status: "active", CreatedAt: now}
	for _, u := range []domain.User{creator, teammate, outsider} {
		if err := h.db.Create(&u).Error; err != nil {
			t.Fatal(err)
		}
	}

	// Capabilities disable approvals platform-wide.
	status, capOut, _ := h.send("GET", "/api/v1/system/capabilities", nil, "", nil)
	if status != 200 || data(capOut)["pipeline_approvals"] != false {
		t.Fatalf("expected pipeline_approvals=false, got %d %v", status, capOut)
	}

	// 1. Non-admin active creator can create project and is auto-assigned as project_owner.
	h.login(creator.Username, "CreatorPassword_123")
	status, projOut, _ := h.send("POST", "/api/v1/projects", map[string]string{"name": "Creator Workspace", "slug": "creator-ws"}, "creator-proj-1", nil)
	if status != 201 {
		t.Fatalf("creator POST /projects expected 201, got %d %v", status, projOut)
	}
	creatorProjID := data(projOut)["id"].(string)

	// Creator only sees their own project, not admin's unrelated project.
	status, listOut, _ := h.send("GET", "/api/v1/projects", nil, "", nil)
	if status != 200 {
		t.Fatalf("creator GET /projects: %d %v", status, listOut)
	}
	items := data(listOut)["items"].([]any)
	if len(items) != 1 || items[0].(map[string]any)["id"] != creatorProjID {
		t.Fatalf("creator project visibility mismatch: %v", items)
	}

	// Creator can list active users and assign a member without specifying a granular role.
	status, usersOut, _ := h.send("GET", "/api/v1/users", nil, "", nil)
	if status != 200 || len(data(usersOut)["items"].([]any)) < 3 {
		t.Fatalf("creator GET /users failed: %d %v", status, usersOut)
	}
	status, addOut, _ := h.send("POST", "/api/v1/projects/"+creatorProjID+"/members", map[string]string{"user_id": teammate.ID}, "creator-add-teammate", nil)
	if status != 201 || data(addOut)["role"] != "project_owner" {
		t.Fatalf("creator addMember expected 201 project_owner, got %d %v", status, addOut)
	}

	// 2. Joined teammate has full permissions in creatorProjID and environments force require_approval=false.
	h.login(teammate.Username, "TeammatePassword_123")
	status, listOut, _ = h.send("GET", "/api/v1/projects", nil, "", nil)
	if status != 200 || len(data(listOut)["items"].([]any)) != 1 || data(listOut)["items"].([]any)[0].(map[string]any)["id"] != creatorProjID {
		t.Fatalf("teammate projects mismatch: %d %v", status, listOut)
	}
	status, repoOut, _ := h.send("POST", "/api/v1/projects/"+creatorProjID+"/repositories", map[string]string{"name": "member-repo"}, "tm-repo-1", nil)
	if status != 202 {
		t.Fatalf("teammate create repo failed: %d %v", status, repoOut)
	}
	status, appOut, _ := h.send("POST", "/api/v1/projects/"+creatorProjID+"/applications", map[string]any{"name": "Member App", "slug": "member-app"}, "tm-app-1", nil)
	if status != 201 {
		t.Fatalf("teammate create app failed: %d %v", status, appOut)
	}
	appID := data(appOut)["id"].(string)
	status, envOut, _ := h.send("POST", "/api/v1/applications/"+appID+"/environments", map[string]any{
		"name": "prod", "target_kind": "kubernetes", "cluster_id": "cls-1", "namespace": "prod", "require_approval": true,
	}, "tm-env-1", nil)
	if status != 201 || data(envOut)["require_approval"] != false {
		t.Fatalf("expected direct env with require_approval=false, got %d %v", status, envOut)
	}

	// 3. Outsider remains isolated from both projects.
	h.login(outsider.Username, "OutsiderPassword_123")
	status, listOut, _ = h.send("GET", "/api/v1/projects", nil, "", nil)
	if status != 200 || len(data(listOut)["items"].([]any)) != 0 {
		t.Fatalf("outsider saw projects: %d %v", status, listOut)
	}
	status, _, _ = h.send("GET", "/api/v1/projects/"+creatorProjID+"/repositories", nil, "", nil)
	if status != 404 {
		t.Fatalf("outsider accessed creator project repo: %d", status)
	}

	// 4. System admin sees all projects and can operate on creatorProjID.
	h.login("admin", "InitialPassword_123")
	status, listOut, _ = h.send("GET", "/api/v1/projects", nil, "", nil)
	if status != 200 {
		t.Fatalf("admin GET /projects: %d %v", status, listOut)
	}
	seen := map[string]bool{}
	for _, it := range data(listOut)["items"].([]any) {
		seen[it.(map[string]any)["id"].(string)] = true
	}
	if !seen[adminProjID] || !seen[creatorProjID] {
		t.Fatalf("admin missing projects: %v", seen)
	}
	status, _, _ = h.send("POST", "/api/v1/projects/"+creatorProjID+"/repositories", map[string]string{"name": "admin-repo"}, "adm-repo-1", nil)
	if status != 202 {
		t.Fatalf("admin create repo in user project failed: %d", status)
	}
}
