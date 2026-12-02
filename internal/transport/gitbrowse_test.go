package transport

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"saillet/internal/application"
	"saillet/internal/domain"
)

func gitBrowseHTTPFixture(t *testing.T, h *harness, project string) string {
	t.Helper()
	status, out, _ := h.send("POST", "/api/v1/projects/"+project+"/repositories", map[string]string{"name": "browse-repo"}, "browse-repository-create", nil)
	if status != 202 {
		t.Fatalf("create: %d %v", status, out)
	}
	id := data(out)["repository"].(map[string]any)["id"].(string)
	application.ReconcileRepositories(context.Background(), h.db, h.dir)
	bare, _ := application.RepositoryPath(h.dir, id)
	work := filepath.Join(t.TempDir(), "work")
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git: %v %s", err, b)
		}
	}
	run("init", "--initial-branch=main", work)
	run("-C", work, "config", "user.name", "Test author")
	run("-C", work, "config", "user.email", "author@example.test")
	if err := os.WriteFile(filepath.Join(work, "README.md"), []byte("轻帆\n"), 0600); err != nil {
		t.Fatal(err)
	}
	run("-C", work, "add", "README.md")
	run("-C", work, "commit", "-m", "初始化轻帆")
	run("-C", work, "remote", "add", "origin", bare)
	run("-C", work, "push", "origin", "main")
	return id
}
func TestGitBrowseHTTPAuthorizationAndBoundaries(t *testing.T) {
	h := setup(t)
	project := h.createProject()
	id := gitBrowseHTTPFixture(t, h, project)
	paths := []string{"/tree", "/blob?path=README.md", "/commits", "/diff?base=main&head=main"}
	for _, path := range paths {
		status, out, headers := h.send("GET", "/api/v1/repositories/"+id+path, nil, "", nil)
		if status != 200 {
			t.Fatalf("%s: %d %v", path, status, out)
		}
		if headers.Get("Cache-Control") != "no-store" {
			t.Fatal("private source cacheable")
		}
	}
	status, out, _ := h.send("GET", "/api/v1/repositories/"+id+"/blob?path=README.md", nil, "", nil)
	if status != 200 || data(out)["content"] != "轻帆\n" {
		t.Fatalf("UTF-8 blob: %d %v", status, out)
	}
	for _, suffix := range []string{"/tree?path=" + url.QueryEscape("../data"), "/tree?ref=" + url.QueryEscape("--output=/tmp/a"), "/commits?cursor=invalid", "/commits?limit=101", "/diff?base=main~1&head=main"} {
		status, out, _ := h.send("GET", "/api/v1/repositories/"+id+suffix, nil, "", nil)
		if status != 422 {
			t.Fatalf("malformed %s: %d %v", suffix, status, out)
		}
	}
	outsider := domain.User{ID: uuid.NewString(), Username: "outside", DisplayName: "outside", PasswordHash: application.PasswordHash("OutsidePassword_123"), Role: "user", Status: "active", CreatedAt: time.Now().UTC()}
	if err := h.db.Create(&outsider).Error; err != nil {
		t.Fatal(err)
	}
	h.login(outsider.Username, "OutsidePassword_123")
	for _, path := range paths {
		status, out, _ := h.send("GET", "/api/v1/repositories/"+id+path, nil, "", nil)
		if status != 404 {
			t.Fatalf("private metadata leaked: %s: %d %v", path, status, out)
		}
	}
	member := domain.ProjectMember{ProjectID: project, UserID: outsider.ID, Role: "reporter"}
	if err := h.db.Create(&member).Error; err != nil {
		t.Fatal(err)
	}
	status, out, _ = h.send("GET", "/api/v1/repositories/"+id+"/tree", nil, "", nil)
	if status != 200 {
		t.Fatalf("reporter read denied: %d %v", status, out)
	}
	if err := h.db.Delete(&member).Error; err != nil {
		t.Fatal(err)
	}
	status, _, _ = h.send("GET", "/api/v1/repositories/"+id+"/tree", nil, "", nil)
	if status != 404 {
		t.Fatalf("membership revocation not checked: %d", status)
	}
	h.cookies = nil
	status, _, _ = h.send("GET", "/api/v1/repositories/"+id+"/tree", nil, "", nil)
	if status != 401 {
		t.Fatalf("anonymous private read: %d", status)
	}
}

func TestGitBrowsePartialBlobAndRawDownloadHTTP(t *testing.T) {
	h := setup(t)
	project := h.createProject()
	id := gitBrowseHTTPFixture(t, h, project)

	bare, _ := application.RepositoryPath(h.dir, id)
	work := filepath.Join(t.TempDir(), "work-large")
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git: %v %s", err, b)
		}
	}
	run("clone", bare, work)
	run("-C", work, "config", "user.name", "Test author")
	run("-C", work, "config", "user.email", "author@example.test")

	largeContent := strings.Repeat("line-data-", (application.GitBlobPreviewLimit/10)+50)
	if err := os.MkdirAll(filepath.Join(work, "dir"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(work, "dir", "large.txt"), []byte(largeContent), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../README.md", filepath.Join(work, "dir", "link.txt")); err != nil {
		t.Fatal(err)
	}
	run("-C", work, "add", "--all")
	run("-C", work, "commit", "-m", "add large and symlink")
	run("-C", work, "push", "origin", "main")

	// Default blob omits content; partial=1 returns prefix with truncated=true.
	status, out, _ := h.send("GET", "/api/v1/repositories/"+id+"/blob?path=dir/large.txt", nil, "", nil)
	if status != 200 || data(out)["truncated"] != true || data(out)["content"] != nil {
		t.Fatalf("default large blob: %d %v", status, out)
	}
	status, out, _ = h.send("GET", "/api/v1/repositories/"+id+"/blob?path=dir/large.txt&partial=1", nil, "", nil)
	if status != 200 || data(out)["truncated"] != true || data(out)["encoding"] != "utf-8" || data(out)["content"] != largeContent[:application.GitBlobPreviewLimit] {
		t.Fatalf("partial large blob: %d truncated=%v encoding=%v", status, data(out)["truncated"], data(out)["encoding"])
	}

	// Raw download returns full content with safe download headers.
	rawGet := func(path string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", path, nil)
		for _, c := range h.cookies {
			r.AddCookie(c)
		}
		w := httptest.NewRecorder()
		h.handler.ServeHTTP(w, r)
		return w
	}
	w := rawGet("/api/v1/repositories/" + id + "/raw?path=dir/large.txt")
	if w.Code != http.StatusOK {
		t.Fatalf("raw download status=%d body=%s", w.Code, w.Body.String())
	}
	if w.Header().Get("Content-Type") != "application/octet-stream" ||
		w.Header().Get("X-Content-Type-Options") != "nosniff" ||
		w.Header().Get("Cache-Control") != "no-store" ||
		w.Header().Get("Content-Disposition") != `attachment; filename="large.txt"` {
		t.Fatalf("unexpected raw headers: %v", w.Header())
	}
	if !bytes.Equal(w.Body.Bytes(), []byte(largeContent)) {
		t.Fatalf("raw bytes mismatch len=%d want=%d", w.Body.Len(), len(largeContent))
	}

	// Reject directory and symlink.
	if res := rawGet("/api/v1/repositories/" + id + "/raw?path=dir"); res.Code != 422 {
		t.Fatalf("expected 422 for directory raw, got %d", res.Code)
	}
	if res := rawGet("/api/v1/repositories/" + id + "/raw?path=dir/link.txt"); res.Code != 422 {
		t.Fatalf("expected 422 for symlink raw, got %d", res.Code)
	}

	// Unauthorized outsider receives 404.
	outsider := domain.User{ID: uuid.NewString(), Username: "raw-out", DisplayName: "raw-out", PasswordHash: application.PasswordHash("OutsidePassword_123"), Role: "user", Status: "active", CreatedAt: time.Now().UTC()}
	if err := h.db.Create(&outsider).Error; err != nil {
		t.Fatal(err)
	}
	h.login(outsider.Username, "OutsidePassword_123")
	if res := rawGet("/api/v1/repositories/" + id + "/raw?path=dir/large.txt"); res.Code != 404 {
		t.Fatalf("expected 404 for outsider raw, got %d", res.Code)
	}
}
