package transport

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"github.com/gin-gonic/gin"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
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

func transportRepository(t *testing.T, h *harness, projectID string) domain.GitRepository {
	t.Helper()
	repo := domain.GitRepository{ID: uuid.NewString(), ProjectID: projectID, Name: "test-repo", Provider: "internal", DefaultBranch: "main", Visibility: "private", Status: "ready", CreatedAt: time.Now().UTC()}
	if err := h.db.Create(&repo).Error; err != nil {
		t.Fatal(err)
	}
	path, _ := application.RepositoryPath(h.dir, repo.ID)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("git", "init", "--bare", "--initial-branch=main", path)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
	return repo
}

func transportPAT(t *testing.T, h *harness, projectID string, scopes ...string) (string, domain.PersonalAccessToken) {
	t.Helper()
	raw := "slt_" + application.Token()
	pat := domain.PersonalAccessToken{ID: uuid.NewString(), UserID: h.user.ID, ProjectID: projectID, Name: "Git test", TokenHash: application.Hash(raw), Scopes: scopes, ExpiresAt: time.Now().UTC().Add(time.Hour), CreatedAt: time.Now().UTC()}
	if err := h.db.Create(&pat).Error; err != nil {
		t.Fatal(err)
	}
	return raw, pat
}

func TestGitHTTPAuthenticationAndScope(t *testing.T) {
	h := setup(t)
	pid := h.createProject()
	repo := transportRepository(t, h, pid)
	read, readPAT := transportPAT(t, h, pid, "git:read")
	write, _ := transportPAT(t, h, pid, "git:read", "git:write")
	otherProject := domain.Project{ID: uuid.NewString(), Name: "Other", Slug: "other-project", Revision: 1, CreatedAt: time.Now().UTC()}
	if err := h.db.Create(&otherProject).Error; err != nil {
		t.Fatal(err)
	}
	wrongProject, _ := transportPAT(t, h, otherProject.ID, "git:read")
	expired, expiredPAT := transportPAT(t, h, pid, "git:read")
	if err := h.db.Model(&domain.PersonalAccessToken{}).Where("id = ?", expiredPAT.ID).Update("expires_at", time.Now().UTC().Add(-time.Second)).Error; err != nil {
		t.Fatal(err)
	}
	base := "/git/order-center/" + repo.Name + ".git/"
	request := func(path, raw, username string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest("GET", path, nil)
		if raw != "" {
			r.SetBasicAuth(username, raw)
		}
		w := httptest.NewRecorder()
		h.handler.ServeHTTP(w, r)
		return w
	}
	w := request(base+"info/refs?service=git-upload-pack", "", "")
	if w.Code != 401 || w.Header().Get("WWW-Authenticate") == "" || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/plain") {
		t.Fatalf("missing protocol challenge: %d %v", w.Code, w.Header())
	}
	for _, tc := range []struct {
		path, token, username string
		status                int
	}{
		{base + "info/refs?service=git-upload-pack", "slt_invalid", "admin", 404},
		{base + "info/refs?service=git-upload-pack", wrongProject, "admin", 404},
		{base + "info/refs?service=git-upload-pack", expired, "admin", 404},
		{base + "info/refs?service=git-upload-pack", read, "wrong-username", 404},
		{base + "info/refs?service=git-receive-pack", read, "admin", 404},
		{base + "info/refs?service=git-upload-pack", read, "admin", 200},
		{base + "info/refs?service=git-receive-pack", write, "admin", 200},
		{base + "info/refs?service=git-upload-pack&service=git-receive-pack", write, "admin", 400},
		{base + "info/refs?service=git-upload-pack&extra=1", write, "admin", 400},
	} {
		w := request(tc.path, tc.token, tc.username)
		if w.Code != tc.status {
			t.Fatalf("status=%d want=%d path=%s body=%s", w.Code, tc.status, tc.path, w.Body.String())
		}
		if tc.status != 200 && !strings.HasPrefix(w.Header().Get("Content-Type"), "text/plain") {
			t.Fatal("Git failure leaked JSON API response")
		}
	}
	if err := h.db.Model(&domain.PersonalAccessToken{}).Where("id = ?", readPAT.ID).Update("revoked_at", time.Now().UTC()).Error; err != nil {
		t.Fatal(err)
	}
	if w := request(base+"info/refs?service=git-upload-pack", read, "admin"); w.Code != 404 {
		t.Fatal("revoked token could discover refs")
	}
	if err := h.db.Model(&domain.User{}).Where("id = ?", h.user.ID).Update("status", "disabled").Error; err != nil {
		t.Fatal(err)
	}
	if w := request(base+"info/refs?service=git-receive-pack", write, "admin"); w.Code != 404 {
		t.Fatal("disabled user could discover push refs")
	}
}

func TestInvalidGitGzipDoesNotCreateRunningOperation(t *testing.T) {
	h := setup(t)
	pid := h.createProject()
	repo := transportRepository(t, h, pid)
	raw, _ := transportPAT(t, h, pid, "git:read", "git:write")
	r := httptest.NewRequest("POST", "/git/order-center/"+repo.Name+".git/git-receive-pack", bytes.NewBufferString("not gzip"))
	r.SetBasicAuth("admin", raw)
	r.Header.Set("Content-Type", "application/x-git-receive-pack-request")
	r.Header.Set("Content-Encoding", "gzip")
	w := httptest.NewRecorder()
	h.handler.ServeHTTP(w, r)
	if w.Code != 400 {
		t.Fatal(w.Code, w.Body.String())
	}
	var count int64
	if err := h.db.Model(&domain.Operation{}).Where("kind = ?", "git.push").Count(&count).Error; err != nil || count != 0 {
		t.Fatal("bad gzip persisted a running push", count, err)
	}
}

func TestGitPushRecoveryWaitsForWriterAndNeverReplays(t *testing.T) {
	h := setup(t)
	pid := h.createProject()
	repo := transportRepository(t, h, pid)
	op := domain.Operation{ID: uuid.NewString(), ProjectID: pid, ActorID: h.user.ID, Kind: "git.push", TargetID: repo.ID, Status: "running", Stage: "git.receive-pack", Revision: 1, CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()}
	if err := h.db.Create(&op).Error; err != nil {
		t.Fatal(err)
	}
	lock, err := application.LockRepository(context.Background(), h.dir, repo.ID)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if err := application.ReconcileGitPushes(ctx, h.db, h.dir); err == nil {
		t.Fatal("recovery ignored existing native writer lock")
	}
	lock.Close()
	if err := application.ReconcileGitPushes(context.Background(), h.db, h.dir); err != nil {
		t.Fatal(err)
	}
	if err := h.db.First(&op, "id = ?", op.ID).Error; err != nil || op.Status != "unknown" || op.Revision != 2 {
		t.Fatal(op, err)
	}
	if err := application.ReconcileGitPushes(context.Background(), h.db, h.dir); err != nil {
		t.Fatal(err)
	}
	var events int64
	if err := h.db.Model(&domain.AuditEvent{}).Where("action = ?", "git.push.recovered_unknown").Count(&events).Error; err != nil || events != 1 {
		t.Fatal("recovery was not idempotent", events, err)
	}
}

func TestGitRequestDeadlineInterruptsSlowNativeHTTPBody(t *testing.T) {
	router := gin.New()
	finished := make(chan error, 1)
	router.POST("/slow-git", func(c *gin.Context) {
		defer boundGitRequest(c, 100*time.Millisecond)()
		_, err := io.Copy(io.Discard, c.Request.Body)
		finished <- err
		c.Header("Connection", "close")
		c.String(408, "timed out")
	})
	server := httptest.NewServer(router)
	defer server.Close()
	connection, err := net.Dial("tcp", strings.TrimPrefix(server.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	_ = connection.SetDeadline(time.Now().Add(3 * time.Second))
	// Announce a larger body and send only one byte. Context cancellation must
	// unblock the server's actual socket Read without waiting for its global timeout.
	_, err = fmt.Fprintf(connection, "POST /slow-git HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1000\r\nConnection: close\r\n\r\nx")
	if err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-finished:
		if err == nil {
			t.Fatal("slow body read completed without deadline error")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("handler remained blocked reading slow request body")
	}
	response, err := http.ReadResponse(bufio.NewReader(connection), &http.Request{Method: "POST"})
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != 408 {
		t.Fatal(response.StatusCode)
	}
}
