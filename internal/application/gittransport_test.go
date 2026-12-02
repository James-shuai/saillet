package application

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/google/uuid"
	"saillet/internal/domain"
)

func TestGitPreReceiveHelper(t *testing.T) {
	if os.Getenv("SAILLET_GIT_HOOK_CONTEXT") == "" {
		t.Skip("only invoked as native Git pre-receive hook")
	}
	// Verify descriptor 3 survives the actual http-backend -> receive-pack ->
	// hook native process chain, not only a synthetic Go subprocess.
	var descriptor syscall.Stat_t
	if err := syscall.Fstat(3, &descriptor); err != nil {
		fmt.Fprintln(os.Stderr, "native Git chain dropped inherited writer lock", err)
		os.Exit(1)
	}
	if err := CheckGitPushHook(os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(0)
}

func transportGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = isolatedGitEnvironment()
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func TestNativeGitHTTPPushCloneAndProtection(t *testing.T) {
	dir := t.TempDir()
	id := uuid.NewString()
	bare, _ := RepositoryPath(dir, id)
	if err := os.MkdirAll(filepath.Dir(bare), 0700); err != nil {
		t.Fatal(err)
	}
	transportGit(t, dir, "init", "--bare", "--initial-branch=main", bare)
	executable, _ := os.Executable()
	var mu sync.Mutex
	role := "maintainer"
	revokeAtHook := false
	authCalls := 0
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		service := r.URL.Query().Get("service")
		if service == "" {
			service = filepath.Base(r.URL.Path)
		}
		mu.Lock()
		currentRole := role
		mu.Unlock()
		response, err := GitHTTP(r.Context(), GitHTTPInput{
			DataDir: dir, RepositoryID: id, ActorID: "test-actor", Role: currentRole,
			DefaultBranch: "main", Method: r.Method, Service: service, Query: r.URL.RawQuery,
			ContentType: r.Header.Get("Content-Type"), Protocol: r.Header.Get("Git-Protocol"), Body: r.Body,
			HookCommand: []string{executable, "-test.run=^TestGitPreReceiveHelper$"},
			Authorize: func(context.Context) (string, error) {
				mu.Lock()
				defer mu.Unlock()
				authCalls++
				if revokeAtHook && authCalls >= 2 {
					return "", fmt.Errorf("token revoked while upload was in progress")
				}
				return role, nil
			},
		})
		if err != nil {
			http.Error(w, "Git transport failed: "+err.Error(), 503)
			return
		}
		defer response.Body.Close()
		for k, values := range response.Headers {
			for _, value := range values {
				w.Header().Add(k, value)
			}
		}
		w.WriteHeader(response.Status)
		_, _ = io.Copy(w, response.Body)
	})
	server := httptest.NewServer(handler)
	defer server.Close()
	work := filepath.Join(dir, "work")
	transportGit(t, dir, "init", "--initial-branch=main", work)
	transportGit(t, work, "config", "user.name", "Test Developer")
	transportGit(t, work, "config", "user.email", "dev@example.test")
	if err := os.WriteFile(filepath.Join(work, "README.md"), []byte("# Saillet\n"), 0600); err != nil {
		t.Fatal(err)
	}
	transportGit(t, work, "add", "README.md")
	transportGit(t, work, "commit", "-m", "initial")
	initial := transportGit(t, work, "rev-parse", "HEAD")
	transportGit(t, work, "remote", "add", "origin", server.URL+"/git/project/repository.git")
	transportGit(t, work, "push", "origin", "main")
	if got := transportGit(t, dir, "--git-dir="+bare, "rev-parse", "main"); got != initial {
		t.Fatalf("initial push not persisted: %s", got)
	}
	clone := filepath.Join(dir, "clone")
	transportGit(t, dir, "-c", "protocol.version=2", "clone", server.URL+"/git/project/repository.git", clone)
	if got := transportGit(t, clone, "rev-parse", "HEAD"); got != initial {
		t.Fatalf("clone has wrong commit: %s", got)
	}
	mu.Lock()
	role = "developer"
	mu.Unlock()
	transportGit(t, work, "checkout", "-b", "feature/update")
	if err := os.WriteFile(filepath.Join(work, "README.md"), []byte("# Saillet\nFeature\n"), 0600); err != nil {
		t.Fatal(err)
	}
	transportGit(t, work, "commit", "-am", "feature")
	feature := transportGit(t, work, "rev-parse", "HEAD")
	transportGit(t, work, "push", "origin", "feature/update")
	transportGit(t, work, "push", "origin", "HEAD:main")
	if got := transportGit(t, dir, "--git-dir="+bare, "rev-parse", "main"); got != feature {
		t.Fatal("developer fast-forward did not update main")
	}
	assertPushRejected(t, work, "--force", "origin", initial+":refs/heads/main")
	assertPushRejected(t, work, "origin", ":refs/heads/main")
	mu.Lock()
	role = "maintainer"
	mu.Unlock()
	transportGit(t, work, "push", "origin", "HEAD:main")
	if got := transportGit(t, dir, "--git-dir="+bare, "rev-parse", "main"); got != feature {
		t.Fatal("maintainer fast-forward did not match main")
	}
	assertPushRejected(t, work, "--force", "origin", initial+":refs/heads/main")
	assertPushRejected(t, work, "origin", ":refs/heads/main")
	// Revocation after HTTP request admission but before pre-receive must fail.
	mu.Lock()
	authCalls = 0
	revokeAtHook = true
	mu.Unlock()
	assertPushRejected(t, work, "origin", "HEAD:refs/heads/revoked-during-push")
	cmd := exec.Command("git", "--git-dir="+bare, "rev-parse", "--verify", "refs/heads/revoked-during-push")
	if cmd.Run() == nil {
		t.Fatal("revoked token updated a ref")
	}
}

func assertPushRejected(t *testing.T, work string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"push"}, args...)...)
	cmd.Dir = work
	cmd.Env = isolatedGitEnvironment()
	if out, err := cmd.CombinedOutput(); err == nil {
		t.Fatalf("push unexpectedly accepted: %v\n%s", args, out)
	}
}

func TestAuthorizeRefChangeRejectsInvalidInput(t *testing.T) {
	for _, change := range []domain.RefChange{
		{OldOID: strings.Repeat("0", 40), NewOID: "--help", Ref: "refs/heads/feature"},
		{OldOID: strings.Repeat("0", 40), NewOID: strings.Repeat("a", 40), Ref: "refs/replace/anything"},
		{OldOID: strings.Repeat("0", 40), NewOID: strings.Repeat("a", 40), Ref: "refs/heads/../../config"},
	} {
		if err := AuthorizeRefChange(context.Background(), t.TempDir(), "main", "developer", change); err == nil {
			t.Fatalf("invalid change accepted: %+v", change)
		}
	}
}

func TestRepositoryLockChild(t *testing.T) {
	marker := os.Getenv("SAILLET_LOCK_CHILD_MARKER")
	if marker == "" {
		t.Skip("only invoked to hold an inherited repository lock")
	}
	if err := os.WriteFile(marker, []byte("ready"), 0600); err != nil {
		os.Exit(2)
	}
	_, _ = io.Copy(io.Discard, os.Stdin)
	os.Exit(0)
}

func TestRepositoryLockSurvivesParentDescriptorClose(t *testing.T) {
	dir, id := t.TempDir(), uuid.NewString()
	lock, err := LockRepository(context.Background(), dir, id)
	if err != nil {
		t.Fatal(err)
	}
	executable, _ := os.Executable()
	marker := filepath.Join(dir, "child-ready")
	cmd := exec.Command(executable, "-test.run=^TestRepositoryLockChild$")
	cmd.Env = append(os.Environ(), "SAILLET_LOCK_CHILD_MARKER="+marker)
	cmd.ExtraFiles = []*os.File{lock}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stdin.Close(); _ = cmd.Process.Kill() })
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Stat(marker); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("child did not inherit lock descriptor")
		}
		time.Sleep(10 * time.Millisecond)
	}
	lock.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if second, err := LockRepository(ctx, dir, id); err == nil {
		second.Close()
		t.Fatal("parent descriptor close released lock while native child remained alive")
	}
	stdin.Close()
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), time.Second)
	defer cancel2()
	second, err := LockRepository(ctx2, dir, id)
	if err != nil {
		t.Fatalf("lock did not release after native child exited: %v", err)
	}
	second.Close()
}
