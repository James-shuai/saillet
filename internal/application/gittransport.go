package application

import (
	"bufio"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/textproto"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
	"saillet/internal/domain"
)

const MaxGitPushBytes int64 = 256 << 20
const maxGitResponseBytes int64 = 512 << 20

// GitHTTPInput contains only values resolved by the server. Nothing here may be
// populated from client-provided environment variables, hook content or paths.
type GitHTTPInput struct {
	DataDir, RepositoryID, ActorID, Role, DefaultBranch string
	Method, Service, Query, ContentType, Protocol       string
	Body                                                io.Reader
	// HookCommand is a trusted process configuration; nil uses this server binary.
	HookCommand []string
	// Authorize is called by pre-receive over a private socket immediately before ref changes.
	Authorize func(context.Context) (string, error)
}

type GitHTTPResponse struct {
	Status     int
	Headers    http.Header
	Body       io.ReadCloser
	PushResult string
}

type temporaryResponse struct {
	*os.File
	path string
}

func (r *temporaryResponse) Close() error {
	e := r.File.Close()
	_ = os.Remove(r.path)
	return e
}

type gitHookContext struct {
	RepositoryPath string    `json:"repository_path"`
	DefaultBranch  string    `json:"default_branch"`
	Role           string    `json:"role"`
	ResultPath     string    `json:"result_path"`
	ExpiresAt      time.Time `json:"expires_at"`
	AuthSocket     string    `json:"auth_socket"`
	AuthCapability string    `json:"auth_capability"`
}

// LockRepository keeps an OS lock throughout a ref-changing subprocess's life.
// Its descriptor is inherited by Git, so a dead Server cannot grant a second
// writer while an older native process still holds this repository lock.
func LockRepository(ctx context.Context, dataDir, repositoryID string) (*os.File, error) {
	if _, e := RepositoryPath(dataDir, repositoryID); e != nil {
		return nil, e
	}
	dir := filepath.Join(dataDir, "git", "locks")
	if e := os.MkdirAll(dir, 0700); e != nil {
		return nil, e
	}
	f, e := os.OpenFile(filepath.Join(dir, repositoryID+".lock"), os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return nil, e
	}
	for {
		e = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if e == nil {
			return f, nil
		}
		if !errors.Is(e, syscall.EWOULDBLOCK) && !errors.Is(e, syscall.EAGAIN) {
			f.Close()
			return nil, e
		}
		select {
		case <-ctx.Done():
			f.Close()
			return nil, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// GitHTTP executes native Git with a bounded body/output and isolated config.
// The complete response is spooled to private disk before returning, so a client
// disconnect cannot release a write lock ahead of the Git process.
func GitHTTP(ctx context.Context, in GitHTTPInput) (_ *GitHTTPResponse, err error) {
	if in.Service != "git-upload-pack" && in.Service != "git-receive-pack" {
		return nil, fmt.Errorf("unsupported Git service")
	}
	if in.Method != "GET" && in.Method != "POST" {
		return nil, fmt.Errorf("unsupported Git method")
	}
	path, err := RepositoryPath(in.DataDir, in.RepositoryID)
	if err != nil {
		return nil, err
	}
	path, err = filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	work, err := os.MkdirTemp("/tmp", "saillet-git-http-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(work)
	var lock *os.File
	if in.Service == "git-receive-pack" {
		lock, err = LockRepository(ctx, in.DataDir, in.RepositoryID)
		if err != nil {
			return nil, err
		}
		defer lock.Close()
	}
	body, err := os.OpenFile(filepath.Join(work, "request"), os.O_CREATE|os.O_RDWR|os.O_EXCL, 0600)
	if err != nil {
		return nil, err
	}
	defer body.Close()
	var bodySize int64
	if in.Body != nil {
		bodySize, err = io.Copy(body, io.LimitReader(in.Body, MaxGitPushBytes+1))
		if err != nil || bodySize > MaxGitPushBytes {
			return nil, fmt.Errorf("Git request body exceeds limit or could not be read")
		}
	}
	if _, err = body.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	if in.Service == "git-receive-pack" && in.Authorize != nil {
		in.Role, err = in.Authorize(ctx)
		if err != nil {
			return nil, fmt.Errorf("Git credential no longer authorized")
		}
	}
	hooks := filepath.Join(work, "hooks")
	if err = os.Mkdir(hooks, 0700); err != nil {
		return nil, err
	}
	command := in.HookCommand
	if len(command) == 0 {
		binary, e := os.Executable()
		if e != nil {
			return nil, e
		}
		command = []string{binary, "git-check-hook"}
	}
	if !filepath.IsAbs(command[0]) {
		return nil, fmt.Errorf("Git hook executable must be absolute")
	}
	parts := make([]string, 0, len(command))
	for _, arg := range command {
		if strings.ContainsAny(arg, "\x00\r\n") {
			return nil, fmt.Errorf("invalid hook command")
		}
		parts = append(parts, "'"+strings.ReplaceAll(arg, "'", "'\\''")+"'")
	}
	if err = os.WriteFile(filepath.Join(hooks, "pre-receive"), []byte("#!/bin/sh\nexec "+strings.Join(parts, " ")+"\n"), 0700); err != nil {
		return nil, err
	}
	contextPath := filepath.Join(work, "context.json")
	resultPath := filepath.Join(work, "authorized-refs.json")
	trustedContext := gitHookContext{RepositoryPath: path, DefaultBranch: in.DefaultBranch, Role: in.Role, ResultPath: resultPath, ExpiresAt: time.Now().UTC().Add(5 * time.Minute)}
	if in.Method == "POST" && in.Service == "git-receive-pack" {
		if in.Authorize == nil {
			return nil, fmt.Errorf("receive-pack requires fresh authorization")
		}
		trustedContext.AuthSocket = filepath.Join(work, "auth.sock")
		trustedContext.AuthCapability = Token()
		listener, e := net.Listen("unix", trustedContext.AuthSocket)
		if e != nil {
			return nil, e
		}
		defer listener.Close()
		go serveGitHookAuthorization(ctx, listener, trustedContext.AuthCapability, in.Authorize)
	}
	encoded, err := json.Marshal(trustedContext)
	if err != nil {
		return nil, err
	}
	if err = os.WriteFile(contextPath, encoded, 0600); err != nil {
		return nil, err
	}
	out, err := os.CreateTemp("", "saillet-git-response-")
	if err != nil {
		return nil, err
	}
	keep := false
	defer func() {
		if !keep {
			out.Close()
			os.Remove(out.Name())
		}
	}()
	pathInfo := "/" + filepath.Base(path) + "/" + in.Service
	if in.Method == "GET" {
		pathInfo = "/" + filepath.Base(path) + "/info/refs"
	}
	cmd := exec.CommandContext(ctx, "git", "-c", "core.hooksPath="+hooks, "-c", "http.receivepack=true", "-c", "receive.fsckObjects=true", "-c", "transfer.fsckObjects=true", "http-backend")
	cmd.Env = isolatedGitEnvironment()
	cmd.Env = append(cmd.Env, "GIT_PROJECT_ROOT="+filepath.Dir(path), "GIT_HTTP_EXPORT_ALL=1", "PATH_INFO="+pathInfo, "REQUEST_METHOD="+in.Method, "QUERY_STRING="+in.Query, "CONTENT_TYPE="+in.ContentType, "CONTENT_LENGTH="+strconv.FormatInt(bodySize, 10), "REMOTE_USER="+in.ActorID, "REMOTE_ADDR=127.0.0.1", "SAILLET_GIT_HOOK_CONTEXT="+contextPath)
	if in.Protocol == "version=2" {
		cmd.Env = append(cmd.Env, "HTTP_GIT_PROTOCOL=version=2")
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if lock != nil {
		cmd.ExtraFiles = []*os.File{lock}
	}
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		return nil
	}
	cmd.WaitDelay = 3 * time.Second
	cmd.Stdin = body
	cmd.Stdout = &boundedGitWriter{w: out, remaining: maxGitResponseBytes}
	var stderr limitedBuffer
	cmd.Stderr = &stderr
	if err = cmd.Run(); err != nil {
		return nil, fmt.Errorf("Git transport process failed")
	}
	if _, err = out.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	reader := bufio.NewReader(io.LimitReader(out, 16384))
	headers, err := textproto.NewReader(reader).ReadMIMEHeader()
	if err != nil {
		return nil, fmt.Errorf("invalid Git backend response")
	}
	// Reposition after CGI headers; any buffered body bytes must remain readable.
	position, _ := out.Seek(0, io.SeekCurrent)
	position -= int64(reader.Buffered())
	if _, err = out.Seek(position, io.SeekStart); err != nil {
		return nil, err
	}
	status := 200
	if value := headers.Get("Status"); value != "" {
		fields := strings.Fields(value)
		status, err = strconv.Atoi(fields[0])
		if err != nil || status < 100 || status > 599 {
			return nil, fmt.Errorf("invalid Git status")
		}
	}
	headers.Del("Status")
	pushResult := ""
	if in.Method == "POST" && in.Service == "git-receive-pack" {
		pushResult = "rejected"
		if b, e := os.ReadFile(resultPath); e == nil {
			var changes []domain.RefChange
			if json.Unmarshal(b, &changes) == nil && len(changes) > 0 {
				pushResult = "succeeded"
				for _, change := range changes {
					actual, _ := gitTransportRead(ctx, path, "rev-parse", "--verify", change.Ref)
					if (isZeroOID(change.NewOID) && actual != "") || (!isZeroOID(change.NewOID) && actual != change.NewOID) {
						pushResult = "failed"
						break
					}
				}
			}
		}
	}
	keep = true
	return &GitHTTPResponse{Status: status, Headers: http.Header(headers), Body: &temporaryResponse{File: out, path: out.Name()}, PushResult: pushResult}, nil
}

type boundedGitWriter struct {
	w         io.Writer
	remaining int64
}

func (w *boundedGitWriter) Write(p []byte) (int, error) {
	if int64(len(p)) > w.remaining {
		return 0, fmt.Errorf("Git response exceeds limit")
	}
	n, err := w.w.Write(p)
	w.remaining -= int64(n)
	return n, err
}

func isolatedGitEnvironment() []string {
	return []string{"PATH=" + os.Getenv("PATH"), "HOME=/dev/null", "LANG=C.UTF-8", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_TERMINAL_PROMPT=0", "GIT_OPTIONAL_LOCKS=0"}
}

func gitTransportRead(ctx context.Context, path string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", append([]string{"--git-dir=" + path}, args...)...)
	cmd.Env = isolatedGitEnvironment()
	// Quarantined objects are visible only through this server-created hook env.
	for _, key := range []string{"GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_QUARANTINE_PATH"} {
		if value := os.Getenv(key); value != "" {
			cmd.Env = append(cmd.Env, key+"="+value)
		}
	}
	var out limitedBuffer
	cmd.Stdout = &out
	cmd.Stderr = io.Discard
	if err := cmd.Run(); err != nil {
		return "", err
	}
	return strings.TrimSpace(out.String()), nil
}

var gitOIDPattern = regexp.MustCompile(`^(?:[a-f0-9]{40}|[a-f0-9]{64})$`)

func isZeroOID(oid string) bool { return oid == strings.Repeat("0", len(oid)) }

// AuthorizeRefChange is shared by the native hook and future API/MR writers.
// Callers must hold LockRepository and use native old-OID compare-and-swap.
func AuthorizeRefChange(ctx context.Context, repositoryPath, defaultBranch, role string, change domain.RefChange) error {
	if role != "system_admin" && role != "project_owner" && role != "maintainer" && role != "developer" && role != "reporter" {
		return fmt.Errorf("repository write permission required")
	}
	if !gitOIDPattern.MatchString(change.OldOID) || !gitOIDPattern.MatchString(change.NewOID) || len(change.OldOID) != len(change.NewOID) || isZeroOID(change.OldOID) && isZeroOID(change.NewOID) {
		return fmt.Errorf("invalid object IDs")
	}
	if len(change.Ref) > 1024 || (!strings.HasPrefix(change.Ref, "refs/heads/") && !strings.HasPrefix(change.Ref, "refs/tags/")) {
		return fmt.Errorf("only branch and tag refs may be written")
	}
	if _, err := gitTransportRead(ctx, repositoryPath, "check-ref-format", change.Ref); err != nil {
		return fmt.Errorf("invalid ref name")
	}
	actual, err := gitTransportRead(ctx, repositoryPath, "rev-parse", "--verify", change.Ref)
	if isZeroOID(change.OldOID) {
		if err == nil {
			return fmt.Errorf("ref already exists")
		}
	} else if err != nil || actual != change.OldOID {
		return fmt.Errorf("ref has changed; fetch and retry")
	}
	if !isZeroOID(change.NewOID) {
		if _, err := gitTransportRead(ctx, repositoryPath, "rev-parse", "--verify", change.NewOID+"^{commit}"); err != nil {
			return fmt.Errorf("new ref must resolve to a commit")
		}
	}
	if change.Ref == "refs/heads/"+defaultBranch {
		if isZeroOID(change.NewOID) {
			return fmt.Errorf("protected default branch cannot be deleted")
		}
		if !isZeroOID(change.OldOID) {
			if _, err := gitTransportRead(ctx, repositoryPath, "merge-base", "--is-ancestor", change.OldOID, change.NewOID); err != nil {
				return fmt.Errorf("protected default branch rejects non-fast-forward updates")
			}
		}
	}
	return nil
}

// CheckGitPushHook runs only from the trusted server-installed pre-receive hook.
// Its private context path is set by GitHTTP; client CGI/header/push-option
// environment is never copied into that process.
func CheckGitPushHook(input io.Reader, output io.Writer) error {
	contextPath := os.Getenv("SAILLET_GIT_HOOK_CONTEXT")
	if contextPath == "" {
		return fmt.Errorf("missing trusted Git hook context")
	}
	b, err := os.ReadFile(contextPath)
	if err != nil || len(b) > 16384 {
		return fmt.Errorf("invalid trusted Git hook context")
	}
	var trusted gitHookContext
	if json.Unmarshal(b, &trusted) != nil || !filepath.IsAbs(trusted.RepositoryPath) || !filepath.IsAbs(trusted.ResultPath) || time.Now().After(trusted.ExpiresAt) {
		return fmt.Errorf("expired or invalid Git authorization")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if trusted.AuthSocket == "" || trusted.AuthCapability == "" {
		return fmt.Errorf("missing live Git authorization channel")
	}
	conn, err := net.DialTimeout("unix", trusted.AuthSocket, 5*time.Second)
	if err != nil {
		return fmt.Errorf("Git authorizer unavailable")
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if json.NewEncoder(conn).Encode(map[string]string{"capability": trusted.AuthCapability}) != nil {
		return fmt.Errorf("Git authorization failed")
	}
	var live struct {
		Role  string `json:"role"`
		Error string `json:"error"`
	}
	if json.NewDecoder(io.LimitReader(conn, 4096)).Decode(&live) != nil || live.Error != "" || live.Role == "" {
		return fmt.Errorf("Git credential revoked, expired, or no longer authorized")
	}
	trusted.Role = live.Role
	scanner := bufio.NewScanner(io.LimitReader(input, 2<<20))
	scanner.Buffer(make([]byte, 4096), 8192)
	changes := []domain.RefChange{}
	seen := map[string]bool{}
	for scanner.Scan() {
		parts := strings.Split(scanner.Text(), " ")
		if len(parts) != 3 || len(changes) >= 1024 || seen[parts[2]] {
			return fmt.Errorf("invalid or oversized ref transaction")
		}
		change := domain.RefChange{OldOID: parts[0], NewOID: parts[1], Ref: parts[2]}
		if err := AuthorizeRefChange(ctx, trusted.RepositoryPath, trusted.DefaultBranch, trusted.Role, change); err != nil {
			return err
		}
		seen[parts[2]] = true
		changes = append(changes, change)
	}
	if scanner.Err() != nil || len(changes) == 0 {
		return fmt.Errorf("invalid or empty ref transaction")
	}
	encoded, err := json.Marshal(changes)
	if err != nil {
		return err
	}
	if err = os.WriteFile(trusted.ResultPath, encoded, 0600); err != nil {
		return fmt.Errorf("unable to record authorized ref transaction")
	}
	_, _ = fmt.Fprintln(output, "Saillet: ref authorization passed")
	return nil
}

// The hook can authenticate only to this one request, and no raw PAT crosses
// the process boundary. A stopped Server or expired/revoked token fails closed.
func serveGitHookAuthorization(ctx context.Context, listener net.Listener, capability string, authorize func(context.Context) (string, error)) {
	conn, err := listener.Accept()
	if err != nil {
		return
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	var request struct {
		Capability string `json:"capability"`
	}
	if json.NewDecoder(io.LimitReader(conn, 4096)).Decode(&request) != nil || subtle.ConstantTimeCompare([]byte(request.Capability), []byte(capability)) != 1 {
		return
	}
	role, err := authorize(ctx)
	if err != nil {
		_ = json.NewEncoder(conn).Encode(map[string]string{"error": "denied"})
		return
	}
	_ = json.NewEncoder(conn).Encode(map[string]string{"role": role})
}

// ReconcileGitPushes does not replay a native push after a Server restart. It
// first waits for the OS write lock (including inherited old Git descriptors),
// then conservatively records an unknown outcome for operators to inspect refs.
func ReconcileGitPushes(ctx context.Context, db *gorm.DB, dataDir string) error {
	var operations []domain.Operation
	if err := db.Where("kind = ? AND status IN ?", "git.push", []string{"pending", "running"}).Order("created_at").Find(&operations).Error; err != nil {
		return err
	}
	for _, operation := range operations {
		lock, err := LockRepository(ctx, dataDir, operation.TargetID)
		if err != nil {
			return fmt.Errorf("waiting for previous Git writer: %w", err)
		}
		err = db.Transaction(func(tx *gorm.DB) error {
			result := tx.Model(&domain.Operation{}).Where("id = ? AND revision = ? AND status IN ?", operation.ID, operation.Revision, []string{"pending", "running"}).Updates(map[string]any{"status": "unknown", "error": "Server restarted during Git push; fetch remote refs to confirm the result before retrying", "revision": operation.Revision + 1, "updated_at": time.Now().UTC()})
			if result.Error != nil {
				return result.Error
			}
			if result.RowsAffected == 0 {
				return nil
			}
			return tx.Create(&domain.AuditEvent{ID: uuid.NewString(), ActorID: operation.ActorID, ProjectID: operation.ProjectID, Action: "git.push.recovered_unknown", TargetID: operation.TargetID, Result: "unknown", RequestID: operation.ID, CreatedAt: time.Now().UTC()}).Error
		})
		lock.Close()
		if err != nil {
			return err
		}
	}
	return nil
}
