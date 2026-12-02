package application

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/casbin/casbin/v2"
	"github.com/google/uuid"
	"golang.org/x/crypto/ssh"
	"gorm.io/gorm"
	"saillet/internal/domain"
)

const (
	maxSSHHostKeyBytes = 65536
	maxGitSSHConns     = 8
	gitSSHTimeout      = 5 * time.Minute
)

var gitSSHSlugPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{1,47}$`)

// InitSSHHostKey generates an Ed25519 SSH host key encoded as PKCS#8 PEM at path.
// Existing key material is never overwritten, and no private key bytes are printed.
func InitSSHHostKey(path string) error {
	if !filepath.IsAbs(path) {
		return fmt.Errorf("SSH host key path must be absolute")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return fmt.Errorf("cannot create SSH host key directory")
	}
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("cannot generate SSH host key")
	}
	der, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		return fmt.Errorf("cannot encode SSH host key")
	}
	block := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return fmt.Errorf("SSH host key file already exists or cannot be created")
	}
	success := false
	defer func() {
		_ = file.Close()
		if !success {
			_ = os.Remove(path)
		}
	}()
	if _, err := file.Write(block); err != nil {
		return fmt.Errorf("cannot write SSH host key file")
	}
	if err := file.Sync(); err != nil {
		return fmt.Errorf("cannot sync SSH host key file")
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("cannot close SSH host key file")
	}
	success = true
	return nil
}

// LoadSSHHostKey reads a bounded, current-user-owned regular 0600 PKCS#8 PEM file
// without following symlinks and parses it into an ssh.Signer.
func LoadSSHHostKey(path string) (ssh.Signer, error) {
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("SSH host key path must be absolute")
	}
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("SSH host key file is unavailable: %w", err)
	}
	file := os.NewFile(uintptr(fd), path)
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 || info.Size() <= 0 || info.Size() > maxSSHHostKeyBytes {
		return nil, fmt.Errorf("SSH host key file must be a regular 0600 file")
	}
	if stat, ok := info.Sys().(*syscall.Stat_t); !ok || stat.Uid != uint32(os.Getuid()) {
		return nil, fmt.Errorf("SSH host key file must belong to the running user")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxSSHHostKeyBytes+1))
	if err != nil || len(data) > maxSSHHostKeyBytes {
		return nil, fmt.Errorf("SSH host key file is invalid")
	}
	trimmed := bytes.TrimSpace(data)
	if bytes.Count(trimmed, []byte("-----BEGIN ")) != 1 || !bytes.HasPrefix(trimmed, []byte("-----BEGIN PRIVATE KEY-----")) {
		return nil, fmt.Errorf("SSH host key file must contain a single PKCS#8 PEM block")
	}
	block, rest := pem.Decode(trimmed)
	if block == nil || block.Type != "PRIVATE KEY" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, fmt.Errorf("SSH host key PEM is invalid")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("SSH host key PKCS#8 parse failed")
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		return nil, fmt.Errorf("SSH host key signer creation failed")
	}
	return signer, nil
}

// ParseGitSSHCommand strictly parses an SSH exec command for git-upload-pack or
// git-receive-pack, rejecting shell metacharacters, path traversal, and invalid slugs.
func ParseGitSSHCommand(raw string) (service, projectSlug, repoName string, ok bool) {
	if raw == "" || len(raw) > 512 || hasControlChars(raw) {
		return "", "", "", false
	}
	if strings.ContainsAny(raw, ";|&$`\\\"<>(){}*?") {
		return "", "", "", false
	}
	switch {
	case strings.HasPrefix(raw, "git-upload-pack "):
		service = "git-upload-pack"
	case strings.HasPrefix(raw, "git-receive-pack "):
		service = "git-receive-pack"
	default:
		return "", "", "", false
	}
	arg := raw[len(service)+1:]
	if arg == "" {
		return "", "", "", false
	}
	var path string
	if strings.HasPrefix(arg, "'") || strings.HasSuffix(arg, "'") {
		if len(arg) < 3 || !strings.HasPrefix(arg, "'") || !strings.HasSuffix(arg, "'") {
			return "", "", "", false
		}
		path = arg[1 : len(arg)-1]
		if strings.Contains(path, "'") {
			return "", "", "", false
		}
	} else {
		if strings.ContainsAny(arg, " \t'") {
			return "", "", "", false
		}
		path = arg
	}
	if path == "" || strings.Contains(path, "..") || strings.Contains(path, "//") || strings.ContainsAny(path, " \t") {
		return "", "", "", false
	}
	if strings.HasPrefix(path, "/") {
		path = path[1:]
	}
	if strings.HasPrefix(path, "/") {
		return "", "", "", false
	}
	parts := strings.Split(path, "/")
	switch len(parts) {
	case 2:
		projectSlug, repoName = parts[0], parts[1]
	case 3:
		if parts[0] != "git" {
			return "", "", "", false
		}
		projectSlug, repoName = parts[1], parts[2]
	default:
		return "", "", "", false
	}
	if !strings.HasSuffix(repoName, ".git") {
		return "", "", "", false
	}
	repoName = strings.TrimSuffix(repoName, ".git")
	if !gitSSHSlugPattern.MatchString(projectSlug) || !gitSSHSlugPattern.MatchString(repoName) {
		return "", "", "", false
	}
	return service, projectSlug, repoName, true
}

// GitSSHServer serves native Git SSH transport authenticated against user SSH keys.
type GitSSHServer struct {
	db          *gorm.DB
	dataDir     string
	hostSigner  ssh.Signer
	hookCommand []string
	slots       chan struct{}
}

// NewGitSSHServer constructs a GitSSHServer backed by db, dataDir, hostSigner, and optional hookCommand.
func NewGitSSHServer(db *gorm.DB, dataDir string, hostSigner ssh.Signer, hookCommand []string) *GitSSHServer {
	copiedHook := make([]string, len(hookCommand))
	copy(copiedHook, hookCommand)
	return &GitSSHServer{
		db:          db,
		dataDir:     dataDir,
		hostSigner:  hostSigner,
		hookCommand: copiedHook,
		slots:       make(chan struct{}, maxGitSSHConns),
	}
}

// Serve accepts SSH connections from listener until ctx is canceled or listener fails.
func (s *GitSSHServer) Serve(ctx context.Context, listener net.Listener) error {
	if s == nil || s.db == nil || s.hostSigner == nil || s.dataDir == "" || listener == nil {
		return fmt.Errorf("Git SSH server is not configured")
	}
	enforcer, err := NewEnforcer()
	if err != nil {
		return err
	}
	config := &ssh.ServerConfig{
		MaxAuthTries:  6,
		ServerVersion: "SSH-2.0-Saillet",
		PublicKeyCallback: func(_ ssh.ConnMetadata, pubKey ssh.PublicKey) (*ssh.Permissions, error) {
			u, key, err := AuthenticateSSHKey(s.db.WithContext(ctx), pubKey)
			if err != nil {
				return nil, fmt.Errorf("public key authentication failed")
			}
			return &ssh.Permissions{
				Extensions: map[string]string{
					"user_id":    u.ID,
					"ssh_key_id": key.ID,
				},
			}, nil
		},
	}
	config.AddHostKey(s.hostSigner)

	connCtx, cancelConns := context.WithCancel(ctx)
	defer cancelConns()
	stopClose := context.AfterFunc(ctx, func() {
		_ = listener.Close()
	})
	defer stopClose()

	var wg sync.WaitGroup
	for {
		rawConn, err := listener.Accept()
		if err != nil {
			wg.Wait()
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			s.handleConnection(connCtx, enforcer, c, config)
		}(rawConn)
	}
}

func (s *GitSSHServer) handleConnection(ctx context.Context, enforcer *casbin.Enforcer, rawConn net.Conn, config *ssh.ServerConfig) {
	defer rawConn.Close()
	_ = rawConn.SetDeadline(time.Now().Add(30 * time.Second))
	sshConn, chans, reqs, err := ssh.NewServerConn(rawConn, config)
	if err != nil {
		return
	}
	_ = rawConn.SetDeadline(time.Time{})
	defer sshConn.Close()

	stopClose := context.AfterFunc(ctx, func() {
		_ = sshConn.Close()
	})
	defer stopClose()

	var connWG sync.WaitGroup
	connWG.Add(1)
	go func() {
		defer connWG.Done()
		for req := range reqs {
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
	}()

	sessionOpened := false
	for newChannel := range chans {
		if newChannel.ChannelType() != "session" {
			_ = newChannel.Reject(ssh.Prohibited, "only session channels are allowed")
			continue
		}
		if sessionOpened {
			_ = newChannel.Reject(ssh.Prohibited, "only one session channel is allowed")
			continue
		}
		sessionOpened = true
		channel, requests, err := newChannel.Accept()
		if err != nil {
			continue
		}
		connWG.Add(1)
		go func(ch ssh.Channel, chReqs <-chan *ssh.Request) {
			defer connWG.Done()
			s.handleSession(ctx, enforcer, sshConn.Permissions, ch, chReqs)
		}(channel, requests)
	}
	connWG.Wait()
}

func (s *GitSSHServer) handleSession(ctx context.Context, enforcer *casbin.Enforcer, perms *ssh.Permissions, channel ssh.Channel, requests <-chan *ssh.Request) {
	defer channel.Close()
	execHandled := false
	for req := range requests {
		if req.Type != "exec" || execHandled {
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
			continue
		}
		var payload struct {
			Command string
		}
		if err := ssh.Unmarshal(req.Payload, &payload); err != nil {
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
			return
		}
		service, projectSlug, repoName, ok := ParseGitSSHCommand(payload.Command)
		if !ok {
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
			return
		}
		execHandled = true
		if req.WantReply {
			_ = req.Reply(true, nil)
		}
		s.executeGitCommand(ctx, enforcer, perms, channel, service, projectSlug, repoName)
		return
	}
}

func (s *GitSSHServer) executeGitCommand(ctx context.Context, enforcer *casbin.Enforcer, perms *ssh.Permissions, channel ssh.Channel, service, projectSlug, repoName string) {
	exitWithError := func(message string) {
		_, _ = fmt.Fprintln(channel.Stderr(), message)
		_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{Status: 1}))
		_ = channel.CloseWrite()
		_ = channel.Close()
	}

	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		exitWithError("ERROR: Git SSH server is busy, please retry")
		return
	}

	if perms == nil || perms.Extensions["user_id"] == "" || perms.Extensions["ssh_key_id"] == "" {
		exitWithError("ERROR: authentication required")
		return
	}
	userID := perms.Extensions["user_id"]
	sshKeyID := perms.Extensions["ssh_key_id"]

	user, err := s.verifyActiveSSHUser(ctx, userID, sshKeyID)
	if err != nil {
		exitWithError("ERROR: authentication failed")
		return
	}

	var project domain.Project
	if s.db.WithContext(ctx).First(&project, "slug = ?", projectSlug).Error != nil {
		exitWithError("ERROR: repository not found or access denied")
		return
	}
	var repo domain.GitRepository
	if s.db.WithContext(ctx).First(&repo, "project_id = ? AND name = ?", project.ID, repoName).Error != nil {
		exitWithError("ERROR: repository not found or access denied")
		return
	}

	action := "read"
	auditAction := "git.ssh.pull"
	gitSubcommand := "upload-pack"
	if service == "git-receive-pack" {
		action = "repo:write"
		auditAction = "git.ssh.push"
		gitSubcommand = "receive-pack"
	}
	if !Allowed(s.db.WithContext(ctx), enforcer, user, project.ID, action) {
		s.recordSSHAudit(user.ID, project.ID, auditAction, repo.ID, "denied")
		exitWithError("ERROR: repository not found or access denied")
		return
	}
	if repo.Provider != "internal" || repo.Status != "ready" || repo.Visibility != "private" {
		exitWithError("ERROR: repository is not ready")
		return
	}
	role := resolveSSHProjectRole(s.db.WithContext(ctx), user, project.ID)
	if role == "" {
		exitWithError("ERROR: repository not found or access denied")
		return
	}

	repoPath, err := RepositoryPath(s.dataDir, repo.ID)
	if err != nil {
		exitWithError("ERROR: repository unavailable")
		return
	}
	repoPath, err = filepath.Abs(repoPath)
	if err != nil {
		exitWithError("ERROR: repository unavailable")
		return
	}

	runCtx, cancel := context.WithTimeout(ctx, gitSSHTimeout)
	defer cancel()

	work, err := os.MkdirTemp("/tmp", "saillet-git-ssh-")
	if err != nil {
		exitWithError("ERROR: Git SSH transport failed")
		return
	}
	defer os.RemoveAll(work)

	hooks := filepath.Join(work, "hooks")
	if err := os.Mkdir(hooks, 0700); err != nil {
		exitWithError("ERROR: Git SSH transport failed")
		return
	}

	var lock *os.File
	var contextPath string
	var resultPath string
	if service == "git-receive-pack" {
		lock, err = LockRepository(runCtx, s.dataDir, repo.ID)
		if err != nil {
			exitWithError("ERROR: repository is busy or unavailable")
			return
		}
		defer lock.Close()

		if err := writeSSHPreReceiveHook(hooks, s.hookCommand); err != nil {
			exitWithError("ERROR: Git SSH transport failed")
			return
		}
		contextPath = filepath.Join(work, "context.json")
		resultPath = filepath.Join(work, "authorized-refs.json")
		authSocket := filepath.Join(work, "auth.sock")
		capability := Token()
		trustedContext := gitHookContext{
			RepositoryPath: repoPath,
			DefaultBranch:  repo.DefaultBranch,
			Role:           role,
			ResultPath:     resultPath,
			ExpiresAt:      time.Now().UTC().Add(gitSSHTimeout),
			AuthSocket:     authSocket,
			AuthCapability: capability,
		}
		sockListener, err := net.Listen("unix", authSocket)
		if err != nil {
			exitWithError("ERROR: Git SSH transport failed")
			return
		}
		defer sockListener.Close()
		go serveGitHookAuthorization(runCtx, sockListener, capability, func(authCtx context.Context) (string, error) {
			fresh, err := s.verifyActiveSSHUser(authCtx, userID, sshKeyID)
			if err != nil {
				return "", err
			}
			if !Allowed(s.db.WithContext(authCtx), enforcer, fresh, project.ID, "repo:write") {
				return "", fmt.Errorf("repository write permission revoked")
			}
			freshRole := resolveSSHProjectRole(s.db.WithContext(authCtx), fresh, project.ID)
			if freshRole == "" {
				return "", fmt.Errorf("project membership revoked")
			}
			return freshRole, nil
		})
		encoded, err := json.Marshal(trustedContext)
		if err != nil {
			exitWithError("ERROR: Git SSH transport failed")
			return
		}
		if err := os.WriteFile(contextPath, encoded, 0600); err != nil {
			exitWithError("ERROR: Git SSH transport failed")
			return
		}
	}

	cmd := exec.CommandContext(
		runCtx,
		"git",
		"-c", "core.hooksPath="+hooks,
		"-c", "receive.fsckObjects=true",
		"-c", "transfer.fsckObjects=true",
		gitSubcommand,
		repoPath,
	)
	cmd.Env = isolatedGitEnvironment()
	if service == "git-receive-pack" {
		cmd.Env = append(cmd.Env, "SAILLET_GIT_HOOK_CONTEXT="+contextPath)
		cmd.ExtraFiles = []*os.File{lock}
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		return nil
	}
	cmd.WaitDelay = 3 * time.Second
	stdinPipe, err := cmd.StdinPipe()
	if err != nil {
		exitWithError("ERROR: Git SSH transport failed")
		return
	}
	cmd.Stdout = channel
	cmd.Stderr = channel.Stderr()
	if err := cmd.Start(); err != nil {
		_ = stdinPipe.Close()
		s.recordSSHAudit(user.ID, project.ID, auditAction, repo.ID, "failed")
		exitWithError("ERROR: Git SSH transport failed")
		return
	}
	stdinDone := make(chan struct{})
	go func() {
		defer close(stdinDone)
		_, _ = io.Copy(stdinPipe, channel)
		_ = stdinPipe.Close()
	}()

	runErr := cmd.Wait()
	exitCode := uint32(0)
	if runErr != nil {
		exitCode = 1
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) && exitErr.ExitCode() > 0 {
			exitCode = uint32(exitErr.ExitCode())
		}
	}
	auditResult := "succeeded"
	if runErr != nil {
		auditResult = "failed"
	} else if service == "git-receive-pack" {
		auditResult = "rejected"
		if b, readErr := os.ReadFile(resultPath); readErr == nil {
			var changes []domain.RefChange
			if json.Unmarshal(b, &changes) == nil && len(changes) > 0 {
				auditResult = "succeeded"
				for _, change := range changes {
					actual, _ := gitTransportRead(runCtx, repoPath, "rev-parse", "--verify", change.Ref)
					if (isZeroOID(change.NewOID) && actual != "") || (!isZeroOID(change.NewOID) && actual != change.NewOID) {
						auditResult = "failed"
						break
					}
				}
			}
		}
	}
	s.recordSSHAudit(user.ID, project.ID, auditAction, repo.ID, auditResult)

	_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{Status: exitCode}))
	_ = channel.CloseWrite()
	_ = channel.Close()
	<-stdinDone
}

func (s *GitSSHServer) verifyActiveSSHUser(ctx context.Context, userID, sshKeyID string) (domain.User, error) {
	var key domain.SSHKey
	if err := s.db.WithContext(ctx).Where("id = ? AND user_id = ? AND revoked_at IS NULL", sshKeyID, userID).First(&key).Error; err != nil {
		return domain.User{}, fmt.Errorf("SSH key revoked or unavailable")
	}
	var user domain.User
	if err := s.db.WithContext(ctx).Where("id = ? AND status = ? AND must_change_password = ?", userID, "active", false).First(&user).Error; err != nil {
		return domain.User{}, fmt.Errorf("user unavailable")
	}
	return user, nil
}

func resolveSSHProjectRole(db *gorm.DB, user domain.User, projectID string) string {
	if user.Role == "system_admin" {
		return user.Role
	}
	var member domain.ProjectMember
	if db.Where("project_id = ? AND user_id = ?", projectID, user.ID).First(&member).Error != nil {
		return ""
	}
	return member.Role
}

func writeSSHPreReceiveHook(hooksDir string, hookCommand []string) error {
	command := hookCommand
	if len(command) == 0 {
		binary, err := os.Executable()
		if err != nil {
			return err
		}
		command = []string{binary, "git-check-hook"}
	}
	if !filepath.IsAbs(command[0]) {
		return fmt.Errorf("Git hook executable must be absolute")
	}
	parts := make([]string, 0, len(command))
	for _, arg := range command {
		if strings.ContainsAny(arg, "\x00\r\n") {
			return fmt.Errorf("invalid hook command")
		}
		parts = append(parts, "'"+strings.ReplaceAll(arg, "'", "'\\''")+"'")
	}
	return os.WriteFile(filepath.Join(hooksDir, "pre-receive"), []byte("#!/bin/sh\nexec "+strings.Join(parts, " ")+"\n"), 0700)
}

func (s *GitSSHServer) recordSSHAudit(actorID, projectID, action, targetID, result string) {
	_ = s.db.Create(&domain.AuditEvent{
		ID:        uuid.NewString(),
		ActorID:   actorID,
		ProjectID: projectID,
		Action:    action,
		TargetID:  targetID,
		Result:    result,
		RequestID: uuid.NewString(),
		CreatedAt: time.Now().UTC(),
	}).Error
}
