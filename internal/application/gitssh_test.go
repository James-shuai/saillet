package application

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/ssh"
	"gorm.io/gorm"
	"saillet/internal/domain"
	"saillet/internal/infrastructure"
	"saillet/migrations"
)

func setupGitSSHTestEnv(t *testing.T) (*gorm.DB, string, ssh.Signer) {
	t.Helper()
	dir := t.TempDir()
	db, err := infrastructure.Open("sqlite", filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	conn, _ := db.DB()
	t.Cleanup(func() { conn.Close() })
	if err := migrations.Apply(db, "sqlite"); err != nil {
		t.Fatal(err)
	}
	hostKeyPath := filepath.Join(dir, "keys", "ssh_host_ed25519.pem")
	if err := InitSSHHostKey(hostKeyPath); err != nil {
		t.Fatal(err)
	}
	hostSigner, err := LoadSSHHostKey(hostKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	return db, dir, hostSigner
}

func writeTestClientSSHKey(t *testing.T, dir, name string) (ssh.Signer, string, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, name)
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(block), 0600); err != nil {
		t.Fatal(err)
	}
	return signer, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub))), keyPath
}

func startTestGitSSHServer(t *testing.T, db *gorm.DB, dir string, hostSigner ssh.Signer) (int, context.CancelFunc) {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	server := NewGitSSHServer(db, dir, hostSigner, []string{executable, "-test.run=^TestGitPreReceiveHelper$"})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- server.Serve(ctx, listener)
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Fatalf("GitSSHServer.Serve exited with error: %v", err)
		}
	})
	return port, cancel
}

func sshGitCmd(t *testing.T, dir, keyPath string, port int, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	sshCmd := fmt.Sprintf("ssh -i %s -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o IdentitiesOnly=yes -o BatchMode=yes -o LogLevel=ERROR -p %d", keyPath, port)
	cmd.Env = append(isolatedGitEnvironment(), "GIT_SSH_COMMAND="+sshCmd)
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func TestInitAndLoadSSHHostKey(t *testing.T) {
	if err := InitSSHHostKey("relative/key.pem"); err == nil {
		t.Fatal("relative path accepted by InitSSHHostKey")
	}
	if _, err := LoadSSHHostKey("relative/key.pem"); err == nil {
		t.Fatal("relative path accepted by LoadSSHHostKey")
	}

	dir := t.TempDir()
	keyPath := filepath.Join(dir, "ssh", "host_key.pem")
	if err := InitSSHHostKey(keyPath); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(keyPath)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("unexpected key mode: %v err=%v", info, err)
	}
	if err := InitSSHHostKey(keyPath); err == nil {
		t.Fatal("InitSSHHostKey overwrote existing key")
	}
	signer, err := LoadSSHHostKey(keyPath)
	if err != nil || signer == nil {
		t.Fatalf("LoadSSHHostKey failed: %v", err)
	}

	// Symlink must be rejected.
	linkPath := filepath.Join(dir, "ssh", "link_key.pem")
	if err := os.Symlink(keyPath, linkPath); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSSHHostKey(linkPath); err == nil {
		t.Fatal("LoadSSHHostKey followed symlink")
	}

	// Loose permissions must be rejected.
	if err := os.Chmod(keyPath, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSSHHostKey(keyPath); err == nil {
		t.Fatal("LoadSSHHostKey accepted 0644 key")
	}
}

func TestParseGitSSHCommand(t *testing.T) {
	valid := []struct {
		raw     string
		service string
		project string
		repo    string
	}{
		{"git-upload-pack '/order-center/test-repo.git'", "git-upload-pack", "order-center", "test-repo"},
		{"git-receive-pack 'order-center/test-repo.git'", "git-receive-pack", "order-center", "test-repo"},
		{"git-upload-pack '/git/order-center/test-repo.git'", "git-upload-pack", "order-center", "test-repo"},
		{"git-upload-pack /order-center/test-repo.git", "git-upload-pack", "order-center", "test-repo"},
		{"git-receive-pack git/order-center/test-repo.git", "git-receive-pack", "order-center", "test-repo"},
	}
	for _, tc := range valid {
		svc, proj, repo, ok := ParseGitSSHCommand(tc.raw)
		if !ok || svc != tc.service || proj != tc.project || repo != tc.repo {
			t.Fatalf("ParseGitSSHCommand(%q)=(%q,%q,%q,%v)", tc.raw, svc, proj, repo, ok)
		}
	}

	invalid := []string{
		"",
		"sh -c 'id'",
		"git-upload-pack",
		"git-upload-pack ''",
		"git-upload-pack '/order-center/test-repo'",
		"git-upload-pack '//order-center/test-repo.git'",
		"git-upload-pack '/../order-center/test-repo.git'",
		"git-upload-pack '/order-center/../other/test-repo.git'",
		"git-upload-pack '/other/order-center/test-repo.git'",
		"git-upload-pack '/order-center/test-repo.git; id'",
		"git-upload-pack '/order-center/test-repo.git' && id",
		"git-upload-pack '/order-center/test-repo.git' | cat",
		"git-upload-pack '/order-center/$(id).git'",
		"git-upload-pack '/order-center/`id`.git'",
		"git-upload-pack '/order-center/test-repo.git\nid'",
		"git-upload-pack '/order-center/test-repo.git\rid'",
		`git-upload-pack "/order-center/test-repo.git"`,
		`git-upload-pack '/order-center/test\repo.git'`,
		"git-upload-pack '/order-center/test>repo.git'",
		"git-upload-pack '/order-center/test<repo.git'",
		"git-upload-pack '/order-center/test(repo).git'",
		"git-upload-pack '/order-center/test{repo}.git'",
		"git-upload-pack '/order-center/test*repo.git'",
		"git-upload-pack '/order-center/test?repo.git'",
		"git-upload-pack '/OrderCenter/test-repo.git'",
		"git-upload-pack '/a/test-repo.git'",
		"git-upload-pack '/order-center/test-repo.git' --extra",
	}
	for _, raw := range invalid {
		if _, _, _, ok := ParseGitSSHCommand(raw); ok {
			t.Fatalf("ParseGitSSHCommand accepted invalid command: %q", raw)
		}
	}
}

func TestGitSSHServerProtocolRestrictions(t *testing.T) {
	db, dir, hostSigner := setupGitSSHTestEnv(t)
	now := time.Now().UTC()
	u := domain.User{ID: uuid.NewString(), Username: "dev", DisplayName: "Dev", PasswordHash: "unused", Role: "user", Status: "active", CreatedAt: now}
	if err := db.Create(&u).Error; err != nil {
		t.Fatal(err)
	}
	signer, pubLine, _ := writeTestClientSSHKey(t, dir, "client-key")
	keyRecord, err := CreateSSHKey(db, u.ID, "Laptop", pubLine)
	if err != nil {
		t.Fatal(err)
	}

	port, _ := startTestGitSSHServer(t, db, dir, hostSigner)
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	clientCfg := &ssh.ClientConfig{
		User:            "git",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: ssh.FixedHostKey(hostSigner.PublicKey()),
		Timeout:         5 * time.Second,
	}
	client, err := ssh.Dial("tcp", addr, clientCfg)
	if err != nil {
		t.Fatalf("ssh.Dial failed: %v", err)
	}
	defer client.Close()

	// Reject tcpip-forward global request.
	if _, err := client.Listen("tcp", "127.0.0.1:0"); err == nil {
		t.Fatal("tcpip-forward unexpectedly allowed")
	}

	// Reject non-session channel (direct-tcpip).
	if _, _, err := client.OpenChannel("direct-tcpip", []byte{0}); err == nil {
		t.Fatal("direct-tcpip channel unexpectedly allowed")
	}

	session, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()

	// Reject pty-req, env, subsystem, shell.
	if err := session.RequestPty("xterm", 80, 24, ssh.TerminalModes{}); err == nil {
		t.Fatal("pty-req unexpectedly allowed")
	}
	if err := session.Setenv("FOO", "bar"); err == nil {
		t.Fatal("env request unexpectedly allowed")
	}
	if err := session.RequestSubsystem("sftp"); err == nil {
		t.Fatal("subsystem unexpectedly allowed")
	}
	if err := session.Shell(); err == nil {
		t.Fatal("shell unexpectedly allowed")
	}

	// Reject arbitrary exec and path traversal exec.
	for _, badCmd := range []string{"sh -c id", "git-upload-pack '../order-center/test-repo.git'", "git-upload-pack '/order-center/test-repo.git; id'"} {
		sess, err := client.NewSession()
		if err == nil {
			err = sess.Run(badCmd)
			_ = sess.Close()
		}
		if err == nil {
			t.Fatalf("invalid exec %q succeeded", badCmd)
		}
	}

	// Revoked key cannot authenticate.
	if _, err := RevokeSSHKey(db, u.ID, keyRecord.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := ssh.Dial("tcp", addr, clientCfg); err == nil {
		t.Fatal("revoked key authenticated")
	}
}

func TestGitSSHEndToEndClonePushAndProtection(t *testing.T) {
	db, dir, hostSigner := setupGitSSHTestEnv(t)
	now := time.Now().UTC()

	project := domain.Project{ID: uuid.NewString(), Name: "Order Center", Slug: "order-center", Revision: 1, CreatedAt: now}
	repo := domain.GitRepository{ID: uuid.NewString(), ProjectID: project.ID, Name: "test-repo", Provider: "internal", DefaultBranch: "main", Visibility: "private", Status: "ready", CreatedAt: now}
	if err := db.Create(&project).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&repo).Error; err != nil {
		t.Fatal(err)
	}

	barePath, err := RepositoryPath(dir, repo.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(barePath), 0700); err != nil {
		t.Fatal(err)
	}
	transportGit(t, dir, "init", "--bare", "--initial-branch=main", barePath)

	// Create maintainer, developer, and reporter users with separate SSH keys.
	createMember := func(username, role, keyFileName string) (domain.User, domain.SSHKey, string) {
		u := domain.User{ID: uuid.NewString(), Username: username, DisplayName: username, PasswordHash: "unused", Role: "user", Status: "active", CreatedAt: now}
		if err := db.Create(&u).Error; err != nil {
			t.Fatal(err)
		}
		if err := db.Create(&domain.ProjectMember{ProjectID: project.ID, UserID: u.ID, Role: role}).Error; err != nil {
			t.Fatal(err)
		}
		_, pubLine, keyPath := writeTestClientSSHKey(t, dir, keyFileName)
		key, err := CreateSSHKey(db, u.ID, username+" key", pubLine)
		if err != nil {
			t.Fatal(err)
		}
		return u, *key, keyPath
	}

	_, _, maintKey := createMember("maint", "maintainer", "maint_ed25519")
	_, _, devKey := createMember("dev", "developer", "dev_ed25519")
	_, repKeyRec, repKey := createMember("rep", "reporter", "rep_ed25519")

	port, _ := startTestGitSSHServer(t, db, dir, hostSigner)
	remoteURL := fmt.Sprintf("ssh://git@127.0.0.1:%d/order-center/test-repo.git", port)

	// Maintainer seeds initial commit onto main over SSH.
	work := filepath.Join(dir, "work-maint")
	transportGit(t, dir, "init", "--initial-branch=main", work)
	transportGit(t, work, "config", "user.name", "Maintainer")
	transportGit(t, work, "config", "user.email", "maint@example.test")
	if err := os.WriteFile(filepath.Join(work, "README.md"), []byte("# Saillet SSH\n"), 0600); err != nil {
		t.Fatal(err)
	}
	transportGit(t, work, "add", "README.md")
	transportGit(t, work, "commit", "-m", "initial")
	initialSHA := transportGit(t, work, "rev-parse", "HEAD")
	transportGit(t, work, "remote", "add", "origin", remoteURL)
	if out, err := sshGitCmd(t, work, maintKey, port, "push", "origin", "main"); err != nil {
		t.Fatalf("maintainer initial push failed: %v\n%s", err, out)
	}

	// Reporter (joined member) clone & push succeed.
	repClone := filepath.Join(dir, "clone-rep")
	if out, err := sshGitCmd(t, dir, repKey, port, "clone", remoteURL, repClone); err != nil {
		t.Fatalf("reporter clone failed: %v\n%s", err, out)
	}
	if got := transportGit(t, repClone, "rev-parse", "HEAD"); got != initialSHA {
		t.Fatalf("reporter clone HEAD=%s want=%s", got, initialSHA)
	}
	transportGit(t, repClone, "config", "user.name", "Reporter")
	transportGit(t, repClone, "config", "user.email", "rep@example.test")
	if err := os.WriteFile(filepath.Join(repClone, "README.md"), []byte("member\n"), 0600); err != nil {
		t.Fatal(err)
	}
	transportGit(t, repClone, "commit", "-am", "rep commit")
	if out, err := sshGitCmd(t, repClone, repKey, port, "push", "origin", "HEAD:refs/heads/rep-branch"); err != nil {
		t.Fatalf("reporter push failed: %v\n%s", err, out)
	}

	// Developer feature branch push & fast-forward push to main succeed.
	devClone := filepath.Join(dir, "clone-dev")
	if out, err := sshGitCmd(t, dir, devKey, port, "clone", remoteURL, devClone); err != nil {
		t.Fatalf("developer clone failed: %v\n%s", err, out)
	}
	transportGit(t, devClone, "config", "user.name", "Developer")
	transportGit(t, devClone, "config", "user.email", "dev@example.test")
	transportGit(t, devClone, "checkout", "-b", "feature/ssh-test")
	if err := os.WriteFile(filepath.Join(devClone, "README.md"), []byte("# Saillet SSH\nFeature\n"), 0600); err != nil {
		t.Fatal(err)
	}
	transportGit(t, devClone, "commit", "-am", "feature")
	featureSHA := transportGit(t, devClone, "rev-parse", "HEAD")
	if out, err := sshGitCmd(t, devClone, devKey, port, "push", "origin", "feature/ssh-test"); err != nil {
		t.Fatalf("developer feature push failed: %v\n%s", err, out)
	}
	if got := transportGit(t, dir, "--git-dir="+barePath, "rev-parse", "refs/heads/feature/ssh-test"); got != featureSHA {
		t.Fatalf("feature branch SHA=%s want=%s", got, featureSHA)
	}

	// Maintainer fast-forward push to main succeeds; force-push & delete fail; developer fast-forward also succeeds.
	if out, err := sshGitCmd(t, work, maintKey, port, "fetch", "origin", "feature/ssh-test"); err != nil {
		t.Fatalf("maintainer fetch failed: %v\n%s", err, out)
	}
	if out, err := sshGitCmd(t, work, maintKey, port, "push", "origin", featureSHA+":refs/heads/main"); err != nil {
		t.Fatalf("maintainer fast-forward push failed: %v\n%s", err, out)
	}
	if got := transportGit(t, dir, "--git-dir="+barePath, "rev-parse", "main"); got != featureSHA {
		t.Fatalf("maintainer push did not update main: %s", got)
	}
	if out, err := sshGitCmd(t, work, maintKey, port, "push", "--force", "origin", initialSHA+":refs/heads/main"); err == nil {
		t.Fatalf("maintainer force-push to main unexpectedly succeeded:\n%s", out)
	}
	if err := os.WriteFile(filepath.Join(devClone, "README.md"), []byte("# Saillet SSH\nFeature 2\n"), 0600); err != nil {
		t.Fatal(err)
	}
	transportGit(t, devClone, "commit", "-am", "feature-2")
	devMainSHA := transportGit(t, devClone, "rev-parse", "HEAD")
	if out, err := sshGitCmd(t, devClone, devKey, port, "push", "origin", "HEAD:main"); err != nil {
		t.Fatalf("developer fast-forward push to main failed: %v\n%s", err, out)
	}
	if got := transportGit(t, dir, "--git-dir="+barePath, "rev-parse", "main"); got != devMainSHA {
		t.Fatalf("developer push did not update main: %s", got)
	}
	if out, err := sshGitCmd(t, devClone, devKey, port, "push", "--force", "origin", initialSHA+":refs/heads/main"); err == nil {
		t.Fatalf("developer force-push to main unexpectedly succeeded:\n%s", out)
	}

	// Revoked SSH key is rejected for clone/fetch.
	repUserID := repKeyRec.UserID
	if _, err := RevokeSSHKey(db, repUserID, repKeyRec.ID); err != nil {
		t.Fatal(err)
	}
	if out, err := sshGitCmd(t, repClone, repKey, port, "fetch", "origin"); err == nil {
		t.Fatalf("revoked key fetch unexpectedly succeeded:\n%s", out)
	}

	var pullAudits, pushAudits int64
	db.Model(&domain.AuditEvent{}).Where("action = ?", "git.ssh.pull").Count(&pullAudits)
	db.Model(&domain.AuditEvent{}).Where("action = ?", "git.ssh.push").Count(&pushAudits)
	if pullAudits == 0 || pushAudits == 0 {
		t.Fatalf("missing SSH audit events: pull=%d push=%d", pullAudits, pushAudits)
	}
}
