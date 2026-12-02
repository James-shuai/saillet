package main

import (
	"context"
	"fmt"
	"github.com/google/uuid"
	"gorm.io/gorm"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"saillet/internal/agentpki"
	"saillet/internal/application"
	"saillet/internal/buildinfo"
	"saillet/internal/domain"
	"saillet/internal/infrastructure"
	"saillet/internal/runnerpki"
	"saillet/internal/transport"
	"saillet/migrations"
	"syscall"
	"time"
)

func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}
func main() {
	if len(os.Args) > 1 && os.Args[1] == "git-check-hook" {
		if e := application.CheckGitPushHook(os.Stdin, os.Stdout); e != nil {
			fmt.Fprintln(os.Stderr, e)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && (os.Args[1] == "version" || os.Args[1] == "--version" || os.Args[1] == "-v") {
		fmt.Println(buildinfo.Summary("saillet"))
		return
	}
	if e := run(); e != nil {
		log.Fatal(e)
	}
}
func run() error {
	data, pathError := filepath.Abs(env("SAILLET_DATA_DIR", "./data"))
	if pathError != nil {
		return fmt.Errorf("invalid data directory")
	}
	// Key initialization is an explicit local operation, independent of the database.
	// Existing key material is never replaced or printed.
	if len(os.Args) > 1 && os.Args[1] == "init-master-key" {
		keyringPath, pathError := filepath.Abs(env("SAILLET_MASTER_KEY_FILE", filepath.Join(data, "keys", "master-keyring.json")))
		if pathError != nil {
			return fmt.Errorf("invalid master key path")
		}
		if err := application.InitSecretKeyring(keyringPath); err != nil {
			return err
		}
		fmt.Println("外部凭证主密钥已初始化；请将密钥文件独立安全备份。")
		return nil
	}
	if len(os.Args) > 1 && os.Args[1] == "init-runner-ca" {
		directory := env("SAILLET_RUNNER_CA_DIR", filepath.Join(data, "keys", "runner-ca"))
		if err := runnerpki.Init(directory); err != nil {
			return err
		}
		fmt.Println("Runner 专用 CA 已初始化；请独立备份。不会安装或启动 Runner。")
		return nil
	}
	if len(os.Args) > 1 && os.Args[1] == "init-agent-ca" {
		directory := env("SAILLET_AGENT_CA_DIR", filepath.Join(data, "keys", "agent-ca"))
		if err := agentpki.Init(directory); err != nil {
			return err
		}
		fmt.Println("Agent 专用 CA 已初始化；请独立备份。不会安装或启动 Node Agent。")
		return nil
	}
	if len(os.Args) > 1 && os.Args[1] == "verify-backup" {
		backupDir := env("SAILLET_BACKUP_DIR", "")
		if len(os.Args) > 2 {
			backupDir = os.Args[2]
		}
		if backupDir == "" {
			return fmt.Errorf("usage: saillet verify-backup <backup-dir> [target-data-dir]")
		}
		targetDir := env("SAILLET_RESTORE_DIR", "")
		if len(os.Args) > 3 {
			targetDir = os.Args[3]
		}
		if targetDir == "" {
			tmpDir, tmpErr := os.MkdirTemp("", "saillet-verify-restore-*")
			if tmpErr != nil {
				return tmpErr
			}
			defer os.RemoveAll(tmpDir)
			targetDir = tmpDir
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		manifest, err := application.VerifyAndRestoreBackup(ctx, backupDir, targetDir)
		if err != nil {
			return err
		}
		fmt.Printf("备份校验与恢复演练通过: driver=%s files=%d bytes=%d target=%s\n", manifest.DBDriver, len(manifest.Files), manifest.SizeBytes, targetDir)
		return nil
	}
	if len(os.Args) > 1 && os.Args[1] == "init-ssh-host-key" {
		keyPath, pathErr := filepath.Abs(env("SAILLET_GIT_SSH_HOST_KEY", filepath.Join(data, "keys", "ssh_host_ed25519.pem")))
		if pathErr != nil {
			return fmt.Errorf("invalid Git SSH host key path")
		}
		if err := application.InitSSHHostKey(keyPath); err != nil {
			return err
		}
		fmt.Println("Git SSH 主机密钥已初始化；请独立安全备份。")
		return nil
	}
	driver := env("SAILLET_DB_DRIVER", "sqlite")
	dsn := env("SAILLET_DB_DSN", filepath.Join(data, "saillet.db"))
	db, e := infrastructure.Open(driver, dsn)
	if e != nil {
		return e
	}
	conn, _ := db.DB()
	defer conn.Close()
	command := "serve"
	if len(os.Args) > 1 {
		command = os.Args[1]
	}
	switch command {
	case "migrate":
		if e := migrations.Apply(db, driver); e != nil {
			return e
		}
		fmt.Println("数据库迁移完成")
		return nil
	case "init-admin":
		name := env("SAILLET_ADMIN_USERNAME", "admin")
		password := os.Getenv("SAILLET_ADMIN_PASSWORD")
		generated := password == ""
		if generated {
			password = application.Token()
		}
		if len(password) < 12 || len(password) > 128 {
			return fmt.Errorf("administrator password must be 12–128 characters")
		}
		hash := application.PasswordHash(password)
		e := db.Transaction(func(tx *gorm.DB) error {
			r := tx.Exec("UPDATE bootstrap_state SET initialized = TRUE WHERE singleton = 1 AND initialized = FALSE")
			if r.Error != nil {
				return r.Error
			}
			if r.RowsAffected != 1 {
				return fmt.Errorf("initialization refused: administrator already initialized")
			}
			var n int64
			if e := tx.Model(&domain.User{}).Count(&n).Error; e != nil {
				return e
			}
			if n > 0 {
				return fmt.Errorf("initialization refused: users already exist")
			}
			u := domain.User{ID: uuid.NewString(), Username: name, DisplayName: "系统管理员", PasswordHash: hash, Role: "system_admin", Status: "active", MustChangePassword: true, CreatedAt: time.Now().UTC()}
			return tx.Create(&u).Error
		})
		if e != nil {
			return e
		}
		fmt.Printf("初始管理员 %s 已创建；首次登录必须修改密码。\n", name)
		if generated {
			fmt.Printf("一次性密码（请安全保存）：%s\n", password)
		}
		return nil
	case "backup":
		if e := migrations.Verify(db, driver); e != nil {
			return fmt.Errorf("database not initialized; run: go run ./cmd/server migrate")
		}
		outDir := env("SAILLET_BACKUP_DIR", "")
		if len(os.Args) > 2 {
			outDir = os.Args[2]
		}
		if outDir == "" {
			outDir = filepath.Join(data, "backups", "cli-"+time.Now().UTC().Format("20060102T150405Z"))
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		manifest, sum, err := application.CreatePlatformBackup(ctx, db, data, outDir)
		if err != nil {
			return err
		}
		fmt.Printf("备份已创建: dir=%s files=%d bytes=%d manifest_sha256=%s\n", outDir, len(manifest.Files), manifest.SizeBytes, sum)
		return nil
	case "reencrypt-secrets":
		if e := migrations.Verify(db, driver); e != nil {
			return fmt.Errorf("database not initialized; run: go run ./cmd/server migrate")
		}
		keyringPath, pathErr := filepath.Abs(env("SAILLET_MASTER_KEY_FILE", filepath.Join(data, "keys", "master-keyring.json")))
		if pathErr != nil {
			return fmt.Errorf("invalid master key path")
		}
		vault, vaultErr := application.LoadSecretKeyring(keyringPath)
		if vaultErr != nil {
			return fmt.Errorf("failed to load master keyring: %w", vaultErr)
		}
		var updated int
		if err := db.Transaction(func(tx *gorm.DB) error {
			n, err := application.ReencryptSecrets(tx, vault)
			updated = n
			return err
		}); err != nil {
			return err
		}
		fmt.Printf("密钥轮换重加密完成: active_version=%s updated=%d\n", vault.ActiveVersion(), updated)
		return nil
	case "serve":
		if e := migrations.Verify(db, driver); e != nil {
			return fmt.Errorf("database not initialized; run: go run ./cmd/server migrate")
		}
	default:
		return fmt.Errorf("usage: saillet [serve|migrate|init-admin|init-master-key|init-runner-ca|init-agent-ca|init-ssh-host-key|backup|verify-backup|reencrypt-secrets|version]")
	}
	// Wait for inherited native Git writer locks before admitting new pushes.
	// An interrupted push remains unknown; never blindly replay ref updates.
	recoveryContext, cancelRecovery := context.WithTimeout(context.Background(), 30*time.Second)
	recoveryError := application.ReconcileGitPushes(recoveryContext, db, data)
	if recoveryError == nil {
		recoveryError = application.ReconcileGitRefOperations(recoveryContext, db, data)
	}
	cancelRecovery()
	if recoveryError != nil {
		return recoveryError
	}
	publicURL := env("SAILLET_PUBLIC_URL", "http://localhost:8688")
	router, e := transport.New(db, data, publicURL)
	if e != nil {
		return e
	}
	runnerServer, runnerError := configuredRunnerServer(db, data)
	if runnerError != nil {
		return runnerError
	}
	agentServer, agentError := configuredAgentServer(db, data)
	if agentError != nil {
		return agentError
	}
	gitSSHServer, gitSSHListener, gitSSHError := configuredGitSSHServer(db, data)
	if gitSSHError != nil {
		return gitSSHError
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	workerDone := make(chan struct{})
	go func() {
		defer close(workerDone)
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		for {
			application.ReconcileRepositories(ctx, db, data)
			if runnerServer != nil && os.Getenv("SAILLET_RUNNER_LEASES_ENABLED") == "1" {
				if err := application.ReconcileRunnerLeases(ctx, db); err != nil && ctx.Err() == nil {
					log.Print("Runner reservation reconciliation failed; retrying on next tick")
				}
				if os.Getenv("SAILLET_RUNNER_EXECUTION_FACTS_ENABLED") == "1" {
					_ = db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
						_, err := application.ReconcileLostExecutions(tx, time.Now().UTC())
						return err
					})
				}
			}
			_ = db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
				_, err := application.EvaluateNodeHealthAndAlerts(tx, time.Now().UTC())
				return err
			})
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	server := &http.Server{Addr: env("SAILLET_ADDR", "127.0.0.1:8688"), Handler: router, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Minute, WriteTimeout: 10 * time.Minute, IdleTimeout: 60 * time.Second}
	shutdownDone := make(chan struct{})
	go func() {
		defer close(shutdownDone)
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdown)
		if runnerServer != nil {
			_ = runnerServer.Shutdown(shutdown)
		}
		if agentServer != nil {
			_ = agentServer.Shutdown(shutdown)
		}
		if gitSSHListener != nil {
			_ = gitSSHListener.Close()
		}
	}()
	log.Printf("saillet listening on %s", server.Addr)
	serverErrors := make(chan error, 4)
	go func() { serverErrors <- server.ListenAndServe() }()
	if runnerServer != nil {
		log.Printf("saillet Runner identity TLS listening on %s", runnerServer.Addr)
		go func() { serverErrors <- runnerServer.ListenAndServeTLS("", "") }()
	}
	if agentServer != nil {
		log.Printf("saillet Node Agent identity TLS listening on %s", agentServer.Addr)
		go func() { serverErrors <- agentServer.ListenAndServeTLS("", "") }()
	}
	if gitSSHServer != nil && gitSSHListener != nil {
		log.Printf("saillet Git SSH listening on %s", gitSSHListener.Addr())
		go func() {
			err := gitSSHServer.Serve(ctx, gitSSHListener)
			if err != nil && ctx.Err() == nil {
				serverErrors <- err
			}
		}()
	}
	e = <-serverErrors
	stop()
	<-workerDone
	<-shutdownDone
	if e == http.ErrServerClosed {
		return nil
	}
	return e
}
