package application

import (
	"context"
	"fmt"
	"github.com/google/uuid"
	"gorm.io/gorm"
	"os"
	"os/exec"
	"path/filepath"
	"saillet/internal/domain"
	"strings"
	"time"
)

// Repository directories derive only from server UUIDs; user display names never enter filesystem paths.
func RepositoryPath(dataDir, id string) (string, error) {
	if _, e := uuid.Parse(id); e != nil {
		return "", fmt.Errorf("invalid repository id")
	}
	return filepath.Join(dataDir, "git", "repos", id+".git"), nil
}

// Reconcile also handles a restart after git init succeeded but the DB transaction did not commit.
func ReconcileRepositories(ctx context.Context, db *gorm.DB, dataDir string) {
	var ops []domain.Operation
	if db.Where("kind = ? AND status IN ?", "repository.create", []string{"pending", "running"}).Order("created_at").Limit(20).Find(&ops).Error != nil {
		return
	}
	for _, op := range ops {
		if ctx.Err() != nil {
			return
		}
		path, e := RepositoryPath(dataDir, op.TargetID)
		if e != nil {
			continue
		}
		if e = os.MkdirAll(filepath.Dir(path), 0700); e != nil {
			continue
		}
		runCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		cmd := exec.CommandContext(runCtx, "git", "init", "--bare", "--initial-branch=main", path)
		cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null")
		out, e := cmd.CombinedOutput()
		cancel()
		status, repoStatus, message := "succeeded", "ready", ""
		if e != nil {
			status, repoStatus, message = "failed", "failed", "Git 初始化失败，请检查本机 Git 与数据目录权限"
			_ = out
		}
		_ = db.Transaction(func(tx *gorm.DB) error {
			r := tx.Model(&domain.Operation{}).Where("id = ? AND revision = ?", op.ID, op.Revision).Updates(map[string]any{"status": status, "stage": "git.init", "error": message, "revision": op.Revision + 1, "updated_at": time.Now().UTC()})
			if r.Error != nil {
				return r.Error
			}
			if r.RowsAffected != 1 {
				return fmt.Errorf("revision conflict")
			}
			if e := tx.Model(&domain.GitRepository{}).Where("id = ?", op.TargetID).Update("status", repoStatus).Error; e != nil {
				return e
			}
			return tx.Create(&domain.AuditEvent{ID: uuid.NewString(), ActorID: op.ActorID, ProjectID: op.ProjectID, Action: "repository.create." + status, TargetID: op.TargetID, Result: status, RequestID: op.ID, CreatedAt: time.Now().UTC()}).Error
		})
	}
}

// GitRead shares the browser subprocess budget and isolated Git environment.
// Its callers supply fixed read-only command arrays, never a shell command.
func GitRead(ctx context.Context, dataDir, id string, args ...string) (string, error) {
	out, err := gitBrowseCommand(ctx, dataDir, id, gitBrowseOutputLimit, args...)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

type limitedBuffer struct{ b []byte }

func (w *limitedBuffer) Write(b []byte) (int, error) {
	if len(w.b)+len(b) > 2*1024*1024 {
		return 0, fmt.Errorf("git output limit exceeded")
	}
	w.b = append(w.b, b...)
	return len(b), nil
}
func (w *limitedBuffer) String() string { return string(w.b) }
