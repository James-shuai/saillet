package transport

import (
	"errors"
	"strings"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"saillet/internal/application"
	"saillet/internal/domain"
)

func (a *API) registerSSHKeyRoutes(auth *gin.RouterGroup) {
	auth.GET("/auth/ssh-keys", a.sshKeys)
	auth.POST("/auth/ssh-keys", a.createSSHKey)
	auth.POST("/auth/ssh-keys/:id/revoke", a.revokeSSHKey)
}

func (a *API) sshKeys(c *gin.Context) {
	items, err := application.ListSSHKeys(a.DB, user(c).ID)
	if err != nil {
		a.fail(c, 503, "DATABASE_UNAVAILABLE", "SSH 密钥暂不可用")
		return
	}
	a.ok(c, 200, list(items))
}

func (a *API) createSSHKey(c *gin.Context) {
	var in struct {
		Title     string `json:"title"`
		PublicKey string `json:"public_key"`
	}
	if !a.bind(c, &in) {
		return
	}
	in.Title = strings.TrimSpace(in.Title)
	if in.Title == "" || len(in.Title) > 100 || hasSSHKeyControlChars(in.Title) {
		a.fail(c, 422, "VALIDATION_FAILED", "请填写 1–100 字符的 SSH 密钥名称")
		return
	}
	_, _, canonical, err := application.ParseAndValidateSSHPublicKey(in.PublicKey)
	if err != nil {
		a.fail(c, 422, "VALIDATION_FAILED", "SSH 公钥格式无效或算法不受支持（仅支持 Ed25519、ECDSA P-256/384/521 或至少 2048 位 RSA）")
		return
	}
	a.mutate(c, gin.H{"title": in.Title, "public_key": canonical}, func(tx *gorm.DB) (any, int, error) {
		var current domain.User
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&current, "id = ?", user(c).ID).Error; err != nil || current.Status != "active" || current.MustChangePassword {
			return nil, 0, problem(401, "SESSION_EXPIRED", "账号状态已变更，请重新登录")
		}
		key, err := application.CreateSSHKey(tx, user(c).ID, in.Title, in.PublicKey)
		if err != nil {
			if errors.Is(err, application.ErrSSHKeyConflict) {
				return nil, 0, problem(409, "SSH_KEY_EXISTS", "该 SSH 公钥已存在")
			}
			if errors.Is(err, application.ErrInvalidSSHKey) {
				return nil, 0, problem(422, "VALIDATION_FAILED", "SSH 公钥或名称无效")
			}
			return nil, 0, err
		}
		if err := audit(tx, c, user(c).ID, "", "ssh_key.create", key.ID, "succeeded"); err != nil {
			return nil, 0, err
		}
		return key, 201, nil
	})
}

func (a *API) revokeSSHKey(c *gin.Context) {
	var existing domain.SSHKey
	if a.DB.Where("id = ? AND user_id = ?", c.Param("id"), user(c).ID).First(&existing).Error != nil {
		a.fail(c, 404, "NOT_FOUND", "SSH 密钥不存在")
		return
	}
	a.mutate(c, gin.H{"id": existing.ID}, func(tx *gorm.DB) (any, int, error) {
		var prev domain.SSHKey
		if err := tx.Where("id = ? AND user_id = ?", existing.ID, user(c).ID).First(&prev).Error; err != nil {
			return nil, 0, problem(404, "NOT_FOUND", "SSH 密钥不存在")
		}
		revoked, err := application.RevokeSSHKey(tx, user(c).ID, existing.ID)
		if err != nil {
			if errors.Is(err, application.ErrSSHKeyNotFound) {
				return nil, 0, problem(404, "NOT_FOUND", "SSH 密钥不存在")
			}
			return nil, 0, err
		}
		if prev.RevokedAt == nil {
			if err := audit(tx, c, user(c).ID, "", "ssh_key.revoke", existing.ID, "succeeded"); err != nil {
				return nil, 0, err
			}
		}
		return revoked, 200, nil
	})
}

func hasSSHKeyControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}
