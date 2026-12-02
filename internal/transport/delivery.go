package transport

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unicode"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"saillet/internal/application"
	"saillet/internal/buildinfo"
	"saillet/internal/domain"
)

func (a *API) registerDeliveryRoutes(auth *gin.RouterGroup) {
	auth.GET("/backups", a.listBackups)
	auth.POST("/backups", a.createBackup)
	auth.POST("/backups/:id/verify", a.verifyBackup)

	auth.GET("/offline-packages", a.listOfflinePackages)
	auth.POST("/offline-packages", a.createOfflinePackage)
	auth.POST("/offline-packages/:id/verify", a.verifyOfflinePackage)

	auth.GET("/system/compatibility", a.systemCompatibility)
}

func (a *API) requireSystemAdmin(c *gin.Context) bool {
	if user(c).Role != "system_admin" {
		a.fail(c, http.StatusForbidden, "FORBIDDEN", "需要系统管理权限")
		return false
	}
	return true
}

func (a *API) bindOptionalJSON(c *gin.Context, dst any) bool {
	if c.Request.Body == nil {
		return true
	}
	dec := json.NewDecoder(c.Request.Body)
	dec.DisallowUnknownFields()
	err := dec.Decode(dst)
	if errors.Is(err, io.EOF) {
		return true
	}
	if err != nil || dec.Decode(new(any)) != io.EOF {
		a.fail(c, http.StatusBadRequest, "INVALID_REQUEST", "请求格式无效或包含未知字段")
		return false
	}
	return true
}

func (a *API) listBackups(c *gin.Context) {
	if !a.requireSystemAdmin(c) {
		return
	}
	items := []domain.BackupRecord{}
	q := a.DB.Order("id")
	if cur := c.Query("cursor"); cur != "" {
		q = q.Where("id > ?", cur)
	}
	if q.Limit(101).Find(&items).Error != nil {
		a.fail(c, http.StatusServiceUnavailable, "DATABASE_UNAVAILABLE", "备份记录暂不可用")
		return
	}
	next := ""
	if len(items) > 100 {
		next = items[99].ID
		items = items[:100]
	}
	a.ok(c, http.StatusOK, gin.H{"items": items, "next_cursor": next})
}

func (a *API) createBackup(c *gin.Context) {
	if !a.requireSystemAdmin(c) {
		return
	}
	var in struct {
		Kind string `json:"kind"`
	}
	if !a.bindOptionalJSON(c, &in) {
		return
	}
	if in.Kind == "" {
		in.Kind = "manual"
	}
	if in.Kind != "manual" && in.Kind != "scheduled" {
		a.fail(c, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "备份类型仅支持 manual 或 scheduled")
		return
	}
	if strings.TrimSpace(a.DataDir) == "" {
		a.fail(c, http.StatusServiceUnavailable, "BACKUP_UNAVAILABLE", "数据目录未配置")
		return
	}

	a.mutate(c, in, func(tx *gorm.DB) (any, int, error) {
		var current domain.User
		if tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&current, "id = ?", user(c).ID).Error != nil || current.Status != "active" || current.MustChangePassword {
			return nil, 0, problem(http.StatusUnauthorized, "SESSION_EXPIRED", "账号状态已变更，请重新登录")
		}
		if current.Role != "system_admin" {
			return nil, 0, problem(http.StatusForbidden, "FORBIDDEN", "需要系统管理权限")
		}

		id := uuid.NewString()
		outDir := filepath.Join(a.DataDir, "backups", "manual-"+id)
		manifest, manifestSHA, err := application.CreatePlatformBackup(c.Request.Context(), tx, a.DataDir, outDir)
		if err != nil {
			_ = os.RemoveAll(outDir)
			return nil, 0, problem(http.StatusInternalServerError, "BACKUP_FAILED", "平台备份创建失败")
		}
		rec := domain.BackupRecord{
			ID:             id,
			ActorID:        current.ID,
			Kind:           in.Kind,
			Status:         "succeeded",
			OutputDir:      outDir,
			ManifestSHA256: manifestSHA,
			FileCount:      manifest.FileCount,
			SizeBytes:      manifest.SizeBytes,
			KeysExcluded:   manifest.KeysExcluded,
			CreatedAt:      time.Now().UTC(),
		}
		if err := tx.Create(&rec).Error; err != nil {
			_ = os.RemoveAll(outDir)
			return nil, 0, err
		}
		if err := audit(tx, c, current.ID, "", "backup.create", rec.ID, "succeeded"); err != nil {
			_ = os.RemoveAll(outDir)
			return nil, 0, err
		}
		return rec, http.StatusCreated, nil
	})
}

func (a *API) verifyBackup(c *gin.Context) {
	if !a.requireSystemAdmin(c) {
		return
	}
	var rec domain.BackupRecord
	if a.DB.First(&rec, "id = ?", c.Param("id")).Error != nil {
		a.fail(c, http.StatusNotFound, "NOT_FOUND", "备份记录不存在")
		return
	}

	_, _, verifyErr := application.VerifyBackupDir(c.Request.Context(), rec.OutputDir, rec.ManifestSHA256)
	if verifyErr == nil {
		tmpRestore, tmpErr := os.MkdirTemp("", "saillet-backup-verify-*")
		if tmpErr != nil {
			a.fail(c, http.StatusInternalServerError, "BACKUP_VERIFICATION_FAILED", "无法创建临时恢复校验目录")
			return
		}
		defer os.RemoveAll(tmpRestore)
		_, verifyErr = application.VerifyAndRestoreBackup(c.Request.Context(), rec.OutputDir, tmpRestore)
	}

	now := time.Now().UTC()
	if verifyErr != nil {
		_ = a.DB.Transaction(func(tx *gorm.DB) error {
			if err := tx.Model(&domain.BackupRecord{}).Where("id = ?", rec.ID).Updates(map[string]any{
				"status": "failed",
				"error":  "备份完整性或恢复校验失败",
			}).Error; err != nil {
				return err
			}
			return audit(tx, c, user(c).ID, "", "backup.verify", rec.ID, "failed")
		})
		a.fail(c, http.StatusUnprocessableEntity, "BACKUP_VERIFICATION_FAILED", "备份完整性或恢复校验失败")
		return
	}

	var updated domain.BackupRecord
	err := a.DB.Transaction(func(tx *gorm.DB) error {
		if err := tx.Model(&domain.BackupRecord{}).Where("id = ?", rec.ID).Updates(map[string]any{
			"status":      "verified",
			"error":       "",
			"verified_at": now,
		}).Error; err != nil {
			return err
		}
		if err := tx.First(&updated, "id = ?", rec.ID).Error; err != nil {
			return err
		}
		return audit(tx, c, user(c).ID, "", "backup.verify", rec.ID, "succeeded")
	})
	if err != nil {
		a.fail(c, http.StatusServiceUnavailable, "DATABASE_UNAVAILABLE", "更新备份校验状态失败")
		return
	}
	a.ok(c, http.StatusOK, updated)
}

func (a *API) listOfflinePackages(c *gin.Context) {
	if !a.requireSystemAdmin(c) {
		return
	}
	items := []domain.OfflinePackage{}
	q := a.DB.Order("id")
	if cur := c.Query("cursor"); cur != "" {
		q = q.Where("id > ?", cur)
	}
	if q.Limit(101).Find(&items).Error != nil {
		a.fail(c, http.StatusServiceUnavailable, "DATABASE_UNAVAILABLE", "离线包记录暂不可用")
		return
	}
	next := ""
	if len(items) > 100 {
		next = items[99].ID
		items = items[:100]
	}
	a.ok(c, http.StatusOK, gin.H{"items": items, "next_cursor": next})
}

func validDeliveryToken(s string, maxLen int) bool {
	if len(s) == 0 || len(s) > maxLen || strings.TrimSpace(s) != s {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || r == '/' || r == '\\' {
			return false
		}
	}
	return true
}

func (a *API) resolveOfflinePackageDir(raw string) (string, bool) {
	if strings.TrimSpace(raw) == "" || len(raw) > 1024 || strings.ContainsRune(raw, 0) {
		return "", false
	}
	for _, r := range raw {
		if unicode.IsControl(r) {
			return "", false
		}
	}
	slash := filepath.ToSlash(raw)
	for _, seg := range strings.Split(slash, "/") {
		if seg == ".." {
			return "", false
		}
	}
	if filepath.IsAbs(raw) {
		return filepath.Clean(raw), true
	}
	if strings.TrimSpace(a.DataDir) == "" {
		return "", false
	}
	return filepath.Join(a.DataDir, "offline", filepath.Clean(raw)), true
}

func (a *API) createOfflinePackage(c *gin.Context) {
	if !a.requireSystemAdmin(c) {
		return
	}
	var in struct {
		Name           string `json:"name"`
		Version        string `json:"version"`
		Architecture   string `json:"architecture"`
		OS             string `json:"os"`
		PackageDir     string `json:"package_dir"`
		ManifestSHA256 string `json:"manifest_sha256"`
	}
	if !a.bind(c, &in) {
		return
	}
	if !validDeliveryToken(in.Name, 100) || !validDeliveryToken(in.Version, 64) ||
		!validDeliveryToken(in.Architecture, 32) || !validDeliveryToken(in.OS, 32) {
		a.fail(c, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "请填写有效的离线包名称、版本、操作系统与架构")
		return
	}
	pkgDir, ok := a.resolveOfflinePackageDir(in.PackageDir)
	if !ok {
		a.fail(c, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "离线包目录路径无效")
		return
	}
	manifestBytes, err := readRegularDeliveryFile(filepath.Join(pkgDir, "offline-manifest.json"), 16*1024*1024)
	if err != nil {
		a.fail(c, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "离线包目录下缺少有效的 offline-manifest.json")
		return
	}
	sum := sha256.Sum256(manifestBytes)
	computedSHA := hex.EncodeToString(sum[:])
	if in.ManifestSHA256 != "" && strings.ToLower(strings.TrimSpace(in.ManifestSHA256)) != computedSHA {
		a.fail(c, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "manifest_sha256 与离线包清单摘要不一致")
		return
	}

	a.mutate(c, in, func(tx *gorm.DB) (any, int, error) {
		var current domain.User
		if tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&current, "id = ?", user(c).ID).Error != nil || current.Status != "active" || current.MustChangePassword {
			return nil, 0, problem(http.StatusUnauthorized, "SESSION_EXPIRED", "账号状态已变更，请重新登录")
		}
		if current.Role != "system_admin" {
			return nil, 0, problem(http.StatusForbidden, "FORBIDDEN", "需要系统管理权限")
		}
		pkg := domain.OfflinePackage{
			ID:                uuid.NewString(),
			Name:              in.Name,
			Version:           in.Version,
			Architecture:      in.Architecture,
			OS:                in.OS,
			ManifestSHA256:    computedSHA,
			SignatureVerified: false,
			Status:            "registered",
			PackageDir:        pkgDir,
			CreatedBy:         current.ID,
			CreatedAt:         time.Now().UTC(),
		}
		if err := tx.Create(&pkg).Error; err != nil {
			return nil, 0, err
		}
		if err := audit(tx, c, current.ID, "", "offline_package.register", pkg.ID, "succeeded"); err != nil {
			return nil, 0, err
		}
		return pkg, http.StatusCreated, nil
	})
}

func (a *API) verifyOfflinePackage(c *gin.Context) {
	if !a.requireSystemAdmin(c) {
		return
	}
	var pkg domain.OfflinePackage
	if a.DB.First(&pkg, "id = ?", c.Param("id")).Error != nil {
		a.fail(c, http.StatusNotFound, "NOT_FOUND", "离线包记录不存在")
		return
	}

	var in struct {
		PublicKeyPEM string `json:"public_key_pem"`
	}
	if !a.bindOptionalJSON(c, &in) {
		return
	}
	pubKeyPEM := strings.TrimSpace(in.PublicKeyPEM)
	if pubKeyPEM == "" {
		if keyFile := strings.TrimSpace(os.Getenv("SAILLET_OFFLINE_PUBLIC_KEY_FILE")); keyFile != "" {
			rawKey, err := readRegularDeliveryFile(keyFile, 65536)
			if err != nil {
				a.fail(c, http.StatusServiceUnavailable, "OFFLINE_KEY_UNAVAILABLE", "无法读取受信任离线公钥文件")
				return
			}
			pubKeyPEM = string(rawKey)
		}
	}
	if pubKeyPEM == "" {
		a.fail(c, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "必须提供受信任的 Ed25519 公钥 PEM")
		return
	}

	manifest, manifestSHA, verifyErr := application.VerifyOfflinePackage(pkg.PackageDir, pubKeyPEM, pkg.OS, pkg.Architecture)
	if verifyErr == nil && (manifestSHA != pkg.ManifestSHA256 || manifest.Name != pkg.Name || manifest.Version != pkg.Version) {
		verifyErr = errors.New("offline package metadata or manifest digest mismatch")
	}

	now := time.Now().UTC()
	if verifyErr != nil {
		_ = a.DB.Transaction(func(tx *gorm.DB) error {
			if err := tx.Model(&domain.OfflinePackage{}).Where("id = ?", pkg.ID).Updates(map[string]any{
				"signature_verified": false,
				"status":             "failed",
				"error":              "离线包签名或完整性校验失败",
			}).Error; err != nil {
				return err
			}
			return audit(tx, c, user(c).ID, "", "offline_package.verify", pkg.ID, "failed")
		})
		a.fail(c, http.StatusUnprocessableEntity, "OFFLINE_PACKAGE_VERIFICATION_FAILED", "离线包签名或完整性校验失败")
		return
	}

	var updated domain.OfflinePackage
	err := a.DB.Transaction(func(tx *gorm.DB) error {
		if err := tx.Model(&domain.OfflinePackage{}).Where("id = ?", pkg.ID).Updates(map[string]any{
			"signature_verified": true,
			"status":             "verified",
			"error":              "",
			"verified_at":        now,
		}).Error; err != nil {
			return err
		}
		if err := tx.First(&updated, "id = ?", pkg.ID).Error; err != nil {
			return err
		}
		return audit(tx, c, user(c).ID, "", "offline_package.verify", pkg.ID, "succeeded")
	})
	if err != nil {
		a.fail(c, http.StatusServiceUnavailable, "DATABASE_UNAVAILABLE", "更新离线包校验状态失败")
		return
	}
	a.ok(c, http.StatusOK, updated)
}

func (a *API) systemCompatibility(c *gin.Context) {
	flags := map[string]bool{
		"G0_frozen":                 false,
		"G1_complete":               false,
		"F01_to_F12_complete":       false,
		"A01_to_A21_verified":       false,
		"external_digests_verified": false,
		"offline_verified":          false,
		"restore_verified":          false,
	}
	for _, candidate := range []string{
		os.Getenv("SAILLET_RELEASE_STATUS_FILE"),
		filepath.Join("deploy", "release-status.json"),
		filepath.Join("..", "deploy", "release-status.json"),
		filepath.Join("..", "..", "deploy", "release-status.json"),
	} {
		if strings.TrimSpace(candidate) == "" {
			continue
		}
		if b, err := readRegularDeliveryFile(candidate, 65536); err == nil {
			var parsed map[string]bool
			if json.Unmarshal(b, &parsed) == nil {
				flags = parsed
			}
			break
		}
	}

	entries := []domain.CompatibilityEntry{
		{
			Component:    "go",
			Category:     "toolchain",
			Version:      "1.27.4",
			Architecture: "darwin-arm64",
			Verification: "local_compilation_and_tests",
			Status:       "development_only_verified",
			Verified:     true,
			Notes:        "Verified on local development host only; target Linux release builds require independent verification",
		},
		{
			Component: "node",
			Category:  "toolchain",
			Version:   "24.14.1",
			Status:    "development_only",
			Verified:  false,
			Notes:     "Frontend build toolchain in local development environment",
		},
		{
			Component:    "git",
			Category:     "toolchain",
			Version:      "2.53.0",
			Verification: "native_bare_repository_recovery_test",
			Status:       "development_only_verified",
			Verified:     true,
			Notes:        "Native bare repository recovery and git fsck tested locally",
		},
		{
			Component:    "frontend",
			Category:     "lockfile",
			Digest:       "5d741eedd3f07966101049aa6898068bbbb1682b7ef8442642ff27162ee7b8e6",
			Verification: "npm_lockfile_per_package_sha512",
			Status:       "lockfile_pinned",
			Verified:     true,
			Notes:        "web/package-lock.json pinned",
		},
		{
			Component:    "backend",
			Category:     "lockfile",
			Digest:       "fb7356d16aedd45dfc44a2239b15196d78553109e403507e514aa11a797e19a3",
			Verification: "go_module_h1_checksums",
			Status:       "lockfile_pinned",
			Verified:     true,
			Notes:        "go.sum pinned",
		},
		{Component: "postgres", Category: "external_component", TargetMajor: "16", Status: "pending_integration", Verified: false, Notes: "Requires live PostgreSQL 16 instance verification"},
		{Component: "zot", Category: "external_component", InitialBaseline: "2.1.23", Status: "pending_integration", Verified: false, Notes: "Requires live Zot OCI registry digest and auth verification"},
		{Component: "buildkit", Category: "external_component", Status: "pending_integration", Verified: false, Notes: "Requires live BuildKit verification"},
		{Component: "docker", Category: "external_component", Status: "pending_integration", Verified: false, Notes: "Requires live Docker daemon verification"},
		{Component: "k3s", Category: "external_component", Status: "pending_integration", Verified: false, Notes: "Requires live K3s cluster verification"},
		{Component: "kubernetes", Category: "external_component", Status: "pending_integration", Verified: false, Notes: "Requires live Kubernetes cluster verification"},
		{Component: "calico", Category: "external_component", Status: "pending_integration", Verified: false, Notes: "Requires live CNI verification"},
		{Component: "traefik", Category: "external_component", Status: "pending_integration", Verified: false, Notes: "Requires live ingress verification"},
		{Component: "longhorn", Category: "external_component", Status: "pending_integration", Verified: false, Notes: "Requires live CSI storage verification"},
		{Component: "scanner", Category: "external_component", Status: "pending_integration", Verified: false, Notes: "Requires live vulnerability scanner verification"},
	}

	a.ok(c, http.StatusOK, gin.H{
		"release_status": "development_only",
		"flags":          flags,
		"sources": gin.H{
			"versions_lock":  "deploy/versions.lock.yaml",
			"release_status": "deploy/release-status.json",
		},
		"runtime": gin.H{
			"version":    buildinfo.Version,
			"commit":     buildinfo.Commit,
			"go_version": runtime.Version(),
			"os":         runtime.GOOS,
			"arch":       runtime.GOARCH,
		},
		"entries": entries,
	})
}

func readRegularDeliveryFile(path string, maxBytes int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	if info.Size() > maxBytes {
		return nil, errors.New("file too large")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > maxBytes {
		return nil, errors.New("file too large")
	}
	return b, nil
}
