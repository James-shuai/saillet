package application

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"gorm.io/gorm"
	"saillet/internal/domain"
	"saillet/internal/infrastructure"
	"saillet/migrations"
)

const (
	backupKeyNotice       = "Private keys, master keyring, and CA materials under <dataDir>/keys are intentionally excluded from unencrypted backups and must be backed up separately."
	maxDeliveryManifestSz = 16 * 1024 * 1024
)

// ActiveVersion returns the currently active master key version in the keyring.
func (k *SecretKeyring) ActiveVersion() string {
	if k == nil {
		return ""
	}
	return k.activeVersion
}

// CreatePlatformBackup creates a consistent platform backup into outDir while
// explicitly excluding all private key and CA material under <dataDir>/keys.
func CreatePlatformBackup(ctx context.Context, db *gorm.DB, dataDir, outDir string) (domain.BackupManifest, string, error) {
	if db == nil {
		return domain.BackupManifest{}, "", fmt.Errorf("database handle is required")
	}
	if strings.TrimSpace(dataDir) == "" || strings.TrimSpace(outDir) == "" {
		return domain.BackupManifest{}, "", fmt.Errorf("dataDir and outDir are required")
	}
	absDataDir, err := filepath.Abs(dataDir)
	if err != nil {
		return domain.BackupManifest{}, "", fmt.Errorf("invalid data directory: %w", err)
	}
	absOutDir, err := filepath.Abs(outDir)
	if err != nil {
		return domain.BackupManifest{}, "", fmt.Errorf("invalid output directory: %w", err)
	}
	if absOutDir == absDataDir || isSubPath(absOutDir, filepath.Join(absDataDir, "keys")) ||
		isSubPath(absOutDir, filepath.Join(absDataDir, "git", "repos")) ||
		isSubPath(absOutDir, filepath.Join(absDataDir, "runner-sources")) ||
		isSubPath(absOutDir, filepath.Join(absDataDir, "artifacts")) {
		return domain.BackupManifest{}, "", fmt.Errorf("backup output directory overlaps protected source or key directory")
	}
	if err := os.MkdirAll(absOutDir, 0700); err != nil {
		return domain.BackupManifest{}, "", fmt.Errorf("create backup output directory: %w", err)
	}
	if err := os.Chmod(absOutDir, 0700); err != nil {
		return domain.BackupManifest{}, "", fmt.Errorf("chmod backup output directory: %w", err)
	}

	manifest := domain.BackupManifest{
		FormatVersion:   1,
		CreatedAt:       time.Now().UTC(),
		DBDriver:        db.Dialector.Name(),
		KeysExcluded:    true,
		KeyBackupNotice: backupKeyNotice,
		Files:           []domain.BackupManifestFile{},
	}

	if manifest.DBDriver == "sqlite" {
		dbOutPath := filepath.Join(absOutDir, "database.db")
		if _, statErr := os.Lstat(dbOutPath); statErr == nil {
			return domain.BackupManifest{}, "", fmt.Errorf("backup target already contains database.db")
		}
		if err := snapshotSQLite(ctx, db, dbOutPath); err != nil {
			return domain.BackupManifest{}, "", fmt.Errorf("snapshot sqlite database: %w", err)
		}
		if err := os.Chmod(dbOutPath, 0600); err != nil {
			return domain.BackupManifest{}, "", err
		}
		sum, size, err := hashRegularFile(dbOutPath)
		if err != nil {
			return domain.BackupManifest{}, "", err
		}
		manifest.DatabaseSnapshot = "database.db"
		manifest.Files = append(manifest.Files, domain.BackupManifestFile{
			Path:      "database.db",
			SHA256:    sum,
			SizeBytes: size,
		})
	} else {
		manifest.DatabaseNotice = fmt.Sprintf("Non-SQLite database (%s): raw SQLite file copy skipped; take a logical dump externally", manifest.DBDriver)
	}

	dataSubdirs := []string{"git/repos", "runner-sources", "artifacts"}
	for _, sub := range dataSubdirs {
		srcRoot := filepath.Join(absDataDir, filepath.FromSlash(sub))
		info, err := os.Lstat(srcRoot)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return domain.BackupManifest{}, "", fmt.Errorf("inspect %s: %w", sub, err)
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return domain.BackupManifest{}, "", fmt.Errorf("invalid source directory %s", sub)
		}
		err = filepath.WalkDir(srcRoot, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if d.Type()&os.ModeSymlink != 0 {
				return fmt.Errorf("refusing symlink in backup source: %s", path)
			}
			relFromData, err := filepath.Rel(absDataDir, path)
			if err != nil {
				return err
			}
			slashRel := filepath.ToSlash(relFromData)
			if slashRel == "keys" || strings.HasPrefix(slashRel, "keys/") {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			dstPath := filepath.Join(absOutDir, "files", filepath.FromSlash(slashRel))
			if d.IsDir() {
				manifest.Dirs = append(manifest.Dirs, "files/"+slashRel)
				return os.MkdirAll(dstPath, 0700)
			}
			if !d.Type().IsRegular() {
				return fmt.Errorf("unsupported non-regular file in backup source: %s", slashRel)
			}
			sum, size, err := copyFileAndHash(path, dstPath)
			if err != nil {
				return err
			}
			manifest.Files = append(manifest.Files, domain.BackupManifestFile{
				Path:      "files/" + slashRel,
				SHA256:    sum,
				SizeBytes: size,
			})
			return nil
		})
		if err != nil {
			return domain.BackupManifest{}, "", err
		}
	}

	sort.Strings(manifest.Dirs)
	sort.Slice(manifest.Files, func(i, j int) bool {
		return manifest.Files[i].Path < manifest.Files[j].Path
	})
	var totalBytes int64
	for _, f := range manifest.Files {
		totalBytes += f.SizeBytes
	}
	manifest.FileCount = len(manifest.Files)
	manifest.SizeBytes = totalBytes

	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return domain.BackupManifest{}, "", err
	}
	manifestBytes = append(manifestBytes, '\n')
	manifestPath := filepath.Join(absOutDir, "backup-manifest.json")
	if err := writeFileAtomically(manifestPath, manifestBytes, 0600); err != nil {
		return domain.BackupManifest{}, "", err
	}
	manifestSum := sha256Hex(manifestBytes)
	return manifest, manifestSum, nil
}

// VerifyBackupDir checks the backup manifest and every referenced file digest/size
// without modifying any target directory.
func VerifyBackupDir(ctx context.Context, backupDir, expectedManifestSHA256 string) (domain.BackupManifest, string, error) {
	absBackupDir, err := filepath.Abs(backupDir)
	if err != nil {
		return domain.BackupManifest{}, "", fmt.Errorf("invalid backup directory: %w", err)
	}
	info, err := os.Lstat(absBackupDir)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return domain.BackupManifest{}, "", fmt.Errorf("backup directory is unavailable")
	}

	manifestPath := filepath.Join(absBackupDir, "backup-manifest.json")
	manifestBytes, err := readRegularFileBounded(manifestPath, maxDeliveryManifestSz)
	if err != nil {
		return domain.BackupManifest{}, "", fmt.Errorf("read backup-manifest.json: %w", err)
	}
	manifestSum := sha256Hex(manifestBytes)
	if expectedManifestSHA256 != "" && manifestSum != strings.ToLower(expectedManifestSHA256) {
		return domain.BackupManifest{}, "", fmt.Errorf("backup manifest sha256 mismatch")
	}

	var manifest domain.BackupManifest
	if err := decodeStrictJSON(manifestBytes, &manifest); err != nil {
		return domain.BackupManifest{}, "", fmt.Errorf("invalid backup-manifest.json: %w", err)
	}
	if manifest.FormatVersion != 1 || !manifest.KeysExcluded {
		return domain.BackupManifest{}, "", fmt.Errorf("invalid backup manifest metadata or key exclusion policy")
	}
	if manifest.FileCount != len(manifest.Files) {
		return domain.BackupManifest{}, "", fmt.Errorf("backup manifest file_count mismatch")
	}
	for _, dirEntry := range manifest.Dirs {
		if !isSafeRelativePath(dirEntry) || isKeyPath(dirEntry) || !strings.HasPrefix(dirEntry, "files/") {
			return domain.BackupManifest{}, "", fmt.Errorf("invalid backup directory entry: %s", dirEntry)
		}
	}

	seen := make(map[string]struct{}, len(manifest.Files))
	var totalBytes int64
	hasDBSnapshot := false
	for _, entry := range manifest.Files {
		if ctx.Err() != nil {
			return domain.BackupManifest{}, "", ctx.Err()
		}
		if !isSafeRelativePath(entry.Path) || isKeyPath(entry.Path) || !isValidSHA256Hex(entry.SHA256) || entry.SizeBytes < 0 {
			return domain.BackupManifest{}, "", fmt.Errorf("invalid backup file entry: %s", entry.Path)
		}
		if _, dup := seen[entry.Path]; dup {
			return domain.BackupManifest{}, "", fmt.Errorf("duplicate backup file entry: %s", entry.Path)
		}
		seen[entry.Path] = struct{}{}
		if manifest.DatabaseSnapshot != "" && entry.Path == manifest.DatabaseSnapshot {
			hasDBSnapshot = true
		}

		fullPath := filepath.Join(absBackupDir, filepath.FromSlash(entry.Path))
		if err := ensureNoSymlinkBetween(absBackupDir, fullPath); err != nil {
			return domain.BackupManifest{}, "", fmt.Errorf("unsafe backup file path %s: %w", entry.Path, err)
		}
		gotSum, gotSize, err := hashRegularFile(fullPath)
		if err != nil {
			return domain.BackupManifest{}, "", fmt.Errorf("verify backup file %s: %w", entry.Path, err)
		}
		if gotSize != entry.SizeBytes || gotSum != entry.SHA256 {
			return domain.BackupManifest{}, "", fmt.Errorf("backup integrity mismatch for %s", entry.Path)
		}
		totalBytes += gotSize
	}
	if totalBytes != manifest.SizeBytes {
		return domain.BackupManifest{}, "", fmt.Errorf("backup manifest size_bytes mismatch")
	}
	if manifest.DatabaseSnapshot != "" && !hasDBSnapshot {
		return domain.BackupManifest{}, "", fmt.Errorf("database snapshot missing from manifest files")
	}
	return manifest, manifestSum, nil
}

// VerifyAndRestoreBackup verifies every file in backupDir before touching targetDataDir,
// restores the database and data files, runs SQLite quick_check + schema verification,
// and runs `git fsck --full` on every restored bare Git repository.
func VerifyAndRestoreBackup(ctx context.Context, backupDir, targetDataDir string) (domain.BackupManifest, error) {
	if strings.TrimSpace(backupDir) == "" || strings.TrimSpace(targetDataDir) == "" {
		return domain.BackupManifest{}, fmt.Errorf("backupDir and targetDataDir are required")
	}
	manifest, _, err := VerifyBackupDir(ctx, backupDir, "")
	if err != nil {
		return domain.BackupManifest{}, err
	}

	absBackupDir, err := filepath.Abs(backupDir)
	if err != nil {
		return domain.BackupManifest{}, err
	}
	absTargetDir, err := filepath.Abs(targetDataDir)
	if err != nil {
		return domain.BackupManifest{}, err
	}
	if err := os.MkdirAll(absTargetDir, 0700); err != nil {
		return domain.BackupManifest{}, fmt.Errorf("create target data directory: %w", err)
	}
	if err := os.Chmod(absTargetDir, 0700); err != nil {
		return domain.BackupManifest{}, err
	}

	for _, dirEntry := range manifest.Dirs {
		if ctx.Err() != nil {
			return domain.BackupManifest{}, ctx.Err()
		}
		rel := strings.TrimPrefix(dirEntry, "files/")
		if !isSafeRelativePath(rel) || isKeyPath(rel) {
			return domain.BackupManifest{}, fmt.Errorf("unsafe restore directory: %s", dirEntry)
		}
		if err := os.MkdirAll(filepath.Join(absTargetDir, filepath.FromSlash(rel)), 0700); err != nil {
			return domain.BackupManifest{}, fmt.Errorf("restore directory %s: %w", rel, err)
		}
	}

	for _, entry := range manifest.Files {
		if ctx.Err() != nil {
			return domain.BackupManifest{}, ctx.Err()
		}
		if !strings.HasPrefix(entry.Path, "files/") {
			continue
		}
		rel := strings.TrimPrefix(entry.Path, "files/")
		if !isSafeRelativePath(rel) || isKeyPath(rel) {
			return domain.BackupManifest{}, fmt.Errorf("unsafe restore path: %s", entry.Path)
		}
		src := filepath.Join(absBackupDir, filepath.FromSlash(entry.Path))
		dst := filepath.Join(absTargetDir, filepath.FromSlash(rel))
		if _, _, err := copyFileAndHash(src, dst); err != nil {
			return domain.BackupManifest{}, fmt.Errorf("restore file %s: %w", rel, err)
		}
	}

	if manifest.DatabaseSnapshot != "" {
		srcDB := filepath.Join(absBackupDir, filepath.FromSlash(manifest.DatabaseSnapshot))
		dstDB := filepath.Join(absTargetDir, "saillet.db")
		_ = os.Remove(dstDB + "-wal")
		_ = os.Remove(dstDB + "-shm")
		if _, _, err := copyFileAndHash(srcDB, dstDB); err != nil {
			return domain.BackupManifest{}, fmt.Errorf("restore sqlite database: %w", err)
		}
		if err := os.Chmod(dstDB, 0600); err != nil {
			return domain.BackupManifest{}, err
		}
		restoredDB, err := infrastructure.Open("sqlite", dstDB)
		if err != nil {
			return domain.BackupManifest{}, fmt.Errorf("open restored sqlite database: %w", err)
		}
		sqlDB, sqlErr := restoredDB.DB()
		if sqlErr == nil {
			defer sqlDB.Close()
		}
		var checkResult string
		if err := restoredDB.WithContext(ctx).Raw("PRAGMA quick_check").Scan(&checkResult).Error; err != nil || checkResult != "ok" {
			return domain.BackupManifest{}, fmt.Errorf("restored sqlite PRAGMA quick_check failed")
		}
		if err := migrations.Verify(restoredDB, "sqlite"); err != nil {
			return domain.BackupManifest{}, fmt.Errorf("restored schema verification failed: %w", err)
		}
	}

	reposRoot := filepath.Join(absTargetDir, "git", "repos")
	if info, err := os.Lstat(reposRoot); err == nil && info.IsDir() {
		entries, err := os.ReadDir(reposRoot)
		if err != nil {
			return domain.BackupManifest{}, fmt.Errorf("list restored repositories: %w", err)
		}
		for _, entry := range entries {
			if !entry.IsDir() || !strings.HasSuffix(entry.Name(), ".git") {
				continue
			}
			repoPath := filepath.Join(reposRoot, entry.Name())
			if err := verifyGitRepoFsck(ctx, repoPath); err != nil {
				return domain.BackupManifest{}, fmt.Errorf("git fsck failed for %s: %w", entry.Name(), err)
			}
		}
	}

	return manifest, nil
}

// VerifyOfflinePackage validates the Ed25519 signature on offline-manifest.json,
// enforces target OS/architecture matching, and verifies SHA-256 and size for
// every listed payload file without allowing path traversal or symlink escapes.
func VerifyOfflinePackage(pkgDir, trustedPubKeyPEM, expectedOS, expectedArch string) (domain.OfflinePackageManifest, string, error) {
	if strings.TrimSpace(pkgDir) == "" {
		return domain.OfflinePackageManifest{}, "", fmt.Errorf("package directory is required")
	}
	pubKey, err := parseEd25519PublicKeyPEM(trustedPubKeyPEM)
	if err != nil {
		return domain.OfflinePackageManifest{}, "", err
	}

	absPkgDir, err := filepath.Abs(pkgDir)
	if err != nil {
		return domain.OfflinePackageManifest{}, "", fmt.Errorf("invalid package directory: %w", err)
	}
	dirInfo, err := os.Lstat(absPkgDir)
	if err != nil || !dirInfo.IsDir() || dirInfo.Mode()&os.ModeSymlink != 0 {
		return domain.OfflinePackageManifest{}, "", fmt.Errorf("offline package directory is unavailable")
	}

	manifestPath := filepath.Join(absPkgDir, "offline-manifest.json")
	sigPath := filepath.Join(absPkgDir, "offline-manifest.sig")
	manifestBytes, err := readRegularFileBounded(manifestPath, maxDeliveryManifestSz)
	if err != nil {
		return domain.OfflinePackageManifest{}, "", fmt.Errorf("read offline-manifest.json: %w", err)
	}
	sigRaw, err := readRegularFileBounded(sigPath, 4096)
	if err != nil {
		return domain.OfflinePackageManifest{}, "", fmt.Errorf("read offline-manifest.sig: %w", err)
	}
	sig, err := parseEd25519Signature(sigRaw)
	if err != nil {
		return domain.OfflinePackageManifest{}, "", err
	}
	if !ed25519.Verify(pubKey, manifestBytes, sig) {
		return domain.OfflinePackageManifest{}, "", fmt.Errorf("offline package signature verification failed")
	}

	var manifest domain.OfflinePackageManifest
	if err := decodeStrictJSON(manifestBytes, &manifest); err != nil {
		return domain.OfflinePackageManifest{}, "", fmt.Errorf("invalid offline-manifest.json: %w", err)
	}
	if manifest.FormatVersion != 1 || strings.TrimSpace(manifest.Name) == "" ||
		strings.TrimSpace(manifest.Version) == "" || strings.TrimSpace(manifest.OS) == "" ||
		strings.TrimSpace(manifest.Architecture) == "" {
		return domain.OfflinePackageManifest{}, "", fmt.Errorf("incomplete offline package manifest metadata")
	}
	if expectedOS != "" && manifest.OS != expectedOS {
		return domain.OfflinePackageManifest{}, "", fmt.Errorf("offline package OS mismatch: got %s, want %s", manifest.OS, expectedOS)
	}
	if expectedArch != "" && manifest.Architecture != expectedArch {
		return domain.OfflinePackageManifest{}, "", fmt.Errorf("offline package architecture mismatch: got %s, want %s", manifest.Architecture, expectedArch)
	}

	seen := make(map[string]struct{}, len(manifest.Files))
	for _, file := range manifest.Files {
		if !isSafeRelativePath(file.Path) || !isValidSHA256Hex(file.SHA256) || file.SizeBytes < 0 {
			return domain.OfflinePackageManifest{}, "", fmt.Errorf("invalid offline package file entry: %s", file.Path)
		}
		if _, dup := seen[file.Path]; dup {
			return domain.OfflinePackageManifest{}, "", fmt.Errorf("duplicate offline package file entry: %s", file.Path)
		}
		seen[file.Path] = struct{}{}

		fullPath := filepath.Join(absPkgDir, filepath.FromSlash(file.Path))
		if err := ensureNoSymlinkBetween(absPkgDir, fullPath); err != nil {
			return domain.OfflinePackageManifest{}, "", fmt.Errorf("unsafe offline package file path %s: %w", file.Path, err)
		}
		gotSum, gotSize, err := hashRegularFile(fullPath)
		if err != nil {
			return domain.OfflinePackageManifest{}, "", fmt.Errorf("verify offline package file %s: %w", file.Path, err)
		}
		if gotSize != file.SizeBytes || gotSum != file.SHA256 {
			return domain.OfflinePackageManifest{}, "", fmt.Errorf("offline package integrity mismatch for %s", file.Path)
		}
	}

	return manifest, sha256Hex(manifestBytes), nil
}

// ReencryptSecrets re-encrypts all encrypted secret records across supported tables
// from their current key version to vault.ActiveVersion() within tx, preserving exact AAD bindings.
func ReencryptSecrets(tx *gorm.DB, vault *SecretKeyring) (int, error) {
	if tx == nil || vault == nil || vault.ActiveVersion() == "" {
		return 0, ErrSecretUnavailable
	}
	activeVersion := vault.ActiveVersion()
	if _, ok := vault.keys[activeVersion]; !ok {
		return 0, ErrSecretUnavailable
	}

	total := 0

	if tx.Migrator().HasTable("external_credential_versions") && tx.Migrator().HasTable("external_credentials") {
		var versions []domain.ExternalCredentialVersion
		if err := tx.Where("key_version <> ?", activeVersion).Order("id").Find(&versions).Error; err != nil {
			return 0, err
		}
		for _, ver := range versions {
			var cred domain.ExternalCredential
			if err := tx.First(&cred, "id = ?", ver.CredentialID).Error; err != nil {
				return 0, err
			}
			purpose := cred.Provider + ":" + cred.Kind
			plain, err := vault.Open(cred.ProjectID, cred.ID, purpose, ver.Version, SecretEnvelope{
				KeyVersion: ver.KeyVersion,
				Nonce:      ver.Nonce,
				Ciphertext: ver.Ciphertext,
			})
			if err != nil {
				return 0, err
			}
			sealed, err := vault.Seal(cred.ProjectID, cred.ID, purpose, ver.Version, plain)
			plain.Secret = ""
			if err != nil {
				return 0, err
			}
			res := tx.Model(&domain.ExternalCredentialVersion{}).
				Where("id = ? AND key_version = ?", ver.ID, ver.KeyVersion).
				Updates(map[string]any{
					"key_version": sealed.KeyVersion,
					"nonce":       sealed.Nonce,
					"ciphertext":  sealed.Ciphertext,
				})
			if res.Error != nil {
				return 0, res.Error
			}
			if res.RowsAffected != 1 {
				return 0, fmt.Errorf("concurrent modification on external_credential_versions %s", ver.ID)
			}
			total++
		}
	}

	if tx.Migrator().HasTable("oidc_providers") {
		var providers []domain.OIDCProvider
		if err := tx.Where("secret_key_version <> '' AND secret_key_version <> ?", activeVersion).Order("id").Find(&providers).Error; err != nil {
			return 0, err
		}
		for _, p := range providers {
			if len(p.SecretCiphertext) == 0 {
				continue
			}
			plain, err := vault.Open("system", p.ID, "oidc.client_secret", p.Revision, SecretEnvelope{
				KeyVersion: p.SecretKeyVersion,
				Nonce:      p.SecretNonce,
				Ciphertext: p.SecretCiphertext,
			})
			if err != nil {
				return 0, err
			}
			sealed, err := vault.Seal("system", p.ID, "oidc.client_secret", p.Revision, plain)
			plain.Secret = ""
			if err != nil {
				return 0, err
			}
			res := tx.Model(&domain.OIDCProvider{}).
				Where("id = ? AND revision = ? AND secret_key_version = ?", p.ID, p.Revision, p.SecretKeyVersion).
				Updates(map[string]any{
					"secret_key_version": sealed.KeyVersion,
					"secret_nonce":       sealed.Nonce,
					"secret_ciphertext":  sealed.Ciphertext,
				})
			if res.Error != nil {
				return 0, res.Error
			}
			if res.RowsAffected != 1 {
				return 0, fmt.Errorf("concurrent modification on oidc_providers %s", p.ID)
			}
			total++
		}
	}

	if tx.Migrator().HasTable("secret_versions") {
		type secretVersionRow struct {
			ID         string
			ProjectID  string
			Version    int64
			KeyVersion string
			Nonce      []byte
			Ciphertext []byte
		}
		var rows []secretVersionRow
		if err := tx.Table("secret_versions").
			Select("id, project_id, version, key_version, nonce, ciphertext").
			Where("key_version <> '' AND key_version <> ?", activeVersion).
			Order("id").
			Find(&rows).Error; err != nil {
			return 0, err
		}
		for _, row := range rows {
			if len(row.Ciphertext) == 0 {
				continue
			}
			plain, err := vault.Open(row.ProjectID, row.ID, "secret_version", row.Version, SecretEnvelope{
				KeyVersion: row.KeyVersion,
				Nonce:      row.Nonce,
				Ciphertext: row.Ciphertext,
			})
			if err != nil {
				return 0, err
			}
			sealed, err := vault.Seal(row.ProjectID, row.ID, "secret_version", row.Version, plain)
			plain.Secret = ""
			if err != nil {
				return 0, err
			}
			res := tx.Table("secret_versions").
				Where("id = ? AND key_version = ?", row.ID, row.KeyVersion).
				Updates(map[string]any{
					"key_version": sealed.KeyVersion,
					"nonce":       sealed.Nonce,
					"ciphertext":  sealed.Ciphertext,
				})
			if res.Error != nil {
				return 0, res.Error
			}
			if res.RowsAffected != 1 {
				return 0, fmt.Errorf("concurrent modification on secret_versions %s", row.ID)
			}
			total++
		}
	}

	if tx.Migrator().HasTable("webhook_registrations") {
		var regs []domain.WebhookRegistration
		if err := tx.Where("secret_key_version <> '' AND secret_key_version <> ?", activeVersion).Order("id").Find(&regs).Error; err != nil {
			return 0, err
		}
		for _, reg := range regs {
			if len(reg.SecretCiphertext) == 0 {
				continue
			}
			plain, err := vault.Open(reg.ProjectID, reg.ID, "webhook.secret", reg.SecretVersion, SecretEnvelope{
				KeyVersion: reg.SecretKeyVersion,
				Nonce:      reg.SecretNonce,
				Ciphertext: reg.SecretCiphertext,
			})
			if err != nil {
				return 0, err
			}
			sealed, err := vault.Seal(reg.ProjectID, reg.ID, "webhook.secret", reg.SecretVersion, plain)
			plain.Secret = ""
			if err != nil {
				return 0, err
			}
			res := tx.Model(&domain.WebhookRegistration{}).
				Where("id = ? AND secret_version = ? AND secret_key_version = ?", reg.ID, reg.SecretVersion, reg.SecretKeyVersion).
				Updates(map[string]any{
					"secret_key_version": sealed.KeyVersion,
					"secret_nonce":       sealed.Nonce,
					"secret_ciphertext":  sealed.Ciphertext,
				})
			if res.Error != nil {
				return 0, res.Error
			}
			if res.RowsAffected != 1 {
				return 0, fmt.Errorf("concurrent modification on webhook_registrations %s", reg.ID)
			}
			total++
		}
	}

	return total, nil
}

func snapshotSQLite(ctx context.Context, db *gorm.DB, dbOutPath string) error {
	err := db.WithContext(ctx).Exec("VACUUM INTO ?", dbOutPath).Error
	if err == nil {
		return nil
	}
	if !strings.Contains(err.Error(), "within a transaction") {
		return err
	}
	// When called inside a GORM transaction (such as API.mutate), SQLite refuses
	// VACUUM inside the active transaction; open a temporary WAL reader to snapshot.
	type dbListRow struct {
		Seq  int
		Name string
		File string
	}
	var list []dbListRow
	if qErr := db.WithContext(ctx).Raw("PRAGMA database_list").Scan(&list).Error; qErr != nil {
		return qErr
	}
	var sourcePath string
	for _, row := range list {
		if row.Name == "main" {
			sourcePath = row.File
			break
		}
	}
	if sourcePath == "" {
		return err
	}
	snapDB, openErr := infrastructure.Open("sqlite", sourcePath)
	if openErr != nil {
		return openErr
	}
	if sqlDB, dbErr := snapDB.DB(); dbErr == nil {
		defer sqlDB.Close()
	}
	return snapDB.WithContext(ctx).Exec("VACUUM INTO ?", dbOutPath).Error
}

func verifyGitRepoFsck(ctx context.Context, repoPath string) error {
	runCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(runCtx, "git", "--git-dir="+repoPath, "fsck", "--full")
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(entry, "GIT_") {
			cmd.Env = append(cmd.Env, entry)
		}
	}
	cmd.Env = append(cmd.Env, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_TERMINAL_PROMPT=0")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func parseEd25519PublicKeyPEM(pemText string) (ed25519.PublicKey, error) {
	trimmed := strings.TrimSpace(pemText)
	if trimmed == "" {
		return nil, fmt.Errorf("trusted public key PEM is required")
	}
	block, rest := pem.Decode([]byte(trimmed))
	if block == nil || block.Type != "PUBLIC KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, fmt.Errorf("invalid Ed25519 public key PEM")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse public key: %w", err)
	}
	pub, ok := parsed.(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("trusted public key must be Ed25519")
	}
	return pub, nil
}

func parseEd25519Signature(raw []byte) ([]byte, error) {
	if len(raw) == ed25519.SignatureSize {
		return raw, nil
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(decoded) != ed25519.SignatureSize {
		return nil, fmt.Errorf("invalid Ed25519 signature encoding or length")
	}
	return decoded, nil
}

func decodeStrictJSON(b []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return fmt.Errorf("unexpected trailing JSON data")
	}
	return nil
}

func isSubPath(path, parent string) bool {
	rel, err := filepath.Rel(parent, path)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

func isSafeRelativePath(p string) bool {
	if p == "" || p == "." || strings.HasPrefix(p, "/") || strings.Contains(p, "\\") || strings.ContainsRune(p, 0) {
		return false
	}
	clean := filepath.ToSlash(filepath.Clean(filepath.FromSlash(p)))
	if clean != p || clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return false
	}
	for _, seg := range strings.Split(clean, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

func isKeyPath(p string) bool {
	return p == "keys" || strings.HasPrefix(p, "keys/") || strings.HasPrefix(p, "files/keys/") || p == "files/keys"
}

func isValidSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func ensureNoSymlinkBetween(rootDir, targetPath string) error {
	rel, err := filepath.Rel(rootDir, targetPath)
	if err != nil {
		return err
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("path escapes root")
	}
	cur := rootDir
	for _, part := range strings.Split(filepath.ToSlash(rel), "/") {
		if part == "" || part == "." {
			continue
		}
		cur = filepath.Join(cur, part)
		info, err := os.Lstat(cur)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlink not allowed: %s", part)
		}
	}
	return nil
}

func readRegularFileBounded(path string, maxBytes int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file")
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("file exceeds maximum allowed size")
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
		return nil, fmt.Errorf("file exceeds maximum allowed size")
	}
	return b, nil
}

func hashRegularFile(path string) (string, int64, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return "", 0, err
	}
	if !info.Mode().IsRegular() {
		return "", 0, fmt.Errorf("not a regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func copyFileAndHash(srcPath, dstPath string) (string, int64, error) {
	info, err := os.Lstat(srcPath)
	if err != nil {
		return "", 0, err
	}
	if !info.Mode().IsRegular() {
		return "", 0, fmt.Errorf("source is not a regular file")
	}
	if err := os.MkdirAll(filepath.Dir(dstPath), 0700); err != nil {
		return "", 0, err
	}
	src, err := os.Open(srcPath)
	if err != nil {
		return "", 0, err
	}
	defer src.Close()

	mode := os.FileMode(0600)
	if info.Mode().Perm()&0100 != 0 {
		mode = 0700
	}
	tmp, err := os.OpenFile(dstPath+".tmp", os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return "", 0, err
	}
	tmpPath := tmp.Name()
	success := false
	defer func() {
		tmp.Close()
		if !success {
			_ = os.Remove(tmpPath)
		}
	}()

	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), src)
	if err != nil {
		return "", 0, err
	}
	if err := tmp.Sync(); err != nil {
		return "", 0, err
	}
	if err := tmp.Close(); err != nil {
		return "", 0, err
	}
	if err := os.Rename(tmpPath, dstPath); err != nil {
		return "", 0, err
	}
	success = true
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func writeFileAtomically(path string, data []byte, mode os.FileMode) error {
	tmpPath := path + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	success := false
	defer func() {
		f.Close()
		if !success {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	success = true
	return nil
}
