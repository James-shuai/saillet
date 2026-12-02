package application

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
	"saillet/internal/domain"
	"saillet/internal/infrastructure"
	"saillet/migrations"
)

func setupDeliveryTestDB(t *testing.T, dbPath string) *gorm.DB {
	t.Helper()
	db, err := infrastructure.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	if err := migrations.Apply(db, "sqlite"); err != nil {
		t.Fatal(err)
	}
	return db
}

func createBareRepoWithCommit(t *testing.T, dataDir, repoID string) string {
	t.Helper()
	repoPath, err := RepositoryPath(dataDir, repoID)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(repoPath), 0700); err != nil {
		t.Fatal(err)
	}
	runGit := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		if dir != "" {
			cmd.Dir = dir
		}
		cmd.Env = append(os.Environ(),
			"GIT_CONFIG_NOSYSTEM=1",
			"GIT_CONFIG_GLOBAL=/dev/null",
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v: %s", args, err, string(out))
		}
	}
	runGit("", "init", "--bare", "--initial-branch=main", repoPath)

	work := filepath.Join(t.TempDir(), "work")
	runGit("", "init", "--initial-branch=main", work)
	if err := os.WriteFile(filepath.Join(work, "README.md"), []byte("hello saillet\n"), 0600); err != nil {
		t.Fatal(err)
	}
	runGit(work, "add", "README.md")
	runGit(work, "commit", "-m", "initial commit")
	runGit(work, "remote", "add", "origin", repoPath)
	runGit(work, "push", "origin", "main")
	return repoPath
}

func TestCreateVerifyAndRestorePlatformBackup(t *testing.T) {
	dataDir := t.TempDir()
	dbPath := filepath.Join(dataDir, "saillet.db")
	db := setupDeliveryTestDB(t, dbPath)

	// Seed a user, project, and bare repository.
	now := time.Now().UTC()
	u := domain.User{
		ID:           uuid.NewString(),
		Username:     "admin",
		DisplayName:  "Admin",
		PasswordHash: PasswordHash("AdminPassword_123"),
		Role:         "system_admin",
		Status:       "active",
		CreatedAt:    now,
	}
	if err := db.Create(&u).Error; err != nil {
		t.Fatal(err)
	}
	p := domain.Project{
		ID:        uuid.NewString(),
		Name:      "Core",
		Slug:      "core",
		Revision:  1,
		CreatedAt: now,
	}
	if err := db.Create(&p).Error; err != nil {
		t.Fatal(err)
	}
	repoID := uuid.NewString()
	createBareRepoWithCommit(t, dataDir, repoID)

	// Seed runner-sources, artifacts, and sensitive keys under <dataDir>/keys/.
	if err := os.MkdirAll(filepath.Join(dataDir, "runner-sources"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "runner-sources", "snap.tar.zst"), []byte("source-archive"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dataDir, "artifacts"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "artifacts", "build.oci"), []byte("artifact-payload"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dataDir, "keys"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "keys", "master-keyring.json"), []byte("TOP-SECRET-KEY"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "keys", "ssh_host_ed25519.pem"), []byte("TOP-SECRET-SSH"), 0600); err != nil {
		t.Fatal(err)
	}

	backupDir := filepath.Join(t.TempDir(), "backup-out")
	manifest, manifestSHA, err := CreatePlatformBackup(context.Background(), db, dataDir, backupDir)
	if err != nil {
		t.Fatalf("CreatePlatformBackup failed: %v", err)
	}
	if !manifest.KeysExcluded || manifest.KeyBackupNotice == "" || manifestSHA == "" {
		t.Fatalf("unexpected manifest metadata: %+v sha=%q", manifest, manifestSHA)
	}
	if manifest.DatabaseSnapshot != "database.db" {
		t.Fatalf("expected database.db snapshot, got %q", manifest.DatabaseSnapshot)
	}
	if _, err := os.Stat(filepath.Join(backupDir, "files", "keys")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("keys directory must never be backed up, got err=%v", err)
	}
	for _, f := range manifest.Files {
		if strings.Contains(f.Path, "keys/") || strings.Contains(f.Path, "master-keyring") {
			t.Fatalf("key file leaked into backup manifest: %s", f.Path)
		}
	}

	// Restore into a brand-new target directory and verify DB + schema + git fsck.
	restoreDir := filepath.Join(t.TempDir(), "restored")
	restoredManifest, err := VerifyAndRestoreBackup(context.Background(), backupDir, restoreDir)
	if err != nil {
		t.Fatalf("VerifyAndRestoreBackup failed: %v", err)
	}
	if restoredManifest.FileCount != manifest.FileCount {
		t.Fatalf("file count mismatch: got %d want %d", restoredManifest.FileCount, manifest.FileCount)
	}
	if _, err := os.Stat(filepath.Join(restoreDir, "artifacts", "build.oci")); err != nil {
		t.Fatalf("restored artifact missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(restoreDir, "runner-sources", "snap.tar.zst")); err != nil {
		t.Fatalf("restored runner source missing: %v", err)
	}

	// Verify restored DB contains our user & project.
	restoredDB, err := infrastructure.Open("sqlite", filepath.Join(restoreDir, "saillet.db"))
	if err != nil {
		t.Fatal(err)
	}
	rc, _ := restoredDB.DB()
	defer rc.Close()
	var gotProject domain.Project
	if err := restoredDB.First(&gotProject, "id = ?", p.ID).Error; err != nil {
		t.Fatalf("restored project missing: %v", err)
	}

	// Tamper fail-closed test: corrupt artifact in backup and ensure targetDir is NOT modified.
	tamperedTarget := filepath.Join(t.TempDir(), "should-remain-empty")
	if err := os.WriteFile(filepath.Join(backupDir, "files", "artifacts", "build.oci"), []byte("TAMPERED-PAYLOAD"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyAndRestoreBackup(context.Background(), backupDir, tamperedTarget); err == nil {
		t.Fatal("expected tamper failure")
	}
	if _, err := os.Stat(tamperedTarget); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("target directory should not be created/modified on failed verification, got err=%v", err)
	}

	// Tamper with database.db as well.
	dbTamperBackup := filepath.Join(t.TempDir(), "backup-db-tamper")
	if _, _, err := CreatePlatformBackup(context.Background(), db, dataDir, dbTamperBackup); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dbTamperBackup, "database.db"), []byte("corrupted"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyAndRestoreBackup(context.Background(), dbTamperBackup, tamperedTarget); err == nil {
		t.Fatal("expected database.db tamper failure")
	}
}

func TestVerifyOfflinePackage(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki}))

	makePkg := func(t *testing.T, mutateManifest func(*domain.OfflinePackageManifest), rawSig bool) (string, string) {
		t.Helper()
		dir := t.TempDir()
		payloadDir := filepath.Join(dir, "bin")
		if err := os.MkdirAll(payloadDir, 0700); err != nil {
			t.Fatal(err)
		}
		payload := []byte("#!/bin/sh\necho saillet\n")
		payloadPath := filepath.Join(payloadDir, "saillet")
		if err := os.WriteFile(payloadPath, payload, 0700); err != nil {
			t.Fatal(err)
		}
		sum, size, err := hashRegularFile(payloadPath)
		if err != nil {
			t.Fatal(err)
		}
		manifest := domain.OfflinePackageManifest{
			FormatVersion: 1,
			Name:          "saillet-bundle",
			Version:       "0.1.0",
			OS:            "linux",
			Architecture:  "amd64",
			CreatedAt:     time.Now().UTC(),
			Files: []domain.OfflinePackageFile{
				{Path: "bin/saillet", SHA256: sum, SizeBytes: size, Executable: true},
			},
		}
		if mutateManifest != nil {
			mutateManifest(&manifest)
		}
		manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "offline-manifest.json"), manifestBytes, 0600); err != nil {
			t.Fatal(err)
		}
		sig := ed25519.Sign(priv, manifestBytes)
		if rawSig {
			if err := os.WriteFile(filepath.Join(dir, "offline-manifest.sig"), sig, 0600); err != nil {
				t.Fatal(err)
			}
		} else {
			if err := os.WriteFile(filepath.Join(dir, "offline-manifest.sig"), []byte(base64.StdEncoding.EncodeToString(sig)+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		return dir, pubPEM
	}

	// Valid base64-signed package
	pkgDir, pemKey := makePkg(t, nil, false)
	m, sha, err := VerifyOfflinePackage(pkgDir, pemKey, "linux", "amd64")
	if err != nil || m.Name != "saillet-bundle" || sha == "" {
		t.Fatalf("expected valid offline package, got err=%v m=%+v", err, m)
	}

	// Valid raw 64-byte signature
	rawPkgDir, _ := makePkg(t, nil, true)
	if _, _, err := VerifyOfflinePackage(rawPkgDir, pemKey, "linux", "amd64"); err != nil {
		t.Fatalf("expected valid raw sig offline package, got err=%v", err)
	}

	// Wrong architecture / OS
	if _, _, err := VerifyOfflinePackage(pkgDir, pemKey, "linux", "arm64"); err == nil {
		t.Fatal("expected architecture mismatch failure")
	}
	if _, _, err := VerifyOfflinePackage(pkgDir, pemKey, "darwin", "amd64"); err == nil {
		t.Fatal("expected OS mismatch failure")
	}

	// Bad signature
	badSigDir, _ := makePkg(t, nil, false)
	if err := os.WriteFile(filepath.Join(badSigDir, "offline-manifest.sig"), []byte(base64.StdEncoding.EncodeToString(make([]byte, 64))), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := VerifyOfflinePackage(badSigDir, pemKey, "linux", "amd64"); err == nil {
		t.Fatal("expected bad signature failure")
	}

	// Tampered payload
	tamperDir, _ := makePkg(t, nil, false)
	if err := os.WriteFile(filepath.Join(tamperDir, "bin", "saillet"), []byte("evil-binary-payload-size"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, _, err := VerifyOfflinePackage(tamperDir, pemKey, "linux", "amd64"); err == nil {
		t.Fatal("expected tampered payload failure")
	}

	// Path traversal in signed manifest
	travDir, _ := makePkg(t, func(m *domain.OfflinePackageManifest) {
		m.Files[0].Path = "../escape"
	}, false)
	if _, _, err := VerifyOfflinePackage(travDir, pemKey, "linux", "amd64"); err == nil {
		t.Fatal("expected path traversal rejection")
	}
}

func TestReencryptSecretsAcrossVersionsAndTables(t *testing.T) {
	db := setupDeliveryTestDB(t, filepath.Join(t.TempDir(), "reencrypt.db"))
	now := time.Now().UTC()

	// Initialize keyring v1
	keyPath := filepath.Join(t.TempDir(), "master-keyring.json")
	if err := InitSecretKeyring(keyPath); err != nil {
		t.Fatal(err)
	}
	v1Ring, err := LoadSecretKeyring(keyPath)
	if err != nil {
		t.Fatal(err)
	}

	// Seed user and project
	u := domain.User{ID: uuid.NewString(), Username: "admin", DisplayName: "Admin", PasswordHash: PasswordHash("AdminPassword_123"), Role: "system_admin", Status: "active", CreatedAt: now}
	p := domain.Project{ID: uuid.NewString(), Name: "App", Slug: "app", Revision: 1, CreatedAt: now}
	if err := db.Create(&u).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&p).Error; err != nil {
		t.Fatal(err)
	}

	// 1. External credential encrypted with v1
	cred := domain.ExternalCredential{
		ID: uuid.NewString(), ProjectID: p.ID, Name: "gh", Provider: "github", Kind: "http_token",
		Username: "bot", Revision: 1, CurrentVersion: 1, CreatedAt: now, UpdatedAt: now,
	}
	credEnv, err := v1Ring.Seal(p.ID, cred.ID, "github:http_token", 1, SecretValue{Username: "bot", Secret: "ext-secret-v1"})
	if err != nil {
		t.Fatal(err)
	}
	credVer := domain.ExternalCredentialVersion{
		ID: uuid.NewString(), CredentialID: cred.ID, Version: 1,
		KeyVersion: credEnv.KeyVersion, Nonce: credEnv.Nonce, Ciphertext: credEnv.Ciphertext, CreatedAt: now,
	}
	if err := db.Create(&cred).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&credVer).Error; err != nil {
		t.Fatal(err)
	}

	// 2. OIDC provider encrypted with v1
	oidcProv := domain.OIDCProvider{
		ID: uuid.NewString(), Name: "Corp OIDC", Issuer: "https://idp.example.com",
		AuthURL: "https://idp.example.com/auth", TokenURL: "https://idp.example.com/token", JWKSURL: "https://idp.example.com/jwks",
		ClientID: "saillet-client", Scopes: "openid profile", Status: "active", Revision: 1, CreatedAt: now, UpdatedAt: now,
	}
	oidcEnv, err := v1Ring.Seal("system", oidcProv.ID, "oidc.client_secret", oidcProv.Revision, SecretValue{Username: oidcProv.ClientID, Secret: "oidc-secret-v1"})
	if err != nil {
		t.Fatal(err)
	}
	oidcProv.SecretKeyVersion = oidcEnv.KeyVersion
	oidcProv.SecretNonce = oidcEnv.Nonce
	oidcProv.SecretCiphertext = oidcEnv.Ciphertext
	if err := db.Create(&oidcProv).Error; err != nil {
		t.Fatal(err)
	}

	// 3. Webhook registration encrypted with v1
	whID := uuid.NewString()
	whEnv, err := v1Ring.Seal(p.ID, whID, "webhook.secret", 1, SecretValue{Secret: "webhook-secret-v1"})
	if err != nil {
		t.Fatal(err)
	}
	wh := domain.WebhookRegistration{
		ID: whID, ProjectID: p.ID, Provider: "github", SecretKeyVersion: whEnv.KeyVersion,
		SecretNonce: whEnv.Nonce, SecretCiphertext: whEnv.Ciphertext, SecretVersion: 1,
		Status: "active", CreatedBy: u.ID, CreatedAt: now,
	}
	if err := db.Create(&wh).Error; err != nil {
		t.Fatal(err)
	}

	// 4. secret_versions table encrypted with v1
	svID := uuid.NewString()
	svEnv, err := v1Ring.Seal(p.ID, svID, "secret_version", 1, SecretValue{Secret: "app-secret-v1"})
	if err != nil {
		t.Fatal(err)
	}
	sv := domain.SecretVersion{
		ID:          svID,
		ProjectID:   p.ID,
		Name:        "db-pass",
		Version:     1,
		KeyVersion:  svEnv.KeyVersion,
		Nonce:       svEnv.Nonce,
		Ciphertext:  svEnv.Ciphertext,
		ContentHash: Hash("app-secret-v1"),
		CreatedBy:   u.ID,
		CreatedAt:   now,
	}
	if err := db.Create(&sv).Error; err != nil {
		t.Fatal(err)
	}

	// Nil vault must fail closed
	if _, err := ReencryptSecrets(db, nil); !errors.Is(err, ErrSecretUnavailable) {
		t.Fatalf("expected ErrSecretUnavailable on nil vault, got %v", err)
	}

	// Rotate keyring: add v2 as active while keeping v1 for decryption.
	v2Key := make([]byte, 32)
	if _, err := rand.Read(v2Key); err != nil {
		t.Fatal(err)
	}
	rotatedRing := &SecretKeyring{
		activeVersion: "v2",
		keys: map[string][]byte{
			"v1": v1Ring.keys["v1"],
			"v2": v2Key,
		},
	}

	var count int
	if err := db.Transaction(func(tx *gorm.DB) error {
		var rErr error
		count, rErr = ReencryptSecrets(tx, rotatedRing)
		return rErr
	}); err != nil {
		t.Fatalf("ReencryptSecrets failed: %v", err)
	}
	if count != 4 {
		t.Fatalf("expected 4 re-encrypted records, got %d", count)
	}

	// Second run must be idempotent (0 records updated).
	if err := db.Transaction(func(tx *gorm.DB) error {
		var rErr error
		count, rErr = ReencryptSecrets(tx, rotatedRing)
		return rErr
	}); err != nil {
		t.Fatalf("second ReencryptSecrets failed: %v", err)
	}
	if count != 0 {
		t.Fatalf("expected 0 records on idempotent re-run, got %d", count)
	}

	// Build a v2-only keyring (v1 retired) and verify all 4 secrets decrypt cleanly!
	v2OnlyRing := &SecretKeyring{
		activeVersion: "v2",
		keys:          map[string][]byte{"v2": v2Key},
	}

	gotExt, err := DecryptExternalCredential(db, v2OnlyRing, cred.ID, p.ID, "github")
	if err != nil || gotExt.Secret != "ext-secret-v1" || gotExt.Username != "bot" {
		t.Fatalf("external credential failed after v1 retirement: %+v err=%v", gotExt, err)
	}

	var gotOIDC domain.OIDCProvider
	if err := db.First(&gotOIDC, "id = ?", oidcProv.ID).Error; err != nil {
		t.Fatal(err)
	}
	if gotOIDC.SecretKeyVersion != "v2" {
		t.Fatalf("expected oidc SecretKeyVersion=v2, got %s", gotOIDC.SecretKeyVersion)
	}
	gotOIDCVal, err := v2OnlyRing.Open("system", gotOIDC.ID, "oidc.client_secret", gotOIDC.Revision, SecretEnvelope{
		KeyVersion: gotOIDC.SecretKeyVersion, Nonce: gotOIDC.SecretNonce, Ciphertext: gotOIDC.SecretCiphertext,
	})
	if err != nil || gotOIDCVal.Secret != "oidc-secret-v1" {
		t.Fatalf("oidc secret failed after v1 retirement: %+v err=%v", gotOIDCVal, err)
	}

	var gotWH domain.WebhookRegistration
	if err := db.First(&gotWH, "id = ?", wh.ID).Error; err != nil {
		t.Fatal(err)
	}
	if gotWH.SecretKeyVersion != "v2" {
		t.Fatalf("expected webhook SecretKeyVersion=v2, got %s", gotWH.SecretKeyVersion)
	}
	gotWHVal, err := v2OnlyRing.Open(gotWH.ProjectID, gotWH.ID, "webhook.secret", gotWH.SecretVersion, SecretEnvelope{
		KeyVersion: gotWH.SecretKeyVersion, Nonce: gotWH.SecretNonce, Ciphertext: gotWH.SecretCiphertext,
	})
	if err != nil || gotWHVal.Secret != "webhook-secret-v1" {
		t.Fatalf("webhook secret failed after v1 retirement: %+v err=%v", gotWHVal, err)
	}

	var gotSV struct {
		KeyVersion string
		Nonce      []byte
		Ciphertext []byte
	}
	if err := db.Table("secret_versions").Where("id = ?", svID).First(&gotSV).Error; err != nil {
		t.Fatal(err)
	}
	if gotSV.KeyVersion != "v2" {
		t.Fatalf("expected secret_versions KeyVersion=v2, got %s", gotSV.KeyVersion)
	}
	gotSVVal, err := v2OnlyRing.Open(p.ID, svID, "secret_version", 1, SecretEnvelope{
		KeyVersion: gotSV.KeyVersion, Nonce: gotSV.Nonce, Ciphertext: gotSV.Ciphertext,
	})
	if err != nil || gotSVVal.Secret != "app-secret-v1" {
		t.Fatalf("secret_versions failed after v1 retirement: %+v err=%v", gotSVVal, err)
	}
}
