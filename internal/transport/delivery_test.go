package transport

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"saillet/internal/application"
	"saillet/internal/domain"
	"saillet/internal/infrastructure"
	"saillet/migrations"
)

func setupDeliveryHarness(t *testing.T) (*harness, *API) {
	t.Helper()
	dir := t.TempDir()
	db, err := infrastructure.Open("sqlite", filepath.Join(dir, "saillet.db"))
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
	requestKey, err := application.LoadRequestHashKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	en, err := application.NewEnforcer()
	if err != nil {
		t.Fatal(err)
	}
	admin := domain.User{
		ID:           uuid.NewString(),
		Username:     "admin",
		DisplayName:  "Admin",
		PasswordHash: application.PasswordHash("InitialPassword_123"),
		Role:         "system_admin",
		Status:       "active",
		CreatedAt:    time.Now().UTC(),
	}
	if err := db.Create(&admin).Error; err != nil {
		t.Fatal(err)
	}

	a := &API{
		RequestHashKey: requestKey,
		DB:             db,
		Enforcer:       en,
		DataDir:        dir,
		PublicURL:      "http://localhost:8080",
		failures:       map[string]failure{},
		dummyHash:      application.PasswordHash(application.Token()),
	}

	gin.SetMode(gin.ReleaseMode)
	r := gin.New()
	r.Use(gin.Recovery(), func(c *gin.Context) {
		c.Set("request_id", uuid.NewString())
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 65536)
		c.Next()
	})
	api := r.Group("/api/v1")
	api.Use(a.origin)
	api.POST("/auth/login", a.login)
	auth := api.Group("")
	auth.Use(a.session)
	a.registerDeliveryRoutes(auth)

	h := &harness{t: t, db: db, handler: r, dir: dir, user: admin}
	h.login("admin", "InitialPassword_123")
	return h, a
}

func seedTestBareRepo(t *testing.T, dataDir string) {
	t.Helper()
	repoPath, err := application.RepositoryPath(dataDir, uuid.NewString())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(repoPath), 0700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("git", "init", "--bare", "--initial-branch=main", repoPath)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git init failed: %v: %s", err, string(out))
	}
}

func TestDeliveryBackupLifecycleAndRBAC(t *testing.T) {
	h, _ := setupDeliveryHarness(t)

	// Seed a bare repo, artifact, and key file (keys must be excluded!).
	seedTestBareRepo(t, h.dir)
	if err := os.MkdirAll(filepath.Join(h.dir, "artifacts"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(h.dir, "artifacts", "sample.tar"), []byte("artifact-data"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(h.dir, "keys"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(h.dir, "keys", "master-keyring.json"), []byte("secret-material"), 0600); err != nil {
		t.Fatal(err)
	}

	// Create backup as system_admin with idempotency key.
	status, out, headers := h.send("POST", "/api/v1/backups", map[string]any{"kind": "manual"}, "backup-create-key-1", nil)
	if status != 201 {
		t.Fatalf("create backup status=%d out=%v", status, out)
	}
	rec := data(out)
	backupID := rec["id"].(string)
	outDir := rec["output_dir"].(string)
	if !strings.HasPrefix(outDir, filepath.Join(h.dir, "backups", "manual-")) {
		t.Fatalf("unexpected output_dir: %s", outDir)
	}
	if rec["keys_excluded"] != true || rec["status"] != "succeeded" {
		t.Fatalf("unexpected backup record: %v", rec)
	}
	if _, err := os.Stat(filepath.Join(outDir, "files", "keys")); !os.IsNotExist(err) {
		t.Fatalf("keys directory leaked into backup: %v", err)
	}

	// Replay idempotency key returns same record.
	status, replayOut, headers := h.send("POST", "/api/v1/backups", map[string]any{"kind": "manual"}, "backup-create-key-1", nil)
	if status != 201 || headers.Get("X-Idempotent-Replayed") != "true" || data(replayOut)["id"] != backupID {
		t.Fatalf("idempotent replay failed: status=%d headers=%v out=%v", status, headers, replayOut)
	}

	// List backups
	status, listOut, _ := h.send("GET", "/api/v1/backups", nil, "", nil)
	if status != 200 || len(data(listOut)["items"].([]any)) != 1 {
		t.Fatalf("list backups failed: status=%d out=%v", status, listOut)
	}

	// Verify backup succeeds and marks status=verified.
	status, verifyOut, _ := h.send("POST", "/api/v1/backups/"+backupID+"/verify", map[string]any{}, "", nil)
	if status != 200 || data(verifyOut)["status"] != "verified" || data(verifyOut)["verified_at"] == nil {
		t.Fatalf("verify backup failed: status=%d out=%v", status, verifyOut)
	}

	// Tamper backup artifact and verify again -> must fail closed and persist status=failed.
	if err := os.WriteFile(filepath.Join(outDir, "files", "artifacts", "sample.tar"), []byte("tampered"), 0600); err != nil {
		t.Fatal(err)
	}
	status, failOut, _ := h.send("POST", "/api/v1/backups/"+backupID+"/verify", map[string]any{}, "", nil)
	if status != 422 {
		t.Fatalf("expected 422 on tampered backup, got %d (%v)", status, failOut)
	}
	var stored domain.BackupRecord
	if err := h.db.First(&stored, "id = ?", backupID).Error; err != nil {
		t.Fatal(err)
	}
	if stored.Status != "failed" {
		t.Fatalf("expected stored backup status=failed, got %s", stored.Status)
	}

	// Non-admin user must be denied /backups and /offline-packages, but allowed /system/compatibility.
	regular := domain.User{
		ID:           uuid.NewString(),
		Username:     "devuser",
		DisplayName:  "Dev",
		PasswordHash: application.PasswordHash("DevPassword_1234"),
		Role:         "user",
		Status:       "active",
		CreatedAt:    time.Now().UTC(),
	}
	if err := h.db.Create(&regular).Error; err != nil {
		t.Fatal(err)
	}
	h.login("devuser", "DevPassword_1234")
	if status, _, _ := h.send("GET", "/api/v1/backups", nil, "", nil); status != 403 {
		t.Fatalf("expected 403 for non-admin GET /backups, got %d", status)
	}
	if status, _, _ := h.send("POST", "/api/v1/backups", map[string]any{}, "non-admin-key", nil); status != 403 {
		t.Fatalf("expected 403 for non-admin POST /backups, got %d", status)
	}
	if status, _, _ := h.send("GET", "/api/v1/offline-packages", nil, "", nil); status != 403 {
		t.Fatalf("expected 403 for non-admin GET /offline-packages, got %d", status)
	}
	if status, compatOut, _ := h.send("GET", "/api/v1/system/compatibility", nil, "", nil); status != 200 {
		t.Fatalf("expected 200 for authenticated GET /system/compatibility, got %d (%v)", status, compatOut)
	}
}

func TestDeliveryOfflinePackagesAndCompatibility(t *testing.T) {
	h, _ := setupDeliveryHarness(t)

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki}))

	pkgDir := filepath.Join(h.dir, "offline", "saillet-0.1.0")
	if err := os.MkdirAll(filepath.Join(pkgDir, "bin"), 0700); err != nil {
		t.Fatal(err)
	}
	payload := []byte("saillet-server-binary-stub")
	if err := os.WriteFile(filepath.Join(pkgDir, "bin", "saillet"), payload, 0700); err != nil {
		t.Fatal(err)
	}
	pSum := sha256.Sum256(payload)
	manifest := domain.OfflinePackageManifest{
		FormatVersion: 1,
		Name:          "saillet-core",
		Version:       "0.1.0",
		OS:            "linux",
		Architecture:  "amd64",
		CreatedAt:     time.Now().UTC(),
		Files: []domain.OfflinePackageFile{
			{Path: "bin/saillet", SHA256: hex.EncodeToString(pSum[:]), SizeBytes: int64(len(payload)), Executable: true},
		},
	}
	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkgDir, "offline-manifest.json"), manifestBytes, 0600); err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(priv, manifestBytes)
	if err := os.WriteFile(filepath.Join(pkgDir, "offline-manifest.sig"), []byte(base64.StdEncoding.EncodeToString(sig)), 0600); err != nil {
		t.Fatal(err)
	}

	// Reject path traversal in package_dir
	status, _, _ := h.send("POST", "/api/v1/offline-packages", map[string]any{
		"name":         "saillet-core",
		"version":      "0.1.0",
		"os":           "linux",
		"architecture": "amd64",
		"package_dir":  "../escape",
	}, "offline-bad-dir", nil)
	if status != 422 {
		t.Fatalf("expected 422 for path traversal package_dir, got %d", status)
	}

	// Register valid offline package
	status, out, _ := h.send("POST", "/api/v1/offline-packages", map[string]any{
		"name":         "saillet-core",
		"version":      "0.1.0",
		"os":           "linux",
		"architecture": "amd64",
		"package_dir":  "saillet-0.1.0",
	}, "offline-create-1", nil)
	if status != 201 {
		t.Fatalf("create offline package failed: status=%d out=%v", status, out)
	}
	pkgID := data(out)["id"].(string)
	if data(out)["status"] != "registered" || data(out)["signature_verified"] != false {
		t.Fatalf("unexpected initial offline package state: %v", out)
	}

	// Wrong public key fails closed
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	otherSPKI, _ := x509.MarshalPKIXPublicKey(otherPub)
	otherPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: otherSPKI}))
	status, _, _ = h.send("POST", "/api/v1/offline-packages/"+pkgID+"/verify", map[string]any{
		"public_key_pem": otherPEM,
	}, "", nil)
	if status != 422 {
		t.Fatalf("expected 422 for wrong public key, got %d", status)
	}

	// Correct public key verifies and marks signature_verified=true, status=verified
	status, verifyOut, _ := h.send("POST", "/api/v1/offline-packages/"+pkgID+"/verify", map[string]any{
		"public_key_pem": pubPEM,
	}, "", nil)
	if status != 200 || data(verifyOut)["status"] != "verified" || data(verifyOut)["signature_verified"] != true {
		t.Fatalf("verify offline package failed: status=%d out=%v", status, verifyOut)
	}

	// List offline packages
	status, listOut, _ := h.send("GET", "/api/v1/offline-packages", nil, "", nil)
	if status != 200 || len(data(listOut)["items"].([]any)) != 1 {
		t.Fatalf("list offline packages failed: status=%d out=%v", status, listOut)
	}

	// Compatibility matrix must never claim unverified external components are verified
	status, compatOut, _ := h.send("GET", "/api/v1/system/compatibility", nil, "", nil)
	if status != 200 {
		t.Fatalf("compatibility status=%d out=%v", status, compatOut)
	}
	compat := data(compatOut)
	if compat["release_status"] != "development_only" {
		t.Fatalf("unexpected release_status: %v", compat["release_status"])
	}
	entries := compat["entries"].([]any)
	foundPostgres := false
	for _, raw := range entries {
		entry := raw.(map[string]any)
		if entry["category"] == "external_component" {
			if entry["verified"] != false || entry["status"] != "pending_integration" {
				t.Fatalf("external component falsely marked verified: %v", entry)
			}
		}
		if entry["component"] == "postgres" {
			foundPostgres = true
		}
	}
	if !foundPostgres {
		t.Fatal("expected postgres entry in compatibility matrix")
	}
}
