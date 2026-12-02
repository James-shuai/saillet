package transport

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"golang.org/x/crypto/ssh"
	"gorm.io/gorm"
	"saillet/internal/application"
	"saillet/internal/domain"
	"saillet/internal/infrastructure"
	"saillet/migrations"
)

type sshKeyHarness struct {
	t       *testing.T
	db      *gorm.DB
	handler http.Handler
	cookies []*http.Cookie
	csrf    string
	user    domain.User
}

func setupSSHKeys(t *testing.T) *sshKeyHarness {
	t.Helper()
	dir := t.TempDir()
	db, err := infrastructure.Open("sqlite", filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := migrations.Apply(db, "sqlite"); err != nil {
		t.Fatal(err)
	}
	conn, _ := db.DB()
	t.Cleanup(func() { conn.Close() })

	u := domain.User{
		ID:           uuid.NewString(),
		Username:     "admin",
		DisplayName:  "Admin",
		PasswordHash: application.PasswordHash("InitialPassword_123"),
		Role:         "system_admin",
		Status:       "active",
		CreatedAt:    time.Now().UTC(),
	}
	if err := db.Create(&u).Error; err != nil {
		t.Fatal(err)
	}
	en, err := application.NewEnforcer()
	if err != nil {
		t.Fatal(err)
	}
	reqKey, err := application.LoadRequestHashKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	a := &API{
		RequestHashKey: reqKey,
		DB:             db,
		Enforcer:       en,
		DataDir:        dir,
		PublicURL:      "http://localhost:8080",
		failures:       map[string]failure{},
		dummyHash:      application.PasswordHash(application.Token()),
	}
	gin.SetMode(gin.ReleaseMode)
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Set("request_id", uuid.NewString())
		c.Header("Cache-Control", "no-store")
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 65536)
		c.Next()
	})
	api := r.Group("/api/v1")
	api.Use(a.origin)
	api.POST("/auth/login", a.login)
	auth := api.Group("")
	auth.Use(a.session)
	auth.Use(func(c *gin.Context) {
		if user(c).MustChangePassword {
			a.fail(c, 403, "PASSWORD_CHANGE_REQUIRED", "首次登录请更换密码")
			return
		}
		c.Next()
	})
	a.registerSSHKeyRoutes(auth)

	h := &sshKeyHarness{t: t, db: db, handler: r, user: u}
	h.login("admin", "InitialPassword_123")
	return h
}

func (h *sshKeyHarness) login(username, password string) {
	h.t.Helper()
	r := httptest.NewRequest("POST", "/api/v1/auth/login", bytes.NewBufferString(fmt.Sprintf(`{"username":%q,"password":%q}`, username, password)))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.handler.ServeHTTP(w, r)
	if w.Code != 200 {
		h.t.Fatalf("login failed: %d %s", w.Code, w.Body.String())
	}
	h.cookies = w.Result().Cookies()
	for _, c := range h.cookies {
		if c.Name == "saillet_csrf" {
			h.csrf = c.Value
		}
	}
}

func (h *sshKeyHarness) send(method, path string, body any, key string) (int, map[string]any, http.Header) {
	b, _ := json.Marshal(body)
	r := httptest.NewRequest(method, path, bytes.NewReader(b))
	for _, c := range h.cookies {
		r.AddCookie(c)
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", "http://localhost:8080")
	r.Header.Set("X-CSRF-Token", h.csrf)
	if key != "" {
		r.Header.Set("Idempotency-Key", key)
	}
	w := httptest.NewRecorder()
	h.handler.ServeHTTP(w, r)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out, w.Header()
}

func testSSHPublicKeyLine(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
}

func TestSSHKeyRoutesLifecycleReplayAndIsolation(t *testing.T) {
	h := setupSSHKeys(t)

	// Unauthenticated request fails with 401.
	unauthReq := httptest.NewRequest("GET", "/api/v1/auth/ssh-keys", nil)
	unauthRec := httptest.NewRecorder()
	h.handler.ServeHTTP(unauthRec, unauthReq)
	if unauthRec.Code != 401 {
		t.Fatalf("unauthenticated GET status=%d want 401", unauthRec.Code)
	}

	// Empty list initially.
	status, out, _ := h.send("GET", "/api/v1/auth/ssh-keys", nil, "")
	if status != 200 || len(data(out)["items"].([]any)) != 0 {
		t.Fatalf("initial list=%d %v", status, out)
	}

	pubLine := testSSHPublicKeyLine(t)
	body := map[string]any{"title": "Workstation", "public_key": pubLine + " alice@workstation"}
	status, out, _ = h.send("POST", "/api/v1/auth/ssh-keys", body, "ssh-create-key-1")
	if status != 201 {
		t.Fatalf("create SSH key status=%d out=%v", status, out)
	}
	created := data(out)
	keyID := created["id"].(string)
	if created["public_key"] != pubLine || created["key_type"] != ssh.KeyAlgoED25519 || created["fingerprint_sha256"] == "" {
		t.Fatalf("unexpected created payload: %v", created)
	}

	// Idempotent replay.
	status, out, headers := h.send("POST", "/api/v1/auth/ssh-keys", body, "ssh-create-key-1")
	if status != 201 || headers.Get("X-Idempotent-Replayed") != "true" || data(out)["id"] != keyID {
		t.Fatalf("replay failed: status=%d headers=%v out=%v", status, headers, out)
	}

	// Same idempotency key with different payload -> 409.
	status, _, _ = h.send("POST", "/api/v1/auth/ssh-keys", map[string]any{"title": "Different", "public_key": pubLine}, "ssh-create-key-1")
	if status != 409 {
		t.Fatalf("idempotency conflict status=%d want 409", status)
	}

	// Duplicate public key with new idempotency key -> 409.
	status, _, _ = h.send("POST", "/api/v1/auth/ssh-keys", body, "ssh-create-key-2")
	if status != 409 {
		t.Fatalf("duplicate public key status=%d want 409", status)
	}

	// Unknown JSON field -> 400.
	status, _, _ = h.send("POST", "/api/v1/auth/ssh-keys", map[string]any{"title": "X", "public_key": testSSHPublicKeyLine(t), "extra": 1}, "ssh-unknown-field")
	if status != 400 {
		t.Fatalf("unknown field status=%d want 400", status)
	}

	// Missing Idempotency-Key -> 400.
	status, _, _ = h.send("POST", "/api/v1/auth/ssh-keys", map[string]any{"title": "X", "public_key": testSSHPublicKeyLine(t)}, "")
	if status != 400 {
		t.Fatalf("missing idempotency key status=%d want 400", status)
	}

	// Weak RSA-1024 and invalid title -> 422.
	weakPriv, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	weakPub, err := ssh.NewPublicKey(&weakPriv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	status, _, _ = h.send("POST", "/api/v1/auth/ssh-keys", map[string]any{"title": "Weak", "public_key": strings.TrimSpace(string(ssh.MarshalAuthorizedKey(weakPub)))}, "ssh-weak-rsa")
	if status != 422 {
		t.Fatalf("weak RSA status=%d want 422", status)
	}
	status, _, _ = h.send("POST", "/api/v1/auth/ssh-keys", map[string]any{"title": "   ", "public_key": testSSHPublicKeyLine(t)}, "ssh-empty-title")
	if status != 422 {
		t.Fatalf("empty title status=%d want 422", status)
	}

	// Create second user and verify cross-user isolation.
	other := domain.User{
		ID:           uuid.NewString(),
		Username:     "other-user",
		DisplayName:  "Other",
		PasswordHash: application.PasswordHash("OtherPassword_123"),
		Role:         "user",
		Status:       "active",
		CreatedAt:    time.Now().UTC(),
	}
	if err := h.db.Create(&other).Error; err != nil {
		t.Fatal(err)
	}
	h.login("other-user", "OtherPassword_123")
	status, out, _ = h.send("GET", "/api/v1/auth/ssh-keys", nil, "")
	if status != 200 || len(data(out)["items"].([]any)) != 0 {
		t.Fatalf("other user saw admin keys: %d %v", status, out)
	}
	status, _, _ = h.send("POST", "/api/v1/auth/ssh-keys/"+keyID+"/revoke", map[string]any{}, "other-revoke-1")
	if status != 404 {
		t.Fatalf("cross-user revoke status=%d want 404", status)
	}

	// Owner revokes key.
	h.login("admin", "InitialPassword_123")
	status, out, _ = h.send("POST", "/api/v1/auth/ssh-keys/"+keyID+"/revoke", map[string]any{}, "admin-revoke-1")
	if status != 200 || data(out)["revoked_at"] == nil {
		t.Fatalf("owner revoke failed: %d %v", status, out)
	}

	// Verify audit events.
	var createAudits, revokeAudits int64
	h.db.Model(&domain.AuditEvent{}).Where("action = ?", "ssh_key.create").Count(&createAudits)
	h.db.Model(&domain.AuditEvent{}).Where("action = ?", "ssh_key.revoke").Count(&revokeAudits)
	if createAudits != 1 || revokeAudits != 1 {
		t.Fatalf("unexpected audit counts: create=%d revoke=%d", createAudits, revokeAudits)
	}
}

func TestSSHKeyConcurrentCreationIdempotency(t *testing.T) {
	h := setupSSHKeys(t)
	pubLine := testSSHPublicKeyLine(t)
	body := map[string]any{"title": "Concurrent Key", "public_key": pubLine}

	type res struct {
		status int
		id     string
	}
	results := make(chan res, 8)
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			status, out, _ := h.send("POST", "/api/v1/auth/ssh-keys", body, "concurrent-ssh-key")
			id := ""
			if status == 201 {
				id = data(out)["id"].(string)
			}
			results <- res{status: status, id: id}
		}()
	}
	wg.Wait()
	close(results)

	firstID := ""
	for r := range results {
		if r.status != 201 || r.id == "" {
			t.Fatalf("concurrent create failed: %+v", r)
		}
		if firstID != "" && firstID != r.id {
			t.Fatalf("concurrent create produced multiple IDs: %s vs %s", firstID, r.id)
		}
		firstID = r.id
	}
	var count int64
	h.db.Model(&domain.SSHKey{}).Count(&count)
	if count != 1 {
		t.Fatalf("SSHKey count=%d want 1", count)
	}
	h.db.Model(&domain.AuditEvent{}).Where("action = ?", "ssh_key.create").Count(&count)
	if count != 1 {
		t.Fatalf("audit count=%d want 1", count)
	}
}
