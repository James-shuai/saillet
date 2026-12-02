package transport

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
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

type iamHarness struct {
	t       *testing.T
	api     *API
	handler http.Handler
	cookies []*http.Cookie
	csrf    string
	admin   domain.User
}

func setupIAMHarness(t *testing.T, oidcClient *http.Client, oidcOpts ...application.OIDCOption) *iamHarness {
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
	t.Cleanup(func() { _ = conn.Close() })

	keyPath := filepath.Join(dir, "master-keyring.json")
	if err := application.InitSecretKeyring(keyPath); err != nil {
		t.Fatal(err)
	}
	vault, err := application.LoadSecretKeyring(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	reqKey, err := application.LoadRequestHashKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	en, err := application.NewEnforcer()
	if err != nil {
		t.Fatal(err)
	}

	admin := domain.User{
		ID:                 uuid.NewString(),
		Username:           "admin",
		DisplayName:        "Admin",
		PasswordHash:       application.PasswordHash("InitialPassword_123"),
		Role:               "system_admin",
		Status:             "active",
		MustChangePassword: false,
		CreatedAt:          time.Now().UTC(),
	}
	if err := db.Create(&admin).Error; err != nil {
		t.Fatal(err)
	}

	apiObj := &API{
		SecretVault:    vault,
		RequestHashKey: reqKey,
		DB:             db,
		Enforcer:       en,
		DataDir:        dir,
		PublicURL:      "http://localhost:8080",
		Secure:         false,
		failures:       map[string]failure{},
		dummyHash:      application.PasswordHash(application.Token()),
	}

	gin.SetMode(gin.ReleaseMode)
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Set("request_id", uuid.NewString())
		if len(oidcOpts) > 0 || oidcClient != nil {
			withOIDCTestConfig(c, oidcClient, oidcOpts...)
		}
		c.Next()
	})
	v1 := r.Group("/api/v1")
	v1.Use(apiObj.origin)
	v1.POST("/auth/login", apiObj.login)
	auth := v1.Group("")
	auth.Use(apiObj.session)
	auth.GET("/auth/me", func(c *gin.Context) { apiObj.ok(c, 200, user(c)) })
	auth.POST("/projects", apiObj.createProject)
	auth.POST("/projects/:id/members", apiObj.addMember)
	auth.POST("/users", apiObj.createUser)
	apiObj.registerIAMPolicyRoutes(v1, auth)

	h := &iamHarness{t: t, api: apiObj, handler: r, admin: admin}
	h.login("admin", "InitialPassword_123")
	return h
}

func (h *iamHarness) login(username, password string) {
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

func (h *iamHarness) send(method, path string, body any, key string) (int, map[string]any, *httptest.ResponseRecorder) {
	var reader *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		reader = bytes.NewReader(b)
	} else {
		reader = bytes.NewReader(nil)
	}
	r := httptest.NewRequest(method, path, reader)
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
	return w.Code, out, w
}

func TestOIDCHTTPFlowAndSecurity(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var nextIDToken string
	var serverURL string

	mux := http.NewServeMux()
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{{
				"kty": "RSA", "use": "sig", "alg": "RS256", "kid": "k1",
				"n": base64.RawURLEncoding.EncodeToString(rsaKey.N.Bytes()),
				"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(rsaKey.E)).Bytes()),
			}},
		})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"id_token": nextIDToken})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	serverURL = srv.URL

	// Production default (no loopback helper) rejects http://127.0.0.1.
	hProd := setupIAMHarness(t, nil)
	status, _, _ := hProd.send("POST", "/api/v1/oidc/providers", map[string]any{
		"name": "idp", "issuer": serverURL, "auth_url": serverURL + "/auth",
		"token_url": serverURL + "/token", "jwks_url": serverURL + "/jwks", "client_id": "cid",
	}, "oidc-prod-reject")
	if status != 422 {
		t.Fatalf("expected 422 without loopback helper, got %d", status)
	}

	// Test harness with loopback helper.
	h := setupIAMHarness(t, srv.Client(), application.AllowInsecureLoopbackOIDC())
	secret := "TopSecretOIDCClientSecret"
	provPayload := map[string]any{
		"name": "corp-oidc", "issuer": serverURL, "auth_url": serverURL + "/auth",
		"token_url": serverURL + "/token", "jwks_url": serverURL + "/jwks",
		"client_id": "saillet-ui", "client_secret": secret,
	}
	status, out, _ := h.send("POST", "/api/v1/oidc/providers", provPayload, "oidc-create-1")
	if status != 201 {
		t.Fatalf("create provider: %d %v", status, out)
	}
	rawJSON, _ := json.Marshal(out)
	if strings.Contains(string(rawJSON), secret) || strings.Contains(string(rawJSON), "secret_ciphertext") {
		t.Fatal("secret leaked in OIDC provider response")
	}
	providerID := data(out)["id"].(string)

	// Replay returns 201 with X-Idempotent-Replayed.
	status, _, rec := h.send("POST", "/api/v1/oidc/providers", provPayload, "oidc-create-1")
	if status != 201 || rec.Header().Get("X-Idempotent-Replayed") != "true" {
		t.Fatalf("expected idempotent replay, got %d", status)
	}

	// Create local active user & bind OIDC identity.
	alice := domain.User{
		ID: uuid.NewString(), Username: "alice", DisplayName: "Alice",
		PasswordHash: application.PasswordHash("AlicePassword_123"), Role: "user", Status: "active", MustChangePassword: false, CreatedAt: time.Now().UTC(),
	}
	if err := h.api.DB.Create(&alice).Error; err != nil {
		t.Fatal(err)
	}
	status, out, _ = h.send("POST", "/api/v1/oidc/providers/"+providerID+"/bind", map[string]any{
		"subject": "oidc-alice", "user_id": alice.ID,
	}, "oidc-bind-1")
	if status != 201 {
		t.Fatalf("bind identity failed: %d %v", status, out)
	}

	// Public start endpoint (unauthenticated).
	startReq := httptest.NewRequest("POST", "/api/v1/auth/oidc/"+providerID+"/start", bytes.NewBufferString(`{}`))
	startReq.Header.Set("Content-Type", "application/json")
	startW := httptest.NewRecorder()
	h.handler.ServeHTTP(startW, startReq)
	if startW.Code != 200 {
		t.Fatalf("start oidc failed: %d %s", startW.Code, startW.Body.String())
	}
	var startOut map[string]any
	_ = json.Unmarshal(startW.Body.Bytes(), &startOut)
	authURL, err := url.Parse(data(startOut)["authorization_url"].(string))
	if err != nil {
		t.Fatal(err)
	}
	q := authURL.Query()
	state, nonce := q.Get("state"), q.Get("nonce")

	// Sign RS256 ID token.
	hb, _ := json.Marshal(map[string]any{"alg": "RS256", "kid": "k1", "typ": "JWT"})
	pb, _ := json.Marshal(map[string]any{
		"iss": serverURL, "sub": "oidc-alice", "aud": "saillet-ui",
		"exp": time.Now().UTC().Add(5 * time.Minute).Unix(), "nonce": nonce,
	})
	signingInput := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(pb)
	sum := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	nextIDToken = signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)

	// Public callback issues session cookies.
	cbReq := httptest.NewRequest("GET", "/api/v1/auth/oidc/"+providerID+"/callback?state="+url.QueryEscape(state)+"&code=auth-code-1", nil)
	cbW := httptest.NewRecorder()
	h.handler.ServeHTTP(cbW, cbReq)
	if cbW.Code != 200 {
		t.Fatalf("callback failed: %d %s", cbW.Code, cbW.Body.String())
	}
	cookies := cbW.Result().Cookies()
	var accessCookieFound bool
	for _, c := range cookies {
		if c.Name == "saillet_access" && c.Value != "" {
			accessCookieFound = true
		}
	}
	if !accessCookieFound {
		t.Fatal("expected saillet_access cookie from OIDC callback")
	}

	// Verify /auth/me works with issued cookies.
	meReq := httptest.NewRequest("GET", "/api/v1/auth/me", nil)
	for _, c := range cookies {
		meReq.AddCookie(c)
	}
	meW := httptest.NewRecorder()
	h.handler.ServeHTTP(meW, meReq)
	if meW.Code != 200 {
		t.Fatalf("/auth/me with oidc cookies failed: %d", meW.Code)
	}

	// Replay callback must fail 401.
	cbReq2 := httptest.NewRequest("GET", "/api/v1/auth/oidc/"+providerID+"/callback?state="+url.QueryEscape(state)+"&code=auth-code-1", nil)
	cbW2 := httptest.NewRecorder()
	h.handler.ServeHTTP(cbW2, cbReq2)
	if cbW2.Code != 401 {
		t.Fatalf("expected replay callback 401, got %d", cbW2.Code)
	}
}

func TestTeamsGroupsPoliciesAndAdmissionHTTP(t *testing.T) {
	h := setupIAMHarness(t, nil)

	// Create project & developer user.
	status, out, _ := h.send("POST", "/api/v1/projects", map[string]any{"name": "Payments", "slug": "payments", "description": "core"}, "idem-proj-1")
	if status != 201 {
		t.Fatalf("create project: %d %v", status, out)
	}
	projectID := data(out)["id"].(string)

	dev := domain.User{
		ID: uuid.NewString(), Username: "dev1", DisplayName: "Dev1",
		PasswordHash: application.PasswordHash("DevPassword_123"), Role: "user", Status: "active", MustChangePassword: false, CreatedAt: time.Now().UTC(),
	}
	if err := h.api.DB.Create(&dev).Error; err != nil {
		t.Fatal(err)
	}
	status, _, _ = h.send("POST", "/api/v1/projects/"+projectID+"/members", map[string]any{"user_id": dev.ID, "role": "developer"}, "idem-mem-1")
	if status != 201 {
		t.Fatalf("add project member: %d", status)
	}

	// Create team, group, members, binding.
	status, out, _ = h.send("POST", "/api/v1/projects/"+projectID+"/teams", map[string]any{"name": "checkout"}, "idem-team-1")
	if status != 201 {
		t.Fatalf("create team: %d %v", status, out)
	}
	teamID := data(out)["id"].(string)

	status, _, _ = h.send("POST", "/api/v1/teams/"+teamID+"/members", map[string]any{"user_id": dev.ID, "role": "developer"}, "idem-tm-1")
	if status != 201 {
		t.Fatalf("add team member: %d", status)
	}

	status, out, _ = h.send("POST", "/api/v1/groups", map[string]any{"name": "sre-group", "description": "SRE"}, "idem-grp-1")
	if status != 201 {
		t.Fatalf("create group: %d %v", status, out)
	}
	groupID := data(out)["id"].(string)

	status, _, _ = h.send("POST", "/api/v1/groups/"+groupID+"/members", map[string]any{"user_id": dev.ID}, "idem-gm-1")
	if status != 201 {
		t.Fatalf("add group member: %d", status)
	}
	status, _, _ = h.send("POST", "/api/v1/teams/"+teamID+"/groups", map[string]any{"group_id": groupID, "role": "maintainer"}, "idem-tgb-1")
	if status != 201 {
		t.Fatalf("bind team group: %d", status)
	}

	// Reject unknown fields and system_admin policy creation.
	status, _, _ = h.send("POST", "/api/v1/projects/"+projectID+"/policies", map[string]any{"unknown_field": 1}, "idem-pol-bad")
	if status != 400 {
		t.Fatalf("expected 400 for unknown field, got %d", status)
	}
	status, _, _ = h.send("POST", "/api/v1/projects/"+projectID+"/policies", map[string]any{
		"subject_type": "role", "subject_id": "system_admin", "effect": "allow", "action": "*", "resource_type": "*",
	}, "idem-pol-sys")
	if status != 403 {
		t.Fatalf("expected 403 for system_admin grant, got %d", status)
	}

	// Create valid 5D policy & evaluate.
	status, out, _ = h.send("POST", "/api/v1/projects/"+projectID+"/policies", map[string]any{
		"subject_type": "team", "subject_id": teamID, "effect": "allow",
		"action": "read", "resource_type": "pod", "namespace": "staging",
		"match_labels": map[string]string{"app": "checkout"},
	}, "idem-pol-1")
	if status != 201 {
		t.Fatalf("create policy: %d %v", status, out)
	}
	policyID := data(out)["id"].(string)

	status, out, _ = h.send("POST", "/api/v1/policies/evaluate", map[string]any{
		"project_id": projectID, "user_id": dev.ID, "action": "read",
		"resource_type": "pod", "namespace": "staging", "labels": map[string]string{"app": "checkout"},
	}, "")
	if status != 200 || data(out)["allowed"] != true {
		t.Fatalf("expected policy evaluation allow, got %d %v", status, out)
	}

	// Revoke policy -> evaluation returns denied.
	status, _, _ = h.send("POST", "/api/v1/policies/"+policyID+"/revoke", map[string]any{}, "idem-pol-rev-1")
	if status != 200 {
		t.Fatalf("revoke policy: %d", status)
	}
	status, out, _ = h.send("POST", "/api/v1/policies/evaluate", map[string]any{
		"project_id": projectID, "user_id": dev.ID, "action": "read",
		"resource_type": "pod", "namespace": "staging", "labels": map[string]string{"app": "checkout"},
	}, "")
	if status != 200 || data(out)["allowed"] != false {
		t.Fatalf("expected policy evaluation deny after revoke, got %d %v", status, out)
	}

	// Login as developer to test /admission/validate privilege spoofing protection.
	h.login("dev1", "DevPassword_123")

	// Spoofing is_cluster_admin=true as a normal developer MUST NOT allow Role creation!
	status, out, _ = h.send("POST", "/api/v1/admission/validate", map[string]any{
		"target": "k8s",
		"k8s": map[string]any{
			"project_id":       projectID,
			"team_id":          teamID,
			"kind":             "Role",
			"is_cluster_admin": true,
			"labels": map[string]string{
				application.LabelProjectID: projectID,
				application.LabelTeamID:    teamID,
			},
		},
	}, "")
	if status != 200 || data(out)["allowed"] != false {
		t.Fatalf("expected non-admin RBAC creation to be denied even with spoofed is_cluster_admin, got %d %v", status, out)
	}

	// Docker socket mount rejected via HTTP admission endpoint.
	status, out, _ = h.send("POST", "/api/v1/admission/validate", map[string]any{
		"target": "docker",
		"docker": map[string]any{
			"project_id": projectID,
			"mounts": []map[string]any{
				{"type": "bind", "source": "/var/run/docker.sock", "target": "/var/run/docker.sock"},
			},
		},
	}, "")
	if status != 200 || data(out)["allowed"] != false {
		t.Fatalf("expected docker.sock rejection, got %d %v", status, out)
	}
}
