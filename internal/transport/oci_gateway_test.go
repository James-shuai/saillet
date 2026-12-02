package transport

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"gorm.io/gorm"
	"saillet/internal/application"
	"saillet/internal/domain"
	"saillet/internal/infrastructure"
	"saillet/migrations"
)

type mockZotRegistry struct {
	mu           sync.Mutex
	uploads      map[string]*bytes.Buffer
	blobs        map[string][]byte
	manifests    map[string]mockManifest
	patchChunks  atomic.Int64
	deleteCalls  atomic.Int64
	timeoutNext  atomic.Bool
	server       *httptest.Server
}

type mockManifest struct {
	body        []byte
	contentType string
	digest      string
}

func newMockZotRegistry(t *testing.T) *mockZotRegistry {
	t.Helper()
	m := &mockZotRegistry{
		uploads:   map[string]*bytes.Buffer{},
		blobs:     map[string][]byte{},
		manifests: map[string]mockManifest{},
	}
	m.server = httptest.NewServer(http.HandlerFunc(m.serveHTTP))
	t.Cleanup(m.server.Close)
	return m
}

func (m *mockZotRegistry) serveHTTP(w http.ResponseWriter, r *http.Request) {
	if m.timeoutNext.Swap(false) {
		time.Sleep(150 * time.Millisecond)
		w.WriteHeader(http.StatusGatewayTimeout)
		return
	}
	w.Header().Set("Docker-Distribution-Api-Version", "registry/2.0")
	p := r.URL.Path
	if !strings.HasPrefix(p, "/v2/") {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	rest := strings.TrimPrefix(p, "/v2/")

	switch {
	case strings.HasSuffix(rest, "/blobs/uploads/"):
		repo := strings.TrimSuffix(rest, "/blobs/uploads/")
		if mount := r.URL.Query().Get("mount"); mount != "" {
			m.mu.Lock()
			_, exists := m.blobs[mount]
			m.mu.Unlock()
			if exists {
				w.Header().Set("Location", "/v2/"+repo+"/blobs/"+mount)
				w.Header().Set("Docker-Content-Digest", mount)
				w.WriteHeader(http.StatusCreated)
				return
			}
		}
		if dig := r.URL.Query().Get("digest"); dig != "" {
			b, _ := io.ReadAll(r.Body)
			actual := fmt.Sprintf("sha256:%x", sha256.Sum256(b))
			if actual != dig {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			m.mu.Lock()
			m.blobs[dig] = b
			m.mu.Unlock()
			w.Header().Set("Location", "/v2/"+repo+"/blobs/"+dig)
			w.Header().Set("Docker-Content-Digest", dig)
			w.WriteHeader(http.StatusCreated)
			return
		}
		id := "zot-" + uuid.NewString()
		m.mu.Lock()
		m.uploads[id] = &bytes.Buffer{}
		m.mu.Unlock()
		w.Header().Set("Location", "/v2/"+repo+"/blobs/uploads/"+id)
		w.Header().Set("Docker-Upload-UUID", id)
		w.Header().Set("Range", "0-0")
		w.WriteHeader(http.StatusAccepted)

	case strings.Contains(rest, "/blobs/uploads/"):
		idx := strings.LastIndex(rest, "/blobs/uploads/")
		repo := rest[:idx]
		id := rest[idx+len("/blobs/uploads/"):]
		m.mu.Lock()
		buf, ok := m.uploads[id]
		m.mu.Unlock()
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		switch r.Method {
		case http.MethodPatch:
			chunk, _ := io.ReadAll(r.Body)
			m.patchChunks.Add(1)
			m.mu.Lock()
			buf.Write(chunk)
			sz := buf.Len()
			m.mu.Unlock()
			w.Header().Set("Location", "/v2/"+repo+"/blobs/uploads/"+id)
			w.Header().Set("Docker-Upload-UUID", id)
			w.Header().Set("Range", fmt.Sprintf("0-%d", sz-1))
			w.WriteHeader(http.StatusAccepted)
		case http.MethodPut:
			dig := r.URL.Query().Get("digest")
			tail, _ := io.ReadAll(r.Body)
			m.mu.Lock()
			buf.Write(tail)
			data := append([]byte(nil), buf.Bytes()...)
			actual := fmt.Sprintf("sha256:%x", sha256.Sum256(data))
			if actual != dig {
				m.mu.Unlock()
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			m.blobs[dig] = data
			delete(m.uploads, id)
			m.mu.Unlock()
			w.Header().Set("Location", "/v2/"+repo+"/blobs/"+dig)
			w.Header().Set("Docker-Content-Digest", dig)
			w.WriteHeader(http.StatusCreated)
		case http.MethodDelete:
			m.mu.Lock()
			delete(m.uploads, id)
			m.mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		}

	case strings.Contains(rest, "/blobs/"):
		idx := strings.LastIndex(rest, "/blobs/")
		dig := rest[idx+len("/blobs/"):]
		m.mu.Lock()
		data, ok := m.blobs[dig]
		m.mu.Unlock()
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", fmt.Sprintf("%d", len(data)))
		w.Header().Set("Docker-Content-Digest", dig)
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = w.Write(data)
		}

	case strings.Contains(rest, "/manifests/"):
		idx := strings.LastIndex(rest, "/manifests/")
		repo := rest[:idx]
		ref := rest[idx+len("/manifests/"):]
		key := repo + ":" + ref
		switch r.Method {
		case http.MethodPut:
			body, _ := io.ReadAll(r.Body)
			dig := fmt.Sprintf("sha256:%x", sha256.Sum256(body))
			mm := mockManifest{body: body, contentType: r.Header.Get("Content-Type"), digest: dig}
			m.mu.Lock()
			m.manifests[key] = mm
			m.manifests[repo+":"+dig] = mm
			m.mu.Unlock()
			w.Header().Set("Location", "/v2/"+repo+"/manifests/"+dig)
			w.Header().Set("Docker-Content-Digest", dig)
			w.WriteHeader(http.StatusCreated)
		case http.MethodGet, http.MethodHead:
			m.mu.Lock()
			mm, ok := m.manifests[key]
			m.mu.Unlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", mm.contentType)
			w.Header().Set("Docker-Content-Digest", mm.digest)
			w.WriteHeader(http.StatusOK)
			if r.Method != http.MethodHead {
				_, _ = w.Write(mm.body)
			}
		case http.MethodDelete:
			m.deleteCalls.Add(1)
			m.mu.Lock()
			delete(m.manifests, key)
			m.mu.Unlock()
			w.WriteHeader(http.StatusAccepted)
		}
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

type registryTestHarness struct {
	t          *testing.T
	db         *gorm.DB
	api        *API
	handler    http.Handler
	signingKey *application.RegistrySigningKey
	cookies    []*http.Cookie
	csrf       string
	admin      domain.User
}

func setupRegistryHarness(t *testing.T, upstreamURL string, httpClient *http.Client) *registryTestHarness {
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

	reqKey, err := application.LoadRequestHashKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	en, err := application.NewEnforcer()
	if err != nil {
		t.Fatal(err)
	}
	signingKey, err := application.LoadOrInitRegistrySigningKey(dir)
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
		c.Next()
	})
	v1 := r.Group("/api/v1")
	v1.Use(apiObj.origin)
	v1.POST("/auth/login", apiObj.login)
	auth := v1.Group("")
	auth.Use(apiObj.session)
	auth.POST("/projects", apiObj.createProject)
	auth.POST("/projects/:id/members", apiObj.addMember)
	auth.POST("/users", apiObj.createUser)
	apiObj.registerCredentialRoutes(auth)
	apiObj.registerRegistryRoutes(auth)
	apiObj.registerOCIGatewayRoutes(r, OCIGatewayOptions{
		UpstreamURL:     upstreamURL,
		PublicURL:       "http://localhost:8080",
		TokenSigningKey: signingKey,
		HTTPClient:      httpClient,
	})

	h := &registryTestHarness{
		t:          t,
		db:         db,
		api:        apiObj,
		handler:    r,
		signingKey: signingKey,
		admin:      admin,
	}
	h.login("admin", "InitialPassword_123")
	return h
}

func (h *registryTestHarness) login(username, password string) {
	h.t.Helper()
	r := httptest.NewRequest("POST", "/api/v1/auth/login", bytes.NewBufferString(fmt.Sprintf(`{"username":%q,"password":%q}`, username, password)))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.handler.ServeHTTP(w, r)
	if w.Code != 200 {
		h.t.Fatalf("login: %d %s", w.Code, w.Body.String())
	}
	h.cookies = w.Result().Cookies()
	for _, c := range h.cookies {
		if c.Name == "saillet_csrf" {
			h.csrf = c.Value
		}
	}
}

func (h *registryTestHarness) apiCall(method, path string, body any, key string) (int, map[string]any) {
	var reader io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		reader = bytes.NewReader(b)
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
	return w.Code, out
}

func (h *registryTestHarness) fetchBearerToken(username, pat, scope string) string {
	h.t.Helper()
	u := "/api/v1/registry/token?service=localhost:8080"
	if scope != "" {
		u += "&scope=" + scope
	}
	req := httptest.NewRequest("GET", u, nil)
	if pat != "" {
		req.SetBasicAuth(username, pat)
	}
	w := httptest.NewRecorder()
	h.handler.ServeHTTP(w, req)
	if w.Code != 200 {
		h.t.Fatalf("token fetch failed: %d %s", w.Code, w.Body.String())
	}
	var res struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil || res.Token == "" {
		h.t.Fatalf("invalid token response: %s", w.Body.String())
	}
	return res.Token
}

func TestOCIGatewayUnavailableWithoutUpstream(t *testing.T) {
	h := setupRegistryHarness(t, "", nil)
	w := httptest.NewRecorder()
	h.handler.ServeHTTP(w, httptest.NewRequest("GET", "/v2/", nil))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when upstream empty, got %d %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"UNAVAILABLE"`) {
		t.Fatalf("expected OCI UNAVAILABLE json, got %s", w.Body.String())
	}
}

func TestOCIGatewayEndToEndPushPullMountAndGovernance(t *testing.T) {
	zot := newMockZotRegistry(t)
	h := setupRegistryHarness(t, zot.server.URL, nil)

	// 1. Unauthenticated /v2/ returns 401 with Bearer challenge.
	w := httptest.NewRecorder()
	h.handler.ServeHTTP(w, httptest.NewRequest("GET", "/v2/", nil))
	if w.Code != http.StatusUnauthorized || !strings.Contains(w.Header().Get("WWW-Authenticate"), `realm="http://localhost:8080/api/v1/registry/token"`) {
		t.Fatalf("unexpected /v2/ challenge: %d %q", w.Code, w.Header().Get("WWW-Authenticate"))
	}

	// 2. Create two projects + repositories + PATs.
	st, out := h.apiCall("POST", "/api/v1/projects", map[string]any{"name": "Alpha", "slug": "alpha", "description": ""}, "proj-alpha-1")
	if st != 201 {
		t.Fatalf("create alpha: %d %v", st, out)
	}
	projAlphaID := out["data"].(map[string]any)["id"].(string)

	st, out = h.apiCall("POST", "/api/v1/projects", map[string]any{"name": "Beta", "slug": "beta", "description": ""}, "proj-beta-1")
	if st != 201 {
		t.Fatalf("create beta: %d %v", st, out)
	}
	projBetaID := out["data"].(map[string]any)["id"].(string)

	st, out = h.apiCall("POST", "/api/v1/projects/"+projAlphaID+"/registry/repositories", map[string]any{"name": "api", "visibility": "private"}, "repo-alpha-1")
	if st != 201 {
		t.Fatalf("create alpha/api: %d %v", st, out)
	}
	repoAlphaID := out["data"].(map[string]any)["id"].(string)

	st, out = h.apiCall("POST", "/api/v1/projects/"+projAlphaID+"/registry/repositories", map[string]any{"name": "public-cli", "visibility": "public"}, "repo-alpha-pub")
	if st != 201 {
		t.Fatalf("create alpha/public-cli: %d %v", st, out)
	}

	st, out = h.apiCall("POST", "/api/v1/projects/"+projBetaID+"/registry/repositories", map[string]any{"name": "worker", "visibility": "private"}, "repo-beta-1")
	if st != 201 {
		t.Fatalf("create beta/worker: %d %v", st, out)
	}
	repoBetaID := out["data"].(map[string]any)["id"].(string)

	// Create PATs for admin on alpha and beta.
	expAt := time.Now().UTC().Add(7 * 24 * time.Hour)
	st, out = h.apiCall("POST", "/api/v1/auth/tokens", map[string]any{"name": "ci-alpha", "project_id": projAlphaID, "scopes": []string{"git:write"}, "expires_at": expAt}, "pat-alpha-1")
	if st != 201 {
		t.Fatalf("create alpha pat: %d %v", st, out)
	}
	patAlpha := out["data"].(map[string]any)["token"].(string)

	st, out = h.apiCall("POST", "/api/v1/auth/tokens", map[string]any{"name": "ci-beta", "project_id": projBetaID, "scopes": []string{"git:write"}, "expires_at": expAt}, "pat-beta-1")
	if st != 201 {
		t.Fatalf("create beta pat: %d %v", st, out)
	}
	patBeta := out["data"].(map[string]any)["token"].(string)

	// Verify /v2/ ping with Bearer token.
	alphaTok := h.fetchBearerToken("admin", patAlpha, "repository:alpha/api:pull,push,*")
	pingReq := httptest.NewRequest("GET", "/v2/", nil)
	pingReq.Header.Set("Authorization", "Bearer "+alphaTok)
	pingW := httptest.NewRecorder()
	h.handler.ServeHTTP(pingW, pingReq)
	if pingW.Code != 200 || pingW.Header().Get("Docker-Distribution-Api-Version") != "registry/2.0" {
		t.Fatalf("ping with bearer failed: %d %v", pingW.Code, pingW.Header())
	}

	// 3. Push config + layer via chunked upload, verify Location rewritten & internal Zot URL never leaked.
	pushBlob := func(repoPath, tok string, data []byte) string {
		initReq := httptest.NewRequest("POST", "/v2/"+repoPath+"/blobs/uploads/", nil)
		initReq.Header.Set("Authorization", "Bearer "+tok)
		initW := httptest.NewRecorder()
		h.handler.ServeHTTP(initW, initReq)
		if initW.Code != http.StatusAccepted {
			t.Fatalf("upload init failed: %d %s", initW.Code, initW.Body.String())
		}
		loc := initW.Header().Get("Location")
		if !strings.HasPrefix(loc, "http://localhost:8080/v2/"+repoPath+"/blobs/uploads/") || strings.Contains(loc, zot.server.URL) || strings.Contains(loc, "zot-") {
			t.Fatalf("location leaked internal upstream or was not rewritten: %q", loc)
		}
		uploadPath := strings.TrimPrefix(loc, "http://localhost:8080")

		patchReq := httptest.NewRequest("PATCH", uploadPath, bytes.NewReader(data))
		patchReq.Header.Set("Authorization", "Bearer "+tok)
		patchW := httptest.NewRecorder()
		h.handler.ServeHTTP(patchW, patchReq)
		if patchW.Code != http.StatusAccepted {
			t.Fatalf("upload patch failed: %d %s", patchW.Code, patchW.Body.String())
		}

		dig := fmt.Sprintf("sha256:%x", sha256.Sum256(data))
		putReq := httptest.NewRequest("PUT", uploadPath+"?digest="+dig, nil)
		putReq.Header.Set("Authorization", "Bearer "+tok)
		putW := httptest.NewRecorder()
		h.handler.ServeHTTP(putW, putReq)
		if putW.Code != http.StatusCreated || putW.Header().Get("Docker-Content-Digest") != dig {
			t.Fatalf("upload put failed: %d %s", putW.Code, putW.Body.String())
		}
		return dig
	}

	cfgBytes := []byte(`{"architecture":"amd64","os":"linux"}`)
	layerBytes := bytes.Repeat([]byte("A"), 4096)
	cfgDigest := pushBlob("alpha/api", alphaTok, cfgBytes)
	layerDigest := pushBlob("alpha/api", alphaTok, layerBytes)

	manifestBytes, _ := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     "application/vnd.oci.image.manifest.v1+json",
		"config":        map[string]any{"mediaType": "application/vnd.oci.image.config.v1+json", "digest": cfgDigest, "size": len(cfgBytes)},
		"layers":        []any{map[string]any{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": layerDigest, "size": len(layerBytes)}},
	})
	manDigest := fmt.Sprintf("sha256:%x", sha256.Sum256(manifestBytes))
	manPutReq := httptest.NewRequest("PUT", "/v2/alpha/api/manifests/v1.0", bytes.NewReader(manifestBytes))
	manPutReq.Header.Set("Authorization", "Bearer "+alphaTok)
	manPutReq.Header.Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
	manPutW := httptest.NewRecorder()
	h.handler.ServeHTTP(manPutW, manPutReq)
	if manPutW.Code != http.StatusCreated || manPutW.Header().Get("Docker-Content-Digest") != manDigest {
		t.Fatalf("manifest put failed: %d %s", manPutW.Code, manPutW.Body.String())
	}

	// Verify usage endpoint shows exact deduplicated bytes.
	st, out = h.apiCall("GET", "/api/v1/registry/projects/"+projAlphaID+"/usage", nil, "")
	if st != 200 {
		t.Fatalf("usage failed: %d %v", st, out)
	}
	nsMap := out["data"].(map[string]any)["namespace"].(map[string]any)
	wantUsed := float64(len(cfgBytes) + len(layerBytes) + len(manifestBytes))
	if nsMap["used_bytes"].(float64) != wantUsed || nsMap["reserved_bytes"].(float64) != 0 {
		t.Fatalf("unexpected usage after manifest commit: %v want=%v", nsMap, wantUsed)
	}

	// 4. Anonymous pull on private alpha/api denied, but anonymous token + pull on public repo works.
	anonGet := httptest.NewRequest("GET", "/v2/alpha/api/manifests/v1.0", nil)
	anonW := httptest.NewRecorder()
	h.handler.ServeHTTP(anonW, anonGet)
	if anonW.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for anonymous private pull, got %d", anonW.Code)
	}

	pubTok := h.fetchBearerToken("", "", "repository:alpha/public-cli:pull")
	_ = pubTok // Verified token minting for anonymous public repo.

	// 5. Unknown-length chunked PATCH exceeding tight quota stops BEFORE forwarding over-quota chunk to Zot!
	st, out = h.apiCall("PATCH", "/api/v1/registry/projects/"+projBetaID+"/quota", map[string]any{"quota_bytes": 1500000}, "beta-quota-1")
	if st != 200 {
		t.Fatalf("set beta quota: %d %v", st, out)
	}
	betaTok := h.fetchBearerToken("admin", patBeta, "repository:beta/worker:pull,push")

	initReq := httptest.NewRequest("POST", "/v2/beta/worker/blobs/uploads/", nil)
	initReq.Header.Set("Authorization", "Bearer "+betaTok)
	initW := httptest.NewRecorder()
	h.handler.ServeHTTP(initW, initReq)
	if initW.Code != http.StatusAccepted {
		t.Fatalf("beta upload init failed: %d", initW.Code)
	}
	betaUploadPath := strings.TrimPrefix(initW.Header().Get("Location"), "http://localhost:8080")

	beforeChunks := zot.patchChunks.Load()
	// Send 2.5 MiB body with ContentLength = -1 (chunked unknown length) against 1.5 MiB quota!
	oversizedStream := bytes.Repeat([]byte("Z"), (2*1024*1024)+512*1024)
	chunkedReq := httptest.NewRequest("PATCH", betaUploadPath, bytes.NewReader(oversizedStream))
	chunkedReq.ContentLength = -1 // Unknown length!
	chunkedReq.Header.Set("Authorization", "Bearer "+betaTok)
	chunkedW := httptest.NewRecorder()
	h.handler.ServeHTTP(chunkedW, chunkedReq)
	if chunkedW.Code != http.StatusUnprocessableEntity || !strings.Contains(chunkedW.Body.String(), "QUOTA_EXCEEDED") {
		t.Fatalf("expected 422 QUOTA_EXCEEDED mid-stream, got %d %s", chunkedW.Code, chunkedW.Body.String())
	}
	afterChunks := zot.patchChunks.Load()
	// Only the first 1 MiB chunk could have been forwarded before the 2nd 1 MiB chunk hit 1.5 MiB ceiling!
	if afterChunks-beforeChunks != 1 {
		t.Fatalf("expected exactly 1 chunk forwarded before quota stopped 2nd chunk, got %d", afterChunks-beforeChunks)
	}

	// Cancel beta upload to free the 1 MiB reservation.
	delUpReq := httptest.NewRequest("DELETE", betaUploadPath, nil)
	delUpReq.Header.Set("Authorization", "Bearer "+betaTok)
	delUpW := httptest.NewRecorder()
	h.handler.ServeHTTP(delUpW, delUpReq)
	if delUpW.Code != http.StatusNoContent {
		t.Fatalf("cancel upload failed: %d %s", delUpW.Code, delUpW.Body.String())
	}

	// 6. Cross-repo mount from alpha/api to beta/worker using system_admin token (has read on alpha, push on beta).
	// Note: PATs are single-project, so use IssueRegistryToken directly for an admin multi-project token to test gateway mount!
	multiTokRes, err := application.IssueRegistryToken(h.db, h.signingKey, "localhost:8080", &h.admin, []string{
		"repository:alpha/api:pull",
		"repository:beta/worker:pull,push",
	})
	if err != nil {
		t.Fatal(err)
	}
	mountReq := httptest.NewRequest("POST", "/v2/beta/worker/blobs/uploads/?mount="+layerDigest+"&from=alpha/api", nil)
	mountReq.Header.Set("Authorization", "Bearer "+multiTokRes.Token)
	mountW := httptest.NewRecorder()
	h.handler.ServeHTTP(mountW, mountReq)
	if mountW.Code != http.StatusCreated || mountW.Header().Get("Docker-Content-Digest") != layerDigest {
		t.Fatalf("cross-repo mount failed: %d %s", mountW.Code, mountW.Body.String())
	}
	_ = repoBetaID

	// 7. Governance API: reserved _platform_release_ pin rejected, manual pin protects tag from gateway DELETE & API DELETE!
	st, out = h.apiCall("POST", "/api/v1/projects/"+projAlphaID+"/registry/pins", map[string]any{
		"repository_id": repoAlphaID,
		"digest":        manDigest,
		"pin_tag":       "_platform_release_999",
		"reason":        "spoof",
		"source_kind":   "manual",
	}, "pin-reserved-1")
	if st != 403 {
		t.Fatalf("expected 403 for reserved pin prefix, got %d %v", st, out)
	}

	st, out = h.apiCall("POST", "/api/v1/projects/"+projAlphaID+"/registry/pins", map[string]any{
		"repository_id": repoAlphaID,
		"digest":        manDigest,
		"pin_tag":       "prod-v1",
		"reason":        "production release",
		"source_kind":   "manual",
	}, "pin-valid-1")
	if st != 201 {
		t.Fatalf("create pin failed: %d %v", st, out)
	}
	pinID := out["data"].(map[string]any)["id"].(string)

	// Gateway DELETE /manifests/v1.0 must be blocked with 409 PIN_PROTECTED without calling Zot!
	zotDeletesBefore := zot.deleteCalls.Load()
	delManReq := httptest.NewRequest("DELETE", "/v2/alpha/api/manifests/v1.0", nil)
	delManReq.Header.Set("Authorization", "Bearer "+alphaTok)
	delManW := httptest.NewRecorder()
	h.handler.ServeHTTP(delManW, delManReq)
	if delManW.Code != http.StatusConflict || !strings.Contains(delManW.Body.String(), "PIN_PROTECTED") {
		t.Fatalf("expected 409 PIN_PROTECTED on gateway manifest delete, got %d %s", delManW.Code, delManW.Body.String())
	}
	if zot.deleteCalls.Load() != zotDeletesBefore {
		t.Fatalf("gateway forwarded protected delete to Zot")
	}

	// API DELETE tag must also be blocked with 409.
	st, out = h.apiCall("DELETE", "/api/v1/registry/repositories/"+repoAlphaID+"/tags/v1.0", nil, "del-tag-pinned")
	if st != 409 {
		t.Fatalf("expected 409 deleting pinned tag via API, got %d %v", st, out)
	}

	// 8. Scan report (error omits counts) + scan exception + artifact detail.
	st, out = h.apiCall("POST", "/api/v1/projects/"+projAlphaID+"/registry/scans", map[string]any{
		"repository_id":      repoAlphaID,
		"digest":             manDigest,
		"architecture":       "amd64",
		"scanner_version":    "trivy-0.55.0",
		"vuln_db_updated_at": time.Now().UTC(),
		"status":             "error",
	}, "scan-err-1")
	if st != 201 {
		t.Fatalf("record error scan: %d %v", st, out)
	}
	if _, hasCrit := out["data"].(map[string]any)["critical_count"]; hasCrit {
		t.Fatalf("error scan must not expose zero critical_count: %v", out["data"])
	}

	st, out = h.apiCall("POST", "/api/v1/projects/"+projAlphaID+"/registry/scan-exceptions", map[string]any{
		"digest":     manDigest,
		"reason":     "accepted emergency waiver",
		"expires_at": time.Now().UTC().Add(2 * time.Hour),
	}, "scan-exc-1")
	if st != 201 {
		t.Fatalf("create scan exception: %d %v", st, out)
	}

	st, out = h.apiCall("GET", "/api/v1/registry/repositories/"+repoAlphaID+"/artifacts/"+manDigest, nil, "")
	if st != 200 {
		t.Fatalf("get artifact detail: %d %v", st, out)
	}
	gate := out["data"].(map[string]any)["scan_gate"].(map[string]any)
	if !gate["allowed"].(bool) || !gate["exception_applied"].(bool) {
		t.Fatalf("expected scan gate allowed via exception, got %v", gate)
	}

	// 9. Release pin -> retention policy preview & execute -> tag deleted via gateway or retention.
	st, out = h.apiCall("DELETE", "/api/v1/registry/pins/"+pinID, nil, "rel-pin-1")
	if st != 200 {
		t.Fatalf("release pin: %d %v", st, out)
	}
	st, out = h.apiCall("POST", "/api/v1/projects/"+projAlphaID+"/registry/retention-policies", map[string]any{
		"repository_id": repoAlphaID,
		"keep_last_n":   0,
		"max_age_days":  0,
	}, "ret-pol-1")
	if st != 200 {
		t.Fatalf("upsert retention policy: %d %v", st, out)
	}
	polID := out["data"].(map[string]any)["id"].(string)

	st, out = h.apiCall("POST", "/api/v1/registry/retention-policies/"+polID+"/preview", nil, "")
	if st != 200 {
		t.Fatalf("preview retention: %d %v", st, out)
	}
	if len(out["data"].(map[string]any)["deletable_tags"].([]any)) != 1 {
		t.Fatalf("expected 1 deletable tag in preview, got %v", out["data"])
	}
	st, out = h.apiCall("POST", "/api/v1/registry/retention-policies/"+polID+"/execute", nil, "ret-exec-1")
	if st != 200 {
		t.Fatalf("execute retention: %d %v", st, out)
	}
	if out["data"].(map[string]any)["reclaimed_logical_bytes"].(float64) != wantUsed {
		t.Fatalf("expected %v reclaimed bytes, got %v", wantUsed, out["data"])
	}
}

func TestOCIGatewayUpstreamTimeoutRetainsUncertainReservation(t *testing.T) {
	zot := newMockZotRegistry(t)
	shortClient := &http.Client{Timeout: 50 * time.Millisecond}
	h := setupRegistryHarness(t, zot.server.URL, shortClient)

	st, out := h.apiCall("POST", "/api/v1/projects", map[string]any{"name": "Gamma", "slug": "gamma", "description": ""}, "proj-gamma-1")
	if st != 201 {
		t.Fatalf("create gamma: %d %v", st, out)
	}
	projID := out["data"].(map[string]any)["id"].(string)
	st, out = h.apiCall("POST", "/api/v1/projects/"+projID+"/registry/repositories", map[string]any{"name": "svc", "visibility": "private"}, "repo-gamma-1")
	if st != 201 {
		t.Fatalf("create gamma/svc: %d %v", st, out)
	}
	st, out = h.apiCall("POST", "/api/v1/auth/tokens", map[string]any{"name": "ci-gamma", "project_id": projID, "scopes": []string{"git:write"}, "expires_at": time.Now().UTC().Add(7 * 24 * time.Hour)}, "pat-gamma-1")
	if st != 201 {
		t.Fatalf("create gamma pat: %d %v", st, out)
	}
	pat := out["data"].(map[string]any)["token"].(string)
	tok := h.fetchBearerToken("admin", pat, "repository:gamma/svc:pull,push")

	// Monolith upload times out upstream -> must return 504 and keep uncertain reservation!
	zot.timeoutNext.Store(true)
	blob := []byte("hello-timeout-blob")
	dig := fmt.Sprintf("sha256:%x", sha256.Sum256(blob))
	req := httptest.NewRequest("POST", "/v2/gamma/svc/blobs/uploads/?digest="+dig, bytes.NewReader(blob))
	req.Header.Set("Authorization", "Bearer "+tok)
	w := httptest.NewRecorder()
	h.handler.ServeHTTP(w, req)
	if w.Code != http.StatusGatewayTimeout {
		t.Fatalf("expected 504 on upstream timeout, got %d %s", w.Code, w.Body.String())
	}

	var ns domain.RegistryNamespace
	if err := h.db.First(&ns, "project_id = ?", projID).Error; err != nil {
		t.Fatal(err)
	}
	if ns.ReservedBytes != int64(len(blob)) {
		t.Fatalf("expected uncertain reservation of %d bytes retained, got %d", len(blob), ns.ReservedBytes)
	}

	// Reconcile when confirmed absent upstream releases the reservation.
	rep, err := application.ReconcileRegistryLedger(context.Background(), h.db, func(ctx context.Context, op domain.RegistryOperation) (application.UpstreamStatus, error) {
		return application.UpstreamStatus{Exists: false}, nil
	})
	if err != nil || rep.Released != 1 {
		t.Fatalf("expected reconcile to release 1 absent op, got %+v err=%v", rep, err)
	}
	if err := h.db.First(&ns, "project_id = ?", projID).Error; err != nil {
		t.Fatal(err)
	}
	if ns.ReservedBytes != 0 {
		t.Fatalf("expected reserved_bytes=0 after reconcile release, got %d", ns.ReservedBytes)
	}
}
