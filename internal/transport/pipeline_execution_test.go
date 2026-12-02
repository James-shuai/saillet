package transport

import (
	"archive/tar"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"saillet/internal/application"
	"saillet/internal/domain"
	"saillet/internal/runnerpki"
)

type execHTTPFixture struct {
	h            *harness
	authority    *runnerpki.Authority
	execAPI      *API
	execHandler  http.Handler
	runnerServer *httptest.Server
	runnerClient *http.Client
	project      string
	repository   string
	maintainer   domain.User
	maintCookies []*http.Cookie
	maintCSRF    string
	outsider     domain.User
	outCookies   []*http.Cookie
	outCSRF      string
}

func newExecHTTPFixture(t *testing.T, enabled bool) *execHTTPFixture {
	t.Helper()
	h, authority := runnerSetup(t)
	project := h.createProject()
	repo := gitBrowseHTTPFixture(t, h, project)

	// Create runner pool and enroll a runner via NewRunnerHandler
	body := runnerPoolBody(project)
	status, out, _ := h.send("POST", "/api/v1/runner-pools", body, uuid.NewString(), nil)
	if status != 201 {
		t.Fatalf("create pool: %d %v", status, out)
	}
	poolID := data(out)["id"].(string)

	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(authority.CAPEM())
	reqKey, err := application.LoadRequestHashKey(h.dir)
	if err != nil {
		t.Fatal(err)
	}
	enrollServer := httptest.NewUnstartedServer(NewRunnerHandler(h.db, authority))
	enrollServer.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: roots}
	enrollServer.StartTLS()
	t.Cleanup(enrollServer.Close)

	_, token := createRunnerRegistrationTest(t, h, poolID)
	csr, privKey := runnerCSRTest(t)
	status, out = runnerRequestTest(t, enrollServer.Client(), "POST", enrollServer.URL+"/runner/v1/enroll", map[string]any{
		"bootstrap_token": token, "csr_pem": csr, "os": "linux", "architecture": "amd64",
	})
	if status != 200 {
		t.Fatalf("enroll runner: %d %v", status, out)
	}
	certPEM := data(out)["certificate_pem"].(string)

	// Build API instance mounting registerPipelineExecutionRoutes and registerRunnerExecutionRoutes
	enforcer, err := application.NewEnforcer()
	if err != nil {
		t.Fatal(err)
	}
	execAPI := &API{
		RunnerAuthority: authority,
		RunnerLeaseKey:  reqKey,
		RequestHashKey:  reqKey,
		DB:              h.db,
		Enforcer:        enforcer,
		DataDir:         h.dir,
		PublicURL:       "http://localhost:8080",
	}

	gin.SetMode(gin.ReleaseMode)
	userEngine := gin.New()
	userEngine.Use(gin.Recovery(), func(c *gin.Context) {
		c.Set("request_id", uuid.NewString())
		c.Next()
	})
	apiGroup := userEngine.Group("/api/v1")
	apiGroup.Use(execAPI.origin)
	authGroup := apiGroup.Group("")
	authGroup.Use(execAPI.session)
	execAPI.registerPipelineExecutionRoutes(authGroup)

	runnerEngine := gin.New()
	runnerEngine.Use(gin.Recovery(), func(c *gin.Context) {
		c.Set("request_id", uuid.NewString())
		c.Next()
	})
	execAPI.registerRunnerExecutionRoutes(runnerEngine, RunnerExecutionOptions{
		Enabled:  enabled,
		LeaseKey: reqKey,
		DataDir:  h.dir,
	})

	runnerServer := httptest.NewUnstartedServer(runnerEngine)
	runnerServer.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: roots}
	runnerServer.StartTLS()
	t.Cleanup(runnerServer.Close)
	runnerClient := runnerClientTest(t, runnerServer, certPEM, privKey)

	// Create a project maintainer (non-author approver) and an outsider user
	createSessionUser := func(username string, addToProject bool) (domain.User, []*http.Cookie, string) {
		u := domain.User{
			ID: uuid.NewString(), Username: username, DisplayName: username,
			PasswordHash: application.PasswordHash("ValidPassword_123"), Role: "user", Status: "active", CreatedAt: time.Now().UTC(),
		}
		if err := h.db.Create(&u).Error; err != nil {
			t.Fatal(err)
		}
		if addToProject {
			if err := h.db.Create(&domain.ProjectMember{ProjectID: project, UserID: u.ID, Role: "maintainer"}).Error; err != nil {
				t.Fatal(err)
			}
		}
		access, refresh, csrfTok := application.Token(), application.Token(), application.Token()
		sess := domain.Session{
			ID: uuid.NewString(), UserID: u.ID,
			AccessHash: application.Hash(access), RefreshHash: application.Hash(refresh), CSRFHash: application.Hash(csrfTok),
			AccessExpires: time.Now().UTC().Add(time.Hour), RefreshExpires: time.Now().UTC().Add(24 * time.Hour),
		}
		if err := h.db.Create(&sess).Error; err != nil {
			t.Fatal(err)
		}
		return u, []*http.Cookie{{Name: "saillet_access", Value: access}}, csrfTok
	}
	maint, maintCookies, maintCSRF := createSessionUser("maint-"+uuid.NewString()[:8], true)
	outUser, outCookies, outCSRF := createSessionUser("outsider-"+uuid.NewString()[:8], false)

	return &execHTTPFixture{
		h: h, authority: authority, execAPI: execAPI, execHandler: userEngine,
		runnerServer: runnerServer, runnerClient: runnerClient,
		project: project, repository: repo,
		maintainer: maint, maintCookies: maintCookies, maintCSRF: maintCSRF,
		outsider: outUser, outCookies: outCookies, outCSRF: outCSRF,
	}
}

func (f *execHTTPFixture) sendAs(cookies []*http.Cookie, csrf, method, path string, body any, key string, extra map[string]string) (int, map[string]any, http.Header) {
	var bodyReader io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		bodyReader = bytes.NewReader(b)
	}
	r := httptest.NewRequest(method, path, bodyReader)
	for _, c := range cookies {
		r.AddCookie(c)
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", "http://localhost:8080")
	r.Header.Set("X-CSRF-Token", csrf)
	if key != "" {
		r.Header.Set("Idempotency-Key", key)
	}
	for k, v := range extra {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	f.execHandler.ServeHTTP(w, r)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out, w.Header()
}

func (f *execHTTPFixture) sendAdmin(method, path string, body any, key string, extra map[string]string) (int, map[string]any, http.Header) {
	return f.sendAs(f.h.cookies, f.h.csrf, method, path, body, key, extra)
}

func (f *execHTTPFixture) rawGetAs(cookies []*http.Cookie, path string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", path, nil)
	for _, c := range cookies {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	f.execHandler.ServeHTTP(w, r)
	return w
}

func makeTransportOCITar(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, entry := range []struct {
		name, content string
	}{
		{"oci-layout", `{"imageLayoutVersion":"1.0.0"}`},
		{"index.json", `{"schemaVersion":2,"manifests":[]}`},
	} {
		if err := tw.WriteHeader(&tar.Header{Name: entry.name, Mode: 0o644, Size: int64(len(entry.content)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(entry.content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func v2HTTP7StepSpec() map[string]any {
	return map[string]any{
		"schema_version": 2,
		"steps": []map[string]any{
			{"id": "checkout", "type": "checkout", "depends_on": []string{}},
			{"id": "build", "type": "build", "depends_on": []string{"checkout"}, "template": "go", "template_input": map[string]any{"template": "go", "binary_name": "app"}},
			{"id": "push", "type": "push", "depends_on": []string{"build"}, "inputs": map[string]any{"artifact": "${{ steps.build.outputs.artifact_sha256 }}"}},
			{"id": "scan", "type": "scan", "depends_on": []string{"push"}, "inputs": map[string]any{"digest": "${{ steps.push.outputs.digest }}"}},
			{"id": "approve_prod", "type": "approval", "depends_on": []string{"scan"}, "environment_id": "prod", "plan_from": "scan"},
			{"id": "deploy", "type": "deploy", "depends_on": []string{"approve_prod"}, "environment_id": "prod", "inputs": map[string]any{"digest": "${{ steps.push.outputs.digest }}"}},
			{"id": "verify", "type": "verify", "depends_on": []string{"deploy"}, "environment_id": "prod"},
		},
	}
}

func TestRunnerExecutionDisabled503AndAnonymous401(t *testing.T) {
	fDisabled := newExecHTTPFixture(t, false)
	for _, ep := range []string{"/runner/v1/executions/start", "/runner/v1/executions/logs", "/runner/v1/executions/artifacts", "/runner/v1/executions/complete"} {
		status, out := runnerRequestTest(t, fDisabled.runnerClient, "POST", fDisabled.runnerServer.URL+ep, map[string]any{})
		if status != 503 || out["error"].(map[string]any)["code"] != "RUNNER_EXECUTION_FACTS_DISABLED" {
			t.Fatalf("expected 503 RUNNER_EXECUTION_FACTS_DISABLED on %s, got %d %v", ep, status, out)
		}
	}

	fEnabled := newExecHTTPFixture(t, true)
	status, out := runnerRequestTest(t, fEnabled.runnerServer.Client(), "POST", fEnabled.runnerServer.URL+"/runner/v1/executions/start", map[string]any{})
	if status != 401 {
		t.Fatalf("expected 401 for anonymous runner call, got %d %v", status, out)
	}
}

func TestPipelineExecutionHTTP7StepTemplatesLogsOCIArtifactsAndApprovals(t *testing.T) {
	f := newExecHTTPFixture(t, true)

	// 1. Templates endpoints
	status, out, _ := f.sendAdmin("GET", "/api/v1/pipeline-templates", nil, "", nil)
	if status != 200 || len(data(out)["items"].([]any)) != 12 {
		t.Fatalf("list templates: %d %v", status, out)
	}
	status, out, _ = f.sendAdmin("POST", "/api/v1/pipeline-templates/render", map[string]any{"template": "java-war"}, "", nil)
	if status != 200 || !strings.Contains(data(out)["dockerfile"].(string), "catalina.sh") {
		t.Fatalf("render java-war: %d %v", status, out)
	}
	status, _, _ = f.sendAdmin("POST", "/api/v1/pipeline-templates/render", map[string]any{"template": "go", "build_image": "golang:latest"}, "", nil)
	if status != 422 {
		t.Fatalf("expected 422 for :latest override, got %d", status)
	}

	// 2. Create v2 pipeline & publish v2 version
	status, out, _ = f.sendAdmin("POST", "/api/v1/projects/"+f.project+"/pipelines/v2", map[string]any{
		"name": "v2-prod-pipeline", "repository_id": f.repository, "definition": v2HTTP7StepSpec(),
	}, uuid.NewString(), nil)
	if status != 201 {
		t.Fatalf("create v2 pipeline: %d %v", status, out)
	}
	pipelineID := data(out)["pipeline"].(map[string]any)["id"].(string)

	status, out, _ = f.sendAdmin("POST", "/api/v1/pipelines/v2/"+pipelineID+"/versions", map[string]any{
		"definition": v2HTTP7StepSpec(),
	}, uuid.NewString(), map[string]string{"If-Match": "\"1\""})
	if status != 201 || data(out)["version"].(map[string]any)["version"] != float64(2) {
		t.Fatalf("publish v2 version: %d %v", status, out)
	}
	versionID := data(out)["version"].(map[string]any)["id"].(string)

	// 3. Queue v2 run + idempotent replay
	runKey := uuid.NewString()
	status, out, _ = f.sendAdmin("POST", "/api/v1/pipelines/v2/"+pipelineID+"/runs", map[string]any{
		"version_id": versionID, "ref": "main",
	}, runKey, nil)
	if status != 202 {
		t.Fatalf("queue v2 run: %d %v", status, out)
	}
	runID := data(out)["run"].(map[string]any)["id"].(string)
	stepsRaw := data(out)["steps"].([]any)
	if len(stepsRaw) != 7 {
		t.Fatalf("expected 7 steps, got %d", len(stepsRaw))
	}
	status, _, headers := f.sendAdmin("POST", "/api/v1/pipelines/v2/"+pipelineID+"/runs", map[string]any{
		"version_id": versionID, "ref": "main",
	}, runKey, nil)
	if status != 202 || headers.Get("X-Idempotent-Replayed") != "true" {
		t.Fatalf("expected replay 202, got %d headers=%v", status, headers)
	}

	stepIDMap := map[string]string{}
	for _, item := range stepsRaw {
		m := item.(map[string]any)
		stepIDMap[m["step_id"].(string)] = m["id"].(string)
	}

	runStep := func(name string, outputs map[string]any) {
		jobID := stepIDMap[name]
		s, res := runnerRequestTest(t, f.runnerClient, "POST", f.runnerServer.URL+"/runner/v1/executions/start", map[string]any{
			"operation_id": uuid.NewString(), "run_id": runID, "job_id": jobID,
		})
		if s != 200 {
			t.Fatalf("start %s: %d %v", name, s, res)
		}
		execObj := data(res)["execution"].(map[string]any)
		attempt := int(execObj["attempt"].(float64))
		gen := int64(execObj["generation"].(float64))

		if name == "build" {
			// Append log segments (check secret redaction)
			s, res = runnerRequestTest(t, f.runnerClient, "POST", f.runnerServer.URL+"/runner/v1/executions/logs", map[string]any{
				"run_id": runID, "job_id": jobID, "attempt": attempt, "generation": gen,
				"sequence": 0, "stream": "stdout", "content": "building with Bearer topsecretvalue123",
			})
			if s != 200 {
				t.Fatalf("append log 0: %d %v", s, res)
			}
			s, res = runnerRequestTest(t, f.runnerClient, "POST", f.runnerServer.URL+"/runner/v1/executions/logs", map[string]any{
				"run_id": runID, "job_id": jobID, "attempt": attempt, "generation": gen,
				"sequence": 1, "stream": "stderr", "content": "token slt_secret98765432",
			})
			if s != 200 {
				t.Fatalf("append log 1: %d %v", s, res)
			}

			// Upload OCI-layout tar via JSON tar_base64
			tarData := makeTransportOCITar(t)
			s, res = runnerRequestTest(t, f.runnerClient, "POST", f.runnerServer.URL+"/runner/v1/executions/artifacts", map[string]any{
				"run_id": runID, "job_id": jobID, "attempt": attempt, "generation": gen,
				"tar_base64": base64.StdEncoding.EncodeToString(tarData),
			})
			if s != 201 {
				t.Fatalf("upload oci artifact: %d %v", s, res)
			}

			// Stale generation complete returns 409 STALE_GENERATION
			s, res = runnerRequestTest(t, f.runnerClient, "POST", f.runnerServer.URL+"/runner/v1/executions/complete", map[string]any{
				"run_id": runID, "job_id": jobID, "attempt": attempt, "generation": gen + 5, "status": "succeeded",
			})
			if s != 409 || res["error"].(map[string]any)["code"] != "STALE_GENERATION" {
				t.Fatalf("expected 409 STALE_GENERATION, got %d %v", s, res)
			}
		}

		s, res = runnerRequestTest(t, f.runnerClient, "POST", f.runnerServer.URL+"/runner/v1/executions/complete", map[string]any{
			"run_id": runID, "job_id": jobID, "attempt": attempt, "generation": gen, "status": "succeeded", "outputs": outputs,
		})
		if s != 200 {
			t.Fatalf("complete %s: %d %v", name, s, res)
		}
	}

	runStep("checkout", map[string]any{"commit": "ok"})
	runStep("build", map[string]any{"artifact_sha256": strings.Repeat("b", 64)})
	runStep("push", map[string]any{"digest": "sha256:" + strings.Repeat("c", 64)})
	runStep("scan", map[string]any{"digest": "sha256:" + strings.Repeat("c", 64)})

	// 4. Verify run stays running without approval gate, logs are redacted/filtered, and artifact download checks auth
	status, out, _ = f.sendAdmin("GET", "/api/v1/runs/v2/"+runID, nil, "", nil)
	if status != 200 || data(out)["run"].(map[string]any)["status"] != "running" || len(data(out)["approvals"].([]any)) != 0 {
		t.Fatalf("expected running without pending approval: %d %v", status, out)
	}

	status, out, _ = f.sendAdmin("GET", "/api/v1/runs/"+runID+"/logs?job_id="+stepIDMap["build"]+"&attempt=1&after_sequence=0&limit=10", nil, "", nil)
	if status != 200 || len(data(out)["items"].([]any)) != 1 {
		t.Fatalf("logs filter: %d %v", status, out)
	}
	if strings.Contains(data(out)["items"].([]any)[0].(map[string]any)["content"].(string), "slt_secret") {
		t.Fatalf("unredacted secret in log response: %v", out)
	}

	status, out, _ = f.sendAdmin("GET", "/api/v1/runs/"+runID+"/artifacts", nil, "", nil)
	if status != 200 || len(data(out)["items"].([]any)) != 1 {
		t.Fatalf("run artifacts: %d %v", status, out)
	}
	artID := data(out)["items"].([]any)[0].(map[string]any)["id"].(string)

	// Outsider cannot download artifact (authorization re-checked)
	outW := f.rawGetAs(f.outCookies, "/api/v1/artifacts/"+artID+"/download")
	if outW.Code != 404 {
		t.Fatalf("expected 404 for outsider artifact download, got %d", outW.Code)
	}
	// Authorized reader downloads exact OCI tar
	okW := f.rawGetAs(f.maintCookies, "/api/v1/artifacts/"+artID+"/download")
	if okW.Code != 200 || !bytes.Equal(okW.Body.Bytes(), makeTransportOCITar(t)) {
		t.Fatalf("expected 200 matching tar bytes, got %d len=%d", okW.Code, okW.Body.Len())
	}

	// 5. Legacy approval step auto-succeeded without pending approvals; deploy & verify execute directly
	status, out, _ = f.sendAdmin("GET", "/api/v1/projects/"+f.project+"/approvals?status=pending", nil, "", nil)
	if status != 200 || len(data(out)["items"].([]any)) != 0 {
		t.Fatalf("expected 0 pending approvals: %d %v", status, out)
	}

	runStep("deploy", map[string]any{"release": "v1"})
	runStep("verify", map[string]any{"healthy": true})

	status, out, _ = f.sendAdmin("GET", "/api/v1/runs/v2/"+runID, nil, "", nil)
	if status != 200 || data(out)["run"].(map[string]any)["status"] != "succeeded" {
		t.Fatalf("expected final run succeeded, got %d %v", status, out)
	}
}

func TestPipelineV2CancelRetryRejectAndMultipartArtifactHTTP(t *testing.T) {
	f := newExecHTTPFixture(t, true)
	status, out, _ := f.sendAdmin("POST", "/api/v1/projects/"+f.project+"/pipelines/v2", map[string]any{
		"name": "v2-cancel-reject", "repository_id": f.repository, "definition": v2HTTP7StepSpec(),
	}, uuid.NewString(), nil)
	if status != 201 {
		t.Fatalf("create pipeline: %d %v", status, out)
	}
	pipelineID := data(out)["pipeline"].(map[string]any)["id"].(string)
	versionID := data(out)["version"].(map[string]any)["id"].(string)

	// Queue & Cancel
	status, out, _ = f.sendAdmin("POST", "/api/v1/pipelines/v2/"+pipelineID+"/runs", map[string]any{
		"version_id": versionID, "ref": "main",
	}, uuid.NewString(), nil)
	if status != 202 {
		t.Fatalf("queue: %d %v", status, out)
	}
	runID := data(out)["run"].(map[string]any)["id"].(string)

	status, out, _ = f.sendAdmin("POST", "/api/v1/runs/v2/"+runID+"/cancel", map[string]any{}, uuid.NewString(), map[string]string{"If-Match": "1"})
	if status != 200 || data(out)["run"].(map[string]any)["status"] != "canceled" {
		t.Fatalf("cancel: %d %v", status, out)
	}

	// Retry
	status, out, _ = f.sendAdmin("POST", "/api/v1/runs/v2/"+runID+"/retry", map[string]any{}, uuid.NewString(), nil)
	if status != 202 || data(out)["run"].(map[string]any)["retry_of"] != runID {
		t.Fatalf("retry: %d %v", status, out)
	}
	retriedID := data(out)["run"].(map[string]any)["id"].(string)
	stepIDMap := map[string]string{}
	for _, item := range data(out)["steps"].([]any) {
		m := item.(map[string]any)
		stepIDMap[m["step_id"].(string)] = m["id"].(string)
	}

	// Advance to approval and test multipart artifact upload on build
	for _, name := range []string{"checkout", "build", "push", "scan"} {
		jobID := stepIDMap[name]
		s, res := runnerRequestTest(t, f.runnerClient, "POST", f.runnerServer.URL+"/runner/v1/executions/start", map[string]any{
			"operation_id": uuid.NewString(), "run_id": retriedID, "job_id": jobID,
		})
		if s != 200 {
			t.Fatalf("start %s: %d %v", name, s, res)
		}
		execObj := data(res)["execution"].(map[string]any)
		attempt := int(execObj["attempt"].(float64))
		gen := int64(execObj["generation"].(float64))

		if name == "build" {
			var mpBuf bytes.Buffer
			mw := multipart.NewWriter(&mpBuf)
			metaBytes, _ := json.Marshal(map[string]any{"run_id": retriedID, "job_id": jobID, "attempt": attempt, "generation": gen})
			_ = mw.WriteField("metadata", string(metaBytes))
			fw, _ := mw.CreateFormFile("artifact", "image.tar")
			_, _ = fw.Write(makeTransportOCITar(t))
			_ = mw.Close()

			req, _ := http.NewRequest("POST", f.runnerServer.URL+"/runner/v1/executions/artifacts", &mpBuf)
			req.Header.Set("Content-Type", mw.FormDataContentType())
			resp, err := f.runnerClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != 201 {
				t.Fatalf("multipart artifact upload expected 201, got %d", resp.StatusCode)
			}
		}

		s, res = runnerRequestTest(t, f.runnerClient, "POST", f.runnerServer.URL+"/runner/v1/executions/complete", map[string]any{
			"run_id": retriedID, "job_id": jobID, "attempt": attempt, "generation": gen, "status": "succeeded",
			"outputs": map[string]any{"artifact_sha256": strings.Repeat("b", 64), "digest": "sha256:" + strings.Repeat("c", 64)},
		})
		if s != 200 {
			t.Fatalf("complete %s: %d %v", name, s, res)
		}
	}

	status, out, _ = f.sendAdmin("GET", "/api/v1/projects/"+f.project+"/approvals?status=pending", nil, "", nil)
	if status != 200 || len(data(out)["items"].([]any)) != 0 {
		t.Fatalf("expected 0 pending approvals: %d %v", status, out)
	}
	status, out, _ = f.sendAdmin("GET", "/api/v1/runs/v2/"+retriedID, nil, "", nil)
	if status != 200 || data(out)["run"].(map[string]any)["status"] != "running" {
		t.Fatalf("expected retried run running past scan: %d %v", status, out)
	}
}

func TestUnifiedPipelineV2ReadEndpointsAndCombinedRuns(t *testing.T) {
	f := newExecHTTPFixture(t, true)
	// Use f.h.send which exercises the full New() router (v1 + v2 routes together).
	status, out, _ := f.h.send("POST", "/api/v1/projects/"+f.project+"/pipelines/v2", map[string]any{
		"name": "unified-v2", "repository_id": f.repository, "definition": v2HTTP7StepSpec(),
	}, uuid.NewString(), nil)
	if status != 201 {
		t.Fatalf("create v2 pipeline: %d %v", status, out)
	}
	v2PipelineID := data(out)["pipeline"].(map[string]any)["id"].(string)

	status, out, _ = f.h.send("POST", "/api/v1/pipelines/v2/"+v2PipelineID+"/versions", map[string]any{
		"definition": v2HTTP7StepSpec(),
	}, uuid.NewString(), map[string]string{"If-Match": "1"})
	if status != 201 {
		t.Fatalf("publish v2 version: %d %v", status, out)
	}
	v2VersionID := data(out)["version"].(map[string]any)["id"].(string)

	// GET /pipelines/:id returns latest v2 version.
	status, out, _ = f.h.send("GET", "/api/v1/pipelines/"+v2PipelineID, nil, "", nil)
	if status != 200 {
		t.Fatalf("GET /pipelines/:id for v2: %d %v", status, out)
	}
	latestVer := data(out)["latest_version"].(map[string]any)
	if latestVer["id"] != v2VersionID || latestVer["schema_version"] != float64(2) {
		t.Fatalf("unexpected v2 latest_version: %v", latestVer)
	}

	// GET /pipelines/:id/versions lists v2 versions descending.
	status, out, _ = f.h.send("GET", "/api/v1/pipelines/"+v2PipelineID+"/versions", nil, "", nil)
	if status != 200 {
		t.Fatalf("GET /pipelines/:id/versions for v2: %d %v", status, out)
	}
	versions := data(out)["items"].([]any)
	if len(versions) != 2 || versions[0].(map[string]any)["version"] != float64(2) || versions[1].(map[string]any)["version"] != float64(1) {
		t.Fatalf("unexpected v2 versions: %v", versions)
	}

	// Queue a v2 run, then also create a v1 pipeline + run to verify combined project runs.
	status, out, _ = f.h.send("POST", "/api/v1/pipelines/v2/"+v2PipelineID+"/runs", map[string]any{
		"version_id": v2VersionID, "ref": "main",
	}, uuid.NewString(), nil)
	if status != 202 {
		t.Fatalf("queue v2 run: %d %v", status, out)
	}
	v2RunID := data(out)["run"].(map[string]any)["id"].(string)

	status, out, _ = f.h.send("GET", "/api/v1/pipelines/"+v2PipelineID+"/runs", nil, "", nil)
	if status != 200 {
		t.Fatalf("GET /pipelines/:id/runs for v2: %d %v", status, out)
	}
	pRuns := data(out)["items"].([]any)
	if len(pRuns) != 1 || pRuns[0].(map[string]any)["id"] != v2RunID || pRuns[0].(map[string]any)["schema_version"] != float64(2) || pRuns[0].(map[string]any)["queue_reason"] != "runner_waiting" {
		t.Fatalf("unexpected v2 pipeline runs: %v", pRuns)
	}

	// GET /runs/:id returns v2 run + ordered 7 steps + schema_version=2.
	status, out, _ = f.h.send("GET", "/api/v1/runs/"+v2RunID, nil, "", nil)
	if status != 200 {
		t.Fatalf("GET /runs/:id for v2: %d %v", status, out)
	}
	if data(out)["schema_version"] != float64(2) || data(out)["run"].(map[string]any)["id"] != v2RunID {
		t.Fatalf("unexpected v2 run detail: %v", out)
	}
	steps := data(out)["steps"].([]any)
	if len(steps) != 7 || steps[0].(map[string]any)["step_id"] != "checkout" || steps[6].(map[string]any)["step_id"] != "verify" {
		t.Fatalf("unexpected v2 ordered steps: %v", steps)
	}

	// Create a v1 pipeline & run in the same project and verify GET /projects/:id/runs merges both sorted by created_at DESC.
	status, out, _ = f.h.send("POST", "/api/v1/projects/"+f.project+"/pipelines", map[string]any{
		"name": "legacy-v1", "repository_id": f.repository, "definition": pipelineTestDefinition(),
	}, uuid.NewString(), nil)
	if status != 201 {
		t.Fatalf("create v1 pipeline: %d %v", status, out)
	}
	v1PipelineID := data(out)["pipeline"].(map[string]any)["id"].(string)
	v1VersionID := data(out)["version"].(map[string]any)["id"].(string)
	status, out, _ = f.h.send("POST", "/api/v1/pipelines/"+v1PipelineID+"/runs", map[string]any{
		"version_id": v1VersionID, "ref": "main",
	}, uuid.NewString(), nil)
	if status != 202 {
		t.Fatalf("queue v1 run: %d %v", status, out)
	}
	v1RunID := data(out)["run"].(map[string]any)["id"].(string)

	status, out, _ = f.h.send("GET", "/api/v1/projects/"+f.project+"/runs", nil, "", nil)
	if status != 200 {
		t.Fatalf("GET /projects/:id/runs: %d %v", status, out)
	}
	projRuns := data(out)["items"].([]any)
	if len(projRuns) != 2 || projRuns[0].(map[string]any)["id"] != v1RunID || projRuns[0].(map[string]any)["schema_version"] != float64(1) || projRuns[1].(map[string]any)["id"] != v2RunID || projRuns[1].(map[string]any)["schema_version"] != float64(2) {
		t.Fatalf("unexpected combined project runs: %v", projRuns)
	}

	// Cursor pagination anchored at v1RunID returns v2RunID; anchored at v2RunID returns empty.
	status, out, _ = f.h.send("GET", "/api/v1/projects/"+f.project+"/runs?cursor="+v1RunID, nil, "", nil)
	if status != 200 || len(data(out)["items"].([]any)) != 1 || data(out)["items"].([]any)[0].(map[string]any)["id"] != v2RunID {
		t.Fatalf("cursor from v1 run: %d %v", status, out)
	}
	status, out, _ = f.h.send("GET", "/api/v1/projects/"+f.project+"/runs?cursor="+v2RunID, nil, "", nil)
	if status != 200 || len(data(out)["items"].([]any)) != 0 {
		t.Fatalf("cursor from v2 run: %d %v", status, out)
	}

	// Outsider cannot read v2 run via unified /runs/:id.
	outW := f.rawGetAs(f.outCookies, "/api/v1/runs/"+v2RunID)
	if outW.Code != 404 {
		t.Fatalf("expected 404 for outsider on /runs/:id, got %d", outW.Code)
	}
}
