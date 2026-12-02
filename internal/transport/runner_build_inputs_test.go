package transport

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"saillet/internal/application"
	"saillet/internal/domain"
)

func buildInputHTTPFixture(t *testing.T, enabled bool) (*harness, *httptest.Server, string, string, string, string, *http.Client, *http.Client, *http.Client) {
	t.Helper()
	h, authority := runnerSetup(t)
	project := h.createProject()
	status, otherResult, _ := h.send("POST", "/api/v1/projects", map[string]any{"name": "Build outsider", "slug": "build-outsider"}, uuid.NewString(), nil)
	if status != http.StatusCreated {
		t.Fatal(status, otherResult)
	}
	otherProject := data(otherResult)["id"].(string)
	repository := gitBrowseHTTPFixture(t, h, project)
	status, out, _ := h.send("POST", "/api/v1/projects/"+project+"/pipelines", map[string]any{"name": "Build source handoff", "repository_id": repository, "definition": pipelineTestDefinition()}, uuid.NewString(), nil)
	if status != http.StatusCreated {
		t.Fatal(status, out)
	}
	pipeline := data(out)["pipeline"].(map[string]any)["id"].(string)
	version := data(out)["version"].(map[string]any)["id"].(string)
	createPool := func(project string) string {
		body := runnerPoolBody(project)
		body["max_concurrent"] = 2
		body["cpu_millis"] = 8000
		body["memory_bytes"] = int64(16 << 30)
		body["disk_bytes"] = int64(80 << 30)
		status, out, _ := h.send("POST", "/api/v1/runner-pools", body, uuid.NewString(), nil)
		if status != http.StatusCreated {
			t.Fatal(status, out)
		}
		return data(out)["id"].(string)
	}
	pool, otherPool := createPool(project), createPool(otherProject)
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(authority.CAPEM()) {
		t.Fatal("fixture CA")
	}
	options := RunnerProtocolOptions{LeaseKey: bytes.Repeat([]byte{0x43}, 32), LeasesEnabled: true, SourcesEnabled: true, CheckoutEnabled: true, BuildInputsEnabled: enabled, DataDir: h.dir}
	server := httptest.NewUnstartedServer(NewRunnerHandler(h.db, authority, options))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: roots}
	server.StartTLS()
	t.Cleanup(server.Close)
	producerID, producer := enrollLeaseRunner(t, h, server, pool, "producer")
	_, consumer := enrollLeaseRunner(t, h, server, pool, "consumer")
	_, outsider := enrollLeaseRunner(t, h, server, otherPool, "outsider")
	return h, server, project, pipeline, version, producerID, producer, consumer, outsider
}
func postBuild(t *testing.T, server *httptest.Server, client *http.Client, path string, body map[string]any) (int, map[string]any) {
	t.Helper()
	return runnerRequestTest(t, client, "POST", server.URL+"/runner/v1/build-inputs/"+path, body)
}
func makeReadyBuild(t *testing.T, h *harness, server *httptest.Server, pipeline, version string, producer *http.Client) (map[string]any, map[string]any, map[string]any) {
	t.Helper()
	run := pipelineTestTrigger(t, h, pipeline, version, uuid.NewString())["run"].(map[string]any)
	claim, snapshot, input := prepareCheckoutHTTP(t, server, producer)
	status, out := checkoutPost(t, server, producer, input)
	if status != http.StatusOK {
		t.Fatal("checkout completion", status, out)
	}
	if claim["lease"].(map[string]any)["run_id"] != run["id"] {
		t.Fatal("unexpected run")
	}
	return run, snapshot, data(out)["output"].(map[string]any)
}
func TestRunnerBuildInputTLSCrossRunnerHandoff(t *testing.T) {
	h, server, project, pipeline, version, producerID, producer, consumer, outsider := buildInputHTTPFixture(t, true)
	run, snapshot, output := makeReadyBuild(t, h, server, pipeline, version, producer)
	runID := run["id"].(string)
	operation := uuid.NewString()
	args := map[string]any{"operation_id": operation, "architecture": "amd64", "free_slots": 1}
	if status, out := postBuild(t, server, server.Client(), "claim", args); status != 401 {
		t.Fatal("anonymous", status, out)
	}
	malformed := cloneCheckoutInput(args)
	malformed["job_id"] = uuid.NewString()
	if status, out := postBuild(t, server, consumer, "claim", malformed); status != 400 {
		t.Fatal("arbitrary job selection", status, out)
	}
	// Existing checkout-only claim retains its own empty decision and cannot be
	// used to change the meaning of the same operation ID.
	status, out := runnerRequestTest(t, consumer, "POST", server.URL+"/runner/v1/claim", args)
	if status != 200 || data(out)["lease"] != nil {
		t.Fatal("legacy claim handed out build", status, out)
	}
	if status, out = postBuild(t, server, consumer, "claim", args); status != 409 {
		t.Fatal("cross-claim operation ID reused", status, out)
	}
	args["operation_id"] = uuid.NewString()
	status, out = postBuild(t, server, consumer, "claim", args)
	if status != 200 {
		t.Fatal("build input claim", status, out)
	}
	claim := data(out)
	lease, ok := claim["lease"].(map[string]any)
	if !ok || lease["type"] != "build" || lease["run_id"] != runID || claim["execution_permitted"] != false || lease["runner_id"] == producerID {
		t.Fatal("incorrect consumer-bound lease", claim)
	}
	status, out = postBuild(t, server, consumer, "claim", args)
	if status != 200 || data(out)["lease"].(map[string]any)["id"] != lease["id"] || data(out)["task_ticket"] != claim["task_ticket"] {
		t.Fatal("claim replay", status, out)
	}
	proof := leaseProof(claim)
	for _, wrong := range []*http.Client{producer, outsider, server.Client()} {
		if status, out = postBuild(t, server, wrong, "source", proof); status != 401 && status != 404 && status != 409 {
			t.Fatal("other identity read build input", status, out)
		}
	}
	for _, change := range []map[string]any{{"task_ticket": "forged"}, {"generation": 999}, {"input_hash": strings.Repeat("0", 64)}, {"source_snapshot_id": uuid.NewString()}} {
		bad := cloneCheckoutInput(proof)
		bad["operation_id"] = uuid.NewString()
		for k, v := range change {
			bad[k] = v
		}
		if status, out = postBuild(t, server, consumer, "source", bad); status != 400 && status != 401 && status != 404 && status != 409 {
			t.Fatal("bad input accepted", change, status, out)
		}
	}
	status, out = postBuild(t, server, consumer, "source", proof)
	if status != 200 {
		t.Fatal("consumer input", status, out)
	}
	binding := data(out)["input"].(map[string]any)
	if data(out)["execution_permitted"] != false || binding["execution_permitted"] != false || binding["lease_id"] != lease["id"] || binding["runner_id"] != lease["runner_id"] || binding["source_snapshot_id"] != snapshot["id"] || binding["checkout_output_id"] != output["id"] || binding["source_sha256"] != snapshot["sha256"] || binding["run_id"] != runID {
		t.Fatal("input scope not bound", binding)
	}
	producerSnapshot := binding["source_snapshot"].(map[string]any)
	producerOutput := binding["checkout_output"].(map[string]any)
	if producerSnapshot["id"] != snapshot["id"] || producerSnapshot["runner_id"] != producerID || producerSnapshot["lease_id"] == lease["id"] || producerOutput["id"] != output["id"] || producerOutput["runner_id"] != producerID || producerOutput["source_snapshot_id"] != snapshot["id"] {
		t.Fatal("producer provenance was rewritten as consumer", binding)
	}
	raw, _ := json.Marshal(out)
	if strings.Contains(string(raw), claim["task_ticket"].(string)) || strings.Contains(string(raw), "task_ticket") || strings.Contains(string(raw), h.dir) {
		t.Fatal("metadata leaked credentials/path", string(raw))
	}
	// Revoking the old producer does not erase an already committed source fact.
	var producerRow domain.RunnerIdentity
	if err := h.db.First(&producerRow, "id = ?", producerID).Error; err != nil {
		t.Fatal(err)
	}
	status, out, _ = h.send("POST", "/api/v1/runners/"+producerID+"/revoke", map[string]any{}, uuid.NewString(), map[string]string{"If-Match": fmt.Sprint(producerRow.Revision)})
	if status != 200 {
		t.Fatal("producer revoke", status, out)
	}
	if status, out = postBuild(t, server, consumer, "source", proof); status != 200 {
		t.Fatal("producer revoke destroyed historic source", status, out)
	}
	contentURL := server.URL + "/runner/v1/build-inputs/content"
	size := int64(binding["source_size_bytes"].(float64))
	var archive []byte
	for offset := int64(0); offset < size; {
		status, headers, chunk := sourceChunkRequest(t, consumer, contentURL, sourceChunkBody(proof, offset, 97), nil)
		expected := min(int64(97), size-offset)
		if status != 206 || int64(len(chunk)) != expected || headers.Get("Content-Range") != fmt.Sprintf("bytes %d-%d/%d", offset, offset+expected-1, size) || headers.Get("X-Saillet-Source-SHA256") != binding["source_sha256"] || headers.Get("X-Saillet-Source-Size") != fmt.Sprint(size) || headers.Get("X-Saillet-Execution-Permitted") != "false" || headers.Get("Cache-Control") != "no-store" {
			t.Fatal("bad chunk", status, headers)
		}
		archive = append(archive, chunk...)
		offset += int64(len(chunk))
	}
	sum := sha256.Sum256(archive)
	if hex.EncodeToString(sum[:]) != binding["source_sha256"] {
		t.Fatal("digest")
	}
	tr := tar.NewReader(bytes.NewReader(archive))
	entry, err := tr.Next()
	if err != nil || entry.Name != "README.md" {
		t.Fatal("wrong source", entry, err)
	}
	body, err := io.ReadAll(tr)
	if err != nil || string(body) != "轻帆\n" {
		t.Fatal("wrong fixed blob", err)
	}
	if status, _, _ := sourceChunkRequest(t, consumer, contentURL, sourceChunkBody(proof, size, 1), nil); status != 416 {
		t.Fatal("end offset", status)
	}
	if status, _, _ := sourceChunkRequest(t, consumer, contentURL, sourceChunkBody(proof, 0, 1<<20+1), nil); status != 422 {
		t.Fatal("overlong", status)
	}
	if status, _, _ := sourceChunkRequest(t, consumer, contentURL+"?ticket=never", sourceChunkBody(proof, 0, 1), nil); status != 400 {
		t.Fatal("query", status)
	}
	if status, _, _ := sourceChunkRequest(t, consumer, contentURL, sourceChunkBody(proof, 0, 1), map[string]string{"Range": "bytes=0-1"}); status != 400 {
		t.Fatal("Range header", status)
	}
	if status, _, _ := sourceChunkRequest(t, consumer, server.URL+"/runner/v1/build-inputs/source", proof, map[string]string{"Range": "bytes=0-1"}); status != 400 {
		t.Fatal("Range on metadata", status)
	}
	encoded, _ := json.Marshal(sourceChunkBody(proof, 0, 1))
	duplicate := append(encoded[:len(encoded)-1], []byte(`,"offset":9}`)...)
	req, err := http.NewRequest("POST", contentURL, bytes.NewReader(duplicate))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	response, err := consumer.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != 400 {
		t.Fatal("duplicate field accepted", response.StatusCode)
	}

	if status, _, _ := sourceChunkRequest(t, consumer, contentURL, sourceChunkBody(proof, 0, 1), map[string]string{"Origin": "http://localhost:8080"}); status != 403 {
		t.Fatal("browser origin", status)
	}
	// Rotated tickets and cancellation revoke access to all subsequent chunks.
	heartbeat := cloneCheckoutInput(proof)
	heartbeat["operation_id"] = uuid.NewString()
	status, out = runnerRequestTest(t, consumer, "POST", server.URL+"/runner/v1/heartbeat", heartbeat)
	if status != 200 {
		t.Fatal("heartbeat", status, out)
	}
	if status, _, _ := sourceChunkRequest(t, consumer, contentURL, sourceChunkBody(proof, 0, 1), nil); status != 401 && status != 409 {
		t.Fatal("stale ticket", status)
	}
	fresh := leaseProof(data(out))
	if status, _, _ := sourceChunkRequest(t, consumer, contentURL, sourceChunkBody(fresh, 0, 1), nil); status != 206 {
		t.Fatal("fresh ticket", status)
	}
	status, out, _ = h.send("GET", "/api/v1/runs/"+runID, nil, "", nil)
	current := data(out)["run"].(map[string]any)
	if status != 200 || current["status"] != "pending" {
		t.Fatal("false execution", status, out)
	}
	status, out, _ = h.send("POST", "/api/v1/runs/"+runID+"/cancel", map[string]any{}, uuid.NewString(), map[string]string{"If-Match": fmt.Sprint(current["revision"])})
	if status != 200 {
		t.Fatal("cancel", status, out)
	}
	if status, _, _ := sourceChunkRequest(t, consumer, contentURL, sourceChunkBody(fresh, 0, 1), nil); status != 401 && status != 409 {
		t.Fatal("cancel retained source", status)
	}
	var jobs []domain.PipelineJob
	if err := h.db.Where("project_id = ? AND run_id = ?", project, runID).Find(&jobs).Error; err != nil {
		t.Fatal(err)
	}
	for _, job := range jobs {
		if job.Type == "build" && job.Status != "canceled" {
			t.Fatal("build result fabricated", job)
		}
	}
}
func TestRunnerBuildInputDisabled(t *testing.T) {
	_, server, _, _, _, _, _, consumer, _ := buildInputHTTPFixture(t, false)
	for _, path := range []string{"claim", "source", "content"} {
		status, out := postBuild(t, server, consumer, path, map[string]any{})
		if status != 503 || out["error"].(map[string]any)["code"] != "RUNNER_BUILD_INPUTS_DISABLED" {
			t.Fatal(path, status, out)
		}
	}
}

func TestBindBuildInputRequiresExactFieldNames(t *testing.T) {
	schemas := []struct {
		name   string
		target func() any
		body   string
		fields []string
		extra  string
	}{
		{"claim", func() any { return &application.RunnerClaimInput{} },
			`{"operation_id":"op","architecture":"amd64","free_slots":1}`,
			[]string{"operation_id", "architecture", "free_slots"}, "task_ticket"},
		{"source", func() any { return &application.RunnerLeaseProof{} },
			`{"operation_id":"op","lease_id":"lease","attempt":1,"generation":2,"input_hash":"hash","task_ticket":"ticket"}`,
			[]string{"operation_id", "lease_id", "attempt", "generation", "input_hash", "task_ticket"}, "offset"},
		{"content", func() any { return &runnerSourceChunkInput{} },
			`{"operation_id":"op","lease_id":"lease","attempt":1,"generation":2,"input_hash":"hash","task_ticket":"ticket","offset":0,"length":1}`,
			[]string{"operation_id", "lease_id", "attempt", "generation", "input_hash", "task_ticket", "offset", "length"}, "architecture"},
	}
	bind := func(t *testing.T, body string, target any, want bool) {
		t.Helper()
		recorder := httptest.NewRecorder()
		ctx, _ := gin.CreateTestContext(recorder)
		ctx.Request = httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
		got := (&API{}).bindBuildInput(ctx, target)
		if got != want {
			t.Fatalf("bind returned %t, want %t: %s", got, want, body)
		}
		if !want && recorder.Code != http.StatusBadRequest {
			t.Fatalf("unexpected rejection status: %d", recorder.Code)
		}
	}
	for _, schema := range schemas {
		t.Run(schema.name, func(t *testing.T) {
			bind(t, schema.body, schema.target(), true)
			bind(t, strings.TrimSuffix(schema.body, "}")+`,"`+schema.extra+`":null}`, schema.target(), false)
			for _, field := range schema.fields {
				t.Run(field, func(t *testing.T) {
					key := `"` + field + `"`
					upper := `"` + strings.ToUpper(field) + `"`
					// Reject a noncanonical spelling on its own and alongside
					// the canonical spelling, even if Go would decode both.
					bind(t, strings.Replace(schema.body, key, upper, 1), schema.target(), false)
					bind(t, strings.TrimSuffix(schema.body, "}")+`,`+upper+`:null}`, schema.target(), false)
					bind(t, strings.TrimSuffix(schema.body, "}")+`,`+key+`:null}`, schema.target(), false)
				})
			}
		})
	}
	// Go also folds certain non-ASCII letters when matching JSON field names.
	bind(t, `{"taſk_ticket":"ticket"}`, &application.RunnerLeaseProof{}, false)
	bind(t, `{}`, &struct{}{}, false)
}
