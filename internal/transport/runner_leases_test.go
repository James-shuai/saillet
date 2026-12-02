package transport

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"
	"saillet/internal/domain"
	"saillet/internal/runnerpki"
)

func leaseTLSFixture(t *testing.T, h *harness, authority *runnerpki.Authority, key []byte, enabled bool, sources ...bool) *httptest.Server {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(authority.CAPEM())
	options := RunnerProtocolOptions{LeaseKey: key, LeasesEnabled: enabled}
	if len(sources) > 0 && sources[0] {
		options.SourcesEnabled = true
		options.DataDir = h.dir
	}
	server := httptest.NewUnstartedServer(NewRunnerHandler(h.db, authority, options))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: roots}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server
}
func enrollLeaseRunner(t *testing.T, h *harness, server *httptest.Server, pool, name string) (string, *http.Client) {
	t.Helper()
	status, out, _ := h.send("POST", "/api/v1/runner-pools/"+pool+"/registrations", map[string]any{"name": name}, uuid.NewString(), nil)
	if status != 201 {
		t.Fatal(status, out)
	}
	registration := data(out)
	id := registration["runner"].(map[string]any)["id"].(string)
	csr, key := runnerCSRTest(t)
	status, out = runnerRequestTest(t, server.Client(), "POST", server.URL+"/runner/v1/enroll", map[string]any{"bootstrap_token": registration["bootstrap_token"], "csr_pem": csr, "os": "linux", "architecture": "amd64"})
	if status != 200 {
		t.Fatal(status, out)
	}
	return id, runnerClientTest(t, server, data(out)["certificate_pem"].(string), key)
}
func leaseHTTPFixture(t *testing.T, sources ...bool) (*harness, *httptest.Server, string, string, string, string, *http.Client, *http.Client) {
	t.Helper()
	h, authority := runnerSetup(t)
	project := h.createProject()
	repository := gitBrowseHTTPFixture(t, h, project)
	status, out, _ := h.send("POST", "/api/v1/projects/"+project+"/pipelines", map[string]any{"name": "Lease image", "repository_id": repository, "definition": pipelineTestDefinition()}, uuid.NewString(), nil)
	if status != 201 {
		t.Fatal(status, out)
	}
	pipeline := data(out)["pipeline"].(map[string]any)["id"].(string)
	version := data(out)["version"].(map[string]any)["id"].(string)
	body := runnerPoolBody(project)
	body["max_concurrent"] = 2
	body["cpu_millis"] = 8000
	body["memory_bytes"] = int64(16 << 30)
	body["disk_bytes"] = int64(80 << 30)
	status, out, _ = h.send("POST", "/api/v1/runner-pools", body, uuid.NewString(), nil)
	if status != 201 {
		t.Fatal(status, out)
	}
	pool := data(out)["id"].(string)
	server := leaseTLSFixture(t, h, authority, bytes.Repeat([]byte{0x43}, 32), true, sources...)
	first, client := enrollLeaseRunner(t, h, server, pool, "first")
	_, second := enrollLeaseRunner(t, h, server, pool, "second")
	return h, server, project, pipeline, version, first, client, second
}
func claimLeaseTest(t *testing.T, server *httptest.Server, client *http.Client, operation string) (int, map[string]any) {
	t.Helper()
	return runnerRequestTest(t, client, "POST", server.URL+"/runner/v1/claim", map[string]any{"operation_id": operation, "architecture": "amd64", "free_slots": 1})
}
func leaseProof(payload map[string]any) map[string]any {
	lease := payload["lease"].(map[string]any)
	return map[string]any{"operation_id": uuid.NewString(), "lease_id": lease["id"], "attempt": lease["attempt"], "generation": lease["generation"], "input_hash": lease["input_hash"], "task_ticket": payload["task_ticket"]}
}
func TestRunnerLeaseTLSReservationReplayFencingAndCancel(t *testing.T) {
	h, server, project, pipeline, version, _, client, other := leaseHTTPFixture(t)
	queued := pipelineTestTrigger(t, h, pipeline, version, uuid.NewString())
	run := queued["run"].(map[string]any)
	runID := run["id"].(string)
	status, out := runnerRequestTest(t, server.Client(), "POST", server.URL+"/runner/v1/claim", map[string]any{"operation_id": uuid.NewString(), "architecture": "amd64", "free_slots": 1})
	if status != 401 {
		t.Fatal("anonymous claim", status, out)
	}
	operation := uuid.NewString()
	status, out = claimLeaseTest(t, server, client, operation)
	if status != 200 {
		t.Fatal(status, out)
	}
	first := data(out)
	lease := first["lease"].(map[string]any)
	if first["execution_permitted"] != false || lease["status"] != "reserved" || lease["run_id"] != runID || lease["generation"].(float64) < 1 || lease["type"] != "checkout" {
		t.Fatal("false execution or incorrect selection", first)
	}
	ticket := first["task_ticket"].(string)
	status, out = claimLeaseTest(t, server, client, operation)
	if status != 200 || data(out)["lease"].(map[string]any)["id"] != lease["id"] || data(out)["task_ticket"] != ticket {
		t.Fatal("claim replay duplicated reservation", status, out)
	}
	status, out = runnerRequestTest(t, other, "GET", server.URL+"/runner/v1/leases/"+lease["id"].(string), nil)
	if status != 404 {
		t.Fatal("same-project other identity read lease", status, out)
	}
	proof := leaseProof(first)
	for _, change := range []map[string]any{{"task_ticket": "forged"}, {"generation": 999}, {"input_hash": strings.Repeat("0", 64)}, {"attempt": 42}} {
		bad := map[string]any{}
		for k, v := range proof {
			bad[k] = v
		}
		for k, v := range change {
			bad[k] = v
		}
		bad["operation_id"] = uuid.NewString()
		status, out = runnerRequestTest(t, client, "POST", server.URL+"/runner/v1/heartbeat", bad)
		if status != 401 && status != 409 {
			t.Fatal("bad proof accepted", change, status, out)
		}
	}
	status, out = runnerRequestTest(t, client, "POST", server.URL+"/runner/v1/heartbeat", proof)
	if status != 200 {
		t.Fatal("heartbeat", status, out)
	}
	heartbeat := data(out)
	status, out = runnerRequestTest(t, client, "POST", server.URL+"/runner/v1/heartbeat", proof)
	if status != 200 || data(out)["lease"].(map[string]any)["expires_at"] != heartbeat["lease"].(map[string]any)["expires_at"] {
		t.Fatal("heartbeat replay extended again", status, out)
	}
	status, out, _ = h.send("GET", "/api/v1/runs/"+runID+"/leases", nil, "", nil)
	raw, _ := json.Marshal(out)
	if status != 200 || len(data(out)["items"].([]any)) != 1 || strings.Contains(string(raw), ticket) || strings.Contains(string(raw), "nonce") || strings.Contains(string(raw), "task_ticket") {
		t.Fatal("unsafe browser lease metadata", status, string(raw))
	}
	status, out, _ = h.send("GET", "/api/v1/runs/"+runID, nil, "", nil)
	if status != 200 {
		t.Fatal(status, out)
	}
	current := data(out)["run"].(map[string]any)
	if current["status"] != "pending" {
		t.Fatal("reservation started run", current)
	}
	status, out, _ = h.send("POST", "/api/v1/runs/"+runID+"/cancel", map[string]any{}, uuid.NewString(), map[string]string{"If-Match": fmt.Sprint(current["revision"])})
	if status != 200 {
		t.Fatal("reserved cancel", status, out)
	}
	status, out = runnerRequestTest(t, client, "GET", server.URL+"/runner/v1/leases/"+lease["id"].(string), nil)
	if status != 200 || data(out)["lease"].(map[string]any)["status"] != "revoked" {
		t.Fatal("cancel did not revoke reservation", status, out)
	}
	status, out = runnerRequestTest(t, client, "POST", server.URL+"/runner/v1/heartbeat", leaseProof(heartbeat))
	if status != 401 && status != 409 {
		t.Fatal("canceled lease renewed", status, out)
	}
	status, out = claimLeaseTest(t, server, client, operation)
	if status != 409 {
		t.Fatal("terminal claim replay allocated another lease", status, out)
	}
	// Project readers can inspect metadata, but removal is checked on the next request.
	h.db.Model(&domain.User{}).Where("id = ?", h.user.ID).Update("role", "user")
	h.db.Model(&domain.ProjectMember{}).Where("project_id = ? AND user_id = ?", project, h.user.ID).Update("role", "reporter")
	status, out, _ = h.send("GET", "/api/v1/projects/"+project+"/leases", nil, "", nil)
	if status != 200 {
		t.Fatal("project read denied", status, out)
	}
	h.db.Where("project_id = ? AND user_id = ?", project, h.user.ID).Delete(&domain.ProjectMember{})
	status, _, _ = h.send("GET", "/api/v1/runs/"+runID+"/leases", nil, "", nil)
	if status != 404 {
		t.Fatal("removed member read lease", status)
	}
	for _, name := range []string{"test.db", "test.db-wal"} {
		if raw, err := os.ReadFile(filepath.Join(h.dir, name)); err == nil && bytes.Contains(raw, []byte(ticket)) {
			t.Fatal("raw task ticket persisted", name)
		}
	}
}
func TestRunnerLeaseCapacityEmptyReceiptReleaseAndRevocation(t *testing.T) {
	h, server, _, pipeline, version, runnerID, client, other := leaseHTTPFixture(t)
	emptyOperation := uuid.NewString()
	status, out := claimLeaseTest(t, server, client, emptyOperation)
	if status != 200 || data(out)["lease"] != nil {
		t.Fatal("empty claim", status, out)
	}
	for range 3 {
		pipelineTestTrigger(t, h, pipeline, version, uuid.NewString())
	}
	status, out = claimLeaseTest(t, server, client, emptyOperation)
	if status != 200 || data(out)["lease"] != nil {
		t.Fatal("empty claim replay unexpectedly allocated", status, out)
	}
	status, out = claimLeaseTest(t, server, client, uuid.NewString())
	if status != 200 || data(out)["lease"] == nil {
		t.Fatal(status, out)
	}
	first := data(out)
	status, out = claimLeaseTest(t, server, other, uuid.NewString())
	if status != 200 || data(out)["lease"] == nil {
		t.Fatal(status, out)
	}
	if data(out)["lease"].(map[string]any)["job_id"] == first["lease"].(map[string]any)["job_id"] {
		t.Fatal("same job claimed twice")
	}
	status, out = claimLeaseTest(t, server, client, uuid.NewString())
	if status != 200 || data(out)["lease"] != nil {
		t.Fatal("project/pool capacity exceeded", status, out)
	}
	proof := leaseProof(first)
	status, out = runnerRequestTest(t, client, "POST", server.URL+"/runner/v1/release", proof)
	if status != 200 || data(out)["lease"].(map[string]any)["status"] != "released" {
		t.Fatal("release", status, out)
	}
	status, out = runnerRequestTest(t, client, "POST", server.URL+"/runner/v1/release", proof)
	if status != 200 {
		t.Fatal("release replay", status, out)
	}
	status, out = claimLeaseTest(t, server, client, uuid.NewString())
	if status != 200 || data(out)["lease"] == nil {
		t.Fatal("released slot unavailable", status, out)
	}
	next := data(out)
	var runner domain.RunnerIdentity
	if err := h.db.First(&runner, "id = ?", runnerID).Error; err != nil {
		t.Fatal(err)
	}
	status, out, _ = h.send("POST", "/api/v1/runners/"+runnerID+"/revoke", map[string]any{}, uuid.NewString(), map[string]string{"If-Match": fmt.Sprint(runner.Revision)})
	if status != 200 {
		t.Fatal(status, out)
	}
	status, out = runnerRequestTest(t, client, "POST", server.URL+"/runner/v1/heartbeat", leaseProof(next))
	if status != 401 {
		t.Fatal("revoked Runner renewed lease", status, out)
	}
}
func TestRunnerLeaseDisabledAndClosedProtocol(t *testing.T) {
	h, authority := runnerSetup(t)
	server := leaseTLSFixture(t, h, authority, bytes.Repeat([]byte{0x23}, 32), false)
	status, out := claimLeaseTest(t, server, server.Client(), uuid.NewString())
	if status != 503 {
		t.Fatal("disabled endpoint", status, out)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(authority.CAPEM())
	enabled := httptest.NewUnstartedServer(NewRunnerHandler(h.db, authority, RunnerProtocolOptions{LeaseKey: bytes.Repeat([]byte{0x23}, 32), LeasesEnabled: true}))
	enabled.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: roots}
	enabled.StartTLS()
	defer enabled.Close()
	request, err := http.NewRequest("POST", enabled.URL+"/runner/v1/claim", strings.NewReader(`{"operation_id":"x"}`))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", "http://localhost:8080")
	response, err := enabled.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != 403 {
		t.Fatal("browser origin accepted", response.StatusCode)
	}
	status, out = runnerRequestTest(t, enabled.Client(), "POST", enabled.URL+"/runner/v1/complete", map[string]any{"status": "succeeded"})
	if status != 404 {
		t.Fatal("execution/result method exposed", status, out)
	}
}
