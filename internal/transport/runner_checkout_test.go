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
	"time"

	"github.com/google/uuid"
	"saillet/internal/domain"
)

func checkoutHTTPFixture(t *testing.T, enabled bool) (*harness, *httptest.Server, string, string, string, *http.Client, *http.Client) {
	t.Helper()
	h, authority := runnerSetup(t)
	project := h.createProject()
	repository := gitBrowseHTTPFixture(t, h, project)
	status, out, _ := h.send("POST", "/api/v1/projects/"+project+"/pipelines", map[string]any{"name": "Checkout confirmation", "repository_id": repository, "definition": pipelineTestDefinition()}, uuid.NewString(), nil)
	if status != http.StatusCreated {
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
	if status != http.StatusCreated {
		t.Fatal(status, out)
	}
	pool := data(out)["id"].(string)
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(authority.CAPEM()) {
		t.Fatal("fixture CA")
	}
	options := RunnerProtocolOptions{LeaseKey: bytes.Repeat([]byte{0x43}, 32), LeasesEnabled: true, SourcesEnabled: true, CheckoutEnabled: enabled, DataDir: h.dir}
	server := httptest.NewUnstartedServer(NewRunnerHandler(h.db, authority, options))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: roots}
	server.StartTLS()
	t.Cleanup(server.Close)
	_, client := enrollLeaseRunner(t, h, server, pool, "checkout-first")
	_, other := enrollLeaseRunner(t, h, server, pool, "checkout-other")
	return h, server, project, pipeline, version, client, other
}

func prepareCheckoutHTTP(t *testing.T, server *httptest.Server, client *http.Client) (map[string]any, map[string]any, map[string]any) {
	t.Helper()
	status, out := claimLeaseTest(t, server, client, uuid.NewString())
	if status != http.StatusOK || data(out)["lease"] == nil {
		t.Fatal("claim", status, out)
	}
	claim := data(out)
	proof := leaseProof(claim)
	status, out = runnerRequestTest(t, client, "POST", server.URL+"/runner/v1/source-snapshots", proof)
	if status != http.StatusOK {
		t.Fatal("source prepare", status, out)
	}
	snapshot := data(out)["snapshot"].(map[string]any)
	input := map[string]any{}
	for key, value := range proof {
		input[key] = value
	}
	input["operation_id"] = uuid.NewString()
	input["source_snapshot_id"] = snapshot["id"]
	input["source_sha256"] = snapshot["sha256"]
	input["source_size_bytes"] = snapshot["size_bytes"]
	return claim, snapshot, input
}
func checkoutPost(t *testing.T, server *httptest.Server, client *http.Client, input map[string]any) (int, map[string]any) {
	t.Helper()
	return runnerRequestTest(t, client, "POST", server.URL+"/runner/v1/checkout/complete", input)
}
func cloneCheckoutInput(input map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range input {
		out[k] = v
	}
	return out
}
func TestRunnerCheckoutTLSConfirmationAndIsolatedHistory(t *testing.T) {
	h, server, project, pipeline, version, client, other := checkoutHTTPFixture(t, true)
	firstRun := pipelineTestTrigger(t, h, pipeline, version, uuid.NewString())["run"].(map[string]any)
	secondRun := pipelineTestTrigger(t, h, pipeline, version, uuid.NewString())["run"].(map[string]any)
	claim, snapshot, input := prepareCheckoutHTTP(t, server, client)
	lease := claim["lease"].(map[string]any)
	runID := lease["run_id"].(string)
	otherRunID := firstRun["id"].(string)
	if runID == otherRunID {
		otherRunID = secondRun["id"].(string)
	} else if runID != secondRun["id"].(string) {
		t.Fatal("unexpected checkout run")
	}
	// Actual current Runner mTLS identity and a current, matching proof are required.
	for _, denied := range []*http.Client{server.Client(), other} {
		status, out := checkoutPost(t, server, denied, input)
		if status != 401 && status != 404 && status != 409 {
			t.Fatal("other Runner confirmed checkout", status, out)
		}
	}
	for _, change := range []map[string]any{
		{"task_ticket": "forged"}, {"generation": 999}, {"input_hash": strings.Repeat("0", 64)},
		{"source_snapshot_id": uuid.NewString()}, {"source_sha256": strings.Repeat("0", 64)}, {"source_size_bytes": int64(snapshot["size_bytes"].(float64)) + 1},
	} {
		bad := cloneCheckoutInput(input)
		bad["operation_id"] = uuid.NewString()
		for k, v := range change {
			bad[k] = v
		}
		status, out := checkoutPost(t, server, client, bad)
		if status != 401 && status != 404 && status != 409 {
			t.Fatal("invalid proof or source accepted", change, status, out)
		}
	}
	unknown := cloneCheckoutInput(input)
	unknown["job_id"] = uuid.NewString()
	if status, out := checkoutPost(t, server, client, unknown); status != 400 {
		t.Fatal("unknown field accepted", status, out)
	}
	if status, _, _ := sourceChunkRequest(t, client, server.URL+"/runner/v1/checkout/complete?task_ticket=forbidden", input, nil); status != 400 {
		t.Fatal("URL query accepted", status)
	}
	if status, _, _ := sourceChunkRequest(t, client, server.URL+"/runner/v1/checkout/complete", input, map[string]string{"Origin": "http://localhost:8080"}); status != 403 {
		t.Fatal("browser origin accepted", status)
	}
	encoded, _ := json.Marshal(input)
	duplicate := append(encoded[:len(encoded)-1], []byte(`,"source_size_bytes":1}`)...)
	req, err := http.NewRequest("POST", server.URL+"/runner/v1/checkout/complete", bytes.NewReader(duplicate))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	response, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != 400 {
		t.Fatal("duplicate key accepted", response.StatusCode)
	}

	status, out := checkoutPost(t, server, client, input)
	if status != http.StatusOK {
		t.Fatal("checkout completion", status, out)
	}
	result := data(out)
	output := result["output"].(map[string]any)
	end := result["lease"].(map[string]any)
	if result["execution_permitted"] != false || output["source_snapshot_id"] != snapshot["id"] || output["source_sha256"] != snapshot["sha256"] || output["source_size_bytes"] != snapshot["size_bytes"] || output["run_id"] != runID || end["id"] != lease["id"] || end["status"] != "released" || end["end_reason"] != "checkout_completed" {
		t.Fatal("checkout result mismatched immutable source or execution boundary", result)
	}
	status, out = checkoutPost(t, server, client, input)
	if status != http.StatusOK || data(out)["replayed"] != true || data(out)["output"].(map[string]any)["id"] != output["id"] {
		t.Fatal("completion response-loss replay", status, out)
	}
	changed := cloneCheckoutInput(input)
	changed["source_sha256"] = strings.Repeat("0", 64)
	if status, out = checkoutPost(t, server, client, changed); status != 409 {
		t.Fatal("operation conflict not rejected", status, out)
	}
	status, out, _ = h.send("GET", "/api/v1/runs/"+runID+"/checkout-outputs", nil, "", nil)
	raw, _ := json.Marshal(out)
	if status != 200 || len(data(out)["items"].([]any)) != 1 || strings.Contains(string(raw), input["task_ticket"].(string)) || strings.Contains(string(raw), "task_ticket") || strings.Contains(string(raw), "nonce") || strings.Contains(string(raw), h.dir) {
		t.Fatal("unsafe checkout metadata", status, string(raw))
	}
	var jobs []domain.PipelineJob
	if err := h.db.Where("run_id = ?", runID).Find(&jobs).Error; err != nil {
		t.Fatal(err)
	}
	for _, job := range jobs {
		if job.Type == "checkout" && job.Status != "succeeded" {
			t.Fatal("checkout not completed", job)
		}
		if job.Type == "build" && job.Status != "queued" {
			t.Fatal("build executed without executor", job)
		}
	}
	status, out, _ = h.send("GET", "/api/v1/runs/"+runID, nil, "", nil)
	current := data(out)["run"].(map[string]any)
	if status != 200 || current["status"] != "pending" || current["queue_reason"] != "runner_waiting_build_executor" {
		t.Fatal("false run execution or missing executor-wait reason", status, out)
	}
	// A completed checkout must not make an unsupported build claimable. The next
	// eligible checkout on another Run should still be considered.
	status, out = claimLeaseTest(t, server, client, uuid.NewString())
	if status != 200 || data(out)["lease"] == nil {
		t.Fatal("next checkout not considered", status, out)
	}
	next := data(out)["lease"].(map[string]any)
	if next["run_id"] != otherRunID || next["type"] != "checkout" {
		t.Fatal("unavailable build claimed or later Run starved", next)
	}
	status, out, _ = h.send("GET", "/api/v1/runs/"+runID, nil, "", nil)
	current = data(out)["run"].(map[string]any)
	if status != 200 || current["queue_reason"] != "runner_waiting_build_executor" {
		t.Fatal("coordinator lost build wait reason", status, out)
	}
	status, out, _ = h.send("POST", "/api/v1/runs/"+runID+"/cancel", map[string]any{}, uuid.NewString(), map[string]string{"If-Match": fmt.Sprint(current["revision"])})
	if status != 200 {
		t.Fatal("cancel after verified checkout", status, out)
	}
	status, out, _ = h.send("GET", "/api/v1/runs/"+runID+"/checkout-outputs", nil, "", nil)
	if status != 200 || len(data(out)["items"].([]any)) != 1 {
		t.Fatal("cancellation destroyed output history", status, out)
	}
	if err := h.db.Model(&domain.User{}).Where("id = ?", h.user.ID).Update("role", "user").Error; err != nil {
		t.Fatal(err)
	}
	if err := h.db.Model(&domain.ProjectMember{}).Where("project_id = ? AND user_id = ?", project, h.user.ID).Update("role", "reporter").Error; err != nil {
		t.Fatal(err)
	}
	status, out, _ = h.send("GET", "/api/v1/runs/"+runID+"/checkout-outputs", nil, "", nil)
	if status != 200 {
		t.Fatal("reporter history denied", status, out)
	}
	if err := h.db.Where("project_id = ? AND user_id = ?", project, h.user.ID).Delete(&domain.ProjectMember{}).Error; err != nil {
		t.Fatal(err)
	}
	status, _, _ = h.send("GET", "/api/v1/runs/"+runID+"/checkout-outputs", nil, "", nil)
	if status != 404 {
		t.Fatal("removed member retained output visibility", status)
	}
	for _, name := range []string{"test.db", "test.db-wal"} {
		if value, err := os.ReadFile(filepath.Join(h.dir, name)); err == nil && bytes.Contains(value, []byte(input["task_ticket"].(string))) {
			t.Fatal("raw task ticket persisted", name)
		}
	}
}

func TestRunnerCheckoutDisabledExpiredRotatedAndCanceled(t *testing.T) {
	t.Run("disabled", func(t *testing.T) {
		h, server, _, pipeline, version, client, _ := checkoutHTTPFixture(t, false)
		pipelineTestTrigger(t, h, pipeline, version, uuid.NewString())
		_, _, input := prepareCheckoutHTTP(t, server, client)
		status, out := checkoutPost(t, server, client, input)
		if status != 503 || out["error"].(map[string]any)["code"] != "RUNNER_CHECKOUT_DISABLED" {
			t.Fatal(status, out)
		}
	})
	t.Run("rotated ticket", func(t *testing.T) {
		h, server, _, pipeline, version, client, _ := checkoutHTTPFixture(t, true)
		pipelineTestTrigger(t, h, pipeline, version, uuid.NewString())
		claim, _, input := prepareCheckoutHTTP(t, server, client)
		status, out := runnerRequestTest(t, client, "POST", server.URL+"/runner/v1/heartbeat", leaseProof(claim))
		if status != 200 {
			t.Fatal(status, out)
		}
		if status, out := checkoutPost(t, server, client, input); status != 401 && status != 409 {
			t.Fatal("old ticket accepted", status, out)
		}
		input["task_ticket"] = data(out)["task_ticket"]
		status, out = checkoutPost(t, server, client, input)
		if status != 200 {
			t.Fatal("current ticket rejected", status, out)
		}
	})
	for _, mode := range []string{"expired", "canceled"} {
		t.Run(mode, func(t *testing.T) {
			h, server, _, pipeline, version, client, _ := checkoutHTTPFixture(t, true)
			run := pipelineTestTrigger(t, h, pipeline, version, uuid.NewString())["run"].(map[string]any)
			claim, _, input := prepareCheckoutHTTP(t, server, client)
			if mode == "expired" {
				if err := h.db.Model(&domain.RunnerLease{}).Where("id = ?", claim["lease"].(map[string]any)["id"]).Update("expires_at", time.Now().UTC().Add(-time.Minute)).Error; err != nil {
					t.Fatal(err)
				}
			} else {
				status, out, _ := h.send("GET", "/api/v1/runs/"+run["id"].(string), nil, "", nil)
				if status != 200 {
					t.Fatal(status, out)
				}
				current := data(out)["run"].(map[string]any)
				status, out, _ = h.send("POST", "/api/v1/runs/"+run["id"].(string)+"/cancel", map[string]any{}, uuid.NewString(), map[string]string{"If-Match": fmt.Sprint(current["revision"])})
				if status != 200 {
					t.Fatal(status, out)
				}
			}
			status, out := checkoutPost(t, server, client, input)
			if status != 401 && status != 409 {
				t.Fatal("inactive checkout accepted", status, out)
			}
			status, out, _ = h.send("GET", "/api/v1/runs/"+run["id"].(string)+"/checkout-outputs", nil, "", nil)
			if status != 200 || len(data(out)["items"].([]any)) != 0 {
				t.Fatal("inactive output persisted", status, out)
			}
		})
	}
}
