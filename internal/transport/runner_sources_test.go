package transport

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"
	"saillet/internal/domain"
)

func sourceChunkRequest(t *testing.T, client *http.Client, url string, body map[string]any, headers map[string]string) (int, http.Header, []byte) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest("POST", url, bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, err = io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, resp.Header, raw
}
func sourceChunkBody(proof map[string]any, offset, length int64) map[string]any {
	body := map[string]any{}
	for k, v := range proof {
		body[k] = v
	}
	body["offset"] = offset
	body["length"] = length
	return body
}
func TestRunnerSourceTLSImmutableChunkHandoffAndCancel(t *testing.T) {
	h, server, project, pipeline, version, _, client, other := leaseHTTPFixture(t, true)
	queued := pipelineTestTrigger(t, h, pipeline, version, uuid.NewString())
	runID := queued["run"].(map[string]any)["id"].(string)
	status, out := claimLeaseTest(t, server, client, uuid.NewString())
	if status != 200 {
		t.Fatal(status, out)
	}
	claim := data(out)
	proof := leaseProof(claim)
	status, out = runnerRequestTest(t, client, "POST", server.URL+"/runner/v1/source-snapshots", proof)
	if status != 200 {
		t.Fatal("prepare", status, out)
	}
	prepared := data(out)
	snapshot := prepared["snapshot"].(map[string]any)
	id := snapshot["id"].(string)
	size := int64(snapshot["size_bytes"].(float64))
	if prepared["execution_permitted"] != false || snapshot["status"] != "ready" || snapshot["commit_sha"] != claim["lease"].(map[string]any)["commit_sha"] || size < 1 {
		t.Fatal(prepared)
	}
	status, out = runnerRequestTest(t, client, "POST", server.URL+"/runner/v1/source-snapshots", proof)
	if status != 200 || data(out)["snapshot"].(map[string]any)["id"] != id || data(out)["replayed"] != true {
		t.Fatal("prepare replay", status, out)
	}
	contentURL := server.URL + "/runner/v1/source-snapshots/" + id + "/content"
	var archive []byte
	for offset := int64(0); offset < size; {
		status, headers, chunk := sourceChunkRequest(t, client, contentURL, sourceChunkBody(proof, offset, 97), nil)
		expected := min(int64(97), size-offset)
		if status != 206 || int64(len(chunk)) != expected || headers.Get("Content-Range") != fmt.Sprintf("bytes %d-%d/%d", offset, offset+expected-1, size) || headers.Get("X-Saillet-Source-SHA256") != snapshot["sha256"] || headers.Get("X-Saillet-Source-Size") != fmt.Sprint(size) || headers.Get("X-Saillet-Execution-Permitted") != "false" || headers.Get("Cache-Control") != "no-store" || headers.Get("Content-Type") != "application/octet-stream" {
			t.Fatal(status, headers, string(chunk))
		}
		archive = append(archive, chunk...)
		offset += int64(len(chunk))
	}
	sum := sha256.Sum256(archive)
	if hex.EncodeToString(sum[:]) != snapshot["sha256"] {
		t.Fatal("archive digest mismatch")
	}
	reader := tar.NewReader(bytes.NewReader(archive))
	entry, err := reader.Next()
	if err != nil || entry.Name != "README.md" || entry.Typeflag != tar.TypeReg {
		t.Fatal("archive did not contain the fixed repository file", entry, err)
	}
	content, err := io.ReadAll(reader)
	if err != nil || string(content) != "轻帆\n" {
		t.Fatal("fixed source content mismatch", string(content), err)
	}
	// A heartbeat rotates the current proof, including for semantic prepare replay.
	oldProof := sourceChunkBody(proof, 0, 1)
	status, out = runnerRequestTest(t, client, "POST", server.URL+"/runner/v1/heartbeat", leaseProof(claim))
	if status != 200 || data(out)["task_ticket"] == proof["task_ticket"] {
		t.Fatal("heartbeat did not rotate current ticket", status, out)
	}
	proof["task_ticket"] = data(out)["task_ticket"]
	status, _, _ = sourceChunkRequest(t, client, contentURL, oldProof, nil)
	if status != 401 {
		t.Fatal("old heartbeat ticket read source", status)
	}
	status, out = runnerRequestTest(t, client, "POST", server.URL+"/runner/v1/source-snapshots", proof)
	if status != 200 || data(out)["snapshot"].(map[string]any)["id"] != id || data(out)["replayed"] != true {
		t.Fatal("current-ticket semantic replay changed snapshot", status, out)
	}
	// Native mTLS identity and the current proof are both mandatory for every chunk.
	for _, deniedClient := range []*http.Client{server.Client(), other} {
		status, _, _ := sourceChunkRequest(t, deniedClient, contentURL, sourceChunkBody(proof, 0, 1), nil)
		if status != 401 && status != 404 {
			t.Fatal("other identity read source", status)
		}
	}
	for _, change := range []map[string]any{{"task_ticket": "forged"}, {"generation": 999}, {"attempt": 99}, {"input_hash": strings.Repeat("0", 64)}} {
		body := sourceChunkBody(proof, 0, 1)
		for k, v := range change {
			body[k] = v
		}
		status, _, _ := sourceChunkRequest(t, client, contentURL, body, nil)
		if status != 401 && status != 409 {
			t.Fatal("bad proof read source", status, change)
		}
	}
	status, _, _ = sourceChunkRequest(t, client, contentURL, sourceChunkBody(proof, size, 1), nil)
	if status != 416 {
		t.Fatal("invalid range", status)
	}
	for _, body := range []map[string]any{sourceChunkBody(proof, -1, 1), sourceChunkBody(proof, 0, 0), sourceChunkBody(proof, 0, runnerSourceChunkLimit+1)} {
		status, _, _ := sourceChunkRequest(t, client, contentURL, body, nil)
		if status != 422 {
			t.Fatal("invalid chunk bounds", status)
		}
	}
	missing := sourceChunkBody(proof, 0, 1)
	delete(missing, "length")
	status, _, _ = sourceChunkRequest(t, client, contentURL, missing, nil)
	if status != 422 {
		t.Fatal("missing length defaulted", status)
	}
	unknown := sourceChunkBody(proof, 0, 1)
	unknown["secret_url"] = "forbidden"
	status, _, _ = sourceChunkRequest(t, client, contentURL, unknown, nil)
	if status != 400 {
		t.Fatal("unknown field accepted", status)
	}
	status, _, _ = sourceChunkRequest(t, client, contentURL, sourceChunkBody(proof, 0, 1), map[string]string{"Range": "bytes=0-1"})
	if status != 400 {
		t.Fatal("Range header accepted", status)
	}
	status, _, _ = sourceChunkRequest(t, client, contentURL+"?task_ticket=forbidden", sourceChunkBody(proof, 0, 1), nil)
	if status != 400 {
		t.Fatal("URL credential accepted", status)
	}
	status, _, _ = sourceChunkRequest(t, client, contentURL, sourceChunkBody(proof, 0, 1), map[string]string{"Origin": "http://localhost:8080"})
	if status != 403 {
		t.Fatal("browser origin accepted", status)
	}
	// Full archive verification must reject a same-sized tampered file before
	// returning even a one-byte chunk, without exposing the server path.
	archivePath := filepath.Join(h.dir, "runner-sources", project, snapshot["repository_id"].(string), snapshot["commit_sha"].(string)+"-v1.tar")
	corrupt := append([]byte(nil), archive...)
	corrupt[len(corrupt)-1] ^= 1
	if err := os.WriteFile(archivePath, corrupt, 0600); err != nil {
		t.Fatal(err)
	}
	status, headers, failure := sourceChunkRequest(t, client, contentURL, sourceChunkBody(proof, 0, 1), nil)
	if status != 503 || !strings.HasPrefix(headers.Get("Content-Type"), "application/json") || strings.Contains(string(failure), h.dir) {
		t.Fatal("corrupt source leaked bytes or path", status, headers, string(failure))
	}
	status, out, _ = h.send("GET", "/api/v1/runs/"+runID+"/source-snapshots", nil, "", nil)
	raw, _ := json.Marshal(out)
	if status != 200 || len(data(out)["items"].([]any)) != 1 || strings.Contains(string(raw), "task_ticket") || strings.Contains(string(raw), proof["task_ticket"].(string)) || strings.Contains(string(raw), "archive_path") {
		t.Fatal("unsafe browser metadata", status, string(raw))
	}
	status, out, _ = h.send("GET", "/api/v1/runs/"+runID, nil, "", nil)
	current := data(out)["run"].(map[string]any)
	if current["status"] != "pending" {
		t.Fatal("source read executed run", current)
	}
	var jobs []domain.PipelineJob
	if err := h.db.Where("run_id = ?", runID).Find(&jobs).Error; err != nil {
		t.Fatal(err)
	}
	for _, job := range jobs {
		if job.Status != "queued" {
			t.Fatal("source read executed job", job)
		}
	}
	status, out, _ = h.send("POST", "/api/v1/runs/"+runID+"/cancel", map[string]any{}, uuid.NewString(), map[string]string{"If-Match": fmt.Sprint(current["revision"])})
	if status != 200 {
		t.Fatal(status, out)
	}
	status, _, _ = sourceChunkRequest(t, client, contentURL, sourceChunkBody(proof, 0, 1), nil)
	if status != 401 && status != 409 {
		t.Fatal("canceled source accessible", status)
	}
	// Disabling delivery leaves history readable, while live delivery is closed.
	h.db.Model(&domain.User{}).Where("id = ?", h.user.ID).Update("role", "user")
	h.db.Model(&domain.ProjectMember{}).Where("project_id = ? AND user_id = ?", project, h.user.ID).Update("role", "reporter")
	status, _, _ = h.send("GET", "/api/v1/runs/"+runID+"/source-snapshots", nil, "", nil)
	if status != 200 {
		t.Fatal("reporter history denied", status)
	}
	h.db.Where("project_id = ? AND user_id = ?", project, h.user.ID).Delete(&domain.ProjectMember{})
	status, _, _ = h.send("GET", "/api/v1/runs/"+runID+"/source-snapshots", nil, "", nil)
	if status != 404 {
		t.Fatal("removed member source history", status)
	}
}
func TestRunnerSourceDisabledByDefault(t *testing.T) {
	h, authority := runnerSetup(t)
	server := leaseTLSFixture(t, h, authority, bytes.Repeat([]byte{0x44}, 32), true)
	for _, route := range []string{"/runner/v1/source-snapshots", "/runner/v1/source-snapshots/" + uuid.NewString() + "/content"} {
		status, out := runnerRequestTest(t, server.Client(), "POST", server.URL+route, map[string]any{})
		if status != 503 || out["error"].(map[string]any)["code"] != "RUNNER_SOURCES_DISABLED" {
			t.Fatal("source enabled implicitly", status, out)
		}
	}
}
