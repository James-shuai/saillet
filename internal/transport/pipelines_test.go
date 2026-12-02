package transport

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"saillet/internal/application"
	"saillet/internal/domain"
)

func pipelineTestDefinition() map[string]any {
	return map[string]any{"schema_version": 1, "steps": []map[string]any{
		{"id": "source", "type": "checkout", "depends_on": []string{}},
		{"id": "image", "type": "build", "depends_on": []string{"source"}, "context": ".", "dockerfile": "Dockerfile", "timeout_seconds": 1800},
	}}
}
func pipelineHTTPFixture(t *testing.T) (*harness, string, string, string, string) {
	t.Helper()
	h := setup(t)
	project := h.createProject()
	repository := gitBrowseHTTPFixture(t, h, project)
	status, out, _ := h.send("POST", "/api/v1/projects/"+project+"/pipelines", map[string]any{"name": "Build service", "repository_id": repository, "definition": pipelineTestDefinition()}, "pipeline-create-key", nil)
	if status != 201 {
		t.Fatal("create pipeline", status, out)
	}
	pipeline := data(out)["pipeline"].(map[string]any)
	version := data(out)["version"].(map[string]any)
	return h, project, repository, pipeline["id"].(string), version["id"].(string)
}
func pipelineTestTrigger(t *testing.T, h *harness, id, version, key string) map[string]any {
	t.Helper()
	status, out, _ := h.send("POST", "/api/v1/pipelines/"+id+"/runs", map[string]any{"version_id": version, "ref": "main"}, key, nil)
	if status != 202 {
		t.Fatal("queue run", status, out)
	}
	return data(out)
}
func pipelineTestMoveMain(t *testing.T, h *harness, repo string) (string, string) {
	t.Helper()
	bare, err := application.RepositoryPath(h.dir, repo)
	if err != nil {
		t.Fatal(err)
	}
	git := func(input string, args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"--git-dir=" + bare}, args...)...)
		cmd.Stdin = strings.NewReader(input)
		cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=test@example.invalid", "GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=test@example.invalid")
		output, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("fixture git: %v %s", err, output)
		}
		return strings.TrimSpace(string(output))
	}
	previous := git("", "rev-parse", "refs/heads/main")
	tree := git("", "rev-parse", previous+"^{tree}")
	next := git("Moved branch\n", "commit-tree", tree, "-p", previous)
	git("", "update-ref", "refs/heads/main", next, previous)
	return previous, next
}
func TestPipelineHTTPVersionsPinnedQueueCancelAndRetry(t *testing.T) {
	h, project, repo, id, version := pipelineHTTPFixture(t)
	path := "/api/v1/pipelines/" + id
	status, out, _ := h.send("GET", path, nil, "", nil)
	if status != 200 || data(out)["pipeline"].(map[string]any)["latest_version"] != float64(1) {
		t.Fatal("pipeline detail", status, out)
	}
	status, out, _ = h.send("POST", path+"/versions", map[string]any{"definition": pipelineTestDefinition()}, "pipeline-publish-version", map[string]string{"If-Match": "\"1\""})
	if status != 201 || data(out)["version"].(map[string]any)["version"] != float64(2) {
		t.Fatal("publish version", status, out)
	}
	latestVersion := data(out)["version"].(map[string]any)["id"].(string)
	status, out, _ = h.send("POST", path+"/versions", map[string]any{"definition": pipelineTestDefinition()}, "pipeline-stale-version", map[string]string{"If-Match": "1"})
	if status != 409 {
		t.Fatal("stale publication accepted", status, out)
	}
	status, out, _ = h.send("GET", path+"/versions", nil, "", nil)
	if status != 200 || len(data(out)["items"].([]any)) != 2 || data(out)["items"].([]any)[0].(map[string]any)["id"] != latestVersion {
		t.Fatal("version history", status, out)
	}
	status, out, _ = h.send("GET", "/api/v1/pipeline-versions/"+version, nil, "", nil)
	if status != 200 || data(out)["version"] != float64(1) || data(out)["definition"].(map[string]any)["schema_version"] != float64(1) {
		t.Fatal("immutable version", status, out)
	}
	first := pipelineTestTrigger(t, h, id, version, "pipeline-run-once")
	run := first["run"].(map[string]any)
	runID := run["id"].(string)
	if run["status"] != "pending" || run["queue_reason"] != "runner_not_configured" || len(run["commit_sha"].(string)) != 40 || run["version"] != float64(1) {
		t.Fatal("queue claimed execution", run)
	}
	for _, raw := range first["steps"].([]any) {
		if raw.(map[string]any)["status"] != "queued" {
			t.Fatal("unexecuted job reported progress", raw)
		}
	}
	previous, next := pipelineTestMoveMain(t, h, repo)
	if run["commit_sha"] != previous || next == previous {
		t.Fatal("source resolution", run)
	}
	status, out, headers := h.send("POST", path+"/runs", map[string]any{"version_id": version, "ref": "main"}, "pipeline-run-once", nil)
	if status != 202 || headers.Get("X-Idempotent-Replayed") != "true" || data(out)["run"].(map[string]any)["commit_sha"] != previous || data(out)["run"].(map[string]any)["id"] != runID {
		t.Fatal("moving ref replay", status, out)
	}
	second := pipelineTestTrigger(t, h, id, latestVersion, "pipeline-run-next")
	if second["run"].(map[string]any)["commit_sha"] != next {
		t.Fatal("new request did not resolve current ref", second)
	}
	bare, _ := application.RepositoryPath(h.dir, repo)
	if output, err := exec.Command("git", "--git-dir="+bare, "update-ref", "-d", "refs/heads/main").CombinedOutput(); err != nil {
		t.Fatal(err, string(output))
	}
	status, out, _ = h.send("POST", path+"/runs", map[string]any{"version_id": version, "ref": "main"}, "pipeline-run-once", nil)
	if status != 202 || data(out)["run"].(map[string]any)["commit_sha"] != previous {
		t.Fatal("deleted ref blocked existing replay", status, out)
	}
	status, out, _ = h.send("POST", "/api/v1/runs/"+runID+"/retry", map[string]any{}, "retry-pending-run", nil)
	if status != 409 {
		t.Fatal("pending run retried", status, out)
	}
	status, out, _ = h.send("POST", "/api/v1/runs/"+runID+"/cancel", map[string]any{}, "cancel-stale-run", map[string]string{"If-Match": "2"})
	if status != 409 {
		t.Fatal("stale cancel", status, out)
	}
	status, out, _ = h.send("POST", "/api/v1/runs/"+runID+"/cancel", map[string]any{}, "cancel-original-run", map[string]string{"If-Match": "1"})
	if status != 200 || data(out)["run"].(map[string]any)["status"] != "canceled" {
		t.Fatal("cancel", status, out)
	}
	for _, raw := range data(out)["steps"].([]any) {
		if raw.(map[string]any)["status"] != "canceled" {
			t.Fatal("cancel did not converge queued steps", raw)
		}
	}
	status, out, _ = h.send("POST", "/api/v1/runs/"+runID+"/retry", map[string]any{}, "retry-original-run", nil)
	if status != 202 {
		t.Fatal("retry", status, out)
	}
	retried := data(out)["run"].(map[string]any)
	if retried["id"] == runID || retried["retry_of"] != runID || retried["commit_sha"] != previous || retried["pipeline_version_id"] != version || retried["input_hash"] != run["input_hash"] || retried["status"] != "pending" {
		t.Fatal("retry changed fixed inputs", retried)
	}
	status, out, _ = h.send("POST", "/api/v1/runs/"+runID+"/retry", map[string]any{}, "retry-original-run", nil)
	if status != 202 || data(out)["run"].(map[string]any)["id"] != retried["id"] {
		t.Fatal("retry duplicate", status, out)
	}
	status, out, _ = h.send("GET", "/api/v1/runs/"+runID, nil, "", nil)
	if status != 200 || data(out)["run"].(map[string]any)["status"] != "canceled" {
		t.Fatal("retry revived original", status, out)
	}
	status, out, _ = h.send("GET", "/api/v1/projects/"+project+"/runs", nil, "", nil)
	if status != 200 || len(data(out)["items"].([]any)) != 3 {
		t.Fatal("project run history", status, out)
	}
	for table, want := range map[string]int64{"pipeline_definitions": 1, "pipeline_versions": 2, "pipeline_runs": 3, "pipeline_jobs": 6, "pipeline_inboxes": 4, "pipeline_outboxes": 4} {
		var count int64
		if err := h.db.Table(table).Count(&count).Error; err != nil || count != want {
			t.Fatalf("%s count=%d want=%d err=%v", table, count, want, err)
		}
	}
	var pending int64
	h.db.Model(&domain.PipelineOutbox{}).Where("status = ?", "pending").Count(&pending)
	if pending != 4 {
		t.Fatal("outbox falsely acknowledged runner execution", pending)
	}
}
func TestPipelineHTTPAuthorizationAndProjectIsolation(t *testing.T) {
	h, project, repo, id, version := pipelineHTTPFixture(t)
	adminCookies, adminCSRF := h.cookies, h.csrf
	adminRun := pipelineTestTrigger(t, h, id, version, "admin-owned-run")["run"].(map[string]any)
	developer := domain.User{ID: uuid.NewString(), Username: "pipeline-dev", DisplayName: "Developer", PasswordHash: application.PasswordHash("DeveloperPassword_123"), Role: "user", Status: "active", CreatedAt: time.Now().UTC()}
	if err := h.db.Create(&developer).Error; err != nil {
		t.Fatal(err)
	}
	member := domain.ProjectMember{ProjectID: project, UserID: developer.ID, Role: "developer"}
	if err := h.db.Create(&member).Error; err != nil {
		t.Fatal(err)
	}
	h.login(developer.Username, "DeveloperPassword_123")
	status, out, _ := h.send("POST", "/api/v1/projects/"+project+"/pipelines", map[string]any{"name": "MemberPipeline", "repository_id": repo, "definition": pipelineTestDefinition()}, "member-pipeline-create", nil)
	if status != 201 {
		t.Fatal("member could not create pipeline", status, out)
	}
	status, out, _ = h.send("POST", "/api/v1/runs/"+adminRun["id"].(string)+"/cancel", map[string]any{}, "member-cancel-admin-run", map[string]string{"If-Match": "1"})
	if status != 200 {
		t.Fatal("member could not cancel project run", status, out)
	}
	own := pipelineTestTrigger(t, h, id, version, "developer-owned-run")["run"].(map[string]any)
	status, out, _ = h.send("POST", "/api/v1/runs/"+own["id"].(string)+"/cancel", map[string]any{}, "developer-cancel-own", map[string]string{"If-Match": "1"})
	if status != 200 {
		t.Fatal("developer own cancel denied", status, out)
	}
	if err := h.db.Model(&member).Update("role", "reporter").Error; err != nil {
		t.Fatal(err)
	}
	status, out, _ = h.send("GET", "/api/v1/pipelines/"+id, nil, "", nil)
	if status != 200 {
		t.Fatal("reporter could not read", status, out)
	}
	if err := h.db.Delete(&member).Error; err != nil {
		t.Fatal(err)
	}
	status, out, _ = h.send("POST", "/api/v1/pipelines/"+id+"/runs", map[string]any{"version_id": version, "ref": "main"}, "developer-owned-run", nil)
	if status != 404 {
		t.Fatal("removed member replayed trigger", status, out)
	}
	status, out, _ = h.send("POST", "/api/v1/runs/"+own["id"].(string)+"/cancel", map[string]any{}, "developer-cancel-own", map[string]string{"If-Match": "1"})
	if status != 404 {
		t.Fatal("removed member replayed cancellation", status, out)
	}
	for _, path := range []string{"/api/v1/projects/" + project + "/pipelines", "/api/v1/projects/" + project + "/runs", "/api/v1/pipelines/" + id, "/api/v1/pipelines/" + id + "/versions", "/api/v1/pipelines/" + id + "/runs", "/api/v1/pipeline-versions/" + version, "/api/v1/runs/" + own["id"].(string)} {
		status, out, _ = h.send("GET", path, nil, "", nil)
		if status != 404 {
			t.Fatal("invisible metadata", path, status, out)
		}
	}
	h.cookies, h.csrf = adminCookies, adminCSRF
	status, out, _ = h.send("POST", "/api/v1/projects", map[string]any{"name": "Other", "slug": "other-pipeline"}, "other-pipeline-project", nil)
	if status != 201 {
		t.Fatal(status, out)
	}
	other := data(out)["id"].(string)
	status, out, _ = h.send("POST", "/api/v1/projects/"+other+"/pipelines", map[string]any{"name": "Cross project", "repository_id": repo, "definition": pipelineTestDefinition()}, "cross-project-pipeline", nil)
	if status != 404 {
		t.Fatal("cross-project source bound", status, out)
	}
	otherRepo := gitBrowseHTTPFixture(t, h, other)
	status, out, _ = h.send("POST", "/api/v1/projects/"+other+"/pipelines", map[string]any{"name": "Other", "repository_id": otherRepo, "definition": pipelineTestDefinition()}, "other-pipeline-create", nil)
	if status != 201 {
		t.Fatal(status, out)
	}
	otherVersion := data(out)["version"].(map[string]any)["id"].(string)
	status, out, _ = h.send("POST", "/api/v1/pipelines/"+id+"/runs", map[string]any{"version_id": otherVersion, "ref": "main"}, "cross-project-version", nil)
	if status != 404 {
		t.Fatal("cross-project version bound", status, out)
	}
}
func TestPipelineHTTPValidationAndUnexecutedBoundary(t *testing.T) {
	h, project, repo, id, version := pipelineHTTPFixture(t)
	createPath := "/api/v1/projects/" + project + "/pipelines"
	base := map[string]any{"name": "Validation", "repository_id": repo, "definition": pipelineTestDefinition()}
	status, out, _ := h.send("POST", createPath, base, "", nil)
	if status != 400 {
		t.Fatal("missing idempotency", status, out)
	}
	status, out, _ = h.send("POST", createPath, base, "invalid-csrf-pipeline", map[string]string{"X-CSRF-Token": "wrong"})
	if status != 403 {
		t.Fatal("missing CSRF", status, out)
	}
	bad := map[string]any{"name": "Unknown", "repository_id": repo, "definition": pipelineTestDefinition(), "shell": "echo fake"}
	status, out, _ = h.send("POST", createPath, bad, "unknown-pipeline-field", nil)
	if status != 400 {
		t.Fatal("unknown field accepted", status, out)
	}
	for n, definition := range []map[string]any{
		{"schema_version": 1, "steps": []map[string]any{{"id": "shell", "type": "shell", "command": "echo success", "depends_on": []string{}}}},
		{"schema_version": 1, "steps": []map[string]any{{"id": "source", "type": "checkout", "depends_on": []string{"build"}}, {"id": "build", "type": "build", "depends_on": []string{"source"}}}},
		{"schema_version": 1, "steps": []map[string]any{{"id": "source", "type": "checkout", "depends_on": []string{}}, {"id": "build", "type": "build", "depends_on": []string{"source"}, "context": "../private"}}},
	} {
		status, out, _ = h.send("POST", createPath, map[string]any{"name": "Invalid", "repository_id": repo, "definition": definition}, fmt.Sprintf("invalid-pipeline-%d", n), nil)
		if status != 422 {
			t.Fatal("invalid DAG accepted", n, status, out)
		}
	}
	for n, ref := range []string{"--output=/tmp/x", "main~1", "../main", "refs/heads/not-present"} {
		status, out, _ = h.send("POST", "/api/v1/pipelines/"+id+"/runs", map[string]any{"version_id": version, "ref": ref}, fmt.Sprintf("invalid-source-ref-%d", n), nil)
		if status != 422 && status != 404 {
			t.Fatal("unsafe ref accepted", ref, status, out)
		}
	}
	status, out, _ = h.send("POST", "/api/v1/projects/"+project+"/repositories", map[string]string{"name": "empty-source"}, "empty-source-create", nil)
	if status != 202 {
		t.Fatal(status, out)
	}
	emptyID := data(out)["repository"].(map[string]any)["id"].(string)
	application.ReconcileRepositories(context.Background(), h.db, h.dir)
	status, out, _ = h.send("POST", createPath, map[string]any{"name": "Empty source", "repository_id": emptyID, "definition": pipelineTestDefinition()}, "empty-source-pipeline", nil)
	if status != 201 {
		t.Fatal(status, out)
	}
	emptyPipeline := data(out)["pipeline"].(map[string]any)["id"].(string)
	emptyVersion := data(out)["version"].(map[string]any)["id"].(string)
	status, out, _ = h.send("POST", "/api/v1/pipelines/"+emptyPipeline+"/runs", map[string]any{"version_id": emptyVersion, "ref": "main"}, "empty-source-run", nil)
	if status != 422 {
		t.Fatal("empty source queued", status, out)
	}
	run := pipelineTestTrigger(t, h, id, version, "honest-pending-run")["run"].(map[string]any)
	for _, suffix := range []string{"/complete", "/heartbeat", "/claim"} {
		status, out, _ = h.send("POST", "/api/v1/runs/"+run["id"].(string)+suffix, map[string]any{"status": "succeeded"}, "no-execution-endpoint", nil)
		if status != 404 {
			t.Fatal("untrusted execution interface exposed", status, out)
		}
	}
	status, out, _ = h.send("GET", "/api/v1/runs/"+run["id"].(string), nil, "", nil)
	if status != 200 || data(out)["run"].(map[string]any)["status"] != "pending" {
		t.Fatal("queue falsely executed", status, out)
	}
	encoded, _ := json.Marshal(data(out))
	if bytes.Contains(encoded, []byte("password_hash")) {
		t.Fatal("sensitive user field leaked")
	}
}
func TestPipelineHTTPConcurrentIdempotencyAndPublication(t *testing.T) {
	h, _, _, id, version := pipelineHTTPFixture(t)
	var wg sync.WaitGroup
	statuses := make(chan int, 6)
	ids := make(chan string, 6)
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			status, out, _ := h.send("POST", "/api/v1/pipelines/"+id+"/runs", map[string]any{"version_id": version, "ref": "main"}, "concurrent-pipeline-run", nil)
			statuses <- status
			if status == 202 {
				ids <- data(out)["run"].(map[string]any)["id"].(string)
			}
		}()
	}
	wg.Wait()
	close(statuses)
	close(ids)
	for status := range statuses {
		if status != 202 {
			t.Fatal("concurrent run", status)
		}
	}
	first := ""
	for id := range ids {
		if first != "" && id != first {
			t.Fatal("duplicate queued run")
		}
		first = id
	}
	for table := range map[string]bool{"pipeline_runs": true, "pipeline_inboxes": true, "pipeline_outboxes": true} {
		var count int64
		h.db.Table(table).Count(&count)
		if count != 1 {
			t.Fatal("duplicate persistent command", table, count)
		}
	}
	var audits int64
	h.db.Model(&domain.AuditEvent{}).Where("action = ?", "pipeline.run.queue").Count(&audits)
	if audits != 1 {
		t.Fatal("duplicate queue audit", audits)
	}
	publication := make(chan int, 2)
	for n := range 2 {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			status, _, _ := h.send("POST", "/api/v1/pipelines/"+id+"/versions", map[string]any{"definition": pipelineTestDefinition()}, fmt.Sprintf("concurrent-publication-%d", n), map[string]string{"If-Match": "1"})
			publication <- status
		}(n)
	}
	wg.Wait()
	close(publication)
	counts := map[int]int{}
	for status := range publication {
		counts[status]++
	}
	if counts[201] != 1 || counts[409] != 1 {
		t.Fatal("publication CAS", counts)
	}
}
