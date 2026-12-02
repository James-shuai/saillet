package runnerclient

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"saillet/internal/domain"
)

func checkoutFixture(f *fixture) *CheckoutResult {
	l := f.lease
	l.Status = "released"
	l.EndReason = "checkout_completed"
	ended := time.Now().UTC()
	l.EndedAt = &ended
	s := f.snapshot
	return &CheckoutResult{Lease: &l, Output: &domain.RunnerCheckoutOutput{ID: uuid.NewString(), ProjectID: l.ProjectID, RunID: l.RunID, JobID: l.JobID, LeaseID: l.ID, RunnerID: l.RunnerID, SourceSnapshotID: s.ID, RepositoryID: l.RepositoryID, CommitSHA: l.CommitSHA, PipelineVersionID: l.PipelineVersionID, DefinitionHash: l.DefinitionHash, RunInputHash: l.RunInputHash, InputHash: l.InputHash, Attempt: l.Attempt, Generation: l.Generation, SourceSHA256: s.SHA256, SourceSizeBytes: s.SizeBytes, CreatedAt: ended}}
}
func TestCompleteCheckoutExactRequestAndScope(t *testing.T) {
	f := newFixture(t)
	p := f.proof()
	expected := checkoutFixture(f)
	f.handler = func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/runner/v1/checkout/complete" {
			t.Error("unexpected route")
		}
		var input map[string]any
		if json.NewDecoder(r.Body).Decode(&input) != nil || len(input) != 9 || input["operation_id"] != p.OperationID || input["task_ticket"] != p.TaskTicket || input["source_snapshot_id"] != f.snapshot.ID || input["source_sha256"] != f.snapshot.SHA256 || input["source_size_bytes"] != float64(f.snapshot.SizeBytes) {
			t.Error("incorrect completion proof or metadata")
		}
		jsonResponse(w, expected)
	}
	result, err := f.client(t).CompleteCheckout(context.Background(), f.snapshot, f.lease, p)
	if err != nil || result == nil || result.Output.ID != expected.Output.ID || result.ExecutionPermitted {
		t.Fatalf("result=%+v err=%v", result, err)
	}
}
func TestCompleteCheckoutRejectsMalformedOrChangedAuthority(t *testing.T) {
	cases := map[string]func(map[string]any){
		"missing execution": func(v map[string]any) { delete(v, "execution_permitted") },
		"null execution":    func(v map[string]any) { v["execution_permitted"] = nil },
		"true execution":    func(v map[string]any) { v["execution_permitted"] = true },
		"missing replay":    func(v map[string]any) { delete(v, "replayed") },
		"missing output":    func(v map[string]any) { delete(v, "output") },
		"wrong end":         func(v map[string]any) { v["lease"].(map[string]any)["end_reason"] = "not_executed" },
		"changed pool":      func(v map[string]any) { v["lease"].(map[string]any)["pool_id"] = uuid.NewString() },
		"changed deadline": func(v map[string]any) {
			v["lease"].(map[string]any)["deadline_at"] = time.Now().Add(2 * time.Hour).UTC()
		},
	}
	for _, field := range []string{"project_id", "run_id", "job_id", "lease_id", "runner_id", "source_snapshot_id", "repository_id", "commit_sha", "pipeline_version_id", "definition_hash", "run_input_hash", "input_hash", "attempt", "generation", "source_sha256", "source_size_bytes", "created_at", "id"} {
		field := field
		cases["missing output "+field] = func(v map[string]any) { delete(v["output"].(map[string]any), field) }
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			raw, _ := json.Marshal(checkoutFixture(f))
			var data map[string]any
			_ = json.Unmarshal(raw, &data)
			mutate(data)
			f.handler = func(w http.ResponseWriter, r *http.Request) { jsonResponse(w, data) }
			_, err := f.client(t).CompleteCheckout(context.Background(), f.snapshot, f.lease, f.proof())
			if err == nil {
				t.Fatal("accepted malformed completion")
			}
		})
	}
}
func TestCompleteCheckoutInvalidInputNeverRequests(t *testing.T) {
	f := newFixture(t)
	c := f.client(t)
	bad := f.snapshot
	bad.RunID = uuid.NewString()
	_, err := c.CompleteCheckout(context.Background(), bad, f.lease, f.proof())
	requireCode(t, err, "INVALID_REQUEST")
	if f.requests.Load() != 0 {
		t.Fatal("invalid proof reached server")
	}
}
