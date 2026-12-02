package runnerclient

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"saillet/internal/domain"
	"saillet/internal/sourcesnapshot"
)

func testDigest(raw []byte) string { sum := sha256.Sum256(raw); return hex.EncodeToString(sum[:]) }
func buildFixture(f *fixture) domain.RunnerBuildInput {
	l := &f.lease
	l.Type = "build"
	l.StepID = "build"
	l.Step = domain.PipelineStepSpec{ID: "build", Type: "build", DependsOn: []string{"checkout"}, Context: "service", Dockerfile: "Dockerfile", TimeoutSeconds: 1800}
	raw, _ := json.Marshal([]string{"saillet.pipeline.input.v1", l.RepositoryID, l.CommitSHA, l.DefinitionHash})
	l.RunInputHash = testDigest(raw)
	raw, _ = json.Marshal(struct {
		RunInputHash string                  `json:"run_input_hash"`
		Step         domain.PipelineStepSpec `json:"step"`
	}{l.RunInputHash, l.Step})
	l.InputHash = testDigest(raw)
	now := time.Now().UTC()
	snap := domain.RunnerSourceSnapshot{ID: uuid.NewString(), ProjectID: l.ProjectID, RunID: l.RunID, JobID: uuid.NewString(), LeaseID: uuid.NewString(), RunnerID: uuid.NewString(), RepositoryID: l.RepositoryID, CommitSHA: l.CommitSHA, Attempt: 2, Generation: 4, InputHash: strings.Repeat("a", 64), RunInputHash: l.RunInputHash, DefinitionHash: l.DefinitionHash, PipelineVersionID: l.PipelineVersionID, Format: sourcesnapshot.Format, SHA256: strings.Repeat("e", 64), SizeBytes: 2048, FileCount: 1, Status: "ready", CreatedAt: now}
	output := domain.RunnerCheckoutOutput{ID: uuid.NewString(), ProjectID: snap.ProjectID, RunID: snap.RunID, JobID: snap.JobID, LeaseID: snap.LeaseID, RunnerID: snap.RunnerID, SourceSnapshotID: snap.ID, RepositoryID: snap.RepositoryID, CommitSHA: snap.CommitSHA, PipelineVersionID: snap.PipelineVersionID, DefinitionHash: snap.DefinitionHash, RunInputHash: snap.RunInputHash, InputHash: snap.InputHash, Attempt: snap.Attempt, Generation: snap.Generation, SourceSHA256: snap.SHA256, SourceSizeBytes: snap.SizeBytes, CreatedAt: now.Add(time.Second)}
	return domain.RunnerBuildInput{LeaseID: l.ID, ProjectID: l.ProjectID, PoolID: l.PoolID, RunnerID: l.RunnerID, RunID: l.RunID, JobID: l.JobID, StepID: l.StepID, Attempt: l.Attempt, Generation: l.Generation, InputHash: l.InputHash, RunInputHash: l.RunInputHash, DefinitionHash: l.DefinitionHash, PipelineVersionID: l.PipelineVersionID, RepositoryID: l.RepositoryID, CommitSHA: l.CommitSHA, CheckoutOutputID: output.ID, SourceSnapshotID: snap.ID, SourceSHA256: snap.SHA256, SourceSizeBytes: snap.SizeBytes, SourceFileCount: snap.FileCount, SourceFormat: snap.Format, SourceSnapshot: snap, CheckoutOutput: output, Step: l.Step}
}
func buildProof(f *fixture) Proof {
	return Proof{OperationID: uuid.NewString(), LeaseID: f.lease.ID, Attempt: f.lease.Attempt, Generation: f.lease.Generation, InputHash: f.lease.InputHash, TaskTicket: "sltask_" + strings.Repeat("A", 43)}
}
func writeChunk(w http.ResponseWriter, b domain.RunnerBuildInput, mutation string) {
	headers := map[string]string{"Content-Type": "application/octet-stream", "Content-Range": "bytes 0-3/2048", "X-Saillet-Source-SHA256": b.SourceSHA256, "X-Saillet-Source-Size": "2048", "X-Saillet-Execution-Permitted": "false", "Cache-Control": "no-store"}
	switch mutation {
	case "range":
		headers["Content-Range"] = "bytes 1-4/2048"
	case "digest":
		headers["X-Saillet-Source-SHA256"] = strings.Repeat("f", 64)
	case "size":
		headers["X-Saillet-Source-Size"] = "2049"
	case "execution":
		headers["X-Saillet-Execution-Permitted"] = "true"
	case "cache":
		delete(headers, "Cache-Control")
	}
	for k, v := range headers {
		w.Header().Set(k, v)
	}
	if mutation == "duplicate execution" {
		w.Header().Add("X-Saillet-Execution-Permitted", "true")
	}
	status := 206
	if mutation == "status" {
		status = 200
	}
	w.WriteHeader(status)
	body := "data"
	if mutation == "short" {
		body = "a"
	}
	if mutation == "extra" {
		body = "data!"
	}
	_, _ = w.Write([]byte(body))
}
func TestBuildInputClientScopeAndExactChunk(t *testing.T) {
	f := newFixture(t)
	b := buildFixture(f)
	p := buildProof(f)
	f.handler = func(w http.ResponseWriter, r *http.Request) {
		if len(r.TLS.PeerCertificates) != 1 {
			t.Error("no mTLS peer")
		}
		switch r.URL.Path {
		case "/runner/v1/build-inputs/claim":
			jsonResponse(w, LeaseResult{Lease: &f.lease, TaskTicket: p.TaskTicket, HeartbeatIntervalSeconds: 15})
		case "/runner/v1/build-inputs/source":
			jsonResponse(w, map[string]any{"input": b, "execution_permitted": false})
		case "/runner/v1/build-inputs/content":
			writeChunk(w, b, "")
		default:
			t.Error("wrong endpoint")
		}
	}
	c := f.client(t)
	ctx := context.Background()
	if _, e := c.ClaimBuildInput(ctx, uuid.NewString(), "arm64", 1); e != nil {
		t.Fatal(e)
	}
	got, e := c.BuildInput(ctx, p)
	if e != nil || !BuildInputMatchesLease(got, &f.lease) || got.SourceSnapshot.RunnerID == f.lease.RunnerID {
		t.Fatal(got, e)
	}
	raw, e := c.ReadBuildInputChunk(ctx, b, p, 0, 4)
	if e != nil || string(raw) != "data" {
		t.Fatal(string(raw), e)
	}
	wrong := f.lease
	wrong.Generation++
	if BuildInputMatchesLease(got, &wrong) {
		t.Fatal("wrong consumer lease accepted")
	}
}
func TestBuildInputRejectsAmbiguousExecutionAndForgedProducer(t *testing.T) {
	for _, kind := range []string{"outer case duplicate", "nested case duplicate", "missing nested", "execution true", "producer"} {
		t.Run(kind, func(t *testing.T) {
			f := newFixture(t)
			b := buildFixture(f)
			p := buildProof(f)
			if kind == "execution true" {
				b.ExecutionPermitted = true
			}
			if kind == "producer" {
				b.CheckoutOutput.RunnerID = uuid.NewString()
			}
			f.handler = func(w http.ResponseWriter, r *http.Request) {
				raw, _ := json.Marshal(b)
				body := string(raw)
				if kind == "nested case duplicate" {
					body = strings.Replace(body, `"execution_permitted":false`, `"execution_permitted":false,"EXECUTION_PERMITTED":true`, 1)
				}
				if kind == "missing nested" {
					body = strings.Replace(body, `,"execution_permitted":false`, "", 1)
				}
				extra := ""
				if kind == "outer case duplicate" {
					extra = `,"EXECUTION_PERMITTED":true`
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"data":{"input":` + body + `,"execution_permitted":false` + extra + `},"request_id":"` + uuid.NewString() + `"}`))
			}
			_, err := f.client(t).BuildInput(context.Background(), p)
			if err == nil {
				t.Fatal("ambiguous input accepted")
			}
		})
	}
}
func TestBuildInputRejectsWrongChunkHeadersAndLengths(t *testing.T) {
	for _, kind := range []string{"range", "digest", "size", "execution", "cache", "duplicate execution", "status", "short", "extra"} {
		t.Run(kind, func(t *testing.T) {
			f := newFixture(t)
			b := buildFixture(f)
			f.handler = func(w http.ResponseWriter, r *http.Request) { writeChunk(w, b, kind) }
			if _, e := f.client(t).ReadBuildInputChunk(context.Background(), b, buildProof(f), 0, 4); e == nil {
				t.Fatal("invalid response accepted")
			}
		})
	}
}
func TestBuildClaimRejectsCheckoutAndJSONUnicodeCaseAliases(t *testing.T) {
	f := newFixture(t)
	p := f.proof()
	f.handler = func(w http.ResponseWriter, r *http.Request) {
		jsonResponse(w, LeaseResult{Lease: &f.lease, TaskTicket: p.TaskTicket, HeartbeatIntervalSeconds: 15})
	}
	if _, e := f.client(t).ClaimBuildInput(context.Background(), uuid.NewString(), "arm64", 1); e == nil {
		t.Fatal("checkout lease accepted by build claim")
	}
	for _, raw := range []string{`{"execution_permitted":false,"EXECUTION_PERMITTED":true}`, `{"Key":1,"\u212aey":2}`, `{"status":1,"\u017ftatus":2}`} {
		var v any
		if decodeStrict([]byte(raw), &v) == nil {
			t.Fatalf("ambiguous JSON accepted: %s", raw)
		}
	}
}
