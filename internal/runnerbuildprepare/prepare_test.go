package runnerbuildprepare

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"saillet/internal/domain"
	"saillet/internal/runnerclient"
	"saillet/internal/runnerwork"
	"saillet/internal/sourcesnapshot"
)

type fakeClient struct {
	now                                                            time.Time
	identity                                                       domain.RunnerIdentity
	lease                                                          domain.RunnerLease
	binding                                                        domain.RunnerBuildInput
	archive                                                        []byte
	ticket                                                         string
	tickets                                                        []string
	claims, releases, chunks, heartbeats                           int
	claimIDs                                                       []string
	noWork, loseRelease, failDeadline, corruptBinding, rejectFinal bool
	failAt                                                         int64
}

func clone[T any](v T) T {
	raw, _ := json.Marshal(v)
	var out T
	_ = json.Unmarshal(raw, &out)
	return out
}
func sha(b []byte) string              { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
func (f *fakeClient) RunnerID() string { return f.identity.ID }
func (f *fakeClient) Identity(context.Context) (*domain.RunnerIdentity, error) {
	v := clone(f.identity)
	return &v, nil
}
func (f *fakeClient) active() *runnerclient.LeaseResult {
	l := clone(f.lease)
	return &runnerclient.LeaseResult{Lease: &l, TaskTicket: f.ticket, HeartbeatIntervalSeconds: 15}
}
func (f *fakeClient) ClaimBuildInput(_ context.Context, id, arch string, slots int) (*runnerclient.LeaseResult, error) {
	f.claims++
	f.claimIDs = append(f.claimIDs, id)
	if f.noWork {
		return &runnerclient.LeaseResult{Reason: "no_available_job"}, nil
	}
	if f.lease.Status != "reserved" {
		return nil, &runnerclient.Error{Code: "LEASE_INACTIVE"}
	}
	return f.active(), nil
}
func (f *fakeClient) check(p runnerclient.Proof) error {
	if f.lease.Status != "reserved" {
		return &runnerclient.Error{Code: "LEASE_INACTIVE"}
	}
	if p.TaskTicket != f.ticket || p.LeaseID != f.lease.ID || p.Attempt != f.lease.Attempt || p.Generation != f.lease.Generation || p.InputHash != f.lease.InputHash {
		return &runnerclient.Error{Code: "INVALID_CREDENTIAL"}
	}
	return nil
}
func (f *fakeClient) Heartbeat(_ context.Context, p runnerclient.Proof) (*runnerclient.LeaseResult, error) {
	f.heartbeats++
	if f.rejectFinal && f.heartbeats >= 3 {
		return nil, &runnerclient.Error{Code: "INVALID_CREDENTIAL"}
	}
	if err := f.check(p); err != nil {
		return nil, err
	}
	f.lease.LastHeartbeatAt = f.now
	f.lease.ExpiresAt = f.now.Add(time.Minute)
	f.lease.UpdatedAt = f.now
	f.lease.Revision++
	f.ticket = "sltask_" + uuid.NewString()
	f.tickets = append(f.tickets, f.ticket)
	return f.active(), nil
}
func (f *fakeClient) Release(_ context.Context, p runnerclient.Proof) (*runnerclient.LeaseResult, error) {
	f.releases++
	if f.lease.Status == "released" && f.loseRelease {
		return nil, &runnerclient.Error{Code: "TRANSPORT_UNAVAILABLE", Temporary: true}
	}
	if err := f.check(p); err != nil {
		return nil, err
	}
	f.lease.Status = "released"
	f.lease.EndReason = "not_executed"
	ended := f.now
	f.lease.EndedAt = &ended
	if f.loseRelease {
		return nil, &runnerclient.Error{Code: "TRANSPORT_UNAVAILABLE", Temporary: true}
	}
	l := clone(f.lease)
	return &runnerclient.LeaseResult{Lease: &l}, nil
}
func (f *fakeClient) Lease(context.Context, string) (*domain.RunnerLease, error) {
	l := clone(f.lease)
	return &l, nil
}
func (f *fakeClient) BuildInput(_ context.Context, p runnerclient.Proof) (*domain.RunnerBuildInput, error) {
	if e := f.check(p); e != nil {
		return nil, e
	}
	b := clone(f.binding)
	if f.corruptBinding {
		b.CheckoutOutput.RunnerID = uuid.NewString()
	}
	return &b, nil
}
func (f *fakeClient) ReadBuildInputChunk(_ context.Context, b domain.RunnerBuildInput, p runnerclient.Proof, offset, length int64) ([]byte, error) {
	if e := f.check(p); e != nil {
		return nil, e
	}
	f.chunks++
	if f.failDeadline && offset >= f.failAt {
		f.failDeadline = false
		return nil, &runnerclient.Error{Code: "REQUEST_CANCELED"}
	}
	return bytes.Clone(f.archive[offset : offset+length]), nil
}
func fixture(t *testing.T, size int) (*fakeClient, *runnerwork.Store, Config, string) {
	t.Helper()
	now := time.Now().UTC().Round(0)
	var buffer bytes.Buffer
	w := tar.NewWriter(&buffer)
	files := []struct{ name, body string }{{"service/Dockerfile", "FROM scratch\n"}, {"service/source", strings.Repeat("x", size)}}
	for _, item := range files {
		h := &tar.Header{Name: item.name, Size: int64(len(item.body)), Mode: 0644, Typeflag: tar.TypeReg, ModTime: time.Unix(0, 0).UTC(), Format: tar.FormatPAX}
		if e := w.WriteHeader(h); e != nil {
			t.Fatal(e)
		}
		if _, e := w.Write([]byte(item.body)); e != nil {
			t.Fatal(e)
		}
	}
	if e := w.Close(); e != nil {
		t.Fatal(e)
	}
	raw := buffer.Bytes()
	project, run, repo, version := uuid.NewString(), uuid.NewString(), uuid.NewString(), uuid.NewString()
	def := sha([]byte("definition"))
	commit := strings.Repeat("b", 40)
	rawRun, _ := json.Marshal([]string{"saillet.pipeline.input.v1", repo, commit, def})
	runHash := sha(rawRun)
	step := domain.PipelineStepSpec{ID: "build", Type: "build", DependsOn: []string{"checkout"}, Context: "service", Dockerfile: "Dockerfile", TimeoutSeconds: 1800}
	rawStep, _ := json.Marshal(struct {
		RunInputHash string                  `json:"run_input_hash"`
		Step         domain.PipelineStepSpec `json:"step"`
	}{runHash, step})
	inputHash := sha(rawStep)
	producerInput := sha([]byte("checkout"))
	sourceID, outputID := uuid.NewString(), uuid.NewString()
	snap := domain.RunnerSourceSnapshot{ID: sourceID, ProjectID: project, RunID: run, JobID: uuid.NewString(), LeaseID: uuid.NewString(), RunnerID: uuid.NewString(), RepositoryID: repo, CommitSHA: commit, Attempt: 1, Generation: 2, InputHash: producerInput, RunInputHash: runHash, DefinitionHash: def, PipelineVersionID: version, Format: sourcesnapshot.Format, SHA256: sha(raw), SizeBytes: int64(len(raw)), FileCount: len(files), Status: "ready", CreatedAt: now}
	output := domain.RunnerCheckoutOutput{ID: outputID, ProjectID: project, RunID: run, JobID: snap.JobID, LeaseID: snap.LeaseID, RunnerID: snap.RunnerID, SourceSnapshotID: sourceID, RepositoryID: repo, CommitSHA: commit, PipelineVersionID: version, DefinitionHash: def, RunInputHash: runHash, InputHash: producerInput, Attempt: snap.Attempt, Generation: snap.Generation, SourceSHA256: snap.SHA256, SourceSizeBytes: snap.SizeBytes, CreatedAt: now.Add(time.Second)}
	f := &fakeClient{now: now, archive: raw, ticket: "sltask_initial"}
	f.identity = domain.RunnerIdentity{ID: uuid.NewString(), ProjectID: project, PoolID: uuid.NewString(), Status: "active"}
	f.tickets = append(f.tickets, f.ticket)
	f.lease = domain.RunnerLease{ID: uuid.NewString(), ProjectID: project, PoolID: f.identity.PoolID, RunnerID: f.identity.ID, RunID: run, JobID: uuid.NewString(), StepID: step.ID, Type: "build", Status: "reserved", Attempt: 3, Generation: 7, InputHash: inputHash, Revision: 1, RepositoryID: repo, CommitSHA: commit, PipelineVersionID: version, DefinitionHash: def, RunInputHash: runHash, Step: step, CreatedAt: now, UpdatedAt: now, LastHeartbeatAt: now, ExpiresAt: now.Add(time.Minute), DeadlineAt: now.Add(time.Hour)}
	l := f.lease
	f.binding = domain.RunnerBuildInput{LeaseID: l.ID, ProjectID: project, PoolID: l.PoolID, RunnerID: l.RunnerID, RunID: run, JobID: l.JobID, StepID: step.ID, Attempt: l.Attempt, Generation: l.Generation, InputHash: inputHash, RunInputHash: runHash, DefinitionHash: def, PipelineVersionID: version, RepositoryID: repo, CommitSHA: commit, CheckoutOutputID: outputID, SourceSnapshotID: sourceID, SourceSHA256: snap.SHA256, SourceSizeBytes: snap.SizeBytes, SourceFileCount: snap.FileCount, SourceFormat: sourcesnapshot.Format, SourceSnapshot: snap, CheckoutOutput: output, Step: step}
	dir := t.TempDir()
	store, e := runnerwork.Open(dir)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { store.Close() })
	return f, store, Config{Origin: "https://runner.example.invalid", Architecture: "arm64", FreeSlots: 1}, dir
}
func execute(t *testing.T, f *fakeClient, w Workspace, c Config) (*Result, error) {
	t.Helper()
	return prepare(context.Background(), f, w, c, func() time.Time { return f.now })
}
func errorCode(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}
func noTickets(t *testing.T, dir string, tickets []string) {
	t.Helper()
	raw, e := os.ReadFile(filepath.Join(dir, "journal.json"))
	if e != nil {
		t.Fatal(e)
	}
	for _, ticket := range tickets {
		if bytes.Contains(raw, []byte(ticket)) {
			t.Fatal("ticket persisted")
		}
	}
	if bytes.Contains(raw, []byte("task_ticket")) {
		t.Fatal("ticket field persisted")
	}
}

func TestPrepareBuildInputCrossRunnerAndOfflineReinspection(t *testing.T) {
	f, w, c, dir := fixture(t, 2<<20)
	got, err := execute(t, f, w, c)
	if err != nil {
		t.Fatal(err)
	}
	if got.Phase != "released" || got.ExecutionPermitted || got.Plan == nil || got.Plan.ExecutionPermitted || got.Plan.IgnoreRulesApplied || got.Plan.DockerfilePath != "service/Dockerfile" || got.Plan.ContextFileCount != 2 {
		t.Fatalf("result %+v", got)
	}
	if f.binding.SourceSnapshot.RunnerID == f.lease.RunnerID || got.SnapshotID != f.binding.SourceSnapshot.ID || !strings.Contains(got.SourcePath, f.binding.SourceSnapshot.LeaseID) {
		t.Fatal("producer identity not preserved")
	}
	if got.Plan.LeaseID != f.lease.ID || f.chunks < 2 || f.lease.EndReason != "not_executed" {
		t.Fatal("consumer binding or release invalid")
	}
	noTickets(t, dir, f.tickets)
	claims := f.claims
	heartbeats := f.heartbeats
	got, err = execute(t, f, w, c)
	if err != nil || got.Phase != "released" || f.claims != claims || f.heartbeats != heartbeats {
		t.Fatal("terminal rerun made protocol request", got, err)
	}
	source := filepath.Join(dir, filepath.FromSlash(got.SourcePath), "service", "Dockerfile")
	if e := os.WriteFile(source, []byte("tampered"), 0644); e != nil {
		t.Fatal(e)
	}
	if _, err = execute(t, f, w, c); errorCode(err) != "WORK_SOURCE_INVALID" {
		t.Fatalf("tampered tree accepted: %v", err)
	}
}
func TestPrepareBuildInputReleaseLossRecoveredFromLease(t *testing.T) {
	f, w, c, dir := fixture(t, 128)
	f.loseRelease = true
	_, err := execute(t, f, w, c)
	if errorCode(err) != "TRANSPORT_UNAVAILABLE" {
		t.Fatal(err)
	}
	j, e := w.Load()
	if e != nil || j.Phase != "release_pending" || f.lease.Status != "released" {
		t.Fatal(j, e)
	}
	claims := f.claims
	got, err := execute(t, f, w, c)
	if err != nil || got.Phase != "released" || f.claims != claims {
		t.Fatal(got, err)
	}
	noTickets(t, dir, f.tickets)
}
func TestPrepareBuildInputDeadlineResumesStableClaim(t *testing.T) {
	f, w, c, _ := fixture(t, 2<<20)
	f.failDeadline = true
	f.failAt = chunkBytes
	_, err := execute(t, f, w, c)
	if errorCode(err) != "REQUEST_CANCELED" {
		t.Fatal(err)
	}
	j, e := w.Load()
	if e != nil || j.Phase != "downloading" || j.DownloadedBytes != chunkBytes {
		t.Fatal(j, e)
	}
	op := j.ClaimOperationID
	got, err := execute(t, f, w, c)
	if err != nil || got.Phase != "released" || f.claimIDs[len(f.claimIDs)-1] != op {
		t.Fatal(got, err)
	}
}
func TestPrepareBuildInputNoWorkAndScopeStayFixed(t *testing.T) {
	f, w, c, _ := fixture(t, 128)
	f.noWork = true
	got, err := execute(t, f, w, c)
	if err != nil || got.Phase != "no_work" {
		t.Fatal(got, err)
	}
	f.noWork = false
	got, err = execute(t, f, w, c)
	if err != nil || got.Phase != "no_work" || f.claims != 1 {
		t.Fatal(got, err)
	}
	c.FreeSlots = 2
	_, err = execute(t, f, w, c)
	if errorCode(err) != "WORKSPACE_SCOPE_MISMATCH" {
		t.Fatal(err)
	}
}
func TestPrepareBuildInputRejectsCorruptBindingAndLateRevocation(t *testing.T) {
	t.Run("producer", func(t *testing.T) {
		f, w, c, _ := fixture(t, 128)
		f.corruptBinding = true
		_, err := execute(t, f, w, c)
		if errorCode(err) != "SOURCE_SCOPE_MISMATCH" || f.chunks != 0 || f.releases != 0 {
			t.Fatal(err)
		}
	})
	t.Run("archive", func(t *testing.T) {
		f, w, c, _ := fixture(t, 128)
		f.archive[512] ^= 1
		_, err := execute(t, f, w, c)
		if errorCode(err) != "WORK_SOURCE_INVALID" || f.releases != 0 {
			t.Fatal(err)
		}
	})
	t.Run("revocation", func(t *testing.T) {
		f, w, c, _ := fixture(t, 128)
		f.rejectFinal = true
		_, err := execute(t, f, w, c)
		if errorCode(err) != "INVALID_CREDENTIAL" || f.releases != 0 {
			t.Fatal(err)
		}
		j, e := w.Load()
		if e != nil || j.Phase != "blocked" {
			t.Fatal(j, e)
		}
	})
}

func TestBuildJournalRejectsForgedConsumerOrProducerBinding(t *testing.T) {
	f, w, c, _ := fixture(t, 128)
	if _, err := execute(t, f, w, c); err != nil {
		t.Fatal(err)
	}
	original, err := w.Load()
	if err != nil {
		t.Fatal(err)
	}
	mutations := []func(*runnerwork.Journal){
		func(j *runnerwork.Journal) { j.BuildBinding.ExecutionPermitted = true },
		func(j *runnerwork.Journal) { j.BuildBinding.CheckoutOutput.RunnerID = uuid.NewString() },
		func(j *runnerwork.Journal) { j.Snapshot.LeaseID = j.Lease.ID },
		func(j *runnerwork.Journal) { j.BuildBinding.Generation++ },
		func(j *runnerwork.Journal) { j.Mode = "" },
		func(j *runnerwork.Journal) { j.Mode = "unknown" },
		func(j *runnerwork.Journal) { j.Lease.EndReason = "canceled" },
	}
	for _, mutate := range mutations {
		j := clone(*original)
		mutate(&j)
		var problem *runnerwork.Error
		if err := w.Save(&j); !errors.As(err, &problem) || problem.Code != "WORK_JOURNAL_INVALID" {
			t.Fatalf("forged journal accepted: %v", err)
		}
	}
}
func TestCancellationClassificationKeepsHardRefusal(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if !shouldBlock(ctx, &runnerclient.Error{Code: "INVALID_CREDENTIAL"}) {
		t.Fatal("hard refusal hidden by cancellation")
	}
	for _, err := range []error{context.DeadlineExceeded, &runnerclient.Error{Code: "REQUEST_CANCELED"}, &runnerwork.Error{Code: "WORK_INTERRUPTED"}, &runnerclient.Error{Code: "TRANSPORT_UNAVAILABLE", Temporary: true}} {
		if shouldBlock(context.Background(), err) {
			t.Fatalf("interrupted operation blocked: %v", err)
		}
	}
}

func TestPrepareBuildInputNeverTreatsInactiveLeaseAsSuccessfulRelease(t *testing.T) {
	for _, state := range []struct{ status, reason string }{{"expired", "expired"}, {"revoked", "revoked"}, {"released", "canceled"}} {
		t.Run(state.status+"_"+state.reason, func(t *testing.T) {
			f, w, c, _ := fixture(t, 128)
			f.loseRelease = true
			if _, err := execute(t, f, w, c); errorCode(err) != "TRANSPORT_UNAVAILABLE" {
				t.Fatal(err)
			}
			f.lease.Status, f.lease.EndReason = state.status, state.reason
			claims := f.claims
			if _, err := execute(t, f, w, c); errorCode(err) != "LEASE_INACTIVE" {
				t.Fatal(err)
			}
			j, err := w.Load()
			if err != nil || j.Phase != "blocked" || f.claims != claims {
				t.Fatal("inactive lease treated as success", j, err)
			}
		})
	}
}
