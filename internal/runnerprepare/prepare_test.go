package runnerprepare

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"saillet/internal/domain"
	"saillet/internal/runnerclient"
	"saillet/internal/runnerwork"
)

type fakeRunner struct {
	now                                            time.Time
	identity                                       domain.RunnerIdentity
	lease                                          domain.RunnerLease
	snapshot                                       domain.RunnerSourceSnapshot
	archive                                        []byte
	ticket                                         string
	allTickets                                     []string
	claimOps, prepareOps, heartbeatOps, releaseOps []string
	chunks                                         []int64
	heartbeatReceipts                              map[string]*runnerclient.LeaseResult
	releaseReceipts                                map[string]*runnerclient.LeaseResult
	heartbeatLost                                  bool
	releaseLost                                    bool
	failedReads                                    int
	cancelAt                                       int64
	advanceChunk                                   time.Duration
	noWork                                         bool
	afterMaterialize                               bool
	rejectAfterMaterialize                         bool
	claimLost                                      bool
}

func clone[T any](in T) T {
	raw, _ := json.Marshal(in)
	var out T
	_ = json.Unmarshal(raw, &out)
	return out
}
func (f *fakeRunner) RunnerID() string { return f.identity.ID }
func (f *fakeRunner) Identity(context.Context) (*domain.RunnerIdentity, error) {
	v := clone(f.identity)
	return &v, nil
}
func (f *fakeRunner) Claim(_ context.Context, op, arch string, slots int) (*runnerclient.LeaseResult, error) {
	f.claimOps = append(f.claimOps, op)
	if f.claimLost {
		f.claimLost = false
		return nil, &runnerclient.Error{Code: "NETWORK_UNAVAILABLE", Temporary: true}
	}
	if f.noWork {
		return &runnerclient.LeaseResult{Reason: "no_available_job"}, nil
	}
	if f.lease.Status != "reserved" {
		return nil, &runnerclient.Error{Code: "LEASE_INACTIVE"}
	}
	return f.active(), nil
}
func (f *fakeRunner) active() *runnerclient.LeaseResult {
	l := clone(f.lease)
	return &runnerclient.LeaseResult{Lease: &l, TaskTicket: f.ticket, HeartbeatIntervalSeconds: 15}
}
func (f *fakeRunner) check(p runnerclient.Proof) error {
	if f.lease.Status != "reserved" {
		return &runnerclient.Error{Code: "LEASE_INACTIVE"}
	}
	if p.TaskTicket != f.ticket || p.LeaseID != f.lease.ID || p.Generation != f.lease.Generation || p.Attempt != f.lease.Attempt || p.InputHash != f.lease.InputHash {
		return &runnerclient.Error{Code: "INVALID_CREDENTIAL"}
	}
	return nil
}
func (f *fakeRunner) Heartbeat(_ context.Context, p runnerclient.Proof) (*runnerclient.LeaseResult, error) {
	f.heartbeatOps = append(f.heartbeatOps, p.OperationID)
	if f.afterMaterialize && f.rejectAfterMaterialize {
		return nil, &runnerclient.Error{Code: "INVALID_CREDENTIAL"}
	}
	if receipt := f.heartbeatReceipts[p.OperationID]; receipt != nil {
		v := clone(*receipt)
		return &v, nil
	}
	if err := f.check(p); err != nil {
		return nil, err
	}
	f.lease.LastHeartbeatAt = f.now
	f.lease.ExpiresAt = f.now.Add(time.Minute)
	f.lease.UpdatedAt = f.now
	f.lease.Revision++
	f.ticket = "sltask_" + uuid.NewString()
	f.allTickets = append(f.allTickets, f.ticket)
	result := f.active()
	f.heartbeatReceipts[p.OperationID] = clone(result)
	if f.heartbeatLost {
		f.heartbeatLost = false
		return nil, &runnerclient.Error{Code: "NETWORK_UNAVAILABLE", Temporary: true}
	}
	return result, nil
}
func (f *fakeRunner) Release(_ context.Context, p runnerclient.Proof) (*runnerclient.LeaseResult, error) {
	f.releaseOps = append(f.releaseOps, p.OperationID)
	if receipt := f.releaseReceipts[p.OperationID]; receipt != nil {
		if f.releaseLost {
			return nil, &runnerclient.Error{Code: "NETWORK_UNAVAILABLE", Temporary: true}
		}
		v := clone(*receipt)
		return &v, nil
	}
	if err := f.check(p); err != nil {
		return nil, err
	}
	f.lease.Status = "released"
	f.lease.EndReason = "not_executed"
	f.lease.EndedAt = &f.now
	l := clone(f.lease)
	result := &runnerclient.LeaseResult{Lease: &l, HeartbeatIntervalSeconds: 15}
	f.releaseReceipts[p.OperationID] = clone(result)
	if f.releaseLost {
		return nil, &runnerclient.Error{Code: "NETWORK_UNAVAILABLE", Temporary: true}
	}
	return result, nil
}
func (f *fakeRunner) Lease(context.Context, string) (*domain.RunnerLease, error) {
	l := clone(f.lease)
	return &l, nil
}
func (f *fakeRunner) PrepareSource(_ context.Context, p runnerclient.Proof) (*runnerclient.SourceResult, error) {
	f.prepareOps = append(f.prepareOps, p.OperationID)
	if err := f.check(p); err != nil {
		return nil, err
	}
	snapshot := clone(f.snapshot)
	return &runnerclient.SourceResult{Snapshot: &snapshot}, nil
}
func (f *fakeRunner) ReadSourceChunk(_ context.Context, s domain.RunnerSourceSnapshot, p runnerclient.Proof, offset, length int64) ([]byte, error) {
	if err := f.check(p); err != nil {
		return nil, err
	}
	f.chunks = append(f.chunks, offset)
	if f.cancelAt >= 0 && offset >= f.cancelAt {
		f.lease.Status = "revoked"
		return nil, &runnerclient.Error{Code: "LEASE_INACTIVE"}
	}
	if offset >= chunkBytes && f.failedReads > 0 {
		f.failedReads--
		return nil, &runnerclient.Error{Code: "NETWORK_UNAVAILABLE", Temporary: true}
	}
	f.now = f.now.Add(f.advanceChunk)
	return bytes.Clone(f.archive[offset : offset+length]), nil
}
func fixture(t *testing.T, size int) (*fakeRunner, *runnerwork.Store, Config, string) {
	t.Helper()
	f := &fakeRunner{now: time.Now().UTC(), ticket: "sltask_" + uuid.NewString(), heartbeatReceipts: map[string]*runnerclient.LeaseResult{}, releaseReceipts: map[string]*runnerclient.LeaseResult{}, cancelAt: -1}
	f.allTickets = append(f.allTickets, f.ticket)
	f.identity = domain.RunnerIdentity{ID: uuid.NewString(), ProjectID: uuid.NewString(), PoolID: uuid.NewString(), Status: "active"}
	f.lease = domain.RunnerLease{ID: uuid.NewString(), ProjectID: f.identity.ProjectID, PoolID: f.identity.PoolID, RunnerID: f.identity.ID, RunID: uuid.NewString(), JobID: uuid.NewString(), StepID: "checkout", Type: "checkout", Status: "reserved", Attempt: 1, Generation: 1, InputHash: strings.Repeat("a", 64), Revision: 1, RepositoryID: uuid.NewString(), CommitSHA: strings.Repeat("b", 40), PipelineVersionID: uuid.NewString(), DefinitionHash: strings.Repeat("c", 64), RunInputHash: strings.Repeat("d", 64), Step: domain.PipelineStepSpec{ID: "checkout", Type: "checkout", DependsOn: []string{}, TimeoutSeconds: 1800}, CreatedAt: f.now, UpdatedAt: f.now, LastHeartbeatAt: f.now, ExpiresAt: f.now.Add(time.Minute), DeadlineAt: f.now.Add(30 * time.Minute)}
	var buffer bytes.Buffer
	tw := tar.NewWriter(&buffer)
	content := bytes.Repeat([]byte("source-data-never-executed\n"), (size/26)+1)
	content = content[:size]
	if err := tw.WriteHeader(&tar.Header{Name: "source.txt", Mode: 0644, Size: int64(len(content)), Typeflag: tar.TypeReg, ModTime: time.Unix(0, 0).UTC(), Format: tar.FormatPAX}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	f.archive = buffer.Bytes()
	digest := sha256.Sum256(f.archive)
	l := f.lease
	f.snapshot = domain.RunnerSourceSnapshot{ID: uuid.NewString(), ProjectID: l.ProjectID, RunID: l.RunID, JobID: l.JobID, LeaseID: l.ID, RunnerID: l.RunnerID, RepositoryID: l.RepositoryID, CommitSHA: l.CommitSHA, Attempt: l.Attempt, Generation: l.Generation, InputHash: l.InputHash, RunInputHash: l.RunInputHash, DefinitionHash: l.DefinitionHash, PipelineVersionID: l.PipelineVersionID, Format: "saillet-source-tar-v1", SHA256: hex.EncodeToString(digest[:]), SizeBytes: int64(len(f.archive)), FileCount: 1, Status: "ready", CreatedAt: f.now}
	dir := t.TempDir()
	store, err := runnerwork.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	return f, store, Config{Origin: "https://runner.example.invalid", Architecture: "arm64", FreeSlots: 1}, dir
}
func execute(t *testing.T, f *fakeRunner, w Workspace, c Config) (*Result, error) {
	t.Helper()
	return prepare(context.Background(), f, w, c, func() time.Time { return f.now })
}
func assertError(t *testing.T, err error, code string) {
	t.Helper()
	var e *Error
	if !errors.As(err, &e) || e.Code != code {
		t.Fatalf("error = %v, want %s", err, code)
	}
}
func assertNoTickets(t *testing.T, dir string, tickets []string) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "journal.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, ticket := range tickets {
		if bytes.Contains(raw, []byte(ticket)) {
			t.Fatal("ticket persisted in journal")
		}
	}
	if bytes.Contains(raw, []byte("task_ticket")) || bytes.Contains(raw, []byte("nonce")) {
		t.Fatal("credential field persisted")
	}
}
func TestPrepareSourceMaterializesReleasesAndRerunIsOffline(t *testing.T) {
	f, w, c, dir := fixture(t, 2<<20)
	f.advanceChunk = 8 * time.Second
	f.heartbeatLost = true
	f.claimLost = true
	got, err := execute(t, f, w, c)
	if err != nil {
		t.Fatal(err)
	}
	if got.Phase != "released" || got.ExecutionPermitted || got.SourcePath != "tasks/"+f.lease.ID+"/source" {
		t.Fatalf("result %+v", got)
	}
	if f.lease.Status != "released" || len(f.chunks) != 3 || len(f.heartbeatOps) < 4 {
		t.Fatalf("not fully downloaded/refreshed/released: %+v", got)
	}
	if len(f.claimOps) < 2 || f.claimOps[0] != f.claimOps[1] || f.heartbeatOps[0] != f.heartbeatOps[1] {
		t.Fatal("response-loss retry changed operation")
	}
	claims, heartbeats, releases := len(f.claimOps), len(f.heartbeatOps), len(f.releaseOps)
	second, err := execute(t, f, w, c)
	if err != nil || second.Phase != "released" {
		t.Fatal(second, err)
	}
	if len(f.claimOps) != claims || len(f.heartbeatOps) != heartbeats || len(f.releaseOps) != releases {
		t.Fatal("released work contacted server again")
	}
	assertNoTickets(t, dir, f.allTickets)
	if err := os.WriteFile(filepath.Join(dir, got.SourcePath, "source.txt"), []byte("changed"), 0644); err != nil {
		t.Fatal(err)
	}
	_, err = execute(t, f, w, c)
	assertError(t, err, "WORK_SOURCE_INVALID")
}
func TestPrepareSourcePartialResumeUsesSameClaimAndFreshHeartbeatOperation(t *testing.T) {
	f, w, c, dir := fixture(t, 2<<20)
	f.failedReads = 3
	_, err := execute(t, f, w, c)
	assertError(t, err, "NETWORK_UNAVAILABLE")
	journal, err := w.Load()
	if err != nil {
		t.Fatal(err)
	}
	if journal.Phase != "downloading" || journal.DownloadedBytes != chunkBytes {
		t.Fatalf("checkpoint %+v", journal)
	}
	claimOp := journal.ClaimOperationID
	// Crash after a committed heartbeat can preserve its old operation, but not
	// its ticket. The resumed claim recovers current state and starts a new op.
	pending := uuid.NewString()
	oldTicket := f.ticket
	_, err = f.Heartbeat(context.Background(), runnerclient.Proof{OperationID: pending, LeaseID: f.lease.ID, Attempt: 1, Generation: 1, InputHash: f.lease.InputHash, TaskTicket: oldTicket})
	if err != nil {
		t.Fatal(err)
	}
	journal.HeartbeatOperationID = pending
	if err := w.Save(journal); err != nil {
		t.Fatal(err)
	}
	resumedAt := len(f.heartbeatOps)
	got, err := execute(t, f, w, c)
	if err != nil {
		t.Fatal(err)
	}
	if got.Phase != "released" || f.claimOps[len(f.claimOps)-1] != claimOp {
		t.Fatal("resume allocated a different claim")
	}
	if f.heartbeatOps[resumedAt] == pending {
		t.Fatal("resumed heartbeat replayed old operation with new ticket")
	}
	if f.chunks[len(f.chunks)-2] != chunkBytes {
		t.Fatal("download did not resume checkpoint")
	}
	assertNoTickets(t, dir, f.allTickets)
}
func TestPrepareSourceReleaseResponseLossRecoversObservedTerminalWithoutNewClaim(t *testing.T) {
	f, w, c, dir := fixture(t, 1000)
	f.releaseLost = true
	_, err := execute(t, f, w, c)
	assertError(t, err, "NETWORK_UNAVAILABLE")
	j, _ := w.Load()
	if j.Phase != "release_pending" || f.lease.Status != "released" {
		t.Fatal("release uncertainty not preserved")
	}
	if len(f.releaseOps) != 3 || f.releaseOps[0] != f.releaseOps[1] || f.releaseOps[1] != f.releaseOps[2] {
		t.Fatal("release retries changed operation")
	}
	claims := len(f.claimOps)
	got, err := execute(t, f, w, c)
	if err != nil || got.Phase != "released" {
		t.Fatal(got, err)
	}
	if len(f.claimOps) != claims {
		t.Fatal("terminal release recovery attempted claim")
	}
	assertNoTickets(t, dir, f.allTickets)
}
func TestPrepareSourceCancellationStopsNewContentAndDoesNotReassign(t *testing.T) {
	f, w, c, _ := fixture(t, 2<<20)
	f.cancelAt = chunkBytes
	_, err := execute(t, f, w, c)
	assertError(t, err, "LEASE_INACTIVE")
	j, _ := w.Load()
	if j.Phase != "blocked" || j.DownloadedBytes != chunkBytes {
		t.Fatal("lost authorization was not blocked")
	}
	calls := len(f.claimOps)
	chunks := len(f.chunks)
	_, err = execute(t, f, w, c)
	assertError(t, err, "JOURNAL_BLOCKED")
	if len(f.claimOps) != calls || len(f.chunks) != chunks || len(f.releaseOps) != 0 {
		t.Fatal("blocked work issued protocol requests")
	}
}
func TestPrepareSourceNoWorkDecisionAndScopeCannotBeChanged(t *testing.T) {
	f, w, c, _ := fixture(t, 1000)
	f.noWork = true
	got, err := execute(t, f, w, c)
	if err != nil || got.Phase != "no_work" || got.Reason != "no_available_job" {
		t.Fatal(got, err)
	}
	f.noWork = false
	claims := len(f.claimOps)
	got, err = execute(t, f, w, c)
	if err != nil || got.Phase != "no_work" || len(f.claimOps) != claims {
		t.Fatal("empty poll decision changed", got, err)
	}
	c.FreeSlots = 2
	_, err = execute(t, f, w, c)
	assertError(t, err, "WORKSPACE_SCOPE_MISMATCH")
}
func TestPrepareSourceWrongScopeAndCorruptArchiveNeverProduceVerifiedResult(t *testing.T) {
	t.Run("source scope", func(t *testing.T) {
		f, w, c, _ := fixture(t, 1000)
		f.snapshot.Generation++
		_, err := execute(t, f, w, c)
		assertError(t, err, "SOURCE_SCOPE_MISMATCH")
		j, _ := w.Load()
		if j.Phase != "blocked" || len(f.chunks) != 0 {
			t.Fatal("wrong source scope downloaded")
		}
	})
	t.Run("digest", func(t *testing.T) {
		f, w, c, _ := fixture(t, 1000)
		f.archive[512] ^= 1
		_, err := execute(t, f, w, c)
		assertError(t, err, "WORK_SOURCE_INVALID")
		j, _ := w.Load()
		if j.Phase != "blocked" || len(f.releaseOps) != 0 {
			t.Fatal("corrupt source marked verified")
		}
	})
	t.Run("false execution", func(t *testing.T) {
		f, w, c, _ := fixture(t, 1000)
		wrapped := executionClient{f}
		_, err := Prepare(context.Background(), wrapped, w, c)
		assertError(t, err, "PROTOCOL_INVALID")
	})
}

type executionClient struct{ *fakeRunner }

func (c executionClient) Claim(ctx context.Context, op, arch string, slots int) (*runnerclient.LeaseResult, error) {
	r, e := c.fakeRunner.Claim(ctx, op, arch, slots)
	if r != nil {
		r.ExecutionPermitted = true
	}
	return r, e
}

type cancelAfterMaterialize struct {
	Workspace
	f *fakeRunner
}

func (w cancelAfterMaterialize) Materialize(ctx context.Context, m domain.RunnerSourceSnapshot) (string, error) {
	p, e := w.Workspace.Materialize(ctx, m)
	w.f.afterMaterialize = true
	return p, e
}
func TestPrepareSourceFinalAuthorizationBeforeVerified(t *testing.T) {
	f, w, c, _ := fixture(t, 1000)
	f.rejectAfterMaterialize = true
	_, err := execute(t, f, cancelAfterMaterialize{Workspace: w, f: f}, c)
	assertError(t, err, "INVALID_CREDENTIAL")
	j, _ := w.Load()
	if j.Phase != "blocked" || len(f.releaseOps) != 0 {
		t.Fatal("late revocation marked verified/released")
	}
}
func TestPrepareSourceContextCanceledKeepsCheckpointForRecovery(t *testing.T) {
	f, w, c, _ := fixture(t, 1000)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := Prepare(ctx, f, w, c)
	assertError(t, err, "CANCELED")
	if len(f.claimOps) != 0 {
		t.Fatal("canceled context claimed work")
	}
}
func TestPrepareSourceErrorDoesNotIncludeTicketOrRemoteMessage(t *testing.T) {
	err := publicError(fmt.Errorf("remote secret sltask_sensitive"))
	if strings.Contains(err.Error(), "sltask_") {
		t.Fatal("error leaked secret")
	}
}

type cancelAfterChunk struct {
	Workspace
	cancel context.CancelFunc
	count  int
}

func (w *cancelAfterChunk) WriteChunk(ctx context.Context, m domain.RunnerSourceSnapshot, offset int64, body []byte) error {
	if err := w.Workspace.WriteChunk(ctx, m, offset, body); err != nil {
		return err
	}
	w.count++
	if w.count == 1 {
		w.cancel()
	}
	return nil
}
func TestPrepareSourceCanceledAfterDurableChunkKeepsResumableCheckpoint(t *testing.T) {
	f, w, c, _ := fixture(t, 2<<20)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	wrapper := &cancelAfterChunk{Workspace: w, cancel: cancel}
	_, err := prepare(ctx, f, wrapper, c, func() time.Time { return f.now })
	assertError(t, err, "CANCELED")
	j, err := w.Load()
	if err != nil {
		t.Fatal(err)
	}
	if j.Phase != "downloading" || j.DownloadedBytes != chunkBytes || len(f.chunks) != 1 {
		t.Fatal("cancellation did not preserve the last complete chunk")
	}
	op := j.ClaimOperationID
	got, err := execute(t, f, w, c)
	if err != nil || got.Phase != "released" {
		t.Fatal(got, err)
	}
	if f.claimOps[len(f.claimOps)-1] != op {
		t.Fatal("canceled operation resumed with new claim")
	}
}

// deadlineRunner simulates a local lease safety deadline without reporting that
// the server revoked the lease. The next invocation must recover the same claim.
type deadlineRunner struct {
	*fakeRunner
	stage      string
	enabled    bool
	heartbeats int
}

func (f *deadlineRunner) Heartbeat(ctx context.Context, proof runnerclient.Proof) (*runnerclient.LeaseResult, error) {
	f.heartbeats++
	if f.enabled && f.stage == "heartbeat" && f.heartbeats == 2 {
		<-ctx.Done()
		return nil, &runnerclient.Error{Code: "REQUEST_CANCELED"}
	}
	result, err := f.fakeRunner.Heartbeat(ctx, proof)
	if err == nil && f.enabled {
		result.Lease.ExpiresAt = result.Lease.LastHeartbeatAt.Add(750 * time.Millisecond)
	}
	return result, err
}

func (f *deadlineRunner) PrepareSource(ctx context.Context, proof runnerclient.Proof) (*runnerclient.SourceResult, error) {
	if f.enabled && f.stage == "source" {
		<-ctx.Done()
		return nil, &runnerclient.Error{Code: "REQUEST_CANCELED"}
	}
	return f.fakeRunner.PrepareSource(ctx, proof)
}

func (f *deadlineRunner) ReadSourceChunk(ctx context.Context, snapshot domain.RunnerSourceSnapshot, proof runnerclient.Proof, offset, length int64) ([]byte, error) {
	if f.enabled && f.stage == "chunk" {
		<-ctx.Done()
		return nil, &runnerclient.Error{Code: "REQUEST_CANCELED"}
	}
	return f.fakeRunner.ReadSourceChunk(ctx, snapshot, proof, offset, length)
}

type deadlineWorkspace struct {
	Workspace
	client *deadlineRunner
}

func (w deadlineWorkspace) Materialize(ctx context.Context, snapshot domain.RunnerSourceSnapshot) (string, error) {
	if w.client.enabled && w.client.stage == "disk" {
		<-ctx.Done()
		return "", &runnerwork.Error{Code: "WORK_INTERRUPTED"}
	}
	return w.Workspace.Materialize(ctx, snapshot)
}

func TestLocalLeaseDeadlineKeepsOriginalClaimRecoverable(t *testing.T) {
	for _, stage := range []string{"source", "chunk", "disk", "heartbeat"} {
		t.Run(stage, func(t *testing.T) {
			f, store, config, _ := fixture(t, 1000)
			client := &deadlineRunner{fakeRunner: f, stage: stage, enabled: true}
			workspace := deadlineWorkspace{Workspace: store, client: client}
			_, err := prepare(context.Background(), client, workspace, config, time.Now)
			want := "REQUEST_CANCELED"
			if stage == "disk" {
				want = "WORK_INTERRUPTED"
			}
			assertError(t, err, want)
			journal, err := store.Load()
			if err != nil || journal.Phase == "blocked" || journal.Lease == nil {
				t.Fatalf("deadline lost recoverable claim: %+v %v", journal, err)
			}
			claim, lease := journal.ClaimOperationID, journal.Lease.ID
			client.enabled = false
			f.now = time.Now().UTC()
			got, err := prepare(context.Background(), client, workspace, config, time.Now)
			if err != nil || got.Phase != "released" || got.LeaseID != lease || f.claimOps[len(f.claimOps)-1] != claim {
				t.Fatalf("recovery changed claim or failed: %+v %v", got, err)
			}
		})
	}
}

func TestLocalDeadlineDoesNotHideHardFailures(t *testing.T) {
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	for _, err := range []error{&runnerclient.Error{Code: "INVALID_CREDENTIAL"}, &runnerwork.Error{Code: "WORK_SOURCE_INVALID"}} {
		if !blockFailure(classifyRequestDeadline(ctx, err)) {
			t.Fatalf("hard failure became recoverable: %v", err)
		}
	}
}
