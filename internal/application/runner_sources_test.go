package application

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
	"saillet/internal/domain"
	"saillet/internal/sourcesnapshot"
)

type sourceFixture struct {
	leaseFixture
	git         browseFixture
	run         *domain.PipelineRun
	reservation *RunnerLeaseResult
}

func newSourceFixture(t *testing.T) sourceFixture {
	t.Helper()
	f := sourceFixture{leaseFixture: newLeaseFixture(t)}
	data := t.TempDir()
	bare, err := RepositoryPath(data, f.pipeline.repository)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.MkdirAll(filepath.Dir(bare), 0700); err != nil {
		t.Fatal(err)
	}
	f.git = browseFixture{data: data, id: f.pipeline.repository, work: filepath.Join(t.TempDir(), "work"), bare: bare}
	f.git.git(t, "init", "--bare", "--initial-branch=main", bare)
	f.git.git(t, "init", "--initial-branch=main", f.git.work)
	f.git.git(t, "-C", f.git.work, "config", "user.name", "Source Author")
	f.git.git(t, "-C", f.git.work, "config", "user.email", "source@example.test")
	f.git.git(t, "-C", f.git.work, "remote", "add", "origin", bare)
	if err = os.WriteFile(filepath.Join(f.git.work, "README.md"), []byte("fixed source\n"), 0600); err != nil {
		t.Fatal(err)
	}
	commit := f.git.commit(t, "fixed input")
	p, v := f.pipeline.create(t)
	err = f.db.Transaction(func(tx *gorm.DB) error {
		var err error
		f.run, _, err = QueuePipelineRun(tx, QueuePipelineRunInput{ProjectID: f.project, PipelineID: p.ID, PipelineVersionID: v.ID, RepositoryID: f.pipeline.repository, SourceRef: "main", CommitSHA: commit, ActorID: f.pipeline.actor, RequestID: uuid.NewString()})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	f.reservation = f.mustClaim(t)
	return f
}
func (f sourceFixture) prepare(proof RunnerLeaseProof) (*RunnerSourceResult, error) {
	return PrepareRunnerSource(context.Background(), f.db, f.git.data, f.key, f.leaf, proof)
}
func (f sourceFixture) mustPrepare(t *testing.T, proof RunnerLeaseProof) *RunnerSourceResult {
	t.Helper()
	result, err := f.prepare(proof)
	if err != nil {
		t.Fatal(err)
	}
	return result
}
func (f sourceFixture) authorize(proof RunnerLeaseProof, id string) error {
	return f.db.Transaction(func(tx *gorm.DB) error { _, err := AuthorizeRunnerSource(tx, f.key, f.leaf, proof, id); return err })
}
func (f sourceFixture) count(t *testing.T, model any) int64 {
	t.Helper()
	var n int64
	if err := f.db.Model(model).Count(&n).Error; err != nil {
		t.Fatal(err)
	}
	return n
}
func (f sourceFixture) cancel(t *testing.T) {
	t.Helper()
	var run domain.PipelineRun
	if err := f.db.First(&run, "id = ?", f.run.ID).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.db.Transaction(func(tx *gorm.DB) error {
		_, err := CancelPipelineRun(tx, CancelPipelineRunInput{ProjectID: f.project, RunID: run.ID, ActorID: f.pipeline.actor, RequestID: uuid.NewString(), Revision: run.Revision})
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func TestRunnerSourceReadyFixedCommitAndReplayWithCurrentTicket(t *testing.T) {
	f := newSourceFixture(t)
	proof := leaseProof(f.reservation)
	if err := os.WriteFile(filepath.Join(f.git.work, "README.md"), []byte("new branch head\n"), 0600); err != nil {
		t.Fatal(err)
	}
	f.git.commit(t, "branch moved after queue")
	prepared := f.mustPrepare(t, proof)
	snapshot := prepared.Snapshot
	if prepared.ExecutionPermitted || prepared.Replayed || snapshot.Status != "ready" || snapshot.CommitSHA != f.run.CommitSHA || snapshot.LeaseID != f.reservation.Lease.ID || snapshot.Format != "saillet-source-tar-v1" {
		t.Fatalf("bad source result: %+v", prepared)
	}
	if err := f.authorize(proof, snapshot.ID); err != nil {
		t.Fatal(err)
	}
	file, err := sourcesnapshot.Open(context.Background(), sourcesnapshot.Spec{DataDir: f.git.data, ProjectID: f.project, RepositoryID: f.pipeline.repository, CommitSHA: snapshot.CommitSHA}, sourcesnapshot.Metadata{SHA256: snapshot.SHA256, SizeBytes: snapshot.SizeBytes, FileCount: snapshot.FileCount, Format: snapshot.Format})
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	contents, err := io.ReadAll(file)
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256(contents)
	if snapshot.SHA256 != hex.EncodeToString(hash[:]) || snapshot.SizeBytes != int64(len(contents)) {
		t.Fatal("metadata not bound to archive")
	}
	if _, err = file.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	archive := tar.NewReader(file)
	found := false
	for {
		header, err := archive.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if header.Name == "README.md" {
			body, err := io.ReadAll(archive)
			if err != nil {
				t.Fatal(err)
			}
			if string(body) != "fixed source\n" {
				t.Fatal("source followed moved branch")
			}
			found = true
		}
	}
	if !found {
		t.Fatal("archive missing fixed file")
	}
	replay := f.mustPrepare(t, proof)
	if !replay.Replayed || replay.Snapshot.ID != snapshot.ID {
		t.Fatal("lost response created new snapshot")
	}
	heartbeat, err := f.mutate(leaseProof(f.reservation), false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.prepare(proof); runnerCode(err) != "INVALID_CREDENTIAL" {
		t.Fatal("old ticket bypassed replay auth", err)
	}
	current := leaseProof(heartbeat)
	current.OperationID = proof.OperationID
	replay = f.mustPrepare(t, current)
	if !replay.Replayed || replay.Snapshot.ID != snapshot.ID {
		t.Fatal("ticket rotation changed semantic idempotency")
	}
	if err = f.authorize(current, snapshot.ID); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(prepared)
	if strings.Contains(string(raw), f.git.data) || strings.Contains(string(raw), proof.TaskTicket) || strings.Contains(string(raw), "path") {
		t.Fatal("public source metadata leaked path or ticket")
	}
	if f.count(t, &domain.RunnerSourceSnapshot{}) != 1 || f.count(t, &domain.RunnerSourceCommand{}) != 1 {
		t.Fatal("replay duplicated ready/command")
	}
	var auditCount int64
	f.db.Model(&domain.AuditEvent{}).Where("action = ?", "runner.source.ready").Count(&auditCount)
	if auditCount != 1 {
		t.Fatal("replay duplicated audit")
	}
	var run domain.PipelineRun
	f.db.First(&run, "id = ?", f.run.ID)
	if run.Status != domain.RunPending {
		t.Fatal("source preparation executed run")
	}
	var jobs []domain.PipelineJob
	f.db.Where("run_id = ?", f.run.ID).Find(&jobs)
	for _, job := range jobs {
		if job.Status != "queued" {
			t.Fatal("source preparation completed checkout")
		}
	}
	var command domain.RunnerSourceCommand
	f.db.First(&command, "runner_id = ?", f.runnerID)
	commandRaw, _ := json.Marshal(command)
	if strings.Contains(string(commandRaw), proof.TaskTicket) || command.RequestHash == "" {
		t.Fatal("receipt stored raw proof")
	}
}

func TestRunnerSourceConcurrentPrepareOneSnapshotAndAudit(t *testing.T) {
	f := newSourceFixture(t)
	var wg sync.WaitGroup
	results := make(chan *RunnerSourceResult, 6)
	errs := make(chan error, 6)
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			result, err := f.prepare(leaseProof(f.reservation))
			if err != nil {
				errs <- err
			} else {
				results <- result
			}
		}()
	}
	wg.Wait()
	close(results)
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	id := ""
	created := 0
	for r := range results {
		if id == "" {
			id = r.Snapshot.ID
		}
		if id != r.Snapshot.ID {
			t.Fatal("same lease has multiple source snapshots")
		}
		if !r.Replayed {
			created++
		}
	}
	if created != 1 || f.count(t, &domain.RunnerSourceSnapshot{}) != 1 || f.count(t, &domain.RunnerSourceCommand{}) != 6 {
		t.Fatal("concurrent prepare duplicated or lost decisions")
	}
	var audits int64
	f.db.Model(&domain.AuditEvent{}).Where("action = ?", "runner.source.ready").Count(&audits)
	if audits != 1 {
		t.Fatal("concurrent prepare duplicated audit")
	}
}

func TestRunnerSourceOperationScopeAndSnapshotIsolation(t *testing.T) {
	f := newSourceFixture(t)
	proof := leaseProof(f.reservation)
	first := f.mustPrepare(t, proof)
	if _, err := f.mutate(leaseProof(f.reservation), true); err != nil {
		t.Fatal(err)
	}
	next := f.mustClaim(t)
	current := leaseProof(next)
	current.OperationID = proof.OperationID
	if _, err := f.prepare(current); runnerCode(err) != "OPERATION_CONFLICT" {
		t.Fatal("source operation rebound to another lease", err)
	}
	current.OperationID = uuid.NewString()
	second := f.mustPrepare(t, current)
	if second.Snapshot.ID == first.Snapshot.ID || second.Snapshot.SHA256 != first.Snapshot.SHA256 {
		t.Fatal("lease-specific metadata or fixed archive changed")
	}
	if err := f.authorize(current, first.Snapshot.ID); runnerCode(err) != "NOT_FOUND" {
		t.Fatal("snapshot crossed lease scope", err)
	}
	other := f
	other.leaf, _ = f.newRunner(t, "source-other-runner")
	if err := other.authorize(current, second.Snapshot.ID); runnerCode(err) != "NOT_FOUND" {
		t.Fatal("snapshot crossed Runner scope", err)
	}
	bad := current
	bad.TaskTicket += "wrong"
	if _, err := f.prepare(bad); runnerCode(err) != "INVALID_CREDENTIAL" {
		t.Fatal("bad proof accepted", err)
	}
	bad = current
	bad.Generation--
	if err := f.authorize(bad, second.Snapshot.ID); runnerCode(err) != "INVALID_CREDENTIAL" {
		t.Fatal("old generation accepted", err)
	}
	f.expire(t, next.Lease.ID)
	if err := f.authorize(current, second.Snapshot.ID); runnerCode(err) != "LEASE_EXPIRED" {
		t.Fatal("expired lease exposed source", err)
	}
	if _, err := f.prepare(current); runnerCode(err) != "LEASE_EXPIRED" {
		t.Fatal("expired lease prepared source", err)
	}
}

func TestRunnerSourceIOFailureNotReadyAndRetry(t *testing.T) {
	f := newSourceFixture(t)
	proof := leaseProof(f.reservation)
	moved := f.git.bare + ".unavailable"
	if err := os.Rename(f.git.bare, moved); err != nil {
		t.Fatal(err)
	}
	_, err := f.prepare(proof)
	if err == nil || !strings.HasPrefix(runnerCode(err), "SOURCE_") {
		t.Fatal("missing Git source accepted", err)
	}
	if strings.Contains(err.Error(), f.git.data) {
		t.Fatal("storage error exposed data path")
	}
	if f.count(t, &domain.RunnerSourceSnapshot{}) != 0 || f.count(t, &domain.RunnerSourceCommand{}) != 0 {
		t.Fatal("IO failure persisted ready decision")
	}
	if err = os.Rename(moved, f.git.bare); err != nil {
		t.Fatal(err)
	}
	result := f.mustPrepare(t, proof)
	if result.Replayed {
		t.Fatal("failed operation pretended ready")
	}
}

func TestRunnerSourceCompleteImmutableScopeValidation(t *testing.T) {
	cases := []string{"run_commit", "run_definition_hash", "run_input_hash", "lease_commit", "lease_run_input_hash", "lease_step", "job_type", "job_depends", "version_hash", "version_number"}
	for _, kind := range cases {
		t.Run(kind, func(t *testing.T) {
			f := newLeaseFixture(t)
			run := f.queue(t)
			reserved := f.mustClaim(t)
			var err error
			switch kind {
			case "run_commit":
				err = f.db.Model(&domain.PipelineRun{}).Where("id = ?", run.ID).Update("commit_sha", strings.Repeat("b", 40)).Error
			case "run_definition_hash":
				err = f.db.Model(&domain.PipelineRun{}).Where("id = ?", run.ID).Update("definition_hash", "changed").Error
			case "run_input_hash":
				err = f.db.Model(&domain.PipelineRun{}).Where("id = ?", run.ID).Update("input_hash", "changed").Error
			case "lease_commit":
				err = f.db.Model(&domain.RunnerLease{}).Where("id = ?", reserved.Lease.ID).Update("commit_sha", strings.Repeat("b", 40)).Error
			case "lease_run_input_hash":
				err = f.db.Model(&domain.RunnerLease{}).Where("id = ?", reserved.Lease.ID).Update("run_input_hash", "changed").Error
			case "lease_step":
				step := reserved.Lease.Step
				step.TimeoutSeconds = 60
				raw, _ := json.Marshal(step)
				err = f.db.Model(&domain.RunnerLease{}).Where("id = ?", reserved.Lease.ID).Update("step", string(raw)).Error
			case "job_type":
				err = f.db.Model(&domain.PipelineJob{}).Where("id = ?", reserved.Lease.JobID).Update("type", "build").Error
			case "job_depends":
				err = f.db.Model(&domain.PipelineJob{}).Where("id = ?", reserved.Lease.JobID).Update("depends_on", `["build"]`).Error
			case "version_hash":
				err = f.db.Model(&domain.PipelineVersion{}).Where("id = ?", run.PipelineVersionID).Update("input_hash", "changed").Error
			case "version_number":
				err = f.db.Model(&domain.PipelineVersion{}).Where("id = ?", run.PipelineVersionID).Update("version", 2).Error
			}
			if err != nil {
				t.Fatal(err)
			}
			if err = f.validate(leaseProof(reserved)); runnerCode(err) != "INVALID_STATE" {
				t.Fatal("immutable drift survived validation", err)
			}
			if _, err = PrepareRunnerSource(context.Background(), f.db, t.TempDir(), f.key, f.leaf, leaseProof(reserved)); runnerCode(err) != "INVALID_STATE" {
				t.Fatal("source prepared changed immutable scope", err)
			}
		})
	}
}

func sourceShellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'"
}
func sourceGitGate(t *testing.T) (string, string) {
	t.Helper()
	git, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	folder := t.TempDir()
	marker := filepath.Join(folder, "entered")
	release := filepath.Join(folder, "released")
	wrapper := "#!/bin/sh\n: > " + sourceShellQuote(marker) + "\nwhile [ ! -e " + sourceShellQuote(release) + " ]; do /bin/sleep 0.01; done\nexec " + sourceShellQuote(git) + " \"$@\"\n"
	if err = os.WriteFile(filepath.Join(folder, "git"), []byte(wrapper), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", folder+string(os.PathListSeparator)+os.Getenv("PATH"))
	return marker, release
}
func TestRunnerSourceAuthorizationChangesDuringIOCannotCommitReady(t *testing.T) {
	for _, kind := range []string{"cancel", "actor", "repository", "expiry", "ticket"} {
		t.Run(kind, func(t *testing.T) {
			f := newSourceFixture(t)
			marker, release := sourceGitGate(t)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			defer os.WriteFile(release, []byte("release"), 0600)
			done := make(chan error, 1)
			proof := leaseProof(f.reservation)
			go func() {
				_, err := PrepareRunnerSource(ctx, f.db, f.git.data, f.key, f.leaf, proof)
				done <- err
			}()
			timeout := time.NewTimer(5 * time.Second)
			defer timeout.Stop()
			ticker := time.NewTicker(5 * time.Millisecond)
			defer ticker.Stop()
		waitForGit:
			for {
				select {
				case err := <-done:
					t.Fatalf("prepare exited before Git gate: %v", err)
				case <-timeout.C:
					t.Fatal("Git gate not reached")
				case <-ticker.C:
					if _, err := os.Stat(marker); err == nil {
						break waitForGit
					}
				}
			}
			var err error
			var current *RunnerLeaseResult
			want := ""
			switch kind {
			case "cancel":
				f.cancel(t)
				want = "LEASE_INACTIVE"
			case "actor":
				err = f.db.Model(&domain.User{}).Where("id = ?", f.pipeline.actor).Update("status", "disabled").Error
				want = "INVALID_CREDENTIAL"
			case "repository":
				err = f.db.Model(&domain.GitRepository{}).Where("id = ?", f.pipeline.repository).Update("status", "failed").Error
				want = "INVALID_STATE"
			case "expiry":
				f.expire(t, f.reservation.Lease.ID)
				want = "LEASE_EXPIRED"
			case "ticket":
				current, err = f.mutate(leaseProof(f.reservation), false)
				want = "INVALID_CREDENTIAL"
			}
			if err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(release, []byte("release"), 0600); err != nil {
				t.Fatal(err)
			}
			select {
			case err = <-done:
				if runnerCode(err) != want {
					t.Fatalf("post-IO authorization wanted %s, got %v", want, err)
				}
			case <-ctx.Done():
				t.Fatal("source preparation did not complete")
			}
			if f.count(t, &domain.RunnerSourceSnapshot{}) != 0 || f.count(t, &domain.RunnerSourceCommand{}) != 0 {
				t.Fatal("lost authorization committed ready source")
			}
			if kind == "ticket" {
				retry := leaseProof(current)
				retry.OperationID = proof.OperationID
				prepared := f.mustPrepare(t, retry)
				if prepared.Replayed {
					t.Fatal("failed old ticket request pretended ready")
				}
			}
		})
	}
}

func TestRunnerSourceEveryReadRechecksCurrentAuthorization(t *testing.T) {
	for _, kind := range []string{"cancel", "actor", "repository", "runner"} {
		t.Run(kind, func(t *testing.T) {
			f := newSourceFixture(t)
			proof := leaseProof(f.reservation)
			prepared := f.mustPrepare(t, proof)
			if err := f.authorize(proof, prepared.Snapshot.ID); err != nil {
				t.Fatal(err)
			}
			var err error
			want := ""
			switch kind {
			case "cancel":
				f.cancel(t)
				want = "LEASE_INACTIVE"
			case "actor":
				err = f.db.Model(&domain.User{}).Where("id = ?", f.pipeline.actor).Update("status", "disabled").Error
				want = "INVALID_CREDENTIAL"
			case "repository":
				err = f.db.Model(&domain.GitRepository{}).Where("id = ?", f.pipeline.repository).Update("status", "failed").Error
				want = "INVALID_STATE"
			case "runner":
				err = f.db.Transaction(func(tx *gorm.DB) error {
					var runner domain.RunnerIdentity
					if err := tx.First(&runner, "id = ?", f.runnerID).Error; err != nil {
						return err
					}
					_, err := RevokeRunner(tx, runner.ID, runner.Revision)
					return err
				})
				want = "INVALID_CREDENTIAL"
			}
			if err != nil {
				t.Fatal(err)
			}
			if err = f.authorize(proof, prepared.Snapshot.ID); runnerCode(err) != want {
				t.Fatalf("subsequent read wanted %s got %v", want, err)
			}
			if f.count(t, &domain.RunnerSourceSnapshot{}) != 1 {
				t.Fatal("revocation erased immutable ready history")
			}
		})
	}
}

func TestRunnerSourceBuildLeaseRejectedAndReadyScopeDrift(t *testing.T) {
	t.Run("build reservation", func(t *testing.T) {
		f := newLeaseFixture(t)
		run := f.queue(t)
		checkout := f.mustClaim(t)
		if _, err := f.mutate(leaseProof(checkout), true); err != nil {
			t.Fatal(err)
		}
		if err := f.db.Model(&domain.PipelineJob{}).Where("run_id = ? AND step_id = ?", run.ID, "checkout").Update("status", "succeeded").Error; err != nil {
			t.Fatal(err)
		}
		next, err := f.claim(RunnerClaimInput{OperationID: uuid.NewString(), Architecture: "arm64", FreeSlots: 1})
		if err != nil || next.Lease != nil {
			t.Fatalf("unsupported build was assigned: %+v %v", next, err)
		}
		// Construct a valid build reservation in this isolated fixture to ensure
		// source authorization remains closed even if future schedulers add one.
		var job domain.PipelineJob
		if err = f.db.First(&job, "run_id = ? AND step_id = ?", run.ID, "build").Error; err != nil {
			t.Fatal(err)
		}
		if err = f.db.Model(&job).Update("generation", 1).Error; err != nil {
			t.Fatal(err)
		}
		job.Generation = 1
		step, err := leaseSnapshot(f.db, run, &job)
		if err != nil {
			t.Fatal(err)
		}
		lease := *checkout.Lease
		lease.ID, lease.JobID, lease.StepID, lease.Type = uuid.NewString(), job.ID, job.StepID, job.Type
		lease.InputHash, lease.Attempt, lease.Generation, lease.Step = job.InputHash, job.Attempt, job.Generation, step
		lease.Status, lease.EndReason, lease.EndedAt, lease.Revision, lease.Nonce = "reserved", "", nil, 1, Token()
		if err = f.db.Create(&lease).Error; err != nil {
			t.Fatal(err)
		}
		build := &RunnerLeaseResult{Lease: &lease, TaskTicket: runnerTaskTicket(f.key, &lease)}
		if _, err = PrepareRunnerSource(context.Background(), f.db, t.TempDir(), f.key, f.leaf, leaseProof(build)); runnerCode(err) != "SOURCE_UNSUPPORTED" {
			t.Fatal("build reservation prepared source", err)
		}
	})
	for _, kind := range []string{"commit", "generation", "metadata"} {
		t.Run(kind, func(t *testing.T) {
			f := newSourceFixture(t)
			proof := leaseProof(f.reservation)
			prepared := f.mustPrepare(t, proof)
			var err error
			switch kind {
			case "commit":
				err = f.db.Model(&domain.RunnerSourceSnapshot{}).Where("id = ?", prepared.Snapshot.ID).Update("commit_sha", strings.Repeat("b", 40)).Error
			case "generation":
				err = f.db.Model(&domain.RunnerSourceSnapshot{}).Where("id = ?", prepared.Snapshot.ID).Update("generation", prepared.Snapshot.Generation+1).Error
			case "metadata":
				err = f.db.Model(&domain.RunnerSourceSnapshot{}).Where("id = ?", prepared.Snapshot.ID).Update("sha256", strings.Repeat("0", 64)).Error
			}
			if err != nil {
				t.Fatal(err)
			}
			want := "INVALID_STATE"
			if kind == "metadata" {
				want = "SOURCE_CORRUPT"
			} else if err = f.authorize(proof, prepared.Snapshot.ID); runnerCode(err) != want {
				t.Fatal("changed ready scope authorized", err)
			}
			if _, err = f.prepare(proof); runnerCode(err) != want {
				t.Fatalf("changed ready snapshot wanted %s got %v", want, err)
			}
			if f.count(t, &domain.RunnerSourceSnapshot{}) != 1 || f.count(t, &domain.RunnerSourceCommand{}) != 1 {
				t.Fatal("corrupt replay rewrote ready decision")
			}
		})
	}
}
