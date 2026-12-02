package application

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
	"gorm.io/gorm"
	"saillet/internal/domain"
)

func full7StepV2Spec() json.RawMessage {
	return json.RawMessage(`{
		"schema_version": 2,
		"steps": [
			{"id": "checkout", "type": "checkout", "depends_on": []},
			{"id": "build", "type": "build", "depends_on": ["checkout"], "template": "go", "template_input": {"template": "go", "main_package": "./cmd/server", "binary_name": "api"}},
			{"id": "push", "type": "push", "depends_on": ["build"], "inputs": {"artifact": "${{ steps.build.outputs.artifact_sha256 }}"}},
			{"id": "scan", "type": "scan", "depends_on": ["push"], "inputs": {"digest": "${{ steps.push.outputs.digest }}"}},
			{"id": "approve_prod", "type": "approval", "depends_on": ["scan"], "environment_id": "prod-us-east", "plan_from": "scan"},
			{"id": "deploy", "type": "deploy", "depends_on": ["approve_prod"], "environment_id": "prod-us-east", "inputs": {"digest": "${{ steps.push.outputs.digest }}"}},
			{"id": "verify", "type": "verify", "depends_on": ["deploy"], "environment_id": "prod-us-east"}
		]
	}`)
}

func makeOCILayoutTar(t *testing.T, opts ...func(*tar.Writer)) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	writeReg := func(name string, content []byte) {
		hdr := &tar.Header{Name: name, Mode: 0o644, Size: int64(len(content)), Typeflag: tar.TypeReg}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(content); err != nil {
			t.Fatal(err)
		}
	}
	writeReg("oci-layout", []byte(`{"imageLayoutVersion":"1.0.0"}`))
	writeReg("index.json", []byte(`{"schemaVersion":2,"manifests":[]}`))
	for _, fn := range opts {
		fn(tw)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestValidatePipelineSpecV2DAGAndSecurity(t *testing.T) {
	spec, err := ValidatePipelineSpecV2(full7StepV2Spec())
	if err != nil || spec.SchemaVersion != 2 || len(spec.Steps) != 7 {
		t.Fatalf("expected valid 7-step spec, got err=%v spec=%+v", err, spec)
	}

	invalidSpecs := []struct {
		name string
		raw  string
	}{
		{"wrong schema version", `{"schema_version":1,"steps":[{"id":"checkout","type":"checkout","depends_on":[]}]}`},
		{"duplicate keys", `{"schema_version":2,"schema_version":2,"steps":[{"id":"checkout","type":"checkout","depends_on":[]}]}`},
		{"unknown field", `{"schema_version":2,"extra":true,"steps":[{"id":"checkout","type":"checkout","depends_on":[]}]}`},
		{"cycle", `{"schema_version":2,"steps":[{"id":"a","type":"build","depends_on":["b"]},{"id":"b","type":"build","depends_on":["a"]}]}`},
		{"timeout too low", `{"schema_version":2,"steps":[{"id":"checkout","type":"checkout","depends_on":[],"timeout_seconds":30}]}`},
		{"timeout too high", `{"schema_version":2,"steps":[{"id":"checkout","type":"checkout","depends_on":[],"timeout_seconds":1801}]}`},
		{"template latest rejected", `{"schema_version":2,"steps":[{"id":"build","type":"build","depends_on":[],"template":"go","template_input":{"template":"go","build_image":"golang:latest"}}]}`},
		{"template shell injection rejected", `{"schema_version":2,"steps":[{"id":"build","type":"build","depends_on":[],"template":"go","template_input":{"template":"go","build_command":"go build; id"}}]}`},
		{"approval missing env", `{"schema_version":2,"steps":[{"id":"a","type":"approval","depends_on":[]}]}`},
		{"approval plan_from future step", `{"schema_version":2,"steps":[{"id":"a","type":"approval","depends_on":[],"environment_id":"prod","plan_from":"d"},{"id":"d","type":"deploy","depends_on":["a"],"environment_id":"prod"}]}`},
		{"script expression rejected", `{"schema_version":2,"steps":[{"id":"c","type":"checkout","depends_on":[]},{"id":"p","type":"push","depends_on":["c"],"inputs":{"x":"${{ 1 + 1 }}"}}]}`},
		{"env expression rejected", `{"schema_version":2,"steps":[{"id":"c","type":"checkout","depends_on":[]},{"id":"p","type":"push","depends_on":["c"],"inputs":{"x":"${{ env.SECRET }}"}}]}`},
		{"future output ref rejected", `{"schema_version":2,"steps":[{"id":"c","type":"checkout","depends_on":[]},{"id":"p","type":"push","depends_on":["c"],"inputs":{"x":"${{ steps.b.outputs.digest }}"}},{"id":"b","type":"build","depends_on":["c"]}]}`},
		{"self output ref rejected", `{"schema_version":2,"steps":[{"id":"b","type":"build","depends_on":[],"inputs":{"x":"${{ steps.b.outputs.digest }}"}}]}`},
	}
	for _, tc := range invalidSpecs {
		if _, err := ValidatePipelineSpecV2(json.RawMessage(tc.raw)); err == nil {
			t.Errorf("accepted invalid v2 spec (%s): %s", tc.name, tc.raw)
		}
	}
}

func newV2ExecutionFixture(t *testing.T) (leaseFixture, string, *domain.PipelineDefinition, *domain.PipelineV2Version, *domain.PipelineV2Run, []domain.PipelineV2Step) {
	t.Helper()
	f := newLeaseFixture(t)
	var p *domain.PipelineDefinition
	var v *domain.PipelineV2Version
	err := f.db.Transaction(func(tx *gorm.DB) error {
		var err error
		p, v, err = CreatePipelineV2(tx, CreatePipelineInput{
			ProjectID: f.project, Name: "V2 7-Step " + uuid.NewString(),
			RepositoryID: f.pipeline.repository, ActorID: f.pipeline.actor,
			Definition: full7StepV2Spec(),
		})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	var run *domain.PipelineV2Run
	var steps []domain.PipelineV2Step
	commit := strings.Repeat("a", 40)
	err = f.db.Transaction(func(tx *gorm.DB) error {
		var err error
		run, steps, err = QueuePipelineV2Run(tx, QueuePipelineRunInput{
			ProjectID: f.project, PipelineID: p.ID, PipelineVersionID: v.ID,
			RepositoryID: f.pipeline.repository, SourceRef: "refs/heads/main",
			CommitSHA: commit, ActorID: f.pipeline.actor, RequestID: uuid.NewString(),
		})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	approver := domain.User{ID: uuid.NewString(), Username: "approver-" + uuid.NewString()[:8], DisplayName: "Approver", PasswordHash: "unused", Role: "user", Status: "active"}
	if err := f.db.Create(&approver).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.db.Create(&domain.ProjectMember{ProjectID: f.project, UserID: approver.ID, Role: "maintainer"}).Error; err != nil {
		t.Fatal(err)
	}
	return f, approver.ID, p, v, run, steps
}

func stepByName(steps []domain.PipelineV2Step, name string) domain.PipelineV2Step {
	for _, s := range steps {
		if s.StepID == name {
			return s
		}
	}
	panic("step not found: " + name)
}

func TestV2ExecutionLifecycleLogsOCIArtifactsStaleCASAndApprovals(t *testing.T) {
	f, _, p, _, run, steps := newV2ExecutionFixture(t)
	dataDir := t.TempDir()

	// Publish version 2 with optimistic revision CAS
	var v2 *domain.PipelineV2Version
	if err := f.db.Transaction(func(tx *gorm.DB) error {
		var err error
		_, v2, err = PublishPipelineV2Version(tx, PublishPipelineVersionInput{
			ProjectID: f.project, PipelineID: p.ID, ActorID: f.pipeline.actor, Revision: 1, Definition: full7StepV2Spec(),
		})
		return err
	}); err != nil || v2.Version != 2 {
		t.Fatalf("publish v2 version failed: %v", err)
	}

	// Cannot start build before checkout succeeds
	buildStep := stepByName(steps, "build")
	if err := f.db.Transaction(func(tx *gorm.DB) error {
		_, err := StartRunnerExecution(tx, f.key, f.leaf, StartRunnerExecutionInput{OperationID: uuid.NewString(), RunID: run.ID, JobID: buildStep.ID})
		return err
	}); err == nil {
		t.Fatal("expected build start before checkout to fail")
	}

	// Helper to run start + complete for a step
	execStep := func(stepName string, outputs map[string]any) *CompleteRunnerExecutionResult {
		s := stepByName(steps, stepName)
		var startRes *StartRunnerExecutionResult
		if err := f.db.Transaction(func(tx *gorm.DB) error {
			var err error
			startRes, err = StartRunnerExecution(tx, f.key, f.leaf, StartRunnerExecutionInput{
				OperationID: uuid.NewString(), RunID: run.ID, JobID: s.ID,
			})
			return err
		}); err != nil {
			t.Fatalf("start %s failed: %v", stepName, err)
		}
		if stepName == "build" {
			// Test log redaction & idempotent append
			secretMsg := "token=slt_secret12345678 Authorization: Bearer mysecrettoken123 -----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----"
			var seg *domain.PipelineLogSegment
			var replayed bool
			if err := f.db.Transaction(func(tx *gorm.DB) error {
				var err error
				seg, replayed, err = AppendPipelineLogSegment(tx, f.leaf, AppendPipelineLogInput{
					RunID: run.ID, JobID: s.ID, Attempt: startRes.Execution.Attempt, Generation: startRes.Execution.Generation,
					Sequence: 0, Stream: "stdout", Content: secretMsg,
				})
				return err
			}); err != nil || replayed {
				t.Fatalf("append log failed: %v replayed=%v", err, replayed)
			}
			if strings.Contains(seg.Content, "slt_secret") || strings.Contains(seg.Content, "mysecrettoken123") || strings.Contains(seg.Content, "BEGIN RSA PRIVATE KEY") {
				t.Fatalf("log secret was not redacted: %q", seg.Content)
			}
			// Idempotent replay with same sequence & content
			if err := f.db.Transaction(func(tx *gorm.DB) error {
				_, rep, err := AppendPipelineLogSegment(tx, f.leaf, AppendPipelineLogInput{
					RunID: run.ID, JobID: s.ID, Attempt: startRes.Execution.Attempt, Generation: startRes.Execution.Generation,
					Sequence: 0, Stream: "stdout", Content: secretMsg,
				})
				if !rep {
					t.Fatal("expected log replay=true")
				}
				return err
			}); err != nil {
				t.Fatalf("idempotent log replay failed: %v", err)
			}
			// Conflicting sequence content rejected
			if err := f.db.Transaction(func(tx *gorm.DB) error {
				_, _, err := AppendPipelineLogSegment(tx, f.leaf, AppendPipelineLogInput{
					RunID: run.ID, JobID: s.ID, Attempt: startRes.Execution.Attempt, Generation: startRes.Execution.Generation,
					Sequence: 0, Stream: "stdout", Content: "different content",
				})
				return err
			}); err == nil {
				t.Fatal("expected conflicting log sequence to fail")
			}

			// Test invalid OCI-layout tars rejected
			invalidTarMissing := func() []byte {
				var b bytes.Buffer
				tw := tar.NewWriter(&b)
				_ = tw.WriteHeader(&tar.Header{Name: "README.txt", Mode: 0o644, Size: 2, Typeflag: tar.TypeReg})
				_, _ = tw.Write([]byte("hi"))
				_ = tw.Close()
				return b.Bytes()
			}()
			if _, err := StorePipelineArtifact(context.Background(), f.db, dataDir, f.leaf, StorePipelineArtifactInput{
				RunID: run.ID, JobID: s.ID, Attempt: startRes.Execution.Attempt, Generation: startRes.Execution.Generation,
			}, invalidTarMissing); err == nil {
				t.Fatal("expected missing oci-layout tar to fail")
			}

			symlinkTar := makeOCILayoutTar(t, func(tw *tar.Writer) {
				_ = tw.WriteHeader(&tar.Header{Name: "evil", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"})
			})
			if _, err := StorePipelineArtifact(context.Background(), f.db, dataDir, f.leaf, StorePipelineArtifactInput{
				RunID: run.ID, JobID: s.ID, Attempt: startRes.Execution.Attempt, Generation: startRes.Execution.Generation,
			}, symlinkTar); err == nil {
				t.Fatal("expected symlink tar to fail")
			}

			traversalTar := makeOCILayoutTar(t, func(tw *tar.Writer) {
				_ = tw.WriteHeader(&tar.Header{Name: "../escape.txt", Mode: 0o644, Size: 1, Typeflag: tar.TypeReg})
				_, _ = tw.Write([]byte("x"))
			})
			if _, err := StorePipelineArtifact(context.Background(), f.db, dataDir, f.leaf, StorePipelineArtifactInput{
				RunID: run.ID, JobID: s.ID, Attempt: startRes.Execution.Attempt, Generation: startRes.Execution.Generation,
			}, traversalTar); err == nil {
				t.Fatal("expected path traversal tar to fail")
			}

			// Store valid OCI-layout tar
			validTar := makeOCILayoutTar(t)
			art, err := StorePipelineArtifact(context.Background(), f.db, dataDir, f.leaf, StorePipelineArtifactInput{
				RunID: run.ID, JobID: s.ID, Attempt: startRes.Execution.Attempt, Generation: startRes.Execution.Generation,
			}, validTar)
			if err != nil {
				t.Fatalf("valid artifact store failed: %v", err)
			}
			sum := sha256.Sum256(validTar)
			if art.SHA256 != hex.EncodeToString(sum[:]) || art.SizeBytes != int64(len(validTar)) {
				t.Fatalf("artifact metadata mismatch: %+v", art)
			}
			diskBytes, err := os.ReadFile(filepath.Join(dataDir, art.StorageRelPath))
			if err != nil || !bytes.Equal(diskBytes, validTar) {
				t.Fatalf("artifact disk mismatch: %v", err)
			}

			// Stale generation completion rejected & audited without mutating state
			_, staleCompleteErr := CompleteRunnerExecution(f.db, f.leaf, CompleteRunnerExecutionInput{
				RunID: run.ID, JobID: s.ID, Attempt: startRes.Execution.Attempt, Generation: startRes.Execution.Generation + 99, Status: "succeeded",
			})
			var rErr *RunnerError
			if !errors.As(staleCompleteErr, &rErr) || rErr.Code != "STALE_GENERATION" {
				t.Fatalf("expected STALE_GENERATION, got %v", staleCompleteErr)
			}
			var auditCount int64
			f.db.Model(&domain.AuditEvent{}).Where("action = ? AND target_id = ?", "runner.execution.stale_rejected", s.ID).Count(&auditCount)
			if auditCount == 0 {
				t.Fatal("expected stale_rejected audit event")
			}
			var checkStep domain.PipelineV2Step
			f.db.First(&checkStep, "id = ?", s.ID)
			if checkStep.Status != "running" {
				t.Fatalf("stale completion mutated step status to %s", checkStep.Status)
			}
		}

		var compRes *CompleteRunnerExecutionResult
		if err := f.db.Transaction(func(tx *gorm.DB) error {
			var err error
			compRes, err = CompleteRunnerExecution(tx, f.leaf, CompleteRunnerExecutionInput{
				RunID: run.ID, JobID: s.ID, Attempt: startRes.Execution.Attempt, Generation: startRes.Execution.Generation,
				Status: "succeeded", Outputs: outputs,
			})
			return err
		}); err != nil {
			t.Fatalf("complete %s failed: %v", stepName, err)
		}
		return compRes
	}

	execStep("checkout", map[string]any{"commit": run.CommitSHA})
	execStep("build", map[string]any{"artifact_sha256": strings.Repeat("b", 64)})
	execStep("push", map[string]any{"digest": "sha256:" + strings.Repeat("c", 64)})
	scanRes := execStep("scan", map[string]any{"vulnerabilities": 0, "digest": "sha256:" + strings.Repeat("c", 64)})

	// Approvals are disabled platform-wide: legacy approval step auto-succeeds without waiting_approval.
	if scanRes.Run.Status != domain.RunRunning || len(scanRes.Approvals) != 0 {
		t.Fatalf("expected running without pending approval, got status=%s approvals=%d", scanRes.Run.Status, len(scanRes.Approvals))
	}
	var approveStep domain.PipelineV2Step
	if err := f.db.First(&approveStep, "run_id = ? AND step_id = ?", run.ID, "approve_prod").Error; err != nil {
		t.Fatal(err)
	}
	if approveStep.Status != "succeeded" {
		t.Fatalf("expected approve_prod to auto-succeed, got %s", approveStep.Status)
	}

	execStep("deploy", map[string]any{"release": "v1"})
	finalRes := execStep("verify", map[string]any{"healthy": true})
	if finalRes.Run.Status != domain.RunSucceeded {
		t.Fatalf("expected final run status succeeded, got %s", finalRes.Run.Status)
	}
}

func TestV2ApprovalRejectCancelRetryAndReconcileLostExecutions(t *testing.T) {
	f, _, _, _, run, steps := newV2ExecutionFixture(t)

	// Start checkout and then reconcile as lost execution
	checkout := stepByName(steps, "checkout")
	var startRes *StartRunnerExecutionResult
	if err := f.db.Transaction(func(tx *gorm.DB) error {
		var err error
		startRes, err = StartRunnerExecution(tx, f.key, f.leaf, StartRunnerExecutionInput{
			OperationID: uuid.NewString(), RunID: run.ID, JobID: checkout.ID, TTLSeconds: 60,
		})
		return err
	}); err != nil {
		t.Fatal(err)
	}

	// Cannot cancel while an execution is actively running
	if err := f.db.Transaction(func(tx *gorm.DB) error {
		_, err := CancelPipelineV2Run(tx, CancelPipelineRunInput{
			ProjectID: f.project, RunID: run.ID, ActorID: f.pipeline.actor, RequestID: uuid.NewString(), Revision: startRes.Run.Revision,
		})
		return err
	}); err == nil {
		t.Fatal("expected cancel while execution is running to fail")
	}

	// Reconcile expired execution -> marked unknown (never succeeded!)
	var unknown []domain.RunnerExecution
	if err := f.db.Transaction(func(tx *gorm.DB) error {
		var err error
		unknown, err = ReconcileLostExecutions(tx, startRes.Execution.ExpiresAt.Add(time.Second))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if len(unknown) != 1 || unknown[0].Status != "unknown" {
		t.Fatalf("expected 1 unknown execution, got %+v", unknown)
	}

	// Late completion after unknown is rejected as stale
	if err := f.db.Transaction(func(tx *gorm.DB) error {
		_, err := CompleteRunnerExecution(tx, f.leaf, CompleteRunnerExecutionInput{
			RunID: run.ID, JobID: checkout.ID, Attempt: startRes.Execution.Attempt, Generation: startRes.Execution.Generation, Status: "succeeded",
		})
		return err
	}); err == nil {
		t.Fatal("expected late completion of unknown execution to fail")
	}

	// Now run can be canceled since no execution is running
	var canceled *domain.PipelineV2Run
	if err := f.db.Transaction(func(tx *gorm.DB) error {
		var err error
		canceled, err = CancelPipelineV2Run(tx, CancelPipelineRunInput{
			ProjectID: f.project, RunID: run.ID, ActorID: f.pipeline.actor, RequestID: uuid.NewString(), Revision: startRes.Run.Revision,
		})
		return err
	}); err != nil || canceled.Status != domain.RunCanceled {
		t.Fatalf("cancel after unknown failed: %v %+v", err, canceled)
	}

	// Retry canceled run -> new pending run
	var retried *domain.PipelineV2Run
	var retriedSteps []domain.PipelineV2Step
	if err := f.db.Transaction(func(tx *gorm.DB) error {
		var err error
		retried, retriedSteps, err = RetryPipelineV2Run(tx, RetryPipelineRunInput{
			ProjectID: f.project, RunID: canceled.ID, ActorID: f.pipeline.actor, RequestID: uuid.NewString(),
		})
		return err
	}); err != nil || retried.RetryOf != canceled.ID || retried.Status != domain.RunPending {
		t.Fatalf("retry failed: %v %+v", err, retried)
	}

	// Retried run advances past scan and approval step directly to queued deploy without creating approval gates.
	for _, name := range []string{"checkout", "build", "push", "scan"} {
		s := stepByName(retriedSteps, name)
		var st *StartRunnerExecutionResult
		if err := f.db.Transaction(func(tx *gorm.DB) error {
			var err error
			st, err = StartRunnerExecution(tx, f.key, f.leaf, StartRunnerExecutionInput{OperationID: uuid.NewString(), RunID: retried.ID, JobID: s.ID})
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if err := f.db.Transaction(func(tx *gorm.DB) error {
			_, err := CompleteRunnerExecution(tx, f.leaf, CompleteRunnerExecutionInput{
				RunID: retried.ID, JobID: s.ID, Attempt: st.Execution.Attempt, Generation: st.Execution.Generation,
				Status: "succeeded", Outputs: map[string]any{"artifact_sha256": strings.Repeat("b", 64), "digest": "sha256:" + strings.Repeat("c", 64)},
			})
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	var appCount int64
	if err := f.db.Model(&domain.PipelineApproval{}).Where("run_id = ?", retried.ID).Count(&appCount).Error; err != nil {
		t.Fatal(err)
	}
	if appCount != 0 {
		t.Fatalf("expected no pending approvals, got %d", appCount)
	}
	var approveStep domain.PipelineV2Step
	f.db.First(&approveStep, "run_id = ? AND step_id = ?", retried.ID, "approve_prod")
	if approveStep.Status != "succeeded" {
		t.Fatalf("expected approve_prod to auto-succeed, got %s", approveStep.Status)
	}
	var deployStep domain.PipelineV2Step
	f.db.First(&deployStep, "run_id = ? AND step_id = ?", retried.ID, "deploy")
	if deployStep.Status != "queued" {
		t.Fatalf("expected deploy queued directly without approval, got %s", deployStep.Status)
	}
}
