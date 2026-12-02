package application

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
	"gorm.io/gorm"
	"saillet/internal/domain"
	"saillet/internal/infrastructure"
	"saillet/migrations"
)

var pipelineFixtureSpec = json.RawMessage(`{"schema_version":1,"steps":[{"id":"checkout","type":"checkout","depends_on":[]},{"id":"build","type":"build","depends_on":["checkout"],"context":".","dockerfile":"Dockerfile","timeout_seconds":1800}]}`)

func TestPipelineSpecStrictDAGAndPaths(t *testing.T) {
	valid, err := ValidatePipelineSpec(pipelineFixtureSpec)
	if err != nil || valid.Steps[0].TimeoutSeconds != 1800 {
		t.Fatalf("valid default: %v %+v", err, valid)
	}
	parallel := `{"schema_version":1,"steps":[{"id":"source","type":"checkout"},{"id":"one","type":"build","depends_on":["source"]},{"id":"two","type":"build","depends_on":["source"]},{"id":"final","type":"build","depends_on":["one","two"]}]}`
	if _, err := ValidatePipelineSpec(json.RawMessage(parallel)); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{
		`null`, `[]`, `{} `, string(pipelineFixtureSpec) + ` {}`,
		strings.Replace(string(pipelineFixtureSpec), `"schema_version":1`, `"schema_version":2`, 1),
		strings.Replace(string(pipelineFixtureSpec), `"schema_version":1`, `"schema_version":1,"schema_version":1`, 1),
		strings.Replace(string(pipelineFixtureSpec), `"type":"build"`, `"type":"build","command":"rm -rf /"`, 1),
		strings.Replace(string(pipelineFixtureSpec), `"type":"build"`, `"type":"deploy"`, 1),
		strings.Replace(string(pipelineFixtureSpec), `"id":"build"`, `"id":"checkout"`, 1),
		strings.Replace(string(pipelineFixtureSpec), `"depends_on":["checkout"]`, `"depends_on":["missing"]`, 1),
		strings.Replace(string(pipelineFixtureSpec), `"depends_on":["checkout"]`, `"depends_on":["build"]`, 1),
		strings.Replace(string(pipelineFixtureSpec), `"depends_on":["checkout"]`, `"depends_on":["checkout","checkout"]`, 1),
		strings.Replace(string(pipelineFixtureSpec), `"depends_on":["checkout"]`, `"depends_on":[]`, 1),
		strings.Replace(string(pipelineFixtureSpec), `"context":"."`, `"context":"../secret"`, 1),
		strings.Replace(string(pipelineFixtureSpec), `"context":"."`, `"context":"/tmp/source"`, 1),
		strings.Replace(string(pipelineFixtureSpec), `"context":"."`, `"context":"https://source.invalid"`, 1),
		strings.Replace(string(pipelineFixtureSpec), `"context":"."`, `"context":"app/.GiT"`, 1),
		strings.Replace(string(pipelineFixtureSpec), `"dockerfile":"Dockerfile"`, `"dockerfile":".git/config"`, 1),
		strings.Replace(string(pipelineFixtureSpec), `"context":"."`, `"context":"`+strings.Repeat("a/", 127)+`a"`, 1),
		strings.Replace(string(pipelineFixtureSpec), `"dockerfile":"Dockerfile"`, `"dockerfile":"src/../Dockerfile"`, 1),
		strings.Replace(string(pipelineFixtureSpec), `"dockerfile":"Dockerfile"`, `"dockerfile":"C:\\test"`, 1),
		strings.Replace(string(pipelineFixtureSpec), `"timeout_seconds":1800`, `"timeout_seconds":1801`, 1),
		strings.Replace(string(pipelineFixtureSpec), `"timeout_seconds":1800`, `"timeout_seconds":1`, 1),
		strings.Replace(parallel, `"depends_on":["source"]`, `"depends_on":["final"]`, 1),
	} {
		if _, err := ValidatePipelineSpec(json.RawMessage(raw)); err == nil {
			t.Errorf("accepted invalid spec: %s", raw)
		}
	}
	steps := []domain.PipelineStepSpec{{ID: "checkout", Type: "checkout"}}
	for i := 0; i < 32; i++ {
		steps = append(steps, domain.PipelineStepSpec{ID: "build" + strings.Repeat("a", i), Type: "build", DependsOn: []string{"checkout"}})
	}
	raw, _ := json.Marshal(domain.PipelineSpec{SchemaVersion: 1, Steps: steps})
	if _, err := ValidatePipelineSpec(raw); err == nil {
		t.Fatal("accepted more than32 nodes")
	}
}

type pipelineFixture struct {
	db                         *gorm.DB
	actor, project, repository string
}

func newPipelineFixture(t *testing.T) pipelineFixture {
	t.Helper()
	db, err := infrastructure.Open("sqlite", filepath.Join(t.TempDir(), "pipeline.db"))
	if err != nil {
		t.Fatal(err)
	}
	conn, _ := db.DB()
	t.Cleanup(func() { conn.Close() })
	if err := migrations.Apply(db, "sqlite"); err != nil {
		t.Fatal(err)
	}
	f := pipelineFixture{db: db, actor: uuid.NewString(), project: uuid.NewString(), repository: uuid.NewString()}
	for _, row := range []any{&domain.User{ID: f.actor, Username: "pipeline-owner", DisplayName: "Pipeline Owner", PasswordHash: "unused", Role: "system_admin", Status: "active"}, &domain.Project{ID: f.project, Name: "Project", Slug: "pipeline-test", Revision: 1}, &domain.GitRepository{ID: f.repository, ProjectID: f.project, Name: "source", Provider: "internal", Status: "ready", DefaultBranch: "main", Visibility: "private"}} {
		if err := db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	return f
}
func (f pipelineFixture) create(t *testing.T) (*domain.PipelineDefinition, *domain.PipelineVersion) {
	t.Helper()
	var p *domain.PipelineDefinition
	var v *domain.PipelineVersion
	err := f.db.Transaction(func(tx *gorm.DB) error {
		var err error
		p, v, err = CreatePipeline(tx, CreatePipelineInput{ProjectID: f.project, Name: "Build source", RepositoryID: f.repository, ActorID: f.actor, Definition: pipelineFixtureSpec})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return p, v
}
func (f pipelineFixture) queue(t *testing.T, p *domain.PipelineDefinition, v *domain.PipelineVersion) (*domain.PipelineRun, []domain.PipelineJob) {
	t.Helper()
	var r *domain.PipelineRun
	var steps []domain.PipelineJob
	err := f.db.Transaction(func(tx *gorm.DB) error {
		var err error
		r, steps, err = QueuePipelineRun(tx, QueuePipelineRunInput{ProjectID: f.project, PipelineID: p.ID, PipelineVersionID: v.ID, RepositoryID: f.repository, SourceRef: "main", CommitSHA: strings.Repeat("a", 40), ActorID: f.actor, RequestID: uuid.NewString()})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return r, steps
}
func TestPipelineVersionsImmutableRunSnapshotsAndRetry(t *testing.T) {
	f := newPipelineFixture(t)
	p, v := f.create(t)
	run, steps := f.queue(t, p, v)
	if run.Status != domain.RunPending || run.QueueReason != "runner_not_configured" || run.Version != 1 || len(steps) != 2 || steps[0].Status != "queued" || steps[0].Attempt != 1 || steps[0].Generation != 0 {
		t.Fatalf("false execution state: %+v %+v", run, steps)
	}
	originalInput := run.InputHash
	var second *domain.PipelineVersion
	err := f.db.Transaction(func(tx *gorm.DB) error {
		var err error
		_, second, err = PublishPipelineVersion(tx, PublishPipelineVersionInput{ProjectID: f.project, PipelineID: p.ID, ActorID: f.actor, Revision: 1, Definition: json.RawMessage(strings.Replace(string(pipelineFixtureSpec), `"context":"."`, `"context":"app"`, 1))})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if second.Version != 2 || second.InputHash == v.InputHash {
		t.Fatal("new definition not versioned")
	}
	var old domain.PipelineVersion
	if err := f.db.First(&old, "id = ?", v.ID).Error; err != nil || old.Definition.Steps[1].Context != "." || old.InputHash != v.InputHash {
		t.Fatal("old snapshot changed", err)
	}
	stale := f.db.Transaction(func(tx *gorm.DB) error {
		_, _, err := PublishPipelineVersion(tx, PublishPipelineVersionInput{ProjectID: f.project, PipelineID: p.ID, ActorID: f.actor, Revision: 1, Definition: pipelineFixtureSpec})
		return err
	})
	var pe *PipelineError
	if !errors.As(stale, &pe) || pe.Code != "REVISION_CONFLICT" {
		t.Fatalf("stale version accepted: %v", stale)
	}
	err = f.db.Transaction(func(tx *gorm.DB) error {
		_, err := CancelPipelineRun(tx, CancelPipelineRunInput{ProjectID: f.project, RunID: run.ID, ActorID: f.actor, RequestID: uuid.NewString(), Revision: 1})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	var canceled domain.PipelineRun
	f.db.First(&canceled, "id = ?", run.ID)
	if canceled.Status != domain.RunCanceled || canceled.CanceledAt == nil || canceled.Revision != 2 || canceled.QueueReason != "" {
		t.Fatal("cancel not persisted")
	}
	var jobStates []domain.PipelineJob
	f.db.Where("run_id = ?", run.ID).Find(&jobStates)
	for _, step := range jobStates {
		if step.Status != "canceled" {
			t.Fatal("queued step not canceled")
		}
	}
	var retried *domain.PipelineRun
	err = f.db.Transaction(func(tx *gorm.DB) error {
		var err error
		retried, _, err = RetryPipelineRun(tx, RetryPipelineRunInput{ProjectID: f.project, RunID: run.ID, ActorID: f.actor, RequestID: uuid.NewString()})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if retried.ID == run.ID || retried.RetryOf != run.ID || retried.CommitSHA != run.CommitSHA || retried.InputHash != originalInput || retried.PipelineVersionID != v.ID || retried.Version != 1 || retried.Status != domain.RunPending || retried.CanceledAt != nil {
		t.Fatalf("retry changed snapshot: %+v", retried)
	}
	f.db.First(&canceled, "id = ?", run.ID)
	if canceled.Status != domain.RunCanceled || canceled.Revision != 2 {
		t.Fatal("retry resurrected terminal run")
	}
	var inboxes []domain.PipelineInbox
	var outboxes []domain.PipelineOutbox
	f.db.Find(&inboxes)
	f.db.Find(&outboxes)
	if len(inboxes) != 3 || len(outboxes) != 3 {
		t.Fatalf("intent transaction lost: %d %d", len(inboxes), len(outboxes))
	}
	for _, event := range outboxes {
		if event.Status != "pending" || event.ProcessedAt != nil {
			t.Fatal("outbox pretended delivery")
		}
	}
}
func TestPipelineCrossProjectInvalidStateAndAtomicIntent(t *testing.T) {
	f := newPipelineFixture(t)
	p, v := f.create(t)
	for _, change := range []func(*QueuePipelineRunInput){func(in *QueuePipelineRunInput) { in.ProjectID = uuid.NewString() }, func(in *QueuePipelineRunInput) { in.RepositoryID = uuid.NewString() }, func(in *QueuePipelineRunInput) { in.PipelineVersionID = uuid.NewString() }, func(in *QueuePipelineRunInput) { in.CommitSHA = "main" }, func(in *QueuePipelineRunInput) { in.SourceRef = "--help" }} {
		input := QueuePipelineRunInput{ProjectID: f.project, PipelineID: p.ID, PipelineVersionID: v.ID, RepositoryID: f.repository, SourceRef: "main", CommitSHA: strings.Repeat("a", 40), ActorID: f.actor, RequestID: uuid.NewString()}
		change(&input)
		if err := f.db.Transaction(func(tx *gorm.DB) error { _, _, err := QueuePipelineRun(tx, input); return err }); err == nil {
			t.Fatal("invalid source accepted")
		}
	}
	var count int64
	f.db.Model(&domain.PipelineRun{}).Count(&count)
	if count != 0 {
		t.Fatal("invalid queue left run")
	}
	run, _ := f.queue(t, p, v)
	if err := f.db.Transaction(func(tx *gorm.DB) error {
		_, _, err := RetryPipelineRun(tx, RetryPipelineRunInput{ProjectID: f.project, RunID: run.ID, ActorID: f.actor, RequestID: uuid.NewString()})
		return err
	}); err == nil {
		t.Fatal("pending retry accepted")
	}
	// Reusing an accepted inbox request must fail atomically, including all newly
	// created run and step records, even without the HTTP idempotency layer.
	var inbox domain.PipelineInbox
	f.db.First(&inbox, "run_id = ?", run.ID)
	if err := f.db.Transaction(func(tx *gorm.DB) error {
		_, _, err := QueuePipelineRun(tx, QueuePipelineRunInput{ProjectID: f.project, PipelineID: p.ID, PipelineVersionID: v.ID, RepositoryID: f.repository, SourceRef: "main", CommitSHA: strings.Repeat("b", 40), ActorID: f.actor, RequestID: inbox.RequestID})
		return err
	}); err == nil {
		t.Fatal("duplicate inbox accepted")
	}
	f.db.Model(&domain.PipelineRun{}).Count(&count)
	if count != 1 {
		t.Fatal("inbox failure left partial run")
	}
	f.db.Model(&domain.PipelineJob{}).Count(&count)
	if count != 2 {
		t.Fatal("inbox failure left partial steps")
	}
	if err := f.db.Model(&domain.PipelineJob{}).Where("run_id = ? AND type = ?", run.ID, "build").Update("status", "running").Error; err != nil {
		t.Fatal(err)
	}
	if err := f.db.Transaction(func(tx *gorm.DB) error {
		_, err := CancelPipelineRun(tx, CancelPipelineRunInput{ProjectID: f.project, RunID: run.ID, ActorID: f.actor, RequestID: uuid.NewString(), Revision: 1})
		return err
	}); err == nil {
		t.Fatal("active job falsely canceled")
	}
	var current domain.PipelineRun
	f.db.First(&current, "id = ?", run.ID)
	if current.Status != domain.RunPending || current.Revision != 1 {
		t.Fatal("refused cancellation mutated run")
	}
}
func TestPipelineVersionCASAndRestartPersistence(t *testing.T) {
	f := newPipelineFixture(t)
	p, v := f.create(t)
	run, _ := f.queue(t, p, v)
	var wg sync.WaitGroup
	results := make(chan error, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results <- f.db.Transaction(func(tx *gorm.DB) error {
				_, _, err := PublishPipelineVersion(tx, PublishPipelineVersionInput{ProjectID: f.project, PipelineID: p.ID, ActorID: f.actor, Revision: 1, Definition: pipelineFixtureSpec})
				return err
			})
		}()
	}
	wg.Wait()
	close(results)
	success := 0
	for err := range results {
		if err == nil {
			success++
		} else {
			var pe *PipelineError
			if !errors.As(err, &pe) || pe.Code != "REVISION_CONFLICT" {
				t.Fatal(err)
			}
		}
	}
	if success != 1 {
		t.Fatalf("CAS writers=%d", success)
	}
	// A second handle observes persisted snapshots and queue intent, with no
	// coordinator inventing progress after a process restart.
	conn, _ := f.db.DB()
	var filename string
	rows, err := conn.Query("PRAGMA database_list")
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var seq int
		var name string
		if err := rows.Scan(&seq, &name, &filename); err != nil {
			t.Fatal(err)
		}
		if name == "main" {
			break
		}
	}
	rows.Close()
	second, err := infrastructure.Open("sqlite", filename)
	if err != nil {
		t.Fatal(err)
	}
	secondary, _ := second.DB()
	defer secondary.Close()
	var persisted domain.PipelineRun
	if err := second.First(&persisted, "id = ?", run.ID).Error; err != nil || persisted.Status != domain.RunPending || persisted.CommitSHA != run.CommitSHA {
		t.Fatal("queue not durable", err)
	}
	var count int64
	second.Model(&domain.PipelineOutbox{}).Where("run_id = ? AND status = ?", run.ID, "pending").Count(&count)
	if count != 1 {
		t.Fatal("outbox not durable")
	}
}

func TestPipelineResolveCommitDoesNotReadTree(t *testing.T) {
	f := newBrowseFixture(t)
	_, err := ResolvePipelineCommit(context.Background(), f.data, f.id, "main")
	var pe *PipelineError
	if !errors.As(err, &pe) || pe.Code != "EMPTY_REPOSITORY" {
		t.Fatalf("empty source: %v", err)
	}
	for i := 0; i < 2001; i++ {
		if err := os.WriteFile(filepath.Join(f.work, fmt.Sprintf("file-%04d", i)), []byte("content\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	expected := f.commit(t, "A large root directory")
	if _, err := BrowseGitTree(context.Background(), f.data, f.id, "main", ""); err == nil {
		t.Fatal("fixture did not exceed preview limit")
	}
	resolved, err := ResolvePipelineCommit(context.Background(), f.data, f.id, "main")
	if err != nil || resolved != expected {
		t.Fatalf("commit resolution inherited preview limit: %q %v", resolved, err)
	}
	_, err = ResolvePipelineCommit(context.Background(), f.data, f.id, "main~1")
	var be *GitBrowseError
	if !errors.As(err, &be) || be.Code != "INVALID_REF" {
		t.Fatalf("invalid ref accepted: %v", err)
	}
}
