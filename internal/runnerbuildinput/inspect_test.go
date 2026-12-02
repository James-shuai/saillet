package runnerbuildinput

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"saillet/internal/domain"
	"saillet/internal/sourcesnapshot"
)

type testFile struct {
	name, body string
	mode       int64
	typeflag   byte
	link       string
	pax        map[string]string
}

func archiveFixture(t *testing.T, files []testFile) []byte {
	t.Helper()
	var data bytes.Buffer
	w := tar.NewWriter(&data)
	for _, f := range files {
		mode := f.mode
		if mode == 0 {
			mode = 0644
		}
		kind := f.typeflag
		if kind == 0 {
			kind = tar.TypeReg
		}
		header := &tar.Header{Name: f.name, Mode: mode, Typeflag: kind, ModTime: time.Unix(0, 0).UTC(), Linkname: f.link, PAXRecords: f.pax, Format: tar.FormatPAX}
		if kind == tar.TypeReg {
			header.Size = int64(len(f.body))
		}
		if err := w.WriteHeader(header); err != nil {
			t.Fatalf("write test header: %v", err)
		}
		if kind == tar.TypeReg {
			if _, err := w.Write([]byte(f.body)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return data.Bytes()
}
func sha(raw []byte) string { sum := sha256.Sum256(raw); return hex.EncodeToString(sum[:]) }
func validFixture(t *testing.T, files []testFile) ([]byte, domain.RunnerBuildInput) {
	t.Helper()
	raw := archiveFixture(t, files)
	now := time.Now().UTC().Round(0)
	project, run, repo, version := uuid.NewString(), uuid.NewString(), uuid.NewString(), uuid.NewString()
	producerJob, producerLease, producerRunner := uuid.NewString(), uuid.NewString(), uuid.NewString()
	consumerJob, consumerLease, consumerRunner := uuid.NewString(), uuid.NewString(), uuid.NewString()
	definition := sha([]byte("immutable pipeline definition"))
	commit := strings.Repeat("b", 40)
	runJSON, _ := json.Marshal([]string{"saillet.pipeline.input.v1", repo, commit, definition})
	runHash := sha(runJSON)
	step := domain.PipelineStepSpec{ID: "build", Type: "build", DependsOn: []string{"checkout"}, Context: "service", Dockerfile: "Dockerfile", TimeoutSeconds: 1800}
	stepJSON, _ := json.Marshal(struct {
		RunInputHash string                  `json:"run_input_hash"`
		Step         domain.PipelineStepSpec `json:"step"`
	}{runHash, step})
	producerInput := sha([]byte("checkout immutable input"))
	sourceID, outputID := uuid.NewString(), uuid.NewString()
	snapshot := domain.RunnerSourceSnapshot{ID: sourceID, ProjectID: project, RunID: run, JobID: producerJob, LeaseID: producerLease, RunnerID: producerRunner, RepositoryID: repo, CommitSHA: commit, Attempt: 1, Generation: 2, InputHash: producerInput, RunInputHash: runHash, DefinitionHash: definition, PipelineVersionID: version, Format: sourcesnapshot.Format, SHA256: sha(raw), SizeBytes: int64(len(raw)), FileCount: len(files), Status: "ready", CreatedAt: now}
	output := domain.RunnerCheckoutOutput{ID: outputID, ProjectID: project, RunID: run, JobID: producerJob, LeaseID: producerLease, RunnerID: producerRunner, SourceSnapshotID: sourceID, RepositoryID: repo, CommitSHA: commit, PipelineVersionID: version, DefinitionHash: definition, RunInputHash: runHash, InputHash: producerInput, Attempt: 1, Generation: 2, SourceSHA256: snapshot.SHA256, SourceSizeBytes: snapshot.SizeBytes, CreatedAt: now.Add(time.Second)}
	binding := domain.RunnerBuildInput{LeaseID: consumerLease, ProjectID: project, PoolID: uuid.NewString(), RunnerID: consumerRunner, RunID: run, JobID: consumerJob, StepID: step.ID, Attempt: 2, Generation: 7, InputHash: sha(stepJSON), RunInputHash: runHash, DefinitionHash: definition, PipelineVersionID: version, RepositoryID: repo, CommitSHA: commit, CheckoutOutputID: outputID, SourceSnapshotID: sourceID, SourceSHA256: snapshot.SHA256, SourceSizeBytes: snapshot.SizeBytes, SourceFileCount: len(files), SourceFormat: sourcesnapshot.Format, SourceSnapshot: snapshot, CheckoutOutput: output, Step: step}
	return raw, binding
}
func setStep(b *domain.RunnerBuildInput, contextDir, dockerfile string) {
	b.Step.Context = contextDir
	b.Step.Dockerfile = dockerfile
	raw, _ := json.Marshal(struct {
		RunInputHash string                  `json:"run_input_hash"`
		Step         domain.PipelineStepSpec `json:"step"`
	}{b.RunInputHash, b.Step})
	b.InputHash = sha(raw)
}
func code(err error) string {
	if v, ok := err.(*Error); ok {
		return v.Code
	}
	return ""
}

func TestInspectFixedContextAndDockerfileWithoutApplyingIgnore(t *testing.T) {
	files := []testFile{{name: "outside.txt", body: "outside"}, {name: "service/.dockerignore", body: "*.go\n"}, {name: "service/Dockerfile", body: "FROM scratch\n"}, {name: "service/Dockerfile.dockerignore", body: "node_modules\n"}, {name: "service/代码.go", body: "package main\n", mode: 0755}}
	raw, b := validFixture(t, files)
	plan, err := Inspect(context.Background(), bytes.NewReader(raw), b)
	if err != nil {
		t.Fatal(err)
	}
	if plan.ExecutionPermitted || plan.IgnoreRulesApplied || plan.Context != "service" || plan.Dockerfile != "Dockerfile" || plan.DockerfilePath != "service/Dockerfile" {
		t.Fatalf("scope or permissions incorrect: %+v", plan)
	}
	if plan.DockerfileSHA256 != sha([]byte("FROM scratch\n")) || plan.DockerfileSizeBytes != int64(len("FROM scratch\n")) {
		t.Fatal("wrong Dockerfile digest")
	}
	if plan.ContextFileCount != 4 || plan.ContextSizeBytes != int64(len("*.go\n")+len("FROM scratch\n")+len("node_modules\n")+len("package main\n")) {
		t.Fatalf("raw context count/size incorrect: %+v", plan)
	}
	if !plan.DockerignorePresent || plan.DockerignoreSHA256 != sha([]byte("*.go\n")) || !plan.DockerfileIgnorePresent || plan.DockerfileIgnoreSHA256 != sha([]byte("node_modules\n")) {
		t.Fatal("ignore file summaries missing")
	}
	if plan.SourceSnapshotID != b.SourceSnapshot.ID || plan.CheckoutOutputID != b.CheckoutOutput.ID || plan.LeaseID != b.LeaseID || plan.RunnerID != b.RunnerID {
		t.Fatal("producer and consumer identities mixed")
	}
}

func TestInspectRootAndNestedDockerfilePaths(t *testing.T) {
	files := []testFile{{name: "Dockerfile", body: "root"}, {name: "service/sub/Containerfile", body: "nested"}}
	raw, b := validFixture(t, files)
	setStep(&b, ".", "Dockerfile")
	plan, err := Inspect(context.Background(), bytes.NewReader(raw), b)
	if err != nil || plan.DockerfilePath != "Dockerfile" || plan.ContextFileCount != 2 {
		t.Fatalf("root context: %+v %v", plan, err)
	}
	setStep(&b, "service", "sub/Containerfile")
	plan, err = Inspect(context.Background(), bytes.NewReader(raw), b)
	if err != nil || plan.DockerfilePath != "service/sub/Containerfile" || plan.ContextFileCount != 1 || plan.DockerfileSHA256 != sha([]byte("nested")) {
		t.Fatalf("nested Dockerfile: %+v %v", plan, err)
	}
}

func TestInspectRefusesMissingOrUnsafeInput(t *testing.T) {
	files := []testFile{{name: "service/Dockerfile", body: "FROM scratch\n"}, {name: "service/code", body: "data"}}
	raw, base := validFixture(t, files)
	cases := []struct{ name, contextDir, dockerfile, want string }{
		{"missing context", "missing", "Dockerfile", "CONTEXT_MISSING"},
		{"missing Dockerfile", "service", "missing", "DOCKERFILE_MISSING"},
		{"context escape", "../service", "Dockerfile", "INVALID_BINDING"},
		{"Dockerfile escape", "service", "../outside", "INVALID_BINDING"},
		{"absolute Dockerfile", "service", "/etc/passwd", "INVALID_BINDING"},
		{"git metadata path", "service", ".git/config", "INVALID_BINDING"},
		{"backslash", "service", "x\\Dockerfile", "INVALID_BINDING"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := base
			setStep(&b, tc.contextDir, tc.dockerfile)
			if _, err := Inspect(context.Background(), bytes.NewReader(raw), b); code(err) != tc.want {
				t.Fatalf("wanted %s, got %v", tc.want, err)
			}
		})
	}
}

func TestInspectRejectsChangedSourceAndCrossRunnerScope(t *testing.T) {
	raw, base := validFixture(t, []testFile{{name: "service/Dockerfile", body: "FROM scratch\n"}})
	t.Run("archive modified", func(t *testing.T) {
		bad := bytes.Clone(raw)
		bad[512] ^= 1
		if _, err := Inspect(context.Background(), bytes.NewReader(bad), base); code(err) != "SOURCE_INVALID" {
			t.Fatal(err)
		}
	})
	cases := []struct {
		name   string
		mutate func(*domain.RunnerBuildInput)
	}{
		{"consumer project", func(b *domain.RunnerBuildInput) { b.ProjectID = uuid.NewString() }},
		{"consumer input", func(b *domain.RunnerBuildInput) { b.InputHash = strings.Repeat("0", 64) }},
		{"snapshot run", func(b *domain.RunnerBuildInput) { b.SourceSnapshot.RunID = uuid.NewString() }},
		{"producer runner", func(b *domain.RunnerBuildInput) { b.CheckoutOutput.RunnerID = uuid.NewString() }},
		{"producer generation", func(b *domain.RunnerBuildInput) { b.CheckoutOutput.Generation++ }},
		{"producer input", func(b *domain.RunnerBuildInput) { b.CheckoutOutput.InputHash = strings.Repeat("a", 64) }},
		{"output snapshot", func(b *domain.RunnerBuildInput) { b.CheckoutOutput.SourceSnapshotID = uuid.NewString() }},
		{"digest", func(b *domain.RunnerBuildInput) { b.SourceSHA256 = strings.Repeat("0", 64) }},
		{"execution permitted", func(b *domain.RunnerBuildInput) { b.ExecutionPermitted = true }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := base
			tc.mutate(&b)
			if _, err := Inspect(context.Background(), bytes.NewReader(raw), b); code(err) != "INVALID_BINDING" {
				t.Fatal(err)
			}
		})
	}
}

func TestInspectRejectsUnsafeArchiveEntries(t *testing.T) {
	cases := []struct {
		name  string
		files []testFile
	}{
		{"traversal", []testFile{{name: "../escape", body: "bad"}, {name: "service/Dockerfile", body: "ok"}}},
		{"symlink", []testFile{{name: "service/Dockerfile", typeflag: tar.TypeSymlink, link: "/outside"}}},
		{"hardlink", []testFile{{name: "service/Dockerfile", typeflag: tar.TypeLink, link: "outside"}}},
		{"duplicate", []testFile{{name: "service/Dockerfile", body: "first"}, {name: "service/Dockerfile", body: "second"}}},
		{"file parent", []testFile{{name: "service", body: "file"}, {name: "service/Dockerfile", body: "bad"}}},
		{"out of order", []testFile{{name: "service/z", body: "z"}, {name: "service/Dockerfile", body: "ok"}}},
		{"git component", []testFile{{name: ".git/config", body: "secret"}, {name: "service/Dockerfile", body: "ok"}}},
		{"unexpected metadata", []testFile{{name: "service/Dockerfile", body: "ok", pax: map[string]string{"comment": "not permitted"}}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, b := validFixture(t, tc.files)
			if _, err := Inspect(context.Background(), bytes.NewReader(raw), b); code(err) != "SOURCE_INVALID" {
				t.Fatalf("unsafe archive accepted: %v", err)
			}
		})
	}
}

func TestInspectRejectsTruncationTrailingBytesAndCount(t *testing.T) {
	raw, base := validFixture(t, []testFile{{name: "service/Dockerfile", body: "FROM scratch\n"}})
	variants := []struct {
		name string
		raw  []byte
	}{
		{"truncated terminating block", raw[:len(raw)-512]},
		{"trailing block", append(bytes.Clone(raw), make([]byte, 512)...)},
	}
	for _, tc := range variants {
		t.Run(tc.name, func(t *testing.T) {
			// Keep all trusted metadata consistent with these bytes. This checks
			// archive framing itself rather than merely triggering a digest mismatch.
			binding := base
			binding.SourceSHA256 = sha(tc.raw)
			binding.SourceSizeBytes = int64(len(tc.raw))
			binding.SourceSnapshot.SHA256 = binding.SourceSHA256
			binding.SourceSnapshot.SizeBytes = binding.SourceSizeBytes
			binding.CheckoutOutput.SourceSHA256 = binding.SourceSHA256
			binding.CheckoutOutput.SourceSizeBytes = binding.SourceSizeBytes
			if _, err := Inspect(context.Background(), bytes.NewReader(tc.raw), binding); code(err) != "SOURCE_INVALID" {
				t.Fatalf("invalid archive framing accepted: %v", err)
			}
		})
	}
	wrong := base
	wrong.SourceFileCount++
	wrong.SourceSnapshot.FileCount++
	if _, err := Inspect(context.Background(), bytes.NewReader(raw), wrong); code(err) != "SOURCE_INVALID" {
		t.Fatalf("file count: %v", err)
	}
}

func TestInspectCanceledAndFileSizeLimit(t *testing.T) {
	raw, b := validFixture(t, []testFile{{name: "service/Dockerfile", body: "FROM scratch\n"}})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Inspect(ctx, bytes.NewReader(raw), b); code(err) != "INSPECTION_CANCELED" {
		t.Fatal(err)
	}
	large := strings.Repeat("x", int(sourcesnapshot.MaxFileBytes)+1)
	raw, b = validFixture(t, []testFile{{name: "service/Dockerfile", body: large}})
	if _, err := Inspect(context.Background(), bytes.NewReader(raw), b); code(err) != "SOURCE_INVALID" {
		t.Fatalf("oversized file accepted: %v", err)
	}
}

func TestInspectAllowsMaximumPathDepth(t *testing.T) {
	dockerfile := strings.Repeat("d/", maxPathDepth-2) + "Dockerfile"
	raw, binding := validFixture(t, []testFile{{name: "service/" + dockerfile, body: "FROM scratch\n"}})
	setStep(&binding, "service", dockerfile)
	plan, err := Inspect(context.Background(), bytes.NewReader(raw), binding)
	if err != nil || plan.DockerfileSHA256 != sha([]byte("FROM scratch\n")) {
		t.Fatalf("maximum supported path depth rejected: %+v %v", plan, err)
	}
}

func TestInspectBoundsDirectoryMetadataAndPathDepth(t *testing.T) {
	deep := "service/" + strings.Repeat("d/", maxPathDepth) + "Dockerfile"
	raw, binding := validFixture(t, []testFile{{name: deep, body: "data"}})
	if _, err := Inspect(context.Background(), bytes.NewReader(raw), binding); code(err) != "SOURCE_INVALID" {
		t.Fatalf("excessive path depth accepted: %v", err)
	}
	// Each path is well within the individual path/depth limit; their distinct
	// ancestors collectively exceed the directory-index budget.
	files := make([]testFile, 0, 200)
	for i := 0; i < 200; i++ {
		name := fmt.Sprintf("service/p%04d/", i) + strings.Repeat("component/", 120) + "Dockerfile"
		files = append(files, testFile{name: name, body: "x"})
	}
	raw, binding = validFixture(t, files)
	if _, err := Inspect(context.Background(), bytes.NewReader(raw), binding); code(err) != "SOURCE_INVALID" {
		t.Fatalf("unbounded directory metadata accepted: %v", err)
	}
}
