// Package runnerbuildinput examines an authenticated, immutable source archive
// as build input. It never executes Dockerfiles, starts processes, or grants an
// execution capability. The caller must separately authenticate the binding.
package runnerbuildinput

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"path"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
	"saillet/internal/domain"
	"saillet/internal/sourcesnapshot"
)

type Error struct{ Code string }

func (e *Error) Error() string  { return "build input inspection: " + e.Code }
func failure(code string) error { return &Error{Code: code} }

// Bound indexing work independently of the raw archive byte limit. Without
// these limits, a small archive with many deeply nested paths can create an
// enormous number of directory-prefix strings before any build is attempted.
const maxPathDepth = sourcesnapshot.MaxPathDepth

var hash64 = regexp.MustCompile(`^[a-f0-9]{64}$`)
var hash40 = regexp.MustCompile(`^[a-f0-9]{40}$`)
var stepID = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,47}$`)

// Plan is descriptive evidence of archive contents, never an execution grant.
// Context counts include all raw files: .dockerignore rules are not applied.
type Plan struct {
	ProjectID                 string `json:"project_id"`
	PoolID                    string `json:"pool_id"`
	RunnerID                  string `json:"runner_id"`
	RunID                     string `json:"run_id"`
	JobID                     string `json:"job_id"`
	LeaseID                   string `json:"lease_id"`
	Attempt                   int    `json:"attempt"`
	Generation                int64  `json:"generation"`
	InputHash                 string `json:"input_hash"`
	RunInputHash              string `json:"run_input_hash"`
	DefinitionHash            string `json:"definition_hash"`
	PipelineVersionID         string `json:"pipeline_version_id"`
	RepositoryID              string `json:"repository_id"`
	CommitSHA                 string `json:"commit_sha"`
	SourceSnapshotID          string `json:"source_snapshot_id"`
	CheckoutOutputID          string `json:"checkout_output_id"`
	SourceSHA256              string `json:"source_sha256"`
	SourceSizeBytes           int64  `json:"source_size_bytes"`
	Context                   string `json:"context"`
	ContextFileCount          int    `json:"context_file_count"`
	ContextSizeBytes          int64  `json:"context_size_bytes"`
	Dockerfile                string `json:"dockerfile"`
	DockerfilePath            string `json:"dockerfile_path"`
	DockerfileSHA256          string `json:"dockerfile_sha256"`
	DockerfileSizeBytes       int64  `json:"dockerfile_size_bytes"`
	DockerignorePresent       bool   `json:"dockerignore_present"`
	DockerignoreSHA256        string `json:"dockerignore_sha256,omitempty"`
	DockerignoreSizeBytes     int64  `json:"dockerignore_size_bytes,omitempty"`
	DockerfileIgnorePresent   bool   `json:"dockerfile_ignore_present"`
	DockerfileIgnoreSHA256    string `json:"dockerfile_ignore_sha256,omitempty"`
	DockerfileIgnoreSizeBytes int64  `json:"dockerfile_ignore_size_bytes,omitempty"`
	IgnoreRulesApplied        bool   `json:"ignore_rules_applied"`
	ExecutionPermitted        bool   `json:"execution_permitted"`
}

func canonicalID(value string) bool {
	id, e := uuid.Parse(value)
	return e == nil && id.String() == value
}
func safePath(value string, rootAllowed bool) bool {
	if rootAllowed && value == "." {
		return true
	}
	if value == "" || len(value) > 4096 || !utf8.ValidString(value) || strings.HasPrefix(value, "/") || strings.ContainsAny(value, "\\:") || path.Clean(value) != value {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return false
		}
	}
	parts := strings.Split(value, "/")
	if len(parts) > maxPathDepth {
		return false
	}
	for _, part := range parts {
		if part == "" || part == "." || part == ".." || strings.EqualFold(part, ".git") {
			return false
		}
	}
	return true
}
func digest(raw []byte) string { sum := sha256.Sum256(raw); return hex.EncodeToString(sum[:]) }

// ValidateBinding checks internal metadata consistency only; callers must authenticate
// the current Runner, lease and ticket through the server protocol separately.
func ValidateBinding(b domain.RunnerBuildInput) error {
	for _, id := range []string{b.LeaseID, b.ProjectID, b.PoolID, b.RunnerID, b.RunID, b.JobID, b.PipelineVersionID, b.RepositoryID, b.CheckoutOutputID, b.SourceSnapshotID} {
		if !canonicalID(id) {
			return failure("INVALID_BINDING")
		}
	}
	if b.ExecutionPermitted || b.Attempt < 1 || b.Generation < 1 || !stepID.MatchString(b.StepID) || b.Step.ID != b.StepID || b.Step.Type != "build" || !hash64.MatchString(b.InputHash) || !hash64.MatchString(b.RunInputHash) || !hash64.MatchString(b.DefinitionHash) || !hash40.MatchString(b.CommitSHA) || !hash64.MatchString(b.SourceSHA256) || b.SourceFormat != sourcesnapshot.Format || b.SourceSizeBytes < 1024 || b.SourceSizeBytes > sourcesnapshot.MaxArchiveBytes || b.SourceSizeBytes%512 != 0 || b.SourceFileCount < 0 || b.SourceFileCount > sourcesnapshot.MaxFiles {
		return failure("INVALID_BINDING")
	}
	snap, output := b.SourceSnapshot, b.CheckoutOutput
	for _, id := range []string{snap.ID, snap.ProjectID, snap.RunID, snap.JobID, snap.LeaseID, snap.RunnerID, snap.RepositoryID, snap.PipelineVersionID, output.ID, output.ProjectID, output.RunID, output.JobID, output.LeaseID, output.RunnerID, output.SourceSnapshotID, output.RepositoryID, output.PipelineVersionID} {
		if !canonicalID(id) {
			return failure("INVALID_BINDING")
		}
	}
	if snap.ID != b.SourceSnapshotID || snap.Status != "ready" || snap.ProjectID != b.ProjectID || snap.RunID != b.RunID || snap.RepositoryID != b.RepositoryID || snap.CommitSHA != b.CommitSHA || snap.PipelineVersionID != b.PipelineVersionID || snap.DefinitionHash != b.DefinitionHash || snap.RunInputHash != b.RunInputHash || snap.Format != b.SourceFormat || snap.SHA256 != b.SourceSHA256 || snap.SizeBytes != b.SourceSizeBytes || snap.FileCount != b.SourceFileCount || snap.Attempt < 1 || snap.Generation < 1 || !hash64.MatchString(snap.InputHash) || snap.JobID == b.JobID || snap.LeaseID == b.LeaseID || snap.CreatedAt.IsZero() {
		return failure("INVALID_BINDING")
	}
	if output.ID != b.CheckoutOutputID || output.SourceSnapshotID != snap.ID || output.ProjectID != snap.ProjectID || output.RunID != snap.RunID || output.JobID != snap.JobID || output.LeaseID != snap.LeaseID || output.RunnerID != snap.RunnerID || output.RepositoryID != snap.RepositoryID || output.CommitSHA != snap.CommitSHA || output.PipelineVersionID != snap.PipelineVersionID || output.DefinitionHash != snap.DefinitionHash || output.RunInputHash != snap.RunInputHash || output.InputHash != snap.InputHash || output.Attempt != snap.Attempt || output.Generation != snap.Generation || output.SourceSHA256 != snap.SHA256 || output.SourceSizeBytes != snap.SizeBytes || output.CreatedAt.IsZero() || output.CreatedAt.Before(snap.CreatedAt) {
		return failure("INVALID_BINDING")
	}
	if len(b.Step.Context) > 512 || len(b.Step.Dockerfile) > 512 || !safePath(b.Step.Context, true) || !safePath(b.Step.Dockerfile, false) || !safePath(path.Join(b.Step.Context, b.Step.Dockerfile), false) || b.Step.TimeoutSeconds < 60 || b.Step.TimeoutSeconds > 1800 || len(b.Step.DependsOn) < 1 || len(b.Step.DependsOn) > 31 {
		return failure("INVALID_BINDING")
	}
	dependencies := map[string]bool{}
	for _, d := range b.Step.DependsOn {
		if !stepID.MatchString(d) || d == b.StepID || dependencies[d] {
			return failure("INVALID_BINDING")
		}
		dependencies[d] = true
	}
	raw, e := json.Marshal([]string{"saillet.pipeline.input.v1", b.RepositoryID, b.CommitSHA, b.DefinitionHash})
	if e != nil || digest(raw) != b.RunInputHash {
		return failure("INVALID_BINDING")
	}
	raw, e = json.Marshal(struct {
		RunInputHash string                  `json:"run_input_hash"`
		Step         domain.PipelineStepSpec `json:"step"`
	}{b.RunInputHash, b.Step})
	if e != nil || digest(raw) != b.InputHash {
		return failure("INVALID_BINDING")
	}
	return nil
}
func validHeader(h *tar.Header) bool {
	if h == nil || !safePath(h.Name, false) || h.Typeflag != tar.TypeReg || (h.Mode != 0644 && h.Mode != 0755) || h.Size < 0 || h.Size > sourcesnapshot.MaxFileBytes || h.Uid != 0 || h.Gid != 0 || h.Uname != "" || h.Gname != "" || h.Linkname != "" || !h.ModTime.Equal(time.Unix(0, 0).UTC()) || !h.AccessTime.IsZero() || !h.ChangeTime.IsZero() || h.Devmajor != 0 || h.Devminor != 0 || len(h.Xattrs) != 0 || (h.Format != tar.FormatUSTAR && h.Format != tar.FormatPAX) {
		return false
	}
	for k, v := range h.PAXRecords {
		if k != "path" || v != h.Name {
			return false
		}
	}
	return true
}

type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if e := r.ctx.Err(); e != nil {
		return 0, e
	}
	return r.r.Read(p)
}

type countingReader struct {
	r io.Reader
	n int64
}

func (r *countingReader) Read(p []byte) (int, error) {
	n, e := r.r.Read(p)
	r.n += int64(n)
	return n, e
}

// Inspect validates a complete, already-authorized immutable tar while deriving
// the fixed build context and Dockerfile digest. Dockerfile is relative to the
// specified repository-root-relative context. It never parses build commands or
// applies ignore rules; the caller must check the current lease and token.
func Inspect(ctx context.Context, archive io.ReadSeeker, b domain.RunnerBuildInput) (*Plan, error) {
	if ctx == nil || archive == nil {
		return nil, failure("INVALID_INPUT")
	}
	if e := ctx.Err(); e != nil {
		return nil, failure("INSPECTION_CANCELED")
	}
	if e := ValidateBinding(b); e != nil {
		return nil, e
	}
	if _, e := archive.Seek(0, io.SeekStart); e != nil {
		return nil, failure("SOURCE_UNAVAILABLE")
	}
	rawHasher := sha256.New()
	read := &countingReader{r: io.TeeReader(contextReader{ctx, io.LimitReader(archive, b.SourceSizeBytes+1)}, rawHasher)}
	tr := tar.NewReader(read)
	plan := &Plan{ProjectID: b.ProjectID, PoolID: b.PoolID, RunnerID: b.RunnerID, RunID: b.RunID, JobID: b.JobID, LeaseID: b.LeaseID, Attempt: b.Attempt, Generation: b.Generation, InputHash: b.InputHash, RunInputHash: b.RunInputHash, DefinitionHash: b.DefinitionHash, PipelineVersionID: b.PipelineVersionID, RepositoryID: b.RepositoryID, CommitSHA: b.CommitSHA, SourceSnapshotID: b.SourceSnapshotID, CheckoutOutputID: b.CheckoutOutputID, SourceSHA256: b.SourceSHA256, SourceSizeBytes: b.SourceSizeBytes, Context: b.Step.Context, Dockerfile: b.Step.Dockerfile, DockerfilePath: path.Join(b.Step.Context, b.Step.Dockerfile)}
	ignore := path.Join(b.Step.Context, ".dockerignore")
	specificIgnore := plan.DockerfilePath + ".dockerignore"
	previous := ""
	files := map[string]bool{}
	parents := map[string]bool{}
	var pathBudget sourcesnapshot.ArchivePathBudget
	count := 0
	var total, lastEnd, lastSize int64
	foundDockerfile := false
	for {
		h, e := tr.Next()
		if errors.Is(e, io.EOF) {
			break
		}
		if e != nil || !validHeader(h) {
			if ctx.Err() != nil {
				return nil, failure("INSPECTION_CANCELED")
			}
			return nil, failure("SOURCE_INVALID")
		}
		if pathBudget.Add(h.Name) != nil {
			return nil, failure("SOURCE_INVALID")
		}
		if previous != "" && h.Name <= previous {
			return nil, failure("SOURCE_INVALID")
		}
		previous = h.Name
		if files[h.Name] || parents[h.Name] {
			return nil, failure("SOURCE_INVALID")
		}
		for parent := path.Dir(h.Name); parent != "."; parent = path.Dir(parent) {
			if files[parent] {
				return nil, failure("SOURCE_INVALID")
			}
			parents[parent] = true
		}
		files[h.Name] = true
		count++
		if count > sourcesnapshot.MaxFiles || h.Size > sourcesnapshot.MaxArchiveBytes-total {
			return nil, failure("SOURCE_INVALID")
		}
		total += h.Size
		within := b.Step.Context == "." || strings.HasPrefix(h.Name, b.Step.Context+"/")
		if within {
			plan.ContextFileCount++
			plan.ContextSizeBytes += h.Size
		}
		fileHasher := sha256.New()
		n, e := io.Copy(fileHasher, tr)
		if e != nil || n != h.Size {
			if ctx.Err() != nil {
				return nil, failure("INSPECTION_CANCELED")
			}
			return nil, failure("SOURCE_INVALID")
		}
		lastEnd, lastSize = read.n, h.Size
		sum := hex.EncodeToString(fileHasher.Sum(nil))
		if h.Name == plan.DockerfilePath {
			foundDockerfile = true
			plan.DockerfileSHA256 = sum
			plan.DockerfileSizeBytes = h.Size
		}
		if h.Name == ignore {
			plan.DockerignorePresent = true
			plan.DockerignoreSHA256 = sum
			plan.DockerignoreSizeBytes = h.Size
		}
		if h.Name == specificIgnore {
			plan.DockerfileIgnorePresent = true
			plan.DockerfileIgnoreSHA256 = sum
			plan.DockerfileIgnoreSizeBytes = h.Size
		}
	}
	// tar.Reader must consume the exact archive, including both terminating zero
	// blocks. Extra or truncated bytes are never silently accepted.
	trailing, e := io.Copy(io.Discard, read)
	if e != nil {
		if ctx.Err() != nil {
			return nil, failure("INSPECTION_CANCELED")
		}
		return nil, failure("SOURCE_INVALID")
	}
	padding := (512 - lastSize%512) % 512
	if trailing != 0 || read.n-lastEnd < 1024+padding || read.n != b.SourceSizeBytes || count != b.SourceFileCount || hex.EncodeToString(rawHasher.Sum(nil)) != b.SourceSHA256 {
		return nil, failure("SOURCE_INVALID")
	}
	if b.Step.Context != "." && !parents[b.Step.Context] {
		return nil, failure("CONTEXT_MISSING")
	}
	if !foundDockerfile {
		return nil, failure("DOCKERFILE_MISSING")
	}
	return plan, nil
}
