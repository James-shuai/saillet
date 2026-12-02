package runnerwork

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"saillet/internal/domain"
	"saillet/internal/sourcesnapshot"
)

func workErrorCode(err error) string {
	var work *Error
	if errors.As(err, &work) {
		return work.Code
	}
	return ""
}
func workFixture(t *testing.T) (*Store, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "work")
	store, e := Open(dir)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { store.Close() })
	return store, dir
}
func snapshotFixture(raw []byte, count int) domain.RunnerSourceSnapshot {
	digest := sha256.Sum256(raw)
	return domain.RunnerSourceSnapshot{ID: uuid.NewString(), ProjectID: uuid.NewString(), RunID: uuid.NewString(), JobID: uuid.NewString(), LeaseID: uuid.NewString(), RunnerID: uuid.NewString(), RepositoryID: uuid.NewString(), PipelineVersionID: uuid.NewString(), CommitSHA: strings.Repeat("a", 40), Attempt: 1, Generation: 1, InputHash: strings.Repeat("b", 64), RunInputHash: strings.Repeat("c", 64), DefinitionHash: strings.Repeat("d", 64), Format: sourcesnapshot.Format, SHA256: hex.EncodeToString(digest[:]), SizeBytes: int64(len(raw)), FileCount: count, Status: "ready", CreatedAt: time.Now().UTC()}
}
func regularHeader(name, body string, mode int64) *tar.Header {
	return &tar.Header{Name: name, Size: int64(len(body)), Mode: mode, Typeflag: tar.TypeReg, ModTime: time.Unix(0, 0).UTC(), Format: tar.FormatPAX}
}
func archiveFixture(t *testing.T, headers []*tar.Header, bodies []string) []byte {
	t.Helper()
	var out bytes.Buffer
	writer := tar.NewWriter(&out)
	for i, h := range headers {
		if e := writer.WriteHeader(h); e != nil {
			t.Fatal(e)
		}
		if len(bodies) > i && bodies[i] != "" {
			if _, e := writer.Write([]byte(bodies[i])); e != nil {
				t.Fatal(e)
			}
		}
	}
	if e := writer.Close(); e != nil {
		t.Fatal(e)
	}
	return out.Bytes()
}
func goodArchive(t *testing.T) []byte {
	return archiveFixture(t, []*tar.Header{regularHeader("README.md", "hello\n", 0644), regularHeader("bin/run.sh", "#!/bin/sh\nexit 0\n", 0755), regularHeader("源码.txt", "原始内容\n", 0644)}, []string{"hello\n", "#!/bin/sh\nexit 0\n", "原始内容\n"})
}
func downloadFixture(t *testing.T, s *Store, m domain.RunnerSourceSnapshot, raw []byte) {
	t.Helper()
	ctx := context.Background()
	if e := s.BeginArchive(ctx, m, 0); e != nil {
		t.Fatal(e)
	}
	for offset := 0; offset < len(raw); {
		end := min(offset+(1<<20), len(raw))
		if e := s.WriteChunk(ctx, m, int64(offset), raw[offset:end]); e != nil {
			t.Fatal(e)
		}
		offset = end
	}
}
func journalFixture(m domain.RunnerSourceSnapshot) *Journal {
	return &Journal{Version: Version, Origin: "https://runner.example.invalid", RunnerID: m.RunnerID, ProjectID: m.ProjectID, PoolID: uuid.NewString(), Architecture: "arm64", FreeSlots: 1, ClaimOperationID: uuid.NewString(), PrepareOperationID: uuid.NewString(), ReleaseOperationID: uuid.NewString(), Phase: "downloading", Lease: &domain.RunnerLease{ID: m.LeaseID, ProjectID: m.ProjectID, RunnerID: m.RunnerID, RunID: m.RunID, JobID: m.JobID, RepositoryID: m.RepositoryID, PipelineVersionID: m.PipelineVersionID, StepID: "checkout", Type: "checkout", Status: "reserved", Attempt: m.Attempt, Generation: m.Generation, CommitSHA: m.CommitSHA, InputHash: m.InputHash, RunInputHash: m.RunInputHash, DefinitionHash: m.DefinitionHash}, Snapshot: &m, CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()}
}
func finishJournalPool(j *Journal) { j.Lease.PoolID = j.PoolID }

func TestRunnerWorkPrivateDirectoryAndCrossProcessLock(t *testing.T) {
	s, dir := workFixture(t)
	info, e := os.Stat(dir)
	if e != nil || info.Mode().Perm() != 0700 {
		t.Fatal("work mode", e)
	}
	if _, e = Open(dir); workErrorCode(e) != "WORK_LOCKED" {
		t.Fatal("second owner", e)
	}
	child := exec.Command(os.Args[0], "-test.run=^TestRunnerWorkLockChild$", "-test.v")
	child.Env = append(os.Environ(), "SAILLET_TEST_LOCK_DIR="+dir)
	out, e := child.CombinedOutput()
	if e != nil || !strings.Contains(string(out), "child-refused") {
		t.Fatal("child acquired parent flock", e, string(out))
	}
	if e = s.Close(); e != nil {
		t.Fatal(e)
	}
	next, e := Open(dir)
	if e != nil {
		t.Fatal("lock did not release", e)
	}
	next.Close()
	unmanaged := filepath.Join(t.TempDir(), "existing")
	os.Mkdir(unmanaged, 0700)
	os.WriteFile(filepath.Join(unmanaged, "user.txt"), []byte("preserve"), 0600)
	if _, e = Open(unmanaged); workErrorCode(e) != "WORK_UNMANAGED" {
		t.Fatal("unmanaged", e)
	}
	if data, _ := os.ReadFile(filepath.Join(unmanaged, "user.txt")); string(data) != "preserve" {
		t.Fatal("user file changed")
	}
	link := filepath.Join(t.TempDir(), "link")
	os.Symlink(dir, link)
	if _, e = Open(link); workErrorCode(e) != "WORK_INVALID" {
		t.Fatal("symlink root accepted", e)
	}
}
func TestRunnerWorkLockChild(t *testing.T) {
	if dir := os.Getenv("SAILLET_TEST_LOCK_DIR"); dir != "" {
		if s, e := Open(dir); workErrorCode(e) != "WORK_LOCKED" {
			if s != nil {
				s.Close()
			}
			t.Fatal("lock bypass", e)
		}
		t.Log("child-refused")
	}
}
func TestRunnerWorkJournalPersistenceNoSecretsAndStrictInput(t *testing.T) {
	s, dir := workFixture(t)
	m := snapshotFixture(goodArchive(t), 3)
	j := journalFixture(m)
	finishJournalPool(j)
	j.Lease.Nonce = "must-not-persist-this-task-nonce"
	if e := s.Save(j); e != nil {
		t.Fatal(e)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "journal.json"))
	if bytes.Contains(raw, []byte(j.Lease.Nonce)) {
		t.Fatal("nonce persisted")
	}
	loaded, e := s.Load()
	if e != nil || loaded.ClaimOperationID != j.ClaimOperationID || loaded.Lease.Nonce != "" {
		t.Fatal("journal recovery", e)
	}
	info, _ := os.Stat(filepath.Join(dir, "journal.json"))
	if info.Mode().Perm() != 0600 {
		t.Fatal("journal permissions")
	}
	for _, mutate := range []func(*Journal){func(j *Journal) { j.Version = 2 }, func(j *Journal) { j.Phase = "claiming" }, func(j *Journal) { j.Phase = "verified" }, func(j *Journal) { j.Phase = "execute" }, func(j *Journal) { j.Origin = "https://user:secret@runner.invalid" }, func(j *Journal) { j.LastErrorCode = "secret/raw/path" }, func(j *Journal) { j.DownloadedBytes = m.SizeBytes + 1 }, func(j *Journal) { j.Snapshot.LeaseID = uuid.NewString() }} {
		copyRaw, _ := json.Marshal(j)
		var invalid Journal
		json.Unmarshal(copyRaw, &invalid)
		mutate(&invalid)
		if e = s.Save(&invalid); workErrorCode(e) != "WORK_JOURNAL_INVALID" {
			t.Fatal("invalid journal accepted", e)
		}
	}
	bad := append([]byte{}, raw[:len(raw)-1]...)
	bad = append(bad, []byte(`,"task_ticket":"must-not-be-accepted"}`)...)
	os.WriteFile(filepath.Join(dir, "journal.json"), bad, 0600)
	if _, e = s.Load(); workErrorCode(e) != "WORK_JOURNAL_INVALID" {
		t.Fatal("unknown secret field accepted", e)
	}
	_, e = s.Load()
	if strings.Contains(e.Error(), dir) {
		t.Fatal("path leaked")
	}
}
func TestRunnerWorkDownloadCheckpointAndVerifiedPublication(t *testing.T) {
	s, dir := workFixture(t)
	raw := goodArchive(t)
	m := snapshotFixture(raw, 3)
	ctx := context.Background()
	if e := s.BeginArchive(ctx, m, 0); e != nil {
		t.Fatal(e)
	}
	half := len(raw) / 2
	if e := s.WriteChunk(ctx, m, 0, raw[:half]); e != nil {
		t.Fatal(e)
	}
	if e := s.WriteChunk(ctx, m, int64(half), raw[half:]); e != nil {
		t.Fatal(e)
	}
	// Crash after file fsync but before checkpoint Save: discard only the tail.
	if e := s.BeginArchive(ctx, m, int64(half)); e != nil {
		t.Fatal(e)
	}
	info, _ := os.Stat(filepath.Join(dir, archivePath(m)))
	if info.Size() != int64(half) {
		t.Fatal("tail not discarded")
	}
	if e := s.BeginArchive(ctx, m, m.SizeBytes); workErrorCode(e) != "WORK_SOURCE_INVALID" {
		t.Fatal("missing checkpoint manufactured", e)
	}
	if e := s.WriteChunk(ctx, m, int64(half), raw[half:]); e != nil {
		t.Fatal(e)
	}
	path, e := s.Materialize(ctx, m)
	if e != nil {
		t.Fatal(e)
	}
	if path != "tasks/"+m.LeaseID+"/source" {
		t.Fatal(path)
	}
	body, e := os.ReadFile(filepath.Join(dir, filepath.FromSlash(path), "源码.txt"))
	if e != nil || string(body) != "原始内容\n" {
		t.Fatal("raw source", e)
	}
	info, _ = os.Stat(filepath.Join(dir, filepath.FromSlash(path), "bin/run.sh"))
	if info.Mode().Perm() != 0755 {
		t.Fatal("executable mode lost")
	}
	if again, e := s.Materialize(ctx, m); e != nil || again != path {
		t.Fatal("repeat materialization", e)
	}
	if _, e = s.VerifyMaterialized(ctx, m); e != nil {
		t.Fatal(e)
	}
	// Native source content is never run and no unrelated directory is overwritten.
	os.WriteFile(filepath.Join(dir, filepath.FromSlash(path), "README.md"), []byte("tamper"), 0644)
	if _, e = s.VerifyMaterialized(ctx, m); workErrorCode(e) != "WORK_SOURCE_INVALID" {
		t.Fatal("altered tree trusted", e)
	}
	if _, e = s.Materialize(ctx, m); workErrorCode(e) != "WORK_SOURCE_INVALID" {
		t.Fatal("altered tree overwritten", e)
	}
}
func TestRunnerWorkArchiveAndWorkspaceScopeTampering(t *testing.T) {
	t.Run("archive", func(t *testing.T) {
		s, dir := workFixture(t)
		raw := goodArchive(t)
		m := snapshotFixture(raw, 3)
		downloadFixture(t, s, m, raw)
		file, e := os.OpenFile(filepath.Join(dir, archivePath(m)), os.O_RDWR, 0)
		if e != nil {
			t.Fatal(e)
		}
		file.WriteAt([]byte("!"), 512)
		file.Close()
		if _, e = s.Materialize(context.Background(), m); workErrorCode(e) != "WORK_SOURCE_INVALID" {
			t.Fatal("digest corruption accepted", e)
		}
	})
	t.Run("metadata", func(t *testing.T) {
		s, _ := workFixture(t)
		raw := goodArchive(t)
		m := snapshotFixture(raw, 3)
		downloadFixture(t, s, m, raw)
		changed := m
		changed.ID = uuid.NewString()
		if e := s.BeginArchive(context.Background(), changed, 0); workErrorCode(e) != "WORK_SOURCE_INVALID" {
			t.Fatal("scope replaced", e)
		}
	})
	t.Run("symlink", func(t *testing.T) {
		s, dir := workFixture(t)
		raw := goodArchive(t)
		m := snapshotFixture(raw, 3)
		downloadFixture(t, s, m, raw)
		target := filepath.Join(t.TempDir(), "preserved")
		os.WriteFile(target, []byte("keep"), 0600)
		os.Remove(filepath.Join(dir, archivePath(m)))
		os.Symlink(target, filepath.Join(dir, archivePath(m)))
		if e := s.BeginArchive(context.Background(), m, 0); e == nil {
			t.Fatal("symlink accepted")
		}
		body, _ := os.ReadFile(target)
		if string(body) != "keep" {
			t.Fatal("outside target changed")
		}
	})
	t.Run("extra file", func(t *testing.T) {
		s, dir := workFixture(t)
		raw := goodArchive(t)
		m := snapshotFixture(raw, 3)
		downloadFixture(t, s, m, raw)
		path, e := s.Materialize(context.Background(), m)
		if e != nil {
			t.Fatal(e)
		}
		os.WriteFile(filepath.Join(dir, filepath.FromSlash(path), "extra"), nil, 0600)
		if _, e = s.VerifyMaterialized(context.Background(), m); e == nil {
			t.Fatal("extra file accepted")
		}
	})
}
func TestRunnerWorkRejectsMaliciousTarBeforePublication(t *testing.T) {
	cases := []struct {
		name    string
		headers []*tar.Header
		bodies  []string
	}{
		{"traversal", []*tar.Header{regularHeader("../escape", "x", 0644)}, []string{"x"}},
		{"absolute", []*tar.Header{regularHeader("/escape", "x", 0644)}, []string{"x"}},
		{"git", []*tar.Header{regularHeader(".git/config", "x", 0644)}, []string{"x"}},
		{"backslash", []*tar.Header{regularHeader("dir\\file", "x", 0644)}, []string{"x"}},
		{"duplicate", []*tar.Header{regularHeader("a", "x", 0644), regularHeader("a", "x", 0644)}, []string{"x", "x"}},
		{"parent collision", []*tar.Header{regularHeader("a", "x", 0644), regularHeader("a-other", "x", 0644), regularHeader("a/child", "x", 0644)}, []string{"x", "x", "x"}},
		{"symlink", []*tar.Header{{Name: "link", Typeflag: tar.TypeSymlink, Linkname: "../escape", Mode: 0644, ModTime: time.Unix(0, 0)}}, nil},
		{"hardlink", []*tar.Header{{Name: "link", Typeflag: tar.TypeLink, Linkname: "outside", Mode: 0644, ModTime: time.Unix(0, 0)}}, nil},
		{"directory header", []*tar.Header{{Name: "dir/", Typeflag: tar.TypeDir, Mode: 0700, ModTime: time.Unix(0, 0)}}, nil},
		{"owner", []*tar.Header{func() *tar.Header { h := regularHeader("a", "x", 0644); h.Uid = 10; return h }()}, []string{"x"}},
		{"setuid", []*tar.Header{regularHeader("a", "x", 04755)}, []string{"x"}},
		{"attributes", []*tar.Header{func() *tar.Header {
			h := regularHeader("a", "x", 0644)
			h.PAXRecords = map[string]string{"SCHILY.xattr.user.secret": "x"}
			return h
		}()}, []string{"x"}},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			s, dir := workFixture(t)
			raw := archiveFixture(t, test.headers, test.bodies)
			m := snapshotFixture(raw, len(test.headers))
			downloadFixture(t, s, m, raw)
			if _, e := s.Materialize(context.Background(), m); workErrorCode(e) != "WORK_SOURCE_INVALID" {
				t.Fatal("unsafe archive accepted", e)
			}
			if _, e := os.Lstat(filepath.Join(dir, sourcePath(m))); !os.IsNotExist(e) {
				t.Fatal("unsafe tree published", e)
			}
		})
	}
}
func TestRunnerWorkCapacityCountsCrashFilesAndPreservesThem(t *testing.T) {
	s, dir := workFixture(t)
	old := filepath.Join(dir, "crash-leftover")
	file, e := os.OpenFile(old, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if e != nil {
		t.Fatal(e)
	}
	if e = file.Truncate(MaxWorkBytes); e != nil {
		t.Fatal(e)
	}
	file.Close()
	raw := goodArchive(t)
	m := snapshotFixture(raw, 3)
	if e = s.BeginArchive(context.Background(), m, 0); workErrorCode(e) != "WORK_TOO_LARGE" {
		t.Fatal("crash quota ignored", e)
	}
	info, e := os.Stat(old)
	if e != nil || info.Size() != MaxWorkBytes {
		t.Fatal("crash evidence removed", e)
	}
}
func TestRunnerWorkInterruptedStagingAndPublishedRecovery(t *testing.T) {
	s, dir := workFixture(t)
	raw := goodArchive(t)
	m := snapshotFixture(raw, 3)
	downloadFixture(t, s, m, raw)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e := s.Materialize(ctx, m); e == nil {
		t.Fatal("canceled context accepted")
	}
	if _, e := os.Stat(filepath.Join(dir, sourcePath(m))); !os.IsNotExist(e) {
		t.Fatal("canceled tree published")
	}
	path, e := s.Materialize(context.Background(), m)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.Close(); e != nil {
		t.Fatal(e)
	}
	next, e := Open(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer next.Close()
	if actual, e := next.Materialize(context.Background(), m); e != nil || actual != path {
		t.Fatal("published pre-journal recovery", e)
	}
}

func TestRunnerWorkRejectsExternalHardlinkWithoutModification(t *testing.T) {
	s, dir := workFixture(t)
	raw := goodArchive(t)
	m := snapshotFixture(raw, 3)
	downloadFixture(t, s, m, raw)
	outside := filepath.Join(t.TempDir(), "outside")
	os.WriteFile(outside, []byte("outside sentinel remains"), 0600)
	archive := filepath.Join(dir, archivePath(m))
	if e := os.Remove(archive); e != nil {
		t.Fatal(e)
	}
	if e := os.Link(outside, archive); e != nil {
		t.Fatal(e)
	}
	if e := s.BeginArchive(context.Background(), m, 0); e == nil {
		t.Fatal("hardlink truncated")
	}
	if e := s.WriteChunk(context.Background(), m, 0, raw[:1]); e == nil {
		t.Fatal("hardlink written")
	}
	actual, _ := os.ReadFile(outside)
	if string(actual) != "outside sentinel remains" {
		t.Fatal("external file changed")
	}
}
func TestRunnerWorkJournalDuplicateKeysRejected(t *testing.T) {
	s, dir := workFixture(t)
	m := snapshotFixture(goodArchive(t), 3)
	j := journalFixture(m)
	finishJournalPool(j)
	if e := s.Save(j); e != nil {
		t.Fatal(e)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "journal.json"))
	raw = append(raw[:len(raw)-1], []byte(`,"phase":"released"}`)...)
	os.WriteFile(filepath.Join(dir, "journal.json"), raw, 0600)
	if _, e := s.Load(); workErrorCode(e) != "WORK_JOURNAL_INVALID" {
		t.Fatal("duplicate phase accepted", e)
	}
}

func TestRunnerWorkSnapshotBindingCrashTempIsNotFinal(t *testing.T) {
	s, dir := workFixture(t)
	raw := goodArchive(t)
	m := snapshotFixture(raw, 3)
	if e := s.directories(taskPath(m), true); e != nil {
		t.Fatal(e)
	}
	leftover := filepath.Join(dir, taskPath(m), ".snapshot-crashed")
	if e := os.WriteFile(leftover, []byte(`{"id":`), 0600); e != nil {
		t.Fatal(e)
	}
	downloadFixture(t, s, m, raw)
	if _, e := s.Materialize(context.Background(), m); e != nil {
		t.Fatal("temporary bind blocked recovery", e)
	}
	body, _ := os.ReadFile(leftover)
	if string(body) != `{"id":` {
		t.Fatal("crash residue unexpectedly removed")
	}
	if _, e := s.VerifyMaterialized(context.Background(), m); e != nil {
		t.Fatal(e)
	}
}
func TestRunnerWorkRejectsOversizedFileAndBadArchiveTail(t *testing.T) {
	t.Run("oversized blob", func(t *testing.T) {
		s, _ := workFixture(t)
		body := strings.Repeat("x", int(sourcesnapshot.MaxFileBytes)+1)
		raw := archiveFixture(t, []*tar.Header{regularHeader("large", body, 0644)}, []string{body})
		m := snapshotFixture(raw, 1)
		downloadFixture(t, s, m, raw)
		if _, e := s.Materialize(context.Background(), m); workErrorCode(e) != "WORK_SOURCE_INVALID" {
			t.Fatal("oversized file accepted", e)
		}
	})
	t.Run("trailing data", func(t *testing.T) {
		s, _ := workFixture(t)
		raw := append(goodArchive(t), make([]byte, 512)...)
		m := snapshotFixture(raw, 3)
		downloadFixture(t, s, m, raw)
		if _, e := s.Materialize(context.Background(), m); workErrorCode(e) != "WORK_SOURCE_INVALID" {
			t.Fatal("trailing data accepted", e)
		}
	})
	t.Run("missing tar terminator", func(t *testing.T) {
		s, _ := workFixture(t)
		raw := goodArchive(t)
		raw = raw[:len(raw)-1024]
		m := snapshotFixture(raw, 3)
		downloadFixture(t, s, m, raw)
		if _, e := s.Materialize(context.Background(), m); workErrorCode(e) != "WORK_SOURCE_INVALID" {
			t.Fatal("missing terminator accepted", e)
		}
	})
}

func TestRunnerWorkRejectsPathIndexExpansionBeforeMaterialization(t *testing.T) {
	for _, test := range []struct {
		name  string
		paths []string
	}{
		{name: "depth", paths: []string{strings.Repeat("a/", 128) + "file"}},
		{name: "directory budget", paths: func() []string {
			out := make([]string, 130)
			for i := range out {
				out[i] = fmt.Sprintf("%04d/", i) + strings.Repeat("abcdefghij/", 126) + "file"
			}
			return out
		}()},
	} {
		t.Run(test.name, func(t *testing.T) {
			store, dir := workFixture(t)
			headers := make([]*tar.Header, 0, len(test.paths))
			for _, name := range test.paths {
				headers = append(headers, regularHeader(name, "", 0644))
			}
			raw := archiveFixture(t, headers, nil)
			snapshot := snapshotFixture(raw, len(headers))
			downloadFixture(t, store, snapshot, raw)
			if _, err := store.Materialize(context.Background(), snapshot); workErrorCode(err) != "WORK_SOURCE_INVALID" {
				t.Fatalf("path index accepted: %v", err)
			}
			if _, err := os.Stat(filepath.Join(dir, sourcePath(snapshot))); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("materialized rejected input", err)
			}
		})
	}
}
func TestOpenVerifiedArchiveIsReadOnlyAndRejectsTampering(t *testing.T) {
	store, dir := workFixture(t)
	raw := goodArchive(t)
	snapshot := snapshotFixture(raw, 3)
	downloadFixture(t, store, snapshot, raw)
	f, err := store.OpenVerifiedArchive(context.Background(), snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(f)
	if err != nil || !bytes.Equal(got, raw) {
		t.Fatal("wrong archive", err)
	}
	if _, err = f.Write([]byte("x")); err == nil {
		t.Fatal("archive descriptor writable")
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, archivePath(snapshot))
	raw[512] ^= 1
	if err = os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = store.OpenVerifiedArchive(context.Background(), snapshot); workErrorCode(err) != "WORK_SOURCE_INVALID" {
		t.Fatal("tampered archive accepted", err)
	}
}
func TestJournalRejectsCaseAmbiguousFields(t *testing.T) {
	var value any
	for _, raw := range []string{`{"phase":"claiming","PHASE":"released"}`, `{"Key":1,"\u212aey":2}`, `{"status":1,"\u017ftatus":2}`} {
		if err := decodeStrict([]byte(raw), &value); err == nil {
			t.Fatalf("ambiguous journal accepted: %s", raw)
		}
	}
}
