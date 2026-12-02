package sourcesnapshot

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
)

type fixture struct {
	spec       Spec
	work, bare string
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	s := Spec{DataDir: t.TempDir(), ProjectID: uuid.NewString(), RepositoryID: uuid.NewString()}
	bare := filepath.Join(s.DataDir, "git", "repos", s.RepositoryID+".git")
	if e := os.MkdirAll(filepath.Dir(bare), 0700); e != nil {
		t.Fatal(e)
	}
	f := fixture{spec: s, work: filepath.Join(t.TempDir(), "work"), bare: bare}
	f.git(t, nil, "init", "--bare", "--initial-branch=main", bare)
	f.git(t, nil, "init", "--initial-branch=main", f.work)
	f.git(t, nil, "-C", f.work, "config", "user.name", "Snapshot Test")
	f.git(t, nil, "-C", f.work, "config", "user.email", "source@example.invalid")
	f.git(t, nil, "-C", f.work, "remote", "add", "origin", bare)
	return f
}
func (f fixture) git(t *testing.T, input []byte, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=/dev/null", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_TERMINAL_PROMPT=0"}
	if input != nil {
		cmd.Stdin = bytes.NewReader(input)
	}
	out, e := cmd.CombinedOutput()
	if e != nil {
		t.Fatalf("fixture Git failed: %v %s", e, out)
	}
	return strings.TrimSpace(string(out))
}
func (f fixture) write(t *testing.T, name string, body []byte, mode os.FileMode) {
	t.Helper()
	path := filepath.Join(f.work, name)
	if e := os.MkdirAll(filepath.Dir(path), 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(path, body, mode); e != nil {
		t.Fatal(e)
	}
}
func (f fixture) commit(t *testing.T) string {
	t.Helper()
	f.git(t, nil, "-C", f.work, "add", "--all")
	f.git(t, nil, "-C", f.work, "commit", "-m", "Fixed source")
	f.git(t, nil, "-C", f.work, "push", "origin", "main")
	return f.git(t, nil, "-C", f.work, "rev-parse", "HEAD")
}
func code(t *testing.T, e error, want string) {
	t.Helper()
	var se *Error
	if !errors.As(e, &se) || se.Code != want {
		t.Fatalf("want %s, got %v", want, e)
	}
	if strings.Contains(e.Error(), ".git/") {
		t.Fatal("local path exposed")
	}
}
func archiveFiles(t *testing.T, s Spec, m Metadata) (map[string][]byte, map[string]int64) {
	t.Helper()
	f, e := Open(context.Background(), s, m)
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	out := map[string][]byte{}
	modes := map[string]int64{}
	tr := tar.NewReader(f)
	for {
		h, e := tr.Next()
		if errors.Is(e, io.EOF) {
			break
		}
		if e != nil {
			t.Fatal(e)
		}
		b, e := io.ReadAll(tr)
		if e != nil {
			t.Fatal(e)
		}
		out[h.Name] = b
		modes[h.Name] = h.Mode
	}
	return out, modes
}
func TestMaterializeFixedTreeDeterminismAttributesModesAndUnicode(t *testing.T) {
	f := newFixture(t)
	f.write(t, "README.md", []byte("original\n$Format:%H$\n"), 0644)
	f.write(t, "bin/run", []byte("#!/bin/sh\nexit 0\n"), 0755)
	f.write(t, "目录/你好.txt", []byte("轻帆\x00\xff"), 0644)
	long := strings.Repeat("long-", 30) + "/source.txt"
	f.write(t, long, []byte("long path"), 0644)
	f.write(t, ".gitattributes", []byte("README.md export-ignore export-subst\n"), 0644)
	f.spec.CommitSHA = f.commit(t)
	// Branch movement and replacement refs must not change the fixed commit.
	f.write(t, "README.md", []byte("new branch\n"), 0644)
	replacement := f.commit(t)
	f.git(t, nil, "--git-dir="+f.bare, "replace", f.spec.CommitSHA, replacement)
	if e := os.WriteFile(filepath.Join(f.bare, "info", "attributes"), []byte("* export-ignore\n"), 0600); e != nil {
		t.Fatal(e)
	}
	first, e := Materialize(context.Background(), f.spec)
	if e != nil {
		t.Fatal(e)
	}
	second, e := Materialize(context.Background(), f.spec)
	if e != nil {
		t.Fatal(e)
	}
	if first != second || first.FileCount != 5 || first.Format != Format {
		t.Fatalf("not deterministic: %#v %#v", first, second)
	}
	files, modes := archiveFiles(t, f.spec, first)
	if string(files["README.md"]) != "original\n$Format:%H$\n" || string(files[long]) != "long path" || modes["bin/run"] != 0755 || modes["README.md"] != 0644 {
		t.Fatalf("wrong source or modes: %#v", modes)
	}
	if len(files) != 5 || !bytes.Equal(files["目录/你好.txt"], []byte("轻帆\x00\xff")) {
		t.Fatal("binary/Unicode content changed")
	}
	for _, folder := range []string{filepath.Join(f.spec.DataDir, "runner-sources", f.spec.ProjectID, f.spec.RepositoryID), filepath.Join(f.spec.DataDir, "runner-source-tmp")} {
		info, e := os.Stat(folder)
		if e != nil || info.Mode().Perm() != 0700 {
			t.Fatal("private directory permissions", e)
		}
	}
	info, e := os.Stat(filepath.Join(f.spec.DataDir, archiveName(f.spec)))
	if e != nil || info.Mode().Perm() != 0600 {
		t.Fatal("private archive permissions", e)
	}
	entries, e := os.ReadDir(filepath.Join(f.spec.DataDir, "runner-source-tmp"))
	if e != nil || len(entries) != 0 {
		t.Fatal("temporary files leaked", e)
	}
}
func TestMaterializeRejectsSymlinkAndGitlink(t *testing.T) {
	t.Run("symlink", func(t *testing.T) {
		f := newFixture(t)
		if e := os.Symlink("/etc/passwd", filepath.Join(f.work, "link")); e != nil {
			t.Fatal(e)
		}
		f.spec.CommitSHA = f.commit(t)
		_, e := Materialize(context.Background(), f.spec)
		code(t, e, "SOURCE_UNSUPPORTED")
	})
	t.Run("gitlink", func(t *testing.T) {
		f := newFixture(t)
		f.write(t, "README", []byte("source"), 0644)
		commit := f.commit(t)
		f.git(t, nil, "-C", f.work, "update-index", "--add", "--cacheinfo", "160000,"+commit+",nested")
		f.git(t, nil, "-C", f.work, "commit", "-m", "Gitlink")
		f.git(t, nil, "-C", f.work, "push", "origin", "main")
		f.spec.CommitSHA = f.git(t, nil, "-C", f.work, "rev-parse", "HEAD")
		_, e := Materialize(context.Background(), f.spec)
		code(t, e, "SOURCE_UNSUPPORTED")
	})
}
func TestInputAndTreePathAndCountLimits(t *testing.T) {
	oid := strings.Repeat("a", 40)
	for _, path := range []string{"/etc/passwd", "../escape", "a/../x", "a//x", "a/./x", "a\\b", "a/.git/config", "a/.GiT/x", "a:b", "foo\nbar", "bad\xff", strings.Repeat("x", 4097)} {
		raw := []byte("100644 blob " + oid + " 1\t" + path + "\x00")
		_, e := parseTree(raw)
		code(t, e, "SOURCE_UNSUPPORTED")
	}
	_, e := parseTree([]byte("100644 blob " + oid + " " + strconv.FormatInt(MaxFileBytes+1, 10) + "\tx\x00"))
	code(t, e, "SOURCE_TOO_LARGE")
	var raw bytes.Buffer
	for i := 0; i < MaxFiles+1; i++ {
		raw.WriteString("100644 blob " + oid + " 0\tfile-" + strconv.Itoa(i) + "\x00")
	}
	_, e = parseTree(raw.Bytes())
	code(t, e, "SOURCE_TOO_LARGE")
	f := newFixture(t)
	f.spec.CommitSHA = "main"
	_, e = Materialize(context.Background(), f.spec)
	code(t, e, "SOURCE_INVALID_INPUT")
}
func TestMaterializeRealBlobAndArchiveLimits(t *testing.T) {
	t.Run("single_blob", func(t *testing.T) {
		f := newFixture(t)
		f.write(t, "large", bytes.Repeat([]byte{'x'}, int(MaxFileBytes+1)), 0644)
		f.spec.CommitSHA = f.commit(t)
		_, e := Materialize(context.Background(), f.spec)
		code(t, e, "SOURCE_TOO_LARGE")
	})
	t.Run("tar_overhead", func(t *testing.T) {
		f := newFixture(t)
		body := bytes.Repeat([]byte{'x'}, int(MaxFileBytes))
		for _, name := range []string{"a", "b", "c", "d"} {
			f.write(t, name, body, 0644)
		}
		f.spec.CommitSHA = f.commit(t)
		_, e := Materialize(context.Background(), f.spec)
		code(t, e, "SOURCE_TOO_LARGE")
		entries, e := os.ReadDir(filepath.Join(f.spec.DataDir, "runner-source-tmp"))
		if e != nil || len(entries) != 0 {
			t.Fatal("failed source temp leaked", e)
		}
	})
}
func TestOpenAndMaterializeRejectCacheCorruption(t *testing.T) {
	f := newFixture(t)
	f.write(t, "README", []byte("source\n"), 0644)
	f.spec.CommitSHA = f.commit(t)
	m, e := Materialize(context.Background(), f.spec)
	if e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(f.spec.DataDir, archiveName(f.spec))
	content, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	content[512] ^= 1
	if e = os.WriteFile(path, content, 0600); e != nil {
		t.Fatal(e)
	}
	_, e = Open(context.Background(), f.spec, m)
	code(t, e, "SOURCE_CORRUPT")
	_, e = Materialize(context.Background(), f.spec)
	code(t, e, "SOURCE_CORRUPT")
}
func TestSymlinkAlternatesAndPublishedStoreAreRejected(t *testing.T) {
	for _, kind := range []string{"repository", "source_directory", "source_file", "object_symlink", "alternates", "quota_symlink"} {
		t.Run(kind, func(t *testing.T) {
			f := newFixture(t)
			f.write(t, "README", []byte("source"), 0644)
			f.spec.CommitSHA = f.commit(t)
			switch kind {
			case "repository":
				if e := os.Rename(f.bare, f.bare+"-moved"); e != nil {
					t.Fatal(e)
				}
				if e := os.Symlink(f.bare+"-moved", f.bare); e != nil {
					t.Fatal(e)
				}
			case "source_directory":
				if e := os.Symlink(t.TempDir(), filepath.Join(f.spec.DataDir, "runner-sources")); e != nil {
					t.Fatal(e)
				}
			case "source_file":
				m, e := Materialize(context.Background(), f.spec)
				if e != nil {
					t.Fatal(e)
				}
				path := filepath.Join(f.spec.DataDir, archiveName(f.spec))
				if e = os.Rename(path, path+"-moved"); e != nil {
					t.Fatal(e)
				}
				if e = os.Symlink(path+"-moved", path); e != nil {
					t.Fatal(e)
				}
				_, e = Open(context.Background(), f.spec, m)
				code(t, e, "SOURCE_CORRUPT")
				return
			case "object_symlink":
				if e := os.Symlink(t.TempDir(), filepath.Join(f.bare, "objects", "unexpected")); e != nil {
					t.Fatal(e)
				}
			case "alternates":
				if e := os.WriteFile(filepath.Join(f.bare, "objects", "info", "alternates"), []byte("/arbitrary/private/objects\n"), 0600); e != nil {
					t.Fatal(e)
				}
			case "quota_symlink":
				if e := os.Mkdir(filepath.Join(f.spec.DataDir, "runner-sources"), 0700); e != nil {
					t.Fatal(e)
				}
				if e := os.Symlink(t.TempDir(), filepath.Join(f.spec.DataDir, "runner-sources", "other")); e != nil {
					t.Fatal(e)
				}
			}
			_, e := Materialize(context.Background(), f.spec)
			if e == nil {
				t.Fatal("unsafe storage accepted")
			}
			var se *Error
			if !errors.As(e, &se) {
				t.Fatal("unsanitized error", e)
			}
		})
	}
}
func TestConcurrentSameObjectAndPublishedQuota(t *testing.T) {
	f := newFixture(t)
	f.write(t, "README", []byte("source"), 0644)
	f.spec.CommitSHA = f.commit(t)
	var wg sync.WaitGroup
	metadata := make([]Metadata, 4)
	errs := make([]error, 4)
	for i := range 4 {
		wg.Add(1)
		go func(i int) { defer wg.Done(); metadata[i], errs[i] = Materialize(context.Background(), f.spec) }(i)
	}
	wg.Wait()
	for i, e := range errs {
		if e != nil || metadata[i] != metadata[0] {
			t.Fatalf("concurrent source mismatch: %v", e)
		}
	}
	// A sparse file exercises accounting without allocating a 512 MiB fixture.
	filler := filepath.Join(f.spec.DataDir, "runner-sources", "existing-object")
	file, e := os.OpenFile(filler, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		t.Fatal(e)
	}
	if e = file.Truncate(MaxStoreBytes); e != nil {
		t.Fatal(e)
	}
	file.Close()
	// Existing immutable cache remains readable at the limit; a new object fails.
	if _, e = Materialize(context.Background(), f.spec); e != nil {
		t.Fatal("cache hit failed at quota", e)
	}
	f.write(t, "README", []byte("changed"), 0644)
	f.spec.CommitSHA = f.commit(t)
	_, e = Materialize(context.Background(), f.spec)
	code(t, e, "SOURCE_TOO_LARGE")
}
func TestOpenRejectsNonCanonicalArchiveAndCanceledWork(t *testing.T) {
	f := newFixture(t)
	f.write(t, "README", []byte("source"), 0644)
	f.spec.CommitSHA = f.commit(t)
	m, e := Materialize(context.Background(), f.spec)
	if e != nil {
		t.Fatal(e)
	}
	var archive bytes.Buffer
	tw := tar.NewWriter(&archive)
	if e = tw.WriteHeader(&tar.Header{Name: "../escape", Mode: 0644, Typeflag: tar.TypeReg, ModTime: epoch}); e != nil {
		t.Fatal(e)
	}
	tw.Close()
	body := archive.Bytes()
	digest := sha256.Sum256(body)
	m.SHA256 = hex.EncodeToString(digest[:])
	m.SizeBytes = int64(len(body))
	m.FileCount = 1
	if e = os.WriteFile(filepath.Join(f.spec.DataDir, archiveName(f.spec)), body, 0600); e != nil {
		t.Fatal(e)
	}
	_, e = Open(context.Background(), f.spec, m)
	code(t, e, "SOURCE_CORRUPT")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, e = Materialize(ctx, f.spec)
	code(t, e, "SOURCE_UNAVAILABLE")
}

func TestTemporaryCrashResidueIsAccountedWithoutDeletingIt(t *testing.T) {
	f := newFixture(t)
	f.write(t, "README", []byte("source"), 0644)
	f.spec.CommitSHA = f.commit(t)
	temporary := filepath.Join(f.spec.DataDir, "runner-source-tmp")
	if e := os.Mkdir(temporary, 0700); e != nil {
		t.Fatal(e)
	}
	residue := filepath.Join(temporary, ".source-from-crashed-process")
	file, e := os.OpenFile(residue, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		t.Fatal(e)
	}
	if e = file.Truncate(MaxTemporaryBytes); e != nil {
		t.Fatal(e)
	}
	file.Close()
	_, e = Materialize(context.Background(), f.spec)
	code(t, e, "SOURCE_TOO_LARGE")
	info, e := os.Stat(residue)
	if e != nil || info.Size() != MaxTemporaryBytes {
		t.Fatal("crash residue silently removed", e)
	}
	entries, e := os.ReadDir(temporary)
	if e != nil || len(entries) != 1 {
		t.Fatal("new temporary files created despite full crash quota", e)
	}
}
