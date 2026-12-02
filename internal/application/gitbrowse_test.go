package application

import (
	"context"
	"encoding/base64"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
)

type browseFixture struct{ data, id, work, bare string }

func newBrowseFixture(t *testing.T) browseFixture {
	t.Helper()
	data := t.TempDir()
	id := uuid.NewString()
	bare, _ := RepositoryPath(data, id)
	if err := os.MkdirAll(filepath.Dir(bare), 0700); err != nil {
		t.Fatal(err)
	}
	f := browseFixture{data: data, id: id, work: filepath.Join(t.TempDir(), "work"), bare: bare}
	f.git(t, "init", "--bare", "--initial-branch=main", bare)
	f.git(t, "init", "--initial-branch=main", f.work)
	f.git(t, "-C", f.work, "config", "user.name", "轻帆作者")
	f.git(t, "-C", f.work, "config", "user.email", "author@example.test")
	f.git(t, "-C", f.work, "remote", "add", "origin", bare)
	return f
}
func (f browseFixture) git(t *testing.T, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v %s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}
func (f browseFixture) commit(t *testing.T, message string) string {
	t.Helper()
	f.git(t, "-C", f.work, "add", "--all")
	f.git(t, "-C", f.work, "commit", "-m", message)
	f.git(t, "-C", f.work, "push", "origin", "main")
	return f.git(t, "-C", f.work, "rev-parse", "HEAD")
}
func requireBrowseError(t *testing.T, err error, code string) {
	t.Helper()
	var e *GitBrowseError
	if !errors.As(err, &e) || e.Code != code {
		t.Fatalf("wanted %s; got %v", code, err)
	}
}
func TestGitBrowseEmptyAndValidation(t *testing.T) {
	f := newBrowseFixture(t)
	ctx := context.Background()
	tree, err := BrowseGitTree(ctx, f.data, f.id, "main", "")
	if err != nil || !tree.Empty || len(tree.Entries) != 0 {
		t.Fatalf("empty tree: %#v %v", tree, err)
	}
	history, err := BrowseGitCommits(ctx, f.data, f.id, "main", "", 10)
	if err != nil || !history.Empty || len(history.Items) != 0 {
		t.Fatalf("empty history: %#v %v", history, err)
	}
	_, err = BrowseGitBlob(ctx, f.data, f.id, "main", "README.md")
	requireBrowseError(t, err, "PATH_NOT_FOUND")
	for _, path := range []string{"../etc/passwd", "/etc/passwd", "src/../../secret", "src//code", "src/./code", "src\\file", "foo\x00bar", "foo\nbar"} {
		_, err := BrowseGitTree(ctx, f.data, f.id, "main", path)
		requireBrowseError(t, err, "INVALID_PATH")
	}
	for _, ref := range []string{"--output=/tmp/pwn", "main:README.md", "main~1", "main^{tree}", "refs/heads/../main", "foo bar", "foo\nbar", "main@{1}", "refs/heads/main.lock"} {
		_, err := BrowseGitTree(ctx, f.data, f.id, ref, "")
		requireBrowseError(t, err, "INVALID_REF")
	}
	_, err = BrowseGitCommits(ctx, f.data, f.id, "main", base64.RawURLEncoding.EncodeToString([]byte(`{"commit":"bad","offset":1}`)), 10)
	requireBrowseError(t, err, "INVALID_CURSOR")
}
func TestGitBrowseUnicodeBinarySymlinkAndSnapshot(t *testing.T) {
	f := newBrowseFixture(t)
	ctx := context.Background()
	if err := os.MkdirAll(filepath.Join(f.work, "目录"), 0700); err != nil {
		t.Fatal(err)
	}
	content := "  轻帆 · 文件内容\n第二行\n\n"
	files := map[string][]byte{"README.md": []byte("first\n"), "目录/你好.txt": []byte(content), "目录/通配[1].txt": []byte("literal\n"), "binary.bin": {0, 1, 2, 3}, "large.txt": []byte(strings.Repeat("x", GitBlobPreviewLimit+1))}
	for path, body := range files {
		if err := os.WriteFile(filepath.Join(f.work, path), body, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(f.work, "host-secret")); err != nil {
		t.Fatal(err)
	}
	first := f.commit(t, "最初の提交\n\n支持多行说明")
	root, err := BrowseGitTree(ctx, f.data, f.id, "refs/heads/main", "")
	if err != nil || root.Commit != first || len(root.Entries) != 5 {
		t.Fatalf("root %#v %v", root, err)
	}
	nested, err := BrowseGitTree(ctx, f.data, f.id, first, "目录")
	if err != nil || len(nested.Entries) != 2 {
		t.Fatalf("nested %#v %v", nested, err)
	}
	blob, err := BrowseGitBlob(ctx, f.data, f.id, first, "目录/你好.txt")
	if err != nil || blob.Content == nil || *blob.Content != content || blob.Binary {
		t.Fatalf("text %#v %v", blob, err)
	}
	literal, err := BrowseGitBlob(ctx, f.data, f.id, first, "目录/通配[1].txt")
	if err != nil || literal.Content == nil || *literal.Content != "literal\n" {
		t.Fatalf("literal %#v %v", literal, err)
	}
	binary, err := BrowseGitBlob(ctx, f.data, f.id, first, "binary.bin")
	if err != nil || !binary.Binary || binary.Content != nil {
		t.Fatalf("binary %#v %v", binary, err)
	}
	large, err := BrowseGitBlob(ctx, f.data, f.id, first, "large.txt")
	if err != nil || !large.Truncated || large.Content != nil {
		t.Fatalf("large %#v %v", large, err)
	}
	_, err = BrowseGitBlob(ctx, f.data, f.id, first, "host-secret")
	requireBrowseError(t, err, "UNSUPPORTED_OBJECT")
	_, err = BrowseGitTree(ctx, f.data, f.id, first, "host-secret")
	requireBrowseError(t, err, "NOT_A_DIRECTORY")
	_, err = BrowseGitBlob(ctx, f.data, f.id, first, "目录/通配*.txt")
	requireBrowseError(t, err, "PATH_NOT_FOUND")
	if err := os.WriteFile(filepath.Join(f.work, "README.md"), []byte("second\n"), 0600); err != nil {
		t.Fatal(err)
	}
	second := f.commit(t, "第二次提交")
	if err := os.WriteFile(filepath.Join(f.work, "README.md"), []byte("third\n"), 0600); err != nil {
		t.Fatal(err)
	}
	third := f.commit(t, "第三次提交")
	page, err := BrowseGitCommits(ctx, f.data, f.id, "main", "", 1)
	if err != nil || len(page.Items) != 1 || page.Items[0].SHA != third || page.Items[0].AuthorName != "轻帆作者" || page.NextCursor == "" {
		t.Fatalf("page %#v %v", page, err)
	}
	if err := os.WriteFile(filepath.Join(f.work, "README.md"), []byte("fourth\n"), 0600); err != nil {
		t.Fatal(err)
	}
	f.commit(t, "第四次提交")
	page2, err := BrowseGitCommits(ctx, f.data, f.id, "main", page.NextCursor, 1)
	if err != nil || page2.Commit != third || len(page2.Items) != 1 || page2.Items[0].SHA != second {
		t.Fatalf("stable pagination %#v %v", page2, err)
	}
	page3, err := BrowseGitCommits(ctx, f.data, f.id, "main", page2.NextCursor, 1)
	if err != nil || len(page3.Items) != 1 || page3.Items[0].SHA != first || page3.NextCursor != "" || page3.Items[0].Message != "最初の提交\n\n支持多行说明" {
		t.Fatalf("last page %#v %v", page3, err)
	}
	diff, err := BrowseGitDiff(ctx, f.data, f.id, first, second)
	if err != nil || !strings.Contains(diff.Patch, "-first") || !strings.Contains(diff.Patch, "+second") {
		t.Fatalf("diff %#v %v", diff, err)
	}
	old, err := BrowseGitBlob(ctx, f.data, f.id, first, "README.md")
	if err != nil || *old.Content != "first\n" {
		t.Fatalf("immutable blob %#v %v", old, err)
	}
}
func TestGitBrowseDiffOutputLimit(t *testing.T) {
	f := newBrowseFixture(t)
	ctx := context.Background()
	path := filepath.Join(f.work, "changes.txt")
	if err := os.WriteFile(path, []byte(strings.Repeat("before line\n", 120000)), 0600); err != nil {
		t.Fatal(err)
	}
	first := f.commit(t, "before")
	if err := os.WriteFile(path, []byte(strings.Repeat("after line\n", 120000)), 0600); err != nil {
		t.Fatal(err)
	}
	second := f.commit(t, "after")
	_, err := BrowseGitDiff(ctx, f.data, f.id, first, second)
	requireBrowseError(t, err, "OUTPUT_TOO_LARGE")
}

func TestLegacyGitReadSharesSafeEnvironmentAndBudget(t *testing.T) {
	f := newBrowseFixture(t)
	if err := os.WriteFile(filepath.Join(f.work, "README.md"), []byte("source\n"), 0600); err != nil {
		t.Fatal(err)
	}
	commit := f.commit(t, "safe read")
	t.Setenv("GIT_OBJECT_DIRECTORY", filepath.Join(t.TempDir(), "nonexistent-objects"))
	t.Setenv("GIT_CONFIG_COUNT", "1")
	t.Setenv("GIT_CONFIG_KEY_0", "core.bare")
	t.Setenv("GIT_CONFIG_VALUE_0", "false")
	out, err := GitRead(context.Background(), f.data, f.id, "rev-parse", "--is-bare-repository")
	if err != nil || out != "true" {
		t.Fatalf("inherited Git environment affected read: %q %v", out, err)
	}
	out, err = GitRead(context.Background(), f.data, f.id, "for-each-ref", "--format=%(objectname)", "refs/heads")
	if err != nil || out != commit {
		t.Fatalf("refs read failed: %q %v", out, err)
	}
	for range cap(gitBrowseSlots) {
		gitBrowseSlots <- struct{}{}
	}
	defer func() {
		for range cap(gitBrowseSlots) {
			<-gitBrowseSlots
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	_, err = GitRead(ctx, f.data, f.id, "rev-parse", "HEAD")
	requireBrowseError(t, err, "GIT_UNAVAILABLE")
}

func TestGitBrowsePartialPreviewAndRawDownload(t *testing.T) {
	f := newBrowseFixture(t)
	ctx := context.Background()
	largeText := strings.Repeat("x", GitBlobPreviewLimit+128)
	// Multi-byte rune '中' (3 bytes) straddling GitBlobPreviewLimit boundary.
	utf8Boundary := append([]byte(strings.Repeat("a", GitBlobPreviewLimit-1)), []byte("中后面的文本")...)
	largeBin := append([]byte(strings.Repeat("b", 128)), 0, 1, 2)
	largeBin = append(largeBin, make([]byte, GitBlobPreviewLimit)...)

	if err := os.WriteFile(filepath.Join(f.work, "large.txt"), []byte(largeText), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.work, "utf8-boundary.txt"), utf8Boundary, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.work, "large.bin"), largeBin, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("large.txt", filepath.Join(f.work, "link.txt")); err != nil {
		t.Fatal(err)
	}
	commit := f.commit(t, "large and raw fixtures")

	// Default BrowseGitBlob omits content for oversized files.
	withoutPartial, err := BrowseGitBlob(ctx, f.data, f.id, commit, "large.txt")
	if err != nil || !withoutPartial.Truncated || withoutPartial.Content != nil || withoutPartial.Encoding != "unavailable" {
		t.Fatalf("expected truncated unavailable without partial, got %#v %v", withoutPartial, err)
	}

	// Partial preview returns first GitBlobPreviewLimit bytes with Truncated=true.
	withPartial, err := BrowseGitBlobWithOptions(ctx, f.data, f.id, commit, "large.txt", true)
	if err != nil || !withPartial.Truncated || withPartial.Binary || withPartial.Encoding != "utf-8" || withPartial.Content == nil || *withPartial.Content != largeText[:GitBlobPreviewLimit] {
		t.Fatalf("partial text preview mismatch: %#v %v", withPartial, err)
	}

	// Mid-UTF-8 cut trims incomplete trailing bytes so content stays valid UTF-8.
	utf8Res, err := BrowseGitBlobWithOptions(ctx, f.data, f.id, commit, "utf8-boundary.txt", true)
	if err != nil || !utf8Res.Truncated || utf8Res.Binary || utf8Res.Encoding != "utf-8" || utf8Res.Content == nil {
		t.Fatalf("utf8 boundary partial mismatch: %#v %v", utf8Res, err)
	}
	if !utf8.ValidString(*utf8Res.Content) || len(*utf8Res.Content) != GitBlobPreviewLimit-1 {
		t.Fatalf("expected valid trimmed utf8 len=%d, got len=%d valid=%v", GitBlobPreviewLimit-1, len(*utf8Res.Content), utf8.ValidString(*utf8Res.Content))
	}

	// Large binary detected via NUL byte in sample.
	binRes, err := BrowseGitBlobWithOptions(ctx, f.data, f.id, commit, "large.bin", true)
	if err != nil || !binRes.Binary || binRes.Encoding != "binary" || binRes.Content != nil {
		t.Fatalf("large binary preview mismatch: %#v %v", binRes, err)
	}

	// BrowseGitRaw downloads exact full bytes and rejects symlinks/paths.
	raw, err := BrowseGitRaw(ctx, f.data, f.id, commit, "large.txt")
	if err != nil || string(raw.Content) != largeText || raw.Size != int64(len(largeText)) {
		t.Fatalf("raw download mismatch: size=%d err=%v", len(raw.Content), err)
	}
	_, err = BrowseGitRaw(ctx, f.data, f.id, commit, "link.txt")
	requireBrowseError(t, err, "UNSUPPORTED_OBJECT")
	_, err = BrowseGitRaw(ctx, f.data, f.id, commit, "")
	requireBrowseError(t, err, "INVALID_PATH")
}
