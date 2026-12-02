// Package sourcesnapshot materializes a bounded, immutable Git tree as a
// deterministic archive. It never checks out a worktree or executes user code.
package sourcesnapshot

import (
	"archive/tar"
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
)

const Format = "saillet-source-tar-v1"
const MaxArchiveBytes int64 = 64 << 20
const MaxStoreBytes int64 = 512 << 20
const temporaryReservationBytes int64 = MaxArchiveBytes + 4096
const MaxTemporaryBytes int64 = 4 * temporaryReservationBytes
const MaxFileBytes int64 = 16 << 20
const MaxFiles = 10000
const MaxPathBytes = 4096

var slots = make(chan struct{}, 4)
var publishLock = make(chan struct{}, 1)
var temporaryReservations = map[string]temporaryReservation{}

type temporaryReservation struct{ root, view, archive string }

var objectID = regexp.MustCompile(`^[a-f0-9]{40}$`)
var digestID = regexp.MustCompile(`^[a-f0-9]{64}$`)
var epoch = time.Unix(0, 0).UTC()

type Spec struct{ DataDir, ProjectID, RepositoryID, CommitSHA string }
type Metadata struct {
	SHA256    string `json:"sha256"`
	SizeBytes int64  `json:"size_bytes"`
	FileCount int    `json:"file_count"`
	Format    string `json:"format"`
}

// Error deliberately omits native Git output and filesystem paths.
type Error struct{ Code, Message string }

func (e *Error) Error() string { return e.Message }
func failure(code string) error {
	messages := map[string]string{"SOURCE_INVALID_INPUT": "源码快照标识或路径无效", "SOURCE_UNSUPPORTED": "源码包含不支持的文件或路径", "SOURCE_TOO_LARGE": "源码快照超过大小或文件数量限制", "SOURCE_UNAVAILABLE": "源码读取或存储不可用", "SOURCE_CORRUPT": "源码快照校验失败"}
	return &Error{Code: code, Message: messages[code]}
}
func validateSpec(s Spec) error {
	for _, id := range []string{s.ProjectID, s.RepositoryID} {
		u, e := uuid.Parse(id)
		if e != nil || u.String() != id {
			return failure("SOURCE_INVALID_INPUT")
		}
	}
	if s.DataDir == "" || !filepath.IsAbs(s.DataDir) || !objectID.MatchString(s.CommitSHA) {
		return failure("SOURCE_INVALID_INPUT")
	}
	return nil
}
func validatePath(path string) error {
	if path == "" || len(path) > MaxPathBytes || !utf8.ValidString(path) || strings.HasPrefix(path, "/") || strings.Contains(path, "\\") {
		return failure("SOURCE_UNSUPPORTED")
	}
	for _, r := range path {
		if unicode.IsControl(r) {
			return failure("SOURCE_UNSUPPORTED")
		}
	}
	for _, part := range strings.Split(path, "/") {
		if part == "" || part == "." || part == ".." || strings.EqualFold(part, ".git") || strings.Contains(part, ":") {
			return failure("SOURCE_UNSUPPORTED")
		}
	}
	return nil
}
func archiveName(s Spec) string {
	return filepath.Join("runner-sources", s.ProjectID, s.RepositoryID, s.CommitSHA+"-v1.tar")
}
func openRoot(s Spec) (*os.Root, error) {
	if e := validateSpec(s); e != nil {
		return nil, e
	}
	info, e := os.Lstat(s.DataDir)
	if e != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, failure("SOURCE_UNAVAILABLE")
	}
	canonical, e := filepath.EvalSymlinks(s.DataDir)
	if e != nil {
		return nil, failure("SOURCE_UNAVAILABLE")
	}
	root, e := os.OpenRoot(canonical)
	if e != nil {
		return nil, failure("SOURCE_UNAVAILABLE")
	}
	return root, nil
}

// Root confines filesystem operations even if a directory is replaced between
// the explicit no-symlink checks and the final open/rename.
func directories(root *os.Root, path string, create bool) error {
	current := ""
	for _, part := range strings.Split(filepath.ToSlash(path), "/") {
		if part == "" || part == "." {
			continue
		}
		current = filepath.Join(current, part)
		info, e := root.Lstat(current)
		if errors.Is(e, os.ErrNotExist) && create {
			e = root.Mkdir(current, 0700)
			if e != nil && !errors.Is(e, os.ErrExist) {
				return failure("SOURCE_UNAVAILABLE")
			}
			info, e = root.Lstat(current)
		}
		if e != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return failure("SOURCE_UNAVAILABLE")
		}
	}
	return nil
}
func gitEnvironment(objects string) []string {
	return []string{"PATH=" + os.Getenv("PATH"), "HOME=/dev/null", "LANG=C.UTF-8", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_TERMINAL_PROMPT=0", "GIT_OPTIONAL_LOCKS=0", "GIT_NO_REPLACE_OBJECTS=1", "GIT_NO_LAZY_FETCH=1", "GIT_OBJECT_DIRECTORY=" + objects}
}
func gitCommand(ctx context.Context, view, objects string, args ...string) *exec.Cmd {
	prefix := []string{"--no-pager", "--literal-pathspecs", "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-c", "core.attributesFile=/dev/null", "-c", "protocol.allow=never", "--git-dir=" + view}
	cmd := exec.CommandContext(ctx, "git", append(prefix, args...)...)
	cmd.Env = gitEnvironment(objects)
	cmd.Stderr = io.Discard
	return cmd
}

type limitedWriter struct {
	writer    io.Writer
	remaining int64
}

func (w *limitedWriter) Write(p []byte) (int, error) {
	if int64(len(p)) > w.remaining {
		return 0, failure("SOURCE_TOO_LARGE")
	}
	n, e := w.writer.Write(p)
	w.remaining -= int64(n)
	return n, e
}
func gitOutput(ctx context.Context, view, objects string, limit int64, args ...string) ([]byte, error) {
	cmd := gitCommand(ctx, view, objects, args...)
	var b bytes.Buffer
	w := &limitedWriter{writer: &b, remaining: limit}
	cmd.Stdout = w
	if e := cmd.Run(); e != nil {
		var sourceErr *Error
		if errors.As(e, &sourceErr) {
			return nil, e
		}
		return nil, failure("SOURCE_UNAVAILABLE")
	}
	return b.Bytes(), nil
}

type entry struct {
	name, oid  string
	size, mode int64
}

func parseTree(raw []byte) ([]entry, error) {
	entries := []entry{}
	var paths ArchivePathBudget
	var total int64
	for _, item := range bytes.Split(raw, []byte{0}) {
		if len(item) == 0 {
			continue
		}
		header, name, ok := bytes.Cut(item, []byte{'\t'})
		fields := strings.Fields(string(header))
		if !ok || len(fields) != 4 {
			return nil, failure("SOURCE_CORRUPT")
		}
		if fields[1] != "blob" || (fields[0] != "100644" && fields[0] != "100755") {
			return nil, failure("SOURCE_UNSUPPORTED")
		}
		if e := paths.Add(string(name)); e != nil {
			return nil, e
		}
		if !objectID.MatchString(fields[2]) {
			return nil, failure("SOURCE_CORRUPT")
		}
		size, e := strconv.ParseInt(fields[3], 10, 64)
		if e != nil || size < 0 {
			return nil, failure("SOURCE_CORRUPT")
		}
		if size > MaxFileBytes {
			return nil, failure("SOURCE_TOO_LARGE")
		}
		total += size
		if total > MaxArchiveBytes || len(entries) >= MaxFiles {
			return nil, failure("SOURCE_TOO_LARGE")
		}
		mode := int64(0644)
		if fields[0] == "100755" {
			mode = 0755
		}
		entries = append(entries, entry{name: string(name), oid: fields[2], size: size, mode: mode})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].name < entries[j].name })
	for i := 1; i < len(entries); i++ {
		if entries[i-1].name == entries[i].name || strings.HasPrefix(entries[i].name, entries[i-1].name+"/") {
			return nil, failure("SOURCE_CORRUPT")
		}
	}
	return entries, nil
}
func checkObjects(ctx context.Context, root *os.Root, repo string) error {
	if e := directories(root, filepath.Join(repo, "objects"), false); e != nil {
		return e
	}
	// Native Git honors alternates inside its object directory. A snapshot must
	// never follow one into another repository or outside server-managed data.
	if _, e := root.Lstat(filepath.Join(repo, "objects", "info", "alternates")); !errors.Is(e, os.ErrNotExist) {
		return failure("SOURCE_UNSUPPORTED")
	}
	var count int
	e := filepath.WalkDir(filepath.Join(root.Name(), repo, "objects"), func(_ string, d os.DirEntry, e error) error {
		if e != nil {
			return failure("SOURCE_UNAVAILABLE")
		}
		if ctx.Err() != nil {
			return failure("SOURCE_UNAVAILABLE")
		}
		count++
		if count > 1000000 {
			return failure("SOURCE_TOO_LARGE")
		}
		if d.Type()&os.ModeSymlink != 0 {
			return failure("SOURCE_UNSUPPORTED")
		}
		if !d.IsDir() && !d.Type().IsRegular() {
			return failure("SOURCE_UNSUPPORTED")
		}
		return nil
	})
	if e != nil {
		var se *Error
		if errors.As(e, &se) {
			return e
		}
		return failure("SOURCE_UNAVAILABLE")
	}
	return nil
}
func writeArchive(ctx context.Context, view, objects string, entries []entry, dst io.Writer) error {
	cmd := gitCommand(ctx, view, objects, "cat-file", "--batch")
	stdin, e := cmd.StdinPipe()
	if e != nil {
		return failure("SOURCE_UNAVAILABLE")
	}
	stdout, e := cmd.StdoutPipe()
	if e != nil {
		stdin.Close()
		return failure("SOURCE_UNAVAILABLE")
	}
	if e = cmd.Start(); e != nil {
		stdin.Close()
		return failure("SOURCE_UNAVAILABLE")
	}
	finished := false
	defer func() {
		stdin.Close()
		if !finished {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	reader := bufio.NewReaderSize(stdout, 65536)
	tw := tar.NewWriter(dst)
	for _, item := range entries {
		if ctx.Err() != nil {
			return failure("SOURCE_UNAVAILABLE")
		}
		if _, e = io.WriteString(stdin, item.oid+"\n"); e != nil {
			return failure("SOURCE_UNAVAILABLE")
		}
		header, e := reader.ReadString('\n')
		if e != nil || len(header) > 128 {
			return failure("SOURCE_CORRUPT")
		}
		expected := item.oid + " blob " + strconv.FormatInt(item.size, 10) + "\n"
		if header != expected {
			return failure("SOURCE_CORRUPT")
		}
		if e = tw.WriteHeader(&tar.Header{Name: item.name, Mode: item.mode, Size: item.size, Typeflag: tar.TypeReg, ModTime: epoch, Format: tar.FormatPAX}); e != nil {
			return normalize(e)
		}
		if _, e = io.CopyN(tw, reader, item.size); e != nil {
			return normalize(e)
		}
		end, e := reader.ReadByte()
		if e != nil || end != '\n' {
			return failure("SOURCE_CORRUPT")
		}
	}
	if e = tw.Close(); e != nil {
		return normalize(e)
	}
	_ = stdin.Close()
	if e = cmd.Wait(); e != nil {
		return failure("SOURCE_UNAVAILABLE")
	}
	finished = true
	return nil
}
func normalize(e error) error {
	var se *Error
	if errors.As(e, &se) {
		return e
	}
	return failure("SOURCE_UNAVAILABLE")
}

// Materialize always derives the expected bytes from the fixed commit. An
// existing cache file is compared with that fresh result, never trusted as the
// authority for a new snapshot metadata record.
func Materialize(ctx context.Context, s Spec) (Metadata, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	select {
	case slots <- struct{}{}:
		defer func() { <-slots }()
	case <-ctx.Done():
		return Metadata{}, failure("SOURCE_UNAVAILABLE")
	}
	root, e := openRoot(s)
	if e != nil {
		return Metadata{}, e
	}
	defer root.Close()
	repo := filepath.Join("git", "repos", s.RepositoryID+".git")
	if e = directories(root, repo, false); e != nil {
		return Metadata{}, e
	}
	if e = checkObjects(ctx, root, repo); e != nil {
		return Metadata{}, e
	}
	output := archiveName(s)
	dir := filepath.Dir(output)
	if e = directories(root, dir, true); e != nil {
		return Metadata{}, e
	}
	if e = directories(root, "runner-source-tmp", true); e != nil {
		return Metadata{}, e
	}
	reservation, e := reserveTemporary(ctx, root)
	if e != nil {
		return Metadata{}, e
	}
	defer releaseTemporary(root, reservation)
	viewRel := reservation.view
	if e = root.Mkdir(viewRel, 0700); e != nil {
		return Metadata{}, failure("SOURCE_UNAVAILABLE")
	}

	for name, body := range map[string]string{"HEAD": "ref: refs/heads/unused\n", "config": "[core]\nrepositoryformatversion = 0\nbare = true\n"} {
		f, err := root.OpenFile(filepath.Join(viewRel, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return Metadata{}, failure("SOURCE_UNAVAILABLE")
		}
		_, err = f.WriteString(body)
		closeErr := f.Close()
		if err != nil || closeErr != nil {
			return Metadata{}, failure("SOURCE_UNAVAILABLE")
		}
	}
	if e = root.Mkdir(filepath.Join(viewRel, "refs"), 0700); e != nil {
		return Metadata{}, failure("SOURCE_UNAVAILABLE")
	}
	objects := filepath.Join(root.Name(), repo, "objects")
	view := filepath.Join(root.Name(), viewRel)
	kind, e := gitOutput(ctx, view, objects, 128, "cat-file", "-t", s.CommitSHA)
	if e != nil {
		return Metadata{}, e
	}
	if string(kind) != "commit\n" {
		return Metadata{}, failure("SOURCE_INVALID_INPUT")
	}
	raw, e := gitOutput(ctx, view, objects, 16<<20, "ls-tree", "-r", "-z", "-l", "--full-tree", s.CommitSHA, "--")
	if e != nil {
		return Metadata{}, e
	}
	entries, e := parseTree(raw)
	if e != nil {
		return Metadata{}, e
	}
	temp := reservation.archive
	f, e := root.OpenFile(temp, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return Metadata{}, failure("SOURCE_UNAVAILABLE")
	}

	digest := sha256.New()
	bounded := &limitedWriter{writer: io.MultiWriter(f, digest), remaining: MaxArchiveBytes}
	e = writeArchive(ctx, view, objects, entries, bounded)
	if e == nil {
		e = f.Sync()
	}
	closeErr := f.Close()
	if e != nil {
		return Metadata{}, normalize(e)
	}
	if closeErr != nil {
		return Metadata{}, failure("SOURCE_UNAVAILABLE")
	}
	metadata := Metadata{SHA256: hex.EncodeToString(digest.Sum(nil)), SizeBytes: MaxArchiveBytes - bounded.remaining, FileCount: len(entries), Format: Format}
	select {
	case publishLock <- struct{}{}:
		defer func() { <-publishLock }()
	case <-ctx.Done():
		return Metadata{}, failure("SOURCE_UNAVAILABLE")
	}
	existing, e := openVerified(ctx, root, output, metadata)
	if e == nil {
		existing.Close()
		return metadata, nil
	}
	if _, statErr := root.Lstat(output); !errors.Is(statErr, os.ErrNotExist) {
		return Metadata{}, e
	}
	if e = checkStoreCapacity(ctx, root, metadata.SizeBytes); e != nil {
		return Metadata{}, e
	}
	if e = root.Rename(temp, output); e != nil {
		return Metadata{}, failure("SOURCE_UNAVAILABLE")
	}
	verified, e := openVerified(ctx, root, output, metadata)
	if e != nil {
		return Metadata{}, e
	}
	verified.Close()
	return metadata, nil
}

// Open returns an already-open, rewound descriptor after checking the bytes and
// archive structure against trusted metadata. Callers must close it and enforce
// current authorization throughout any subsequent transfer.
func Open(ctx context.Context, s Spec, expected Metadata) (*os.File, error) {
	root, e := openRoot(s)
	if e != nil {
		return nil, e
	}
	defer root.Close()
	name := archiveName(s)
	if e = directories(root, filepath.Dir(name), false); e != nil {
		return nil, e
	}
	return openVerified(ctx, root, name, expected)
}

type contextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if e := r.ctx.Err(); e != nil {
		return 0, e
	}
	return r.reader.Read(p)
}
func openVerified(ctx context.Context, root *os.Root, name string, m Metadata) (*os.File, error) {
	if m.Format != Format || !digestID.MatchString(m.SHA256) || m.SizeBytes < 1024 || m.SizeBytes > MaxArchiveBytes || m.FileCount < 0 || m.FileCount > MaxFiles {
		return nil, failure("SOURCE_CORRUPT")
	}
	info, e := root.Lstat(name)
	if e != nil {
		return nil, failure("SOURCE_UNAVAILABLE")
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, failure("SOURCE_CORRUPT")
	}
	f, e := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if e != nil {
		return nil, failure("SOURCE_UNAVAILABLE")
	}
	keep := false
	defer func() {
		if !keep {
			f.Close()
		}
	}()
	info, e = f.Stat()
	if e != nil || !info.Mode().IsRegular() || info.Size() != m.SizeBytes {
		return nil, failure("SOURCE_CORRUPT")
	}
	digest := sha256.New()
	if _, e = io.Copy(digest, contextReader{ctx: ctx, reader: f}); e != nil {
		return nil, failure("SOURCE_UNAVAILABLE")
	}
	if hex.EncodeToString(digest.Sum(nil)) != m.SHA256 {
		return nil, failure("SOURCE_CORRUPT")
	}
	if _, e = f.Seek(0, io.SeekStart); e != nil {
		return nil, failure("SOURCE_UNAVAILABLE")
	}
	tr := tar.NewReader(contextReader{ctx: ctx, reader: f})
	count := 0
	previous := ""
	for {
		header, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, failure("SOURCE_CORRUPT")
		}
		if validatePath(header.Name) != nil || header.Typeflag != tar.TypeReg || (header.Mode != 0644 && header.Mode != 0755) || header.Uid != 0 || header.Gid != 0 || header.Uname != "" || header.Gname != "" || header.Linkname != "" || !header.ModTime.Equal(epoch) || !header.AccessTime.IsZero() || !header.ChangeTime.IsZero() || header.Size < 0 || header.Size > MaxFileBytes || len(header.Xattrs) != 0 {
			return nil, failure("SOURCE_CORRUPT")
		}
		for key, value := range header.PAXRecords {
			if key != "path" || value != header.Name {
				return nil, failure("SOURCE_CORRUPT")
			}
		}
		if previous != "" && (header.Name <= previous || strings.HasPrefix(header.Name, previous+"/")) {
			return nil, failure("SOURCE_CORRUPT")
		}
		previous = header.Name
		count++
		if count > MaxFiles {
			return nil, failure("SOURCE_CORRUPT")
		}
		if _, err = io.Copy(io.Discard, tr); err != nil {
			return nil, failure("SOURCE_CORRUPT")
		}
	}
	if count != m.FileCount {
		return nil, failure("SOURCE_CORRUPT")
	}
	if _, e = f.Seek(0, io.SeekStart); e != nil {
		return nil, failure("SOURCE_UNAVAILABLE")
	}
	keep = true
	return f, nil
}

// Published bytes are capped separately from the at-most-four bounded temporary
// archives. No historical source snapshot is evicted implicitly.
func checkStoreCapacity(ctx context.Context, root *os.Root, additional int64) error {
	var total int64
	var count int
	err := fs.WalkDir(root.FS(), "runner-sources", func(_ string, d fs.DirEntry, e error) error {
		if e != nil || ctx.Err() != nil {
			return failure("SOURCE_UNAVAILABLE")
		}
		count++
		if count > 1000000 {
			return failure("SOURCE_TOO_LARGE")
		}
		if d.Type()&os.ModeSymlink != 0 || (!d.IsDir() && !d.Type().IsRegular()) {
			return failure("SOURCE_CORRUPT")
		}
		if !d.IsDir() {
			info, e := d.Info()
			if e != nil || !info.Mode().IsRegular() {
				return failure("SOURCE_CORRUPT")
			}
			if info.Size() > MaxStoreBytes-additional-total {
				return failure("SOURCE_TOO_LARGE")
			}
			total += info.Size()
			if total > MaxStoreBytes-additional {
				return failure("SOURCE_TOO_LARGE")
			}
		}
		return nil
	})
	if err != nil {
		return normalize(err)
	}
	return nil
}

func reserveTemporary(ctx context.Context, root *os.Root) (temporaryReservation, error) {
	select {
	case publishLock <- struct{}{}:
		defer func() { <-publishLock }()
	case <-ctx.Done():
		return temporaryReservation{}, failure("SOURCE_UNAVAILABLE")
	}
	var total int64
	active := map[string]bool{}
	for _, r := range temporaryReservations {
		if r.root == root.Name() {
			total += temporaryReservationBytes
			active[r.view] = true
			active[r.archive] = true
		}
	}
	var count int
	err := fs.WalkDir(root.FS(), "runner-source-tmp", func(path string, d fs.DirEntry, e error) error {
		if e != nil || ctx.Err() != nil {
			return failure("SOURCE_UNAVAILABLE")
		}
		count++
		if count > 1000000 {
			return failure("SOURCE_TOO_LARGE")
		}
		if active[path] {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 || (!d.IsDir() && !d.Type().IsRegular()) {
			return failure("SOURCE_CORRUPT")
		}
		if !d.IsDir() {
			info, e := d.Info()
			if e != nil || !info.Mode().IsRegular() {
				return failure("SOURCE_CORRUPT")
			}
			if info.Size() > MaxTemporaryBytes-temporaryReservationBytes-total {
				return failure("SOURCE_TOO_LARGE")
			}
			total += info.Size()
			if total > MaxTemporaryBytes-temporaryReservationBytes {
				return failure("SOURCE_TOO_LARGE")
			}
		}
		return nil
	})
	if err != nil {
		return temporaryReservation{}, normalize(err)
	}
	if total > MaxTemporaryBytes-temporaryReservationBytes {
		return temporaryReservation{}, failure("SOURCE_TOO_LARGE")
	}
	id := uuid.NewString()
	r := temporaryReservation{root: root.Name(), view: filepath.Join("runner-source-tmp", ".git-read-"+id), archive: filepath.Join("runner-source-tmp", ".source-"+id)}
	temporaryReservations[id] = r
	return r, nil
}
func releaseTemporary(root *os.Root, r temporaryReservation) {
	// Cleanup precedes releasing the reservation, so its bytes are never omitted
	// while another worker counts stale files and active reservations.
	_ = root.Remove(r.archive)
	_ = root.RemoveAll(r.view)
	publishLock <- struct{}{}
	defer func() { <-publishLock }()
	for id, existing := range temporaryReservations {
		if existing == r {
			delete(temporaryReservations, id)
			break
		}
	}
}
