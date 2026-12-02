package runnerwork

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
	"saillet/internal/domain"
	"saillet/internal/sourcesnapshot"
)

func validateSnapshot(m domain.RunnerSourceSnapshot) error {
	for _, id := range []string{m.ID, m.ProjectID, m.RunID, m.JobID, m.LeaseID, m.RunnerID, m.RepositoryID, m.PipelineVersionID} {
		if !canonicalID(id) {
			return fail("WORK_SOURCE_INVALID")
		}
	}
	if m.Status != "ready" || m.Format != sourcesnapshot.Format || !hex40.MatchString(m.CommitSHA) || !hex64.MatchString(m.SHA256) || !hex64.MatchString(m.InputHash) || !hex64.MatchString(m.RunInputHash) || !hex64.MatchString(m.DefinitionHash) || m.SizeBytes < 1024 || m.SizeBytes > sourcesnapshot.MaxArchiveBytes || m.SizeBytes%512 != 0 || m.FileCount < 0 || m.FileCount > sourcesnapshot.MaxFiles || m.Attempt < 1 || m.Generation < 1 {
		return fail("WORK_SOURCE_INVALID")
	}
	return nil
}
func taskPath(m domain.RunnerSourceSnapshot) string { return filepath.Join("tasks", m.LeaseID) }
func archivePath(m domain.RunnerSourceSnapshot) string {
	return filepath.Join(taskPath(m), "source.tar")
}
func sourcePath(m domain.RunnerSourceSnapshot) string { return filepath.Join(taskPath(m), "source") }
func (s *Store) directories(path string, create bool) error {
	current := ""
	for _, part := range strings.Split(filepath.ToSlash(path), "/") {
		if part == "" || part == "." {
			continue
		}
		if part == ".." {
			return fail("WORK_INVALID")
		}
		current = filepath.Join(current, part)
		info, e := s.root.Lstat(current)
		if errors.Is(e, os.ErrNotExist) && create {
			if e = s.root.Mkdir(current, 0700); e != nil && !errors.Is(e, os.ErrExist) {
				return fail("WORK_UNAVAILABLE")
			}
			info, e = s.root.Lstat(current)
			if e == nil {
				if e = syncDir(s.root, filepath.Dir(current)); e != nil {
					return e
				}
			}
		}
		if e != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || !owned(info) || info.Mode().Perm() != 0700 {
			return fail("WORK_INVALID")
		}
	}
	return nil
}
func (s *Store) task(ctx context.Context, m domain.RunnerSourceSnapshot, create bool) error {
	if e := validateSnapshot(m); e != nil {
		return e
	}
	if e := s.capacity(ctx, 0); e != nil {
		return e
	}
	if e := s.directories(taskPath(m), create); e != nil {
		return e
	}
	name := filepath.Join(taskPath(m), "snapshot.json")
	raw, e := json.Marshal(m)
	if e != nil {
		return fail("WORK_SOURCE_INVALID")
	}
	existing, e := readPrivate(s.root, name, maxJournalBytes)
	if e == nil {
		if !bytes.Equal(existing, raw) {
			return fail("WORK_SOURCE_INVALID")
		}
		return nil
	}
	if !errors.Is(e, os.ErrNotExist) || !create {
		return fail("WORK_SOURCE_INVALID")
	}
	if e = s.capacity(ctx, int64(len(raw))); e != nil {
		return e
	}
	temp := filepath.Join(taskPath(m), ".snapshot-"+uuid.NewString())
	f, e := s.root.OpenFile(temp, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return fail("WORK_UNAVAILABLE")
	}
	defer s.root.Remove(temp)
	_, e = f.Write(raw)
	if e == nil {
		e = f.Sync()
	}
	closeErr := f.Close()
	if e != nil || closeErr != nil {
		return fail("WORK_UNAVAILABLE")
	}
	if _, e = s.root.Lstat(name); !errors.Is(e, os.ErrNotExist) {
		return fail("WORK_SOURCE_INVALID")
	}
	if e = s.root.Rename(temp, name); e != nil {
		return fail("WORK_UNAVAILABLE")
	}
	return syncDir(s.root, taskPath(m))
}
func (s *Store) openArchive(m domain.RunnerSourceSnapshot, write, create bool) (*os.File, error) {
	name := archivePath(m)
	info, e := s.root.Lstat(name)
	if e == nil && !regular(info, true) {
		return nil, fail("WORK_SOURCE_INVALID")
	}
	if e != nil && !(create && errors.Is(e, os.ErrNotExist)) {
		return nil, fail("WORK_SOURCE_INVALID")
	}
	flags := os.O_RDONLY | syscall.O_NOFOLLOW
	if write {
		flags = os.O_RDWR | syscall.O_NOFOLLOW
	}
	if create {
		flags |= os.O_CREATE
	}
	f, e := s.root.OpenFile(name, flags, 0600)
	if e != nil {
		return nil, fail("WORK_UNAVAILABLE")
	}
	info, e = f.Stat()
	if e != nil || !regular(info, true) || info.Size() > m.SizeBytes {
		f.Close()
		return nil, fail("WORK_SOURCE_INVALID")
	}
	return f, nil
}

// BeginArchive discards only an uncheckpointed tail of this already bound task.
// A checkpoint beyond the existing file is rejected instead of manufacturing bytes.
func (s *Store) BeginArchive(ctx context.Context, m domain.RunnerSourceSnapshot, checkpointOffset int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.usable(); e != nil {
		return e
	}
	if checkpointOffset < 0 || checkpointOffset > m.SizeBytes {
		return fail("WORK_SOURCE_INVALID")
	}
	if e := s.task(ctx, m, true); e != nil {
		return e
	}
	f, e := s.openArchive(m, true, true)
	if e != nil {
		return e
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil || info.Size() < checkpointOffset {
		return fail("WORK_SOURCE_INVALID")
	}
	if e = f.Truncate(checkpointOffset); e != nil {
		return fail("WORK_UNAVAILABLE")
	}
	if e = f.Sync(); e != nil {
		return fail("WORK_UNAVAILABLE")
	}
	return syncDir(s.root, taskPath(m))
}
func (s *Store) WriteChunk(ctx context.Context, m domain.RunnerSourceSnapshot, offset int64, data []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.usable(); e != nil {
		return e
	}
	if len(data) < 1 || len(data) > 1<<20 || offset < 0 || int64(len(data)) > m.SizeBytes-offset {
		return fail("WORK_SOURCE_INVALID")
	}
	if e := s.task(ctx, m, false); e != nil {
		return e
	}
	if e := s.capacity(ctx, int64(len(data))); e != nil {
		return e
	}
	f, e := s.openArchive(m, true, false)
	if e != nil {
		return e
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil || info.Size() != offset {
		return fail("WORK_SOURCE_INVALID")
	}
	if ctx.Err() != nil {
		return fail("WORK_INTERRUPTED")
	}
	n, e := f.WriteAt(data, offset)
	if e != nil || n != len(data) {
		return fail("WORK_UNAVAILABLE")
	}
	if e = f.Sync(); e != nil {
		return fail("WORK_UNAVAILABLE")
	}
	return nil
}

type sourceEntry struct {
	name               string
	size, mode, offset int64
	hash               string
}
type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if r.ctx.Err() != nil {
		return 0, fail("WORK_INTERRUPTED")
	}
	return r.r.Read(p)
}
func safeName(name string) bool {
	if name == "" || len(name) > sourcesnapshot.MaxPathBytes || !utf8.ValidString(name) || strings.HasPrefix(name, "/") || strings.Contains(name, "\\") {
		return false
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return false
		}
	}
	for _, part := range strings.Split(name, "/") {
		if part == "" || part == "." || part == ".." || strings.EqualFold(part, ".git") || strings.Contains(part, ":") {
			return false
		}
	}
	return true
}
func validateHeader(h *tar.Header) bool {
	if !safeName(h.Name) || h.Typeflag != tar.TypeReg || (h.Mode != 0644 && h.Mode != 0755) || h.Uid != 0 || h.Gid != 0 || h.Uname != "" || h.Gname != "" || h.Linkname != "" || !h.ModTime.Equal(time.Unix(0, 0).UTC()) || !h.AccessTime.IsZero() || !h.ChangeTime.IsZero() || h.Size < 0 || h.Size > sourcesnapshot.MaxFileBytes || h.Devmajor != 0 || h.Devminor != 0 || len(h.Xattrs) != 0 || (h.Format != tar.FormatUSTAR && h.Format != tar.FormatPAX) {
		return false
	}
	for k, v := range h.PAXRecords {
		if k != "path" || v != h.Name {
			return false
		}
	}
	return true
}

func manifest(ctx context.Context, f *os.File, m domain.RunnerSourceSnapshot) ([]sourceEntry, error) {
	info, e := f.Stat()
	if e != nil || info.Size() != m.SizeBytes {
		return nil, fail("WORK_SOURCE_INVALID")
	}
	if _, e = f.Seek(0, io.SeekStart); e != nil {
		return nil, fail("WORK_UNAVAILABLE")
	}
	digest := sha256.New()
	if _, e = io.Copy(digest, contextReader{ctx, f}); e != nil {
		if ctx.Err() != nil {
			return nil, fail("WORK_INTERRUPTED")
		}
		return nil, fail("WORK_SOURCE_INVALID")
	}
	if hex.EncodeToString(digest.Sum(nil)) != m.SHA256 {
		return nil, fail("WORK_SOURCE_INVALID")
	}
	if _, e = f.Seek(0, io.SeekStart); e != nil {
		return nil, fail("WORK_UNAVAILABLE")
	}
	entries := []sourceEntry{}
	files := map[string]bool{}
	parents := map[string]bool{}
	var pathBudget sourcesnapshot.ArchivePathBudget
	previous := ""
	var total int64
	var lastEnd int64
	var lastSize int64
	tr := tar.NewReader(contextReader{ctx, f})
	for {
		h, e := tr.Next()
		if errors.Is(e, io.EOF) {
			position, err := f.Seek(0, io.SeekCurrent)
			pad := (512 - lastSize%512) % 512
			if err != nil || position != m.SizeBytes || position-lastEnd < 1024+pad {
				return nil, fail("WORK_SOURCE_INVALID")
			}
			break
		}
		if e != nil || !validateHeader(h) {
			if ctx.Err() != nil {
				return nil, fail("WORK_INTERRUPTED")
			}
			return nil, fail("WORK_SOURCE_INVALID")
		}
		if pathBudget.Add(h.Name) != nil {
			return nil, fail("WORK_SOURCE_INVALID")
		}
		if previous != "" && h.Name <= previous {
			return nil, fail("WORK_SOURCE_INVALID")
		}
		previous = h.Name
		if files[h.Name] || parents[h.Name] {
			return nil, fail("WORK_SOURCE_INVALID")
		}
		for p := filepath.ToSlash(filepath.Dir(h.Name)); p != "."; p = filepath.ToSlash(filepath.Dir(p)) {
			if files[p] {
				return nil, fail("WORK_SOURCE_INVALID")
			}
			parents[p] = true
		}
		files[h.Name] = true
		total += h.Size
		if total > sourcesnapshot.MaxArchiveBytes || len(entries) >= sourcesnapshot.MaxFiles {
			return nil, fail("WORK_SOURCE_INVALID")
		}
		offset, e := f.Seek(0, io.SeekCurrent)
		if e != nil {
			return nil, fail("WORK_UNAVAILABLE")
		}
		hash := sha256.New()
		if _, e = io.Copy(hash, tr); e != nil {
			if ctx.Err() != nil {
				return nil, fail("WORK_INTERRUPTED")
			}
			return nil, fail("WORK_SOURCE_INVALID")
		}
		entries = append(entries, sourceEntry{name: h.Name, size: h.Size, mode: h.Mode, offset: offset, hash: hex.EncodeToString(hash.Sum(nil))})
		lastEnd, e = f.Seek(0, io.SeekCurrent)
		if e != nil {
			return nil, fail("WORK_UNAVAILABLE")
		}
		lastSize = h.Size
	}
	if len(entries) != m.FileCount {
		return nil, fail("WORK_SOURCE_INVALID")
	}
	return entries, nil
}
func (s *Store) verifyTree(ctx context.Context, m domain.RunnerSourceSnapshot, entries []sourceEntry) (string, error) {
	source := sourcePath(m)
	if e := s.directories(source, false); e != nil {
		return "", fail("WORK_SOURCE_INVALID")
	}
	expected := map[string]sourceEntry{}
	dirs := map[string]bool{source: true}
	for _, item := range entries {
		full := filepath.Join(source, filepath.FromSlash(item.name))
		expected[full] = item
		for p := filepath.Dir(full); p != source; p = filepath.Dir(p) {
			dirs[p] = true
		}
	}
	visited := 0
	e := fs.WalkDir(s.root.FS(), source, func(name string, d fs.DirEntry, e error) error {
		if e != nil || ctx.Err() != nil {
			return fail("WORK_SOURCE_INVALID")
		}
		info, e := d.Info()
		if e != nil || !owned(info) || d.Type()&os.ModeSymlink != 0 {
			return fail("WORK_SOURCE_INVALID")
		}
		if info.IsDir() {
			if !dirs[name] || info.Mode().Perm() != 0700 {
				return fail("WORK_SOURCE_INVALID")
			}
			return nil
		}
		item, ok := expected[name]
		if !ok || !info.Mode().IsRegular() || !singleLink(info) || info.Size() != item.size || int64(info.Mode().Perm()) != item.mode {
			return fail("WORK_SOURCE_INVALID")
		}
		f, e := s.root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
		if e != nil {
			return fail("WORK_SOURCE_INVALID")
		}
		defer f.Close()
		info, e = f.Stat()
		if e != nil || !info.Mode().IsRegular() || !singleLink(info) || info.Size() != item.size || int64(info.Mode().Perm()) != item.mode {
			return fail("WORK_SOURCE_INVALID")
		}
		hash := sha256.New()
		n, e := io.Copy(hash, contextReader{ctx, io.LimitReader(f, item.size+1)})
		if e != nil || n != item.size || hex.EncodeToString(hash.Sum(nil)) != item.hash {
			return fail("WORK_SOURCE_INVALID")
		}
		visited++
		return nil
	})
	if e != nil || visited != len(entries) {
		if ctx.Err() != nil {
			return "", fail("WORK_INTERRUPTED")
		}
		return "", fail("WORK_SOURCE_INVALID")
	}
	return filepath.ToSlash(source), nil
}
func (s *Store) verifiedArchive(ctx context.Context, m domain.RunnerSourceSnapshot) (*os.File, []sourceEntry, error) {
	if e := s.task(ctx, m, false); e != nil {
		return nil, nil, e
	}
	f, e := s.openArchive(m, false, false)
	if e != nil {
		return nil, nil, e
	}
	entries, e := manifest(ctx, f, m)
	if e != nil {
		f.Close()
		return nil, nil, e
	}
	return f, entries, nil
}

// OpenVerifiedArchive returns a read-only descriptor after validating the entire
// producer archive. The caller must close it while the workspace remains open.
func (s *Store) OpenVerifiedArchive(ctx context.Context, m domain.RunnerSourceSnapshot) (*os.File, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.usable(); e != nil {
		return nil, e
	}
	f, _, e := s.verifiedArchive(ctx, m)
	return f, e
}

// Materialize first verifies the entire archive. It creates only new files in a
// private staging tree, then publishes with one rename. Existing trees must match.
func (s *Store) Materialize(ctx context.Context, m domain.RunnerSourceSnapshot) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.usable(); e != nil {
		return "", e
	}
	f, entries, e := s.verifiedArchive(ctx, m)
	if e != nil {
		return "", e
	}
	defer f.Close()
	if _, e = s.root.Lstat(sourcePath(m)); e == nil {
		return s.verifyTree(ctx, m, entries)
	} else if !errors.Is(e, os.ErrNotExist) {
		return "", fail("WORK_SOURCE_INVALID")
	}
	var growth int64
	for _, item := range entries {
		growth += item.size
	}
	if e = s.capacity(ctx, growth); e != nil {
		return "", e
	}
	stage := filepath.Join(taskPath(m), ".source-staging-"+uuid.NewString())
	if e = s.root.Mkdir(stage, 0700); e != nil {
		return "", fail("WORK_UNAVAILABLE")
	}
	published := false
	defer func() {
		if !published {
			s.root.RemoveAll(stage)
		}
	}()
	for _, item := range entries {
		if ctx.Err() != nil {
			return "", fail("WORK_INTERRUPTED")
		}
		path := filepath.Join(stage, filepath.FromSlash(item.name))
		if e = s.directories(filepath.Dir(path), true); e != nil {
			return "", e
		}
		out, e := s.root.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0600)
		if e != nil {
			return "", fail("WORK_SOURCE_INVALID")
		}
		_, e = io.CopyN(out, contextReader{ctx, io.NewSectionReader(f, item.offset, item.size)}, item.size)
		if e == nil {
			e = out.Chmod(os.FileMode(item.mode))
		}
		if e == nil {
			e = out.Sync()
		}
		closeErr := out.Close()
		if e != nil || closeErr != nil {
			return "", fail("WORK_UNAVAILABLE")
		}
	}
	var dirs []string
	e = fs.WalkDir(s.root.FS(), stage, func(path string, d fs.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if d.IsDir() {
			dirs = append(dirs, path)
		}
		return nil
	})
	if e != nil {
		return "", fail("WORK_UNAVAILABLE")
	}
	for i := len(dirs) - 1; i >= 0; i-- {
		if e = syncDir(s.root, dirs[i]); e != nil {
			return "", e
		}
	}
	if _, e = s.root.Lstat(sourcePath(m)); !errors.Is(e, os.ErrNotExist) {
		return "", fail("WORK_SOURCE_INVALID")
	}
	if e = s.root.Rename(stage, sourcePath(m)); e != nil {
		return "", fail("WORK_UNAVAILABLE")
	}
	published = true
	if e = syncDir(s.root, taskPath(m)); e != nil {
		return "", e
	}
	return s.verifyTree(ctx, m, entries)
}
func (s *Store) VerifyMaterialized(ctx context.Context, m domain.RunnerSourceSnapshot) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.usable(); e != nil {
		return "", e
	}
	f, entries, e := s.verifiedArchive(ctx, m)
	if e != nil {
		return "", e
	}
	defer f.Close()
	return s.verifyTree(ctx, m, entries)
}
