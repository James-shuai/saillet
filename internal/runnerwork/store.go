// Package runnerwork owns a private, locked Runner workspace. It only verifies
// and materializes source files; no file in the workspace is ever executed.
package runnerwork

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"

	"github.com/google/uuid"
	"saillet/internal/domain"
	"saillet/internal/runnerbuildinput"
	"saillet/internal/sourcesnapshot"
)

const Version = 1
const MarkerName = ".saillet-runner-work"
const markerBody = "saillet-runner-work-v1\n"
const MaxWorkBytes int64 = 256 << 20
const maxJournalBytes int64 = 128 << 10

// Journal records recovery facts, never an authorization credential. Timestamps
// are local observations; the server remains authoritative for lease validity.
type Journal struct {
	Version              int                          `json:"version"`
	Mode                 string                       `json:"mode,omitempty"`
	Origin               string                       `json:"origin"`
	RunnerID             string                       `json:"runner_id"`
	ProjectID            string                       `json:"project_id"`
	PoolID               string                       `json:"pool_id"`
	Architecture         string                       `json:"architecture"`
	CompleteCheckout     bool                         `json:"complete_checkout"`
	CompleteOperationID  string                       `json:"complete_operation_id"`
	FreeSlots            int                          `json:"free_slots"`
	ClaimOperationID     string                       `json:"claim_operation_id"`
	PrepareOperationID   string                       `json:"prepare_operation_id"`
	HeartbeatOperationID string                       `json:"heartbeat_operation_id"`
	ReleaseOperationID   string                       `json:"release_operation_id"`
	Phase                string                       `json:"phase"`
	Reason               string                       `json:"reason,omitempty"`
	Lease                *domain.RunnerLease          `json:"lease,omitempty"`
	Snapshot             *domain.RunnerSourceSnapshot `json:"snapshot,omitempty"`
	BuildBinding         *domain.RunnerBuildInput     `json:"build_binding,omitempty"`
	DownloadedBytes      int64                        `json:"downloaded_bytes"`
	LastErrorCode        string                       `json:"last_error_code,omitempty"`
	CreatedAt            time.Time                    `json:"created_at"`
	UpdatedAt            time.Time                    `json:"updated_at"`
}

// Error deliberately excludes native error text, credentials and host paths.
type Error struct{ Code, Message string }

func (e *Error) Error() string { return e.Message }
func fail(code string) error {
	messages := map[string]string{
		"WORK_INVALID": "Runner 工作目录或输入无效", "WORK_UNMANAGED": "请使用空目录或已有的 Runner 专用工作目录", "WORK_LOCKED": "Runner 工作目录正在使用", "WORK_UNAVAILABLE": "Runner 工作目录暂不可用", "WORK_TOO_LARGE": "Runner 工作目录超过容量限制", "WORK_JOURNAL_INVALID": "Runner 恢复记录无效", "WORK_SOURCE_INVALID": "源码归档或工作树校验失败", "WORK_INTERRUPTED": "Runner 工作已中断",
	}
	return &Error{Code: code, Message: messages[code]}
}

type Store struct {
	mu     sync.Mutex
	root   *os.Root
	lock   *os.File
	closed bool
}

func canonicalID(v string) bool { id, e := uuid.Parse(v); return e == nil && id.String() == v }
func owned(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(stat.Uid) == os.Getuid()
}
func singleLink(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Nlink == 1
}
func regular(info os.FileInfo, private bool) bool {
	return singleLink(info) && info.Mode().IsRegular() && owned(info) && (!private || info.Mode().Perm() == 0600) && info.Mode().Perm()&0022 == 0
}
func (s *Store) usable() error {
	if s == nil || s.closed || s.root == nil {
		return fail("WORK_UNAVAILABLE")
	}
	return nil
}

// Open refuses nonempty unmanaged directories and holds a nonblocking flock
// until Close. The lock file is retained; removing it is never used to unlock.
func Open(workDir string) (*Store, error) {
	if workDir == "" {
		return nil, fail("WORK_INVALID")
	}
	abs, e := filepath.Abs(workDir)
	if e != nil || abs == string(filepath.Separator) {
		return nil, fail("WORK_INVALID")
	}
	current := string(filepath.Separator)
	for _, part := range strings.Split(strings.TrimPrefix(abs, string(filepath.Separator)), string(filepath.Separator)) {
		current = filepath.Join(current, part)
		info, e := os.Lstat(current)
		if errors.Is(e, os.ErrNotExist) {
			if e = os.Mkdir(current, 0700); e != nil && !errors.Is(e, os.ErrExist) {
				return nil, fail("WORK_UNAVAILABLE")
			}
			info, e = os.Lstat(current)
		}
		if e != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return nil, fail("WORK_INVALID")
		}
	}
	info, e := os.Lstat(abs)
	if e != nil || !owned(info) {
		return nil, fail("WORK_INVALID")
	}
	root, e := os.OpenRoot(abs)
	if e != nil {
		return nil, fail("WORK_UNAVAILABLE")
	}
	good := false
	defer func() {
		if !good {
			root.Close()
		}
	}()
	marker, e := readPrivate(root, MarkerName, 128)
	if errors.Is(e, os.ErrNotExist) {
		entries, err := fs.ReadDir(root.FS(), ".")
		if err != nil {
			return nil, fail("WORK_UNAVAILABLE")
		}
		if len(entries) != 0 {
			return nil, fail("WORK_UNMANAGED")
		}
		if err = os.Chmod(abs, 0700); err != nil {
			return nil, fail("WORK_UNAVAILABLE")
		}
		f, err := root.OpenFile(MarkerName, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0600)
		if errors.Is(err, os.ErrExist) {
			marker, e = readPrivate(root, MarkerName, 128)
		} else if err != nil {
			return nil, fail("WORK_UNAVAILABLE")
		} else {
			_, err = f.WriteString(markerBody)
			if err == nil {
				err = f.Sync()
			}
			closeErr := f.Close()
			if err != nil || closeErr != nil {
				return nil, fail("WORK_UNAVAILABLE")
			}
			marker = []byte(markerBody)
			e = nil
			if err = syncDir(root, "."); err != nil {
				return nil, err
			}
		}
	}
	if e != nil || string(marker) != markerBody {
		return nil, fail("WORK_UNMANAGED")
	}
	info, e = root.Stat(".")
	if e != nil || !owned(info) || info.Mode().Perm() != 0700 {
		return nil, fail("WORK_INVALID")
	}
	if info, e = root.Lstat(".lock"); e == nil && !regular(info, true) {
		return nil, fail("WORK_INVALID")
	} else if e != nil && !errors.Is(e, os.ErrNotExist) {
		return nil, fail("WORK_UNAVAILABLE")
	}
	lock, e := root.OpenFile(".lock", os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return nil, fail("WORK_UNAVAILABLE")
	}
	lockInfo, e := lock.Stat()
	if e != nil || !regular(lockInfo, true) {
		lock.Close()
		return nil, fail("WORK_INVALID")
	}
	if e = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		lock.Close()
		return nil, fail("WORK_LOCKED")
	}
	s := &Store{root: root, lock: lock}
	if e = s.capacity(context.Background(), 0); e != nil {
		syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
		lock.Close()
		return nil, e
	}
	good = true
	return s, nil
}
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	var e error
	if s.lock != nil {
		if syscall.Flock(int(s.lock.Fd()), syscall.LOCK_UN) != nil {
			e = fail("WORK_UNAVAILABLE")
		}
		if s.lock.Close() != nil {
			e = fail("WORK_UNAVAILABLE")
		}
	}
	if s.root != nil && s.root.Close() != nil {
		e = fail("WORK_UNAVAILABLE")
	}
	return e
}

func readPrivate(root *os.Root, name string, limit int64) ([]byte, error) {
	info, e := root.Lstat(name)
	if e != nil {
		return nil, e
	}
	if !regular(info, true) || info.Size() < 0 || info.Size() > limit {
		return nil, fail("WORK_INVALID")
	}
	f, e := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	info, e = f.Stat()
	if e != nil || !regular(info, true) || info.Size() > limit {
		return nil, fail("WORK_INVALID")
	}
	raw, e := io.ReadAll(io.LimitReader(f, limit+1))
	if e != nil || int64(len(raw)) > limit {
		return nil, fail("WORK_INVALID")
	}
	return raw, nil
}
func foldJSONName(name string) string {
	var folded strings.Builder
	for _, r := range name {
		minRune := r
		for next := unicode.SimpleFold(r); next != r; next = unicode.SimpleFold(next) {
			if next < minRune {
				minRune = next
			}
		}
		folded.WriteRune(minRune)
	}
	return folded.String()
}

func rejectDuplicateKeys(raw []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var read func(int) error
	read = func(depth int) error {
		if depth > 32 {
			return fail("WORK_JOURNAL_INVALID")
		}
		token, e := decoder.Token()
		if e != nil {
			return fail("WORK_JOURNAL_INVALID")
		}
		delim, ok := token.(json.Delim)
		if !ok {
			return nil
		}
		switch delim {
		case '{':
			seen := map[string]bool{}
			for decoder.More() {
				key, e := decoder.Token()
				name, ok := key.(string)
				if e != nil || !ok || seen[foldJSONName(name)] {
					return fail("WORK_JOURNAL_INVALID")
				}
				seen[foldJSONName(name)] = true
				if e = read(depth + 1); e != nil {
					return e
				}
			}
			end, e := decoder.Token()
			if e != nil || end != json.Delim('}') {
				return fail("WORK_JOURNAL_INVALID")
			}
		case '[':
			for decoder.More() {
				if e := read(depth + 1); e != nil {
					return e
				}
			}
			end, e := decoder.Token()
			if e != nil || end != json.Delim(']') {
				return fail("WORK_JOURNAL_INVALID")
			}
		default:
			return fail("WORK_JOURNAL_INVALID")
		}
		return nil
	}
	if e := read(0); e != nil {
		return e
	}
	if _, e := decoder.Token(); e != io.EOF {
		return fail("WORK_JOURNAL_INVALID")
	}
	return nil
}
func decodeStrict(raw []byte, value any) error {
	if e := rejectDuplicateKeys(raw); e != nil {
		return e
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if e := d.Decode(value); e != nil {
		return fail("WORK_JOURNAL_INVALID")
	}
	if d.Decode(new(any)) != io.EOF {
		return fail("WORK_JOURNAL_INVALID")
	}
	return nil
}

var codePattern = regexp.MustCompile(`^[A-Z0-9_]{0,64}$`)
var reasonPattern = regexp.MustCompile(`^[a-zA-Z0-9_]{0,128}$`)
var hex40 = regexp.MustCompile(`^[a-f0-9]{40}$`)
var hex64 = regexp.MustCompile(`^[a-f0-9]{64}$`)

func validateJournal(j *Journal) error {
	if j == nil || j.Version != Version || !canonicalID(j.RunnerID) || !canonicalID(j.ClaimOperationID) || j.DownloadedBytes < 0 || j.DownloadedBytes > sourcesnapshot.MaxArchiveBytes || !codePattern.MatchString(j.LastErrorCode) || !reasonPattern.MatchString(j.Reason) {
		return fail("WORK_JOURNAL_INVALID")
	}
	origin, e := url.Parse(j.Origin)
	if e != nil || origin.Scheme != "https" || origin.Host == "" || origin.User != nil || origin.Path != "" || origin.RawQuery != "" || origin.Fragment != "" {
		return fail("WORK_JOURNAL_INVALID")
	}
	if j.Architecture != "amd64" && j.Architecture != "arm64" {
		return fail("WORK_JOURNAL_INVALID")
	}
	if j.FreeSlots < 1 || j.FreeSlots > 8 {
		return fail("WORK_JOURNAL_INVALID")
	}
	for _, id := range []string{j.ProjectID, j.PoolID, j.PrepareOperationID, j.ReleaseOperationID, j.HeartbeatOperationID, j.CompleteOperationID} {
		if id != "" && !canonicalID(id) {
			return fail("WORK_JOURNAL_INVALID")
		}
	}
	switch j.Phase {
	case "claiming", "reserved", "downloading", "verified", "release_pending", "released", "completion_pending", "checkout_completed", "blocked", "no_work":
	default:
		return fail("WORK_JOURNAL_INVALID")
	}
	if j.Mode != "" && j.Mode != "build_input" {
		return fail("WORK_JOURNAL_INVALID")
	}
	if j.Mode == "build_input" {
		if j.CompleteCheckout || j.CompleteOperationID != "" || j.Phase == "completion_pending" || j.Phase == "checkout_completed" {
			return fail("WORK_JOURNAL_INVALID")
		}
	} else if j.BuildBinding != nil {
		return fail("WORK_JOURNAL_INVALID")
	}
	if j.Lease != nil {
		l := j.Lease
		for _, id := range []string{l.ID, l.ProjectID, l.PoolID, l.RunnerID, l.RunID, l.JobID, l.RepositoryID, l.PipelineVersionID} {
			if !canonicalID(id) {
				return fail("WORK_JOURNAL_INVALID")
			}
		}
		if l.RunnerID != j.RunnerID || l.ProjectID != j.ProjectID || l.PoolID != j.PoolID || (j.Mode == "" && l.Type != "checkout") || (j.Mode == "build_input" && (l.Type != "build" || l.Step.Type != "build")) || l.Attempt < 1 || l.Generation < 1 || !hex40.MatchString(l.CommitSHA) || !hex64.MatchString(l.InputHash) || !hex64.MatchString(l.RunInputHash) || !hex64.MatchString(l.DefinitionHash) {
			return fail("WORK_JOURNAL_INVALID")
		}
	}
	if j.Snapshot != nil {
		m := j.Snapshot
		if validateSnapshot(*m) != nil || j.Lease == nil || j.DownloadedBytes > m.SizeBytes {
			return fail("WORK_JOURNAL_INVALID")
		}
		if j.Mode == "" && (m.LeaseID != j.Lease.ID || m.ProjectID != j.ProjectID || m.RunnerID != j.RunnerID || m.RunID != j.Lease.RunID || m.JobID != j.Lease.JobID || m.RepositoryID != j.Lease.RepositoryID || m.CommitSHA != j.Lease.CommitSHA || m.Attempt != j.Lease.Attempt || m.Generation != j.Lease.Generation || m.InputHash != j.Lease.InputHash || m.RunInputHash != j.Lease.RunInputHash || m.DefinitionHash != j.Lease.DefinitionHash || m.PipelineVersionID != j.Lease.PipelineVersionID) {
			return fail("WORK_JOURNAL_INVALID")
		}
	}
	if j.Mode == "build_input" {
		if (j.Snapshot == nil) != (j.BuildBinding == nil) {
			return fail("WORK_JOURNAL_INVALID")
		}
		if b, l := j.BuildBinding, j.Lease; b != nil {
			if l == nil || runnerbuildinput.ValidateBinding(*b) != nil || !reflect.DeepEqual(*j.Snapshot, b.SourceSnapshot) || !reflect.DeepEqual(b.Step, l.Step) || b.LeaseID != l.ID || b.ProjectID != l.ProjectID || b.PoolID != l.PoolID || b.RunnerID != l.RunnerID || b.RunID != l.RunID || b.JobID != l.JobID || b.StepID != l.StepID || b.Attempt != l.Attempt || b.Generation != l.Generation || b.InputHash != l.InputHash || b.RunInputHash != l.RunInputHash || b.DefinitionHash != l.DefinitionHash || b.PipelineVersionID != l.PipelineVersionID || b.RepositoryID != l.RepositoryID || b.CommitSHA != l.CommitSHA {
				return fail("WORK_JOURNAL_INVALID")
			}
		}
		if j.Phase == "released" && (j.Lease == nil || j.Lease.Status != "released" || j.Lease.EndReason != "not_executed" || j.Lease.EndedAt == nil) {
			return fail("WORK_JOURNAL_INVALID")
		}
	}
	if j.DownloadedBytes != 0 && j.Snapshot == nil {
		return fail("WORK_JOURNAL_INVALID")
	}
	if (j.Phase == "completion_pending" || j.Phase == "checkout_completed") && (!j.CompleteCheckout || !canonicalID(j.CompleteOperationID)) {
		return fail("WORK_JOURNAL_INVALID")
	}
	if j.CompleteCheckout && (j.Phase == "release_pending" || j.Phase == "released") {
		return fail("WORK_JOURNAL_INVALID")
	}
	if !j.CompleteCheckout && j.CompleteOperationID != "" {
		return fail("WORK_JOURNAL_INVALID")
	}
	if j.Phase == "checkout_completed" && (j.Lease == nil || j.Lease.Status != "released" || j.Lease.EndReason != "checkout_completed" || j.Lease.EndedAt == nil) {
		return fail("WORK_JOURNAL_INVALID")
	}
	switch j.Phase {
	case "claiming", "no_work":
		if j.Lease != nil || j.Snapshot != nil || j.DownloadedBytes != 0 {
			return fail("WORK_JOURNAL_INVALID")
		}
		if j.Phase == "no_work" && j.Reason != "no_available_job" && j.Reason != "no_available_capacity" {
			return fail("WORK_JOURNAL_INVALID")
		}
	case "reserved":
		if j.Lease == nil || j.Snapshot != nil || j.DownloadedBytes != 0 || !canonicalID(j.PrepareOperationID) || !canonicalID(j.ReleaseOperationID) {
			return fail("WORK_JOURNAL_INVALID")
		}
	case "downloading":
		if j.Lease == nil || j.Snapshot == nil || !canonicalID(j.PrepareOperationID) || !canonicalID(j.ReleaseOperationID) {
			return fail("WORK_JOURNAL_INVALID")
		}
	case "verified", "release_pending", "released", "completion_pending", "checkout_completed":
		if j.Lease == nil || j.Snapshot == nil || j.DownloadedBytes != j.Snapshot.SizeBytes || !canonicalID(j.PrepareOperationID) || !canonicalID(j.ReleaseOperationID) {
			return fail("WORK_JOURNAL_INVALID")
		}
	}
	return nil
}
func (s *Store) Load() (*Journal, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.usable(); e != nil {
		return nil, e
	}
	raw, e := readPrivate(s.root, "journal.json", maxJournalBytes)
	if errors.Is(e, os.ErrNotExist) {
		return nil, nil
	}
	if e != nil {
		return nil, fail("WORK_JOURNAL_INVALID")
	}
	var j Journal
	if e = decodeStrict(raw, &j); e != nil {
		return nil, e
	}
	if e = validateJournal(&j); e != nil {
		return nil, e
	}
	return &j, nil
}
func (s *Store) Save(j *Journal) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.usable(); e != nil {
		return e
	}
	if e := validateJournal(j); e != nil {
		return e
	}
	raw, e := json.Marshal(j)
	if e != nil || int64(len(raw)) > maxJournalBytes {
		return fail("WORK_JOURNAL_INVALID")
	}
	if e = s.capacity(context.Background(), int64(len(raw))); e != nil {
		return e
	}
	if info, e := s.root.Lstat("journal.json"); e == nil && !regular(info, true) {
		return fail("WORK_JOURNAL_INVALID")
	} else if e != nil && !errors.Is(e, os.ErrNotExist) {
		return fail("WORK_UNAVAILABLE")
	}
	name := ".journal-" + uuid.NewString()
	f, e := s.root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return fail("WORK_UNAVAILABLE")
	}
	defer s.root.Remove(name)
	_, e = f.Write(raw)
	if e == nil {
		e = f.Sync()
	}
	closeErr := f.Close()
	if e != nil || closeErr != nil {
		return fail("WORK_UNAVAILABLE")
	}
	if e = s.root.Rename(name, "journal.json"); e != nil {
		return fail("WORK_UNAVAILABLE")
	}
	return syncDir(s.root, ".")
}
func syncDir(root *os.Root, path string) error {
	f, e := root.Open(path)
	if e != nil {
		return fail("WORK_UNAVAILABLE")
	}
	defer f.Close()
	if e = f.Sync(); e != nil {
		return fail("WORK_UNAVAILABLE")
	}
	return nil
}
func (s *Store) capacity(ctx context.Context, additional int64) error {
	if additional < 0 || additional > MaxWorkBytes {
		return fail("WORK_TOO_LARGE")
	}
	var total int64
	count := 0
	e := fs.WalkDir(s.root.FS(), ".", func(_ string, d fs.DirEntry, e error) error {
		if e != nil {
			return fail("WORK_UNAVAILABLE")
		}
		if ctx.Err() != nil {
			return fail("WORK_INTERRUPTED")
		}
		count++
		if count > 100000 {
			return fail("WORK_TOO_LARGE")
		}
		info, e := d.Info()
		if e != nil {
			return fail("WORK_UNAVAILABLE")
		}
		if !owned(info) || d.Type()&os.ModeSymlink != 0 || (!info.IsDir() && (!info.Mode().IsRegular() || !singleLink(info))) || info.Mode().Perm()&0022 != 0 {
			return fail("WORK_INVALID")
		}
		if !info.IsDir() {
			if info.Size() > MaxWorkBytes-additional-total {
				return fail("WORK_TOO_LARGE")
			}
			total += info.Size()
		}
		return nil
	})
	if e != nil {
		var work *Error
		if errors.As(e, &work) {
			return work
		}
		return fail("WORK_UNAVAILABLE")
	}
	return nil
}
