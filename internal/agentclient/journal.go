// Package agentclient implements the Saillet Node Agent TLS 1.3 / mTLS protocol client
// and durable local journal with flock locking, generation fencing, and bounded offline buffering.
package agentclient

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	MaxBufferedSamples  = 1000
	MaxBufferAge        = 24 * time.Hour
	journalFile         = "journal.json"
	journalTempFile     = "journal.json.tmp"
	journalLockFile     = ".lock"
	maxJournalFileBytes = 4 << 20
)

var allowedActions = map[string]bool{
	"cordon":        true,
	"drain":         true,
	"label":         true,
	"taint":         true,
	"rotate_cert":   true,
	"docker_apply":  true,
	"docker_stop":   true,
	"install_stage": true,
}

// IsAllowedAction reports whether a command action is in the strict declarative allowlist.
func IsAllowedAction(action string) bool {
	return allowedActions[action]
}

// AgentCommand mirrors the control-plane NodeCommand dispatched to the agent.
type AgentCommand struct {
	ID             string          `json:"id"`
	ClusterID      string          `json:"cluster_id"`
	NodeID         string          `json:"node_id"`
	Action         string          `json:"action"`
	ProjectID      string          `json:"project_id"`
	EnvironmentID  string          `json:"environment_id"`
	Generation     int64           `json:"generation"`
	IdempotencyKey string          `json:"idempotency_key"`
	PayloadJSON    string          `json:"payload_json"`
	PayloadHash    string          `json:"payload_hash"`
	Status         string          `json:"status"`
	EvidenceRef    string          `json:"evidence_ref,omitempty"`
	ErrorMessage   string          `json:"error_message,omitempty"`
	CreatedBy      string          `json:"created_by,omitempty"`
	DeadlineAt     time.Time       `json:"deadline_at"`
	CreatedAt      time.Time       `json:"created_at"`
	UpdatedAt      time.Time       `json:"updated_at,omitempty"`
	RawPayload     json.RawMessage `json:"-"`
}

// CommandResultRecord records an already-processed command outcome in the local journal.
type CommandResultRecord struct {
	CommandID     string    `json:"command_id"`
	Action        string    `json:"action"`
	EnvironmentID string    `json:"environment_id"`
	Generation    int64     `json:"generation"`
	Status        string    `json:"status"`
	EvidenceRef   string    `json:"evidence_ref"`
	ErrorMessage  string    `json:"error_message,omitempty"`
	CompletedAt   time.Time `json:"completed_at"`
}

// MetricSample represents a sequenced host metric sample stored in the offline buffer.
type MetricSample struct {
	Sequence         int64     `json:"sequence"`
	SampledAt        time.Time `json:"sampled_at"`
	CPUPercent       *float64  `json:"cpu_percent,omitempty"`
	MemoryUsedBytes  *int64    `json:"memory_used_bytes,omitempty"`
	DiskUsedBytes    *int64    `json:"disk_used_bytes,omitempty"`
	MemoryTotalBytes *int64    `json:"memory_total_bytes,omitempty"`
	DiskTotalBytes   *int64    `json:"disk_total_bytes,omitempty"`
	MemoryPercent    *float64  `json:"memory_percent,omitempty"`
	DiskPercent      *float64  `json:"disk_percent,omitempty"`
	NetworkRXBytes   *int64    `json:"network_rx_bytes,omitempty"`
	NetworkTXBytes   *int64    `json:"network_tx_bytes,omitempty"`
	ContainerCount   *int      `json:"container_count,omitempty"`
}

// JournalState is persisted atomically as JSON in the agent state directory.
type JournalState struct {
	FormatVersion      int                            `json:"format_version"`
	MaxGenerationByEnv map[string]int64               `json:"max_generation_by_env"`
	ProcessedOps       map[string]CommandResultRecord `json:"processed_ops"`
	MetricBuffer       []MetricSample                 `json:"metric_buffer"`
	LastSequence       int64                          `json:"last_sequence"`
}

// Journal manages exclusive flock access and atomic persistence of agent state.
type Journal struct {
	mu     sync.Mutex
	root   *os.Root
	lock   *os.File
	closed bool
	state  JournalState
}

func envKey(environmentID string) string {
	if strings.TrimSpace(environmentID) == "" {
		return "_default"
	}
	return environmentID
}

func ownedByCurrentUser(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(stat.Uid) == os.Getuid()
}

func ensurePrivateDir(dir string) (*os.Root, error) {
	abs, err := filepath.Abs(dir)
	if err != nil || dir == "" {
		return nil, failure("INVALID_STATE_DIR", false)
	}
	current := string(filepath.Separator)
	for _, part := range strings.Split(strings.TrimPrefix(filepath.Clean(abs), string(filepath.Separator)), string(filepath.Separator)) {
		if part == "" {
			continue
		}
		current = filepath.Join(current, part)
		info, statErr := os.Lstat(current)
		if errors.Is(statErr, os.ErrNotExist) {
			if err := os.Mkdir(current, 0700); err != nil && !errors.Is(err, os.ErrExist) {
				return nil, failure("JOURNAL_UNAVAILABLE", false)
			}
			info, statErr = os.Lstat(current)
		}
		if statErr != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return nil, failure("INVALID_STATE_DIR", false)
		}
	}
	info, err := os.Lstat(abs)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 || !ownedByCurrentUser(info) {
		return nil, failure("INVALID_STATE_DIR", false)
	}
	root, err := os.OpenRoot(abs)
	if err != nil {
		return nil, failure("JOURNAL_UNAVAILABLE", false)
	}
	return root, nil
}

// OpenJournal acquires a non-blocking exclusive flock on the state directory and loads journal.json.
func OpenJournal(dir string) (*Journal, error) {
	root, err := ensurePrivateDir(dir)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			_ = root.Close()
		}
	}()
	if info, err := root.Lstat(journalLockFile); err == nil {
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || !ownedByCurrentUser(info) {
			return nil, failure("INVALID_STATE_DIR", false)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, failure("JOURNAL_UNAVAILABLE", false)
	}
	lockFile, err := root.OpenFile(journalLockFile, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, failure("JOURNAL_UNAVAILABLE", false)
	}
	if err := syscall.Flock(int(lockFile.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = lockFile.Close()
		return nil, failure("JOURNAL_LOCKED", false)
	}
	state := JournalState{
		FormatVersion:      1,
		MaxGenerationByEnv: map[string]int64{},
		ProcessedOps:       map[string]CommandResultRecord{},
		MetricBuffer:       []MetricSample{},
	}
	if info, err := root.Lstat(journalFile); err == nil {
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || !ownedByCurrentUser(info) || info.Size() > maxJournalFileBytes {
			_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
			_ = lockFile.Close()
			return nil, failure("JOURNAL_CORRUPT", false)
		}
		f, err := root.OpenFile(journalFile, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
		if err != nil {
			_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
			_ = lockFile.Close()
			return nil, failure("JOURNAL_CORRUPT", false)
		}
		raw, readErr := io.ReadAll(io.LimitReader(f, maxJournalFileBytes+1))
		_ = f.Close()
		if readErr != nil || len(raw) > maxJournalFileBytes {
			_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
			_ = lockFile.Close()
			return nil, failure("JOURNAL_CORRUPT", false)
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if dec.Decode(&state) != nil || dec.Decode(new(any)) != io.EOF || state.FormatVersion != 1 {
			_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
			_ = lockFile.Close()
			return nil, failure("JOURNAL_CORRUPT", false)
		}
		if state.MaxGenerationByEnv == nil {
			state.MaxGenerationByEnv = map[string]int64{}
		}
		if state.ProcessedOps == nil {
			state.ProcessedOps = map[string]CommandResultRecord{}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
		_ = lockFile.Close()
		return nil, failure("JOURNAL_UNAVAILABLE", false)
	}
	ok = true
	return &Journal{root: root, lock: lockFile, state: state}, nil
}

// Close releases the flock and closes directory handles.
func (j *Journal) Close() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.closed {
		return nil
	}
	j.closed = true
	var firstErr error
	if j.lock != nil {
		if err := syscall.Flock(int(j.lock.Fd()), syscall.LOCK_UN); err != nil && firstErr == nil {
			firstErr = err
		}
		if err := j.lock.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if j.root != nil {
		if err := j.root.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (j *Journal) saveLocked() error {
	if j.closed {
		return failure("JOURNAL_CLOSED", false)
	}
	encoded, err := json.MarshalIndent(j.state, "", "  ")
	if err != nil {
		return failure("JOURNAL_UNAVAILABLE", false)
	}
	encoded = append(encoded, '\n')
	_ = j.root.Remove(journalTempFile)
	f, err := j.root.OpenFile(journalTempFile, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return failure("JOURNAL_UNAVAILABLE", false)
	}
	_, writeErr := f.Write(encoded)
	syncErr := f.Sync()
	closeErr := f.Close()
	if writeErr != nil || syncErr != nil || closeErr != nil {
		_ = j.root.Remove(journalTempFile)
		return failure("JOURNAL_UNAVAILABLE", false)
	}
	if err := j.root.Rename(journalTempFile, journalFile); err != nil {
		_ = j.root.Remove(journalTempFile)
		return failure("JOURNAL_UNAVAILABLE", false)
	}
	dir, err := j.root.Open(".")
	if err == nil {
		_ = dir.Sync()
		_ = dir.Close()
	}
	return nil
}

// ValidateAndAcceptCommand enforces the strict action allowlist, generation fencing per
// environment, deadline checks, and idempotent replay for already-processed command IDs.
func (j *Journal) ValidateAndAcceptCommand(cmd AgentCommand, now time.Time) (*CommandResultRecord, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.closed {
		return nil, failure("JOURNAL_CLOSED", false)
	}
	if !IsAllowedAction(cmd.Action) {
		return nil, failure("ACTION_NOT_ALLOWED", false)
	}
	if !validID(cmd.ID) || cmd.Generation < 1 {
		return nil, failure("INVALID_COMMAND", false)
	}
	if rec, ok := j.state.ProcessedOps[cmd.ID]; ok {
		copyRec := rec
		return &copyRec, nil
	}
	key := envKey(cmd.EnvironmentID)
	if cmd.Generation <= j.state.MaxGenerationByEnv[key] {
		return nil, failure("STALE_GENERATION", false)
	}
	if !cmd.DeadlineAt.IsZero() && now.After(cmd.DeadlineAt) {
		return nil, failure("COMMAND_EXPIRED", false)
	}
	return nil, nil
}

// RecordCommandResult advances max_generation_by_env, records the operation result, and persists.
func (j *Journal) RecordCommandResult(cmd AgentCommand, rec CommandResultRecord) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.closed {
		return failure("JOURNAL_CLOSED", false)
	}
	if !IsAllowedAction(cmd.Action) || !validID(cmd.ID) || cmd.Generation < 1 {
		return failure("INVALID_COMMAND", false)
	}
	key := envKey(cmd.EnvironmentID)
	if cmd.Generation > j.state.MaxGenerationByEnv[key] {
		j.state.MaxGenerationByEnv[key] = cmd.Generation
	}
	j.state.ProcessedOps[cmd.ID] = rec
	return j.saveLocked()
}

func pruneBuffer(buf []MetricSample, now time.Time) []MetricSample {
	cutoff := now.UTC().Add(-MaxBufferAge)
	filtered := make([]MetricSample, 0, len(buf))
	for _, s := range buf {
		if !s.SampledAt.Before(cutoff) {
			filtered = append(filtered, s)
		}
	}
	if len(filtered) > MaxBufferedSamples {
		filtered = filtered[len(filtered)-MaxBufferedSamples:]
	}
	return filtered
}

// NextSequence allocates and persists the next monotonic metric sequence number.
func (j *Journal) NextSequence() (int64, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.closed {
		return 0, failure("JOURNAL_CLOSED", false)
	}
	j.state.LastSequence++
	if err := j.saveLocked(); err != nil {
		return 0, err
	}
	return j.state.LastSequence, nil
}

// BufferMetrics appends metric samples and enforces the bounded <= 24h and <= 1000 sample limit.
func (j *Journal) BufferMetrics(samples []MetricSample, now time.Time) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.closed {
		return failure("JOURNAL_CLOSED", false)
	}
	existingSeq := make(map[int64]bool, len(j.state.MetricBuffer))
	for _, s := range j.state.MetricBuffer {
		existingSeq[s.Sequence] = true
	}
	for _, s := range samples {
		if s.Sequence < 0 || s.SampledAt.IsZero() || existingSeq[s.Sequence] {
			continue
		}
		existingSeq[s.Sequence] = true
		if s.Sequence > j.state.LastSequence {
			j.state.LastSequence = s.Sequence
		}
		j.state.MetricBuffer = append(j.state.MetricBuffer, s)
	}
	j.state.MetricBuffer = pruneBuffer(j.state.MetricBuffer, now)
	return j.saveLocked()
}

// PendingMetrics returns up to maxBatch buffered samples within the 24h retention window.
func (j *Journal) PendingMetrics(maxBatch int, now time.Time) ([]MetricSample, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.closed {
		return nil, failure("JOURNAL_CLOSED", false)
	}
	j.state.MetricBuffer = pruneBuffer(j.state.MetricBuffer, now)
	if maxBatch <= 0 || maxBatch > len(j.state.MetricBuffer) {
		maxBatch = len(j.state.MetricBuffer)
	}
	out := make([]MetricSample, maxBatch)
	copy(out, j.state.MetricBuffer[:maxBatch])
	return out, nil
}

// AckMetrics removes buffered samples up to and including upToSequence.
func (j *Journal) AckMetrics(upToSequence int64) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.closed {
		return failure("JOURNAL_CLOSED", false)
	}
	remaining := make([]MetricSample, 0, len(j.state.MetricBuffer))
	for _, s := range j.state.MetricBuffer {
		if s.Sequence > upToSequence {
			remaining = append(remaining, s)
		}
	}
	j.state.MetricBuffer = remaining
	return j.saveLocked()
}

// Snapshot returns a defensive copy of the current journal state.
func (j *Journal) Snapshot() JournalState {
	j.mu.Lock()
	defer j.mu.Unlock()
	cp := JournalState{
		FormatVersion:      j.state.FormatVersion,
		MaxGenerationByEnv: make(map[string]int64, len(j.state.MaxGenerationByEnv)),
		ProcessedOps:       make(map[string]CommandResultRecord, len(j.state.ProcessedOps)),
		MetricBuffer:       append([]MetricSample(nil), j.state.MetricBuffer...),
		LastSequence:       j.state.LastSequence,
	}
	for k, v := range j.state.MaxGenerationByEnv {
		cp.MaxGenerationByEnv[k] = v
	}
	for k, v := range j.state.ProcessedOps {
		cp.ProcessedOps[k] = v
	}
	return cp
}
