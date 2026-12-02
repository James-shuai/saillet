// Package runnerbuildprepare obtains and inspects immutable build input. It does
// not execute source files, Dockerfiles, or build tools.
package runnerbuildprepare

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"reflect"
	"strings"
	"time"

	"github.com/google/uuid"
	"saillet/internal/domain"
	"saillet/internal/runnerbuildinput"
	"saillet/internal/runnerclient"
	"saillet/internal/runnerwork"
)

const chunkBytes int64 = 1 << 20

// Client exposes reservation and input operations only, never build execution.
type Client interface {
	RunnerID() string
	Identity(context.Context) (*domain.RunnerIdentity, error)
	ClaimBuildInput(context.Context, string, string, int) (*runnerclient.LeaseResult, error)
	Heartbeat(context.Context, runnerclient.Proof) (*runnerclient.LeaseResult, error)
	Release(context.Context, runnerclient.Proof) (*runnerclient.LeaseResult, error)
	Lease(context.Context, string) (*domain.RunnerLease, error)
	BuildInput(context.Context, runnerclient.Proof) (*domain.RunnerBuildInput, error)
	ReadBuildInputChunk(context.Context, domain.RunnerBuildInput, runnerclient.Proof, int64, int64) ([]byte, error)
}

type Workspace interface {
	Load() (*runnerwork.Journal, error)
	Save(*runnerwork.Journal) error
	BeginArchive(context.Context, domain.RunnerSourceSnapshot, int64) error
	WriteChunk(context.Context, domain.RunnerSourceSnapshot, int64, []byte) error
	Materialize(context.Context, domain.RunnerSourceSnapshot) (string, error)
	VerifyMaterialized(context.Context, domain.RunnerSourceSnapshot) (string, error)
	OpenVerifiedArchive(context.Context, domain.RunnerSourceSnapshot) (*os.File, error)
}

type Config struct {
	Origin       string
	Architecture string
	FreeSlots    int
}

type Result struct {
	Phase              string                 `json:"phase"`
	Reason             string                 `json:"reason,omitempty"`
	LeaseID            string                 `json:"lease_id,omitempty"`
	SnapshotID         string                 `json:"snapshot_id,omitempty"`
	SHA256             string                 `json:"sha256,omitempty"`
	SizeBytes          int64                  `json:"size_bytes,omitempty"`
	FileCount          int                    `json:"file_count,omitempty"`
	SourcePath         string                 `json:"source_path,omitempty"`
	Plan               *runnerbuildinput.Plan `json:"plan,omitempty"`
	ExecutionPermitted bool                   `json:"execution_permitted"`
}

// Error contains no native error, remote message, credential, or absolute path.
type Error struct{ Code string }

func (e *Error) Error() string { return "Runner build input preparation failed (" + e.Code + ")" }
func publicError(err error) *Error {
	if errors.Is(err, context.Canceled) {
		return &Error{Code: "CANCELED"}
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return &Error{Code: "DEADLINE_EXCEEDED"}
	}
	var client *runnerclient.Error
	if errors.As(err, &client) {
		return &Error{Code: client.Code}
	}
	var work *runnerwork.Error
	if errors.As(err, &work) {
		return &Error{Code: work.Code}
	}
	var inspect *runnerbuildinput.Error
	if errors.As(err, &inspect) {
		return &Error{Code: inspect.Code}
	}
	var prepared *Error
	if errors.As(err, &prepared) {
		return prepared
	}
	return &Error{Code: "PREPARATION_UNAVAILABLE"}
}
func temporary(err error) bool { var e *runnerclient.Error; return errors.As(err, &e) && e.Temporary }
func retry[T any](ctx context.Context, fn func(context.Context) (T, error)) (T, error) {
	var zero T
	for attempt := 0; attempt < 3; attempt++ {
		if err := ctx.Err(); err != nil {
			return zero, err
		}
		result, err := fn(ctx)
		if err == nil {
			return result, nil
		}
		if !temporary(err) || attempt == 2 {
			return zero, err
		}
		timer := time.NewTimer(time.Duration(100*(1<<attempt)) * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return zero, ctx.Err()
		case <-timer.C:
		}
	}
	return zero, &Error{Code: "PREPARATION_UNAVAILABLE"}
}

// A derived authority deadline or interrupted disk operation is recoverable by
// replaying the stable claim. A definitive refusal or corrupt input is not.
func shouldBlock(ctx context.Context, err error) bool {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || temporary(err) {
		return false
	}
	switch publicError(err).Code {
	case "REQUEST_CANCELED", "WORK_INTERRUPTED", "INSPECTION_CANCELED", "WORK_UNAVAILABLE":
		return false
	}
	return true
}

func canonicalOrigin(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") || u.Opaque != "" {
		return "", &Error{Code: "INVALID_CONFIG"}
	}
	return strings.TrimSuffix(u.String(), "/"), nil
}

// Prepare uses one durable claim decision per dedicated workspace. Tickets are
// only held in memory; rerunning a completed workspace performs offline checks.
func Prepare(ctx context.Context, client Client, store Workspace, config Config) (*Result, error) {
	return prepare(ctx, client, store, config, time.Now)
}

type session struct {
	client                       Client
	store                        Workspace
	journal                      *runnerwork.Journal
	current                      *runnerclient.LeaseResult
	now                          func() time.Time
	heartbeatDue, authorityUntil time.Time
}

func prepare(ctx context.Context, client Client, store Workspace, config Config, now func() time.Time) (*Result, error) {
	origin, err := canonicalOrigin(config.Origin)
	if err != nil {
		return nil, err
	}
	if client == nil || store == nil || (config.Architecture != "amd64" && config.Architecture != "arm64") || config.FreeSlots < 1 || config.FreeSlots > 8 || !validUUID(client.RunnerID()) {
		return nil, &Error{Code: "INVALID_CONFIG"}
	}
	journal, err := store.Load()
	if err != nil {
		return nil, publicError(err)
	}
	if journal != nil {
		if journal.Mode != "build_input" || journal.Origin != origin || journal.RunnerID != client.RunnerID() || journal.Architecture != config.Architecture || journal.FreeSlots != config.FreeSlots || journal.CompleteCheckout {
			return nil, &Error{Code: "WORKSPACE_SCOPE_MISMATCH"}
		}
		if journal.Phase == "blocked" {
			return result(journal, "", nil), &Error{Code: "JOURNAL_BLOCKED"}
		}
		if journal.Phase == "no_work" {
			return result(journal, "", nil), nil
		}
		if journal.Phase == "released" {
			path, plan, err := verifyAndInspect(ctx, store, journal)
			if err != nil {
				return result(journal, "", nil), publicError(err)
			}
			return result(journal, path, plan), nil
		}
	}
	identity, err := retry(ctx, client.Identity)
	if err != nil {
		if journal != nil {
			return (&session{client: client, store: store, journal: journal, now: now}).fail(err, shouldBlock(ctx, err))
		}
		return result(journal, "", nil), publicError(err)
	}
	if identity == nil || identity.ID != client.RunnerID() || identity.Status != "active" || identity.RevokedAt != nil || !validUUID(identity.ProjectID) || !validUUID(identity.PoolID) {
		return result(journal, "", nil), &Error{Code: "IDENTITY_SCOPE_MISMATCH"}
	}
	if journal == nil {
		journal = &runnerwork.Journal{Version: 1, Mode: "build_input", Origin: origin, Architecture: config.Architecture, FreeSlots: config.FreeSlots, RunnerID: identity.ID, ProjectID: identity.ProjectID, PoolID: identity.PoolID, ClaimOperationID: uuid.NewString(), PrepareOperationID: uuid.NewString(), ReleaseOperationID: uuid.NewString(), Phase: "claiming", CreatedAt: now().UTC(), UpdatedAt: now().UTC()}
		if err = store.Save(journal); err != nil {
			return nil, publicError(err)
		}
	} else if journal.ProjectID != identity.ProjectID || journal.PoolID != identity.PoolID {
		return result(journal, "", nil), &Error{Code: "IDENTITY_SCOPE_MISMATCH"}
	}
	s := &session{client: client, store: store, journal: journal, now: now}
	if journal.Phase == "verified" || journal.Phase == "release_pending" {
		path, plan, e := verifyAndInspect(ctx, store, journal)
		if e != nil {
			return s.fail(e, shouldBlock(ctx, e))
		}
		observed, e := retry(ctx, func(c context.Context) (*domain.RunnerLease, error) { return client.Lease(c, journal.Lease.ID) })
		if e != nil {
			return s.fail(e, shouldBlock(ctx, e))
		}
		if !sameLease(journal.Lease, observed) {
			return s.fail(&Error{Code: "LEASE_SCOPE_MISMATCH"}, true)
		}
		if observed.Status == "released" && observed.EndReason == "not_executed" && observed.EndedAt != nil {
			journal.Lease = observed
			journal.Phase = "released"
			journal.LastErrorCode = ""
			journal.HeartbeatOperationID = ""
			if e = s.save(); e != nil {
				return result(journal, "", nil), e
			}
			return result(journal, path, plan), nil
		}
		if observed.Status != "reserved" {
			return s.fail(&Error{Code: "LEASE_INACTIVE"}, true)
		}
	}
	claim, err := retry(ctx, func(c context.Context) (*runnerclient.LeaseResult, error) {
		return client.ClaimBuildInput(c, journal.ClaimOperationID, journal.Architecture, journal.FreeSlots)
	})
	if err != nil {
		return s.fail(err, shouldBlock(ctx, err))
	}
	if claim == nil || claim.ExecutionPermitted {
		return s.fail(&Error{Code: "PROTOCOL_INVALID"}, true)
	}
	if claim.Lease == nil {
		if journal.Lease != nil || (claim.Reason != "no_available_job" && claim.Reason != "no_available_capacity") {
			return s.fail(&Error{Code: "LEASE_SCOPE_MISMATCH"}, true)
		}
		journal.Phase = "no_work"
		journal.Reason = claim.Reason
		journal.LastErrorCode = ""
		if err = s.save(); err != nil {
			return result(journal, "", nil), err
		}
		return result(journal, "", nil), nil
	}
	if !validLeaseIdentity(claim.Lease, journal) || claim.TaskTicket == "" || claim.Lease.Status != "reserved" || (journal.Lease != nil && !sameLease(journal.Lease, claim.Lease)) {
		return s.fail(&Error{Code: "LEASE_SCOPE_MISMATCH"}, true)
	}
	journal.Lease = claim.Lease
	journal.HeartbeatOperationID = ""
	if journal.Phase == "claiming" {
		journal.Phase = "reserved"
	}
	s.current = claim
	if err = s.save(); err != nil {
		return result(journal, "", nil), err
	}
	if err = s.heartbeat(ctx, true); err != nil {
		return s.fail(err, shouldBlock(ctx, err))
	}
	if journal.Phase == "verified" || journal.Phase == "release_pending" {
		return s.release(ctx)
	}
	if journal.BuildBinding == nil {
		requestCtx, cancel := s.requestContext(ctx)
		proof := s.proof(journal.PrepareOperationID)
		binding, e := retry(requestCtx, func(c context.Context) (*domain.RunnerBuildInput, error) { return client.BuildInput(c, proof) })
		cancel()
		if e != nil {
			return s.fail(e, shouldBlock(ctx, e))
		}
		if !runnerclient.BuildInputMatchesLease(binding, journal.Lease) {
			return s.fail(&Error{Code: "SOURCE_SCOPE_MISMATCH"}, true)
		}
		journal.BuildBinding = binding
		snapshot := binding.SourceSnapshot
		journal.Snapshot = &snapshot
		journal.Phase = "downloading"
		journal.DownloadedBytes = 0
		if e = s.save(); e != nil {
			return result(journal, "", nil), e
		}
	} else if !runnerclient.BuildInputMatchesLease(journal.BuildBinding, journal.Lease) {
		return s.fail(&Error{Code: "SOURCE_SCOPE_MISMATCH"}, true)
	}
	beginCtx, beginCancel := s.requestContext(ctx)
	err = store.BeginArchive(beginCtx, *journal.Snapshot, journal.DownloadedBytes)
	beginCancel()
	if err != nil {
		return s.fail(err, shouldBlock(ctx, err))
	}
	for journal.DownloadedBytes < journal.Snapshot.SizeBytes {
		if err = s.heartbeat(ctx, false); err != nil {
			return s.fail(err, shouldBlock(ctx, err))
		}
		offset := journal.DownloadedBytes
		length := min(chunkBytes, journal.Snapshot.SizeBytes-offset)
		proof := s.proof(uuid.NewString())
		requestCtx, cancel := s.requestContext(ctx)
		chunk, e := retry(requestCtx, func(c context.Context) ([]byte, error) {
			return client.ReadBuildInputChunk(c, *journal.BuildBinding, proof, offset, length)
		})
		cancel()
		if e != nil {
			return s.fail(e, shouldBlock(ctx, e))
		}
		if int64(len(chunk)) != length {
			return s.fail(&Error{Code: "SOURCE_CHUNK_INVALID"}, true)
		}
		diskCtx, diskCancel := s.requestContext(ctx)
		e = store.WriteChunk(diskCtx, *journal.Snapshot, offset, chunk)
		diskCancel()
		if e != nil {
			return s.fail(e, shouldBlock(ctx, e))
		}
		journal.DownloadedBytes += int64(len(chunk))
		journal.Phase = "downloading"
		if e = s.save(); e != nil {
			return result(journal, "", nil), e
		}
	}
	if err = s.heartbeat(ctx, true); err != nil {
		return s.fail(err, shouldBlock(ctx, err))
	}
	diskCtx, cancel := s.requestContext(ctx)
	_, err = store.Materialize(diskCtx, *journal.Snapshot)
	if err == nil {
		_, _, err = verifyAndInspect(diskCtx, store, journal)
	}
	cancel()
	if err != nil {
		return s.fail(err, shouldBlock(ctx, err))
	}
	if err = s.heartbeat(ctx, true); err != nil {
		return s.fail(err, shouldBlock(ctx, err))
	}
	journal.Phase = "verified"
	journal.LastErrorCode = ""
	if err = s.save(); err != nil {
		return result(journal, "", nil), err
	}
	return s.release(ctx)
}

func verifyAndInspect(ctx context.Context, store Workspace, j *runnerwork.Journal) (string, *runnerbuildinput.Plan, error) {
	if j == nil || j.Snapshot == nil || j.Lease == nil || !runnerclient.BuildInputMatchesLease(j.BuildBinding, j.Lease) || !reflect.DeepEqual(*j.Snapshot, j.BuildBinding.SourceSnapshot) {
		return "", nil, &Error{Code: "JOURNAL_INVALID"}
	}
	path, err := store.VerifyMaterialized(ctx, *j.Snapshot)
	if err != nil {
		return "", nil, err
	}
	archive, err := store.OpenVerifiedArchive(ctx, *j.Snapshot)
	if err != nil {
		return "", nil, err
	}
	defer archive.Close()
	plan, err := runnerbuildinput.Inspect(ctx, archive, *j.BuildBinding)
	if err != nil {
		return "", nil, err
	}
	if plan == nil || plan.ExecutionPermitted || plan.IgnoreRulesApplied {
		return "", nil, &Error{Code: "PROTOCOL_INVALID"}
	}
	return path, plan, nil
}

func (s *session) requestContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if s.authorityUntil.IsZero() {
		return context.WithCancel(ctx)
	}
	return context.WithDeadline(ctx, s.authorityUntil.Add(-500*time.Millisecond))
}
func (s *session) proof(operation string) runnerclient.Proof {
	l := s.current.Lease
	return runnerclient.Proof{OperationID: operation, LeaseID: l.ID, Attempt: l.Attempt, Generation: l.Generation, InputHash: l.InputHash, TaskTicket: s.current.TaskTicket}
}
func (s *session) heartbeat(ctx context.Context, force bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !force && !s.heartbeatDue.IsZero() && s.now().Before(s.heartbeatDue) {
		return nil
	}
	s.journal.HeartbeatOperationID = uuid.NewString()
	if err := s.save(); err != nil {
		return err
	}
	proof := s.proof(s.journal.HeartbeatOperationID)
	requestCtx, cancel := s.requestContext(ctx)
	defer cancel()
	started := s.now()
	renewed, err := retry(requestCtx, func(c context.Context) (*runnerclient.LeaseResult, error) { return s.client.Heartbeat(c, proof) })
	if err != nil {
		return err
	}
	if renewed == nil || renewed.ExecutionPermitted || renewed.TaskTicket == "" || renewed.Lease == nil || renewed.Lease.Status != "reserved" || !sameLease(s.current.Lease, renewed.Lease) {
		return &Error{Code: "LEASE_SCOPE_MISMATCH"}
	}
	received := s.now()
	ttl := renewed.Lease.ExpiresAt.Sub(renewed.Lease.LastHeartbeatAt)
	if ttl <= 0 || ttl > 60*time.Second {
		return &Error{Code: "PROTOCOL_INVALID"}
	}
	elapsed := received.Sub(started)
	if elapsed < 0 || elapsed >= ttl {
		return &Error{Code: "LEASE_EXPIRED"}
	}
	interval := time.Duration(renewed.HeartbeatIntervalSeconds) * time.Second
	if interval <= 0 || interval > 15*time.Second {
		interval = 15 * time.Second
	}
	s.current = renewed
	s.journal.Lease = renewed.Lease
	s.journal.HeartbeatOperationID = ""
	s.authorityUntil = received.Add(ttl - elapsed)
	s.heartbeatDue = received.Add(min(interval, (ttl-elapsed)/2))
	return s.save()
}
func (s *session) release(ctx context.Context) (*Result, error) {
	if err := ctx.Err(); err != nil {
		return s.fail(err, false)
	}
	diskCtx, cancel := s.requestContext(ctx)
	path, plan, err := verifyAndInspect(diskCtx, s.store, s.journal)
	cancel()
	if err != nil {
		return s.fail(err, shouldBlock(ctx, err))
	}
	// Confirm authority after all disk inspection before recording release intent.
	if err = s.heartbeat(ctx, true); err != nil {
		return s.fail(err, shouldBlock(ctx, err))
	}
	if !validUUID(s.journal.ReleaseOperationID) {
		return s.fail(&Error{Code: "JOURNAL_INVALID"}, true)
	}
	s.journal.Phase = "release_pending"
	if err = s.save(); err != nil {
		return result(s.journal, "", nil), err
	}
	proof := s.proof(s.journal.ReleaseOperationID)
	requestCtx, cancel := s.requestContext(ctx)
	released, err := retry(requestCtx, func(c context.Context) (*runnerclient.LeaseResult, error) { return s.client.Release(c, proof) })
	cancel()
	if err != nil {
		return s.fail(err, false)
	}
	if released == nil || released.ExecutionPermitted || released.TaskTicket != "" || released.Lease == nil || released.Lease.Status != "released" || released.Lease.EndReason != "not_executed" || released.Lease.EndedAt == nil || !sameLease(s.current.Lease, released.Lease) {
		return s.fail(&Error{Code: "LEASE_SCOPE_MISMATCH"}, false)
	}
	s.journal.Lease = released.Lease
	s.journal.Phase = "released"
	s.journal.LastErrorCode = ""
	s.journal.HeartbeatOperationID = ""
	if err = s.save(); err != nil {
		return result(s.journal, "", nil), err
	}
	return result(s.journal, path, plan), nil
}
func (s *session) save() error {
	s.journal.UpdatedAt = s.now().UTC()
	if err := s.store.Save(s.journal); err != nil {
		return publicError(err)
	}
	return nil
}
func (s *session) fail(err error, block bool) (*Result, error) {
	safe := publicError(err)
	s.journal.LastErrorCode = safe.Code
	if block {
		s.journal.Phase = "blocked"
	}
	if saveErr := s.save(); saveErr != nil {
		return result(s.journal, "", nil), saveErr
	}
	return result(s.journal, "", nil), safe
}
func result(j *runnerwork.Journal, path string, plan *runnerbuildinput.Plan) *Result {
	if j == nil {
		return nil
	}
	r := &Result{Phase: j.Phase, Reason: j.Reason, SourcePath: path, Plan: plan}
	if j.Lease != nil {
		r.LeaseID = j.Lease.ID
	}
	if j.Snapshot != nil {
		r.SnapshotID = j.Snapshot.ID
		r.SHA256 = j.Snapshot.SHA256
		r.SizeBytes = j.Snapshot.SizeBytes
		r.FileCount = j.Snapshot.FileCount
	}
	return r
}
func validUUID(value string) bool { u, e := uuid.Parse(value); return e == nil && u.String() == value }
func validLeaseIdentity(l *domain.RunnerLease, j *runnerwork.Journal) bool {
	return l != nil && l.RunnerID == j.RunnerID && l.ProjectID == j.ProjectID && l.PoolID == j.PoolID && l.Type == "build" && l.Step.Type == "build"
}
func sameLease(a, b *domain.RunnerLease) bool {
	if a == nil || b == nil {
		return false
	}
	x, y := *a, *b
	x.Status = ""
	y.Status = ""
	x.Revision = 0
	y.Revision = 0
	x.Nonce = ""
	y.Nonce = ""
	x.UpdatedAt = time.Time{}
	y.UpdatedAt = time.Time{}
	x.ExpiresAt = time.Time{}
	y.ExpiresAt = time.Time{}
	x.LastHeartbeatAt = time.Time{}
	y.LastHeartbeatAt = time.Time{}
	x.EndedAt = nil
	y.EndedAt = nil
	x.EndReason = ""
	y.EndReason = ""
	xb, xe := json.Marshal(x)
	yb, ye := json.Marshal(y)
	return xe == nil && ye == nil && string(xb) == string(yb)
}
