// Package runnerprepare coordinates one resumable, source-only Runner operation.
// A prepared worktree is input data, never permission to execute that data.
package runnerprepare

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"saillet/internal/domain"
	"saillet/internal/runnerclient"
	"saillet/internal/runnerwork"
)

const chunkBytes int64 = 1 << 20

// Client deliberately exposes no build execution operation.
type Client interface {
	RunnerID() string
	Identity(context.Context) (*domain.RunnerIdentity, error)
	Claim(context.Context, string, string, int) (*runnerclient.LeaseResult, error)
	Heartbeat(context.Context, runnerclient.Proof) (*runnerclient.LeaseResult, error)
	Release(context.Context, runnerclient.Proof) (*runnerclient.LeaseResult, error)
	Lease(context.Context, string) (*domain.RunnerLease, error)
	PrepareSource(context.Context, runnerclient.Proof) (*runnerclient.SourceResult, error)
	ReadSourceChunk(context.Context, domain.RunnerSourceSnapshot, runnerclient.Proof, int64, int64) ([]byte, error)
}

// CheckoutClient is optional; source-only clients retain the default release flow.
type CheckoutClient interface {
	CompleteCheckout(context.Context, domain.RunnerSourceSnapshot, domain.RunnerLease, runnerclient.Proof) (*runnerclient.CheckoutResult, error)
}

type Workspace interface {
	Load() (*runnerwork.Journal, error)
	Save(*runnerwork.Journal) error
	BeginArchive(context.Context, domain.RunnerSourceSnapshot, int64) error
	WriteChunk(context.Context, domain.RunnerSourceSnapshot, int64, []byte) error
	Materialize(context.Context, domain.RunnerSourceSnapshot) (string, error)
	VerifyMaterialized(context.Context, domain.RunnerSourceSnapshot) (string, error)
}

type Config struct {
	CompleteCheckout bool
	Origin           string
	Architecture     string
	FreeSlots        int
}

type Result struct {
	Phase              string `json:"phase"`
	Reason             string `json:"reason,omitempty"`
	LeaseID            string `json:"lease_id,omitempty"`
	SnapshotID         string `json:"snapshot_id,omitempty"`
	SHA256             string `json:"sha256,omitempty"`
	SizeBytes          int64  `json:"size_bytes,omitempty"`
	FileCount          int    `json:"file_count,omitempty"`
	SourcePath         string `json:"source_path,omitempty"`
	ExecutionPermitted bool   `json:"execution_permitted"`
}

// Error is safe to print. It intentionally has no native error or remote message.
type Error struct{ Code string }

func (e *Error) Error() string { return "Runner source preparation failed (" + e.Code + ")" }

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
	var prepared *Error
	if errors.As(err, &prepared) {
		return prepared
	}
	return &Error{Code: "PREPARATION_UNAVAILABLE"}
}

// requestTimeout marks an interrupted operation whose local lease safety
// deadline elapsed. The same claim can be recovered and reauthorized later.
type requestTimeout struct{ cause error }

func (e *requestTimeout) Error() string { return e.cause.Error() }
func (e *requestTimeout) Unwrap() error { return e.cause }

func temporary(err error) bool {
	var timeout *requestTimeout
	var client *runnerclient.Error
	return errors.As(err, &timeout) || (errors.As(err, &client) && client.Temporary)
}

// Classify only cancellation-shaped errors, not a simultaneous server or disk
// rejection, as a recoverable local deadline. Call before canceling the context.
func classifyRequestDeadline(ctx context.Context, err error) error {
	if err == nil || !errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return err
	}
	var client *runnerclient.Error
	var work *runnerwork.Error
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) ||
		(errors.As(err, &client) && client.Code == "REQUEST_CANCELED") ||
		(errors.As(err, &work) && work.Code == "WORK_INTERRUPTED") {
		return &requestTimeout{cause: err}
	}
	return err
}

// Cancellation and temporary transport failures leave the original claim
// resumable. A hard refusal still blocks even if the caller cancels concurrently.
func blockFailure(err error) bool {
	if err == nil || temporary(err) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	var client *runnerclient.Error
	if errors.As(err, &client) && client.Code == "REQUEST_CANCELED" {
		return false
	}
	var work *runnerwork.Error
	if errors.As(err, &work) && work.Code == "WORK_INTERRUPTED" {
		return false
	}
	return true
}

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

func canonicalOrigin(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") || u.Opaque != "" {
		return "", &Error{Code: "INVALID_CONFIG"}
	}
	return strings.TrimSuffix(u.String(), "/"), nil
}

// Prepare never generates a new claim operation after a recorded decision. A
// second task needs another explicitly selected, dedicated work directory.
func Prepare(ctx context.Context, client Client, store Workspace, config Config) (*Result, error) {
	return prepare(ctx, client, store, config, time.Now)
}

type session struct {
	client         Client
	store          Workspace
	journal        *runnerwork.Journal
	current        *runnerclient.LeaseResult // tickets are held only here, never in Journal
	now            func() time.Time
	heartbeatDue   time.Time
	authorityUntil time.Time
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
		// A workspace binds one protocol and claim operation. Never let the
		// checkout-only coordinator resume a build-input reservation.
		if journal.Mode != "" {
			return nil, &Error{Code: "WORKSPACE_SCOPE_MISMATCH"}
		}
		if journal.Origin != origin || journal.RunnerID != client.RunnerID() || journal.Architecture != config.Architecture || journal.FreeSlots != config.FreeSlots || journal.CompleteCheckout != config.CompleteCheckout {
			return nil, &Error{Code: "WORKSPACE_SCOPE_MISMATCH"}
		}
		if journal.Phase == "blocked" {
			return result(journal, ""), &Error{Code: "JOURNAL_BLOCKED"}
		}
		if journal.Phase == "no_work" {
			return result(journal, ""), nil
		}
		if journal.Phase == "released" || journal.Phase == "checkout_completed" {
			if journal.Snapshot == nil {
				return result(journal, ""), &Error{Code: "JOURNAL_INVALID"}
			}
			path, err := store.VerifyMaterialized(ctx, *journal.Snapshot)
			if err != nil {
				return result(journal, ""), publicError(err)
			}
			return result(journal, path), nil
		}
	}
	if config.CompleteCheckout {
		if _, ok := client.(CheckoutClient); !ok {
			return result(journal, ""), &Error{Code: "CHECKOUT_UNSUPPORTED"}
		}
	}
	identity, err := retry(ctx, client.Identity)
	if err != nil {
		if journal != nil {
			s := &session{client: client, store: store, journal: journal, now: now}
			return s.fail(err, blockFailure(err))
		}
		return result(journal, ""), publicError(err)
	}
	if identity == nil || identity.ID != client.RunnerID() || identity.Status != "active" || identity.RevokedAt != nil || !validUUID(identity.ProjectID) || !validUUID(identity.PoolID) {
		return result(journal, ""), &Error{Code: "IDENTITY_SCOPE_MISMATCH"}
	}
	if journal == nil {
		journal = &runnerwork.Journal{Version: 1, CompleteCheckout: config.CompleteCheckout, Origin: origin, Architecture: config.Architecture, FreeSlots: config.FreeSlots, RunnerID: identity.ID, ProjectID: identity.ProjectID, PoolID: identity.PoolID, ClaimOperationID: uuid.NewString(), PrepareOperationID: uuid.NewString(), ReleaseOperationID: uuid.NewString(), Phase: "claiming", CreatedAt: now().UTC(), UpdatedAt: now().UTC()}
		if err := store.Save(journal); err != nil {
			return nil, publicError(err)
		}
	} else if journal.ProjectID != identity.ProjectID || journal.PoolID != identity.PoolID {
		return result(journal, ""), &Error{Code: "IDENTITY_SCOPE_MISMATCH"}
	}
	s := &session{client: client, store: store, journal: journal, now: now}
	if journal.Phase == "verified" || journal.Phase == "release_pending" || journal.Phase == "completion_pending" {
		if journal.Snapshot == nil || journal.Lease == nil {
			return s.fail(&Error{Code: "JOURNAL_INVALID"}, true)
		}
		path, err := store.VerifyMaterialized(ctx, *journal.Snapshot)
		if err != nil {
			return s.fail(err, blockFailure(err))
		}
		// Release receipts bind the old in-memory ticket. After a crash, observe the
		// current owned lease before attempting recovery with a different ticket.
		observed, err := retry(ctx, func(c context.Context) (*domain.RunnerLease, error) { return client.Lease(c, journal.Lease.ID) })
		if err != nil {
			return s.fail(err, blockFailure(err))
		}
		if !sameLease(journal.Lease, observed) {
			return s.fail(&Error{Code: "LEASE_SCOPE_MISMATCH"}, true)
		}
		expectedReason, finalPhase := "not_executed", "released"
		if journal.CompleteCheckout {
			expectedReason, finalPhase = "checkout_completed", "checkout_completed"
		}
		if observed.Status == "released" && observed.EndReason == expectedReason {
			journal.Lease = observed
			journal.Phase = finalPhase
			journal.LastErrorCode = ""
			journal.HeartbeatOperationID = ""
			if err := s.save(); err != nil {
				return result(journal, ""), err
			}
			return result(journal, path), nil
		}
		if observed.Status != "reserved" {
			return s.fail(&Error{Code: "LEASE_INACTIVE"}, true)
		}
	}
	claim, err := retry(ctx, func(c context.Context) (*runnerclient.LeaseResult, error) {
		return client.Claim(c, journal.ClaimOperationID, journal.Architecture, journal.FreeSlots)
	})
	if err != nil {
		return s.fail(err, blockFailure(err))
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
		if err := s.save(); err != nil {
			return result(journal, ""), err
		}
		return result(journal, ""), nil
	}
	if !validLeaseIdentity(claim.Lease, journal) || claim.TaskTicket == "" || claim.Lease.Status != "reserved" || (journal.Lease != nil && !sameLease(journal.Lease, claim.Lease)) {
		return s.fail(&Error{Code: "LEASE_SCOPE_MISMATCH"}, true)
	}
	journal.Lease = claim.Lease
	// Recovery via the stable claim reconciles a potentially committed heartbeat.
	// Its old operation cannot be reused with the recovered, rotated ticket.
	journal.HeartbeatOperationID = ""
	if journal.Phase == "claiming" {
		journal.Phase = "reserved"
	}
	s.current = claim
	if err := s.save(); err != nil {
		return result(journal, ""), err
	}
	if err := s.heartbeat(ctx, true); err != nil {
		return s.fail(err, blockFailure(err))
	}
	if journal.Phase == "verified" || journal.Phase == "release_pending" || journal.Phase == "completion_pending" {
		return s.finish(ctx)
	}
	if journal.Snapshot == nil {
		if !validUUID(journal.PrepareOperationID) {
			return s.fail(&Error{Code: "JOURNAL_INVALID"}, true)
		}
		requestCtx, cancel := s.requestContext(ctx)
		proof := s.proof(journal.PrepareOperationID)
		source, err := retry(requestCtx, func(c context.Context) (*runnerclient.SourceResult, error) { return client.PrepareSource(c, proof) })
		err = classifyRequestDeadline(requestCtx, err)
		cancel()
		if err != nil {
			return s.fail(err, blockFailure(err))
		}
		if source == nil || source.ExecutionPermitted || source.Snapshot == nil || !sourceMatches(source.Snapshot, journal.Lease) {
			return s.fail(&Error{Code: "SOURCE_SCOPE_MISMATCH"}, true)
		}
		journal.Snapshot = source.Snapshot
		journal.Phase = "downloading"
		journal.DownloadedBytes = 0
		if err := s.save(); err != nil {
			return result(journal, ""), err
		}
	} else if !sourceMatches(journal.Snapshot, journal.Lease) {
		return s.fail(&Error{Code: "SOURCE_SCOPE_MISMATCH"}, true)
	}
	if err := store.BeginArchive(ctx, *journal.Snapshot, journal.DownloadedBytes); err != nil {
		return s.fail(err, blockFailure(err))
	}
	for journal.DownloadedBytes < journal.Snapshot.SizeBytes {
		if err := s.heartbeat(ctx, false); err != nil {
			return s.fail(err, blockFailure(err))
		}
		offset := journal.DownloadedBytes
		length := min(chunkBytes, journal.Snapshot.SizeBytes-offset)
		proof := s.proof(uuid.NewString())
		requestCtx, cancel := s.requestContext(ctx)
		chunk, err := retry(requestCtx, func(c context.Context) ([]byte, error) {
			return client.ReadSourceChunk(c, *journal.Snapshot, proof, offset, length)
		})
		err = classifyRequestDeadline(requestCtx, err)
		cancel()
		if err != nil {
			return s.fail(err, blockFailure(err))
		}
		if int64(len(chunk)) != length {
			return s.fail(&Error{Code: "SOURCE_CHUNK_INVALID"}, true)
		}
		if err := ctx.Err(); err != nil {
			return s.fail(err, false)
		}
		if err := store.WriteChunk(ctx, *journal.Snapshot, offset, chunk); err != nil {
			return s.fail(err, blockFailure(err))
		}
		journal.DownloadedBytes += int64(len(chunk))
		journal.Phase = "downloading"
		if err := s.save(); err != nil {
			return result(journal, ""), err
		}
	}
	// Refresh before disk work, then confirm current authority before recording a
	// prepared result. The tree contains data only; no file is ever executed.
	if err := s.heartbeat(ctx, true); err != nil {
		return s.fail(err, blockFailure(err))
	}
	diskCtx, cancel := s.requestContext(ctx)
	_, err = store.Materialize(diskCtx, *journal.Snapshot)
	err = classifyRequestDeadline(diskCtx, err)
	cancel()
	if err != nil {
		return s.fail(err, blockFailure(err))
	}
	if err := s.heartbeat(ctx, true); err != nil {
		return s.fail(err, blockFailure(err))
	}
	journal.Phase = "verified"
	journal.LastErrorCode = ""
	if err := s.save(); err != nil {
		return result(journal, ""), err
	}
	return s.finish(ctx)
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
		return classifyRequestDeadline(requestCtx, err)
	}
	if renewed == nil || renewed.ExecutionPermitted || renewed.TaskTicket == "" || renewed.Lease == nil || renewed.Lease.Status != "reserved" || !sameLease(s.current.Lease, renewed.Lease) {
		return &Error{Code: "LEASE_SCOPE_MISMATCH"}
	}
	received := s.now()
	// Server times provide a duration, not a trusted local absolute wall clock.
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
func (s *session) finish(ctx context.Context) (*Result, error) {
	if !s.journal.CompleteCheckout {
		return s.release(ctx)
	}
	if err := ctx.Err(); err != nil {
		return s.fail(err, false)
	}
	if s.journal.Snapshot == nil || s.journal.Lease == nil {
		return s.fail(&Error{Code: "JOURNAL_INVALID"}, true)
	}
	path, err := s.store.VerifyMaterialized(ctx, *s.journal.Snapshot)
	if err != nil {
		return s.fail(err, blockFailure(err))
	}
	// Refresh authority after disk verification, before recording completion intent.
	if err := s.heartbeat(ctx, true); err != nil {
		return s.fail(err, blockFailure(err))
	}
	if s.journal.CompleteOperationID == "" {
		s.journal.CompleteOperationID = uuid.NewString()
	}
	if !validUUID(s.journal.CompleteOperationID) {
		return s.fail(&Error{Code: "JOURNAL_INVALID"}, true)
	}
	s.journal.Phase = "completion_pending"
	if err := s.save(); err != nil {
		return result(s.journal, ""), err
	}
	proof := s.proof(s.journal.CompleteOperationID)
	requestCtx, cancel := s.requestContext(ctx)
	completed, err := retry(requestCtx, func(c context.Context) (*runnerclient.CheckoutResult, error) {
		return s.client.(CheckoutClient).CompleteCheckout(c, *s.journal.Snapshot, *s.current.Lease, proof)
	})
	cancel()
	// A lost or malformed response may follow a committed completion. The next
	// invocation observes the original lease rather than claiming another job.
	if err != nil {
		return s.fail(err, false)
	}
	if !runnerclient.CheckoutMatches(completed, s.journal.Snapshot, s.current.Lease) {
		return s.fail(&Error{Code: "CHECKOUT_SCOPE_MISMATCH"}, false)
	}
	s.journal.Lease = completed.Lease
	s.journal.Phase = "checkout_completed"
	s.journal.LastErrorCode = ""
	s.journal.HeartbeatOperationID = ""
	if err := s.save(); err != nil {
		return result(s.journal, ""), err
	}
	return result(s.journal, path), nil
}

func (s *session) release(ctx context.Context) (*Result, error) {
	if err := ctx.Err(); err != nil {
		return s.fail(err, false)
	}
	if s.journal.Snapshot == nil {
		return s.fail(&Error{Code: "JOURNAL_INVALID"}, true)
	}
	path, err := s.store.VerifyMaterialized(ctx, *s.journal.Snapshot)
	if err != nil {
		return s.fail(err, blockFailure(err))
	}
	if !validUUID(s.journal.ReleaseOperationID) {
		return s.fail(&Error{Code: "JOURNAL_INVALID"}, true)
	}
	s.journal.Phase = "release_pending"
	if err := s.save(); err != nil {
		return result(s.journal, ""), err
	}
	proof := s.proof(s.journal.ReleaseOperationID)
	requestCtx, cancel := s.requestContext(ctx)
	released, err := retry(requestCtx, func(c context.Context) (*runnerclient.LeaseResult, error) { return s.client.Release(c, proof) })
	cancel()
	if err != nil {
		// Even a non-temporary protocol failure may have followed a lost success.
		// Keep release_pending so the next command observes current server state.
		return s.fail(err, false)
	}
	if released == nil || released.ExecutionPermitted || released.TaskTicket != "" || released.Lease == nil || released.Lease.Status != "released" || released.Lease.EndReason != "not_executed" || !sameLease(s.current.Lease, released.Lease) {
		return s.fail(&Error{Code: "LEASE_SCOPE_MISMATCH"}, true)
	}
	s.journal.Lease = released.Lease
	s.journal.Phase = "released"
	s.journal.LastErrorCode = ""
	s.journal.HeartbeatOperationID = ""
	if err := s.save(); err != nil {
		return result(s.journal, ""), err
	}
	return result(s.journal, path), nil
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
		return result(s.journal, ""), saveErr
	}
	return result(s.journal, ""), safe
}
func result(j *runnerwork.Journal, path string) *Result {
	if j == nil {
		return nil
	}
	r := &Result{Phase: j.Phase, Reason: j.Reason, SourcePath: path, ExecutionPermitted: false}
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
	return l != nil && l.RunnerID == j.RunnerID && l.ProjectID == j.ProjectID && l.PoolID == j.PoolID && l.Type == "checkout" && l.Step.Type == "checkout"
}
func sameLease(a, b *domain.RunnerLease) bool {
	if a == nil || b == nil {
		return false
	}
	// Only server-maintained lease lifetime/revision/terminal metadata may change.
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
func sourceMatches(s *domain.RunnerSourceSnapshot, l *domain.RunnerLease) bool {
	return s != nil && l != nil && s.Status == "ready" && s.Format == "saillet-source-tar-v1" && s.LeaseID == l.ID && s.ProjectID == l.ProjectID && s.RunID == l.RunID && s.JobID == l.JobID && s.RunnerID == l.RunnerID && s.RepositoryID == l.RepositoryID && s.CommitSHA == l.CommitSHA && s.Attempt == l.Attempt && s.Generation == l.Generation && s.InputHash == l.InputHash && s.RunInputHash == l.RunInputHash && s.DefinitionHash == l.DefinitionHash && s.PipelineVersionID == l.PipelineVersionID
}
