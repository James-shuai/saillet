package runnerclient

import (
	"context"
	"encoding/json"
	"time"

	"saillet/internal/domain"
)

// CheckoutResult acknowledges verified source data only. It never grants build
// execution authority.
type CheckoutResult struct {
	Output             *domain.RunnerCheckoutOutput `json:"output"`
	Lease              *domain.RunnerLease          `json:"lease"`
	ExecutionPermitted bool                         `json:"execution_permitted"`
	Replayed           bool                         `json:"replayed"`
}

func (c *Client) CompleteCheckout(ctx context.Context, snapshot domain.RunnerSourceSnapshot, lease domain.RunnerLease, proof Proof) (*CheckoutResult, error) {
	if !validProof(proof) || !validLease(&lease, c.runnerID) || lease.Status != "reserved" || !validSnapshot(&snapshot, c.runnerID) || !checkoutSourceMatches(&snapshot, &lease) || proof.LeaseID != lease.ID || proof.Attempt != lease.Attempt || proof.Generation != lease.Generation || proof.InputHash != lease.InputHash {
		return nil, failure("INVALID_REQUEST", false)
	}
	input := struct {
		Proof
		SourceSnapshotID string `json:"source_snapshot_id"`
		SourceSHA256     string `json:"source_sha256"`
		SourceSizeBytes  int64  `json:"source_size_bytes"`
	}{proof, snapshot.ID, snapshot.SHA256, snapshot.SizeBytes}
	// A missing replay flag is not silently interpreted as a fresh completion.
	var wire struct {
		Output             *domain.RunnerCheckoutOutput `json:"output"`
		Lease              *domain.RunnerLease          `json:"lease"`
		ExecutionPermitted bool                         `json:"execution_permitted"`
		Replayed           *bool                        `json:"replayed"`
	}
	if err := c.json(ctx, "POST", "/runner/v1/checkout/complete", input, &wire, true); err != nil {
		return nil, err
	}
	if wire.Replayed == nil {
		return nil, failure("INVALID_RESPONSE", false)
	}
	result := &CheckoutResult{Output: wire.Output, Lease: wire.Lease, ExecutionPermitted: wire.ExecutionPermitted, Replayed: *wire.Replayed}
	if !CheckoutMatches(result, &snapshot, &lease) {
		return nil, failure("INVALID_RESPONSE", false)
	}
	return result, nil
}

// CheckoutMatches validates every immutable output binding and lease field. It
// is also used by the coordinator so alternate Client implementations cannot
// bypass completion scope checks.
func CheckoutMatches(result *CheckoutResult, snapshot *domain.RunnerSourceSnapshot, lease *domain.RunnerLease) bool {
	if result == nil || result.ExecutionPermitted || result.Output == nil || lease == nil || snapshot == nil || !validSnapshot(snapshot, lease.RunnerID) || !checkoutSourceMatches(snapshot, lease) || !validLease(result.Lease, lease.RunnerID) || result.Lease.Status != "released" || result.Lease.EndReason != "checkout_completed" || !checkoutLeaseMatches(lease, result.Lease) {
		return false
	}
	o := result.Output
	return validID(o.ID) && o.ProjectID == lease.ProjectID && o.RunID == lease.RunID && o.JobID == lease.JobID && o.LeaseID == lease.ID && o.RunnerID == lease.RunnerID && o.SourceSnapshotID == snapshot.ID && o.RepositoryID == lease.RepositoryID && o.CommitSHA == lease.CommitSHA && o.PipelineVersionID == lease.PipelineVersionID && o.DefinitionHash == lease.DefinitionHash && o.RunInputHash == lease.RunInputHash && o.InputHash == lease.InputHash && o.Attempt == lease.Attempt && o.Generation == lease.Generation && o.SourceSHA256 == snapshot.SHA256 && o.SourceSizeBytes == snapshot.SizeBytes && validUTCTime(o.CreatedAt) && !o.CreatedAt.Before(lease.CreatedAt)
}
func checkoutSourceMatches(s *domain.RunnerSourceSnapshot, l *domain.RunnerLease) bool {
	return l != nil && s != nil && l.Type == "checkout" && s.LeaseID == l.ID && s.ProjectID == l.ProjectID && s.RunID == l.RunID && s.JobID == l.JobID && s.RunnerID == l.RunnerID && s.RepositoryID == l.RepositoryID && s.CommitSHA == l.CommitSHA && s.Attempt == l.Attempt && s.Generation == l.Generation && s.InputHash == l.InputHash && s.RunInputHash == l.RunInputHash && s.DefinitionHash == l.DefinitionHash && s.PipelineVersionID == l.PipelineVersionID
}
func checkoutLeaseMatches(a, b *domain.RunnerLease) bool {
	if a == nil || b == nil {
		return false
	}
	x, y := *a, *b
	for _, l := range []*domain.RunnerLease{&x, &y} {
		l.Status = ""
		l.Revision = 0
		l.Nonce = ""
		l.UpdatedAt = time.Time{}
		l.ExpiresAt = time.Time{}
		l.LastHeartbeatAt = time.Time{}
		l.EndedAt = nil
		l.EndReason = ""
	}
	xb, xe := json.Marshal(x)
	yb, ye := json.Marshal(y)
	return xe == nil && ye == nil && string(xb) == string(yb)
}
