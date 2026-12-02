package runnerclient

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"

	"saillet/internal/domain"
	"saillet/internal/runnerbuildinput"
)

// ClaimBuildInput explicitly requests only a build input reservation. It never
// grants permission to execute a build and does not change legacy claim mode.
func (c *Client) ClaimBuildInput(ctx context.Context, operationID, architecture string, freeSlots int) (*LeaseResult, error) {
	if !validID(operationID) || (architecture != "amd64" && architecture != "arm64") || freeSlots < 1 || freeSlots > 8 {
		return nil, failure("INVALID_REQUEST", false)
	}
	input := struct {
		OperationID  string `json:"operation_id"`
		Architecture string `json:"architecture"`
		FreeSlots    int    `json:"free_slots"`
	}{operationID, architecture, freeSlots}
	var result LeaseResult
	if err := c.json(ctx, "POST", "/runner/v1/build-inputs/claim", input, &result, true); err != nil {
		return nil, err
	}
	if err := c.checkResult(&result, nil, false); err != nil {
		return nil, err
	}
	if result.Lease != nil && result.Lease.Type != "build" {
		return nil, failure("INVALID_RESPONSE", false)
	}
	return &result, nil
}

// ValidBuildInput checks both the consumer binding and the authentic producer
// snapshot/output fields. Producer and consumer are deliberately different
// jobs and may belong to different Runner identities and attempts.
func ValidBuildInput(b *domain.RunnerBuildInput) bool {
	return b != nil && runnerbuildinput.ValidateBinding(*b) == nil && validStep(b.Step) && validSnapshot(&b.SourceSnapshot, b.SourceSnapshot.RunnerID) && validUTCTime(b.CheckoutOutput.CreatedAt)
}

// BuildInputMatchesLease validates immutable consumer scope; lease times and
// revisions can change on heartbeat and are not treated as input identity.
func BuildInputMatchesLease(b *domain.RunnerBuildInput, l *domain.RunnerLease) bool {
	if !ValidBuildInput(b) || l == nil || l.Type != "build" || l.Step.Type != "build" {
		return false
	}
	x, xe := json.Marshal(b.Step)
	y, ye := json.Marshal(l.Step)
	return xe == nil && ye == nil && string(x) == string(y) && b.LeaseID == l.ID && b.ProjectID == l.ProjectID && b.PoolID == l.PoolID && b.RunnerID == l.RunnerID && b.RunID == l.RunID && b.JobID == l.JobID && b.StepID == l.StepID && b.Attempt == l.Attempt && b.Generation == l.Generation && b.InputHash == l.InputHash && b.RunInputHash == l.RunInputHash && b.DefinitionHash == l.DefinitionHash && b.PipelineVersionID == l.PipelineVersionID && b.RepositoryID == l.RepositoryID && b.CommitSHA == l.CommitSHA
}
func (c *Client) BuildInput(ctx context.Context, proof Proof) (*domain.RunnerBuildInput, error) {
	if !validProof(proof) {
		return nil, failure("INVALID_REQUEST", false)
	}
	var wire struct {
		Input              json.RawMessage `json:"input"`
		ExecutionPermitted bool            `json:"execution_permitted"`
	}
	if err := c.json(ctx, "POST", "/runner/v1/build-inputs/source", proof, &wire, true); err != nil {
		return nil, err
	}
	var guard map[string]json.RawMessage
	if json.Unmarshal(wire.Input, &guard) != nil || string(guard["execution_permitted"]) != "false" {
		return nil, failure("INVALID_RESPONSE", false)
	}
	var binding domain.RunnerBuildInput
	if decodeStrict(wire.Input, &binding) != nil || !ValidBuildInput(&binding) || binding.RunnerID != c.runnerID || binding.LeaseID != proof.LeaseID || binding.Attempt != proof.Attempt || binding.Generation != proof.Generation || binding.InputHash != proof.InputHash {
		return nil, failure("INVALID_RESPONSE", false)
	}
	return &binding, nil
}
func exactHeader(header http.Header, key, value string) bool {
	values := header.Values(key)
	return len(values) == 1 && values[0] == value
}

func (c *Client) ReadBuildInputChunk(ctx context.Context, binding domain.RunnerBuildInput, proof Proof, offset, length int64) ([]byte, error) {
	if !ValidBuildInput(&binding) || !validProof(proof) || binding.RunnerID != c.runnerID || binding.LeaseID != proof.LeaseID || binding.Attempt != proof.Attempt || binding.Generation != proof.Generation || binding.InputHash != proof.InputHash || offset < 0 || offset >= binding.SourceSizeBytes || length < 1 || length > MaxChunkBytes {
		return nil, failure("INVALID_REQUEST", false)
	}
	input := struct {
		Proof
		Offset int64 `json:"offset"`
		Length int64 `json:"length"`
	}{proof, offset, length}
	response, err := c.request(ctx, "POST", "/runner/v1/build-inputs/content", input)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != 206 {
		return nil, protocolError(ctx, response)
	}
	expected := min(length, binding.SourceSizeBytes-offset)
	if !exactHeader(response.Header, "Content-Type", "application/octet-stream") || !exactHeader(response.Header, "Content-Range", fmt.Sprintf("bytes %d-%d/%d", offset, offset+expected-1, binding.SourceSizeBytes)) || !exactHeader(response.Header, "X-Saillet-Source-SHA256", binding.SourceSHA256) || !exactHeader(response.Header, "X-Saillet-Source-Size", strconv.FormatInt(binding.SourceSizeBytes, 10)) || !exactHeader(response.Header, "X-Saillet-Execution-Permitted", "false") || !exactHeader(response.Header, "Cache-Control", "no-store") || (response.ContentLength >= 0 && response.ContentLength != expected) {
		return nil, failure("INVALID_RESPONSE", false)
	}
	out, err := io.ReadAll(io.LimitReader(response.Body, expected+1))
	if err != nil {
		if ctx.Err() != nil {
			return nil, failure("REQUEST_CANCELED", false)
		}
		return nil, failure("TRANSPORT_UNAVAILABLE", true)
	}
	if int64(len(out)) != expected {
		return nil, failure("INVALID_RESPONSE", false)
	}
	return out, nil
}
