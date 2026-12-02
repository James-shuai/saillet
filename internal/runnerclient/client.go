// Package runnerclient implements the bounded, pre-execution Runner HTTPS protocol.
// It never executes user code and keeps task tickets only in caller-owned memory.
package runnerclient

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/google/uuid"
	"saillet/internal/domain"
	"saillet/internal/runnerpki"
)

const MaxMetadataBytes = 128 << 10
const MaxChunkBytes int64 = 1 << 20
const MaxArchiveBytes int64 = 64 << 20

// Error contains only a local code, never a remote message, URL, body or secret.
type Error struct {
	Code      string
	Temporary bool
}

func (e *Error) Error() string                  { return "runner protocol: " + e.Code }
func failure(code string, temporary bool) error { return &Error{Code: code, Temporary: temporary} }

type Config struct{ Origin, ServerCAFile, ClientCertFile, ClientKeyFile string }
type Proof struct {
	OperationID string `json:"operation_id"`
	LeaseID     string `json:"lease_id"`
	Attempt     int    `json:"attempt"`
	Generation  int64  `json:"generation"`
	InputHash   string `json:"input_hash"`
	TaskTicket  string `json:"task_ticket"`
}
type LeaseResult struct {
	Lease                    *domain.RunnerLease `json:"lease"`
	TaskTicket               string              `json:"task_ticket,omitempty"`
	HeartbeatIntervalSeconds int                 `json:"heartbeat_interval_seconds"`
	ExecutionPermitted       bool                `json:"execution_permitted"`
	Reason                   string              `json:"reason,omitempty"`
	Replayed                 bool                `json:"replayed"`
}
type SourceResult struct {
	Snapshot           *domain.RunnerSourceSnapshot `json:"snapshot"`
	ExecutionPermitted bool                         `json:"execution_permitted"`
	Replayed           bool                         `json:"replayed"`
}
type Client struct {
	origin    string
	runnerID  string
	expiresAt time.Time
	http      *http.Client
	transport *http.Transport
}

func New(config Config) (*Client, error) {
	origin, err := url.Parse(config.Origin)
	if err != nil || origin.Scheme != "https" || origin.Host == "" || origin.Hostname() == "" || origin.User != nil || origin.Path != "" || origin.RawPath != "" || origin.RawQuery != "" || origin.ForceQuery || origin.Fragment != "" || origin.Opaque != "" || strings.ContainsAny(config.Origin, "\\\r\n\t ") {
		return nil, failure("INVALID_ORIGIN", false)
	}
	if port := origin.Port(); port != "" {
		value, e := strconv.Atoi(port)
		if e != nil || value < 1 || value > 65535 {
			return nil, failure("INVALID_ORIGIN", false)
		}
	}
	ca, err := readFile(config.ServerCAFile, false)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	remaining := ca
	count := 0
	for len(bytes.TrimSpace(remaining)) > 0 {
		block, rest := pem.Decode(remaining)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, failure("INVALID_SERVER_CA", false)
		}
		cert, e := x509.ParseCertificate(block.Bytes)
		if e != nil || !cert.IsCA || !cert.BasicConstraintsValid || cert.KeyUsage&x509.KeyUsageCertSign == 0 {
			return nil, failure("INVALID_SERVER_CA", false)
		}
		roots.AddCert(cert)
		count++
		remaining = rest
	}
	if count == 0 {
		return nil, failure("INVALID_SERVER_CA", false)
	}
	certificate, err := readFile(config.ClientCertFile, false)
	if err != nil {
		return nil, err
	}
	key, err := readFile(config.ClientKeyFile, true)
	if err != nil {
		return nil, err
	}
	pair, err := tls.X509KeyPair(certificate, key)
	clear(key)
	if err != nil || len(pair.Certificate) == 0 {
		return nil, failure("INVALID_CLIENT_CREDENTIAL", false)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, failure("INVALID_CLIENT_CREDENTIAL", false)
	}
	id, err := runnerpki.Identity(leaf)
	now := time.Now()
	if err != nil || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return nil, failure("INVALID_CLIENT_CREDENTIAL", false)
	}
	pair.Leaf = leaf
	transport := &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{pair}}, TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 40 * time.Second, MaxResponseHeaderBytes: 16 << 10, MaxConnsPerHost: 2, MaxIdleConnsPerHost: 2, IdleConnTimeout: 30 * time.Second, DisableCompression: true}
	client := &http.Client{Transport: transport, Timeout: 40 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &Client{origin: origin.String(), runnerID: id, expiresAt: leaf.NotAfter, http: client, transport: transport}, nil
}
func (c *Client) RunnerID() string { return c.runnerID }
func (c *Client) Close()           { c.transport.CloseIdleConnections() }

func readFile(name string, private bool) ([]byte, error) {
	path, err := filepath.Abs(name)
	if err != nil || name == "" {
		return nil, failure("INVALID_CREDENTIAL_FILE", false)
	}
	current := string(filepath.Separator)
	for _, part := range strings.Split(strings.TrimPrefix(filepath.Clean(path), string(filepath.Separator)), string(filepath.Separator)) {
		current = filepath.Join(current, part)
		info, e := os.Lstat(current)
		if e != nil || info.Mode()&os.ModeSymlink != 0 {
			return nil, failure("INVALID_CREDENTIAL_FILE", false)
		}
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > 1<<20 {
		return nil, failure("INVALID_CREDENTIAL_FILE", false)
	}
	if private {
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || int(stat.Uid) != os.Getuid() || info.Mode().Perm() != 0600 {
			return nil, failure("INVALID_CREDENTIAL_FILE", false)
		}
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, failure("INVALID_CREDENTIAL_FILE", false)
	}
	defer f.Close()
	actual, err := f.Stat()
	if err != nil || !os.SameFile(info, actual) {
		return nil, failure("INVALID_CREDENTIAL_FILE", false)
	}
	out, err := io.ReadAll(io.LimitReader(f, (1<<20)+1))
	if err != nil || len(out) > 1<<20 {
		return nil, failure("INVALID_CREDENTIAL_FILE", false)
	}
	return out, nil
}
func (c *Client) request(ctx context.Context, method, path string, body any) (*http.Response, error) {
	if !time.Now().Before(c.expiresAt) {
		return nil, failure("INVALID_CLIENT_CREDENTIAL", false)
	}
	var input io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil || len(raw) > 65536 {
			return nil, failure("INVALID_REQUEST", false)
		}
		input = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.origin+path, input)
	if err != nil {
		return nil, failure("INVALID_REQUEST", false)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	response, err := c.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, failure("REQUEST_CANCELED", false)
		}
		var unknownAuthority x509.UnknownAuthorityError
		var hostname x509.HostnameError
		var invalidCertificate x509.CertificateInvalidError
		if errors.As(err, &unknownAuthority) || errors.As(err, &hostname) || errors.As(err, &invalidCertificate) {
			return nil, failure("TLS_VERIFICATION_FAILED", false)
		}
		return nil, failure("TRANSPORT_UNAVAILABLE", true)
	}
	return response, nil
}
func protocolError(ctx context.Context, response *http.Response) error {
	raw, err := io.ReadAll(io.LimitReader(response.Body, MaxMetadataBytes+1))
	if err != nil {
		return bodyReadError(ctx)
	}
	if len(raw) > MaxMetadataBytes {
		return failure("INVALID_RESPONSE", false)
	}
	var body struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	_ = json.Unmarshal(raw, &body)
	// Preserve only recognized machine codes; remote text never becomes an error.
	code := body.Error.Code
	switch code {
	case "MTLS_REQUIRED", "CERTIFICATE_INVALID", "INVALID_CREDENTIAL", "NOT_FOUND", "LEASE_EXPIRED", "LEASE_INACTIVE", "OPERATION_CONFLICT", "VALIDATION_FAILED", "INVALID_STATE", "RUNNER_LEASES_DISABLED", "RUNNER_SOURCES_DISABLED", "RUNNER_CHECKOUT_DISABLED", "RUNNER_BUILD_INPUTS_DISABLED", "SOURCE_UNAVAILABLE", "SOURCE_CORRUPT", "SOURCE_TOO_LARGE", "SOURCE_UNSUPPORTED", "SOURCE_RANGE_INVALID", "PKI_UNAVAILABLE":
	default:
		code = "PROTOCOL_ERROR"
	}
	return failure(code, response.StatusCode == 429 || response.StatusCode == 502 || response.StatusCode == 503 || response.StatusCode == 504)
}

// A response can be lost after the server committed an operation. Transport
// failure must permit replay with the same operation ID and proof; malformed
// complete JSON and body limits remain permanent protocol failures.
func bodyReadError(ctx context.Context) error {
	if ctx.Err() != nil {
		return failure("REQUEST_CANCELED", false)
	}
	return failure("TRANSPORT_UNAVAILABLE", true)
}

// foldJSONName follows encoding/json's case-insensitive field matching. Reject
// spelling variants that would otherwise overwrite the same Go struct field.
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

// rejectDuplicateJSON avoids ambiguous repeated fields in authenticated responses.
func rejectDuplicateJSON(decoder *json.Decoder, depth int) bool {
	if depth > 32 {
		return false
	}
	token, err := decoder.Token()
	if err != nil {
		return false
	}
	delimiter, container := token.(json.Delim)
	if !container {
		return true
	}
	switch delimiter {
	case '{':
		keys := map[string]bool{}
		for decoder.More() {
			key, err := decoder.Token()
			name, ok := key.(string)
			if err != nil || !ok || keys[foldJSONName(name)] {
				return false
			}
			keys[foldJSONName(name)] = true
			if !rejectDuplicateJSON(decoder, depth+1) {
				return false
			}
		}
		closing, err := decoder.Token()
		return err == nil && closing == json.Delim('}')
	case '[':
		for decoder.More() {
			if !rejectDuplicateJSON(decoder, depth+1) {
				return false
			}
		}
		closing, err := decoder.Token()
		return err == nil && closing == json.Delim(']')
	default:
		return false
	}
}
func decodeStrict(raw []byte, target any) error {
	scan := json.NewDecoder(bytes.NewReader(raw))
	scan.UseNumber()
	if !rejectDuplicateJSON(scan, 0) {
		return failure("INVALID_RESPONSE", false)
	}
	if _, err := scan.Token(); err != io.EOF {
		return failure("INVALID_RESPONSE", false)
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(target) != nil || d.Decode(new(any)) != io.EOF {
		return failure("INVALID_RESPONSE", false)
	}
	return nil
}
func (c *Client) json(ctx context.Context, method, path string, body, target any, execution bool) error {
	response, err := c.request(ctx, method, path, body)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		return protocolError(ctx, response)
	}
	media := strings.Split(response.Header.Get("Content-Type"), ";")[0]
	if media != "application/json" {
		return failure("INVALID_RESPONSE", false)
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, MaxMetadataBytes+1))
	if err != nil {
		return bodyReadError(ctx)
	}
	if len(raw) > MaxMetadataBytes {
		return failure("INVALID_RESPONSE", false)
	}
	var envelope struct {
		Data      json.RawMessage `json:"data"`
		RequestID string          `json:"request_id"`
	}
	if decodeStrict(raw, &envelope) != nil || len(envelope.Data) == 0 || string(envelope.Data) == "null" || !validID(envelope.RequestID) {
		return failure("INVALID_RESPONSE", false)
	}
	if execution {
		var guard map[string]json.RawMessage
		if json.Unmarshal(envelope.Data, &guard) != nil || string(guard["execution_permitted"]) != "false" {
			return failure("EXECUTION_NOT_SUPPORTED", false)
		}
	}
	return decodeStrict(envelope.Data, target)
}

var sha40 = regexp.MustCompile(`^[a-f0-9]{40}$`)
var hash64 = regexp.MustCompile(`^[a-f0-9]{64}$`)
var ticketValue = regexp.MustCompile(`^sltask_[A-Za-z0-9_-]{43}$`)
var stepIDValue = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,47}$`)

func validID(id string) bool { u, err := uuid.Parse(id); return err == nil && u.String() == id }
func validProof(p Proof) bool {
	return validID(p.OperationID) && validID(p.LeaseID) && p.Attempt > 0 && p.Generation > 0 && hash64.MatchString(p.InputHash) && ticketValue.MatchString(p.TaskTicket)
}
func validUTCTime(value time.Time) bool {
	_, offset := value.Zone()
	return !value.IsZero() && offset == 0
}
func validLease(lease *domain.RunnerLease, runnerID string) bool {
	if lease == nil {
		return false
	}
	for _, id := range []string{lease.ID, lease.ProjectID, lease.PoolID, lease.RunnerID, lease.RunID, lease.JobID, lease.RepositoryID, lease.PipelineVersionID} {
		if !validID(id) {
			return false
		}
	}
	if lease.RunnerID != runnerID || lease.Attempt < 1 || lease.Generation < 1 || lease.Revision < 1 || !sha40.MatchString(lease.CommitSHA) || !hash64.MatchString(lease.InputHash) || !hash64.MatchString(lease.RunInputHash) || !hash64.MatchString(lease.DefinitionHash) || !stepIDValue.MatchString(lease.StepID) || lease.Step.ID != lease.StepID || lease.Step.Type != lease.Type || (lease.Type != "checkout" && lease.Type != "build") || lease.Step.TimeoutSeconds < 60 || lease.Step.TimeoutSeconds > 1800 || lease.CreatedAt.IsZero() || lease.ExpiresAt.IsZero() || lease.DeadlineAt.IsZero() || lease.ExpiresAt.After(lease.DeadlineAt) {
		return false
	}
	if !validUTCTime(lease.CreatedAt) || !validUTCTime(lease.UpdatedAt) || !validUTCTime(lease.LastHeartbeatAt) || !validUTCTime(lease.ExpiresAt) || !validUTCTime(lease.DeadlineAt) || lease.UpdatedAt.Before(lease.CreatedAt) || lease.LastHeartbeatAt.Before(lease.CreatedAt) || !lease.ExpiresAt.After(lease.CreatedAt) || !lease.DeadlineAt.After(lease.CreatedAt) {
		return false
	}
	if lease.Status == "reserved" && lease.EndedAt != nil {
		return false
	}
	if lease.EndedAt != nil && (!validUTCTime(*lease.EndedAt) || lease.EndedAt.Before(lease.CreatedAt)) {
		return false
	}
	if !validStep(lease.Step) {
		return false
	}
	switch lease.Status {
	case "reserved":
		return lease.EndedAt == nil
	case "released", "expired", "revoked":
		return lease.EndedAt != nil
	}
	return false
}
func validStep(step domain.PipelineStepSpec) bool {
	if len(step.DependsOn) > 32 {
		return false
	}
	seen := map[string]bool{}
	for _, id := range step.DependsOn {
		if !stepIDValue.MatchString(id) || seen[id] || id == step.ID {
			return false
		}
		seen[id] = true
	}
	if step.Type == "checkout" {
		return len(step.DependsOn) == 0 && step.Context == "" && step.Dockerfile == ""
	}
	validPath := func(value string, allowDot bool) bool {
		if value == "." {
			return allowDot
		}
		if value == "" || len(value) > 1024 || strings.HasPrefix(value, "/") || strings.ContainsAny(value, "\\\r\n\t:") {
			return false
		}
		for _, part := range strings.Split(value, "/") {
			if part == "" || part == "." || part == ".." || strings.EqualFold(part, ".git") {
				return false
			}
		}
		return true
	}
	return step.Type == "build" && validPath(step.Context, true) && validPath(step.Dockerfile, false)
}
func validSnapshot(s *domain.RunnerSourceSnapshot, runnerID string) bool {
	if s == nil {
		return false
	}
	for _, id := range []string{s.ID, s.ProjectID, s.RunID, s.JobID, s.LeaseID, s.RunnerID, s.RepositoryID, s.PipelineVersionID} {
		if !validID(id) {
			return false
		}
	}
	return s.RunnerID == runnerID && s.Attempt > 0 && s.Generation > 0 && hash64.MatchString(s.InputHash) && hash64.MatchString(s.RunInputHash) && hash64.MatchString(s.DefinitionHash) && sha40.MatchString(s.CommitSHA) && hash64.MatchString(s.SHA256) && s.Format == "saillet-source-tar-v1" && s.Status == "ready" && s.SizeBytes >= 1024 && s.SizeBytes <= MaxArchiveBytes && s.FileCount >= 0 && s.FileCount <= 10000 && validUTCTime(s.CreatedAt)
}
func (c *Client) Identity(ctx context.Context) (*domain.RunnerIdentity, error) {
	var result domain.RunnerIdentity
	if err := c.json(ctx, "GET", "/runner/v1/identity", nil, &result, false); err != nil {
		return nil, err
	}
	if result.ID != c.runnerID || !validID(result.ProjectID) || !validID(result.PoolID) || result.Status != "active" || result.RevokedAt != nil || result.CertificateExpiresAt == nil || !time.Now().Before(*result.CertificateExpiresAt) {
		return nil, failure("INVALID_RESPONSE", false)
	}
	return &result, nil
}
func (c *Client) Claim(ctx context.Context, operationID, architecture string, freeSlots int) (*LeaseResult, error) {
	if !validID(operationID) || (architecture != "amd64" && architecture != "arm64") || freeSlots < 1 || freeSlots > 8 {
		return nil, failure("INVALID_REQUEST", false)
	}
	input := struct {
		OperationID  string `json:"operation_id"`
		Architecture string `json:"architecture"`
		FreeSlots    int    `json:"free_slots"`
	}{operationID, architecture, freeSlots}
	var result LeaseResult
	if err := c.json(ctx, "POST", "/runner/v1/claim", input, &result, true); err != nil {
		return nil, err
	}
	if err := c.checkResult(&result, nil, false); err != nil {
		return nil, err
	}
	if result.Lease != nil && result.Lease.Type != "checkout" {
		return nil, failure("INVALID_RESPONSE", false)
	}
	return &result, nil
}
func (c *Client) checkResult(result *LeaseResult, proof *Proof, release bool) error {
	if result.ExecutionPermitted || result.HeartbeatIntervalSeconds != 15 {
		return failure("INVALID_RESPONSE", false)
	}
	if result.Lease == nil {
		if proof != nil || result.TaskTicket != "" || (result.Reason != "no_available_job" && result.Reason != "no_available_capacity") {
			return failure("INVALID_RESPONSE", false)
		}
		return nil
	}
	if !validLease(result.Lease, c.runnerID) {
		return failure("INVALID_RESPONSE", false)
	}
	if proof != nil && (result.Lease.ID != proof.LeaseID || result.Lease.Attempt != proof.Attempt || result.Lease.Generation != proof.Generation || result.Lease.InputHash != proof.InputHash) {
		return failure("INVALID_RESPONSE", false)
	}
	if release {
		if result.Lease.Status != "released" || result.TaskTicket != "" || result.Lease.EndReason != "not_executed" || result.Lease.EndedAt == nil {
			return failure("INVALID_RESPONSE", false)
		}
	} else if result.Lease.Status != "reserved" || !validProof(Proof{OperationID: uuid.NewString(), LeaseID: result.Lease.ID, Attempt: result.Lease.Attempt, Generation: result.Lease.Generation, InputHash: result.Lease.InputHash, TaskTicket: result.TaskTicket}) {
		return failure("INVALID_RESPONSE", false)
	}
	return nil
}
func (c *Client) mutate(ctx context.Context, path string, proof Proof, release bool) (*LeaseResult, error) {
	if !validProof(proof) {
		return nil, failure("INVALID_REQUEST", false)
	}
	var result LeaseResult
	if err := c.json(ctx, "POST", path, proof, &result, true); err != nil {
		return nil, err
	}
	if err := c.checkResult(&result, &proof, release); err != nil {
		return nil, err
	}
	return &result, nil
}
func (c *Client) Heartbeat(ctx context.Context, proof Proof) (*LeaseResult, error) {
	return c.mutate(ctx, "/runner/v1/heartbeat", proof, false)
}
func (c *Client) Release(ctx context.Context, proof Proof) (*LeaseResult, error) {
	return c.mutate(ctx, "/runner/v1/release", proof, true)
}
func (c *Client) Lease(ctx context.Context, id string) (*domain.RunnerLease, error) {
	if !validID(id) {
		return nil, failure("INVALID_REQUEST", false)
	}
	var result struct {
		Lease              *domain.RunnerLease `json:"lease"`
		ExecutionPermitted bool                `json:"execution_permitted"`
	}
	if err := c.json(ctx, "GET", "/runner/v1/leases/"+id, nil, &result, true); err != nil {
		return nil, err
	}
	if !validLease(result.Lease, c.runnerID) || result.Lease.ID != id {
		return nil, failure("INVALID_RESPONSE", false)
	}
	return result.Lease, nil
}
func (c *Client) PrepareSource(ctx context.Context, proof Proof) (*SourceResult, error) {
	if !validProof(proof) {
		return nil, failure("INVALID_REQUEST", false)
	}
	var result SourceResult
	if err := c.json(ctx, "POST", "/runner/v1/source-snapshots", proof, &result, true); err != nil {
		return nil, err
	}
	if !validSnapshot(result.Snapshot, c.runnerID) || result.Snapshot.LeaseID != proof.LeaseID || result.Snapshot.Attempt != proof.Attempt || result.Snapshot.Generation != proof.Generation || result.Snapshot.InputHash != proof.InputHash {
		return nil, failure("INVALID_RESPONSE", false)
	}
	return &result, nil
}
func (c *Client) ReadSourceChunk(ctx context.Context, snapshot domain.RunnerSourceSnapshot, proof Proof, offset, length int64) ([]byte, error) {
	if !validSnapshot(&snapshot, c.runnerID) || !validProof(proof) || snapshot.LeaseID != proof.LeaseID || snapshot.Attempt != proof.Attempt || snapshot.Generation != proof.Generation || snapshot.InputHash != proof.InputHash || offset < 0 || offset >= snapshot.SizeBytes || length < 1 || length > MaxChunkBytes {
		return nil, failure("INVALID_REQUEST", false)
	}
	input := struct {
		Proof
		Offset int64 `json:"offset"`
		Length int64 `json:"length"`
	}{proof, offset, length}
	response, err := c.request(ctx, "POST", "/runner/v1/source-snapshots/"+snapshot.ID+"/content", input)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != 206 {
		return nil, protocolError(ctx, response)
	}
	expected := min(length, snapshot.SizeBytes-offset)
	if response.Header.Get("Content-Type") != "application/octet-stream" || response.Header.Get("Content-Range") != fmt.Sprintf("bytes %d-%d/%d", offset, offset+expected-1, snapshot.SizeBytes) || response.Header.Get("X-Saillet-Source-SHA256") != snapshot.SHA256 || response.Header.Get("X-Saillet-Source-Size") != strconv.FormatInt(snapshot.SizeBytes, 10) || response.Header.Get("X-Saillet-Execution-Permitted") != "false" || response.Header.Get("Cache-Control") != "no-store" || (response.ContentLength >= 0 && response.ContentLength != expected) {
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

// IsTemporary exposes retry classification without exposing underlying network errors.
func IsTemporary(err error) bool {
	var remote *Error
	return errors.As(err, &remote) && remote.Temporary
}
