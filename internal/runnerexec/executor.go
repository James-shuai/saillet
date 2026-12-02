// Package runnerexec implements the mTLS Runner execution bridge for BuildKit
// container image builds and optional post-build Trivy vulnerability scanning.
package runnerexec

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
	"saillet/internal/runnerpki"
)

const (
	// MaxLogSegmentBytes bounds every log chunk uploaded to /runner/v1/executions/logs.
	MaxLogSegmentBytes = 32 << 10
	// MaxArtifactTarBytes matches the server limit on OCI-layout tar artifacts.
	MaxArtifactTarBytes int64 = 32 << 20
	maxResponseBytes    int64 = 128 << 10
	maxTrivyStdoutBytes int64 = 4 << 20
	maxTrivyStderrBytes int64 = 64 << 10
	maxErrorBytes             = 1024
	logFlushThreshold         = 4 << 10
	logFlushInterval          = 500 * time.Millisecond
	ociLayoutMediaType        = "application/vnd.oci.image.layout.v1+tar"
	ociLayoutFormat           = "oci-layout"
)

var containerNamePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)

// Error represents a structured runner execution failure with a machine-readable code.
type Error struct {
	Code    string
	Message string
	Cause   error
}

func (e *Error) Error() string {
	if e.Message != "" {
		return "runnerexec: " + e.Code + ": " + e.Message
	}
	return "runnerexec: " + e.Code
}

func (e *Error) Unwrap() error { return e.Cause }

func execFailure(code, message string, cause error) error {
	return &Error{Code: code, Message: message, Cause: cause}
}

// ClientConfig holds the mTLS credentials and origin used to talk to the Runner API.
type ClientConfig struct {
	ServerOrigin   string
	ServerCAFile   string
	ClientCertFile string
	ClientKeyFile  string
}

// BuildCommandParams describes the resolved paths and options for a BuildKit invocation.
type BuildCommandParams struct {
	BuildkitAddr     string
	BuildctlBin      string
	ContextDir       string
	DockerfileDir    string
	DockerfileName   string
	OCITarPath       string
	MetadataPath     string
	PushImageRef     string
	InsecureRegistry bool
}

// ExecuteBuildConfig configures a single BuildKit build execution reported over mTLS.
type ExecuteBuildConfig struct {
	Client ClientConfig

	RunID      string
	JobID      string
	StepID     string
	LeaseID    string
	TTLSeconds int

	ContextDir string
	Dockerfile string

	BuildkitAddr        string
	BuildkitContainer   string
	ContainerContextDir string
	BuildctlBin         string
	DockerBin           string

	// CustomCommand optionally overrides command construction for testing.
	CustomCommand func(ctx context.Context, params BuildCommandParams) *exec.Cmd

	PushImageRef     string
	InsecureRegistry bool

	TrivyCommand   string
	TrivyContainer string

	// WorkDir optionally specifies the base directory for temporary build outputs.
	WorkDir string
}

// TrivySummary holds a compact, bounded vulnerability summary from a Trivy scan.
type TrivySummary struct {
	Status         string         `json:"status"`
	Target         string         `json:"target"`
	TotalCount     int            `json:"total_vulnerabilities"`
	SeverityCounts map[string]int `json:"severity_counts,omitempty"`
	Error          string         `json:"error,omitempty"`
}

// ExecuteBuildResult describes the recorded outcome of ExecuteBuild.
type ExecuteBuildResult struct {
	ExecutionID    string         `json:"execution_id"`
	RunID          string         `json:"run_id"`
	JobID          string         `json:"job_id"`
	Attempt        int            `json:"attempt"`
	Generation     int64          `json:"generation"`
	Status         string         `json:"status"`
	ExitCode       int            `json:"exit_code"`
	ArtifactID     string         `json:"artifact_id,omitempty"`
	ArtifactSHA256 string         `json:"artifact_sha256,omitempty"`
	ArtifactSize   int64          `json:"artifact_size,omitempty"`
	ImageRef       string         `json:"image_ref,omitempty"`
	Digest         string         `json:"digest,omitempty"`
	LogSegments    int64          `json:"log_segments"`
	TrivySummary   *TrivySummary  `json:"trivy_summary,omitempty"`
	Outputs        map[string]any `json:"outputs,omitempty"`
	Error          string         `json:"error,omitempty"`
}

type execClient struct {
	origin    string
	runnerID  string
	expiresAt time.Time
	http      *http.Client
	transport *http.Transport
}

func newExecClient(cfg ClientConfig) (*execClient, error) {
	origin, err := url.Parse(cfg.ServerOrigin)
	if err != nil || origin.Scheme != "https" || origin.Host == "" || origin.Hostname() == "" ||
		origin.User != nil || origin.Path != "" || origin.RawPath != "" || origin.RawQuery != "" ||
		origin.ForceQuery || origin.Fragment != "" || origin.Opaque != "" ||
		strings.ContainsAny(cfg.ServerOrigin, "\\\r\n\t ") {
		return nil, execFailure("INVALID_ORIGIN", "invalid runner server origin", nil)
	}
	if port := origin.Port(); port != "" {
		v, e := strconv.Atoi(port)
		if e != nil || v < 1 || v > 65535 {
			return nil, execFailure("INVALID_ORIGIN", "invalid runner server port", nil)
		}
	}
	caRaw, err := readCredentialFile(cfg.ServerCAFile, false)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	remaining := caRaw
	caCount := 0
	for len(bytes.TrimSpace(remaining)) > 0 {
		block, rest := pem.Decode(remaining)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, execFailure("INVALID_SERVER_CA", "invalid CA PEM block", nil)
		}
		cert, parseErr := x509.ParseCertificate(block.Bytes)
		if parseErr != nil || !cert.IsCA || !cert.BasicConstraintsValid || cert.KeyUsage&x509.KeyUsageCertSign == 0 {
			return nil, execFailure("INVALID_SERVER_CA", "invalid CA certificate", parseErr)
		}
		roots.AddCert(cert)
		caCount++
		remaining = rest
	}
	if caCount == 0 {
		return nil, execFailure("INVALID_SERVER_CA", "empty CA bundle", nil)
	}

	certRaw, err := readCredentialFile(cfg.ClientCertFile, false)
	if err != nil {
		return nil, err
	}
	keyRaw, err := readCredentialFile(cfg.ClientKeyFile, true)
	if err != nil {
		return nil, err
	}
	pair, err := tls.X509KeyPair(certRaw, keyRaw)
	clear(keyRaw)
	if err != nil || len(pair.Certificate) == 0 {
		return nil, execFailure("INVALID_CLIENT_CREDENTIAL", "invalid client certificate or key", err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, execFailure("INVALID_CLIENT_CREDENTIAL", "invalid client certificate", err)
	}
	runnerID, err := runnerpki.Identity(leaf)
	now := time.Now()
	if err != nil || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return nil, execFailure("INVALID_CLIENT_CREDENTIAL", "client certificate identity or validity check failed", err)
	}
	pair.Leaf = leaf

	transport := &http.Transport{
		Proxy: nil,
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSClientConfig: &tls.Config{
			MinVersion:   tls.VersionTLS13,
			RootCAs:      roots,
			Certificates: []tls.Certificate{pair},
		},
		TLSHandshakeTimeout:    10 * time.Second,
		ResponseHeaderTimeout:  60 * time.Second,
		MaxResponseHeaderBytes: 16 << 10,
		MaxConnsPerHost:        4,
		MaxIdleConnsPerHost:    4,
		IdleConnTimeout:        30 * time.Second,
		DisableCompression:     true,
	}
	httpClient := &http.Client{
		Transport: transport,
		Timeout:   2 * time.Minute,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return &execClient{
		origin:    origin.String(),
		runnerID:  runnerID,
		expiresAt: leaf.NotAfter,
		http:      httpClient,
		transport: transport,
	}, nil
}

func (c *execClient) Close() {
	c.transport.CloseIdleConnections()
}

func readCredentialFile(name string, private bool) ([]byte, error) {
	if name == "" {
		return nil, execFailure("INVALID_CREDENTIAL_FILE", "credential file path is empty", nil)
	}
	pathAbs, err := filepath.Abs(name)
	if err != nil {
		return nil, execFailure("INVALID_CREDENTIAL_FILE", "invalid credential file path", err)
	}
	current := string(filepath.Separator)
	for _, part := range strings.Split(strings.TrimPrefix(filepath.Clean(pathAbs), string(filepath.Separator)), string(filepath.Separator)) {
		if part == "" {
			continue
		}
		current = filepath.Join(current, part)
		info, statErr := os.Lstat(current)
		if statErr != nil || info.Mode()&os.ModeSymlink != 0 {
			return nil, execFailure("INVALID_CREDENTIAL_FILE", "credential path must not contain symlinks", statErr)
		}
	}
	info, err := os.Lstat(pathAbs)
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > 1<<20 {
		return nil, execFailure("INVALID_CREDENTIAL_FILE", "credential file must be a regular bounded file", err)
	}
	if private {
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || int(stat.Uid) != os.Getuid() || info.Mode().Perm() != 0600 {
			return nil, execFailure("INVALID_CREDENTIAL_FILE", "private key must be owner-only 0600", nil)
		}
	}
	f, err := os.OpenFile(pathAbs, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, execFailure("INVALID_CREDENTIAL_FILE", "failed to open credential file", err)
	}
	defer f.Close()
	actual, err := f.Stat()
	if err != nil || !os.SameFile(info, actual) {
		return nil, execFailure("INVALID_CREDENTIAL_FILE", "credential file changed during read", err)
	}
	raw, err := io.ReadAll(io.LimitReader(f, (1<<20)+1))
	if err != nil || len(raw) > 1<<20 {
		return nil, execFailure("INVALID_CREDENTIAL_FILE", "credential file exceeds size bound", err)
	}
	return raw, nil
}

func (c *execClient) doJSON(ctx context.Context, path string, payload any, expectStatus int, out any) error {
	if !time.Now().Before(c.expiresAt) {
		return execFailure("INVALID_CLIENT_CREDENTIAL", "client certificate expired", nil)
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return execFailure("INVALID_REQUEST", "failed to marshal JSON request", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.origin+path, bytes.NewReader(raw))
	if err != nil {
		return execFailure("INVALID_REQUEST", "failed to create request", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	return c.executeRequest(ctx, req, []int{expectStatus}, out)
}

func (c *execClient) executeRequest(ctx context.Context, req *http.Request, validStatuses []int, out any) error {
	resp, err := c.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return execFailure("REQUEST_CANCELED", "request canceled", ctx.Err())
		}
		var unknownAuth x509.UnknownAuthorityError
		var hostErr x509.HostnameError
		var certInvalid x509.CertificateInvalidError
		if errors.As(err, &unknownAuth) || errors.As(err, &hostErr) || errors.As(err, &certInvalid) {
			return execFailure("TLS_VERIFICATION_FAILED", "TLS verification failed", err)
		}
		return execFailure("TRANSPORT_UNAVAILABLE", "control plane request failed", err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		if ctx.Err() != nil {
			return execFailure("REQUEST_CANCELED", "response read canceled", ctx.Err())
		}
		return execFailure("TRANSPORT_UNAVAILABLE", "failed reading control plane response", err)
	}
	if int64(len(body)) > maxResponseBytes {
		return execFailure("INVALID_RESPONSE", "control plane response exceeded size limit", nil)
	}

	statusOK := false
	for _, s := range validStatuses {
		if resp.StatusCode == s {
			statusOK = true
			break
		}
	}
	if !statusOK {
		return parseProtocolError(body, resp.StatusCode)
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(body, out); err != nil {
		return execFailure("INVALID_RESPONSE", "invalid JSON response from control plane", err)
	}
	return nil
}

func parseProtocolError(body []byte, status int) error {
	var parsed struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	_ = json.Unmarshal(body, &parsed)
	code := parsed.Error.Code
	switch code {
	case "MTLS_REQUIRED", "CERTIFICATE_INVALID", "INVALID_CREDENTIAL", "UNAUTHORIZED", "FORBIDDEN",
		"NOT_FOUND", "REVISION_CONFLICT", "INVALID_STATE", "OPERATION_CONFLICT", "STALE_GENERATION",
		"VALIDATION_FAILED", "ARTIFACT_TOO_LARGE", "ARTIFACT_UNAVAILABLE", "PKI_UNAVAILABLE",
		"RUNNER_EXECUTION_FACTS_DISABLED", "RUNNER_UNAVAILABLE":
	default:
		code = "PROTOCOL_ERROR"
	}
	return execFailure(code, fmt.Sprintf("HTTP %d", status), nil)
}

type startRequest struct {
	OperationID string `json:"operation_id"`
	LeaseID     string `json:"lease_id,omitempty"`
	RunID       string `json:"run_id"`
	JobID       string `json:"job_id"`
	StepID      string `json:"step_id,omitempty"`
	TTLSeconds  int    `json:"ttl_seconds,omitempty"`
}

type startResponse struct {
	Data struct {
		Execution *struct {
			ID         string `json:"id"`
			RunID      string `json:"run_id"`
			JobID      string `json:"job_id"`
			Attempt    int    `json:"attempt"`
			Generation int64  `json:"generation"`
		} `json:"execution"`
		ExecutionID string `json:"execution_id"`
		Attempt     int    `json:"attempt"`
		Generation  int64  `json:"generation"`
	} `json:"data"`
}

type executionHandle struct {
	ExecutionID string
	RunID       string
	JobID       string
	Attempt     int
	Generation  int64
}

func (c *execClient) startExecution(ctx context.Context, req startRequest) (*executionHandle, error) {
	var resp startResponse
	if err := c.doJSON(ctx, "/runner/v1/executions/start", req, http.StatusOK, &resp); err != nil {
		return nil, err
	}
	h := &executionHandle{
		RunID: req.RunID,
		JobID: req.JobID,
	}
	if resp.Data.Execution != nil {
		h.ExecutionID = resp.Data.Execution.ID
		h.Attempt = resp.Data.Execution.Attempt
		h.Generation = resp.Data.Execution.Generation
		if resp.Data.Execution.RunID != "" && resp.Data.Execution.RunID != req.RunID {
			return nil, execFailure("INVALID_RESPONSE", "start response run_id mismatch", nil)
		}
		if resp.Data.Execution.JobID != "" && resp.Data.Execution.JobID != req.JobID {
			return nil, execFailure("INVALID_RESPONSE", "start response job_id mismatch", nil)
		}
	} else {
		h.ExecutionID = resp.Data.ExecutionID
		h.Attempt = resp.Data.Attempt
		h.Generation = resp.Data.Generation
	}
	if h.Attempt < 1 || h.Generation < 1 {
		return nil, execFailure("INVALID_RESPONSE", "start response missing valid attempt or generation", nil)
	}
	return h, nil
}

type logRequest struct {
	RunID      string `json:"run_id"`
	JobID      string `json:"job_id"`
	Attempt    int    `json:"attempt"`
	Generation int64  `json:"generation"`
	Sequence   int64  `json:"sequence"`
	Stream     string `json:"stream"`
	Content    string `json:"content"`
}

func (c *execClient) appendLog(ctx context.Context, req logRequest) error {
	return c.doJSON(ctx, "/runner/v1/executions/logs", req, http.StatusOK, nil)
}

type artifactMetadata struct {
	RunID      string `json:"run_id"`
	JobID      string `json:"job_id"`
	Attempt    int    `json:"attempt"`
	Generation int64  `json:"generation"`
	MediaType  string `json:"media_type,omitempty"`
	Format     string `json:"format,omitempty"`
}

type artifactResponse struct {
	Data struct {
		ID        string `json:"id"`
		SHA256    string `json:"sha256"`
		SizeBytes int64  `json:"size_bytes"`
	} `json:"data"`
}

func (c *execClient) uploadArtifact(ctx context.Context, h *executionHandle, tarPath string) (artifactID, digestHex string, size int64, err error) {
	if !time.Now().Before(c.expiresAt) {
		return "", "", 0, execFailure("INVALID_CLIENT_CREDENTIAL", "client certificate expired", nil)
	}
	info, err := os.Stat(tarPath)
	if err != nil {
		return "", "", 0, execFailure("ARTIFACT_UNAVAILABLE", "failed to stat OCI artifact", err)
	}
	if !info.Mode().IsRegular() || info.Size() == 0 {
		return "", "", 0, execFailure("VALIDATION_FAILED", "OCI artifact is empty or not a regular file", nil)
	}
	if info.Size() > MaxArtifactTarBytes {
		return "", "", 0, execFailure("ARTIFACT_TOO_LARGE", "OCI artifact exceeds 32 MiB limit", nil)
	}

	tarBytes, err := os.ReadFile(tarPath)
	if err != nil {
		return "", "", 0, execFailure("ARTIFACT_UNAVAILABLE", "failed reading OCI artifact", err)
	}
	if int64(len(tarBytes)) > MaxArtifactTarBytes {
		return "", "", 0, execFailure("ARTIFACT_TOO_LARGE", "OCI artifact exceeds 32 MiB limit", nil)
	}
	sum := sha256.Sum256(tarBytes)
	digestHex = hex.EncodeToString(sum[:])
	size = int64(len(tarBytes))

	metaJSON, err := json.Marshal(artifactMetadata{
		RunID:      h.RunID,
		JobID:      h.JobID,
		Attempt:    h.Attempt,
		Generation: h.Generation,
		MediaType:  ociLayoutMediaType,
		Format:     ociLayoutFormat,
	})
	if err != nil {
		return "", "", 0, execFailure("INVALID_REQUEST", "failed marshaling artifact metadata", err)
	}

	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	if err := mw.WriteField("metadata", string(metaJSON)); err != nil {
		return "", "", 0, execFailure("INVALID_REQUEST", "failed writing artifact metadata field", err)
	}
	part, err := mw.CreateFormFile("artifact", "artifact.tar")
	if err != nil {
		return "", "", 0, execFailure("INVALID_REQUEST", "failed creating artifact form file", err)
	}
	if _, err := part.Write(tarBytes); err != nil {
		return "", "", 0, execFailure("INVALID_REQUEST", "failed writing artifact bytes", err)
	}
	if err := mw.Close(); err != nil {
		return "", "", 0, execFailure("INVALID_REQUEST", "failed finalizing multipart payload", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.origin+"/runner/v1/executions/artifacts", bytes.NewReader(body.Bytes()))
	if err != nil {
		return "", "", 0, execFailure("INVALID_REQUEST", "failed creating artifact upload request", err)
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("Accept", "application/json")

	var resp artifactResponse
	if err := c.executeRequest(ctx, req, []int{http.StatusCreated, http.StatusOK}, &resp); err != nil {
		return "", "", 0, err
	}
	if resp.Data.SHA256 != "" && resp.Data.SHA256 != digestHex {
		return "", "", 0, execFailure("INVALID_RESPONSE", "artifact SHA-256 mismatch from server", nil)
	}
	return resp.Data.ID, digestHex, size, nil
}

type completeRequest struct {
	RunID      string         `json:"run_id"`
	JobID      string         `json:"job_id"`
	Attempt    int            `json:"attempt"`
	Generation int64          `json:"generation"`
	Status     string         `json:"status"`
	ExitCode   *int           `json:"exit_code,omitempty"`
	Error      string         `json:"error,omitempty"`
	Outputs    map[string]any `json:"outputs,omitempty"`
}

func (c *execClient) completeExecution(ctx context.Context, req completeRequest) error {
	return c.doJSON(ctx, "/runner/v1/executions/complete", req, http.StatusOK, nil)
}

// logStreamer coordinates ordered, bounded (<= 32 KiB) log segment uploads across stdout, stderr, and system streams.
type logStreamer struct {
	client *execClient
	handle *executionHandle

	mu       sync.Mutex
	sequence int64
	firstErr error
}

func newLogStreamer(client *execClient, handle *executionHandle) *logStreamer {
	return &logStreamer{client: client, handle: handle}
}

func (s *logStreamer) send(ctx context.Context, stream, content string) {
	chunks := splitLogChunks(content, MaxLogSegmentBytes)
	for _, chunk := range chunks {
		s.mu.Lock()
		seq := s.sequence
		s.sequence++
		s.mu.Unlock()

		req := logRequest{
			RunID:      s.handle.RunID,
			JobID:      s.handle.JobID,
			Attempt:    s.handle.Attempt,
			Generation: s.handle.Generation,
			Sequence:   seq,
			Stream:     stream,
			Content:    chunk,
		}
		err := s.client.appendLog(ctx, req)
		if err != nil {
			s.mu.Lock()
			if s.firstErr == nil {
				s.firstErr = err
			}
			s.mu.Unlock()
		}
	}
}

func (s *logStreamer) count() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sequence
}

func (s *logStreamer) err() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.firstErr
}

// streamLogWriter implements io.Writer for a single process stream (stdout/stderr),
// flushing bounded <= 32 KiB chunks as output arrives.
type streamLogWriter struct {
	ctx       context.Context
	streamer  *logStreamer
	stream    string
	mu        sync.Mutex
	buf       []byte
	lastFlush time.Time
	tail      []byte
	maxTail   int
}

func newStreamLogWriter(ctx context.Context, streamer *logStreamer, stream string, maxTail int) *streamLogWriter {
	return &streamLogWriter{
		ctx:       ctx,
		streamer:  streamer,
		stream:    stream,
		lastFlush: time.Now(),
		maxTail:   maxTail,
	}
}

func (w *streamLogWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	var toSend []string

	w.mu.Lock()
	if w.maxTail > 0 {
		w.tail = append(w.tail, p...)
		if len(w.tail) > w.maxTail {
			w.tail = append([]byte(nil), w.tail[len(w.tail)-w.maxTail:]...)
		}
	}
	w.buf = append(w.buf, p...)
	for len(w.buf) >= MaxLogSegmentBytes {
		cut := utf8SafeCut(w.buf, MaxLogSegmentBytes)
		toSend = append(toSend, string(w.buf[:cut]))
		w.buf = append(w.buf[:0], w.buf[cut:]...)
		w.lastFlush = time.Now()
	}
	if len(w.buf) > 0 && (len(w.buf) >= logFlushThreshold || time.Since(w.lastFlush) >= logFlushInterval) {
		if idx := bytes.LastIndexByte(w.buf, '\n'); idx >= 0 {
			toSend = append(toSend, string(w.buf[:idx+1]))
			w.buf = append(w.buf[:0], w.buf[idx+1:]...)
			w.lastFlush = time.Now()
		}
	}
	w.mu.Unlock()

	for _, chunk := range toSend {
		w.streamer.send(w.ctx, w.stream, chunk)
	}
	return len(p), nil
}

func (w *streamLogWriter) Flush(ctx context.Context) {
	w.mu.Lock()
	if len(w.buf) == 0 {
		w.mu.Unlock()
		return
	}
	remaining := string(w.buf)
	w.buf = nil
	w.lastFlush = time.Now()
	w.mu.Unlock()

	w.streamer.send(ctx, w.stream, remaining)
}

func (w *streamLogWriter) Tail() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return strings.TrimSpace(strings.ToValidUTF8(string(w.tail), "\uFFFD"))
}

// utf8SafeCut returns an index <= limit that does not split a trailing multi-byte UTF-8 rune.
func utf8SafeCut(b []byte, limit int) int {
	if len(b) <= limit {
		return len(b)
	}
	cut := limit
	// Walk back up to 3 bytes if limit lands in the middle of a multi-byte sequence.
	for back := 0; back < utf8.UTFMax && cut > 0; back++ {
		if utf8.RuneStart(b[cut]) {
			return cut
		}
		cut--
	}
	if cut == 0 {
		return limit
	}
	return cut
}

// splitLogChunks converts s to valid UTF-8 and splits it into slices each <= maxBytes bytes
// on rune boundaries.
func splitLogChunks(s string, maxBytes int) []string {
	if s == "" || maxBytes <= 0 {
		return nil
	}
	valid := strings.ToValidUTF8(s, "\uFFFD")
	var out []string
	for len(valid) > maxBytes {
		cut := maxBytes
		for cut > 0 && !utf8.RuneStart(valid[cut]) {
			cut--
		}
		if cut == 0 {
			_, size := utf8.DecodeRuneInString(valid)
			if size <= 0 {
				size = 1
			}
			cut = size
		}
		out = append(out, valid[:cut])
		valid = valid[cut:]
	}
	if len(valid) > 0 {
		out = append(out, valid)
	}
	return out
}

func validateNoUnsafeChars(value, field string, allowSlash bool) error {
	if !utf8.ValidString(value) {
		return execFailure("INVALID_ARGUMENTS", field+" must be valid UTF-8", nil)
	}
	for _, r := range value {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return execFailure("INVALID_ARGUMENTS", field+" must not contain whitespace or control characters", nil)
		}
		if !allowSlash && (r == '/' || r == '\\') {
			return execFailure("INVALID_ARGUMENTS", field+" contains invalid separator", nil)
		}
	}
	return nil
}

func validateContainerName(name, field string) error {
	if !containerNamePattern.MatchString(name) {
		return execFailure("INVALID_ARGUMENTS", field+" is not a valid container name", nil)
	}
	return nil
}

func validateImageRef(ref string) error {
	if len(ref) > 512 {
		return execFailure("INVALID_ARGUMENTS", "image_ref is too long", nil)
	}
	if err := validateNoUnsafeChars(ref, "image_ref", true); err != nil {
		return err
	}
	if strings.ContainsAny(ref, ",;\"'`$") {
		return execFailure("INVALID_ARGUMENTS", "image_ref contains disallowed characters", nil)
	}
	return nil
}

func resolveBuildPaths(contextDir, dockerfile string) (absCtx, absDFDir, dfName, relDFSlash string, err error) {
	if strings.TrimSpace(contextDir) == "" {
		return "", "", "", "", execFailure("INVALID_ARGUMENTS", "context_dir is required", nil)
	}
	absCtx, err = filepath.Abs(contextDir)
	if err != nil {
		return "", "", "", "", execFailure("INVALID_ARGUMENTS", "invalid context_dir", err)
	}
	ctxInfo, err := os.Stat(absCtx)
	if err != nil || !ctxInfo.IsDir() {
		return "", "", "", "", execFailure("INVALID_ARGUMENTS", "context_dir must be an existing directory", err)
	}

	if strings.TrimSpace(dockerfile) == "" {
		dockerfile = "Dockerfile"
	}
	if strings.ContainsAny(dockerfile, "\x00\r\n") {
		return "", "", "", "", execFailure("INVALID_ARGUMENTS", "dockerfile contains invalid control characters", nil)
	}
	var candidate string
	if filepath.IsAbs(dockerfile) {
		candidate = filepath.Clean(dockerfile)
	} else {
		candidate = filepath.Clean(filepath.Join(absCtx, dockerfile))
	}
	rel, err := filepath.Rel(absCtx, candidate)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", "", "", "", execFailure("INVALID_ARGUMENTS", "dockerfile must stay within context_dir", err)
	}
	dfInfo, err := os.Stat(candidate)
	if err != nil || !dfInfo.Mode().IsRegular() {
		return "", "", "", "", execFailure("INVALID_ARGUMENTS", "dockerfile does not exist in context_dir", err)
	}
	absDFDir = filepath.Dir(candidate)
	dfName = filepath.Base(candidate)
	relDFSlash = filepath.ToSlash(rel)
	return absCtx, absDFDir, dfName, relDFSlash, nil
}

// BuildDirectArgs constructs the argument list for a direct `buildctl` invocation.
func BuildDirectArgs(p BuildCommandParams) []string {
	args := []string{
		"--addr", p.BuildkitAddr,
		"build",
		"--frontend", "dockerfile.v0",
		"--local", "context=" + p.ContextDir,
		"--local", "dockerfile=" + p.DockerfileDir,
		"--opt", "filename=" + p.DockerfileName,
		"--metadata-file", p.MetadataPath,
		"--output", "type=oci,dest=" + p.OCITarPath,
	}
	if p.PushImageRef != "" {
		outSpec := "type=image,name=" + p.PushImageRef + ",push=true,oci-mediatypes=true"
		if p.InsecureRegistry {
			outSpec += ",registry.insecure=true"
		}
		args = append(args, "--output", outSpec)
	}
	return args
}

// BuildContainerExecArgs constructs the argument list for `docker exec <container> buildctl ...`.
func BuildContainerExecArgs(container string, p BuildCommandParams) []string {
	args := []string{"exec", container, p.BuildctlBin}
	args = append(args, BuildDirectArgs(p)...)
	return args
}

// ExecuteBuild runs a BuildKit build (direct or via docker exec), streams stdout/stderr logs
// in <= 32 KiB segments, uploads any produced OCI-layout tar artifact, runs optional Trivy
// scanning, and reports authoritative start/complete execution facts over TLS 1.3 mTLS.
func ExecuteBuild(ctx context.Context, cfg ExecuteBuildConfig) (*ExecuteBuildResult, error) {
	if strings.TrimSpace(cfg.RunID) == "" || strings.TrimSpace(cfg.JobID) == "" {
		return nil, execFailure("INVALID_ARGUMENTS", "run_id and job_id are required", nil)
	}
	if cfg.BuildkitAddr == "" {
		cfg.BuildkitAddr = "unix:///run/buildkit/buildkitd.sock"
	}
	if err := validateNoUnsafeChars(cfg.BuildkitAddr, "buildkit_addr", true); err != nil {
		return nil, err
	}
	if cfg.BuildctlBin == "" {
		cfg.BuildctlBin = "buildctl"
	}
	if cfg.DockerBin == "" {
		cfg.DockerBin = "docker"
	}
	if cfg.BuildkitContainer != "" {
		if err := validateContainerName(cfg.BuildkitContainer, "buildkit_container"); err != nil {
			return nil, err
		}
	}
	if cfg.TrivyContainer != "" {
		if err := validateContainerName(cfg.TrivyContainer, "trivy_container"); err != nil {
			return nil, err
		}
	}
	if cfg.PushImageRef != "" {
		if err := validateImageRef(cfg.PushImageRef); err != nil {
			return nil, err
		}
	}

	absCtx, absDFDir, dfName, relDFSlash, err := resolveBuildPaths(cfg.ContextDir, cfg.Dockerfile)
	if err != nil {
		return nil, err
	}

	client, err := newExecClient(cfg.Client)
	if err != nil {
		return nil, err
	}
	defer client.Close()

	ttlSeconds := cfg.TTLSeconds
	if ttlSeconds == 0 {
		if deadline, ok := ctx.Deadline(); ok {
			rem := int(time.Until(deadline).Seconds()) + 60
			if rem < 60 {
				rem = 60
			}
			if rem > 1800 {
				rem = 1800
			}
			ttlSeconds = rem
		} else {
			ttlSeconds = 600
		}
	}

	handle, err := client.startExecution(ctx, startRequest{
		OperationID: uuid.NewString(),
		LeaseID:     cfg.LeaseID,
		RunID:       cfg.RunID,
		JobID:       cfg.JobID,
		StepID:      cfg.StepID,
		TTLSeconds:  ttlSeconds,
	})
	if err != nil {
		return nil, err
	}

	result := &ExecuteBuildResult{
		ExecutionID: handle.ExecutionID,
		RunID:       handle.RunID,
		JobID:       handle.JobID,
		Attempt:     handle.Attempt,
		Generation:  handle.Generation,
		ImageRef:    cfg.PushImageRef,
		Outputs:     map[string]any{},
	}

	streamer := newLogStreamer(client, handle)

	tmpDir, err := os.MkdirTemp(cfg.WorkDir, "saillet-exec-*")
	if err != nil {
		return finalizeFailed(ctx, client, streamer, result, 1, execFailure("WORK_DIR_UNAVAILABLE", "failed creating temp build directory", err))
	}
	defer os.RemoveAll(tmpDir)

	ociTarPath := filepath.Join(tmpDir, "artifact.tar")
	metadataPath := filepath.Join(tmpDir, "metadata.json")

	exitCode, buildErr := runBuildStep(ctx, cfg, handle, streamer, absCtx, absDFDir, dfName, relDFSlash, ociTarPath, metadataPath)
	result.ExitCode = exitCode
	if buildErr != nil {
		return finalizeFailed(ctx, client, streamer, result, exitCode, buildErr)
	}

	// Extract image digest from BuildKit metadata JSON if produced.
	digest := extractMetadataDigest(metadataPath)
	if digest == "" {
		digest = extractOCITarDigest(ociTarPath)
	}
	if digest != "" {
		result.Digest = digest
		result.Outputs["digest"] = digest
	}
	if cfg.PushImageRef != "" {
		result.Outputs["image_ref"] = cfg.PushImageRef
	}

	// Upload OCI-layout tar artifact if produced (or record digest metadata when
	// a larger pushed image already exists in the OCI registry).
	if info, statErr := os.Stat(ociTarPath); statErr == nil && info.Mode().IsRegular() && info.Size() > 0 {
		if info.Size() > MaxArtifactTarBytes && cfg.PushImageRef != "" && digest != "" {
			shaHex, hashErr := hashFileSHA256(ociTarPath)
			if hashErr != nil {
				shaHex = strings.TrimPrefix(digest, "sha256:")
			}
			result.ArtifactSHA256 = shaHex
			result.ArtifactSize = info.Size()
			result.Outputs["artifact_sha256"] = shaHex
			streamer.send(ctx, "system", fmt.Sprintf("skipped inline OCI tar upload (%d bytes > %d bytes limit); image pushed to registry %s (%s)\n", info.Size(), MaxArtifactTarBytes, cfg.PushImageRef, digest))
		} else {
			artID, shaHex, sizeBytes, uploadErr := client.uploadArtifact(ctx, handle, ociTarPath)
			if uploadErr != nil {
				streamer.send(ctx, "system", fmt.Sprintf("artifact upload failed: %v\n", uploadErr))
				return finalizeFailed(ctx, client, streamer, result, 1, uploadErr)
			}
			result.ArtifactID = artID
			result.ArtifactSHA256 = shaHex
			result.ArtifactSize = sizeBytes
			if artID != "" {
				result.Outputs["artifact_id"] = artID
			}
			result.Outputs["artifact_sha256"] = shaHex
			streamer.send(ctx, "system", fmt.Sprintf("uploaded OCI artifact sha256=%s size=%d\n", shaHex, sizeBytes))
		}
	}

	// Optional post-build Trivy vulnerability scan (non-blocking).
	if (cfg.TrivyCommand != "" || cfg.TrivyContainer != "") && (cfg.PushImageRef != "" || fileExistsNonEmpty(ociTarPath)) {
		summary := runTrivyScan(ctx, cfg, ociTarPath)
		result.TrivySummary = summary
		result.Outputs["trivy_summary"] = summary
		if rawSummary, mErr := json.Marshal(summary); mErr == nil {
			streamer.send(ctx, "system", "trivy_summary="+string(rawSummary)+"\n")
		}
	}

	result.LogSegments = streamer.count()
	result.Status = "succeeded"
	zero := 0
	completeReq := completeRequest{
		RunID:      handle.RunID,
		JobID:      handle.JobID,
		Attempt:    handle.Attempt,
		Generation: handle.Generation,
		Status:     "succeeded",
		ExitCode:   &zero,
		Outputs:    result.Outputs,
	}
	if err := client.completeExecution(ctx, completeReq); err != nil {
		return result, err
	}
	return result, nil
}

func runBuildStep(
	ctx context.Context,
	cfg ExecuteBuildConfig,
	handle *executionHandle,
	streamer *logStreamer,
	absCtx, absDFDir, dfName, relDFSlash, ociTarPath, metadataPath string,
) (int, error) {
	stdoutWriter := newStreamLogWriter(ctx, streamer, "stdout", 0)
	stderrWriter := newStreamLogWriter(ctx, streamer, "stderr", 512)

	var cmd *exec.Cmd
	var containerCleanup func()
	var containerTarPath string
	var containerMetaPath string

	switch {
	case cfg.CustomCommand != nil:
		params := BuildCommandParams{
			BuildkitAddr:     cfg.BuildkitAddr,
			BuildctlBin:      cfg.BuildctlBin,
			ContextDir:       absCtx,
			DockerfileDir:    absDFDir,
			DockerfileName:   dfName,
			OCITarPath:       ociTarPath,
			MetadataPath:     metadataPath,
			PushImageRef:     cfg.PushImageRef,
			InsecureRegistry: cfg.InsecureRegistry,
		}
		cmd = cfg.CustomCommand(ctx, params)

	case cfg.BuildkitContainer != "":
		execSlug := handle.ExecutionID
		if execSlug == "" {
			execSlug = uuid.NewString()
		}
		containerTmpDir := path.Join("/tmp", "saillet-exec-"+execSlug)
		containerTarPath = path.Join(containerTmpDir, "artifact.tar")
		containerMetaPath = path.Join(containerTmpDir, "metadata.json")

		containerCtxDir := cfg.ContainerContextDir
		needCopyCtx := containerCtxDir == ""
		if needCopyCtx {
			containerCtxDir = path.Join(containerTmpDir, "ctx")
		}
		containerCleanup = func() {
			cleanCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_ = exec.CommandContext(cleanCtx, cfg.DockerBin, "exec", cfg.BuildkitContainer, "rm", "-rf", containerTmpDir).Run()
		}
		defer containerCleanup()

		mkdirDirs := []string{containerTmpDir}
		if needCopyCtx {
			mkdirDirs = append(mkdirDirs, containerCtxDir)
		}
		mkdirArgs := append([]string{"exec", cfg.BuildkitContainer, "mkdir", "-p"}, mkdirDirs...)
		if out, err := exec.CommandContext(ctx, cfg.DockerBin, mkdirArgs...).CombinedOutput(); err != nil {
			msg := truncateUTF8(strings.TrimSpace(string(out)), 512)
			streamer.send(ctx, "stderr", msg+"\n")
			return 1, execFailure("BUILDKIT_PREPARE_FAILED", "failed preparing container scratch dir: "+msg, err)
		}
		if needCopyCtx {
			cpSrc := absCtx + string(filepath.Separator) + "."
			cpDst := cfg.BuildkitContainer + ":" + containerCtxDir
			if out, err := exec.CommandContext(ctx, cfg.DockerBin, "cp", cpSrc, cpDst).CombinedOutput(); err != nil {
				msg := truncateUTF8(strings.TrimSpace(string(out)), 512)
				streamer.send(ctx, "stderr", msg+"\n")
				return 1, execFailure("BUILDKIT_PREPARE_FAILED", "failed copying context into buildkit container: "+msg, err)
			}
		}

		relDir := path.Dir(relDFSlash)
		containerDFDir := containerCtxDir
		if relDir != "." && relDir != "" {
			containerDFDir = path.Join(containerCtxDir, relDir)
		}
		params := BuildCommandParams{
			BuildkitAddr:     cfg.BuildkitAddr,
			BuildctlBin:      cfg.BuildctlBin,
			ContextDir:       containerCtxDir,
			DockerfileDir:    containerDFDir,
			DockerfileName:   dfName,
			OCITarPath:       containerTarPath,
			MetadataPath:     containerMetaPath,
			PushImageRef:     cfg.PushImageRef,
			InsecureRegistry: cfg.InsecureRegistry,
		}
		args := BuildContainerExecArgs(cfg.BuildkitContainer, params)
		cmd = exec.CommandContext(ctx, cfg.DockerBin, args...)

	default:
		params := BuildCommandParams{
			BuildkitAddr:     cfg.BuildkitAddr,
			BuildctlBin:      cfg.BuildctlBin,
			ContextDir:       absCtx,
			DockerfileDir:    absDFDir,
			DockerfileName:   dfName,
			OCITarPath:       ociTarPath,
			MetadataPath:     metadataPath,
			PushImageRef:     cfg.PushImageRef,
			InsecureRegistry: cfg.InsecureRegistry,
		}
		args := BuildDirectArgs(params)
		cmd = exec.CommandContext(ctx, cfg.BuildctlBin, args...)
	}

	if cmd == nil {
		return 1, execFailure("INVALID_ARGUMENTS", "build command could not be constructed", nil)
	}
	cmd.Stdout = stdoutWriter
	cmd.Stderr = stderrWriter

	runErr := cmd.Run()

	flushCtx := ctx
	if flushCtx.Err() != nil {
		var cancel context.CancelFunc
		flushCtx, cancel = context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
	}
	stdoutWriter.Flush(flushCtx)
	stderrWriter.Flush(flushCtx)

	if runErr != nil {
		code := 1
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) && exitErr.ExitCode() >= 0 {
			code = exitErr.ExitCode()
		}
		detail := stderrWriter.Tail()
		if detail == "" {
			detail = runErr.Error()
		}
		return code, execFailure("BUILD_FAILED", truncateUTF8(detail, 512), runErr)
	}

	// Copy produced OCI tar and metadata file back from BuildKit container if containerized.
	if cfg.BuildkitContainer != "" && cfg.CustomCommand == nil {
		if out, err := exec.CommandContext(ctx, cfg.DockerBin, "cp", cfg.BuildkitContainer+":"+containerTarPath, ociTarPath).CombinedOutput(); err != nil {
			msg := truncateUTF8(strings.TrimSpace(string(out)), 512)
			return 1, execFailure("ARTIFACT_UNAVAILABLE", "failed copying OCI tar from buildkit container: "+msg, err)
		}
		// Metadata file is best-effort.
		_ = exec.CommandContext(ctx, cfg.DockerBin, "cp", cfg.BuildkitContainer+":"+containerMetaPath, metadataPath).Run()
	}

	return 0, nil
}

func finalizeFailed(ctx context.Context, client *execClient, streamer *logStreamer, result *ExecuteBuildResult, exitCode int, cause error) (*ExecuteBuildResult, error) {
	result.Status = "failed"
	result.ExitCode = exitCode
	result.LogSegments = streamer.count()
	errText := truncateUTF8(strings.ToValidUTF8(cause.Error(), "\uFFFD"), maxErrorBytes)
	result.Error = errText

	completeCtx := ctx
	if completeCtx.Err() != nil {
		var cancel context.CancelFunc
		completeCtx, cancel = context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
	}
	ec := exitCode
	_ = client.completeExecution(completeCtx, completeRequest{
		RunID:      result.RunID,
		JobID:      result.JobID,
		Attempt:    result.Attempt,
		Generation: result.Generation,
		Status:     "failed",
		ExitCode:   &ec,
		Error:      errText,
		Outputs:    result.Outputs,
	})
	return result, cause
}

func runTrivyScan(ctx context.Context, cfg ExecuteBuildConfig, ociTarPath string) *TrivySummary {
	trivyBin := cfg.TrivyCommand
	if trivyBin == "" {
		trivyBin = "trivy"
	}
	args := []string{"image", "--format", "json", "--quiet"}
	target := cfg.PushImageRef
	if target != "" {
		if cfg.InsecureRegistry {
			args = append(args, "--insecure")
		}
		args = append(args, target)
	} else {
		target = ociTarPath
		args = append(args, "--input", ociTarPath)
	}

	var cmd *exec.Cmd
	if cfg.TrivyContainer != "" {
		execArgs := append([]string{"exec", cfg.TrivyContainer, trivyBin}, args...)
		cmd = exec.CommandContext(ctx, cfg.DockerBin, execArgs...)
	} else {
		cmd = exec.CommandContext(ctx, trivyBin, args...)
	}

	stdoutBuf := &limitedBuffer{max: maxTrivyStdoutBytes}
	stderrBuf := &limitedBuffer{max: maxTrivyStderrBytes}
	cmd.Stdout = stdoutBuf
	cmd.Stderr = stderrBuf

	summary := &TrivySummary{
		Target:         target,
		SeverityCounts: map[string]int{},
	}
	if err := cmd.Run(); err != nil {
		summary.Status = "error"
		msg := strings.TrimSpace(stderrBuf.String())
		if msg == "" {
			msg = err.Error()
		}
		summary.Error = truncateUTF8(strings.ToValidUTF8(msg, "\uFFFD"), 512)
		return summary
	}

	var report struct {
		Results []struct {
			Vulnerabilities []struct {
				Severity string `json:"Severity"`
			} `json:"Vulnerabilities"`
		} `json:"Results"`
	}
	if err := json.Unmarshal(stdoutBuf.Bytes(), &report); err != nil {
		summary.Status = "error"
		summary.Error = truncateUTF8("invalid trivy JSON output: "+err.Error(), 512)
		return summary
	}
	total := 0
	for _, r := range report.Results {
		for _, v := range r.Vulnerabilities {
			sev := strings.ToUpper(strings.TrimSpace(v.Severity))
			if sev == "" {
				sev = "UNKNOWN"
			}
			summary.SeverityCounts[sev]++
			total++
		}
	}
	summary.TotalCount = total
	summary.Status = "completed"
	return summary
}

type limitedBuffer struct {
	buf bytes.Buffer
	max int64
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	remaining := b.max - int64(b.buf.Len())
	if remaining > 0 {
		if int64(len(p)) > remaining {
			_, _ = b.buf.Write(p[:remaining])
		} else {
			_, _ = b.buf.Write(p)
		}
	}
	return len(p), nil
}

func (b *limitedBuffer) Bytes() []byte  { return b.buf.Bytes() }
func (b *limitedBuffer) String() string { return b.buf.String() }

func extractMetadataDigest(metadataPath string) string {
	raw, err := os.ReadFile(metadataPath)
	if err != nil || len(raw) == 0 || len(raw) > 1<<20 {
		return ""
	}
	var meta map[string]any
	if err := json.Unmarshal(raw, &meta); err != nil {
		return ""
	}
	if d, ok := meta["containerimage.digest"].(string); ok && strings.TrimSpace(d) != "" {
		return strings.TrimSpace(d)
	}
	if desc, ok := meta["containerimage.descriptor"].(map[string]any); ok {
		if d, ok := desc["digest"].(string); ok && strings.TrimSpace(d) != "" {
			return strings.TrimSpace(d)
		}
	}
	return ""
}

func extractOCITarDigest(tarPath string) string {
	f, err := os.Open(tarPath)
	if err != nil {
		return ""
	}
	defer f.Close()
	tr := tar.NewReader(f)
	for {
		hdr, err := tr.Next()
		if err != nil {
			return ""
		}
		clean := strings.TrimPrefix(hdr.Name, "./")
		if hdr.Typeflag == tar.TypeReg && clean == "index.json" && hdr.Size > 0 && hdr.Size <= 1<<20 {
			raw, err := io.ReadAll(io.LimitReader(tr, hdr.Size))
			if err != nil {
				return ""
			}
			var idx struct {
				Manifests []struct {
					Digest string `json:"digest"`
				} `json:"manifests"`
			}
			if json.Unmarshal(raw, &idx) == nil && len(idx.Manifests) > 0 {
				return strings.TrimSpace(idx.Manifests[0].Digest)
			}
		}
	}
}

func fileExistsNonEmpty(p string) bool {
	info, err := os.Stat(p)
	return err == nil && info.Mode().IsRegular() && info.Size() > 0
}

func hashFileSHA256(filePath string) (string, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}
