package agentclient

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/google/uuid"
	"saillet/internal/agentpki"
	"saillet/internal/domain"
)

const MaxMetadataBytes = 256 << 10

// Error contains only a local machine code, never remote message text or secrets.
type Error struct {
	Code      string
	Temporary bool
}

func (e *Error) Error() string                  { return "agent protocol: " + e.Code }
func failure(code string, temporary bool) error { return &Error{Code: code, Temporary: temporary} }

// IsTemporary reports whether a failed protocol call is safe to retry.
func IsTemporary(err error) bool {
	var e *Error
	return errors.As(err, &e) && e.Temporary
}

// Config configures an authenticated mTLS Node Agent client.
type Config struct {
	Origin         string
	ServerCAFile   string
	ClientCertFile string
	ClientKeyFile  string
}

// EnrollRequest submits a single-use bootstrap token and CSR to obtain a node certificate.
type EnrollRequest struct {
	BootstrapToken string `json:"bootstrap_token"`
	CSRPEM         string `json:"csr_pem"`
	ClusterID      string `json:"cluster_id,omitempty"`
	NodeID         string `json:"node_id,omitempty"`
	Role           string `json:"role,omitempty"`
	OS             string `json:"os"`
	Architecture   string `json:"architecture"`
}

// RecoverRequest submits a single-use recover-node token and CSR matching the original node key.
type RecoverRequest struct {
	RecoveryToken string `json:"recovery_token"`
	CSRPEM        string `json:"csr_pem"`
	NodeID        string `json:"node_id,omitempty"`
}

// RenewRequest submits a CSR and idempotent operation ID to renew an active node certificate.
type RenewRequest struct {
	CSRPEM      string `json:"csr_pem"`
	OperationID string `json:"operation_id"`
}

// CertificateResponse holds the issued node identity, leaf certificate PEM, and CA PEM.
type CertificateResponse struct {
	Node           domain.ClusterNode `json:"node"`
	CertificatePEM string             `json:"certificate_pem"`
	CAPEM          string             `json:"ca_pem"`
	Serial         string             `json:"serial"`
	ExpiresAt      time.Time          `json:"expires_at"`
	OverlapUntil   *time.Time         `json:"overlap_until,omitempty"`
	OperationID    string             `json:"operation_id"`
	Replayed       bool               `json:"replayed"`
}

// ReportResultRequest reports the execution outcome of an allowlisted node command.
type ReportResultRequest struct {
	CommandID    string `json:"command_id"`
	Status       string `json:"status"`
	EvidenceRef  string `json:"evidence_ref"`
	ErrorMessage string `json:"error_message,omitempty"`
}

// ReportMetricsRequest uploads sequenced metric samples for the authenticated node.
type ReportMetricsRequest struct {
	Samples []MetricSample `json:"samples"`
}

// MetricsAck summarizes server ingestion counts.
type MetricsAck struct {
	NodeID     string    `json:"node_id"`
	Accepted   int       `json:"accepted"`
	Duplicates int       `json:"duplicates"`
	ReceivedAt time.Time `json:"received_at"`
}

// BootstrapReportRequest uploads control-plane kubeconfig and join credentials over mTLS.
type BootstrapReportRequest struct {
	APIEndpoint     string `json:"api_endpoint"`
	Kubeconfig      string `json:"kubeconfig"`
	BootstrapMethod string `json:"bootstrap_method"`
	JoinToken       string `json:"join_token,omitempty"`
	CACertHash      string `json:"ca_cert_hash,omitempty"`
	JoinCommand     string `json:"join_command,omitempty"`
	K8sVersion      string `json:"k8s_version,omitempty"`
	CNI             string `json:"cni,omitempty"`
}

// BootstrapReportResponse summarizes the cluster state updated by a bootstrap report.
type BootstrapReportResponse struct {
	ClusterID     string `json:"cluster_id"`
	Status        string `json:"status"`
	InstallStage  string `json:"install_stage"`
	HasJoinConfig bool   `json:"has_join_config"`
}

// ClusterJoinConfigResponse contains decrypted worker join credentials fetched over mTLS.
type ClusterJoinConfigResponse struct {
	ClusterID       string `json:"cluster_id"`
	Distribution    string `json:"distribution"`
	BootstrapMethod string `json:"bootstrap_method"`
	APIEndpoint     string `json:"api_endpoint"`
	MasterURL       string `json:"master_url"`
	JoinToken       string `json:"join_token"`
	CACertHash      string `json:"ca_cert_hash"`
	JoinCommand     string `json:"join_command"`
}

// BootstrapClient performs unauthenticated-mTLS TLS 1.3 calls (Enroll / Recover)
// using token authentication and ServerCA pinning.
type BootstrapClient struct {
	origin    string
	http      *http.Client
	transport *http.Transport
}

// Client performs mTLS TLS 1.3 calls authenticated by a Node Agent certificate.
type Client struct {
	origin    string
	nodeID    string
	expiresAt time.Time
	http      *http.Client
	transport *http.Transport
}

func validateOrigin(raw string) (string, error) {
	origin, err := url.Parse(raw)
	if err != nil || origin.Scheme != "https" || origin.Host == "" || origin.Hostname() == "" || origin.User != nil || origin.Path != "" || origin.RawPath != "" || origin.RawQuery != "" || origin.ForceQuery || origin.Fragment != "" || origin.Opaque != "" || strings.ContainsAny(raw, "\\\r\n\t ") {
		return "", failure("INVALID_ORIGIN", false)
	}
	if port := origin.Port(); port != "" {
		value, e := strconv.Atoi(port)
		if e != nil || value < 1 || value > 65535 {
			return "", failure("INVALID_ORIGIN", false)
		}
	}
	return origin.String(), nil
}

func readSafeFile(name string, private bool) ([]byte, error) {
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

func loadServerRoots(serverCAFile string) (*x509.CertPool, error) {
	ca, err := readSafeFile(serverCAFile, false)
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
	return roots, nil
}

func newBaseTransport(roots *x509.CertPool, certs []tls.Certificate) (*http.Transport, *http.Client) {
	transport := &http.Transport{
		Proxy:                  nil,
		DialContext:            (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: certs},
		TLSHandshakeTimeout:    10 * time.Second,
		ResponseHeaderTimeout:  30 * time.Second,
		MaxResponseHeaderBytes: 16 << 10,
		MaxConnsPerHost:        2,
		MaxIdleConnsPerHost:    2,
		IdleConnTimeout:        30 * time.Second,
		DisableCompression:     true,
	}
	client := &http.Client{
		Transport:     transport,
		Timeout:       35 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return transport, client
}

// NewBootstrapClient creates a TLS 1.3 client pinned to ServerCAFile for enroll/recover.
func NewBootstrapClient(origin, serverCAFile string) (*BootstrapClient, error) {
	validOrigin, err := validateOrigin(origin)
	if err != nil {
		return nil, err
	}
	roots, err := loadServerRoots(serverCAFile)
	if err != nil {
		return nil, err
	}
	transport, client := newBaseTransport(roots, nil)
	return &BootstrapClient{origin: validOrigin, http: client, transport: transport}, nil
}

func (c *BootstrapClient) Close() { c.transport.CloseIdleConnections() }

// New creates a TLS 1.3 + mTLS client verifying the local client cert matches Agent identity format.
func New(config Config) (*Client, error) {
	validOrigin, err := validateOrigin(config.Origin)
	if err != nil {
		return nil, err
	}
	roots, err := loadServerRoots(config.ServerCAFile)
	if err != nil {
		return nil, err
	}
	certificate, err := readSafeFile(config.ClientCertFile, false)
	if err != nil {
		return nil, err
	}
	key, err := readSafeFile(config.ClientKeyFile, true)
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
	id, err := agentpki.Identity(leaf)
	now := time.Now()
	if err != nil || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return nil, failure("INVALID_CLIENT_CREDENTIAL", false)
	}
	pair.Leaf = leaf
	transport, client := newBaseTransport(roots, []tls.Certificate{pair})
	return &Client{origin: validOrigin, nodeID: id, expiresAt: leaf.NotAfter, http: client, transport: transport}, nil
}

func (c *Client) NodeID() string       { return c.nodeID }
func (c *Client) ExpiresAt() time.Time { return c.expiresAt }
func (c *Client) Close()               { c.transport.CloseIdleConnections() }

func validID(id string) bool {
	u, err := uuid.Parse(id)
	return err == nil && u.String() == id && id != "00000000-0000-0000-0000-000000000000"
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

func bodyReadError(ctx context.Context) error {
	if ctx.Err() != nil {
		return failure("REQUEST_CANCELED", false)
	}
	return failure("TRANSPORT_UNAVAILABLE", true)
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
	code := body.Error.Code
	switch code {
	case "MTLS_REQUIRED", "CERTIFICATE_INVALID", "INVALID_CREDENTIAL", "FORBIDDEN", "NOT_FOUND", "OPERATION_CONFLICT", "VALIDATION_FAILED", "INVALID_STATE", "RENEWAL_NOT_DUE", "PKI_UNAVAILABLE", "SECRET_VAULT_UNAVAILABLE", "REVISION_CONFLICT":
	default:
		code = "PROTOCOL_ERROR"
	}
	return failure(code, response.StatusCode == 429 || response.StatusCode == 502 || response.StatusCode == 503 || response.StatusCode == 504)
}

func doJSON(ctx context.Context, hc *http.Client, origin, method, path string, body, target any) error {
	var input io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil || len(raw) > MaxMetadataBytes {
			return failure("INVALID_REQUEST", false)
		}
		input = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, origin+path, input)
	if err != nil {
		return failure("INVALID_REQUEST", false)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	response, err := hc.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return failure("REQUEST_CANCELED", false)
		}
		var unknownAuthority x509.UnknownAuthorityError
		var hostname x509.HostnameError
		var invalidCertificate x509.CertificateInvalidError
		if errors.As(err, &unknownAuthority) || errors.As(err, &hostname) || errors.As(err, &invalidCertificate) {
			return failure("TLS_VERIFICATION_FAILED", false)
		}
		return failure("TRANSPORT_UNAVAILABLE", true)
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
	return decodeStrict(envelope.Data, target)
}

// Enroll exchanges a bootstrap token and CSR for a signed node certificate.
func (c *BootstrapClient) Enroll(ctx context.Context, req EnrollRequest) (*CertificateResponse, error) {
	var resp CertificateResponse
	if err := doJSON(ctx, c.http, c.origin, http.MethodPost, "/agent/v1/enroll", req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// Recover exchanges a recover-node token and matching CSR for a fresh node certificate.
func (c *BootstrapClient) Recover(ctx context.Context, req RecoverRequest) (*CertificateResponse, error) {
	var resp CertificateResponse
	if err := doJSON(ctx, c.http, c.origin, http.MethodPost, "/agent/v1/recover", req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (c *Client) ensureValidCert() error {
	if !time.Now().Before(c.expiresAt) {
		return failure("INVALID_CLIENT_CREDENTIAL", false)
	}
	return nil
}

// Renew requests a renewed pending certificate during the 12h renewal window.
func (c *Client) Renew(ctx context.Context, req RenewRequest) (*CertificateResponse, error) {
	if err := c.ensureValidCert(); err != nil {
		return nil, err
	}
	if !validID(req.OperationID) {
		return nil, failure("INVALID_REQUEST", false)
	}
	var resp CertificateResponse
	if err := doJSON(ctx, c.http, c.origin, http.MethodPost, "/agent/v1/renew", req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// Confirm activates the pending certificate (must be called using the new mTLS certificate).
func (c *Client) Confirm(ctx context.Context, operationID string) (*domain.ClusterNode, error) {
	if err := c.ensureValidCert(); err != nil {
		return nil, err
	}
	if !validID(operationID) {
		return nil, failure("INVALID_REQUEST", false)
	}
	body := struct {
		OperationID string `json:"operation_id"`
	}{OperationID: operationID}
	var node domain.ClusterNode
	if err := doJSON(ctx, c.http, c.origin, http.MethodPost, "/agent/v1/confirm", body, &node); err != nil {
		return nil, err
	}
	return &node, nil
}

// PollCommands retrieves pending declarative commands queued for this node.
func (c *Client) PollCommands(ctx context.Context) ([]AgentCommand, error) {
	if err := c.ensureValidCert(); err != nil {
		return nil, err
	}
	var payload struct {
		Items []AgentCommand `json:"items"`
	}
	if err := doJSON(ctx, c.http, c.origin, http.MethodGet, "/agent/v1/commands/poll", nil, &payload); err != nil {
		return nil, err
	}
	for _, cmd := range payload.Items {
		if cmd.NodeID != c.nodeID {
			return nil, failure("INVALID_RESPONSE", false)
		}
	}
	return payload.Items, nil
}

// ReportResult submits the execution outcome and evidence reference for a node command.
func (c *Client) ReportResult(ctx context.Context, req ReportResultRequest) (*domain.NodeCommand, error) {
	if err := c.ensureValidCert(); err != nil {
		return nil, err
	}
	if !validID(req.CommandID) || (req.Status != "succeeded" && req.Status != "failed" && req.Status != "unknown") {
		return nil, failure("INVALID_REQUEST", false)
	}
	var cmd domain.NodeCommand
	if err := doJSON(ctx, c.http, c.origin, http.MethodPost, "/agent/v1/commands/result", req, &cmd); err != nil {
		return nil, err
	}
	return &cmd, nil
}

// ReportMetrics submits sequenced host telemetry samples for this node.
func (c *Client) ReportMetrics(ctx context.Context, samples []MetricSample) (*MetricsAck, error) {
	if err := c.ensureValidCert(); err != nil {
		return nil, err
	}
	var ack MetricsAck
	if err := doJSON(ctx, c.http, c.origin, http.MethodPost, "/agent/v1/metrics", ReportMetricsRequest{Samples: samples}, &ack); err != nil {
		return nil, err
	}
	return &ack, nil
}

// ReportBootstrap uploads control-plane kubeconfig and join metadata for a cluster over mTLS.
func (c *Client) ReportBootstrap(ctx context.Context, clusterID string, req BootstrapReportRequest) (*BootstrapReportResponse, error) {
	if err := c.ensureValidCert(); err != nil {
		return nil, err
	}
	if !validID(clusterID) {
		return nil, failure("INVALID_REQUEST", false)
	}
	var resp BootstrapReportResponse
	if err := doJSON(ctx, c.http, c.origin, http.MethodPost, "/agent/v1/clusters/"+clusterID+"/bootstrap-report", req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// FetchJoinConfig retrieves encrypted cluster join credentials over mTLS for worker onboarding.
func (c *Client) FetchJoinConfig(ctx context.Context, clusterID string) (*ClusterJoinConfigResponse, error) {
	if err := c.ensureValidCert(); err != nil {
		return nil, err
	}
	if !validID(clusterID) {
		return nil, failure("INVALID_REQUEST", false)
	}
	var resp ClusterJoinConfigResponse
	if err := doJSON(ctx, c.http, c.origin, http.MethodGet, "/agent/v1/clusters/"+clusterID+"/join-config", nil, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}
