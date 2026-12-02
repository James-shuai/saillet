package runnerclient

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"saillet/internal/domain"
)

type fixture struct {
	config   Config
	server   *httptest.Server
	id       string
	lease    domain.RunnerLease
	snapshot domain.RunnerSourceSnapshot
	handler  func(http.ResponseWriter, *http.Request)
	requests atomic.Int64
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	dir := t.TempDir()
	now := time.Now().UTC()
	_, caKey, _ := ed25519.GenerateKey(rand.Reader)
	caTemplate := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test Server CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	issue := func(template *x509.Certificate) ([]byte, []byte) {
		t.Helper()
		_, key, _ := ed25519.GenerateKey(rand.Reader)
		der, e := x509.CreateCertificate(rand.Reader, template, ca, key.Public(), caKey)
		if e != nil {
			t.Fatal(e)
		}
		keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	}
	serverCert, serverKey := issue(&x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "localhost"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, DNSNames: []string{"localhost"}})
	f := &fixture{id: uuid.NewString()}
	uri, _ := url.Parse("spiffe://saillet/runner/" + f.id)
	clientCert, clientKey := issue(&x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: f.id}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, URIs: []*url.URL{uri}})
	f.config = Config{ServerCAFile: filepath.Join(dir, "ca.pem"), ClientCertFile: filepath.Join(dir, "client.pem"), ClientKeyFile: filepath.Join(dir, "key.pem")}
	for name, data := range map[string][]byte{f.config.ServerCAFile: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), f.config.ClientCertFile: clientCert, f.config.ClientKeyFile: clientKey} {
		if err := os.WriteFile(name, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	pair, _ := tls.X509KeyPair(serverCert, serverKey)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	f.server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { f.requests.Add(1); f.handler(w, r) }))
	f.server.Config.ErrorLog = log.New(io.Discard, "", 0)
	f.server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}, ClientCAs: roots, ClientAuth: tls.RequireAndVerifyClientCert}
	f.server.StartTLS()
	t.Cleanup(f.server.Close)
	f.config.Origin = f.server.URL
	f.lease = domain.RunnerLease{ID: uuid.NewString(), ProjectID: uuid.NewString(), PoolID: uuid.NewString(), RunnerID: f.id, RunID: uuid.NewString(), JobID: uuid.NewString(), StepID: "checkout", Type: "checkout", Status: "reserved", Attempt: 1, Generation: 1, InputHash: strings.Repeat("a", 64), Revision: 1, RepositoryID: uuid.NewString(), CommitSHA: strings.Repeat("b", 40), PipelineVersionID: uuid.NewString(), DefinitionHash: strings.Repeat("c", 64), RunInputHash: strings.Repeat("d", 64), Step: domain.PipelineStepSpec{ID: "checkout", Type: "checkout", DependsOn: []string{}, TimeoutSeconds: 1800}, CreatedAt: now, UpdatedAt: now, ExpiresAt: now.Add(time.Minute), DeadlineAt: now.Add(time.Hour), LastHeartbeatAt: now}
	f.snapshot = domain.RunnerSourceSnapshot{ID: uuid.NewString(), ProjectID: f.lease.ProjectID, RunID: f.lease.RunID, JobID: f.lease.JobID, LeaseID: f.lease.ID, RunnerID: f.id, RepositoryID: f.lease.RepositoryID, CommitSHA: f.lease.CommitSHA, Attempt: 1, Generation: 1, InputHash: f.lease.InputHash, RunInputHash: f.lease.RunInputHash, DefinitionHash: f.lease.DefinitionHash, PipelineVersionID: f.lease.PipelineVersionID, Format: "saillet-source-tar-v1", SHA256: strings.Repeat("e", 64), SizeBytes: 2048, FileCount: 1, Status: "ready", CreatedAt: now}
	return f
}
func jsonResponse(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"data": value, "request_id": uuid.NewString()})
}
func (f *fixture) proof() Proof {
	return Proof{OperationID: uuid.NewString(), LeaseID: f.lease.ID, Attempt: 1, Generation: 1, InputHash: f.lease.InputHash, TaskTicket: "sltask_" + strings.Repeat("A", 43)}
}
func (f *fixture) client(t *testing.T) *Client {
	t.Helper()
	c, err := New(f.config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c
}
func requireCode(t *testing.T, err error, code string) {
	t.Helper()
	var problem *Error
	if !errors.As(err, &problem) || problem.Code != code {
		t.Fatalf("wanted %s, got %v", code, err)
	}
}
func TestCurrentIdentityLeaseSourceAndExactChunk(t *testing.T) {
	f := newFixture(t)
	proof := f.proof()
	f.handler = func(w http.ResponseWriter, r *http.Request) {
		if len(r.TLS.PeerCertificates) != 1 || r.URL.RawQuery != "" || r.Header.Get("Authorization") != "" || r.Header.Get("Origin") != "" {
			t.Error("unsafe request envelope")
		}
		switch r.URL.Path {
		case "/runner/v1/identity":
			expires := time.Now().Add(time.Hour)
			jsonResponse(w, domain.RunnerIdentity{ID: f.id, ProjectID: f.lease.ProjectID, PoolID: f.lease.PoolID, Status: "active", CertificateExpiresAt: &expires})
		case "/runner/v1/claim", "/runner/v1/heartbeat":
			jsonResponse(w, LeaseResult{Lease: &f.lease, TaskTicket: proof.TaskTicket, HeartbeatIntervalSeconds: 15, Reason: "executor_not_implemented"})
		case "/runner/v1/release":
			lease := f.lease
			lease.Status = "released"
			ended := time.Now().UTC()
			lease.EndedAt = &ended
			lease.EndReason = "not_executed"
			jsonResponse(w, LeaseResult{Lease: &lease, HeartbeatIntervalSeconds: 15})
		case "/runner/v1/leases/" + f.lease.ID:
			jsonResponse(w, map[string]any{"lease": f.lease, "execution_permitted": false})
		case "/runner/v1/source-snapshots":
			jsonResponse(w, SourceResult{Snapshot: &f.snapshot})
		case "/runner/v1/source-snapshots/" + f.snapshot.ID + "/content":
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Range", "bytes 0-3/2048")
			w.Header().Set("X-Saillet-Source-SHA256", f.snapshot.SHA256)
			w.Header().Set("X-Saillet-Source-Size", "2048")
			w.Header().Set("X-Saillet-Execution-Permitted", "false")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(206)
			_, _ = w.Write([]byte("data"))
		default:
			t.Error("unexpected request path")
		}
	}
	c := f.client(t)
	ctx := context.Background()
	if c.RunnerID() != f.id {
		t.Fatal("wrong certificate ID")
	}
	if _, err := c.Identity(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Claim(ctx, uuid.NewString(), "arm64", 1); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Heartbeat(ctx, proof); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Lease(ctx, f.lease.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := c.PrepareSource(ctx, proof); err != nil {
		t.Fatal(err)
	}
	if value, err := c.ReadSourceChunk(ctx, f.snapshot, proof, 0, 4); err != nil || string(value) != "data" {
		t.Fatalf("%q %v", value, err)
	}
	if _, err := c.Release(ctx, proof); err != nil {
		t.Fatal(err)
	}
}
func TestRejectMalformedExecutionAndScopeResponses(t *testing.T) {
	f := newFixture(t)
	for _, mutation := range []string{"execution", "missing_execution", "null_execution", "duplicate_execution", "scope", "unknown_field", "wrong_hash", "wrong_snapshot_scope", "oversize", "wrong_content_type", "null"} {
		t.Run(mutation, func(t *testing.T) {
			f.handler = func(w http.ResponseWriter, r *http.Request) {
				lease := f.lease
				ticket := f.proof().TaskTicket
				result := map[string]any{"lease": lease, "task_ticket": ticket, "heartbeat_interval_seconds": 15, "execution_permitted": false, "replayed": false}
				switch mutation {
				case "execution":
					result["execution_permitted"] = true
				case "missing_execution":
					delete(result, "execution_permitted")
				case "null_execution":
					result["execution_permitted"] = nil
				case "duplicate_execution":
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write([]byte(`{"data":{"execution_permitted":true,"execution_permitted":false},"request_id":"` + uuid.NewString() + `"}`))
					return
				case "scope":
					lease.RunnerID = uuid.NewString()
					result["lease"] = lease
				case "unknown_field":
					result["secret_extra"] = ticket
				case "wrong_hash":
					lease.InputHash = "not-a-hash"
					result["lease"] = lease
				case "oversize":
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write(bytes.Repeat([]byte("x"), MaxMetadataBytes+1))
					return
				case "wrong_content_type":
					w.Header().Set("Content-Type", "text/plain")
					_, _ = w.Write([]byte("secret"))
					return
				case "null":
					jsonResponse(w, nil)
					return
				case "wrong_snapshot_scope":
					s := f.snapshot
					s.LeaseID = uuid.NewString()
					jsonResponse(w, SourceResult{Snapshot: &s})
					return
				}
				jsonResponse(w, result)
			}
			c := f.client(t)
			var err error
			if mutation == "wrong_snapshot_scope" {
				_, err = c.PrepareSource(context.Background(), f.proof())
			} else {
				_, err = c.Claim(context.Background(), uuid.NewString(), "arm64", 1)
			}
			if err == nil || strings.Contains(err.Error(), f.proof().TaskTicket) {
				t.Fatal("invalid response accepted or leaked ticket", err)
			}
		})
	}
}
func TestChunkBoundaryHeadersAndLengthRefused(t *testing.T) {
	f := newFixture(t)
	for _, mutation := range []string{"status", "range", "digest", "size", "execute", "cache", "extra", "short", "contenttype"} {
		t.Run(mutation, func(t *testing.T) {
			f.handler = func(w http.ResponseWriter, r *http.Request) {
				headers := map[string]string{"Content-Type": "application/octet-stream", "Content-Range": "bytes 0-3/2048", "X-Saillet-Source-SHA256": f.snapshot.SHA256, "X-Saillet-Source-Size": "2048", "X-Saillet-Execution-Permitted": "false", "Cache-Control": "no-store"}
				switch mutation {
				case "range":
					headers["Content-Range"] = "bytes 1-4/2048"
				case "digest":
					headers["X-Saillet-Source-SHA256"] = strings.Repeat("f", 64)
				case "size":
					headers["X-Saillet-Source-Size"] = "4096"
				case "execute":
					delete(headers, "X-Saillet-Execution-Permitted")
				case "cache":
					delete(headers, "Cache-Control")
				case "contenttype":
					headers["Content-Type"] = "text/plain"
				}
				for key, value := range headers {
					w.Header().Set(key, value)
				}
				status := 206
				if mutation == "status" {
					status = 200
				}
				w.WriteHeader(status)
				body := "data"
				if mutation == "extra" {
					body += "!"
				}
				if mutation == "short" {
					body = "a"
				}
				_, _ = w.Write([]byte(body))
			}
			c := f.client(t)
			if _, err := c.ReadSourceChunk(context.Background(), f.snapshot, f.proof(), 0, 4); err == nil {
				t.Fatal("invalid chunk accepted")
			}
		})
	}
}
func TestCredentialFilesOriginsAndTLSFailClosed(t *testing.T) {
	f := newFixture(t)
	f.handler = func(w http.ResponseWriter, r *http.Request) { jsonResponse(w, nil) }
	for _, origin := range []string{"http://localhost:443", "https://secret@localhost", "https://localhost/", "https://localhost?ticket=secret", "https://localhost#secret", "https://localhost:0", "https://localhost:99999"} {
		config := f.config
		config.Origin = origin
		if _, err := New(config); err == nil {
			t.Fatalf("unsafe origin %s", origin)
		}
	}
	if err := os.Chmod(f.config.ClientKeyFile, 0644); err != nil {
		t.Fatal(err)
	}
	_, err := New(f.config)
	requireCode(t, err, "INVALID_CREDENTIAL_FILE")
	_ = os.Chmod(f.config.ClientKeyFile, 0600)
	link := filepath.Join(filepath.Dir(f.config.ClientKeyFile), "linked-key")
	if err := os.Symlink(f.config.ClientKeyFile, link); err != nil {
		t.Fatal(err)
	}
	config := f.config
	config.ClientKeyFile = link
	_, err = New(config)
	requireCode(t, err, "INVALID_CREDENTIAL_FILE")
	config = f.config
	config.Origin = strings.Replace(config.Origin, "127.0.0.1", "localhost.invalid", 1)
	c, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, f.server.Listener.Addr().String())
	}
	_, err = c.Identity(context.Background())
	requireCode(t, err, "TLS_VERIFICATION_FAILED")
	if err == nil {
		t.Fatal("wrong hostname accepted")
	}
	other := newFixture(t)
	config = f.config
	config.ServerCAFile = other.config.ServerCAFile
	c, err = New(config)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, err = c.Identity(context.Background())
	if err == nil {
		t.Fatal("wrong CA accepted")
	}
	f.server.TLS.MinVersion = tls.VersionTLS12
	f.server.TLS.MaxVersion = tls.VersionTLS12
	c = f.client(t)
	_, err = c.Identity(context.Background())
	if err == nil {
		t.Fatal("TLS1.2 accepted")
	}
}
func TestNoRedirectProxyOrSensitiveError(t *testing.T) {
	f := newFixture(t)
	var redirected atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { redirected.Add(1) }))
	defer target.Close()
	t.Setenv("HTTPS_PROXY", target.URL)
	t.Setenv("https_proxy", target.URL)
	t.Setenv("ALL_PROXY", target.URL)
	f.handler = func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/?task_ticket=do-not-send", 307)
	}
	c := f.client(t)
	_, err := c.Claim(context.Background(), uuid.NewString(), "amd64", 1)
	if err == nil || redirected.Load() != 0 {
		t.Fatal("followed redirect or proxy", err)
	}
	secret := f.proof().TaskTicket
	f.handler = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(401)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": secret, "message": secret}})
	}
	_, err = c.Claim(context.Background(), uuid.NewString(), "amd64", 1)
	requireCode(t, err, "PROTOCOL_ERROR")
	if strings.Contains(err.Error(), secret) || IsTemporary(err) {
		t.Fatal("leaked remote error or retry auth failure")
	}
	f.handler = func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(503)
		_, _ = w.Write([]byte(`{"error":{"code":"SOURCE_UNAVAILABLE","message":"` + secret + `"}}`))
	}
	_, err = c.Claim(context.Background(), uuid.NewString(), "amd64", 1)
	if !IsTemporary(err) || strings.Contains(err.Error(), secret) {
		t.Fatal("temporary classification", err)
	}
}
func TestCancelAndInvalidInputsNeverSend(t *testing.T) {
	f := newFixture(t)
	f.handler = func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }
	c := f.client(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := c.Claim(ctx, uuid.NewString(), "amd64", 1)
	requireCode(t, err, "REQUEST_CANCELED")
	before := f.requests.Load()
	if _, err = c.ReadSourceChunk(context.Background(), f.snapshot, f.proof(), 0, MaxChunkBytes+1); err == nil {
		t.Fatal("invalid chunk sent")
	}
	if _, err = c.Lease(context.Background(), "../../secret"); err == nil {
		t.Fatal("path injection sent")
	}
	if f.requests.Load() != before {
		t.Fatal("invalid inputs reached server")
	}
}

func TestPartialJSONResponseAllowsSameOperationReplay(t *testing.T) {
	for _, method := range []string{"claim", "heartbeat", "error"} {
		t.Run(method, func(t *testing.T) {
			f := newFixture(t)
			var calls int
			operation := uuid.NewString()
			var observed []string
			f.handler = func(w http.ResponseWriter, r *http.Request) {
				calls++
				var input map[string]any
				_ = json.NewDecoder(r.Body).Decode(&input)
				observed = append(observed, input["operation_id"].(string))
				result := LeaseResult{Lease: &f.lease, TaskTicket: f.proof().TaskTicket, HeartbeatIntervalSeconds: 15}
				raw, _ := json.Marshal(map[string]any{"data": result, "request_id": uuid.NewString()})
				w.Header().Set("Content-Type", "application/json")
				if calls == 1 {
					w.Header().Set("Content-Length", strconv.Itoa(len(raw)+100))
					if method == "error" {
						w.WriteHeader(503)
					}
					_, _ = w.Write(raw[:len(raw)/2])
					return
				}
				_, _ = w.Write(raw)
			}
			c := f.client(t)
			var err error
			proof := f.proof()
			proof.OperationID = operation
			request := func() error {
				if method == "heartbeat" {
					_, err := c.Heartbeat(context.Background(), proof)
					return err
				}
				_, err := c.Claim(context.Background(), operation, "arm64", 1)
				return err
			}
			err = request()
			requireCode(t, err, "TRANSPORT_UNAVAILABLE")
			if !IsTemporary(err) {
				t.Fatal("response loss permanently blocked recovery")
			}
			if err = request(); err != nil {
				t.Fatal("same operation recovery rejected", err)
			}
			if len(observed) != 2 || observed[0] != operation || observed[1] != operation {
				t.Fatal("operation changed on replay")
			}
		})
	}
}

func TestTerminalMetadataRequiresEndFact(t *testing.T) {
	f := newFixture(t)
	f.handler = func(w http.ResponseWriter, r *http.Request) {
		lease := f.lease
		lease.Status = "released"
		lease.EndReason = "not_executed"
		jsonResponse(w, map[string]any{"lease": lease, "execution_permitted": false})
	}
	c := f.client(t)
	_, err := c.Lease(context.Background(), f.lease.ID)
	requireCode(t, err, "INVALID_RESPONSE")
}
