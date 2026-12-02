package transport

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"saillet/internal/application"
	"saillet/internal/domain"
	"saillet/internal/runnerpki"
)

func runnerSetup(t *testing.T) (*harness, *runnerpki.Authority) {
	t.Helper()
	h := setup(t)
	dir := filepath.Join(h.dir, "keys", "runner-ca")
	if err := runnerpki.Init(dir); err != nil {
		t.Fatal(err)
	}
	authority, err := runnerpki.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	h.handler, err = New(h.db, h.dir, "http://localhost:8080")
	if err != nil {
		t.Fatal(err)
	}
	return h, authority
}
func runnerPoolBody(project string) map[string]any {
	return map[string]any{"project_id": project, "name": "Trusted Linux", "os": "linux", "architecture": "amd64", "trust_level": "trusted", "max_concurrent": 1, "cpu_millis": 4000, "memory_bytes": int64(8 << 30), "disk_bytes": int64(40 << 30)}
}
func createRunnerPoolTest(t *testing.T, h *harness) string {
	t.Helper()
	project := h.createProject()
	status, out, _ := h.send("POST", "/api/v1/runner-pools", runnerPoolBody(project), "runner-pool-create", nil)
	if status != 201 {
		t.Fatalf("create pool %d %v", status, out)
	}
	return data(out)["id"].(string)
}
func createRunnerRegistrationTest(t *testing.T, h *harness, pool string) (string, string) {
	t.Helper()
	status, out, _ := h.send("POST", "/api/v1/runner-pools/"+pool+"/registrations", map[string]any{"name": "build-host"}, uuid.NewString(), nil)
	if status != 201 {
		t.Fatalf("register %d %v", status, out)
	}
	return data(out)["runner"].(map[string]any)["id"].(string), data(out)["bootstrap_token"].(string)
}
func runnerCSRTest(t *testing.T) (string, []byte) {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "local-runner"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})
}
func runnerTLSFixture(t *testing.T, h *harness, authority *runnerpki.Authority) *httptest.Server {
	t.Helper()
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(authority.CAPEM()) {
		t.Fatal("test CA invalid")
	}
	server := httptest.NewUnstartedServer(NewRunnerHandler(h.db, authority))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: roots}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server
}
func runnerRequestTest(t *testing.T, client *http.Client, method, url string, body any) (int, map[string]any) {
	t.Helper()
	raw, _ := json.Marshal(body)
	req, err := http.NewRequest(method, url, bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	if json.NewDecoder(resp.Body).Decode(&out) != nil {
		t.Fatal("invalid envelope")
	}
	return resp.StatusCode, out
}
func runnerClientTest(t *testing.T, server *httptest.Server, certificate string, private []byte) *http.Client {
	t.Helper()
	pair, err := tls.X509KeyPair([]byte(certificate), private)
	if err != nil {
		t.Fatal(err)
	}
	client := server.Client()
	transport := client.Transport.(*http.Transport).Clone()
	transport.TLSClientConfig = transport.TLSClientConfig.Clone()
	transport.TLSClientConfig.Certificates = []tls.Certificate{pair}
	client = &http.Client{Transport: transport, Timeout: 5 * time.Second}
	t.Cleanup(transport.CloseIdleConnections)
	return client
}
func TestRunnerAdminMetadataAndOneTimeBootstrap(t *testing.T) {
	h, _ := runnerSetup(t)
	pool := createRunnerPoolTest(t, h)
	body := map[string]any{"name": "build-host"}
	path := "/api/v1/runner-pools/" + pool + "/registrations"
	var wg sync.WaitGroup
	type response struct {
		status int
		out    map[string]any
	}
	results := make(chan response, 6)
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			status, out, _ := h.send("POST", path, body, "concurrent-runner-bootstrap", nil)
			results <- response{status, out}
		}()
	}
	wg.Wait()
	close(results)
	count := 0
	id, secret := "", ""
	for r := range results {
		if r.status != 201 {
			t.Fatalf("registration %d %v", r.status, r.out)
		}
		payload := data(r.out)
		current := payload["runner"].(map[string]any)["id"].(string)
		if id != "" && id != current {
			t.Fatal("duplicate identity")
		}
		id = current
		if token, ok := payload["bootstrap_token"].(string); ok && token != "" {
			secret = token
			count++
		}
	}
	if count != 1 {
		t.Fatalf("raw secrets %d", count)
	}
	var records []domain.IdempotencyRecord
	h.db.Find(&records)
	for _, record := range records {
		if strings.Contains(record.Response, secret) || strings.Contains(record.Response, application.Hash(secret)) {
			t.Fatal("bootstrap persisted in command response")
		}
	}
	status, out, headers := h.send("GET", "/api/v1/runner-pools/"+pool+"/runners", nil, "", nil)
	raw, _ := json.Marshal(out)
	if status != 200 || headers.Get("Cache-Control") != "no-store" || strings.Contains(string(raw), secret) || strings.Contains(string(raw), "token_hash") {
		t.Fatalf("unsafe metadata %d %s", status, raw)
	}
	status, _, _ = h.send("POST", path, map[string]any{"name": "another"}, "concurrent-runner-bootstrap", nil)
	if status != 409 {
		t.Fatal("changed bootstrap request accepted")
	}
	status, _, _ = h.send("POST", "/api/v1/runner-pools/"+pool+"/revoke", map[string]any{}, "missing-revision", nil)
	if status != 409 {
		t.Fatal("revoke missing revision accepted")
	}
	status, out, _ = h.send("POST", "/api/v1/runners/"+id+"/revoke", map[string]any{}, "revoke-runner", map[string]string{"If-Match": "1"})
	if status != 200 {
		t.Fatal(status, out)
	}
	status, out, _ = h.send("POST", path, body, "concurrent-runner-bootstrap", nil)
	if status != 201 || data(out)["bootstrap_token"] != nil {
		t.Fatal("replay disclosed credential")
	}
	// A downgraded principal cannot recover a previous administrator response.
	h.db.Model(&domain.User{}).Where("id = ?", h.user.ID).Update("role", "user")
	for _, route := range []string{"/api/v1/runner-pools", "/api/v1/runner-pools/" + pool, "/api/v1/runner-pools/" + pool + "/runners"} {
		status, _, _ = h.send("GET", route, nil, "", nil)
		if status != 403 {
			t.Fatal("nonadmin metadata leaked", route, status)
		}
	}
	status, _, _ = h.send("POST", path, body, "concurrent-runner-bootstrap", nil)
	if status != 403 {
		t.Fatal("downgraded admin replay accepted")
	}
}
func TestRunnerEnrollmentUsesRealTLSAndCurrentCertificate(t *testing.T) {
	h, authority := runnerSetup(t)
	pool := createRunnerPoolTest(t, h)
	runner, token := createRunnerRegistrationTest(t, h, pool)
	server := runnerTLSFixture(t, h, authority)
	csr, key := runnerCSRTest(t)
	body := map[string]any{"bootstrap_token": token, "csr_pem": csr, "os": "linux", "architecture": "amd64"}
	status, out := runnerRequestTest(t, server.Client(), "POST", server.URL+"/runner/v1/enroll", body)
	if status != 200 {
		t.Fatal(status, out)
	}
	issued := data(out)["certificate_pem"].(string)
	if data(out)["runner"].(map[string]any)["id"] != runner {
		t.Fatal("identity changed")
	}
	status, replay := runnerRequestTest(t, server.Client(), "POST", server.URL+"/runner/v1/enroll", body)
	if status != 200 || data(replay)["certificate_pem"] != issued {
		t.Fatal("response-loss replay reissued certificate")
	}
	otherCSR, _ := runnerCSRTest(t)
	body["csr_pem"] = otherCSR
	status, _ = runnerRequestTest(t, server.Client(), "POST", server.URL+"/runner/v1/enroll", body)
	if status != 409 && status != 401 {
		t.Fatal("used token rebound to another key", status)
	}
	status, _ = runnerRequestTest(t, server.Client(), "GET", server.URL+"/runner/v1/identity", nil)
	if status != 401 {
		t.Fatal("identity without mTLS accepted", status)
	}
	client := runnerClientTest(t, server, issued, key)
	status, out = runnerRequestTest(t, client, "GET", server.URL+"/runner/v1/identity", nil)
	if status != 200 || data(out)["id"] != runner {
		t.Fatal(status, out)
	}
	status, _ = runnerRequestTest(t, client, "POST", server.URL+"/runner/v1/renew", map[string]any{"csr_pem": csr, "operation_id": uuid.NewString()})
	if status != 409 {
		t.Fatal("premature renewal accepted", status)
	}
	// A second CA-signed certificate is not an identity until its exact serial is registered.
	unrecorded, err := authority.Issue([]byte(csr), runner, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	unrecordedClient := runnerClientTest(t, server, unrecorded.CertificatePEM, key)
	status, _ = runnerRequestTest(t, unrecordedClient, "GET", server.URL+"/runner/v1/identity", nil)
	if status != 401 {
		t.Fatal("unregistered CA-signed serial accepted", status)
	}
	// Exercise the full renewal/confirmation transport without waiting twelve real hours.
	if err := h.db.Model(&domain.RunnerCertificate{}).Where("runner_id = ? AND status = ?", runner, "active").Update("created_at", time.Now().UTC().Add(-13*time.Hour)).Error; err != nil {
		t.Fatal(err)
	}
	operation := uuid.NewString()
	status, renewal := runnerRequestTest(t, client, "POST", server.URL+"/runner/v1/renew", map[string]any{"csr_pem": csr, "operation_id": operation})
	if status != 200 {
		t.Fatal(status, renewal)
	}
	newCertificate := data(renewal)["certificate_pem"].(string)
	status, renewalReplay := runnerRequestTest(t, client, "POST", server.URL+"/runner/v1/renew", map[string]any{"csr_pem": csr, "operation_id": operation})
	if status != 200 || data(renewalReplay)["certificate_pem"] != newCertificate {
		t.Fatal("renewal replay reissued", status, renewalReplay)
	}
	newClient := runnerClientTest(t, server, newCertificate, key)
	status, _ = runnerRequestTest(t, newClient, "GET", server.URL+"/runner/v1/identity", nil)
	if status != 401 {
		t.Fatal("pending renewal authenticated before confirm", status)
	}
	status, _ = runnerRequestTest(t, newClient, "POST", server.URL+"/runner/v1/confirm", map[string]any{"operation_id": uuid.NewString()})
	if status != 409 {
		t.Fatal("wrong confirmation operation accepted", status)
	}
	status, confirmed := runnerRequestTest(t, newClient, "POST", server.URL+"/runner/v1/confirm", map[string]any{"operation_id": operation})
	if status != 200 {
		t.Fatal(status, confirmed)
	}
	status, _ = runnerRequestTest(t, newClient, "POST", server.URL+"/runner/v1/confirm", map[string]any{"operation_id": operation})
	if status != 200 {
		t.Fatal("confirmation replay rejected", status)
	}
	status, _ = runnerRequestTest(t, client, "GET", server.URL+"/runner/v1/identity", nil)
	if status != 401 {
		t.Fatal("superseded certificate still authenticates", status)
	}
	client = newClient
	status, _ = runnerRequestTest(t, client, "GET", server.URL+"/runner/v1/identity", nil)
	if status != 200 {
		t.Fatal("confirmed certificate not active", status)
	}
	// New and already-open TLS connections must both obey current revocation state.
	var current domain.RunnerIdentity
	h.db.First(&current, "id = ?", runner)
	status, out, _ = h.send("POST", "/api/v1/runners/"+runner+"/revoke", map[string]any{}, "revoke-enrolled-runner", map[string]string{"If-Match": fmtInt(current.Revision)})
	if status != 200 {
		t.Fatal(status, out)
	}
	status, _ = runnerRequestTest(t, client, "GET", server.URL+"/runner/v1/identity", nil)
	if status != 401 {
		t.Fatal("revoked runner retained connection authority", status)
	}
	status, _ = runnerRequestTest(t, client, "POST", server.URL+"/runner/v1/renew", map[string]any{"csr_pem": csr, "operation_id": uuid.NewString()})
	if status != 401 {
		t.Fatal("revoked runner renewed", status)
	}
	status, out, _ = h.send("POST", "/api/v1/runners/"+runner+"/recovery", map[string]any{}, "revoked-runner-recovery", map[string]string{"If-Match": fmtInt(int64(data(out)["revision"].(float64)))})
	if status != 409 && status != 401 {
		t.Fatal("revoked runner revived", status, out)
	}
}
func fmtInt(v int64) string { return fmt.Sprintf("%d", v) }
func TestRunnerListenerRejectsHTTPProxyCertificatesAndUnknownRoutes(t *testing.T) {
	h, authority := runnerSetup(t)
	handler := NewRunnerHandler(h.db, authority)
	request := httptest.NewRequest("POST", "http://localhost/runner/v1/enroll", strings.NewReader(`{}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-Forwarded-Proto", "https")
	request.Header.Set("X-Forwarded-Client-Cert", "fake")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, request)
	if rec.Code != 403 {
		t.Fatal("forwarded TLS accepted", rec.Code)
	}
	server := runnerTLSFixture(t, h, authority)
	status, _ := runnerRequestTest(t, server.Client(), "POST", server.URL+"/runner/v1/claim", map[string]any{})
	if status != 503 {
		t.Fatal("disabled reservation protocol did not fail closed", status)
	}
	for _, route := range []string{"unknown", "start", "complete"} {
		status, _ = runnerRequestTest(t, server.Client(), "POST", server.URL+"/runner/v1/"+route, map[string]any{})
		if status != 404 {
			t.Fatal("unimplemented runner operation exposed", route, status)
		}
	}
	req, _ := http.NewRequest("POST", server.URL+"/runner/v1/enroll", strings.NewReader(`{}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "https://untrusted.invalid")
	resp, err := server.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatal("browser origin accepted", resp.StatusCode)
	}
	// Self-signed/foreign certificates must be rejected in the TLS handshake.
	csr, key := runnerCSRTest(t)
	foreignDir := filepath.Join(t.TempDir(), "foreign")
	if err := runnerpki.Init(foreignDir); err != nil {
		t.Fatal(err)
	}
	foreign, err := runnerpki.Load(foreignDir)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := foreign.Issue([]byte(csr), uuid.NewString(), time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	client := runnerClientTest(t, server, issued.CertificatePEM, key)
	req, _ = http.NewRequest("GET", server.URL+"/runner/v1/identity", nil)
	if resp, err := client.Do(req); err == nil {
		resp.Body.Close()
		t.Fatal("foreign client certificate accepted")
	}
}
