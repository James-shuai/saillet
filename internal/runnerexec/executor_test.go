package runnerexec

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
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
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
)

type recordedLog struct {
	RunID      string `json:"run_id"`
	JobID      string `json:"job_id"`
	Attempt    int    `json:"attempt"`
	Generation int64  `json:"generation"`
	Sequence   int64  `json:"sequence"`
	Stream     string `json:"stream"`
	Content    string `json:"content"`
}

type recordedArtifact struct {
	Meta   artifactMetadata
	Bytes  []byte
	SHA256 string
}

type recordedComplete struct {
	RunID      string         `json:"run_id"`
	JobID      string         `json:"job_id"`
	Attempt    int            `json:"attempt"`
	Generation int64          `json:"generation"`
	Status     string         `json:"status"`
	ExitCode   *int           `json:"exit_code"`
	Error      string         `json:"error"`
	Outputs    map[string]any `json:"outputs"`
}

type mockExecServer struct {
	t           *testing.T
	server      *httptest.Server
	clientCfg   ClientConfig
	runnerID    string
	executionID string
	attempt     int
	generation  int64

	mu         sync.Mutex
	order      []string
	startReqs  []startRequest
	logs       []recordedLog
	artifacts  []recordedArtifact
	completes  []recordedComplete
	startError string
}

func newMockExecServer(t *testing.T, attempt int, generation int64) *mockExecServer {
	t.Helper()
	dir := t.TempDir()
	now := time.Now().UTC()

	_, caKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Saillet Test CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	issue := func(tmpl *x509.Certificate) ([]byte, []byte) {
		t.Helper()
		_, key, kErr := ed25519.GenerateKey(rand.Reader)
		if kErr != nil {
			t.Fatal(kErr)
		}
		der, cErr := x509.CreateCertificate(rand.Reader, tmpl, caCert, key.Public(), caKey)
		if cErr != nil {
			t.Fatal(cErr)
		}
		keyDER, mErr := x509.MarshalPKCS8PrivateKey(key)
		if mErr != nil {
			t.Fatal(mErr)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
			pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	}

	srvCert, srvKey := issue(&x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "localhost"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"localhost"},
	})

	runnerID := uuid.NewString()
	spiffeURI, _ := url.Parse("spiffe://saillet/runner/" + runnerID)
	cliCert, cliKey := issue(&x509.Certificate{
		SerialNumber:          big.NewInt(3),
		Subject:               pkix.Name{CommonName: runnerID},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs:                  []*url.URL{spiffeURI},
	})

	caFile := filepath.Join(dir, "ca.pem")
	certFile := filepath.Join(dir, "client.pem")
	keyFile := filepath.Join(dir, "client.key")
	for p, data := range map[string][]byte{
		caFile:   pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		certFile: cliCert,
		keyFile:  cliKey,
	} {
		if wErr := os.WriteFile(p, data, 0600); wErr != nil {
			t.Fatal(wErr)
		}
	}

	srvPair, err := tls.X509KeyPair(srvCert, srvKey)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(caCert)

	m := &mockExecServer{
		t:           t,
		runnerID:    runnerID,
		executionID: uuid.NewString(),
		attempt:     attempt,
		generation:  generation,
	}
	m.server = httptest.NewUnstartedServer(http.HandlerFunc(m.serveHTTP))
	m.server.Config.ErrorLog = log.New(io.Discard, "", 0)
	m.server.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{srvPair},
		ClientCAs:    roots,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}
	m.server.StartTLS()
	t.Cleanup(m.server.Close)

	m.clientCfg = ClientConfig{
		ServerOrigin:   m.server.URL,
		ServerCAFile:   caFile,
		ClientCertFile: certFile,
		ClientKeyFile:  keyFile,
	}
	return m
}

func (m *mockExecServer) serveHTTP(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || len(r.TLS.PeerCertificates) != 1 {
		m.t.Errorf("expected TLS 1.3 mTLS peer certificate")
		http.Error(w, "mtls required", http.StatusUnauthorized)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	switch r.URL.Path {
	case "/runner/v1/executions/start":
		var req startRequest
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			m.t.Errorf("invalid start payload: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		m.mu.Lock()
		m.order = append(m.order, "start")
		m.startReqs = append(m.startReqs, req)
		startErr := m.startError
		m.mu.Unlock()

		if startErr != "" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error": map[string]any{"code": startErr, "message": "conflict"},
			})
			return
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{
				"execution": map[string]any{
					"id":         m.executionID,
					"run_id":     req.RunID,
					"job_id":     req.JobID,
					"attempt":    m.attempt,
					"generation": m.generation,
					"status":     "running",
				},
			},
			"request_id": uuid.NewString(),
		})

	case "/runner/v1/executions/logs":
		var req recordedLog
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			m.t.Errorf("invalid log payload: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		m.mu.Lock()
		if len(m.order) == 0 || m.order[len(m.order)-1] != "logs" {
			m.order = append(m.order, "logs")
		}
		m.logs = append(m.logs, req)
		m.mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{
				"segment":  map[string]any{"id": uuid.NewString(), "sequence": req.Sequence},
				"replayed": false,
			},
			"request_id": uuid.NewString(),
		})

	case "/runner/v1/executions/artifacts":
		if err := r.ParseMultipartForm(MaxArtifactTarBytes + 65536); err != nil {
			m.t.Errorf("invalid multipart form: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		metaStr := r.FormValue("metadata")
		var meta artifactMetadata
		dec := json.NewDecoder(strings.NewReader(metaStr))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&meta); err != nil {
			m.t.Errorf("invalid artifact metadata JSON: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f, _, err := r.FormFile("artifact")
		if err != nil {
			m.t.Errorf("missing artifact file part: %v", err)
			w.WriteHeader(http.StatusUnprocessableEntity)
			return
		}
		defer f.Close()
		tarBytes, err := io.ReadAll(f)
		if err != nil {
			m.t.Errorf("failed reading artifact file: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if err := validateOCILayoutTarForTest(tarBytes); err != nil {
			m.t.Errorf("uploaded tar failed OCI validation: %v", err)
			w.WriteHeader(http.StatusUnprocessableEntity)
			return
		}
		sum := sha256.Sum256(tarBytes)
		digestHex := hex.EncodeToString(sum[:])

		m.mu.Lock()
		m.order = append(m.order, "artifacts")
		m.artifacts = append(m.artifacts, recordedArtifact{Meta: meta, Bytes: tarBytes, SHA256: digestHex})
		m.mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{
				"id":         "art-" + uuid.NewString(),
				"sha256":     digestHex,
				"size_bytes": len(tarBytes),
			},
			"request_id": uuid.NewString(),
		})

	case "/runner/v1/executions/complete":
		var req recordedComplete
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			m.t.Errorf("invalid complete payload: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		m.mu.Lock()
		m.order = append(m.order, "complete")
		m.completes = append(m.completes, req)
		m.mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{
				"execution": map[string]any{
					"id":     m.executionID,
					"status": req.Status,
				},
			},
			"request_id": uuid.NewString(),
		})

	default:
		m.t.Errorf("unexpected endpoint: %s", r.URL.Path)
		w.WriteHeader(http.StatusNotFound)
	}
}

func validateOCILayoutTarForTest(raw []byte) error {
	tr := tar.NewReader(bytes.NewReader(raw))
	hasLayout := false
	hasIndex := false
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		clean := strings.TrimPrefix(hdr.Name, "./")
		if clean == "oci-layout" {
			data, _ := io.ReadAll(tr)
			var obj map[string]any
			if json.Unmarshal(data, &obj) == nil && obj["imageLayoutVersion"] != "" {
				hasLayout = true
			}
		}
		if clean == "index.json" {
			data, _ := io.ReadAll(tr)
			var obj map[string]any
			if json.Unmarshal(data, &obj) == nil {
				hasIndex = true
			}
		}
	}
	if !hasLayout || !hasIndex {
		return errors.New("missing oci-layout or index.json")
	}
	return nil
}

func writeValidOCITar(t *testing.T, dest, manifestDigest string) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	files := map[string][]byte{
		"oci-layout": []byte(`{"imageLayoutVersion":"1.0.0"}`),
		"index.json": []byte(`{"schemaVersion":2,"manifests":[{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"` + manifestDigest + `","size":128}]}`),
	}
	for name, data := range files {
		if err := tw.WriteHeader(&tar.Header{
			Name:     name,
			Mode:     0644,
			Size:     int64(len(data)),
			Typeflag: tar.TypeReg,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dest, buf.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func makeBuildContext(t *testing.T) string {
	t.Helper()
	ctxDir := filepath.Join(t.TempDir(), "ctx")
	if err := os.MkdirAll(ctxDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ctxDir, "Dockerfile"), []byte("FROM scratch\n"), 0644); err != nil {
		t.Fatal(err)
	}
	return ctxDir
}

func TestExecuteBuildFullFlowWithFakeBuildctlAndTrivy(t *testing.T) {
	srv := newMockExecServer(t, 2, 7)
	ctxDir := makeBuildContext(t)
	fixtureDir := t.TempDir()

	sampleDigest := "sha256:" + strings.Repeat("a", 64)
	sampleTarPath := filepath.Join(fixtureDir, "sample-oci.tar")
	sampleTarBytes := writeValidOCITar(t, sampleTarPath, sampleDigest)
	expectedSHA := sha256.Sum256(sampleTarBytes)
	expectedSHAHex := hex.EncodeToString(expectedSHA[:])

	argsLogPath := filepath.Join(fixtureDir, "buildctl-args.txt")
	fakeBuildctl := filepath.Join(fixtureDir, "fake-buildctl.sh")
	script := `#!/bin/sh
set -eu
printf '%s\n' "$@" > "` + argsLogPath + `"
echo "buildkit step 1: loading dockerfile"
echo "buildkit warning: test stderr line" >&2
META=""
DEST=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --metadata-file)
      META="$2"
      shift 2
      ;;
    --output)
      case "$2" in
        type=oci,dest=*)
          DEST="${2#type=oci,dest=}"
          ;;
      esac
      shift 2
      ;;
    *)
      shift 1
      ;;
  esac
done
cp "` + sampleTarPath + `" "$DEST"
printf '{"containerimage.digest":"%s"}\n' "` + sampleDigest + `" > "$META"
echo "buildkit step 2: exported oci tar"
`
	if err := os.WriteFile(fakeBuildctl, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}

	fakeTrivy := filepath.Join(fixtureDir, "fake-trivy.sh")
	trivyScript := `#!/bin/sh
set -eu
cat <<'EOF'
{"SchemaVersion":2,"Results":[{"Target":"app","Vulnerabilities":[{"VulnerabilityID":"CVE-2025-0001","Severity":"CRITICAL"},{"VulnerabilityID":"CVE-2025-0002","Severity":"HIGH"},{"VulnerabilityID":"CVE-2025-0003","Severity":"HIGH"}]}]}
EOF
`
	if err := os.WriteFile(fakeTrivy, []byte(trivyScript), 0700); err != nil {
		t.Fatal(err)
	}

	runID := "run-" + uuid.NewString()
	jobID := "job-" + uuid.NewString()
	res, err := ExecuteBuild(context.Background(), ExecuteBuildConfig{
		Client:           srv.clientCfg,
		RunID:            runID,
		JobID:            jobID,
		ContextDir:       ctxDir,
		Dockerfile:       "Dockerfile",
		BuildkitAddr:     "unix:///run/buildkit/buildkitd.sock",
		BuildctlBin:      fakeBuildctl,
		PushImageRef:     "localhost:5000/saillet/demo:v1",
		InsecureRegistry: true,
		TrivyCommand:     fakeTrivy,
	})
	if err != nil {
		t.Fatalf("ExecuteBuild failed: %v", err)
	}

	if res.Status != "succeeded" || res.ExitCode != 0 {
		t.Fatalf("unexpected result status=%s exit=%d", res.Status, res.ExitCode)
	}
	if res.ExecutionID != srv.executionID || res.Attempt != 2 || res.Generation != 7 {
		t.Fatalf("execution identity mismatch: %+v", res)
	}
	if res.ArtifactSHA256 != expectedSHAHex || res.ArtifactSize != int64(len(sampleTarBytes)) {
		t.Fatalf("artifact sha/size mismatch: got %s (%d), want %s (%d)", res.ArtifactSHA256, res.ArtifactSize, expectedSHAHex, len(sampleTarBytes))
	}
	if res.Digest != sampleDigest {
		t.Fatalf("digest mismatch: got %q, want %q", res.Digest, sampleDigest)
	}
	if res.TrivySummary == nil || res.TrivySummary.Status != "completed" || res.TrivySummary.TotalCount != 3 || res.TrivySummary.SeverityCounts["CRITICAL"] != 1 || res.TrivySummary.SeverityCounts["HIGH"] != 2 {
		t.Fatalf("unexpected trivy summary: %+v", res.TrivySummary)
	}

	// Verify buildctl arguments passed cleanly without shell interpolation.
	argsRaw, err := os.ReadFile(argsLogPath)
	if err != nil {
		t.Fatal(err)
	}
	argsText := string(argsRaw)
	for _, expected := range []string{
		"unix:///run/buildkit/buildkitd.sock",
		"dockerfile.v0",
		"context=" + ctxDir,
		"dockerfile=" + ctxDir,
		"filename=Dockerfile",
		"type=image,name=localhost:5000/saillet/demo:v1,push=true,oci-mediatypes=true,registry.insecure=true",
	} {
		if !strings.Contains(argsText, expected) {
			t.Fatalf("expected buildctl arg %q in:\n%s", expected, argsText)
		}
	}

	// Verify server call sequence and recorded facts.
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if len(srv.startReqs) != 1 || srv.startReqs[0].OperationID == "" || srv.startReqs[0].RunID != runID || srv.startReqs[0].JobID != jobID {
		t.Fatalf("unexpected start requests: %+v", srv.startReqs)
	}
	if len(srv.artifacts) != 1 || srv.artifacts[0].Meta.Attempt != 2 || srv.artifacts[0].Meta.Generation != 7 || srv.artifacts[0].SHA256 != expectedSHAHex {
		t.Fatalf("unexpected artifacts recorded: %+v", srv.artifacts)
	}
	if len(srv.completes) != 1 {
		t.Fatalf("expected 1 complete request, got %d", len(srv.completes))
	}
	comp := srv.completes[0]
	if comp.Status != "succeeded" || comp.Attempt != 2 || comp.Generation != 7 || comp.RunID != runID || comp.JobID != jobID {
		t.Fatalf("unexpected complete request: %+v", comp)
	}
	if comp.Outputs["artifact_sha256"] != expectedSHAHex || comp.Outputs["image_ref"] != "localhost:5000/saillet/demo:v1" || comp.Outputs["digest"] != sampleDigest {
		t.Fatalf("unexpected complete outputs: %+v", comp.Outputs)
	}
	var allStdout, allStderr, allSystem strings.Builder
	for i, l := range srv.logs {
		if l.Attempt != 2 || l.Generation != 7 || l.Sequence != int64(i) {
			t.Fatalf("log %d metadata mismatch: %+v", i, l)
		}
		if len(l.Content) > MaxLogSegmentBytes {
			t.Fatalf("log %d exceeded 32 KiB: %d", i, len(l.Content))
		}
		switch l.Stream {
		case "stdout":
			allStdout.WriteString(l.Content)
		case "stderr":
			allStderr.WriteString(l.Content)
		case "system":
			allSystem.WriteString(l.Content)
		}
	}
	if !strings.Contains(allStdout.String(), "buildkit step 1") || !strings.Contains(allStdout.String(), "buildkit step 2") {
		t.Fatalf("missing stdout logs: %q", allStdout.String())
	}
	if !strings.Contains(allStderr.String(), "test stderr line") {
		t.Fatalf("missing stderr logs: %q", allStderr.String())
	}
	if !strings.Contains(allSystem.String(), "trivy_summary=") {
		t.Fatalf("missing trivy summary in system logs: %q", allSystem.String())
	}
}

func TestExecuteBuildFailureReportsFailedStatus(t *testing.T) {
	srv := newMockExecServer(t, 1, 3)
	ctxDir := makeBuildContext(t)
	fixtureDir := t.TempDir()

	fakeBuildctl := filepath.Join(fixtureDir, "fail-buildctl.sh")
	script := `#!/bin/sh
echo "starting failing build"
echo "Dockerfile syntax error on line 4" >&2
exit 42
`
	if err := os.WriteFile(fakeBuildctl, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}

	res, err := ExecuteBuild(context.Background(), ExecuteBuildConfig{
		Client:      srv.clientCfg,
		RunID:       "run-fail-1",
		JobID:       "job-fail-1",
		ContextDir:  ctxDir,
		BuildctlBin: fakeBuildctl,
	})
	if err == nil {
		t.Fatal("expected ExecuteBuild error on failing buildctl")
	}
	var execErr *Error
	if !errors.As(err, &execErr) || execErr.Code != "BUILD_FAILED" {
		t.Fatalf("expected BUILD_FAILED error code, got %v", err)
	}
	if res == nil || res.Status != "failed" || res.ExitCode != 42 || res.Attempt != 1 || res.Generation != 3 {
		t.Fatalf("unexpected failure result: %+v", res)
	}

	srv.mu.Lock()
	defer srv.mu.Unlock()
	if len(srv.artifacts) != 0 {
		t.Fatalf("expected no artifacts on failed build, got %d", len(srv.artifacts))
	}
	if len(srv.completes) != 1 {
		t.Fatalf("expected 1 complete call on failure, got %d", len(srv.completes))
	}
	comp := srv.completes[0]
	if comp.Status != "failed" || comp.Attempt != 1 || comp.Generation != 3 || comp.ExitCode == nil || *comp.ExitCode != 42 {
		t.Fatalf("unexpected complete failure payload: %+v", comp)
	}
	if !strings.Contains(comp.Error, "Dockerfile syntax error") {
		t.Fatalf("expected stderr detail in complete error, got %q", comp.Error)
	}
}

func TestExecuteBuildLargeLogStreamingBounded32KiB(t *testing.T) {
	srv := newMockExecServer(t, 1, 1)
	ctxDir := makeBuildContext(t)
	fixtureDir := t.TempDir()

	// Build a ~75 KiB UTF-8 payload with multi-byte characters to exercise chunk boundary splitting.
	line := "构建日志-line-0123456789-abcdef-🚀\n"
	largePayload := strings.Repeat(line, 2200)
	payloadFile := filepath.Join(fixtureDir, "large.txt")
	if err := os.WriteFile(payloadFile, []byte(largePayload), 0600); err != nil {
		t.Fatal(err)
	}

	res, err := ExecuteBuild(context.Background(), ExecuteBuildConfig{
		Client:     srv.clientCfg,
		RunID:      "run-logs-1",
		JobID:      "job-logs-1",
		ContextDir: ctxDir,
		CustomCommand: func(ctx context.Context, params BuildCommandParams) *exec.Cmd {
			return exec.CommandContext(ctx, "cat", payloadFile)
		},
	})
	if err != nil {
		t.Fatalf("ExecuteBuild failed: %v", err)
	}
	if res.Status != "succeeded" {
		t.Fatalf("expected succeeded, got %s", res.Status)
	}

	srv.mu.Lock()
	defer srv.mu.Unlock()
	if len(srv.logs) < 3 {
		t.Fatalf("expected >= 3 log segments for >70 KiB output, got %d", len(srv.logs))
	}
	var rebuilt strings.Builder
	for i, l := range srv.logs {
		if l.Sequence != int64(i) {
			t.Fatalf("non-contiguous sequence at %d: got %d", i, l.Sequence)
		}
		if len(l.Content) == 0 || len(l.Content) > MaxLogSegmentBytes {
			t.Fatalf("segment %d invalid length %d (max %d)", i, len(l.Content), MaxLogSegmentBytes)
		}
		if !utf8.ValidString(l.Content) {
			t.Fatalf("segment %d is not valid UTF-8", i)
		}
		if l.Stream == "stdout" {
			rebuilt.WriteString(l.Content)
		}
	}
	if rebuilt.String() != largePayload {
		t.Fatalf("reconstructed stdout mismatch: got %d bytes, want %d bytes", rebuilt.Len(), len(largePayload))
	}
}

func TestExecuteBuildContainerizedDockerExecFlow(t *testing.T) {
	srv := newMockExecServer(t, 1, 5)
	ctxDir := makeBuildContext(t)
	fixtureDir := t.TempDir()

	sampleDigest := "sha256:" + strings.Repeat("b", 64)
	sampleTarPath := filepath.Join(fixtureDir, "container-oci.tar")
	writeValidOCITar(t, sampleTarPath, sampleDigest)

	dockerLogPath := filepath.Join(fixtureDir, "docker-calls.log")
	fakeDocker := filepath.Join(fixtureDir, "fake-docker.sh")
	dockerScript := `#!/bin/sh
set -eu
printf '%s\n' "$*" >> "` + dockerLogPath + `"
CMD="$1"
shift
case "$CMD" in
  exec)
    CONTAINER="$1"
    shift
    SUB="$1"
    if [ "$SUB" = "buildctl" ]; then
      echo "container buildctl ok"
    fi
    exit 0
    ;;
  cp)
    SRC="$1"
    DST="$2"
    case "$SRC" in
      *:*/artifact.tar)
        cp "` + sampleTarPath + `" "$DST"
        ;;
      *:*/metadata.json)
        printf '{"containerimage.digest":"%s"}\n' "` + sampleDigest + `" > "$DST"
        ;;
    esac
    exit 0
    ;;
  *)
    exit 1
    ;;
esac
`
	if err := os.WriteFile(fakeDocker, []byte(dockerScript), 0700); err != nil {
		t.Fatal(err)
	}

	res, err := ExecuteBuild(context.Background(), ExecuteBuildConfig{
		Client:            srv.clientCfg,
		RunID:             "run-docker-1",
		JobID:             "job-docker-1",
		ContextDir:        ctxDir,
		BuildkitContainer: "saillet-test-buildkit",
		DockerBin:         fakeDocker,
		PushImageRef:      "registry.local:5000/app:latest",
		InsecureRegistry:  true,
	})
	if err != nil {
		t.Fatalf("containerized ExecuteBuild failed: %v", err)
	}
	if res.Status != "succeeded" || res.Digest != sampleDigest || res.ArtifactSHA256 == "" {
		t.Fatalf("unexpected containerized result: %+v", res)
	}

	callsRaw, err := os.ReadFile(dockerLogPath)
	if err != nil {
		t.Fatal(err)
	}
	calls := string(callsRaw)
	for _, want := range []string{
		"exec saillet-test-buildkit mkdir -p",
		"cp " + ctxDir,
		"exec saillet-test-buildkit buildctl --addr unix:///run/buildkit/buildkitd.sock build",
		"type=image,name=registry.local:5000/app:latest,push=true,oci-mediatypes=true,registry.insecure=true",
		"exec saillet-test-buildkit rm -rf",
	} {
		if !strings.Contains(calls, want) {
			t.Fatalf("expected docker call containing %q, got:\n%s", want, calls)
		}
	}
}

func TestExecuteBuildTrivyFailureIsNonBlocking(t *testing.T) {
	srv := newMockExecServer(t, 1, 2)
	ctxDir := makeBuildContext(t)
	fixtureDir := t.TempDir()

	fakeTrivy := filepath.Join(fixtureDir, "fail-trivy.sh")
	if err := os.WriteFile(fakeTrivy, []byte("#!/bin/sh\necho 'trivy db unavailable' >&2\nexit 1\n"), 0700); err != nil {
		t.Fatal(err)
	}

	res, err := ExecuteBuild(context.Background(), ExecuteBuildConfig{
		Client:       srv.clientCfg,
		RunID:        "run-trivy-1",
		JobID:        "job-trivy-1",
		ContextDir:   ctxDir,
		PushImageRef: "localhost:5000/app:v1",
		TrivyCommand: fakeTrivy,
		CustomCommand: func(ctx context.Context, params BuildCommandParams) *exec.Cmd {
			return exec.CommandContext(ctx, "true")
		},
	})
	if err != nil {
		t.Fatalf("expected non-blocking trivy failure, got error: %v", err)
	}
	if res.Status != "succeeded" || res.TrivySummary == nil || res.TrivySummary.Status != "error" {
		t.Fatalf("unexpected result for non-blocking trivy failure: %+v", res)
	}
}

func TestExecuteBuildValidationAndProtocolErrors(t *testing.T) {
	srv := newMockExecServer(t, 1, 1)
	ctxDir := makeBuildContext(t)

	// Path traversal in Dockerfile must be rejected before calling server.
	_, err := ExecuteBuild(context.Background(), ExecuteBuildConfig{
		Client:     srv.clientCfg,
		RunID:      "r1",
		JobID:      "j1",
		ContextDir: ctxDir,
		Dockerfile: "../outside.Dockerfile",
	})
	var execErr *Error
	if !errors.As(err, &execErr) || execErr.Code != "INVALID_ARGUMENTS" {
		t.Fatalf("expected INVALID_ARGUMENTS for traversal dockerfile, got %v", err)
	}

	// Disallowed comma in PushImageRef must be rejected.
	_, err = ExecuteBuild(context.Background(), ExecuteBuildConfig{
		Client:       srv.clientCfg,
		RunID:        "r1",
		JobID:        "j1",
		ContextDir:   ctxDir,
		PushImageRef: "localhost:5000/app:v1,registry.insecure=true",
	})
	if !errors.As(err, &execErr) || execErr.Code != "INVALID_ARGUMENTS" {
		t.Fatalf("expected INVALID_ARGUMENTS for unsafe image_ref, got %v", err)
	}

	// Invalid container name must be rejected.
	_, err = ExecuteBuild(context.Background(), ExecuteBuildConfig{
		Client:            srv.clientCfg,
		RunID:             "r1",
		JobID:             "j1",
		ContextDir:        ctxDir,
		BuildkitContainer: "bad;container",
	})
	if !errors.As(err, &execErr) || execErr.Code != "INVALID_ARGUMENTS" {
		t.Fatalf("expected INVALID_ARGUMENTS for unsafe container name, got %v", err)
	}

	// Server STALE_GENERATION on /start must propagate cleanly.
	srv.mu.Lock()
	srv.startError = "STALE_GENERATION"
	srv.mu.Unlock()
	_, err = ExecuteBuild(context.Background(), ExecuteBuildConfig{
		Client:     srv.clientCfg,
		RunID:      "r1",
		JobID:      "j1",
		ContextDir: ctxDir,
	})
	if !errors.As(err, &execErr) || execErr.Code != "STALE_GENERATION" {
		t.Fatalf("expected STALE_GENERATION error code, got %v", err)
	}
}

func TestExecuteBuildSkipsArtifactUploadForLargePushedImages(t *testing.T) {
	srv := newMockExecServer(t, 1, 1)
	ctxDir := makeBuildContext(t)
	wantDigest := "sha256:" + strings.Repeat("a", 64)
	largeSize := MaxArtifactTarBytes + 4096

	writeLargeBuildOutputs := func(ctx context.Context, params BuildCommandParams) *exec.Cmd {
		metaBytes, _ := json.Marshal(map[string]any{"containerimage.digest": wantDigest})
		if err := os.WriteFile(params.MetadataPath, metaBytes, 0600); err != nil {
			t.Fatal(err)
		}
		f, err := os.OpenFile(params.OCITarPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.Truncate(largeSize); err != nil {
			f.Close()
			t.Fatal(err)
		}
		f.Close()
		return exec.CommandContext(ctx, "true")
	}

	res, err := ExecuteBuild(context.Background(), ExecuteBuildConfig{
		Client:        srv.clientCfg,
		RunID:         "run-large-1",
		JobID:         "job-large-1",
		ContextDir:    ctxDir,
		PushImageRef:  "registry.example.com/java-demo/java-web:v1.0.0",
		CustomCommand: writeLargeBuildOutputs,
	})
	if err != nil {
		t.Fatalf("expected large pushed image build to succeed, got %v", err)
	}
	if res.Status != "succeeded" || res.Digest != wantDigest || res.ArtifactSize != largeSize {
		t.Fatalf("unexpected result for large pushed image: %+v", res)
	}
	if res.ArtifactID != "" || res.ArtifactSHA256 == "" || res.Outputs["artifact_sha256"] != res.ArtifactSHA256 {
		t.Fatalf("expected metadata sha256 without uploaded artifact_id, got %+v", res)
	}
	srv.mu.Lock()
	artifactUploads := len(srv.artifacts)
	srv.mu.Unlock()
	if artifactUploads != 0 {
		t.Fatalf("expected zero artifact uploads for >32MiB pushed image, got %d", artifactUploads)
	}

	// Without PushImageRef, >MaxArtifactTarBytes OCI tars must still fail with ARTIFACT_TOO_LARGE.
	_, err = ExecuteBuild(context.Background(), ExecuteBuildConfig{
		Client:        srv.clientCfg,
		RunID:         "run-large-2",
		JobID:         "job-large-2",
		ContextDir:    ctxDir,
		CustomCommand: writeLargeBuildOutputs,
	})
	var execErr *Error
	if !errors.As(err, &execErr) || execErr.Code != "ARTIFACT_TOO_LARGE" {
		t.Fatalf("expected ARTIFACT_TOO_LARGE when PushImageRef is empty, got %v", err)
	}
}
