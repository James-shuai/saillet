package transport

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"saillet/internal/agentclient"
	"saillet/internal/agentpki"
	"saillet/internal/application"
	"saillet/internal/domain"
	"saillet/internal/infrastructure"
	"saillet/internal/runnerpki"
	"saillet/migrations"
)

func clusterSetup(t *testing.T) (*harness, *agentpki.Authority, *application.SecretKeyring) {
	t.Helper()
	dir := t.TempDir()
	db, err := infrastructure.Open("sqlite", filepath.Join(dir, "clusters.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := migrations.Apply(db, "sqlite"); err != nil {
		t.Fatal(err)
	}
	conn, _ := db.DB()
	t.Cleanup(func() { conn.Close() })

	admin := domain.User{
		ID:           uuid.NewString(),
		Username:     "admin",
		DisplayName:  "Admin",
		PasswordHash: application.PasswordHash("InitialPassword_123"),
		Role:         "system_admin",
		Status:       "active",
		CreatedAt:    time.Now().UTC(),
	}
	if err := db.Create(&admin).Error; err != nil {
		t.Fatal(err)
	}

	agentCADir := filepath.Join(dir, "keys", "agent-ca")
	if err := agentpki.Init(agentCADir); err != nil {
		t.Fatal(err)
	}
	authority, err := agentpki.Load(agentCADir)
	if err != nil {
		t.Fatal(err)
	}

	keyringPath := filepath.Join(dir, "keys", "master.json")
	if err := application.InitSecretKeyring(keyringPath); err != nil {
		t.Fatal(err)
	}
	keyring, err := application.LoadSecretKeyring(keyringPath)
	if err != nil {
		t.Fatal(err)
	}
	reqKey, err := application.LoadRequestHashKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	enforcer, err := application.NewEnforcer()
	if err != nil {
		t.Fatal(err)
	}

	// Build full engine with cluster routes mounted on /api/v1 authenticated group.
	baseHandler, err := New(db, dir, "http://localhost:8080")
	if err != nil {
		t.Fatal(err)
	}
	api := &API{
		DB:             db,
		Enforcer:       enforcer,
		AgentAuthority: authority,
		DataDir:        dir,
		PublicURL:      "http://localhost:8080",
		RequestHashKey: reqKey,
		SecretVault:    keyring,
	}
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Set("request_id", uuid.NewString())
		c.Header("X-Request-ID", c.GetString("request_id"))
		c.Next()
	})
	auth := r.Group("/api/v1")
	auth.Use(api.origin, api.session)
	api.registerClusterRoutes(auth)
	r.NoRoute(func(c *gin.Context) {
		baseHandler.ServeHTTP(c.Writer, c.Request)
	})

	h := &harness{t: t, db: db, handler: r, dir: dir, user: admin}
	h.login("admin", "InitialPassword_123")
	return h, authority, keyring
}

func agentTLSServer(t *testing.T, h *harness, authority *agentpki.Authority) (*httptest.Server, string) {
	t.Helper()
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(authority.CAPEM()) {
		t.Fatal("invalid agent CA")
	}
	srv := httptest.NewUnstartedServer(NewAgentHandler(h.db, authority))
	srv.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13,
		ClientAuth: tls.VerifyClientCertIfGiven,
		ClientCAs:  roots,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	serverCAFile := filepath.Join(t.TempDir(), "server-ca.pem")
	serverCert := srv.Certificate()
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: serverCert.Raw})
	if err := os.WriteFile(serverCAFile, caPEM, 0600); err != nil {
		t.Fatal(err)
	}
	return srv, serverCAFile
}

func agentKeypairFiles(t *testing.T, dir string) (string, string, string, ed25519.PrivateKey) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, _ := x509.MarshalPKIXPublicKey(priv.Public())
	sum := sha256.Sum256(pubDER)
	fp := "sha256:" + hex.EncodeToString(sum[:])

	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "agent-node"}}, priv)
	if err != nil {
		t.Fatal(err)
	}
	csrPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}))

	keyDER, _ := x509.MarshalPKCS8PrivateKey(priv)
	keyPath := filepath.Join(dir, "agent.key")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
		t.Fatal(err)
	}
	return csrPEM, fp, keyPath, priv
}

func TestClusterHTTPAndAgentProtocolEndToEnd(t *testing.T) {
	h, authority, _ := clusterSetup(t)
	projectID := h.createProject()

	// Create managed kubernetes cluster via HTTP API.
	status, out, _ := h.send("POST", "/api/v1/clusters", map[string]any{
		"project_id":   projectID,
		"name":         "prod-edge",
		"runtime_kind": "kubernetes",
		"distribution": "k3s",
		"topology":     "single",
		"api_endpoint": "https://10.10.0.5:6443",
	}, "cluster-create-1", nil)
	if status != 201 {
		t.Fatalf("create cluster %d %v", status, out)
	}
	clusterID := data(out)["id"].(string)

	// Advance preflight and install stages.
	status, out, _ = h.send("POST", "/api/v1/clusters/"+clusterID+"/preflight", map[string]any{}, "preflight-1", map[string]string{"If-Match": "1"})
	if status != 200 {
		t.Fatalf("preflight %d %v", status, out)
	}
	rev := "2"
	for _, st := range []string{"downloading", "verifying", "installing", "joining", "validating", "succeeded"} {
		status, out, _ = h.send("POST", "/api/v1/clusters/"+clusterID+"/install-stage", map[string]any{"stage": st}, "stage-"+st, map[string]string{"If-Match": rev})
		if status != 200 {
			t.Fatalf("install stage %s: %d %v", st, status, out)
		}
		rev = "3"
		if cl, ok := data(out)["cluster"].(map[string]any); ok {
			if r, ok := cl["revision"].(float64); ok {
				rev = strconv.Itoa(int(r))
			}
		}
	}

	// Create node enrollment token (secret returned once, stripped on replay).
	credDir := t.TempDir()
	csrPEM, fp, keyPath, _ := agentKeypairFiles(t, credDir)
	status, out, _ = h.send("POST", "/api/v1/clusters/"+clusterID+"/enrollments", map[string]any{
		"name":               "node-a",
		"role":               "control_plane",
		"architecture":       "amd64",
		"os":                 "linux",
		"pubkey_fingerprint": fp,
	}, "enroll-create-1", nil)
	if status != 201 {
		t.Fatalf("create enrollment %d %v", status, out)
	}
	tok := data(out)["bootstrap_token"].(string)
	nodeID := data(out)["node"].(map[string]any)["id"].(string)
	if tok == "" {
		t.Fatal("missing bootstrap token")
	}

	// Replay enrollment creation MUST NOT leak bootstrap_token.
	status, replayOut, hdr := h.send("POST", "/api/v1/clusters/"+clusterID+"/enrollments", map[string]any{
		"name":               "node-a",
		"role":               "control_plane",
		"architecture":       "amd64",
		"os":                 "linux",
		"pubkey_fingerprint": fp,
	}, "enroll-create-1", nil)
	if status != 201 || hdr.Get("X-Idempotent-Replayed") != "true" {
		t.Fatalf("expected replay, got %d", status)
	}
	if _, hasTok := data(replayOut)["bootstrap_token"]; hasTok {
		t.Fatal("bootstrap token leaked on idempotent replay")
	}

	// Start TLS 1.3 + mTLS Agent server and enroll via agentclient.
	srv, serverCAFile := agentTLSServer(t, h, authority)
	bc, err := agentclient.NewBootstrapClient(srv.URL, serverCAFile)
	if err != nil {
		t.Fatal(err)
	}
	defer bc.Close()
	certResp, err := bc.Enroll(t.Context(), agentclient.EnrollRequest{
		BootstrapToken: tok,
		CSRPEM:         csrPEM,
		ClusterID:      clusterID,
		NodeID:         nodeID,
		Role:           "control_plane",
		OS:             "linux",
		Architecture:   "amd64",
	})
	if err != nil {
		t.Fatalf("agent enroll failed: %v", err)
	}
	certPath := filepath.Join(credDir, "agent.crt")
	if err := os.WriteFile(certPath, []byte(certResp.CertificatePEM), 0600); err != nil {
		t.Fatal(err)
	}

	client, err := agentclient.New(agentclient.Config{
		Origin:         srv.URL,
		ServerCAFile:   serverCAFile,
		ClientCertFile: certPath,
		ClientKeyFile:  keyPath,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	// Cross-CA isolation over TLS: a Runner CA cert MUST fail mTLS on AgentHandler!
	runnerCADir := filepath.Join(t.TempDir(), "runner-ca")
	if err := runnerpki.Init(runnerCADir); err != nil {
		t.Fatal(err)
	}
	rCA, err := runnerpki.Load(runnerCADir)
	if err != nil {
		t.Fatal(err)
	}
	rIssued, err := rCA.Issue([]byte(csrPEM), nodeID, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	rPair, err := tls.X509KeyPair([]byte(rIssued.CertificatePEM), mustReadFile(t, keyPath))
	if err != nil {
		t.Fatal(err)
	}
	rHTTP := srv.Client()
	rTr := rHTTP.Transport.(*http.Transport).Clone()
	rTr.TLSClientConfig = rTr.TLSClientConfig.Clone()
	rTr.TLSClientConfig.Certificates = []tls.Certificate{rPair}
	rHTTP.Transport = rTr
	rResp, rErr := rHTTP.Get(srv.URL + "/agent/v1/commands/poll")
	if rErr == nil {
		rResp.Body.Close()
		if rResp.StatusCode == 200 {
			t.Fatal("Runner cert authenticated on Agent mTLS endpoint")
		}
	}

	// Queue cordon command via control plane HTTP API, poll & report result via Agent mTLS.
	status, out, _ = h.send("POST", "/api/v1/nodes/"+nodeID+"/operations", map[string]any{
		"action":         "cordon",
		"environment_id": "prod",
		"generation":     1,
		"payload":        map[string]any{"reason": "kernel upgrade"},
	}, "cmd-cordon-1", nil)
	if status != 201 {
		t.Fatalf("create node operation %d %v", status, out)
	}

	cmds, err := client.PollCommands(t.Context())
	if err != nil || len(cmds) != 1 || cmds[0].Action != "cordon" {
		t.Fatalf("poll commands failed: %v %+v", err, cmds)
	}
	reported, err := client.ReportResult(t.Context(), agentclient.ReportResultRequest{
		CommandID:   cmds[0].ID,
		Status:      "succeeded",
		EvidenceRef: "cordon-ok",
	})
	if err != nil || reported.Status != "succeeded" {
		t.Fatalf("report result failed: %v %+v", err, reported)
	}

	// Report metrics over mTLS and read via GET /api/v1/metrics.
	cpu := 42.5
	ack, err := client.ReportMetrics(t.Context(), []agentclient.MetricSample{
		{Sequence: 1, SampledAt: time.Now().UTC(), CPUPercent: &cpu},
	})
	if err != nil || ack.Accepted != 1 {
		t.Fatalf("report metrics failed: %v %+v", err, ack)
	}
	status, out, _ = h.send("GET", "/api/v1/metrics?node_id="+nodeID, nil, "", nil)
	if status != 200 || data(out)["status"] != "ok" {
		t.Fatalf("get metrics failed: %d %v", status, out)
	}

	// Registry robots over HTTP API: create -> replay hides secret -> rotate -> revoke.
	status, out, _ = h.send("POST", "/api/v1/projects/"+projectID+"/robots", map[string]any{
		"name":   "deploy-puller",
		"scopes": "pull",
	}, "robot-create-1", nil)
	if status != 201 || data(out)["secret"] == "" {
		t.Fatalf("create robot failed: %d %v", status, out)
	}
	robotID := data(out)["robot"].(map[string]any)["id"].(string)

	status, out, _ = h.send("POST", "/api/v1/robots/"+robotID+"/rotate", map[string]any{}, "robot-rotate-1", nil)
	if status != 200 || data(out)["secret"] == "" {
		t.Fatalf("rotate robot failed: %d %v", status, out)
	}
	status, out, _ = h.send("POST", "/api/v1/robots/"+robotID+"/revoke", map[string]any{}, "robot-revoke-1", nil)
	if status != 200 {
		t.Fatalf("revoke robot failed: %d %v", status, out)
	}
}

func mustReadFile(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestEnrollmentOptionalFingerprintAndBootstrapMetadata(t *testing.T) {
	h, authority, _ := clusterSetup(t)
	projectID := h.createProject()
	status, out, _ := h.send("POST", "/api/v1/clusters", map[string]any{
		"project_id":   projectID,
		"name":         "tofu-k3s",
		"runtime_kind": "kubernetes",
		"distribution": "k3s",
		"topology":     "single",
	}, "cluster-tofu-create", nil)
	if status != 201 {
		t.Fatalf("create cluster: %d %v", status, out)
	}
	clusterID := data(out)["id"].(string)

	srv, serverCAFile := agentTLSServer(t, h, authority)
	t.Setenv("SAILLET_AGENT_ADDR", "0.0.0.0:18444")
	t.Setenv("SAILLET_AGENT_TLS_CA", serverCAFile)

	// Issue enrollment without pubkey_fingerprint.
	status, out, _ = h.send("POST", "/api/v1/clusters/"+clusterID+"/enrollments", map[string]any{
		"name":         "node-tofu",
		"role":         "worker",
		"architecture": "amd64",
		"os":           "linux",
	}, "enroll-tofu-create", nil)
	if status != 201 {
		t.Fatalf("create enrollment without fingerprint: %d %v", status, out)
	}
	d := data(out)
	tok, _ := d["bootstrap_token"].(string)
	if tok == "" {
		t.Fatalf("expected bootstrap_token, got %v", d)
	}
	if d["agent_ca_pem"] == "" || d["server_ca_pem"] == "" || d["agent_endpoint"] != "https://localhost:18444" {
		t.Fatalf("expected agent bootstrap metadata, got ca=%v server_ca=%v endpoint=%v", d["agent_ca_pem"] != "", d["server_ca_pem"] != "", d["agent_endpoint"])
	}

	credDir := t.TempDir()
	csrPEM, fp, _, _ := agentKeypairFiles(t, credDir)
	bc, err := agentclient.NewBootstrapClient(srv.URL, serverCAFile)
	if err != nil {
		t.Fatal(err)
	}
	defer bc.Close()

	nodeID := d["node"].(map[string]any)["id"].(string)
	certResp, err := bc.Enroll(t.Context(), agentclient.EnrollRequest{
		BootstrapToken: tok,
		CSRPEM:         csrPEM,
		ClusterID:      clusterID,
		NodeID:         nodeID,
		Role:           "worker",
		OS:             "linux",
		Architecture:   "amd64",
	})
	if err != nil {
		t.Fatalf("TOFU agent enroll failed: %v", err)
	}
	if certResp.Node.Status != "active" || certResp.Node.PubkeyFingerprint != fp {
		t.Fatalf("expected bound fingerprint %s, got %+v", fp, certResp.Node)
	}
}
