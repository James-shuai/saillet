package transport

import (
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
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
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

func TestClusterBootstrapHTTPAndMTLSFlow(t *testing.T) {
	h, authority, _ := clusterSetup(t)
	projectID := h.createProject()
	t.Setenv("SAILLET_MASTER_KEY_FILE", filepath.Join(h.dir, "keys", "master.json"))

	// Create managed cluster with bootstrap_method and verify initial flags on Get & List.
	status, out, _ := h.send("POST", "/api/v1/clusters", map[string]any{
		"project_id":       projectID,
		"name":             "k3s-bootstrap-edge",
		"runtime_kind":     "kubernetes",
		"distribution":     "k3s",
		"topology":         "multi",
		"bootstrap_method": "k3s_native",
	}, "boot-cluster-1", nil)
	if status != 201 {
		t.Fatalf("create cluster %d %v", status, out)
	}
	clusterID := data(out)["id"].(string)
	if data(out)["bootstrap_method"] != "k3s_native" || data(out)["has_join_config"] != false {
		t.Fatalf("unexpected cluster bootstrap fields: %v", data(out))
	}

	// Also create a second cluster for cross-cluster mTLS authorization testing.
	status, outB, _ := h.send("POST", "/api/v1/clusters", map[string]any{
		"project_id":   projectID,
		"name":         "other-cluster",
		"runtime_kind": "kubernetes",
		"distribution": "k3s",
		"topology":     "single",
	}, "boot-cluster-2", nil)
	if status != 201 {
		t.Fatalf("create cluster B %d %v", status, outB)
	}
	otherClusterID := data(outB)["id"].(string)

	// Start TLS 1.3 + mTLS Agent server with env metadata configured.
	srv, serverCAFile := agentTLSServer(t, h, authority)
	t.Setenv("SAILLET_AGENT_ADDR", "0.0.0.0:18444")
	t.Setenv("SAILLET_AGENT_TLS_CA", serverCAFile)

	// Generate control_plane bootstrap command.
	status, cmdOut, _ := h.send("POST", "/api/v1/clusters/"+clusterID+"/bootstrap-command", map[string]any{
		"role":   "control_plane",
		"mode":   "k3s_native",
		"mirror": "cn",
	}, "boot-cmd-cp-1", nil)
	if status != 201 {
		t.Fatalf("bootstrap-command cp failed: %d %v", status, cmdOut)
	}
	cpData := data(cmdOut)
	cpTok, _ := cpData["bootstrap_token"].(string)
	cpCmd, _ := cpData["command"].(string)
	cpNodeID := cpData["node"].(map[string]any)["id"].(string)
	if cpTok == "" || !strings.Contains(cpCmd, cpTok) || cpData["agent_endpoint"] != "https://localhost:18444" {
		t.Fatalf("unexpected bootstrap-command response: %v", cpData)
	}

	// Idempotent replay MUST NOT leak bootstrap_token in field or command.
	status, replayOut, hdr := h.send("POST", "/api/v1/clusters/"+clusterID+"/bootstrap-command", map[string]any{
		"role":   "control_plane",
		"mode":   "k3s_native",
		"mirror": "cn",
	}, "boot-cmd-cp-1", nil)
	if status != 201 || hdr.Get("X-Idempotent-Replayed") != "true" {
		t.Fatalf("expected idempotent replay, got %d", status)
	}
	replayJSON, _ := json.Marshal(data(replayOut))
	if strings.Contains(string(replayJSON), cpTok) {
		t.Fatalf("bootstrap token leaked on idempotent replay: %s", string(replayJSON))
	}

	// Enroll control-plane node via agentclient.
	bc, err := agentclient.NewBootstrapClient(srv.URL, serverCAFile)
	if err != nil {
		t.Fatal(err)
	}
	defer bc.Close()

	cpDir := t.TempDir()
	cpCSR, _, cpKeyPath, _ := agentKeypairFiles(t, cpDir)
	cpCertResp, err := bc.Enroll(t.Context(), agentclient.EnrollRequest{
		BootstrapToken: cpTok,
		CSRPEM:         cpCSR,
		ClusterID:      clusterID,
		NodeID:         cpNodeID,
		Role:           "control_plane",
		OS:             "linux",
		Architecture:   "amd64",
	})
	if err != nil {
		t.Fatalf("control-plane enroll failed: %v", err)
	}
	cpCertPath := filepath.Join(cpDir, "agent.crt")
	if err := os.WriteFile(cpCertPath, []byte(cpCertResp.CertificatePEM), 0600); err != nil {
		t.Fatal(err)
	}
	cpClient, err := agentclient.New(agentclient.Config{
		Origin:         srv.URL,
		ServerCAFile:   serverCAFile,
		ClientCertFile: cpCertPath,
		ClientKeyFile:  cpKeyPath,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cpClient.Close()

	// Fetching join-config before it exists MUST return clean 404 NOT_FOUND.
	if _, err := cpClient.FetchJoinConfig(t.Context(), clusterID); err == nil {
		t.Fatal("expected NOT_FOUND before join config exists")
	} else {
		var ae *agentclient.Error
		if !errors.As(err, &ae) || ae.Code != "NOT_FOUND" {
			t.Fatalf("expected NOT_FOUND, got %v", err)
		}
	}

	// Cross-cluster access MUST return FORBIDDEN.
	goodKC := "apiVersion: v1\nkind: Config\nclusters:\n- name: c1\n  cluster:\n    server: https://10.88.0.10:6443\nusers:\n- name: u1\n  user:\n    token: secret-kube-tok\n"
	if _, err := cpClient.ReportBootstrap(t.Context(), otherClusterID, agentclient.BootstrapReportRequest{
		APIEndpoint:     "https://10.88.0.10:6443",
		Kubeconfig:      goodKC,
		BootstrapMethod: "k3s_native",
		JoinToken:       "K10crosscluster::server:secret",
	}); err == nil {
		t.Fatal("expected FORBIDDEN on cross-cluster bootstrap-report")
	} else {
		var ae *agentclient.Error
		if !errors.As(err, &ae) || ae.Code != "FORBIDDEN" {
			t.Fatalf("expected FORBIDDEN, got %v", err)
		}
	}

	// Control-plane reports bootstrap over mTLS.
	repResp, err := cpClient.ReportBootstrap(t.Context(), clusterID, agentclient.BootstrapReportRequest{
		APIEndpoint:     "https://10.88.0.10:6443",
		Kubeconfig:      goodKC,
		BootstrapMethod: "k3s_native",
		JoinToken:       "K10realnode::server:tok12345",
		K8sVersion:      "v1.31.4+k3s1",
		CNI:             "flannel",
	})
	if err != nil {
		t.Fatalf("ReportBootstrap failed: %v", err)
	}
	if repResp.Status != "ready" || repResp.InstallStage != "succeeded" || !repResp.HasJoinConfig {
		t.Fatalf("unexpected ReportBootstrap response: %+v", repResp)
	}

	// Verify GET /clusters and GET /clusters/:id show has_join_config=true and zero secret leakage.
	status, listOut, _ := h.send("GET", "/api/v1/clusters?project_id="+projectID, nil, "", nil)
	if status != 200 {
		t.Fatalf("list clusters %d %v", status, listOut)
	}
	listRaw, _ := json.Marshal(listOut)
	if strings.Contains(string(listRaw), "K10realnode") || strings.Contains(string(listRaw), "secret-kube-tok") {
		t.Fatalf("secrets leaked in cluster list: %s", string(listRaw))
	}
	foundCluster := false
	for _, rawItem := range data(listOut)["items"].([]any) {
		item := rawItem.(map[string]any)
		if item["id"] == clusterID {
			foundCluster = true
			if item["has_join_config"] != true || item["bootstrap_method"] != "k3s_native" {
				t.Fatalf("unexpected cluster list item flags: %v", item)
			}
		}
	}
	if !foundCluster {
		t.Fatal("created cluster missing from list")
	}

	status, detailOut, _ := h.send("GET", "/api/v1/clusters/"+clusterID, nil, "", nil)
	if status != 200 {
		t.Fatalf("get cluster %d %v", status, detailOut)
	}
	if data(detailOut)["has_kubeconfig"] != true || data(detailOut)["has_join_config"] != true {
		t.Fatalf("unexpected get cluster flags: %v", data(detailOut))
	}
	if data(detailOut)["cluster"].(map[string]any)["has_join_config"] != true {
		t.Fatalf("expected cluster.has_join_config=true: %v", data(detailOut)["cluster"])
	}

	// Generate worker command -> enroll worker -> fetch join config over mTLS.
	status, wOut, _ := h.send("POST", "/api/v1/clusters/"+clusterID+"/bootstrap-command", map[string]any{
		"role":   "worker",
		"mode":   "k3s_native",
		"mirror": "cn",
	}, "boot-cmd-worker-1", nil)
	if status != 201 {
		t.Fatalf("bootstrap-command worker failed: %d %v", status, wOut)
	}
	wData := data(wOut)
	if wData["has_join_config"] != true {
		t.Fatalf("expected has_join_config=true for worker command: %v", wData)
	}
	wTok := wData["bootstrap_token"].(string)
	wNodeID := wData["node"].(map[string]any)["id"].(string)

	wDir := t.TempDir()
	wCSR, _, wKeyPath, _ := agentKeypairFiles(t, wDir)
	wCertResp, err := bc.Enroll(t.Context(), agentclient.EnrollRequest{
		BootstrapToken: wTok,
		CSRPEM:         wCSR,
		ClusterID:      clusterID,
		NodeID:         wNodeID,
		Role:           "worker",
		OS:             "linux",
		Architecture:   "amd64",
	})
	if err != nil {
		t.Fatalf("worker enroll failed: %v", err)
	}
	wCertPath := filepath.Join(wDir, "agent.crt")
	if err := os.WriteFile(wCertPath, []byte(wCertResp.CertificatePEM), 0600); err != nil {
		t.Fatal(err)
	}
	wClient, err := agentclient.New(agentclient.Config{
		Origin:         srv.URL,
		ServerCAFile:   serverCAFile,
		ClientCertFile: wCertPath,
		ClientKeyFile:  wKeyPath,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer wClient.Close()

	joinResp, err := wClient.FetchJoinConfig(t.Context(), clusterID)
	if err != nil {
		t.Fatalf("worker FetchJoinConfig failed: %v", err)
	}
	if joinResp.MasterURL != "https://10.88.0.10:6443" || joinResp.JoinToken != "K10realnode::server:tok12345" || joinResp.BootstrapMethod != "k3s_native" {
		t.Fatalf("unexpected FetchJoinConfig result: %+v", joinResp)
	}

	// Update join config via HTTP POST /api/v1/clusters/:id/join-config (kubeadm join_command deriving master_url).
	kubeJoinCmd := "kubeadm join 10.99.0.5:6443 --token abcdef.0123456789abcdef --discovery-token-ca-cert-hash sha256:" + strings.Repeat("b", 64)
	status, jcOut, _ := h.send("POST", "/api/v1/clusters/"+clusterID+"/join-config", map[string]any{
		"method":       "kubeadm",
		"join_command": kubeJoinCmd,
	}, "save-join-cfg-1", nil)
	if status != 200 {
		t.Fatalf("save join-config failed: %d %v", status, jcOut)
	}
	if data(jcOut)["master_url"] != "https://10.99.0.5:6443" || data(jcOut)["has_join_config"] != true || data(jcOut)["bootstrap_method"] != "kubeadm" {
		t.Fatalf("unexpected join-config response: %v", data(jcOut))
	}

	joinResp2, err := wClient.FetchJoinConfig(t.Context(), clusterID)
	if err != nil {
		t.Fatalf("worker FetchJoinConfig after update failed: %v", err)
	}
	if joinResp2.JoinCommand != kubeJoinCmd || joinResp2.MasterURL != "https://10.99.0.5:6443" || joinResp2.BootstrapMethod != "kubeadm" {
		t.Fatalf("unexpected updated FetchJoinConfig result: %+v", joinResp2)
	}
}

func TestAgentBootstrapBodyLimitAndMissingVaultFailsClosed(t *testing.T) {
	h, authority, _ := clusterSetup(t)
	projectID := h.createProject()
	// Point to missing keyring before creating NewAgentHandler so vault is nil.
	t.Setenv("SAILLET_MASTER_KEY_FILE", filepath.Join(t.TempDir(), "nonexistent.json"))

	status, out, _ := h.send("POST", "/api/v1/clusters", map[string]any{
		"project_id":       projectID,
		"name":             "no-vault-cluster",
		"runtime_kind":     "kubernetes",
		"distribution":     "k3s",
		"bootstrap_method": "k3s_native",
	}, "no-vault-cl", nil)
	if status != 201 {
		t.Fatalf("create cluster %d %v", status, out)
	}
	clusterID := data(out)["id"].(string)

	credDir := t.TempDir()
	csrPEM, fp, keyPath, _ := agentKeypairFiles(t, credDir)
	status, enrOut, _ := h.send("POST", "/api/v1/clusters/"+clusterID+"/enrollments", map[string]any{
		"name":               "cp-novault",
		"role":               "control_plane",
		"architecture":       "amd64",
		"os":                 "linux",
		"pubkey_fingerprint": fp,
	}, "no-vault-enr", nil)
	if status != 201 {
		t.Fatalf("create enrollment %d %v", status, enrOut)
	}
	tok := data(enrOut)["bootstrap_token"].(string)
	nodeID := data(enrOut)["node"].(map[string]any)["id"].(string)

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
		t.Fatal(err)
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

	// Missing vault fails closed with SECRET_VAULT_UNAVAILABLE.
	if _, err := client.ReportBootstrap(t.Context(), clusterID, agentclient.BootstrapReportRequest{
		APIEndpoint:     "https://10.0.0.10:6443",
		BootstrapMethod: "k3s_native",
	}); err == nil {
		t.Fatal("expected error when vault is unavailable")
	} else {
		var ae *agentclient.Error
		if !errors.As(err, &ae) || ae.Code != "SECRET_VAULT_UNAVAILABLE" {
			t.Fatalf("expected SECRET_VAULT_UNAVAILABLE, got %v", err)
		}
	}

	// Oversized request (> 262144 bytes) on /agent/v1/clusters/:id/bootstrap-report is rejected.
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	rawHTTP := srv.Client()
	tr := rawHTTP.Transport.(*http.Transport).Clone()
	tr.TLSClientConfig = tr.TLSClientConfig.Clone()
	tr.TLSClientConfig.Certificates = []tls.Certificate{pair}
	rawHTTP.Transport = tr
	oversized := `{"api_endpoint":"https://10.0.0.10:6443","bootstrap_method":"k3s_native","kubeconfig":"` + strings.Repeat("a", 270000) + `"}`
	resp, err := rawHTTP.Post(srv.URL+"/agent/v1/clusters/"+clusterID+"/bootstrap-report", "application/json", strings.NewReader(oversized))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode == 200 {
		t.Fatal("expected oversized bootstrap-report payload to be rejected")
	}
}
