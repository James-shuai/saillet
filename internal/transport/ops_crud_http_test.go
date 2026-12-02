package transport

import (
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"saillet/internal/application"
	"saillet/internal/domain"
	"saillet/internal/infrastructure"
	"saillet/migrations"
)

func newMockK8sHTTPServer(t *testing.T) (*httptest.Server, string) {
	t.Helper()
	var mu sync.Mutex
	replicas := int32(1)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		p := r.URL.Path
		switch {
		case p == "/version":
			_, _ = w.Write([]byte(`{"gitVersion":"v1.30.4+k3s1"}`))
		case p == "/api/v1/nodes":
			_, _ = w.Write([]byte(`{"items":[{"metadata":{"name":"k3s-node-1","labels":{"node-role.kubernetes.io/control-plane":""}},"status":{"conditions":[{"type":"Ready","status":"True"}],"addresses":[{"type":"InternalIP","address":"10.0.1.10"}],"nodeInfo":{"kubeletVersion":"v1.30.4+k3s1","osImage":"Ubuntu 22.04","kernelVersion":"5.15.0"}}}]}`))
		case p == "/api/v1/namespaces":
			_, _ = w.Write([]byte(`{"items":[{"metadata":{"name":"default"}},{"metadata":{"name":"java-demo"}}]}`))
		case strings.HasPrefix(p, "/apis/apps/v1/namespaces/") && strings.Contains(p, "/deployments/"):
			if r.Method == http.MethodPatch {
				var body map[string]any
				_ = json.NewDecoder(r.Body).Decode(&body)
				if spec, ok := body["spec"].(map[string]any); ok {
					if rep, ok := spec["replicas"].(float64); ok {
						mu.Lock()
						replicas = int32(rep)
						mu.Unlock()
					}
				}
			}
			mu.Lock()
			curRep := replicas
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"metadata": map[string]any{"name": "demo-app", "namespace": "java-demo", "uid": "dep-1"},
				"spec": map[string]any{
					"replicas": curRep,
					"strategy": map[string]any{"type": "RollingUpdate"},
					"selector": map[string]any{"matchLabels": map[string]string{"app": "demo-app"}},
					"template": map[string]any{"spec": map[string]any{"containers": []map[string]any{{"name": "app", "image": "zot.local/demo@sha256:" + strings.Repeat("a", 64)}}}},
				},
				"status": map[string]any{"replicas": curRep, "readyReplicas": curRep, "updatedReplicas": curRep, "availableReplicas": curRep},
			})
		case strings.HasPrefix(p, "/api/v1/namespaces/") && strings.HasSuffix(p, "/pods"):
			_, _ = w.Write([]byte(`{"items":[{"metadata":{"name":"demo-app-pod-1","creationTimestamp":"2026-11-30T00:00:00Z"},"spec":{"nodeName":"k3s-node-1","containers":[{"name":"app"}]},"status":{"phase":"Running","podIP":"10.42.0.15","startTime":"2026-11-30T00:00:05Z","containerStatuses":[{"name":"app","ready":true,"restartCount":0}]}}]}`))
		case strings.HasPrefix(p, "/api/v1/namespaces/") && strings.HasSuffix(p, "/events"):
			_, _ = w.Write([]byte(`{"items":[{"type":"Normal","reason":"Started","message":"Started container app","count":1}]}`))
		case strings.HasPrefix(p, "/api/v1/namespaces/") && strings.HasSuffix(p, "/log"):
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("INFO Demo server started on :8080\nINFO Health OK\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	caB64 := base64.StdEncoding.EncodeToString(caPEM)
	kubeconfig := "apiVersion: v1\nkind: Config\nclusters:\n- name: test\n  cluster:\n    certificate-authority-data: " + caB64 + "\n    server: " + srv.URL + "\ncontexts:\n- name: test\n  context:\n    cluster: test\n    user: admin\ncurrent-context: test\nusers:\n- name: admin\n  user:\n    token: test-token\n"
	return srv, kubeconfig
}

func setupWithVault(t *testing.T) *harness {
	t.Helper()
	dir := t.TempDir()
	ringPath := filepath.Join(dir, "keys", "master-keyring.json")
	if err := os.MkdirAll(filepath.Dir(ringPath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := application.InitSecretKeyring(ringPath); err != nil {
		t.Fatal(err)
	}
	db, err := infrastructure.Open("sqlite", filepath.Join(dir, "ops-crud.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := migrations.Apply(db, "sqlite"); err != nil {
		t.Fatal(err)
	}
	conn, _ := db.DB()
	t.Cleanup(func() { _ = conn.Close() })
	u := domain.User{
		ID:           uuid.NewString(),
		Username:     "admin",
		DisplayName:  "admin",
		PasswordHash: application.PasswordHash("InitialPassword_123"),
		Role:         "system_admin",
		Status:       "active",
		CreatedAt:    time.Now().UTC(),
	}
	if err := db.Create(&u).Error; err != nil {
		t.Fatal(err)
	}
	router, err := New(db, dir, "http://localhost:8080")
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{t: t, db: db, handler: router, dir: dir, user: u}
	h.login("admin", "InitialPassword_123")
	return h
}

func TestOpsInspectLiveLogsAndCRUDLifecycle(t *testing.T) {
	h := setupWithVault(t)
	k8sSrv, kubeconfig := newMockK8sHTTPServer(t)
	projectID := h.createProject()

	// 1. Import K8s cluster with valid external endpoint, then point sealed test kubeconfig at local mock K8s server.
	extKubeconfig := strings.ReplaceAll(kubeconfig, k8sSrv.URL, "https://k3s-live.example.com:6443")
	status, impOut, _ := h.send("POST", "/api/v1/clusters/new/import", map[string]any{
		"project_id":   projectID,
		"name":         "k3s-live-test",
		"runtime_kind": "kubernetes",
		"distribution": "k3s",
		"topology":     "single",
		"api_endpoint": "https://k3s-live.example.com:6443",
		"kubeconfig":   extKubeconfig,
	}, "imp-k8s-1", nil)
	if status != 200 && status != 201 {
		t.Fatalf("import cluster: %d %v", status, impOut)
	}
	clusterObj := data(impOut)
	if inner, ok := clusterObj["cluster"].(map[string]any); ok {
		clusterObj = inner
	}
	clusterID := clusterObj["id"].(string)

	vault, err := application.LoadSecretKeyring(filepath.Join(h.dir, "keys", "master-keyring.json"))
	if err != nil {
		t.Fatal(err)
	}
	envKube, err := vault.Seal(projectID, clusterID, "cluster:kubeconfig", 1, application.SecretValue{Secret: kubeconfig})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.db.Model(&domain.Cluster{}).Where("id = ?", clusterID).Updates(map[string]any{
		"kubeconfig_ciphertext":  envKube.Ciphertext,
		"kubeconfig_nonce":       envKube.Nonce,
		"kubeconfig_key_version": envKube.KeyVersion,
	}).Error; err != nil {
		t.Fatal(err)
	}

	status, inspOut, _ := h.send("GET", "/api/v1/clusters/"+clusterID+"/inspect", nil, "", nil)
	if status != 200 || data(inspOut)["reachable"] != true || data(inspOut)["server_version"] != "v1.30.4+k3s1" {
		t.Fatalf("inspect cluster failed: %d %v", status, inspOut)
	}
	if len(data(inspOut)["nodes"].([]any)) != 1 {
		t.Fatalf("expected 1 node in inspect, got %v", data(inspOut)["nodes"])
	}

	status, nsOut, _ := h.send("GET", "/api/v1/clusters/"+clusterID+"/namespaces", nil, "", nil)
	if status != 200 || len(data(nsOut)["items"].([]any)) != 2 {
		t.Fatalf("cluster namespaces failed: %d %v", status, nsOut)
	}

	status, updClOut, _ := h.send("PATCH", "/api/v1/clusters/"+clusterID, map[string]any{"name": "k3s-live-renamed"}, "patch-cl-1", nil)
	if status != 200 || data(updClOut)["name"] != "k3s-live-renamed" {
		t.Fatalf("patch cluster failed: %d %v", status, updClOut)
	}

	// 2. Docker pool docker-resources endpoint.
	status, dckOut, _ := h.send("POST", "/api/v1/clusters", map[string]any{
		"project_id":   projectID,
		"name":         "docker-pool-1",
		"runtime_kind": "docker",
		"distribution": "other",
		"topology":     "single",
	}, "create-dck-1", nil)
	if status != 201 {
		t.Fatalf("create docker pool: %d %v", status, dckOut)
	}
	dockerClusterID := data(dckOut)["id"].(string)
	status, resOut, _ := h.send("GET", "/api/v1/clusters/"+dockerClusterID+"/docker-resources", nil, "", nil)
	if status != 200 || data(resOut)["resources"] == nil || data(resOut)["ports"] == nil {
		t.Fatalf("docker-resources failed: %d %v", status, resOut)
	}

	// 3. Application + Environment -> runtime workloads, logs, scale, restart, patch, cluster delete guard.
	status, appOut, _ := h.send("POST", "/api/v1/projects/"+projectID+"/applications", map[string]any{
		"name": "Demo App",
		"slug": "demo-app",
	}, "test-app-key-1", nil)
	if status != 201 {
		t.Fatalf("create app: %d %v", status, appOut)
	}
	appID := data(appOut)["id"].(string)

	status, envOut, _ := h.send("POST", "/api/v1/applications/"+appID+"/environments", map[string]any{
		"name":            "prod",
		"target_kind":     "kubernetes",
		"cluster_id":      clusterID,
		"namespace":       "java-demo",
		"deploy_strategy": "rolling",
	}, "test-env-key-1", nil)
	if status != 201 {
		t.Fatalf("create env: %d %v", status, envOut)
	}
	envID := data(envOut)["id"].(string)

	// Cluster delete must be blocked while referenced by env.
	status, delClErr, _ := h.send("DELETE", "/api/v1/clusters/"+clusterID, nil, "del-cl-inuse", nil)
	if status != 409 {
		t.Fatalf("expected 409 CLUSTER_IN_USE, got %d %v", status, delClErr)
	}

	status, wlOut, _ := h.send("GET", "/api/v1/environments/"+envID+"/workloads", nil, "", nil)
	if status != 200 || data(wlOut)["reachable"] != true || len(data(wlOut)["pods"].([]any)) != 1 {
		t.Fatalf("env workloads failed: %d %v", status, wlOut)
	}

	status, logOut, _ := h.send("GET", "/api/v1/environments/"+envID+"/logs?pod=demo-app-pod-1&tail=50", nil, "", nil)
	if status != 200 || !strings.Contains(data(logOut)["logs"].(string), "Health OK") {
		t.Fatalf("env logs failed: %d %v", status, logOut)
	}

	sseReq := httptest.NewRequest("GET", "/api/v1/environments/"+envID+"/logs/stream?pod=demo-app-pod-1&tail=50", nil)
	for _, c := range h.cookies {
		sseReq.AddCookie(c)
	}
	sseReq.Header.Set("Accept", "text/event-stream")
	sseReq.Header.Set("Origin", "http://localhost:8080")
	sseReq.Header.Set("X-CSRF-Token", h.csrf)
	sseW := httptest.NewRecorder()
	h.handler.ServeHTTP(sseW, sseReq)
	sseBody := sseW.Body.String()
	if sseW.Code != 200 ||
		!strings.Contains(sseW.Header().Get("Content-Type"), "text/event-stream") ||
		sseW.Header().Get("X-Accel-Buffering") != "no" ||
		!strings.Contains(sseBody, "event: meta") ||
		!strings.Contains(sseBody, "demo-app-pod-1") ||
		!strings.Contains(sseBody, "event: log") ||
		!strings.Contains(sseBody, "Health OK") ||
		!strings.Contains(sseBody, "event: end") {
		t.Fatalf("env logs stream failed: code=%d headers=%v body=%q", sseW.Code, sseW.Header(), sseBody)
	}

	status, scaleOut, _ := h.send("POST", "/api/v1/environments/"+envID+"/scale", map[string]any{"replicas": 2}, "test-scale-ok-1", nil)
	if status != 200 {
		t.Fatalf("env scale failed: %d %v", status, scaleOut)
	}
	status, _, _ = h.send("POST", "/api/v1/environments/"+envID+"/scale", map[string]any{"replicas": 25}, "test-scale-bad-1", nil)
	if status != 422 {
		t.Fatalf("expected 422 for replicas=25, got %d", status)
	}

	status, rstOut, _ := h.send("POST", "/api/v1/environments/"+envID+"/restart", map[string]any{}, "test-restart-ok-1", nil)
	if status != 200 {
		t.Fatalf("env restart failed: %d %v", status, rstOut)
	}

	status, patchEnvOut, _ := h.send("PATCH", "/api/v1/environments/"+envID, map[string]any{"name": "prod-v2", "deploy_strategy": "recreate"}, "patch-env-1", nil)
	if status != 200 || data(patchEnvOut)["name"] != "prod-v2" || data(patchEnvOut)["deploy_strategy"] != "recreate" {
		t.Fatalf("patch env failed: %d %v", status, patchEnvOut)
	}

	// Config & Secret create + delete.
	status, cfgOut, _ := h.send("POST", "/api/v1/projects/"+projectID+"/configs", map[string]any{"name": "app-cfg", "data": map[string]any{"PORT": "8080"}}, "test-cfg-key-1", nil)
	if status != 201 {
		t.Fatalf("create config: %d %v", status, cfgOut)
	}
	cfgID := data(cfgOut)["id"].(string)
	status, _, _ = h.send("DELETE", "/api/v1/configs/"+cfgID, nil, "del-cfg-key-1", nil)
	if status != 200 {
		t.Fatalf("delete config failed: %d", status)
	}

	status, secOut, _ := h.send("POST", "/api/v1/projects/"+projectID+"/secrets", map[string]any{"name": "app-sec", "data": map[string]any{"TOKEN": "xyz"}}, "test-sec-key-1", nil)
	if status != 201 {
		t.Fatalf("create secret: %d %v", status, secOut)
	}
	secID := data(secOut)["id"].(string)
	status, _, _ = h.send("DELETE", "/api/v1/secrets/"+secID, nil, "del-sec-key-1", nil)
	if status != 200 {
		t.Fatalf("delete secret failed: %d", status)
	}

	// 4. Alerts Rule create + patch + delete.
	status, ruleOut, _ := h.send("POST", "/api/v1/alerts/rules", map[string]any{
		"project_id":       projectID,
		"name":             "High CPU",
		"metric":           "cpu_percent",
		"threshold":        80,
		"duration_seconds": 60,
		"severity":         "warning",
		"enabled":          true,
	}, "test-rule-key-1", nil)
	if status != 201 {
		t.Fatalf("create alert rule: %d %v", status, ruleOut)
	}
	ruleID := data(ruleOut)["id"].(string)
	status, patchRuleOut, _ := h.send("PATCH", "/api/v1/alerts/rules/"+ruleID, map[string]any{"threshold": 90, "enabled": false}, "rule-patch-1", nil)
	if status != 200 || data(patchRuleOut)["enabled"] != false {
		t.Fatalf("patch alert rule failed: %d %v", status, patchRuleOut)
	}
	status, _, _ = h.send("DELETE", "/api/v1/alerts/rules/"+ruleID, nil, "rule-del-1", nil)
	if status != 200 {
		t.Fatalf("delete alert rule failed: %d", status)
	}

	// 5. Repository create + Project non-empty delete guard + Repo delete + Env/App/Cluster/Project delete.
	status, repoOut, _ := h.send("POST", "/api/v1/projects/"+projectID+"/repositories", map[string]any{"name": "temp-repo"}, "repo-create-1", nil)
	if status != 202 {
		t.Fatalf("create repo: %d %v", status, repoOut)
	}
	repoID := data(repoOut)["repository"].(map[string]any)["id"].(string)
	bareGitDir, err := application.RepositoryPath(h.dir, repoID)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(bareGitDir, 0755); err != nil {
		t.Fatal(err)
	}

	status, _, _ = h.send("DELETE", "/api/v1/projects/"+projectID, nil, "del-proj-busy", nil)
	if status != 409 {
		t.Fatalf("expected 409 PROJECT_NOT_EMPTY, got %d", status)
	}

	// Pipeline referencing repo must block DELETE /repositories/:id with 409 REPOSITORY_IN_USE.
	plID := uuid.NewString()
	if err := h.db.Create(&domain.PipelineDefinition{
		ID:            plID,
		ProjectID:     projectID,
		Name:          "ref-pl",
		RepositoryID:  repoID,
		Revision:      1,
		LatestVersion: 1,
		CreatedAt:     time.Now().UTC(),
		UpdatedAt:     time.Now().UTC(),
	}).Error; err != nil {
		t.Fatal(err)
	}
	status, _, _ = h.send("DELETE", "/api/v1/repositories/"+repoID, nil, "del-repo-busy", nil)
	if status != 409 {
		t.Fatalf("expected 409 REPOSITORY_IN_USE, got %d", status)
	}
	_ = h.db.Delete(&domain.PipelineDefinition{}, "id = ?", plID).Error

	status, _, _ = h.send("DELETE", "/api/v1/repositories/"+repoID, nil, "del-repo-1", nil)
	if status != 200 {
		t.Fatalf("delete repo failed: %d", status)
	}
	if _, err := os.Stat(bareGitDir); !os.IsNotExist(err) {
		t.Fatalf("expected bare git dir removed after delete, err=%v", err)
	}

	if status, out, _ := h.send("DELETE", "/api/v1/environments/"+envID, nil, "del-env-1", nil); status != 200 {
		t.Fatalf("delete env failed: %d %v", status, out)
	}
	if status, out, _ := h.send("DELETE", "/api/v1/applications/"+appID, nil, "del-app-1", nil); status != 200 {
		t.Fatalf("delete app failed: %d %v", status, out)
	}
	if status, out, _ := h.send("DELETE", "/api/v1/clusters/"+clusterID, nil, "del-cl-1", nil); status != 200 {
		t.Fatalf("delete k8s cluster failed: %d %v", status, out)
	}
	if status, out, _ := h.send("DELETE", "/api/v1/clusters/"+dockerClusterID, nil, "del-dck-1", nil); status != 200 {
		t.Fatalf("delete docker cluster failed: %d %v", status, out)
	}
	if status, delProjOut, _ := h.send("DELETE", "/api/v1/projects/"+projectID, nil, "del-proj-clean", nil); status != 200 {
		t.Fatalf("delete empty project failed: %d %v", status, delProjOut)
	}

	// 6. Agent binary download endpoint (404 when missing, 200 when configured).
	r404 := httptest.NewRequest(http.MethodGet, "/downloads/saillet-agent", nil)
	w404 := httptest.NewRecorder()
	h.handler.ServeHTTP(w404, r404)
	if w404.Code != 404 {
		t.Fatalf("expected 404 when agent binary absent, got %d", w404.Code)
	}
	binPath := filepath.Join(t.TempDir(), "saillet-agent")
	if err := os.WriteFile(binPath, []byte("ELF-MOCK-AGENT"), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SAILLET_AGENT_BIN_PATH", binPath)
	r200 := httptest.NewRequest(http.MethodGet, "/downloads/saillet-agent", nil)
	w200 := httptest.NewRecorder()
	h.handler.ServeHTTP(w200, r200)
	if w200.Code != 200 || w200.Body.String() != "ELF-MOCK-AGENT" {
		t.Fatalf("expected 200 ELF-MOCK-AGENT, got %d %q", w200.Code, w200.Body.String())
	}
}
