package publisher

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func generateTestClientCertPair(t *testing.T) (caPEM, certPEM, keyPEM []byte, caPool *x509.CertPool) {
	t.Helper()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "saillet-test-client-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	caPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	caPool = x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(caPEM) {
		t.Fatalf("append test CA to pool")
	}

	clientKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate client key: %v", err)
	}
	clientTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "saillet-deployer"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	clientDER, err := x509.CreateCertificate(rand.Reader, clientTmpl, caTmpl, &clientKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create client cert: %v", err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: clientDER})
	keyDER, err := x509.MarshalECPrivateKey(clientKey)
	if err != nil {
		t.Fatalf("marshal client key: %v", err)
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return caPEM, certPEM, keyPEM, caPool
}

func serverCAPEM(t *testing.T, srv *httptest.Server) []byte {
	t.Helper()
	cert := srv.Certificate()
	if cert == nil {
		t.Fatalf("test server has no TLS certificate")
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
}

func TestParseKubeconfig_ClientCertAndBearerToken(t *testing.T) {
	_, certPEM, keyPEM, _ := generateTestClientCertPair(t)
	caB64 := base64.StdEncoding.EncodeToString(certPEM)
	certB64 := base64.StdEncoding.EncodeToString(certPEM)
	keyB64 := base64.StdEncoding.EncodeToString(keyPEM)

	yamlCert := fmt.Sprintf(`apiVersion: v1
kind: Config
current-context: prod-ctx
clusters:
- name: ignored-cluster
  cluster:
    server: https://ignored.example.com:6443
- name: prod-cluster
  cluster:
    server: https://10.0.0.10:6443/
    certificate-authority-data: %s
contexts:
- name: prod-ctx
  context:
    cluster: prod-cluster
    user: prod-user
users:
- name: prod-user
  user:
    client-certificate-data: %s
    client-key-data: %s
`, caB64, certB64, keyB64)

	cfg, err := ParseKubeconfig(yamlCert)
	if err != nil {
		t.Fatalf("ParseKubeconfig client-cert YAML failed: %v", err)
	}
	if cfg.Server != "https://10.0.0.10:6443" {
		t.Fatalf("unexpected server: %q", cfg.Server)
	}
	if string(cfg.CAData) != string(certPEM) {
		t.Fatalf("CA data mismatch")
	}
	if string(cfg.ClientCertData) != string(certPEM) || string(cfg.ClientKeyData) != string(keyPEM) {
		t.Fatalf("client cert/key mismatch")
	}

	jsonToken := fmt.Sprintf(`{
		"apiVersion": "v1",
		"kind": "Config",
		"current-context": "tok-ctx",
		"clusters": [{"name": "tok-c", "cluster": {"server": "https://10.0.0.20:6443", "certificate-authority-data": %q}}],
		"contexts": [{"name": "tok-ctx", "context": {"cluster": "tok-c", "user": "tok-u"}}],
		"users": [{"name": "tok-u", "user": {"token": "my-k8s-bearer-token"}}]
	}`, caB64)

	tokCfg, err := ParseKubeconfig(jsonToken)
	if err != nil {
		t.Fatalf("ParseKubeconfig bearer token JSON failed: %v", err)
	}
	if tokCfg.BearerToken != "my-k8s-bearer-token" {
		t.Fatalf("unexpected bearer token: %q", tokCfg.BearerToken)
	}
	if tokCfg.Server != "https://10.0.0.20:6443" {
		t.Fatalf("unexpected server: %q", tokCfg.Server)
	}
}

func TestParseKubeconfig_RejectsForbiddenFields(t *testing.T) {
	forbiddenCases := []struct {
		name string
		raw  string
	}{
		{
			name: "exec plugin",
			raw: `apiVersion: v1
kind: Config
clusters:
- name: c
  cluster:
    server: https://10.0.0.1:6443
users:
- name: u
  user:
    exec:
      command: /bin/sh
`,
		},
		{
			name: "host file client-certificate",
			raw: `apiVersion: v1
kind: Config
clusters:
- name: c
  cluster:
    server: https://10.0.0.1:6443
users:
- name: u
  user:
    client-certificate: /etc/kubernetes/admin.crt
`,
		},
		{
			name: "host file certificate-authority",
			raw: `apiVersion: v1
kind: Config
clusters:
- name: c
  cluster:
    server: https://10.0.0.1:6443
    certificate-authority: /etc/kubernetes/ca.crt
`,
		},
		{
			name: "tokenFile",
			raw: `apiVersion: v1
kind: Config
clusters:
- name: c
  cluster:
    server: https://10.0.0.1:6443
users:
- name: u
  user:
    tokenFile: /var/run/secrets/token
`,
		},
		{
			name: "non-https server",
			raw: `apiVersion: v1
kind: Config
clusters:
- name: c
  cluster:
    server: http://10.0.0.1:8080
`,
		},
	}

	for _, tc := range forbiddenCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseKubeconfig(tc.raw); err == nil {
				t.Fatalf("expected ParseKubeconfig to reject %s", tc.name)
			}
		})
	}
}

type mockK8sState struct {
	mu            sync.Mutex
	namespaces    map[string]k8sNamespace
	deployments   map[string]k8sDeployment
	services      map[string]k8sService
	pollCount     map[string]int
	readyAtPoll   int
	expectedAuth  string
	requireMTLS   bool
	writeCalls    int
	svcWriteCalls int
}

func newMockK8sServer(t *testing.T, st *mockK8sState, clientCAs *x509.CertPool) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()

	mux.HandleFunc("/api/v1/namespaces/", func(w http.ResponseWriter, r *http.Request) {
		if !st.checkAuth(w, r) {
			return
		}
		rest := strings.TrimPrefix(r.URL.Path, "/api/v1/namespaces/")
		parts := strings.Split(rest, "/")
		st.mu.Lock()
		defer st.mu.Unlock()
		if len(parts) == 1 {
			nsName := parts[0]
			if r.Method == http.MethodGet {
				ns, ok := st.namespaces[nsName]
				if !ok {
					w.WriteHeader(http.StatusNotFound)
					_ = json.NewEncoder(w).Encode(map[string]any{"message": "namespace not found"})
					return
				}
				_ = json.NewEncoder(w).Encode(ns)
				return
			}
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if len(parts) >= 2 && parts[1] == "services" {
			if st.services == nil {
				st.services = map[string]k8sService{}
			}
			ns := parts[0]
			if len(parts) == 2 && r.Method == http.MethodPost {
				var svc k8sService
				if err := json.NewDecoder(r.Body).Decode(&svc); err != nil {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				st.svcWriteCalls++
				key := ns + "/" + svc.Metadata.Name
				svc.Metadata.Namespace = ns
				svc.Metadata.ResourceVersion = "100"
				if svc.Spec.ClusterIP == "" {
					svc.Spec.ClusterIP = "10.43.0.88"
				}
				st.services[key] = svc
				w.WriteHeader(http.StatusCreated)
				_ = json.NewEncoder(w).Encode(svc)
				return
			}
			if len(parts) == 3 {
				key := ns + "/" + parts[2]
				switch r.Method {
				case http.MethodGet:
					svc, ok := st.services[key]
					if !ok {
						w.WriteHeader(http.StatusNotFound)
						_ = json.NewEncoder(w).Encode(map[string]any{"message": "service not found"})
						return
					}
					_ = json.NewEncoder(w).Encode(svc)
					return
				case http.MethodPut:
					var svc k8sService
					if err := json.NewDecoder(r.Body).Decode(&svc); err != nil {
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					st.svcWriteCalls++
					prev, ok := st.services[key]
					if !ok {
						w.WriteHeader(http.StatusNotFound)
						return
					}
					if svc.Metadata.ResourceVersion != prev.Metadata.ResourceVersion {
						w.WriteHeader(http.StatusConflict)
						_ = json.NewEncoder(w).Encode(map[string]any{"message": "resourceVersion conflict"})
						return
					}
					svc.Metadata.Namespace = ns
					svc.Metadata.ResourceVersion = prev.Metadata.ResourceVersion + "1"
					if svc.Spec.ClusterIP == "" {
						svc.Spec.ClusterIP = prev.Spec.ClusterIP
					}
					st.services[key] = svc
					_ = json.NewEncoder(w).Encode(svc)
					return
				}
			}
		}
		w.WriteHeader(http.StatusMethodNotAllowed)
	})

	mux.HandleFunc("/api/v1/namespaces", func(w http.ResponseWriter, r *http.Request) {
		if !st.checkAuth(w, r) {
			return
		}
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		var ns k8sNamespace
		if err := json.NewDecoder(r.Body).Decode(&ns); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		st.mu.Lock()
		defer st.mu.Unlock()
		st.namespaces[ns.Metadata.Name] = ns
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(ns)
	})

	mux.HandleFunc("/apis/apps/v1/namespaces/", func(w http.ResponseWriter, r *http.Request) {
		if !st.checkAuth(w, r) {
			return
		}
		rest := strings.TrimPrefix(r.URL.Path, "/apis/apps/v1/namespaces/")
		parts := strings.Split(rest, "/")
		if len(parts) < 2 || parts[1] != "deployments" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		ns := parts[0]

		st.mu.Lock()
		defer st.mu.Unlock()

		if len(parts) == 2 && r.Method == http.MethodPost {
			var dep k8sDeployment
			if err := json.NewDecoder(r.Body).Decode(&dep); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			st.writeCalls++
			key := ns + "/" + dep.Metadata.Name
			dep.Metadata.Namespace = ns
			dep.Metadata.UID = "uid-" + dep.Metadata.Name
			dep.Metadata.Generation = 1
			dep.Metadata.ResourceVersion = "100"
			dep.Status = k8sDeploymentStatus{
				ObservedGeneration: 0,
				Replicas:           dep.Spec.Replicas,
				AvailableReplicas:  0,
			}
			st.deployments[key] = dep
			st.pollCount[key] = 0
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(dep)
			return
		}

		if len(parts) == 3 {
			name := parts[2]
			key := ns + "/" + name
			switch r.Method {
			case http.MethodGet:
				dep, ok := st.deployments[key]
				if !ok {
					w.WriteHeader(http.StatusNotFound)
					_ = json.NewEncoder(w).Encode(map[string]any{"message": "deployment not found"})
					return
				}
				if dep.Metadata.Generation > 0 {
					st.pollCount[key]++
					if st.readyAtPoll > 0 && st.pollCount[key] >= st.readyAtPoll {
						dep.Status.ObservedGeneration = dep.Metadata.Generation
						dep.Status.AvailableReplicas = dep.Spec.Replicas
						dep.Status.ReadyReplicas = dep.Spec.Replicas
						st.deployments[key] = dep
					}
				}
				_ = json.NewEncoder(w).Encode(dep)
				return
			case http.MethodPut:
				var dep k8sDeployment
				if err := json.NewDecoder(r.Body).Decode(&dep); err != nil {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				st.writeCalls++
				prev, ok := st.deployments[key]
				if !ok {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				if dep.Metadata.ResourceVersion != prev.Metadata.ResourceVersion {
					w.WriteHeader(http.StatusConflict)
					_ = json.NewEncoder(w).Encode(map[string]any{"message": "resourceVersion conflict"})
					return
				}
				dep.Metadata.Namespace = ns
				dep.Metadata.UID = prev.Metadata.UID
				dep.Metadata.Generation = prev.Metadata.Generation + 1
				dep.Metadata.ResourceVersion = fmt.Sprintf("%d", 100+dep.Metadata.Generation)
				dep.Status = k8sDeploymentStatus{
					ObservedGeneration: prev.Metadata.Generation,
					Replicas:           dep.Spec.Replicas,
					AvailableReplicas:  0,
				}
				st.deployments[key] = dep
				st.pollCount[key] = 0
				_ = json.NewEncoder(w).Encode(dep)
				return
			}
		}

		w.WriteHeader(http.StatusMethodNotAllowed)
	})

	srv := httptest.NewUnstartedServer(mux)
	if clientCAs != nil {
		srv.TLS = &tls.Config{
			ClientAuth: tls.RequireAndVerifyClientCert,
			ClientCAs:  clientCAs,
		}
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func (s *mockK8sState) checkAuth(w http.ResponseWriter, r *http.Request) bool {
	if s.expectedAuth != "" && r.Header.Get("Authorization") != s.expectedAuth {
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]any{"message": "unauthorized"})
		return false
	}
	if s.requireMTLS && (r.TLS == nil || len(r.TLS.PeerCertificates) == 0) {
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]any{"message": "client cert required"})
		return false
	}
	return true
}

func TestApplyKubernetesRelease_NamespaceCreateDeployUpdateAndWait(t *testing.T) {
	_, clientCertPEM, clientKeyPEM, clientCAPool := generateTestClientCertPair(t)
	state := &mockK8sState{
		namespaces:  map[string]k8sNamespace{},
		deployments: map[string]k8sDeployment{},
		pollCount:   map[string]int{},
		readyAtPoll: 2,
		requireMTLS: true,
	}
	srv := newMockK8sServer(t, state, clientCAPool)
	caPEM := serverCAPEM(t, srv)

	kubeconfig := fmt.Sprintf(`apiVersion: v1
kind: Config
current-context: test
clusters:
- name: test-cluster
  cluster:
    server: %s
    certificate-authority-data: %s
contexts:
- name: test
  context:
    cluster: test-cluster
    user: test-user
users:
- name: test-user
  user:
    client-certificate-data: %s
    client-key-data: %s
`, srv.URL,
		base64.StdEncoding.EncodeToString(caPEM),
		base64.StdEncoding.EncodeToString(clientCertPEM),
		base64.StdEncoding.EncodeToString(clientKeyPEM),
	)

	// First apply: creates namespace and Deployment, polls until ready.
	res1, err := ApplyKubernetesRelease(context.Background(), kubeconfig, K8sReleaseSpec{
		Namespace:      "Saillet_Demo",
		DeploymentName: "Web_App_Staging",
		EnvironmentID:  "env-1111",
		ReleaseID:      "rel-0001",
		Generation:     1,
		ImageRef:       "registry.local/demo/web@sha256:" + strings.Repeat("a", 64),
		Replicas:       2,
		ConfigData:     map[string]string{"APP_ENV": "staging", "LOG_LEVEL": "info"},
		SecretData:     map[string]string{"API_KEY": "secret-val"},
		PollInterval:   10 * time.Millisecond,
		WaitTimeout:    2 * time.Second,
	})
	if err != nil {
		t.Fatalf("first ApplyKubernetesRelease failed: %v", err)
	}
	if !res1.Healthy || res1.ReadyReplicas != 2 {
		t.Fatalf("expected healthy with 2 ready replicas, got %+v", res1)
	}
	if res1.Namespace != "saillet-demo" || res1.DeploymentName != "web-app-staging" {
		t.Fatalf("expected sanitized RFC1123 names, got ns=%q dep=%q", res1.Namespace, res1.DeploymentName)
	}

	state.mu.Lock()
	ns, nsOK := state.namespaces["saillet-demo"]
	dep1 := state.deployments["saillet-demo/web-app-staging"]
	state.mu.Unlock()
	if !nsOK {
		t.Fatalf("expected namespace saillet-demo to be created")
	}
	if ns.Metadata.Labels["managed-by"] != "saillet-test" || ns.Metadata.Labels["saillet.managed"] != "true" {
		t.Fatalf("unexpected namespace labels: %+v", ns.Metadata.Labels)
	}
	if dep1.Metadata.Labels["saillet.managed"] != "true" || dep1.Metadata.Labels["saillet.generation"] != "1" {
		t.Fatalf("unexpected deployment labels: %+v", dep1.Metadata.Labels)
	}
	if len(dep1.Spec.Template.Spec.Containers) != 1 {
		t.Fatalf("expected 1 container")
	}
	c := dep1.Spec.Template.Spec.Containers[0]
	if c.Resources.Limits["memory"] != "128Mi" {
		t.Fatalf("expected 128Mi memory limit, got %+v", c.Resources.Limits)
	}
	if len(c.Env) != 3 {
		t.Fatalf("expected 3 env vars, got %+v", c.Env)
	}

	// Second apply: updates existing Deployment via PUT and waits for generation 2.
	res2, err := ApplyKubernetesRelease(context.Background(), kubeconfig, K8sReleaseSpec{
		Namespace:      "saillet-demo",
		DeploymentName: "web-app-staging",
		EnvironmentID:  "env-1111",
		ReleaseID:      "rel-0002",
		Generation:     2,
		ImageRef:       "registry.local/demo/web@sha256:" + strings.Repeat("b", 64),
		Replicas:       99, // capped to 5
		PollInterval:   10 * time.Millisecond,
		WaitTimeout:    2 * time.Second,
	})
	if err != nil {
		t.Fatalf("second ApplyKubernetesRelease failed: %v", err)
	}
	if !res2.Healthy || res2.ReadyReplicas != 5 {
		t.Fatalf("expected healthy with capped 5 ready replicas, got %+v", res2)
	}

	state.mu.Lock()
	dep2 := state.deployments["saillet-demo/web-app-staging"]
	state.mu.Unlock()
	if dep2.Metadata.Generation != 2 || dep2.Metadata.Labels["saillet.release_id"] != "rel-0002" {
		t.Fatalf("expected updated deployment generation 2, got %+v", dep2.Metadata)
	}
	if dep2.Spec.Template.Spec.Containers[0].Image != "registry.local/demo/web@sha256:"+strings.Repeat("b", 64) {
		t.Fatalf("unexpected updated container image: %q", dep2.Spec.Template.Spec.Containers[0].Image)
	}
}

func TestApplyKubernetesRelease_OwnershipProtectionRefusesUnmanagedDeployment(t *testing.T) {
	state := &mockK8sState{
		namespaces: map[string]k8sNamespace{
			"prod": {APIVersion: "v1", Kind: "Namespace", Metadata: k8sObjectMeta{Name: "prod"}},
		},
		deployments: map[string]k8sDeployment{
			"prod/legacy-api": {
				APIVersion: "apps/v1",
				Kind:       "Deployment",
				Metadata: k8sObjectMeta{
					Name:            "legacy-api",
					Namespace:       "prod",
					ResourceVersion: "55",
					Labels:          map[string]string{"app": "legacy-api"},
				},
			},
			"prod/other-env-api": {
				APIVersion: "apps/v1",
				Kind:       "Deployment",
				Metadata: k8sObjectMeta{
					Name:            "other-env-api",
					Namespace:       "prod",
					ResourceVersion: "56",
					Labels: map[string]string{
						"app":                    "other-env-api",
						"saillet.managed":        "true",
						"saillet.environment_id": "env-other",
					},
				},
			},
		},
		pollCount:    map[string]int{},
		expectedAuth: "Bearer secret-token",
	}
	srv := newMockK8sServer(t, state, nil)
	caPEM := serverCAPEM(t, srv)

	kubeconfig := fmt.Sprintf(`apiVersion: v1
kind: Config
current-context: tok
clusters:
- name: c
  cluster:
    server: %s
    certificate-authority-data: %s
contexts:
- name: tok
  context:
    cluster: c
    user: u
users:
- name: u
  user:
    token: secret-token
`, srv.URL, base64.StdEncoding.EncodeToString(caPEM))

	// Case 1: Deployment lacks saillet.managed=true
	_, err := ApplyKubernetesRelease(context.Background(), kubeconfig, K8sReleaseSpec{
		Namespace:      "prod",
		DeploymentName: "legacy-api",
		EnvironmentID:  "env-mine",
		ReleaseID:      "rel-1",
		Generation:     1,
		ImageRef:       "nginx@sha256:" + strings.Repeat("c", 64),
		PollInterval:   10 * time.Millisecond,
		WaitTimeout:    500 * time.Millisecond,
	})
	if !errors.Is(err, ErrOwnershipConflict) {
		t.Fatalf("expected ErrOwnershipConflict for unmanaged deployment, got %v", err)
	}

	// Case 2: Deployment managed by Saillet but owned by a different environment
	_, err = ApplyKubernetesRelease(context.Background(), kubeconfig, K8sReleaseSpec{
		Namespace:      "prod",
		DeploymentName: "other-env-api",
		EnvironmentID:  "env-mine",
		ReleaseID:      "rel-2",
		Generation:     1,
		ImageRef:       "nginx@sha256:" + strings.Repeat("c", 64),
		PollInterval:   10 * time.Millisecond,
		WaitTimeout:    500 * time.Millisecond,
	})
	if !errors.Is(err, ErrOwnershipConflict) {
		t.Fatalf("expected ErrOwnershipConflict for foreign environment deployment, got %v", err)
	}

	state.mu.Lock()
	writes := state.writeCalls
	state.mu.Unlock()
	if writes != 0 {
		t.Fatalf("expected zero Deployment write calls when ownership check fails, got %d", writes)
	}
}

func TestApplyKubernetesRelease_ReadinessTimeoutReturnsUncertain(t *testing.T) {
	state := &mockK8sState{
		namespaces:  map[string]k8sNamespace{},
		deployments: map[string]k8sDeployment{},
		pollCount:   map[string]int{},
		readyAtPoll: 0, // never becomes ready
	}
	srv := newMockK8sServer(t, state, nil)
	caPEM := serverCAPEM(t, srv)

	kubeconfig := fmt.Sprintf(`apiVersion: v1
kind: Config
clusters:
- name: c
  cluster:
    server: %s
    certificate-authority-data: %s
users:
- name: u
  user:
    token: t
`, srv.URL, base64.StdEncoding.EncodeToString(caPEM))

	res, err := ApplyKubernetesRelease(context.Background(), kubeconfig, K8sReleaseSpec{
		Namespace:      "timeout-ns",
		DeploymentName: "slow-app",
		EnvironmentID:  "env-slow",
		ReleaseID:      "rel-slow",
		Generation:     1,
		ImageRef:       "nginx@sha256:" + strings.Repeat("d", 64),
		PollInterval:   10 * time.Millisecond,
		WaitTimeout:    60 * time.Millisecond,
	})
	if !errors.Is(err, ErrOutcomeUncertain) {
		t.Fatalf("expected ErrOutcomeUncertain on readiness timeout, got %v", err)
	}
	if res == nil || res.Healthy {
		t.Fatalf("expected Healthy=false result on timeout, got %+v", res)
	}
}

func TestApplyKubernetesRelease_NodePortServiceAndMemoryLimit(t *testing.T) {
	state := &mockK8sState{
		namespaces:  map[string]k8sNamespace{},
		deployments: map[string]k8sDeployment{},
		services:    map[string]k8sService{},
		pollCount:   map[string]int{},
		readyAtPoll: 1,
	}
	srv := newMockK8sServer(t, state, nil)
	caPEM := serverCAPEM(t, srv)
	kubeconfig := fmt.Sprintf(`apiVersion: v1
kind: Config
clusters:
- name: c
  cluster:
    server: %s
    certificate-authority-data: %s
users:
- name: u
  user:
    token: tok-nodeport
`, srv.URL, base64.StdEncoding.EncodeToString(caPEM))

	res1, err := ApplyKubernetesRelease(context.Background(), kubeconfig, K8sReleaseSpec{
		Namespace:      "java-demo",
		DeploymentName: "java-web",
		EnvironmentID:  "env-java",
		ReleaseID:      "rel-java-1",
		Generation:     1,
		ImageRef:       "registry.example.com/java-demo/java-web@sha256:" + strings.Repeat("e", 64),
		ContainerPort:  8080,
		NodePort:       30088,
		MemoryLimit:    "256Mi",
		Replicas:       1,
		PollInterval:   10 * time.Millisecond,
		WaitTimeout:    2 * time.Second,
	})
	if err != nil {
		t.Fatalf("first NodePort apply failed: %v", err)
	}
	if !res1.Healthy {
		t.Fatalf("expected healthy first release, got %+v", res1)
	}

	state.mu.Lock()
	dep1 := state.deployments["java-demo/java-web"]
	svc1, svcOK := state.services["java-demo/java-web"]
	svcWrites1 := state.svcWriteCalls
	state.mu.Unlock()
	if dep1.Spec.Template.Spec.Containers[0].Resources.Limits["memory"] != "256Mi" {
		t.Fatalf("expected custom 256Mi memory limit, got %+v", dep1.Spec.Template.Spec.Containers[0].Resources.Limits)
	}
	if !svcOK || svc1.Spec.Type != "NodePort" || len(svc1.Spec.Ports) != 1 ||
		svc1.Spec.Ports[0].Port != 8080 || svc1.Spec.Ports[0].TargetPort != 8080 || svc1.Spec.Ports[0].NodePort != 30088 ||
		svc1.Metadata.Labels["saillet.managed"] != "true" || svcWrites1 != 1 {
		t.Fatalf("unexpected created NodePort service (writes=%d): %+v", svcWrites1, svc1)
	}

	// Second apply: change NodePort to 30089 and omit MemoryLimit (should default to 128Mi and preserve ClusterIP).
	res2, err := ApplyKubernetesRelease(context.Background(), kubeconfig, K8sReleaseSpec{
		Namespace:      "java-demo",
		DeploymentName: "java-web",
		EnvironmentID:  "env-java",
		ReleaseID:      "rel-java-2",
		Generation:     2,
		ImageRef:       "registry.example.com/java-demo/java-web@sha256:" + strings.Repeat("f", 64),
		ContainerPort:  8080,
		NodePort:       30089,
		Replicas:       1,
		PollInterval:   10 * time.Millisecond,
		WaitTimeout:    2 * time.Second,
	})
	if err != nil {
		t.Fatalf("second NodePort apply failed: %v", err)
	}
	if !res2.Healthy {
		t.Fatalf("expected healthy updated release, got %+v", res2)
	}

	state.mu.Lock()
	dep2 := state.deployments["java-demo/java-web"]
	svc2 := state.services["java-demo/java-web"]
	svcWrites2 := state.svcWriteCalls
	state.mu.Unlock()
	if dep2.Spec.Template.Spec.Containers[0].Resources.Limits["memory"] != "128Mi" {
		t.Fatalf("expected default 128Mi memory limit, got %+v", dep2.Spec.Template.Spec.Containers[0].Resources.Limits)
	}
	if svc2.Spec.ClusterIP != "10.43.0.88" || svc2.Spec.Ports[0].NodePort != 30089 || svcWrites2 != 2 {
		t.Fatalf("expected PUT update preserving ClusterIP and nodePort 30089 (writes=%d): %+v", svcWrites2, svc2)
	}
}

func TestApplyKubernetesRelease_ServiceOwnershipConflict(t *testing.T) {
	state := &mockK8sState{
		namespaces: map[string]k8sNamespace{
			"prod": {APIVersion: "v1", Kind: "Namespace", Metadata: k8sObjectMeta{Name: "prod"}},
		},
		deployments: map[string]k8sDeployment{
			"prod/java-app": {
				APIVersion: "apps/v1",
				Kind:       "Deployment",
				Metadata: k8sObjectMeta{
					Name:            "java-app",
					Namespace:       "prod",
					ResourceVersion: "10",
					Labels: map[string]string{
						"app":                    "java-app",
						"saillet.managed":        "true",
						"saillet.environment_id": "env-mine",
					},
				},
			},
		},
		services: map[string]k8sService{
			"prod/java-app": {
				APIVersion: "v1",
				Kind:       "Service",
				Metadata: k8sObjectMeta{
					Name:            "java-app",
					Namespace:       "prod",
					ResourceVersion: "20",
					Labels:          map[string]string{"app": "manual"},
				},
			},
		},
		pollCount:   map[string]int{},
		readyAtPoll: 1,
	}
	srv := newMockK8sServer(t, state, nil)
	caPEM := serverCAPEM(t, srv)
	kubeconfig := fmt.Sprintf(`apiVersion: v1
kind: Config
clusters:
- name: c
  cluster:
    server: %s
    certificate-authority-data: %s
users:
- name: u
  user:
    token: tok-conflict
`, srv.URL, base64.StdEncoding.EncodeToString(caPEM))

	_, err := ApplyKubernetesRelease(context.Background(), kubeconfig, K8sReleaseSpec{
		Namespace:      "prod",
		DeploymentName: "java-app",
		EnvironmentID:  "env-mine",
		ReleaseID:      "rel-conflict",
		Generation:     1,
		ImageRef:       "nginx@sha256:" + strings.Repeat("a", 64),
		ContainerPort:  8080,
		NodePort:       30088,
		PollInterval:   10 * time.Millisecond,
		WaitTimeout:    2 * time.Second,
	})
	if !errors.Is(err, ErrOwnershipConflict) {
		t.Fatalf("expected ErrOwnershipConflict for unmanaged service, got %v", err)
	}
	state.mu.Lock()
	svcWrites := state.svcWriteCalls
	state.mu.Unlock()
	if svcWrites != 0 {
		t.Fatalf("expected zero Service writes on ownership conflict, got %d", svcWrites)
	}
}

func TestKubernetesClusterAndWorkloadOps(t *testing.T) {
	var (
		mu          sync.Mutex
		patchBodies []string
	)
	mux := http.NewServeMux()
	mux.HandleFunc("/version", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"gitVersion": "v1.31.2+k3s1"})
	})
	mux.HandleFunc("/api/v1/nodes", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"items": []map[string]any{
				{
					"metadata": map[string]any{
						"name":   "k3s-master-1",
						"labels": map[string]string{"node-role.kubernetes.io/control-plane": ""},
					},
					"status": map[string]any{
						"conditions": []map[string]string{{"type": "Ready", "status": "True"}},
						"addresses":  []map[string]string{{"type": "InternalIP", "address": "10.0.1.10"}},
						"capacity":   map[string]string{"cpu": "4", "memory": "8Gi"},
						"nodeInfo":   map[string]string{"kubeletVersion": "v1.31.2+k3s1", "architecture": "amd64", "osImage": "Ubuntu 24.04", "containerRuntimeVersion": "containerd://1.7"},
					},
				},
			},
		})
	})
	mux.HandleFunc("/api/v1/namespaces", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"items": []map[string]any{
				{"metadata": map[string]string{"name": "default"}},
				{"metadata": map[string]string{"name": "java-demo"}},
			},
		})
	})
	mux.HandleFunc("/apis/apps/v1/namespaces/java-demo/deployments/java-web", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPatch {
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			raw, _ := json.Marshal(body)
			mu.Lock()
			patchBodies = append(patchBodies, string(raw))
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"metadata": map[string]string{"name": "java-web"}})
			return
		}
		_ = json.NewEncoder(w).Encode(k8sDeployment{
			APIVersion: "apps/v1",
			Kind:       "Deployment",
			Metadata:   k8sObjectMeta{Name: "java-web", Namespace: "java-demo"},
			Spec: k8sDeploymentSpec{
				Replicas: 2,
				Selector: k8sLabelSelector{MatchLabels: map[string]string{"app": "java-web"}},
				Template: k8sPodTemplateSpec{
					Spec: k8sPodSpec{Containers: []k8sContainer{{Name: "app", Image: "registry.local/java-demo/java-web:v1"}}},
				},
			},
			Status: k8sDeploymentStatus{Replicas: 2, ReadyReplicas: 2, AvailableReplicas: 2, UpdatedReplicas: 2},
		})
	})
	mux.HandleFunc("/api/v1/namespaces/java-demo/pods", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"items": []map[string]any{
				{
					"metadata": map[string]any{"name": "java-web-abc123"},
					"spec":     map[string]any{"nodeName": "k3s-master-1", "containers": []map[string]string{{"name": "app"}}},
					"status": map[string]any{
						"phase": "Running",
						"podIP": "10.42.0.18",
						"containerStatuses": []map[string]any{
							{"name": "app", "ready": true, "restartCount": 1, "state": map[string]any{"running": map[string]string{"startedAt": "2026-11-30T00:00:00Z"}}},
						},
					},
				},
			},
		})
	})
	mux.HandleFunc("/api/v1/namespaces/java-demo/events", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"items": []map[string]any{
				{
					"type": "Normal", "reason": "Started", "message": "Started container app", "count": 1,
					"lastTimestamp": "2026-11-30T01:00:00Z", "involvedObject": map[string]string{"kind": "Pod", "name": "java-web-abc123"},
				},
			},
		})
	})
	mux.HandleFunc("/api/v1/namespaces/java-demo/pods/java-web-abc123/log", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("2026-11-30T01:00:00Z Listening on :8080\n"))
	})

	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	caPEM := serverCAPEM(t, srv)
	kubeconfig := fmt.Sprintf(`apiVersion: v1
kind: Config
clusters:
- name: c
  cluster:
    server: %s
    certificate-authority-data: %s
users:
- name: u
  user:
    token: tok-inspect
`, srv.URL, base64.StdEncoding.EncodeToString(caPEM))

	ins, err := InspectKubernetesCluster(context.Background(), kubeconfig)
	if err != nil || !ins.Reachable || ins.ServerVersion != "v1.31.2+k3s1" || len(ins.Nodes) != 1 || len(ins.Namespaces) != 2 {
		t.Fatalf("InspectKubernetesCluster failed: res=%+v err=%v", ins, err)
	}
	wl, err := InspectKubernetesWorkload(context.Background(), kubeconfig, "java-demo", "java-web")
	if err != nil || !wl.Reachable || wl.Deployment == nil || len(wl.Pods) != 1 || !wl.Pods[0].Ready || len(wl.Events) != 1 {
		t.Fatalf("InspectKubernetesWorkload failed: res=%+v err=%v", wl, err)
	}
	logs, truncated, err := FetchKubernetesPodLogs(context.Background(), kubeconfig, "java-demo", "java-web-abc123", "app", 100, true)
	if err != nil || truncated || !strings.Contains(logs, "Listening on :8080") {
		t.Fatalf("FetchKubernetesPodLogs failed: logs=%q truncated=%v err=%v", logs, truncated, err)
	}
	if err := RestartKubernetesDeployment(context.Background(), kubeconfig, "java-demo", "java-web"); err != nil {
		t.Fatalf("RestartKubernetesDeployment failed: %v", err)
	}
	if err := ScaleKubernetesDeployment(context.Background(), kubeconfig, "java-demo", "java-web", 3); err != nil {
		t.Fatalf("ScaleKubernetesDeployment failed: %v", err)
	}
	if err := ScaleKubernetesDeployment(context.Background(), kubeconfig, "java-demo", "java-web", 25); err == nil {
		t.Fatal("expected replicas>20 rejected")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(patchBodies) != 2 || !strings.Contains(patchBodies[0], "restarted-at") || !strings.Contains(patchBodies[1], `"replicas":3`) {
		t.Fatalf("unexpected patch bodies: %v", patchBodies)
	}
}

func TestOpenKubernetesPodLogStream(t *testing.T) {
	mux := http.NewServeMux()
	releaseSecondChunk := make(chan struct{})
	mux.HandleFunc("/api/v1/namespaces/java-demo/pods/java-web-abc123/log", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("follow") != "true" || q.Get("tailLines") != "100" || q.Get("timestamps") != "true" || q.Get("container") != "app" {
			http.Error(w, fmt.Sprintf("unexpected query: %s", r.URL.RawQuery), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fl, _ := w.(http.Flusher)
		_, _ = w.Write([]byte("2026-11-30T01:00:00Z first line\n"))
		if fl != nil {
			fl.Flush()
		}
		<-releaseSecondChunk
		_, _ = w.Write([]byte("2026-11-30T01:00:01Z second line\n"))
		if fl != nil {
			fl.Flush()
		}
	})
	mux.HandleFunc("/api/v1/namespaces/java-demo/pods/missing-pod/log", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"message":"pods \"missing-pod\" not found"}`))
	})

	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	caPEM := serverCAPEM(t, srv)
	kubeconfig := fmt.Sprintf(`apiVersion: v1
kind: Config
clusters:
- name: c
  cluster:
    server: %s
    certificate-authority-data: %s
users:
- name: u
  user:
    token: tok-stream
`, srv.URL, base64.StdEncoding.EncodeToString(caPEM))

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	rc, err := OpenKubernetesPodLogStream(ctx, kubeconfig, "java-demo", "java-web-abc123", "app", 100, true)
	if err != nil {
		t.Fatalf("OpenKubernetesPodLogStream failed: %v", err)
	}
	defer rc.Close()

	reader := bufio.NewReader(rc)
	line1, err := reader.ReadString('\n')
	if err != nil || strings.TrimSpace(line1) != "2026-11-30T01:00:00Z first line" {
		t.Fatalf("expected incremental first line before EOF, got line=%q err=%v", line1, err)
	}

	close(releaseSecondChunk)
	rest, err := io.ReadAll(reader)
	if err != nil || strings.TrimSpace(string(rest)) != "2026-11-30T01:00:01Z second line" {
		t.Fatalf("expected second line after unblock, got rest=%q err=%v", string(rest), err)
	}

	if badRC, badErr := OpenKubernetesPodLogStream(ctx, kubeconfig, "java-demo", "missing-pod", "app", 50, false); badErr == nil {
		if badRC != nil {
			_ = badRC.Close()
		}
		t.Fatal("expected HTTP 404 error for missing pod log stream")
	} else if !strings.Contains(badErr.Error(), "HTTP 404") || !strings.Contains(badErr.Error(), "missing-pod") {
		t.Fatalf("unexpected error message for 404 stream: %v", badErr)
	}
}
