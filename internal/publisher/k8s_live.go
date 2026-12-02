package publisher

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/goccy/go-yaml"
)

const (
	maxKubeconfigBytes     = 128 * 1024
	maxKubeResponseBytes   = 2 * 1024 * 1024
	defaultK8sWaitTimeout  = 45 * time.Second
	defaultK8sPollInterval = 1 * time.Second
)

// K8sClientConfig holds parsed, validated connection settings extracted from a kubeconfig.
type K8sClientConfig struct {
	Server                string
	CAData                []byte
	InsecureSkipTLSVerify bool
	ClientCertData        []byte
	ClientKeyData         []byte
	BearerToken           string
}

// K8sReleaseSpec describes a Kubernetes Deployment release to apply and verify.
type K8sReleaseSpec struct {
	Namespace      string
	DeploymentName string
	EnvironmentID  string
	ReleaseID      string
	Generation     int64
	ImageRef       string
	Replicas       int32
	ContainerPort  int32
	NodePort       int32
	MemoryLimit    string
	ConfigData     map[string]string
	SecretData     map[string]string
	PollInterval   time.Duration
	WaitTimeout    time.Duration
}

// K8sApplyResult reports the outcome of applying and verifying a Kubernetes Deployment.
type K8sApplyResult struct {
	Namespace       string `json:"namespace"`
	DeploymentName  string `json:"deployment_name"`
	ImageRef        string `json:"image_ref"`
	ReadyReplicas   int32  `json:"ready_replicas"`
	Healthy         bool   `json:"healthy"`
	UID             string `json:"uid,omitempty"`
	ResourceVersion string `json:"resource_version,omitempty"`
}

var forbiddenKubeconfigFields = map[string]bool{
	"exec":                  true,
	"auth-provider":         true,
	"cmd-path":              true,
	"cmd-args":              true,
	"client-certificate":    true,
	"client-key":            true,
	"certificate-authority": true,
	"tokenfile":             true,
	"token-file":            true,
}

type rawKubeconfig struct {
	CurrentContext string `yaml:"current-context" json:"current-context"`
	Clusters       []struct {
		Name    string `yaml:"name" json:"name"`
		Cluster struct {
			Server                   string `yaml:"server" json:"server"`
			CertificateAuthorityData string `yaml:"certificate-authority-data" json:"certificate-authority-data"`
			InsecureSkipTLSVerify    bool   `yaml:"insecure-skip-tls-verify" json:"insecure-skip-tls-verify"`
		} `yaml:"cluster" json:"cluster"`
	} `yaml:"clusters" json:"clusters"`
	Contexts []struct {
		Name    string `yaml:"name" json:"name"`
		Context struct {
			Cluster string `yaml:"cluster" json:"cluster"`
			User    string `yaml:"user" json:"user"`
		} `yaml:"context" json:"context"`
	} `yaml:"contexts" json:"contexts"`
	Users []struct {
		Name string `yaml:"name" json:"name"`
		User struct {
			ClientCertificateData string `yaml:"client-certificate-data" json:"client-certificate-data"`
			ClientKeyData         string `yaml:"client-key-data" json:"client-key-data"`
			Token                 string `yaml:"token" json:"token"`
		} `yaml:"user" json:"user"`
	} `yaml:"users" json:"users"`
}

func checkForbiddenKubeconfigKeys(v any, depth int) error {
	if depth > 16 {
		return fmt.Errorf("kubeconfig nesting depth exceeds limit")
	}
	switch node := v.(type) {
	case map[string]any:
		for k, child := range node {
			lower := strings.ToLower(strings.TrimSpace(k))
			if forbiddenKubeconfigFields[lower] {
				return fmt.Errorf("kubeconfig contains forbidden field %q", k)
			}
			if err := checkForbiddenKubeconfigKeys(child, depth+1); err != nil {
				return err
			}
		}
	case map[any]any:
		for rawK, child := range node {
			k, ok := rawK.(string)
			if !ok {
				return fmt.Errorf("kubeconfig keys must be strings")
			}
			lower := strings.ToLower(strings.TrimSpace(k))
			if forbiddenKubeconfigFields[lower] {
				return fmt.Errorf("kubeconfig contains forbidden field %q", k)
			}
			if err := checkForbiddenKubeconfigKeys(child, depth+1); err != nil {
				return err
			}
		}
	case yaml.MapSlice:
		for _, item := range node {
			k, ok := item.Key.(string)
			if !ok {
				return fmt.Errorf("kubeconfig keys must be strings")
			}
			lower := strings.ToLower(strings.TrimSpace(k))
			if forbiddenKubeconfigFields[lower] {
				return fmt.Errorf("kubeconfig contains forbidden field %q", k)
			}
			if err := checkForbiddenKubeconfigKeys(item.Value, depth+1); err != nil {
				return err
			}
		}
	case []any:
		for _, item := range node {
			if err := checkForbiddenKubeconfigKeys(item, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

// ParseKubeconfig parses a standard YAML or JSON kubeconfig while rejecting
// forbidden exec/auth-provider/host-file-path fields.
func ParseKubeconfig(raw string) (*K8sClientConfig, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > maxKubeconfigBytes {
		return nil, fmt.Errorf("kubeconfig must be non-empty and at most %d bytes", maxKubeconfigBytes)
	}

	var generic map[string]any
	if err := yaml.Unmarshal([]byte(trimmed), &generic); err != nil || len(generic) == 0 {
		return nil, fmt.Errorf("kubeconfig must be a valid YAML or JSON object")
	}
	if err := checkForbiddenKubeconfigKeys(generic, 0); err != nil {
		return nil, err
	}

	var doc rawKubeconfig
	if err := yaml.Unmarshal([]byte(trimmed), &doc); err != nil {
		return nil, fmt.Errorf("parse kubeconfig structure: %w", err)
	}
	if len(doc.Clusters) == 0 {
		return nil, fmt.Errorf("kubeconfig contains no clusters")
	}

	var clusterName, userName string
	if ctxName := strings.TrimSpace(doc.CurrentContext); ctxName != "" {
		found := false
		for _, item := range doc.Contexts {
			if item.Name == ctxName {
				clusterName = strings.TrimSpace(item.Context.Cluster)
				userName = strings.TrimSpace(item.Context.User)
				found = true
				break
			}
		}
		if !found {
			return nil, fmt.Errorf("kubeconfig current-context %q not found", ctxName)
		}
	} else if len(doc.Contexts) > 0 {
		clusterName = strings.TrimSpace(doc.Contexts[0].Context.Cluster)
		userName = strings.TrimSpace(doc.Contexts[0].Context.User)
	}

	selectedClusterIdx := -1
	if clusterName != "" {
		for i, item := range doc.Clusters {
			if item.Name == clusterName {
				selectedClusterIdx = i
				break
			}
		}
		if selectedClusterIdx < 0 {
			return nil, fmt.Errorf("kubeconfig cluster %q not found", clusterName)
		}
	} else {
		selectedClusterIdx = 0
	}
	clusterEntry := doc.Clusters[selectedClusterIdx].Cluster

	server := strings.TrimRight(strings.TrimSpace(clusterEntry.Server), "/")
	if server == "" || strings.ContainsAny(server, "\\\r\n\t ") {
		return nil, fmt.Errorf("kubeconfig cluster server URL is invalid")
	}
	parsedServer, err := url.Parse(server)
	if err != nil || strings.ToLower(parsedServer.Scheme) != "https" || parsedServer.Host == "" || parsedServer.User != nil || parsedServer.RawQuery != "" || parsedServer.Fragment != "" {
		return nil, fmt.Errorf("kubeconfig cluster server must be a valid HTTPS URL")
	}

	cfg := &K8sClientConfig{
		Server:                server,
		InsecureSkipTLSVerify: clusterEntry.InsecureSkipTLSVerify,
	}

	if caB64 := strings.TrimSpace(clusterEntry.CertificateAuthorityData); caB64 != "" {
		caPEM, err := base64.StdEncoding.DecodeString(caB64)
		if err != nil || len(caPEM) == 0 {
			return nil, fmt.Errorf("kubeconfig certificate-authority-data is not valid base64")
		}
		cfg.CAData = caPEM
	}

	selectedUserIdx := -1
	if userName != "" {
		for i, item := range doc.Users {
			if item.Name == userName {
				selectedUserIdx = i
				break
			}
		}
		if selectedUserIdx < 0 {
			return nil, fmt.Errorf("kubeconfig user %q not found", userName)
		}
	} else if len(doc.Users) > 0 {
		selectedUserIdx = 0
	}

	if selectedUserIdx >= 0 {
		u := doc.Users[selectedUserIdx].User
		certB64 := strings.TrimSpace(u.ClientCertificateData)
		keyB64 := strings.TrimSpace(u.ClientKeyData)
		if (certB64 == "") != (keyB64 == "") {
			return nil, fmt.Errorf("kubeconfig client-certificate-data and client-key-data must both be set")
		}
		if certB64 != "" {
			certPEM, err := base64.StdEncoding.DecodeString(certB64)
			if err != nil || len(certPEM) == 0 {
				return nil, fmt.Errorf("kubeconfig client-certificate-data is not valid base64")
			}
			keyPEM, err := base64.StdEncoding.DecodeString(keyB64)
			if err != nil || len(keyPEM) == 0 {
				return nil, fmt.Errorf("kubeconfig client-key-data is not valid base64")
			}
			cfg.ClientCertData = certPEM
			cfg.ClientKeyData = keyPEM
		}
		cfg.BearerToken = strings.TrimSpace(u.Token)
	}

	return cfg, nil
}

func buildK8sHTTPClient(cfg *K8sClientConfig) (*http.Client, error) {
	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: cfg.InsecureSkipTLSVerify, // #nosec G402 -- controlled explicitly by kubeconfig cluster setting
	}
	if len(cfg.CAData) > 0 {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(cfg.CAData) {
			return nil, fmt.Errorf("kubeconfig certificate-authority-data contains no valid PEM certificates")
		}
		tlsCfg.RootCAs = pool
	}
	if len(cfg.ClientCertData) > 0 && len(cfg.ClientKeyData) > 0 {
		cert, err := tls.X509KeyPair(cfg.ClientCertData, cfg.ClientKeyData)
		if err != nil {
			return nil, fmt.Errorf("kubeconfig client certificate/key pair is invalid: %w", err)
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	}

	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSClientConfig:       tlsCfg,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 15 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		MaxIdleConns:          10,
		IdleConnTimeout:       30 * time.Second,
	}
	return &http.Client{Transport: transport}, nil
}

// sanitizeRFC1123Label normalizes an arbitrary string into a valid RFC 1123 DNS label
// (lowercase alphanumeric and '-', starting/ending with alphanumeric, max 63 chars).
func sanitizeRFC1123Label(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	var b strings.Builder
	b.Grow(len(s))
	lastDash := false
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			lastDash = false
		} else if !lastDash && b.Len() > 0 {
			b.WriteByte('-')
			lastDash = true
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > 63 {
		out = strings.TrimRight(out[:63], "-")
	}
	return out
}

func sanitizeK8sLabelValue(raw string) string {
	s := strings.TrimSpace(raw)
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-_.")
	if len(out) > 63 {
		out = strings.TrimRight(out[:63], "-_.")
	}
	return out
}

func validateImageRef(raw string) (string, error) {
	ref := strings.TrimSpace(raw)
	if ref == "" || len(ref) > 512 {
		return "", fmt.Errorf("image reference must be 1 to 512 characters")
	}
	for _, r := range ref {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return "", fmt.Errorf("image reference must not contain whitespace or control characters")
		}
	}
	return ref, nil
}

type k8sObjectMeta struct {
	Name            string            `json:"name,omitempty"`
	Namespace       string            `json:"namespace,omitempty"`
	Labels          map[string]string `json:"labels,omitempty"`
	UID             string            `json:"uid,omitempty"`
	ResourceVersion string            `json:"resourceVersion,omitempty"`
	Generation      int64             `json:"generation,omitempty"`
}

type k8sNamespace struct {
	APIVersion string        `json:"apiVersion"`
	Kind       string        `json:"kind"`
	Metadata   k8sObjectMeta `json:"metadata"`
}

type k8sEnvVar struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type k8sContainerPort struct {
	ContainerPort int32 `json:"containerPort"`
}

type k8sResourceRequirements struct {
	Limits map[string]string `json:"limits,omitempty"`
}

type k8sContainer struct {
	Name      string                  `json:"name"`
	Image     string                  `json:"image"`
	Env       []k8sEnvVar             `json:"env,omitempty"`
	Ports     []k8sContainerPort      `json:"ports,omitempty"`
	Resources k8sResourceRequirements `json:"resources"`
}

type k8sPodSpec struct {
	Containers []k8sContainer `json:"containers"`
}

type k8sPodTemplateSpec struct {
	Metadata k8sObjectMeta `json:"metadata"`
	Spec     k8sPodSpec    `json:"spec"`
}

type k8sLabelSelector struct {
	MatchLabels map[string]string `json:"matchLabels"`
}

type k8sDeploymentSpec struct {
	Replicas int32              `json:"replicas"`
	Selector k8sLabelSelector   `json:"selector"`
	Template k8sPodTemplateSpec `json:"template"`
}

type k8sDeploymentStatus struct {
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
	Replicas           int32 `json:"replicas,omitempty"`
	UpdatedReplicas    int32 `json:"updatedReplicas,omitempty"`
	ReadyReplicas      int32 `json:"readyReplicas,omitempty"`
	AvailableReplicas  int32 `json:"availableReplicas,omitempty"`
}

type k8sDeployment struct {
	APIVersion string              `json:"apiVersion"`
	Kind       string              `json:"kind"`
	Metadata   k8sObjectMeta       `json:"metadata"`
	Spec       k8sDeploymentSpec   `json:"spec"`
	Status     k8sDeploymentStatus `json:"status,omitempty"`
}

type k8sServicePort struct {
	Name       string `json:"name,omitempty"`
	Protocol   string `json:"protocol,omitempty"`
	Port       int32  `json:"port"`
	TargetPort int32  `json:"targetPort"`
	NodePort   int32  `json:"nodePort,omitempty"`
}

type k8sServiceSpec struct {
	Type      string            `json:"type"`
	ClusterIP string            `json:"clusterIP,omitempty"`
	Selector  map[string]string `json:"selector"`
	Ports     []k8sServicePort  `json:"ports"`
}

type k8sService struct {
	APIVersion string         `json:"apiVersion"`
	Kind       string         `json:"kind"`
	Metadata   k8sObjectMeta  `json:"metadata"`
	Spec       k8sServiceSpec `json:"spec"`
}

func ensureNodePortService(ctx context.Context, client *http.Client, cfg *K8sClientConfig, ns, name string, labels map[string]string, containerPort, nodePort int32) error {
	svcColPath := "/api/v1/namespaces/" + url.PathEscape(ns) + "/services"
	svcItemPath := svcColPath + "/" + url.PathEscape(name)
	code, body, err := doK8sRequest(ctx, client, cfg, http.MethodGet, svcItemPath, nil)
	if err != nil {
		return fmt.Errorf("%w: inspect service %s/%s: %v", ErrOutcomeUncertain, ns, name, err)
	}
	svc := k8sService{
		APIVersion: "v1",
		Kind:       "Service",
		Metadata: k8sObjectMeta{
			Name:      name,
			Namespace: ns,
			Labels:    labels,
		},
		Spec: k8sServiceSpec{
			Type: "NodePort",
			Selector: map[string]string{
				"app":             name,
				"saillet.managed": "true",
			},
			Ports: []k8sServicePort{{
				Name:       "http",
				Protocol:   "TCP",
				Port:       containerPort,
				TargetPort: containerPort,
				NodePort:   nodePort,
			}},
		},
	}
	switch code {
	case http.StatusNotFound:
		c2, b2, e2 := doK8sRequest(ctx, client, cfg, http.MethodPost, svcColPath, svc)
		if e2 != nil {
			return fmt.Errorf("%w: create service %s/%s: %v", ErrOutcomeUncertain, ns, name, e2)
		}
		if c2 != http.StatusOK && c2 != http.StatusCreated {
			return fmt.Errorf("%w: create service %s/%s returned HTTP %d: %s", ErrApplyFailed, ns, name, c2, k8sErrorSnippet(b2))
		}
		return nil
	case http.StatusOK:
		var existing k8sService
		if err := json.Unmarshal(body, &existing); err != nil {
			return fmt.Errorf("%w: decode service %s/%s: %v", ErrApplyFailed, ns, name, err)
		}
		if existing.Metadata.Labels["saillet.managed"] != "true" {
			return fmt.Errorf("%w: service %s/%s does not carry saillet.managed=true", ErrOwnershipConflict, ns, name)
		}
		svc.Metadata.ResourceVersion = existing.Metadata.ResourceVersion
		svc.Spec.ClusterIP = existing.Spec.ClusterIP
		c2, b2, e2 := doK8sRequest(ctx, client, cfg, http.MethodPut, svcItemPath, svc)
		if e2 != nil {
			return fmt.Errorf("%w: update service %s/%s: %v", ErrOutcomeUncertain, ns, name, e2)
		}
		if c2 != http.StatusOK && c2 != http.StatusCreated {
			return fmt.Errorf("%w: update service %s/%s returned HTTP %d: %s", ErrApplyFailed, ns, name, c2, k8sErrorSnippet(b2))
		}
		return nil
	default:
		return fmt.Errorf("%w: inspect service %s/%s returned HTTP %d: %s", ErrApplyFailed, ns, name, code, k8sErrorSnippet(body))
	}
}

func doK8sRequest(ctx context.Context, client *http.Client, cfg *K8sClientConfig, method, reqPath string, body any) (int, []byte, error) {
	return doK8sRequestCustom(ctx, client, cfg, method, reqPath, "application/json", "application/json", body)
}

func doK8sRequestCustom(ctx context.Context, client *http.Client, cfg *K8sClientConfig, method, reqPath, contentType, accept string, body any) (int, []byte, error) {
	var bodyReader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return 0, nil, fmt.Errorf("marshal kubernetes payload: %w", err)
		}
		bodyReader = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx, method, cfg.Server+reqPath, bodyReader)
	if err != nil {
		return 0, nil, err
	}
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	if body != nil && contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if cfg.BearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+cfg.BearerToken)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxKubeResponseBytes))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	return resp.StatusCode, respBody, nil
}

func k8sErrorSnippet(body []byte) string {
	var statusObj struct {
		Message string `json:"message"`
	}
	if json.Unmarshal(body, &statusObj) == nil && strings.TrimSpace(statusObj.Message) != "" {
		msg := strings.TrimSpace(statusObj.Message)
		if len(msg) > 256 {
			return msg[:256]
		}
		return msg
	}
	s := strings.TrimSpace(string(body))
	if len(s) > 256 {
		return s[:256]
	}
	return s
}

func buildDeploymentEnv(configData, secretData map[string]string) []k8sEnvVar {
	merged := make(map[string]string, len(configData)+len(secretData))
	for k, v := range configData {
		k = strings.TrimSpace(k)
		if k != "" {
			merged[k] = v
		}
	}
	for k, v := range secretData {
		k = strings.TrimSpace(k)
		if k != "" {
			merged[k] = v
		}
	}
	if len(merged) == 0 {
		return nil
	}
	keys := make([]string, 0, len(merged))
	for k := range merged {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]k8sEnvVar, 0, len(keys))
	for _, k := range keys {
		out = append(out, k8sEnvVar{Name: k, Value: merged[k]})
	}
	return out
}

// ApplyKubernetesRelease ensures the target namespace exists, enforces Saillet ownership
// protection on existing Deployments, creates or updates the apps/v1 Deployment, and polls
// until observedGeneration >= metadata.generation and availableReplicas >= replicas.
func ApplyKubernetesRelease(ctx context.Context, kubeconfigRaw string, spec K8sReleaseSpec) (*K8sApplyResult, error) {
	cfg, err := ParseKubeconfig(kubeconfigRaw)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrApplyFailed, err)
	}
	ns := sanitizeRFC1123Label(spec.Namespace)
	if ns == "" {
		return nil, fmt.Errorf("%w: invalid kubernetes namespace", ErrApplyFailed)
	}
	deployName := sanitizeRFC1123Label(spec.DeploymentName)
	if deployName == "" {
		return nil, fmt.Errorf("%w: invalid kubernetes deployment name", ErrApplyFailed)
	}
	imageRef, err := validateImageRef(spec.ImageRef)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrApplyFailed, err)
	}
	replicas := spec.Replicas
	if replicas < 1 {
		replicas = 1
	} else if replicas > 5 {
		replicas = 5
	}

	client, err := buildK8sHTTPClient(cfg)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrApplyFailed, err)
	}
	defer client.CloseIdleConnections()

	// 1. Ensure namespace exists.
	nsPath := "/api/v1/namespaces/" + url.PathEscape(ns)
	statusCode, respBody, err := doK8sRequest(ctx, client, cfg, http.MethodGet, nsPath, nil)
	if err != nil {
		return nil, fmt.Errorf("inspect namespace %s: %w", ns, err)
	}
	switch statusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		nsObj := k8sNamespace{
			APIVersion: "v1",
			Kind:       "Namespace",
			Metadata: k8sObjectMeta{
				Name: ns,
				Labels: map[string]string{
					"managed-by":      "saillet-test",
					"saillet.managed": "true",
				},
			},
		}
		createCode, createBody, createErr := doK8sRequest(ctx, client, cfg, http.MethodPost, "/api/v1/namespaces", nsObj)
		if createErr != nil {
			return nil, fmt.Errorf("create namespace %s: %w", ns, createErr)
		}
		if createCode != http.StatusOK && createCode != http.StatusCreated && createCode != http.StatusConflict {
			return nil, fmt.Errorf("%w: create namespace %s returned HTTP %d: %s", ErrApplyFailed, ns, createCode, k8sErrorSnippet(createBody))
		}
	default:
		return nil, fmt.Errorf("%w: inspect namespace %s returned HTTP %d: %s", ErrApplyFailed, ns, statusCode, k8sErrorSnippet(respBody))
	}

	// 2. Inspect existing Deployment for ownership protection before any mutation.
	depCollectionPath := "/apis/apps/v1/namespaces/" + url.PathEscape(ns) + "/deployments"
	depItemPath := depCollectionPath + "/" + url.PathEscape(deployName)

	getCode, getBody, err := doK8sRequest(ctx, client, cfg, http.MethodGet, depItemPath, nil)
	if err != nil {
		return nil, fmt.Errorf("inspect deployment %s/%s: %w", ns, deployName, err)
	}

	var existing k8sDeployment
	exists := false
	switch getCode {
	case http.StatusOK:
		if err := json.Unmarshal(getBody, &existing); err != nil {
			return nil, fmt.Errorf("%w: decode existing deployment %s/%s: %v", ErrApplyFailed, ns, deployName, err)
		}
		if existing.Metadata.Labels["saillet.managed"] != "true" {
			return nil, fmt.Errorf("%w: deployment %s/%s does not carry saillet.managed=true", ErrOwnershipConflict, ns, deployName)
		}
		wantEnv := sanitizeK8sLabelValue(spec.EnvironmentID)
		if existingEnv := existing.Metadata.Labels["saillet.environment_id"]; existingEnv != "" && wantEnv != "" && existingEnv != wantEnv {
			return nil, fmt.Errorf("%w: deployment %s/%s is owned by environment %s", ErrOwnershipConflict, ns, deployName, existingEnv)
		}
		exists = true
	case http.StatusNotFound:
		exists = false
	default:
		return nil, fmt.Errorf("%w: inspect deployment %s/%s returned HTTP %d: %s", ErrApplyFailed, ns, deployName, getCode, k8sErrorSnippet(getBody))
	}

	// 3. Render apps/v1 Deployment manifest.
	labels := map[string]string{
		"managed-by":         "saillet-test",
		"saillet.managed":    "true",
		"saillet.generation": fmt.Sprint(spec.Generation),
		"app":                deployName,
	}
	if envLabel := sanitizeK8sLabelValue(spec.EnvironmentID); envLabel != "" {
		labels["saillet.environment_id"] = envLabel
	}
	if relLabel := sanitizeK8sLabelValue(spec.ReleaseID); relLabel != "" {
		labels["saillet.release_id"] = relLabel
	}

	memLimit := strings.TrimSpace(spec.MemoryLimit)
	if memLimit == "" {
		memLimit = "128Mi"
	}
	container := k8sContainer{
		Name:  deployName,
		Image: imageRef,
		Env:   buildDeploymentEnv(spec.ConfigData, spec.SecretData),
		Resources: k8sResourceRequirements{
			Limits: map[string]string{
				"memory": memLimit,
			},
		},
	}
	if spec.ContainerPort > 0 {
		container.Ports = []k8sContainerPort{{ContainerPort: spec.ContainerPort}}
	}

	deployment := k8sDeployment{
		APIVersion: "apps/v1",
		Kind:       "Deployment",
		Metadata: k8sObjectMeta{
			Name:      deployName,
			Namespace: ns,
			Labels:    labels,
		},
		Spec: k8sDeploymentSpec{
			Replicas: replicas,
			Selector: k8sLabelSelector{
				MatchLabels: map[string]string{
					"app":             deployName,
					"saillet.managed": "true",
				},
			},
			Template: k8sPodTemplateSpec{
				Metadata: k8sObjectMeta{
					Labels: labels,
				},
				Spec: k8sPodSpec{
					Containers: []k8sContainer{container},
				},
			},
		},
	}

	// 4. Create or update the Deployment.
	var (
		applyCode int
		applyBody []byte
		applyErr  error
	)
	if exists {
		deployment.Metadata.ResourceVersion = existing.Metadata.ResourceVersion
		applyCode, applyBody, applyErr = doK8sRequest(ctx, client, cfg, http.MethodPut, depItemPath, deployment)
	} else {
		applyCode, applyBody, applyErr = doK8sRequest(ctx, client, cfg, http.MethodPost, depCollectionPath, deployment)
	}
	if applyErr != nil {
		return nil, fmt.Errorf("%w: apply deployment %s/%s: %v", ErrOutcomeUncertain, ns, deployName, applyErr)
	}
	if applyCode >= 500 {
		return nil, fmt.Errorf("%w: apply deployment %s/%s returned HTTP %d: %s", ErrOutcomeUncertain, ns, deployName, applyCode, k8sErrorSnippet(applyBody))
	}
	if applyCode != http.StatusOK && applyCode != http.StatusCreated {
		return nil, fmt.Errorf("%w: apply deployment %s/%s returned HTTP %d: %s", ErrApplyFailed, ns, deployName, applyCode, k8sErrorSnippet(applyBody))
	}

	var applied k8sDeployment
	if err := json.Unmarshal(applyBody, &applied); err != nil {
		return nil, fmt.Errorf("%w: decode applied deployment %s/%s: %v", ErrOutcomeUncertain, ns, deployName, err)
	}
	targetGen := applied.Metadata.Generation

	// 4b. Optionally ensure a Saillet-managed NodePort Service when container_port & node_port are set.
	if spec.ContainerPort > 0 && spec.NodePort >= 30000 && spec.NodePort <= 32767 {
		if err := ensureNodePortService(ctx, client, cfg, ns, deployName, labels, spec.ContainerPort, spec.NodePort); err != nil {
			return nil, err
		}
	}

	// 5. Poll Deployment readiness until observedGeneration >= metadata.generation && availableReplicas >= replicas.
	waitTimeout := spec.WaitTimeout
	if waitTimeout <= 0 {
		waitTimeout = defaultK8sWaitTimeout
	}
	pollInterval := spec.PollInterval
	if pollInterval <= 0 {
		pollInterval = defaultK8sPollInterval
	}

	pollCtx, cancel := context.WithTimeout(ctx, waitTimeout)
	defer cancel()

	var (
		lastAvailable   int32
		lastObservedGen int64
		lastGen         = targetGen
		lastUID         = applied.Metadata.UID
		lastRV          = applied.Metadata.ResourceVersion
	)

	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	for {
		code, body, pollErr := doK8sRequest(pollCtx, client, cfg, http.MethodGet, depItemPath, nil)
		if pollErr == nil && code == http.StatusOK {
			var cur k8sDeployment
			if json.Unmarshal(body, &cur) == nil {
				lastAvailable = cur.Status.AvailableReplicas
				lastObservedGen = cur.Status.ObservedGeneration
				if cur.Metadata.Generation > lastGen {
					lastGen = cur.Metadata.Generation
				}
				if cur.Metadata.UID != "" {
					lastUID = cur.Metadata.UID
				}
				if cur.Metadata.ResourceVersion != "" {
					lastRV = cur.Metadata.ResourceVersion
				}
				effectiveGen := cur.Metadata.Generation
				if targetGen > effectiveGen {
					effectiveGen = targetGen
				}
				if cur.Status.ObservedGeneration >= effectiveGen && cur.Status.AvailableReplicas >= replicas {
					return &K8sApplyResult{
						Namespace:       ns,
						DeploymentName:  deployName,
						ImageRef:        imageRef,
						ReadyReplicas:   cur.Status.AvailableReplicas,
						Healthy:         true,
						UID:             lastUID,
						ResourceVersion: lastRV,
					}, nil
				}
			}
		}

		select {
		case <-pollCtx.Done():
			cause := pollCtx.Err()
			if errors.Is(cause, context.DeadlineExceeded) || errors.Is(cause, context.Canceled) {
				return &K8sApplyResult{
					Namespace:       ns,
					DeploymentName:  deployName,
					ImageRef:        imageRef,
					ReadyReplicas:   lastAvailable,
					Healthy:         false,
					UID:             lastUID,
					ResourceVersion: lastRV,
				}, fmt.Errorf("%w: deployment %s/%s not ready (available=%d/%d, observedGeneration=%d/%d): %v", ErrOutcomeUncertain, ns, deployName, lastAvailable, replicas, lastObservedGen, lastGen, cause)
			}
			return &K8sApplyResult{
				Namespace:       ns,
				DeploymentName:  deployName,
				ImageRef:        imageRef,
				ReadyReplicas:   lastAvailable,
				Healthy:         false,
				UID:             lastUID,
				ResourceVersion: lastRV,
			}, fmt.Errorf("%w: deployment %s/%s readiness wait aborted", ErrOutcomeUncertain, ns, deployName)
		case <-ticker.C:
		}
	}
}

func newK8sClient(kubeconfigRaw string) (*http.Client, *K8sClientConfig, error) {
	cfg, err := ParseKubeconfig(kubeconfigRaw)
	if err != nil {
		return nil, nil, err
	}
	client, err := buildK8sHTTPClient(cfg)
	if err != nil {
		return nil, nil, err
	}
	return client, cfg, nil
}

// K8sNodeSummary summarizes a live Kubernetes Node returned by cluster inspection.
type K8sNodeSummary struct {
	Name              string `json:"name"`
	Ready             bool   `json:"ready"`
	Status            string `json:"status"`
	Roles             string `json:"roles"`
	KubeletVersion    string `json:"kubelet_version"`
	OSImage           string `json:"os_image,omitempty"`
	Architecture      string `json:"architecture,omitempty"`
	ContainerRuntime  string `json:"container_runtime,omitempty"`
	InternalIP        string `json:"internal_ip,omitempty"`
	CPUCapacity       string `json:"cpu_capacity,omitempty"`
	MemoryCapacity    string `json:"memory_capacity,omitempty"`
	CreationTimestamp string `json:"creation_timestamp,omitempty"`
}

// K8sClusterInspectResult summarizes live Kubernetes cluster connectivity, version, nodes, and namespaces.
type K8sClusterInspectResult struct {
	Reachable     bool             `json:"reachable"`
	Server        string           `json:"server,omitempty"`
	ServerVersion string           `json:"server_version,omitempty"`
	Nodes         []K8sNodeSummary `json:"nodes"`
	Namespaces    []string         `json:"namespaces"`
	CheckedAt     time.Time        `json:"checked_at"`
	Error         string           `json:"error,omitempty"`
}

// InspectKubernetesCluster connects to a live Kubernetes cluster and reads version, nodes, and namespaces.
func InspectKubernetesCluster(ctx context.Context, kubeconfigRaw string) (*K8sClusterInspectResult, error) {
	checkedAt := time.Now().UTC()
	client, cfg, err := newK8sClient(kubeconfigRaw)
	if err != nil {
		return &K8sClusterInspectResult{
			Reachable:  false,
			Nodes:      []K8sNodeSummary{},
			Namespaces: []string{},
			CheckedAt:  checkedAt,
			Error:      err.Error(),
		}, err
	}
	reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	res := &K8sClusterInspectResult{
		Reachable:  false,
		Server:     cfg.Server,
		Nodes:      []K8sNodeSummary{},
		Namespaces: []string{},
		CheckedAt:  checkedAt,
	}

	code, verBody, verErr := doK8sRequest(reqCtx, client, cfg, http.MethodGet, "/version", nil)
	if verErr != nil {
		res.Error = verErr.Error()
		return res, verErr
	}
	if code < 200 || code >= 300 {
		msg := fmt.Sprintf("kubernetes /version returned HTTP %d: %s", code, k8sErrorSnippet(verBody))
		res.Error = msg
		return res, errors.New(msg)
	}
	var verObj struct {
		GitVersion string `json:"gitVersion"`
	}
	if json.Unmarshal(verBody, &verObj) == nil {
		res.ServerVersion = verObj.GitVersion
	}
	res.Reachable = true

	if nCode, nBody, nErr := doK8sRequest(reqCtx, client, cfg, http.MethodGet, "/api/v1/nodes", nil); nErr == nil && nCode == http.StatusOK {
		var nodeList struct {
			Items []struct {
				Metadata struct {
					Name              string            `json:"name"`
					Labels            map[string]string `json:"labels"`
					CreationTimestamp string            `json:"creationTimestamp"`
				} `json:"metadata"`
				Status struct {
					Conditions []struct {
						Type   string `json:"type"`
						Status string `json:"status"`
					} `json:"conditions"`
					Addresses []struct {
						Type    string `json:"type"`
						Address string `json:"address"`
					} `json:"addresses"`
					Capacity map[string]string `json:"capacity"`
					NodeInfo struct {
						KubeletVersion          string `json:"kubeletVersion"`
						OSImage                 string `json:"osImage"`
						Architecture            string `json:"architecture"`
						ContainerRuntimeVersion string `json:"containerRuntimeVersion"`
					} `json:"nodeInfo"`
				} `json:"status"`
			} `json:"items"`
		}
		if json.Unmarshal(nBody, &nodeList) == nil {
			for _, item := range nodeList.Items {
				ready := false
				for _, cond := range item.Status.Conditions {
					if cond.Type == "Ready" {
						ready = strings.EqualFold(cond.Status, "True")
					}
				}
				statusText := "NotReady"
				if ready {
					statusText = "Ready"
				}
				roles := []string{}
				for k := range item.Metadata.Labels {
					if strings.HasPrefix(k, "node-role.kubernetes.io/") {
						roleName := strings.TrimPrefix(k, "node-role.kubernetes.io/")
						if roleName != "" {
							roles = append(roles, roleName)
						}
					}
				}
				sort.Strings(roles)
				roleStr := "worker"
				if len(roles) > 0 {
					roleStr = strings.Join(roles, ",")
				}
				internalIP := ""
				for _, addr := range item.Status.Addresses {
					if addr.Type == "InternalIP" {
						internalIP = addr.Address
						break
					}
				}
				res.Nodes = append(res.Nodes, K8sNodeSummary{
					Name:              item.Metadata.Name,
					Ready:             ready,
					Status:            statusText,
					Roles:             roleStr,
					KubeletVersion:    item.Status.NodeInfo.KubeletVersion,
					OSImage:           item.Status.NodeInfo.OSImage,
					Architecture:      item.Status.NodeInfo.Architecture,
					ContainerRuntime:  item.Status.NodeInfo.ContainerRuntimeVersion,
					InternalIP:        internalIP,
					CPUCapacity:       item.Status.Capacity["cpu"],
					MemoryCapacity:    item.Status.Capacity["memory"],
					CreationTimestamp: item.Metadata.CreationTimestamp,
				})
			}
		}
	}

	if nsCode, nsBody, nsErr := doK8sRequest(reqCtx, client, cfg, http.MethodGet, "/api/v1/namespaces", nil); nsErr == nil && nsCode == http.StatusOK {
		var nsList struct {
			Items []struct {
				Metadata struct {
					Name string `json:"name"`
				} `json:"metadata"`
			} `json:"items"`
		}
		if json.Unmarshal(nsBody, &nsList) == nil {
			for _, item := range nsList.Items {
				if item.Metadata.Name != "" {
					res.Namespaces = append(res.Namespaces, item.Metadata.Name)
				}
			}
			sort.Strings(res.Namespaces)
		}
	}

	return res, nil
}

// K8sDeploymentSummary describes the live state of a Deployment.
type K8sDeploymentSummary struct {
	Name              string            `json:"name"`
	Namespace         string            `json:"namespace"`
	Replicas          int32             `json:"replicas"`
	ReadyReplicas     int32             `json:"ready_replicas"`
	AvailableReplicas int32             `json:"available_replicas"`
	UpdatedReplicas   int32             `json:"updated_replicas"`
	Images            []string          `json:"images"`
	Selector          map[string]string `json:"selector,omitempty"`
}

// K8sContainerStatus summarizes one container inside a live Pod.
type K8sContainerStatus struct {
	Name         string `json:"name"`
	Ready        bool   `json:"ready"`
	RestartCount int32  `json:"restart_count"`
	State        string `json:"state"`
	Reason       string `json:"reason,omitempty"`
}

// K8sPodSummary summarizes a live Kubernetes Pod.
type K8sPodSummary struct {
	Name              string               `json:"name"`
	Phase             string               `json:"phase"`
	Ready             bool                 `json:"ready"`
	ReadyContainers   int                  `json:"ready_containers"`
	TotalContainers   int                  `json:"total_containers"`
	Restarts          int32                `json:"restarts"`
	PodIP             string               `json:"pod_ip,omitempty"`
	NodeName          string               `json:"node_name,omitempty"`
	StartTime         string               `json:"start_time,omitempty"`
	Containers        []string             `json:"containers"`
	ContainerStatuses []K8sContainerStatus `json:"container_statuses"`
}

// K8sEventSummary summarizes a Kubernetes warning or normal event for the workload.
type K8sEventSummary struct {
	Type      string `json:"type"`
	Reason    string `json:"reason"`
	Message   string `json:"message"`
	Object    string `json:"object"`
	Count     int32  `json:"count,omitempty"`
	Timestamp string `json:"timestamp,omitempty"`
}

// K8sWorkloadStatus holds Deployment summary, live Pods, and recent Events.
type K8sWorkloadStatus struct {
	Reachable  bool                  `json:"reachable"`
	Deployment *K8sDeploymentSummary `json:"deployment,omitempty"`
	Pods       []K8sPodSummary       `json:"pods"`
	Events     []K8sEventSummary     `json:"events"`
	CheckedAt  time.Time             `json:"checked_at"`
	Error      string                `json:"error,omitempty"`
}

// InspectKubernetesWorkload queries the live Deployment, matching Pods, and recent namespace Events.
func InspectKubernetesWorkload(ctx context.Context, kubeconfigRaw, namespace, deploymentName string) (*K8sWorkloadStatus, error) {
	checkedAt := time.Now().UTC()
	res := &K8sWorkloadStatus{
		Reachable: false,
		Pods:      []K8sPodSummary{},
		Events:    []K8sEventSummary{},
		CheckedAt: checkedAt,
	}
	client, cfg, err := newK8sClient(kubeconfigRaw)
	if err != nil {
		res.Error = err.Error()
		return res, err
	}
	ns := sanitizeRFC1123Label(namespace)
	deployName := sanitizeRFC1123Label(deploymentName)
	if ns == "" || deployName == "" {
		err := fmt.Errorf("invalid namespace or deployment name")
		res.Error = err.Error()
		return res, err
	}
	reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	depPath := "/apis/apps/v1/namespaces/" + url.PathEscape(ns) + "/deployments/" + url.PathEscape(deployName)
	code, depBody, reqErr := doK8sRequest(reqCtx, client, cfg, http.MethodGet, depPath, nil)
	if reqErr != nil {
		res.Error = reqErr.Error()
		return res, reqErr
	}
	res.Reachable = true
	if code == http.StatusNotFound {
		res.Error = fmt.Sprintf("deployment %s/%s not found", ns, deployName)
		return res, nil
	}
	if code < 200 || code >= 300 {
		msg := fmt.Sprintf("get deployment returned HTTP %d: %s", code, k8sErrorSnippet(depBody))
		res.Error = msg
		return res, errors.New(msg)
	}
	var dep k8sDeployment
	if err := json.Unmarshal(depBody, &dep); err != nil {
		res.Error = err.Error()
		return res, err
	}
	images := make([]string, 0, len(dep.Spec.Template.Spec.Containers))
	for _, c := range dep.Spec.Template.Spec.Containers {
		if c.Image != "" {
			images = append(images, c.Image)
		}
	}
	res.Deployment = &K8sDeploymentSummary{
		Name:              dep.Metadata.Name,
		Namespace:         ns,
		Replicas:          dep.Spec.Replicas,
		ReadyReplicas:     dep.Status.ReadyReplicas,
		AvailableReplicas: dep.Status.AvailableReplicas,
		UpdatedReplicas:   dep.Status.UpdatedReplicas,
		Images:            images,
		Selector:          dep.Spec.Selector.MatchLabels,
	}

	selectorPairs := make([]string, 0, len(dep.Spec.Selector.MatchLabels))
	for k, v := range dep.Spec.Selector.MatchLabels {
		selectorPairs = append(selectorPairs, k+"="+v)
	}
	sort.Strings(selectorPairs)
	if len(selectorPairs) == 0 {
		selectorPairs = append(selectorPairs, "app="+deployName)
	}
	podsPath := "/api/v1/namespaces/" + url.PathEscape(ns) + "/pods?labelSelector=" + url.QueryEscape(strings.Join(selectorPairs, ","))
	podNames := map[string]bool{deployName: true}
	if pCode, pBody, pErr := doK8sRequest(reqCtx, client, cfg, http.MethodGet, podsPath, nil); pErr == nil && pCode == http.StatusOK {
		var podList struct {
			Items []struct {
				Metadata struct {
					Name string `json:"name"`
				} `json:"metadata"`
				Spec struct {
					NodeName   string `json:"nodeName"`
					Containers []struct {
						Name string `json:"name"`
					} `json:"containers"`
				} `json:"spec"`
				Status struct {
					Phase             string `json:"phase"`
					PodIP             string `json:"podIP"`
					StartTime         string `json:"startTime"`
					ContainerStatuses []struct {
						Name         string `json:"name"`
						Ready        bool   `json:"ready"`
						RestartCount int32  `json:"restartCount"`
						State        struct {
							Waiting    *struct{ Reason string `json:"reason"` }    `json:"waiting"`
							Running    *struct{ StartedAt string `json:"startedAt"` } `json:"running"`
							Terminated *struct{ Reason string `json:"reason"` } `json:"terminated"`
						} `json:"state"`
					} `json:"containerStatuses"`
				} `json:"status"`
			} `json:"items"`
		}
		if json.Unmarshal(pBody, &podList) == nil {
			for _, item := range podList.Items {
				podNames[item.Metadata.Name] = true
				containers := make([]string, 0, len(item.Spec.Containers))
				for _, c := range item.Spec.Containers {
					containers = append(containers, c.Name)
				}
				cStatuses := make([]K8sContainerStatus, 0, len(item.Status.ContainerStatuses))
				readyCount := 0
				var restarts int32
				for _, cs := range item.Status.ContainerStatuses {
					restarts += cs.RestartCount
					if cs.Ready {
						readyCount++
					}
					stateName := "unknown"
					reason := ""
					switch {
					case cs.State.Running != nil:
						stateName = "running"
					case cs.State.Waiting != nil:
						stateName = "waiting"
						reason = cs.State.Waiting.Reason
					case cs.State.Terminated != nil:
						stateName = "terminated"
						reason = cs.State.Terminated.Reason
					}
					cStatuses = append(cStatuses, K8sContainerStatus{
						Name:         cs.Name,
						Ready:        cs.Ready,
						RestartCount: cs.RestartCount,
						State:        stateName,
						Reason:       reason,
					})
				}
				total := len(containers)
				if total == 0 {
					total = len(cStatuses)
				}
				res.Pods = append(res.Pods, K8sPodSummary{
					Name:              item.Metadata.Name,
					Phase:             item.Status.Phase,
					Ready:             total > 0 && readyCount == total,
					ReadyContainers:   readyCount,
					TotalContainers:   total,
					Restarts:          restarts,
					PodIP:             item.Status.PodIP,
					NodeName:          item.Spec.NodeName,
					StartTime:         item.Status.StartTime,
					Containers:        containers,
					ContainerStatuses: cStatuses,
				})
			}
		}
	}

	evPath := "/api/v1/namespaces/" + url.PathEscape(ns) + "/events?limit=60"
	if eCode, eBody, eErr := doK8sRequest(reqCtx, client, cfg, http.MethodGet, evPath, nil); eErr == nil && eCode == http.StatusOK {
		var evList struct {
			Items []struct {
				Type           string `json:"type"`
				Reason         string `json:"reason"`
				Message        string `json:"message"`
				Count          int32  `json:"count"`
				LastTimestamp  string `json:"lastTimestamp"`
				EventTime      string `json:"eventTime"`
				InvolvedObject struct {
					Kind string `json:"kind"`
					Name string `json:"name"`
				} `json:"involvedObject"`
			} `json:"items"`
		}
		if json.Unmarshal(eBody, &evList) == nil {
			for _, ev := range evList.Items {
				if podNames[ev.InvolvedObject.Name] || strings.HasPrefix(ev.InvolvedObject.Name, deployName+"-") {
					ts := ev.LastTimestamp
					if ts == "" {
						ts = ev.EventTime
					}
					obj := ev.InvolvedObject.Name
					if ev.InvolvedObject.Kind != "" {
						obj = ev.InvolvedObject.Kind + "/" + obj
					}
					res.Events = append(res.Events, K8sEventSummary{
						Type:      ev.Type,
						Reason:    ev.Reason,
						Message:   ev.Message,
						Object:    obj,
						Count:     ev.Count,
						Timestamp: ts,
					})
				}
			}
			sort.Slice(res.Events, func(i, j int) bool {
				return res.Events[i].Timestamp > res.Events[j].Timestamp
			})
			if len(res.Events) > 20 {
				res.Events = res.Events[:20]
			}
		}
	}

	return res, nil
}

func prepareKubernetesPodLogRequest(kubeconfigRaw, namespace, podName, container string, tailLines int, timestamps bool, follow bool, maxLogBytes int) (*http.Client, *K8sClientConfig, string, error) {
	client, cfg, err := newK8sClient(kubeconfigRaw)
	if err != nil {
		return nil, nil, "", err
	}
	ns := sanitizeRFC1123Label(namespace)
	pod := sanitizeRFC1123Label(podName)
	if ns == "" || pod == "" {
		return nil, nil, "", fmt.Errorf("invalid namespace or pod name")
	}
	if tailLines <= 0 {
		tailLines = 200
	} else if tailLines > 2000 {
		tailLines = 2000
	}
	q := url.Values{}
	q.Set("tailLines", strconv.Itoa(tailLines))
	if follow {
		q.Set("follow", "true")
	}
	if maxLogBytes > 0 {
		q.Set("limitBytes", strconv.Itoa(maxLogBytes))
	}
	if timestamps {
		q.Set("timestamps", "true")
	}
	if strings.TrimSpace(container) != "" {
		if cName := sanitizeRFC1123Label(container); cName != "" {
			q.Set("container", cName)
		}
	}
	logPath := "/api/v1/namespaces/" + url.PathEscape(ns) + "/pods/" + url.PathEscape(pod) + "/log?" + q.Encode()
	return client, cfg, logPath, nil
}

// FetchKubernetesPodLogs reads recent container stdout/stderr logs from a live Pod.
func FetchKubernetesPodLogs(ctx context.Context, kubeconfigRaw, namespace, podName, container string, tailLines int, timestamps bool) (string, bool, error) {
	const maxLogBytes = 512 * 1024
	client, cfg, logPath, err := prepareKubernetesPodLogRequest(kubeconfigRaw, namespace, podName, container, tailLines, timestamps, false, maxLogBytes)
	if err != nil {
		return "", false, err
	}
	reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	code, body, reqErr := doK8sRequestCustom(reqCtx, client, cfg, http.MethodGet, logPath, "", "text/plain, */*", nil)
	if reqErr != nil {
		return "", false, reqErr
	}
	if code < 200 || code >= 300 {
		return "", false, fmt.Errorf("fetch pod log returned HTTP %d: %s", code, k8sErrorSnippet(body))
	}
	return string(body), len(body) >= maxLogBytes, nil
}

// OpenKubernetesPodLogStream opens a live follow stream for a Pod container's stdout/stderr logs.
// The caller is responsible for closing the returned ReadCloser.
func OpenKubernetesPodLogStream(ctx context.Context, kubeconfigRaw, namespace, podName, container string, tailLines int, timestamps bool) (io.ReadCloser, error) {
	client, cfg, logPath, err := prepareKubernetesPodLogRequest(kubeconfigRaw, namespace, podName, container, tailLines, timestamps, true, 0)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, cfg.Server+logPath, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "text/plain, */*")
	if cfg.BearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+cfg.BearerToken)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
		_ = resp.Body.Close()
		return nil, fmt.Errorf("stream pod log returned HTTP %d: %s", resp.StatusCode, k8sErrorSnippet(body))
	}
	return resp.Body, nil
}

func patchKubernetesDeployment(ctx context.Context, kubeconfigRaw, namespace, deploymentName string, patchBody any) error {
	client, cfg, err := newK8sClient(kubeconfigRaw)
	if err != nil {
		return err
	}
	ns := sanitizeRFC1123Label(namespace)
	deployName := sanitizeRFC1123Label(deploymentName)
	if ns == "" || deployName == "" {
		return fmt.Errorf("invalid namespace or deployment name")
	}
	reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	depPath := "/apis/apps/v1/namespaces/" + url.PathEscape(ns) + "/deployments/" + url.PathEscape(deployName)
	code, body, reqErr := doK8sRequestCustom(reqCtx, client, cfg, http.MethodPatch, depPath, "application/strategic-merge-patch+json", "application/json", patchBody)
	if reqErr != nil {
		return reqErr
	}
	if code < 200 || code >= 300 {
		return fmt.Errorf("patch deployment returned HTTP %d: %s", code, k8sErrorSnippet(body))
	}
	return nil
}

// RestartKubernetesDeployment triggers a rolling restart by bumping saillet.io/restarted-at annotation.
func RestartKubernetesDeployment(ctx context.Context, kubeconfigRaw, namespace, deploymentName string) error {
	patch := map[string]any{
		"spec": map[string]any{
			"template": map[string]any{
				"metadata": map[string]any{
					"annotations": map[string]string{
						"saillet.io/restarted-at": time.Now().UTC().Format(time.RFC3339),
					},
				},
			},
		},
	}
	return patchKubernetesDeployment(ctx, kubeconfigRaw, namespace, deploymentName, patch)
}

// ScaleKubernetesDeployment adjusts replica count (0..20) on a live Deployment.
func ScaleKubernetesDeployment(ctx context.Context, kubeconfigRaw, namespace, deploymentName string, replicas int32) error {
	if replicas < 0 || replicas > 20 {
		return fmt.Errorf("replicas must be between 0 and 20")
	}
	patch := map[string]any{
		"spec": map[string]any{
			"replicas": replicas,
		},
	}
	return patchKubernetesDeployment(ctx, kubeconfigRaw, namespace, deploymentName, patch)
}
