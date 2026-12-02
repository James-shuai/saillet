package application

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"saillet/internal/domain"
)

const (
	BootstrapModeK3sNative = "k3s_native"
	BootstrapModeK3sDocker = "k3s_docker"
	BootstrapModeKubeadm   = "kubeadm"

	BootstrapMirrorCN       = "cn"
	BootstrapMirrorOfficial = "official"

	DefaultK3sImageOfficial = "rancher/k3s:v1.31.4-k3s1"
	DefaultK3sImageCN       = "docker.1ms.run/rancher/k3s:v1.31.4-k3s1"
	DefaultKubeadmPodCIDR   = "10.244.0.0/16"
)

var (
	bootstrapNodeNamePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}$`)
	containerImagePattern    = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:/@-]{0,254}$`)
)

// SaveClusterJoinConfigInput configures encrypted worker join credentials on a Kubernetes cluster.
type SaveClusterJoinConfigInput struct {
	ClusterID   string `json:"cluster_id"`
	Method      string `json:"method"`
	MasterURL   string `json:"master_url"`
	JoinToken   string `json:"join_token"`
	CACertHash  string `json:"ca_cert_hash"`
	JoinCommand string `json:"join_command"`
}

// SaveClusterJoinConfigResult summarizes the saved cluster join metadata (never echoing secrets).
type SaveClusterJoinConfigResult struct {
	ClusterID       string `json:"cluster_id"`
	BootstrapMethod string `json:"bootstrap_method"`
	HasJoinConfig   bool   `json:"has_join_config"`
	MasterURL       string `json:"master_url"`
}

// ClusterBootstrapReportInput receives control-plane kubeconfig and join credentials from an enrolled agent.
type ClusterBootstrapReportInput struct {
	ClusterID       string `json:"cluster_id"`
	APIEndpoint     string `json:"api_endpoint"`
	Kubeconfig      string `json:"kubeconfig"`
	BootstrapMethod string `json:"bootstrap_method"`
	JoinToken       string `json:"join_token,omitempty"`
	CACertHash      string `json:"ca_cert_hash,omitempty"`
	JoinCommand     string `json:"join_command,omitempty"`
	K8sVersion      string `json:"k8s_version,omitempty"`
	CNI             string `json:"cni,omitempty"`
}

// ClusterBootstrapReportResult returns updated cluster status after an agent reports bootstrap completion.
type ClusterBootstrapReportResult struct {
	ClusterID     string `json:"cluster_id"`
	Status        string `json:"status"`
	InstallStage  string `json:"install_stage"`
	HasJoinConfig bool   `json:"has_join_config"`
}

// GenerateBootstrapCommandInput specifies parameters for generating a one-click Linux host bootstrap script.
type GenerateBootstrapCommandInput struct {
	ClusterID       string `json:"cluster_id"`
	Role            string `json:"role"`
	Mode            string `json:"mode"`
	Mirror          string `json:"mirror"`
	NodeName        string `json:"node_name"`
	Architecture    string `json:"architecture"`
	ExistingCluster bool   `json:"existing_cluster"`
	PodCIDR         string `json:"pod_cidr"`
	K3sImage        string `json:"k3s_image"`
	CreatedBy       string `json:"created_by"`
	PublicURL       string `json:"public_url"`
	AgentEndpoint   string `json:"agent_endpoint"`
	AgentCAPEM      string `json:"agent_ca_pem"`
	ServerCAPEM     string `json:"server_ca_pem"`
}

// BootstrapEnrollmentInfo carries non-secret enrollment metadata alongside the generated command.
type BootstrapEnrollmentInfo struct {
	ID            string    `json:"id"`
	EnrollmentID  string    `json:"enrollment_id"`
	ClusterID     string    `json:"cluster_id"`
	NodeID        string    `json:"node_id"`
	Purpose       string    `json:"purpose"`
	ExpiresAt     time.Time `json:"expires_at"`
	AgentCAPEM    string    `json:"agent_ca_pem,omitempty"`
	ServerCAPEM   string    `json:"server_ca_pem,omitempty"`
	AgentEndpoint string    `json:"agent_endpoint,omitempty"`
}

// BootstrapCommandResult contains the pending node, single-use enrollment token, and shell script.
type BootstrapCommandResult struct {
	ClusterID       string                   `json:"cluster_id"`
	Node            domain.ClusterNode       `json:"node"`
	Enrollment      *BootstrapEnrollmentInfo `json:"enrollment"`
	BootstrapToken  string                   `json:"bootstrap_token,omitempty"`
	ExpiresAt       time.Time                `json:"expires_at"`
	Role            string                   `json:"role"`
	Mode            string                   `json:"mode"`
	Mirror          string                   `json:"mirror"`
	ExistingCluster bool                     `json:"existing_cluster"`
	HasJoinConfig   bool                     `json:"has_join_config"`
	AgentEndpoint   string                   `json:"agent_endpoint"`
	Command         string                   `json:"command"`
	Notes           []string                 `json:"notes"`
}

// ValidateBootstrapMethod validates an optional or required Kubernetes bootstrap mode.
func ValidateBootstrapMethod(raw string, allowEmpty bool) (string, error) {
	mode := strings.TrimSpace(raw)
	if mode == "" {
		if allowEmpty {
			return "", nil
		}
		return "", clusterError("VALIDATION_FAILED", "集群引导方式必须为 k3s_native、k3s_docker 或 kubeadm")
	}
	switch mode {
	case BootstrapModeK3sNative, BootstrapModeK3sDocker, BootstrapModeKubeadm:
		return mode, nil
	default:
		return "", clusterError("VALIDATION_FAILED", "集群引导方式必须为 k3s_native、k3s_docker 或 kubeadm")
	}
}

func parseJoinCommandFields(joinCmd string) (masterURL, joinToken, caCertHash string, err error) {
	if len(joinCmd) > 4096 || containsShellMetacharacters(joinCmd) {
		return "", "", "", clusterError("VALIDATION_FAILED", "join_command 不能超过 4096 字符且禁止包含 shell 控制字符")
	}
	tokens := strings.Fields(joinCmd)
	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		switch {
		case tok == "join" && i+1 < len(tokens) && !strings.HasPrefix(tokens[i+1], "-"):
			candidate := tokens[i+1]
			if !strings.Contains(candidate, "://") {
				candidate = "https://" + candidate
			}
			if masterURL == "" {
				masterURL = candidate
			}
		case strings.HasPrefix(tok, "https://"):
			if masterURL == "" {
				masterURL = tok
			}
		case strings.HasPrefix(tok, "K3S_URL="):
			if masterURL == "" {
				masterURL = strings.Trim(strings.TrimPrefix(tok, "K3S_URL="), `"'`)
			}
		case tok == "--token" && i+1 < len(tokens):
			if joinToken == "" {
				joinToken = tokens[i+1]
			}
			i++
		case strings.HasPrefix(tok, "--token="):
			if joinToken == "" {
				joinToken = strings.TrimPrefix(tok, "--token=")
			}
		case strings.HasPrefix(tok, "K3S_TOKEN="):
			if joinToken == "" {
				joinToken = strings.Trim(strings.TrimPrefix(tok, "K3S_TOKEN="), `"'`)
			}
		case tok == "--discovery-token-ca-cert-hash" && i+1 < len(tokens):
			if caCertHash == "" {
				caCertHash = tokens[i+1]
			}
			i++
		case strings.HasPrefix(tok, "--discovery-token-ca-cert-hash="):
			if caCertHash == "" {
				caCertHash = strings.TrimPrefix(tok, "--discovery-token-ca-cert-hash=")
			}
		}
	}
	if masterURL != "" {
		validated, valErr := ValidateClusterAPIEndpoint(masterURL)
		if valErr != nil {
			return "", "", "", valErr
		}
		masterURL = validated
	}
	return masterURL, joinToken, caCertHash, nil
}

func normalizeAndValidateJoinConfig(method, masterURL, joinToken, caCertHash, joinCommand string) (domain.ClusterJoinConfig, error) {
	validMethod, err := ValidateBootstrapMethod(method, false)
	if err != nil {
		return domain.ClusterJoinConfig{}, err
	}
	masterURL = strings.TrimSpace(masterURL)
	joinToken = strings.TrimSpace(joinToken)
	caCertHash = strings.TrimSpace(caCertHash)
	joinCommand = strings.TrimSpace(joinCommand)

	if len(joinToken) > 1024 || containsShellMetacharacters(joinToken) {
		return domain.ClusterJoinConfig{}, clusterError("VALIDATION_FAILED", "join_token 格式无效")
	}
	if len(caCertHash) > 256 || containsShellMetacharacters(caCertHash) || strings.ContainsAny(caCertHash, " \t") {
		return domain.ClusterJoinConfig{}, clusterError("VALIDATION_FAILED", "ca_cert_hash 格式无效")
	}
	if joinCommand != "" {
		derivedURL, derivedTok, derivedHash, parseErr := parseJoinCommandFields(joinCommand)
		if parseErr != nil {
			return domain.ClusterJoinConfig{}, parseErr
		}
		if masterURL == "" && derivedURL != "" {
			masterURL = derivedURL
		}
		if joinToken == "" && derivedTok != "" {
			joinToken = derivedTok
		}
		if caCertHash == "" && derivedHash != "" {
			caCertHash = derivedHash
		}
	}
	if masterURL != "" {
		validated, valErr := ValidateClusterAPIEndpoint(masterURL)
		if valErr != nil {
			return domain.ClusterJoinConfig{}, valErr
		}
		masterURL = validated
	}
	if joinCommand == "" && (masterURL == "" || joinToken == "") {
		return domain.ClusterJoinConfig{}, clusterError("VALIDATION_FAILED", "必须提供 join_command，或同时提供 master_url 与 join_token")
	}
	if validMethod == BootstrapModeKubeadm && joinCommand == "" && masterURL != "" && joinToken != "" {
		if parsed, parseErr := url.Parse(masterURL); parseErr == nil && parsed.Host != "" {
			if caCertHash != "" {
				joinCommand = fmt.Sprintf("kubeadm join %s --token %s --discovery-token-ca-cert-hash %s", parsed.Host, joinToken, caCertHash)
			} else {
				joinCommand = fmt.Sprintf("kubeadm join %s --token %s --discovery-token-unsafe-skip-ca-verification", parsed.Host, joinToken)
			}
		}
	}
	return domain.ClusterJoinConfig{
		Method:      validMethod,
		MasterURL:   masterURL,
		JoinToken:   joinToken,
		CACertHash:  caCertHash,
		JoinCommand: joinCommand,
	}, nil
}

func sealClusterJoinConfig(keyring *SecretKeyring, cluster domain.Cluster, cfg domain.ClusterJoinConfig) (SecretEnvelope, error) {
	if keyring == nil {
		return SecretEnvelope{}, clusterError("SECRET_VAULT_UNAVAILABLE", "主密钥库未配置，无法加密存储集群加入凭证")
	}
	encoded, err := json.Marshal(cfg)
	if err != nil {
		return SecretEnvelope{}, clusterError("VALIDATION_FAILED", "加入凭证序列化失败")
	}
	env, err := keyring.Seal(cluster.ProjectID, cluster.ID, "cluster:join_config", 1, SecretValue{
		Username: cfg.Method,
		Secret:   string(encoded),
	})
	if err != nil {
		return SecretEnvelope{}, clusterError("SECRET_VAULT_UNAVAILABLE", "集群加入凭证加密失败")
	}
	return env, nil
}

// SaveClusterJoinConfig validates and seals worker join credentials onto an existing Kubernetes cluster.
func SaveClusterJoinConfig(tx *gorm.DB, keyring *SecretKeyring, in SaveClusterJoinConfigInput) (*SaveClusterJoinConfigResult, error) {
	if !validUUID(in.ClusterID) {
		return nil, clusterError("VALIDATION_FAILED", "集群 ID 无效")
	}
	if keyring == nil {
		return nil, clusterError("SECRET_VAULT_UNAVAILABLE", "主密钥库未配置，无法加密存储集群加入凭证")
	}
	var cluster domain.Cluster
	if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&cluster, "id = ?", in.ClusterID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, clusterError("NOT_FOUND", "集群不存在")
		}
		return nil, err
	}
	if cluster.RuntimeKind != "kubernetes" {
		return nil, clusterError("VALIDATION_FAILED", "仅 Kubernetes 集群支持配置加入凭证")
	}
	method := strings.TrimSpace(in.Method)
	if method == "" {
		method = cluster.BootstrapMethod
	}
	cfg, err := normalizeAndValidateJoinConfig(method, in.MasterURL, in.JoinToken, in.CACertHash, in.JoinCommand)
	if err != nil {
		return nil, err
	}
	env, err := sealClusterJoinConfig(keyring, cluster, cfg)
	if err != nil {
		return nil, err
	}
	now, err := pipelineDBNow(tx)
	if err != nil {
		return nil, err
	}
	updates := map[string]any{
		"bootstrap_method": cfg.Method,
		"join_key_version": env.KeyVersion,
		"join_nonce":       env.Nonce,
		"join_ciphertext":  env.Ciphertext,
		"revision":         gorm.Expr("revision + 1"),
		"updated_at":       now,
	}
	if cluster.APIEndpoint == "" && cfg.MasterURL != "" {
		updates["api_endpoint"] = cfg.MasterURL
	}
	if err := tx.Model(&domain.Cluster{}).Where("id = ?", cluster.ID).Updates(updates).Error; err != nil {
		return nil, err
	}
	return &SaveClusterJoinConfigResult{
		ClusterID:       cluster.ID,
		BootstrapMethod: cfg.Method,
		HasJoinConfig:   true,
		MasterURL:       cfg.MasterURL,
	}, nil
}

// DecryptClusterJoinConfig decrypts stored worker join credentials for internal control-plane/agent use.
func DecryptClusterJoinConfig(db *gorm.DB, keyring *SecretKeyring, clusterID string) (*domain.Cluster, *domain.ClusterJoinConfig, error) {
	if !validUUID(clusterID) {
		return nil, nil, clusterError("VALIDATION_FAILED", "集群 ID 无效")
	}
	if keyring == nil {
		return nil, nil, clusterError("SECRET_VAULT_UNAVAILABLE", "主密钥库未配置，无法读取集群加入凭证")
	}
	var cluster domain.Cluster
	if err := db.First(&cluster, "id = ?", clusterID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil, clusterError("NOT_FOUND", "集群不存在")
		}
		return nil, nil, err
	}
	if len(cluster.JoinCiphertext) == 0 {
		return nil, nil, clusterError("NOT_FOUND", "集群尚未配置节点加入凭证")
	}
	val, err := keyring.Open(cluster.ProjectID, cluster.ID, "cluster:join_config", 1, SecretEnvelope{
		KeyVersion: cluster.JoinKeyVersion,
		Nonce:      cluster.JoinNonce,
		Ciphertext: cluster.JoinCiphertext,
	})
	if err != nil {
		return nil, nil, clusterError("SECRET_VAULT_UNAVAILABLE", "集群加入凭证解密失败")
	}
	var cfg domain.ClusterJoinConfig
	if err := json.Unmarshal([]byte(val.Secret), &cfg); err != nil {
		return nil, nil, clusterError("SECRET_VAULT_UNAVAILABLE", "集群加入凭证格式损坏")
	}
	if cfg.Method == "" {
		cfg.Method = cluster.BootstrapMethod
	}
	if cfg.MasterURL == "" {
		cfg.MasterURL = cluster.APIEndpoint
	}
	cluster.HasJoinConfig = true
	return &cluster, &cfg, nil
}

// ReportClusterBootstrap verifies peer cluster ownership and persists kubeconfig, join credentials,
// and cluster readiness metadata reported by an enrolled control-plane agent over mTLS.
func ReportClusterBootstrap(tx *gorm.DB, keyring *SecretKeyring, node *domain.ClusterNode, in ClusterBootstrapReportInput) (*ClusterBootstrapReportResult, error) {
	if node == nil || !validUUID(in.ClusterID) {
		return nil, agentError("VALIDATION_FAILED", "集群或节点身份无效")
	}
	if node.ClusterID != in.ClusterID {
		return nil, agentError("FORBIDDEN", "节点证书不属于目标集群")
	}
	if keyring == nil {
		return nil, clusterError("SECRET_VAULT_UNAVAILABLE", "主密钥库未配置，无法保存集群引导凭证")
	}
	var cluster domain.Cluster
	if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&cluster, "id = ?", in.ClusterID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, clusterError("NOT_FOUND", "集群不存在")
		}
		return nil, err
	}
	if cluster.RuntimeKind != "kubernetes" {
		return nil, clusterError("VALIDATION_FAILED", "仅 Kubernetes 集群支持引导上报")
	}
	method := strings.TrimSpace(in.BootstrapMethod)
	if method == "" {
		method = cluster.BootstrapMethod
	}
	validMethod, err := ValidateBootstrapMethod(method, false)
	if err != nil {
		return nil, err
	}

	endpoint := strings.TrimSpace(in.APIEndpoint)
	if endpoint != "" {
		validated, valErr := ValidateClusterAPIEndpoint(endpoint)
		if valErr != nil {
			return nil, valErr
		}
		endpoint = validated
	}
	kubeRaw := strings.TrimSpace(in.Kubeconfig)
	var kubeEnv *SecretEnvelope
	if kubeRaw != "" {
		kubeServer, valErr := ValidateKubeconfigText(kubeRaw)
		if valErr != nil {
			return nil, valErr
		}
		if endpoint == "" {
			endpoint = kubeServer
		}
		sealed, sealErr := keyring.Seal(cluster.ProjectID, cluster.ID, "cluster:kubeconfig", 1, SecretValue{
			Username: "kubeconfig",
			Secret:   kubeRaw,
		})
		if sealErr != nil {
			return nil, clusterError("SECRET_VAULT_UNAVAILABLE", "kubeconfig 加密失败")
		}
		kubeEnv = &sealed
	}
	if endpoint == "" {
		endpoint = cluster.APIEndpoint
	}
	if endpoint == "" && kubeEnv == nil {
		return nil, clusterError("VALIDATION_FAILED", "必须提供有效的 api_endpoint 或 kubeconfig")
	}

	now, err := pipelineDBNow(tx)
	if err != nil {
		return nil, err
	}
	updates := map[string]any{
		"bootstrap_method": validMethod,
		"status":           "ready",
		"install_stage":    "succeeded",
		"revision":         gorm.Expr("revision + 1"),
		"updated_at":       now,
	}
	if endpoint != "" {
		updates["api_endpoint"] = endpoint
	}
	if kubeEnv != nil {
		updates["kubeconfig_key_version"] = kubeEnv.KeyVersion
		updates["kubeconfig_nonce"] = kubeEnv.Nonce
		updates["kubeconfig_ciphertext"] = kubeEnv.Ciphertext
	}

	hasJoinConfig := len(cluster.JoinCiphertext) > 0
	if strings.TrimSpace(in.JoinToken) != "" || strings.TrimSpace(in.JoinCommand) != "" {
		joinCfg, joinErr := normalizeAndValidateJoinConfig(validMethod, endpoint, in.JoinToken, in.CACertHash, in.JoinCommand)
		if joinErr != nil {
			return nil, joinErr
		}
		joinEnv, sealErr := sealClusterJoinConfig(keyring, cluster, joinCfg)
		if sealErr != nil {
			return nil, sealErr
		}
		updates["join_key_version"] = joinEnv.KeyVersion
		updates["join_nonce"] = joinEnv.Nonce
		updates["join_ciphertext"] = joinEnv.Ciphertext
		if endpoint == "" && joinCfg.MasterURL != "" {
			updates["api_endpoint"] = joinCfg.MasterURL
		}
		hasJoinConfig = true
	}

	if err := tx.Model(&domain.Cluster{}).Where("id = ?", cluster.ID).Updates(updates).Error; err != nil {
		return nil, err
	}

	k8sVersion := strings.TrimSpace(in.K8sVersion)
	cni := strings.TrimSpace(in.CNI)
	if len(k8sVersion) > 64 || len(cni) > 64 {
		return nil, clusterError("VALIDATION_FAILED", "集群能力字段长度超限")
	}
	if k8sVersion != "" || cni != "" {
		var existingCap domain.ClusterCapability
		capErr := tx.First(&existingCap, "cluster_id = ?", cluster.ID).Error
		if errors.Is(capErr, gorm.ErrRecordNotFound) {
			capRecord := domain.ClusterCapability{
				ClusterID:            cluster.ID,
				K8sVersion:           k8sVersion,
				CNI:                  cni,
				HostMetricsAvailable: true,
				ExecSupported:        true,
				DetectedAt:           now,
			}
			if err := tx.Create(&capRecord).Error; err != nil {
				return nil, err
			}
		} else if capErr != nil {
			return nil, capErr
		} else {
			capUpdates := map[string]any{
				"host_metrics_available": true,
				"exec_supported":         true,
				"detected_at":            now,
			}
			if k8sVersion != "" {
				capUpdates["k8s_version"] = k8sVersion
			}
			if cni != "" {
				capUpdates["cni"] = cni
			}
			if err := tx.Model(&domain.ClusterCapability{}).Where("cluster_id = ?", cluster.ID).Updates(capUpdates).Error; err != nil {
				return nil, err
			}
		}
	}

	return &ClusterBootstrapReportResult{
		ClusterID:     cluster.ID,
		Status:        "ready",
		InstallStage:  "succeeded",
		HasJoinConfig: hasJoinConfig,
	}, nil
}

// GenerateClusterBootstrapCommand validates options, upserts a pending node + fresh bootstrap token,
// and generates a copy-pasteable shell bootstrap command for Plan A/B/C.
func GenerateClusterBootstrapCommand(tx *gorm.DB, in GenerateBootstrapCommandInput) (*BootstrapCommandResult, error) {
	if !validUUID(in.ClusterID) || !validUUID(in.CreatedBy) {
		return nil, clusterError("VALIDATION_FAILED", "集群 ID 或操作人无效")
	}
	var cluster domain.Cluster
	if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&cluster, "id = ?", in.ClusterID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, clusterError("NOT_FOUND", "集群不存在")
		}
		return nil, err
	}
	if cluster.RuntimeKind != "kubernetes" {
		return nil, clusterError("VALIDATION_FAILED", "仅 Kubernetes 集群支持生成引导脚本")
	}

	in.Role = strings.TrimSpace(in.Role)
	if in.Role != "control_plane" && in.Role != "worker" {
		return nil, clusterError("VALIDATION_FAILED", "节点角色必须为 control_plane 或 worker")
	}

	mode := strings.TrimSpace(in.Mode)
	if mode == "" {
		mode = cluster.BootstrapMethod
	}
	validMode, err := ValidateBootstrapMethod(mode, false)
	if err != nil {
		return nil, err
	}
	in.Mode = validMode

	in.Mirror = strings.TrimSpace(in.Mirror)
	if in.Mirror == "" {
		in.Mirror = BootstrapMirrorCN
	}
	if in.Mirror != BootstrapMirrorCN && in.Mirror != BootstrapMirrorOfficial {
		return nil, clusterError("VALIDATION_FAILED", "镜像源必须为 cn 或 official")
	}

	in.Architecture = strings.TrimSpace(in.Architecture)
	if in.Architecture == "" {
		in.Architecture = "amd64"
	}
	if in.Architecture != "amd64" && in.Architecture != "arm64" {
		return nil, clusterError("VALIDATION_FAILED", "节点架构仅支持 amd64 或 arm64")
	}

	in.PodCIDR = strings.TrimSpace(in.PodCIDR)
	if in.PodCIDR == "" && in.Mode == BootstrapModeKubeadm {
		in.PodCIDR = DefaultKubeadmPodCIDR
	}
	if in.PodCIDR != "" {
		if containsShellMetacharacters(in.PodCIDR) {
			return nil, clusterError("VALIDATION_FAILED", "pod_cidr 格式无效")
		}
		if _, _, cidrErr := net.ParseCIDR(in.PodCIDR); cidrErr != nil {
			return nil, clusterError("VALIDATION_FAILED", "pod_cidr 必须为有效的 CIDR 网段")
		}
	}

	in.K3sImage = strings.TrimSpace(in.K3sImage)
	if in.K3sImage == "" {
		if in.Mirror == BootstrapMirrorCN {
			in.K3sImage = DefaultK3sImageCN
		} else {
			in.K3sImage = DefaultK3sImageOfficial
		}
	} else if containsShellMetacharacters(in.K3sImage) || strings.Contains(in.K3sImage, "..") || !containerImagePattern.MatchString(in.K3sImage) {
		return nil, clusterError("VALIDATION_FAILED", "k3s_image 镜像地址格式无效")
	}

	now, err := pipelineDBNow(tx)
	if err != nil {
		return nil, err
	}

	in.NodeName = strings.TrimSpace(in.NodeName)
	var targetNodeID string
	if in.NodeName == "" {
		prefix := "worker"
		if in.Role == "control_plane" {
			prefix = "cp"
		}
		in.NodeName, err = nextAvailableBootstrapNodeName(tx, cluster.ID, prefix)
		if err != nil {
			return nil, err
		}
	} else {
		if !bootstrapNodeNamePattern.MatchString(in.NodeName) || containsShellMetacharacters(in.NodeName) {
			return nil, clusterError("VALIDATION_FAILED", "node_name 仅允许字母、数字、点、下划线和连字符，长度 1–63")
		}
		var existing domain.ClusterNode
		findErr := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&existing, "cluster_id = ? AND name = ?", cluster.ID, in.NodeName).Error
		if findErr == nil {
			if existing.Status != "pending" || existing.RevokedAt != nil {
				return nil, clusterError("OPERATION_CONFLICT", "同集群内节点名称已存在且已完成注册或已吊销")
			}
			if existing.Role != in.Role {
				return nil, clusterError("VALIDATION_FAILED", "同集群内同名待注册节点角色不匹配")
			}
			if existing.Architecture != in.Architecture {
				if upErr := tx.Model(&existing).Updates(map[string]any{
					"architecture": in.Architecture,
					"updated_at":   now,
				}).Error; upErr != nil {
					return nil, upErr
				}
			}
			targetNodeID = existing.ID
		} else if !errors.Is(findErr, gorm.ErrRecordNotFound) {
			return nil, findErr
		}
	}

	enrRes, err := CreateNodeEnrollment(tx, CreateNodeEnrollmentInput{
		ClusterID:    cluster.ID,
		NodeID:       targetNodeID,
		Name:         in.NodeName,
		Role:         in.Role,
		Architecture: in.Architecture,
		OS:           "linux",
		CreatedBy:    in.CreatedBy,
	})
	if err != nil {
		return nil, err
	}

	hasJoinConfig := len(cluster.JoinCiphertext) > 0
	in.AgentEndpoint = strings.TrimSpace(in.AgentEndpoint)
	in.PublicURL = strings.TrimRight(strings.TrimSpace(in.PublicURL), "/")
	in.ServerCAPEM = strings.TrimSpace(in.ServerCAPEM)
	in.AgentCAPEM = strings.TrimSpace(in.AgentCAPEM)

	command := buildClusterBootstrapScript(in, enrRes.Node, enrRes.BootstrapToken)
	notes := buildBootstrapNotes(in, hasJoinConfig)

	return &BootstrapCommandResult{
		ClusterID: cluster.ID,
		Node:      enrRes.Node,
		Enrollment: &BootstrapEnrollmentInfo{
			ID:            enrRes.EnrollmentID,
			EnrollmentID:  enrRes.EnrollmentID,
			ClusterID:     cluster.ID,
			NodeID:        enrRes.Node.ID,
			Purpose:       enrRes.Purpose,
			ExpiresAt:     enrRes.ExpiresAt,
			AgentCAPEM:    in.AgentCAPEM,
			ServerCAPEM:   in.ServerCAPEM,
			AgentEndpoint: in.AgentEndpoint,
		},
		BootstrapToken:  enrRes.BootstrapToken,
		ExpiresAt:       enrRes.ExpiresAt,
		Role:            in.Role,
		Mode:            in.Mode,
		Mirror:          in.Mirror,
		ExistingCluster: in.ExistingCluster,
		HasJoinConfig:   hasJoinConfig,
		AgentEndpoint:   in.AgentEndpoint,
		Command:         command,
		Notes:           notes,
	}, nil
}

func nextAvailableBootstrapNodeName(tx *gorm.DB, clusterID, prefix string) (string, error) {
	var existing []string
	if err := tx.Model(&domain.ClusterNode{}).Where("cluster_id = ?", clusterID).Pluck("name", &existing).Error; err != nil {
		return "", err
	}
	used := make(map[string]bool, len(existing))
	for _, n := range existing {
		used[n] = true
	}
	for seq := 1; seq <= len(existing)+100; seq++ {
		candidate := prefix + "-" + strconv.Itoa(seq)
		if !used[candidate] {
			return candidate, nil
		}
	}
	return prefix + "-" + strconv.FormatInt(time.Now().UTC().Unix(), 10), nil
}

func buildBootstrapNotes(in GenerateBootstrapCommandInput, hasJoinConfig bool) []string {
	notes := []string{
		"Bootstrap token expires in 15 minutes and is single-use.",
	}
	if in.AgentEndpoint == "" {
		notes = append(notes, "SAILLET_AGENT_ADDR / SAILLET_AGENT_PUBLIC_URL is not configured; export SAILLET_AGENT_ENDPOINT=https://<server-ip>:8444 before running.")
	}
	if in.ServerCAPEM == "" {
		notes = append(notes, "Server TLS CA PEM is unavailable; place /etc/saillet-agent/server-ca.crt on the target node before running.")
	}
	if in.Role == "worker" && !hasJoinConfig {
		notes = append(notes, "Cluster join credentials are not stored yet; run the control-plane command (or save join-config) so fetch-join-config succeeds.")
	}
	return notes
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func buildClusterBootstrapScript(in GenerateBootstrapCommandInput, node domain.ClusterNode, token string) string {
	var lines []string
	lines = append(lines, buildScriptHeader(in.Mode == BootstrapModeK3sDocker)...)

	if in.Mode == BootstrapModeKubeadm && !(in.Role == "control_plane" && in.ExistingCluster) {
		lines = append(lines, buildKubeadmHostPrepLines(in.Mirror, in.Role == "control_plane")...)
	}

	switch in.Mode {
	case BootstrapModeK3sNative:
		if in.Role == "control_plane" {
			lines = append(lines, buildK3sNativeControlPlaneLines(in, node, token)...)
		} else {
			lines = append(lines, buildAgentInstallEnrollLines(in, node, token)...)
			lines = append(lines, buildFetchJoinConfigLines(false)...)
			lines = append(lines, buildK3sNativeWorkerInstallLines(in.Mirror, node.Name)...)
		}
	case BootstrapModeK3sDocker:
		if in.Role == "control_plane" {
			lines = append(lines, buildK3sDockerControlPlaneLines(in, node, token)...)
		} else {
			lines = append(lines, buildAgentInstallEnrollLines(in, node, token)...)
			lines = append(lines, buildFetchJoinConfigLines(false)...)
			lines = append(lines, buildK3sDockerWorkerLines(in.K3sImage, node.Name)...)
		}
	case BootstrapModeKubeadm:
		if in.Role == "control_plane" {
			lines = append(lines, buildKubeadmControlPlaneLines(in, node, token)...)
		} else {
			lines = append(lines, buildAgentInstallEnrollLines(in, node, token)...)
			lines = append(lines, buildFetchJoinConfigLines(true)...)
			lines = append(lines, buildKubeadmWorkerJoinLines(node.Name)...)
		}
	}

	lines = append(lines, buildAgentSystemdLines()...)
	return strings.Join(lines, "\n")
}

func buildScriptHeader(requireDocker bool) []string {
	lines := []string{
		"#!/usr/bin/env sh",
		"set -eu",
		`if [ "$(id -u)" -ne 0 ]; then echo "Please run as root (sudo)" >&2; exit 1; fi`,
	}
	if requireDocker {
		lines = append(lines, `command -v docker >/dev/null 2>&1 || { echo "Docker is required for k3s_docker mode" >&2; exit 1; }`)
	}
	lines = append(lines,
		`HOST_IP="${SAILLET_NODE_IP:-$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") {print $(i+1); exit}}' || hostname -I 2>/dev/null | awk '{print $1}')}"`,
		`[ -n "${HOST_IP:-}" ] || { echo "Unable to detect node IP; set SAILLET_NODE_IP=<ip>" >&2; exit 1; }`,
	)
	return lines
}

func buildAgentInstallEnrollLines(in GenerateBootstrapCommandInput, node domain.ClusterNode, token string) []string {
	endpointExpr := shellQuote(in.AgentEndpoint)
	if in.AgentEndpoint == "" {
		endpointExpr = `"${SAILLET_AGENT_ENDPOINT:?SAILLET_AGENT_ENDPOINT must be set}"`
	}
	lines := []string{
		"mkdir -p /etc/saillet-agent /var/lib/saillet-agent",
		fmt.Sprintf("AGENT_ENDPOINT=%s", endpointExpr),
	}
	if in.ServerCAPEM != "" {
		lines = append(lines,
			"cat <<'EOF' > /etc/saillet-agent/server-ca.crt",
			in.ServerCAPEM,
			"EOF",
		)
	} else {
		lines = append(lines, `[ -f /etc/saillet-agent/server-ca.crt ] || { echo "Place server TLS CA PEM at /etc/saillet-agent/server-ca.crt" >&2; exit 1; }`)
	}
	if in.PublicURL != "" {
		downloadURL := in.PublicURL + "/downloads/saillet-agent"
		if strings.HasPrefix(downloadURL, "https://") && in.ServerCAPEM != "" {
			lines = append(lines, fmt.Sprintf(`if ! command -v saillet-agent >/dev/null 2>&1; then curl -fsSL --cacert /etc/saillet-agent/server-ca.crt %s -o /usr/local/bin/saillet-agent && chmod +x /usr/local/bin/saillet-agent; fi`, shellQuote(downloadURL)))
		} else {
			lines = append(lines, fmt.Sprintf(`if ! command -v saillet-agent >/dev/null 2>&1; then curl -fsSL %s -o /usr/local/bin/saillet-agent && chmod +x /usr/local/bin/saillet-agent; fi`, shellQuote(downloadURL)))
		}
	} else {
		lines = append(lines, `command -v saillet-agent >/dev/null 2>&1 || { echo "Install saillet-agent to /usr/local/bin/saillet-agent first" >&2; exit 1; }`)
	}

	lines = append(lines,
		"cat <<EOF > /etc/saillet-agent/agent.json",
		"{",
		`  "server_origin": "${AGENT_ENDPOINT}",`,
		`  "server_ca_file": "/etc/saillet-agent/server-ca.crt",`,
		`  "client_cert_file": "/etc/saillet-agent/agent.crt",`,
		`  "client_key_file": "/etc/saillet-agent/agent.key",`,
		`  "state_dir": "/var/lib/saillet-agent",`,
		fmt.Sprintf(`  "cluster_id": %q,`, node.ClusterID),
		fmt.Sprintf(`  "node_id": %q,`, node.ID),
		fmt.Sprintf(`  "role": %q,`, node.Role),
		fmt.Sprintf(`  "os": %q,`, node.OS),
		fmt.Sprintf(`  "architecture": %q`, node.Architecture),
		"}",
		"EOF",
		"chmod 600 /etc/saillet-agent/agent.json",
		fmt.Sprintf("saillet-agent enroll --config /etc/saillet-agent/agent.json --token %s", shellQuote(token)),
	)
	return lines
}

func buildAgentSystemdLines() []string {
	return []string{
		"if command -v systemctl >/dev/null 2>&1; then",
		"  cat <<'EOF' > /etc/systemd/system/saillet-agent.service",
		"[Unit]",
		"Description=Saillet Node Agent",
		"After=network-online.target",
		"Wants=network-online.target",
		"",
		"[Service]",
		"Type=simple",
		"ExecStart=/usr/local/bin/saillet-agent serve --config /etc/saillet-agent/agent.json",
		"Restart=always",
		"RestartSec=5",
		"",
		"[Install]",
		"WantedBy=multi-user.target",
		"EOF",
		"  systemctl daemon-reload && systemctl enable --now saillet-agent",
		"else",
		"  nohup saillet-agent serve --config /etc/saillet-agent/agent.json >/var/log/saillet-agent.log 2>&1 &",
		"fi",
	}
}

func buildBootstrapReportLines(method string) []string {
	return []string{
		`REPORT_KUBECONFIG="/tmp/saillet-bootstrap-kubeconfig.yaml"`,
		`sed -E "s#https://(127\.0\.0\.1|localhost)(:[0-9]+)?#https://${HOST_IP}\2#g" "$KUBECONFIG_SRC" > "$REPORT_KUBECONFIG"`,
		`chmod 600 "$REPORT_KUBECONFIG"`,
		`API_ENDPOINT="${API_ENDPOINT:-https://${HOST_IP}:6443}"`,
		fmt.Sprintf(
			`saillet-agent bootstrap-report --config /etc/saillet-agent/agent.json --method %s --api-endpoint "$API_ENDPOINT" --kubeconfig-file "$REPORT_KUBECONFIG" --join-token "${JOIN_TOKEN:-}" --join-command "${JOIN_COMMAND:-}" --k8s-version "${K8S_VERSION:-}" --cni "${CNI:-}"`,
			shellQuote(method),
		),
		`rm -f "$REPORT_KUBECONFIG"`,
	}
}

func buildFetchJoinConfigLines(needJoinCommand bool) []string {
	lines := []string{
		`MASTER_URL=""`,
		`JOIN_TOKEN=""`,
		`JOIN_COMMAND=""`,
		`for _i in $(seq 1 30); do`,
		`  if MASTER_URL="$(saillet-agent fetch-join-config --config /etc/saillet-agent/agent.json --field master_url 2>/dev/null)" && [ -n "$MASTER_URL" ]; then`,
		`    break`,
		`  fi`,
		`  sleep 2`,
		`done`,
		`[ -n "$MASTER_URL" ] || { echo "Failed to fetch cluster join config from Saillet control plane" >&2; exit 1; }`,
	}
	if needJoinCommand {
		lines = append(lines,
			`JOIN_COMMAND="$(saillet-agent fetch-join-config --config /etc/saillet-agent/agent.json --field join_command)"`,
			`[ -n "$JOIN_COMMAND" ] || { echo "join_command is empty in cluster join config" >&2; exit 1; }`,
		)
	} else {
		lines = append(lines,
			`JOIN_TOKEN="$(saillet-agent fetch-join-config --config /etc/saillet-agent/agent.json --field join_token)"`,
			`[ -n "$JOIN_TOKEN" ] || { echo "join_token is empty in cluster join config" >&2; exit 1; }`,
		)
	}
	return lines
}

func k3sInstallURL(mirror string) (scriptURL, envPrefix string) {
	if mirror == BootstrapMirrorCN {
		return "https://rancher-mirror.rancher.cn/k3s/k3s-install.sh", "INSTALL_K3S_MIRROR=cn "
	}
	return "https://get.k3s.io", ""
}

func buildK3sNativeControlPlaneLines(in GenerateBootstrapCommandInput, node domain.ClusterNode, token string) []string {
	var lines []string
	if in.ExistingCluster {
		lines = append(lines,
			`KUBECONFIG_SRC=""`,
			`for p in /etc/rancher/k3s/k3s.yaml "${HOME:-/root}/.kube/config" /etc/kubernetes/admin.conf; do`,
			`  if [ -f "$p" ]; then KUBECONFIG_SRC="$p"; break; fi`,
			`done`,
			`[ -n "$KUBECONFIG_SRC" ] || { echo "No existing kubeconfig found (/etc/rancher/k3s/k3s.yaml, ~/.kube/config, /etc/kubernetes/admin.conf)" >&2; exit 1; }`,
			`JOIN_TOKEN=""`,
			`JOIN_COMMAND=""`,
			`if [ -f /var/lib/rancher/k3s/server/node-token ]; then`,
			`  JOIN_TOKEN="$(tr -d '\r\n' < /var/lib/rancher/k3s/server/node-token)"`,
			`elif [ -f /etc/kubernetes/admin.conf ] && command -v kubeadm >/dev/null 2>&1; then`,
			`  JOIN_COMMAND="$(kubeadm token create --print-join-command)"`,
			`fi`,
			`K8S_VERSION="$(k3s --version 2>/dev/null | awk 'NR==1{print $3}' || kubectl --kubeconfig "$KUBECONFIG_SRC" version 2>/dev/null | awk -F': ' '/Server Version/{print $2; exit}' || true)"`,
			`CNI=""`,
		)
	} else {
		scriptURL, envPrefix := k3sInstallURL(in.Mirror)
		lines = append(lines,
			fmt.Sprintf(`curl -sfL %s | %sINSTALL_K3S_EXEC="server --node-name %s --tls-san ${HOST_IP} --write-kubeconfig-mode 644" sh -`,
				shellQuote(scriptURL), envPrefix, node.Name),
			`for _i in $(seq 1 30); do`,
			`  [ -f /etc/rancher/k3s/k3s.yaml ] && [ -f /var/lib/rancher/k3s/server/node-token ] && break`,
			`  sleep 2`,
			`done`,
			`[ -f /etc/rancher/k3s/k3s.yaml ] && [ -f /var/lib/rancher/k3s/server/node-token ] || { echo "Timed out waiting for K3s kubeconfig and node-token" >&2; exit 1; }`,
			`KUBECONFIG_SRC="/etc/rancher/k3s/k3s.yaml"`,
			`JOIN_TOKEN="$(tr -d '\r\n' < /var/lib/rancher/k3s/server/node-token)"`,
			`JOIN_COMMAND=""`,
			`K8S_VERSION="$(k3s --version 2>/dev/null | awk 'NR==1{print $3}' || true)"`,
			`CNI="flannel"`,
		)
	}
	lines = append(lines, `API_ENDPOINT="https://${HOST_IP}:6443"`)
	lines = append(lines, buildAgentInstallEnrollLines(in, node, token)...)
	lines = append(lines, buildBootstrapReportLines(BootstrapModeK3sNative)...)
	return lines
}

func buildK3sNativeWorkerInstallLines(mirror, nodeName string) []string {
	scriptURL, envPrefix := k3sInstallURL(mirror)
	return []string{
		fmt.Sprintf(`curl -sfL %s | %sK3S_URL="$MASTER_URL" K3S_TOKEN="$JOIN_TOKEN" INSTALL_K3S_EXEC="agent --node-name %s" sh -`,
			shellQuote(scriptURL), envPrefix, nodeName),
	}
}

func buildK3sDockerControlPlaneLines(in GenerateBootstrapCommandInput, node domain.ClusterNode, token string) []string {
	var lines []string
	if in.ExistingCluster {
		lines = append(lines,
			`K3S_CTR="$(docker ps --format '{{.Names}}' | grep -E 'k3s|saillet-k3s-server' | head -n1 || true)"`,
			`KUBECONFIG_SRC=""`,
			`JOIN_TOKEN=""`,
			`for p in /var/lib/saillet-k3s/kubeconfig/k3s.yaml /etc/rancher/k3s/k3s.yaml "${HOME:-/root}/.kube/config"; do`,
			`  if [ -f "$p" ]; then KUBECONFIG_SRC="$p"; break; fi`,
			`done`,
			`if [ -z "$KUBECONFIG_SRC" ] && [ -n "$K3S_CTR" ]; then`,
			`  docker exec "$K3S_CTR" cat /etc/rancher/k3s/k3s.yaml > /tmp/saillet-existing-k3s.yaml`,
			`  KUBECONFIG_SRC="/tmp/saillet-existing-k3s.yaml"`,
			`fi`,
			`if [ -f /var/lib/saillet-k3s/server/node-token ]; then`,
			`  JOIN_TOKEN="$(tr -d '\r\n' < /var/lib/saillet-k3s/server/node-token)"`,
			`elif [ -f /var/lib/rancher/k3s/server/node-token ]; then`,
			`  JOIN_TOKEN="$(tr -d '\r\n' < /var/lib/rancher/k3s/server/node-token)"`,
			`elif [ -n "$K3S_CTR" ]; then`,
			`  JOIN_TOKEN="$(docker exec "$K3S_CTR" cat /var/lib/rancher/k3s/server/node-token | tr -d '\r\n')"`,
			`fi`,
			`[ -n "$KUBECONFIG_SRC" ] && [ -n "$JOIN_TOKEN" ] || { echo "Existing K3s Docker kubeconfig or node-token not found" >&2; exit 1; }`,
			`JOIN_COMMAND=""`,
			`K8S_VERSION=""`,
			`CNI="flannel"`,
		)
	} else {
		lines = append(lines,
			"mkdir -p /var/lib/saillet-k3s/server /var/lib/saillet-k3s/kubeconfig",
			"docker rm -f saillet-k3s-server >/dev/null 2>&1 || true",
			fmt.Sprintf(
				`docker run -d --name saillet-k3s-server --restart unless-stopped --privileged -p 6443:6443 -v /var/lib/saillet-k3s/server:/var/lib/rancher/k3s/server -v /var/lib/saillet-k3s/kubeconfig:/output -e K3S_KUBECONFIG_OUTPUT=/output/k3s.yaml -e K3S_KUBECONFIG_MODE=644 %s server --node-name %s --tls-san "${HOST_IP}"`,
				shellQuote(in.K3sImage), shellQuote(node.Name),
			),
			`for _i in $(seq 1 45); do`,
			`  [ -f /var/lib/saillet-k3s/kubeconfig/k3s.yaml ] && [ -f /var/lib/saillet-k3s/server/node-token ] && break`,
			`  sleep 2`,
			`done`,
			`[ -f /var/lib/saillet-k3s/kubeconfig/k3s.yaml ] && [ -f /var/lib/saillet-k3s/server/node-token ] || { echo "Timed out waiting for K3s Docker container" >&2; exit 1; }`,
			`KUBECONFIG_SRC="/var/lib/saillet-k3s/kubeconfig/k3s.yaml"`,
			`JOIN_TOKEN="$(tr -d '\r\n' < /var/lib/saillet-k3s/server/node-token)"`,
			`JOIN_COMMAND=""`,
			`K8S_VERSION="$(docker exec saillet-k3s-server k3s --version 2>/dev/null | awk 'NR==1{print $3}' || true)"`,
			`CNI="flannel"`,
		)
	}
	lines = append(lines, `API_ENDPOINT="https://${HOST_IP}:6443"`)
	lines = append(lines, buildAgentInstallEnrollLines(in, node, token)...)
	lines = append(lines, buildBootstrapReportLines(BootstrapModeK3sDocker)...)
	lines = append(lines, `rm -f /tmp/saillet-existing-k3s.yaml`)
	return lines
}

func buildK3sDockerWorkerLines(k3sImage, nodeName string) []string {
	return []string{
		"docker rm -f saillet-k3s-agent >/dev/null 2>&1 || true",
		fmt.Sprintf(
			`docker run -d --name saillet-k3s-agent --restart unless-stopped --privileged --network host -e K3S_URL="${MASTER_URL}" -e K3S_TOKEN="${JOIN_TOKEN}" %s agent --node-name %s`,
			shellQuote(k3sImage), shellQuote(nodeName),
		),
	}
}

func buildKubeadmHostPrepLines(mirror string, installKubectl bool) []string {
	pkgs := "kubelet kubeadm"
	if installKubectl {
		pkgs = "kubelet kubeadm kubectl"
	}
	aptRepo := "https://pkgs.k8s.io/core:/stable:/v1.31/deb/"
	yumRepo := "https://pkgs.k8s.io/core:/stable:/v1.31/rpm/"
	if mirror == BootstrapMirrorCN {
		aptRepo = "https://mirrors.aliyun.com/kubernetes-new/core/stable/v1.31/deb/"
		yumRepo = "https://mirrors.aliyun.com/kubernetes-new/core/stable/v1.31/rpm/"
	}
	return []string{
		"swapoff -a || true",
		`sed -ri 's@^([^#].*\sswap\s)@#\1@g' /etc/fstab || true`,
		"modprobe overlay || true",
		"modprobe br_netfilter || true",
		"cat <<'EOF' > /etc/sysctl.d/99-saillet-k8s.conf",
		"net.bridge.bridge-nf-call-iptables = 1",
		"net.bridge.bridge-nf-call-ip6tables = 1",
		"net.ipv4.ip_forward = 1",
		"EOF",
		"sysctl --system >/dev/null 2>&1 || true",
		"if ! command -v kubeadm >/dev/null 2>&1 || ! command -v containerd >/dev/null 2>&1; then",
		"  if command -v apt-get >/dev/null 2>&1; then",
		"    apt-get update -y && apt-get install -y apt-transport-https ca-certificates curl gpg containerd",
		"    mkdir -p /etc/containerd && containerd config default > /etc/containerd/config.toml && sed -i 's/SystemdCgroup = false/SystemdCgroup = true/g' /etc/containerd/config.toml && systemctl enable --now containerd",
		"    mkdir -p /etc/apt/keyrings",
		fmt.Sprintf("    curl -fsSL %sRelease.key | gpg --dearmor -o /etc/apt/keyrings/kubernetes-apt-keyring.gpg", aptRepo),
		fmt.Sprintf("    echo 'deb [signed-by=/etc/apt/keyrings/kubernetes-apt-keyring.gpg] %s /' > /etc/apt/sources.list.d/kubernetes.list", aptRepo),
		fmt.Sprintf("    apt-get update -y && apt-get install -y %s && apt-mark hold %s", pkgs, pkgs),
		"  elif command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1; then",
		"    PKG_MGR=$(command -v dnf || command -v yum)",
		"    $PKG_MGR install -y containerd curl",
		"    mkdir -p /etc/containerd && containerd config default > /etc/containerd/config.toml && sed -i 's/SystemdCgroup = false/SystemdCgroup = true/g' /etc/containerd/config.toml && systemctl enable --now containerd",
		"    cat <<EOF > /etc/yum.repos.d/kubernetes.repo",
		"[kubernetes]",
		"name=Kubernetes",
		fmt.Sprintf("baseurl=%s", yumRepo),
		"enabled=1",
		"gpgcheck=1",
		fmt.Sprintf("gpgkey=%srepodata/repomd.xml.key", yumRepo),
		"EOF",
		fmt.Sprintf("    $PKG_MGR install -y %s && systemctl enable --now kubelet", pkgs),
		"  else",
		`    echo "Unsupported package manager; install containerd and kubeadm manually" >&2; exit 1`,
		"  fi",
		"fi",
	}
}

func buildKubeadmControlPlaneLines(in GenerateBootstrapCommandInput, node domain.ClusterNode, token string) []string {
	var lines []string
	if in.ExistingCluster {
		lines = append(lines,
			`[ -f /etc/kubernetes/admin.conf ] || { echo "/etc/kubernetes/admin.conf not found" >&2; exit 1; }`,
			`command -v kubeadm >/dev/null 2>&1 || { echo "kubeadm not found" >&2; exit 1; }`,
			`KUBECONFIG_SRC="/etc/kubernetes/admin.conf"`,
			`JOIN_COMMAND="$(kubeadm token create --print-join-command)"`,
			`JOIN_TOKEN=""`,
			`K8S_VERSION="$(kubeadm version -o short 2>/dev/null || kubectl --kubeconfig "$KUBECONFIG_SRC" version 2>/dev/null | awk -F': ' '/Server Version/{print $2; exit}' || true)"`,
			`CNI=""`,
		)
	} else {
		imageRepoFlag := ""
		flannelURL := "https://github.com/flannel-io/flannel/releases/latest/download/kube-flannel.yml"
		if in.Mirror == BootstrapMirrorCN {
			imageRepoFlag = " --image-repository registry.aliyuncs.com/google_containers"
			flannelURL = "https://gh-proxy.com/https://github.com/flannel-io/flannel/releases/latest/download/kube-flannel.yml"
		}
		lines = append(lines,
			fmt.Sprintf(
				`kubeadm init --pod-network-cidr=%s --apiserver-advertise-address="${HOST_IP}" --node-name=%s%s`,
				shellQuote(in.PodCIDR), shellQuote(node.Name), imageRepoFlag,
			),
			fmt.Sprintf(`KUBECONFIG=/etc/kubernetes/admin.conf kubectl apply -f %s`, shellQuote(flannelURL)),
			`KUBECONFIG_SRC="/etc/kubernetes/admin.conf"`,
			`JOIN_COMMAND="$(kubeadm token create --print-join-command)"`,
			`JOIN_TOKEN=""`,
			`K8S_VERSION="$(kubeadm version -o short 2>/dev/null || true)"`,
			`CNI="flannel"`,
		)
	}
	lines = append(lines, `API_ENDPOINT="https://${HOST_IP}:6443"`)
	lines = append(lines, buildAgentInstallEnrollLines(in, node, token)...)
	lines = append(lines, buildBootstrapReportLines(BootstrapModeKubeadm)...)
	return lines
}

func buildKubeadmWorkerJoinLines(nodeName string) []string {
	return []string{
		`case "$JOIN_COMMAND" in "kubeadm join "*) ;; *) echo "Invalid kubeadm join command returned by control plane" >&2; exit 1 ;; esac`,
		fmt.Sprintf(`case "$JOIN_COMMAND" in *"--node-name"*) $JOIN_COMMAND ;; *) $JOIN_COMMAND --node-name %s ;; esac`, shellQuote(nodeName)),
	}
}
