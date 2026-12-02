package application

import (
	"bytes"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/goccy/go-yaml"
	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"saillet/internal/domain"
)

// ClusterError represents a typed domain/governance/validation error in cluster & robot operations.
type ClusterError struct {
	Code    string
	Message string
}

func (e *ClusterError) Error() string         { return e.Message }
func clusterError(code, message string) error { return &ClusterError{Code: code, Message: message} }

var (
	dockerNamePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)
	robotNamePattern  = regexp.MustCompile(`^[a-z][a-z0-9-]{1,47}$`)
	k8sLabelKeyRegex  = regexp.MustCompile(`^([a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*/)?[A-Za-z0-9]([-A-Za-z0-9_.]*[A-Za-z0-9])?$`)
	k8sLabelValRegex  = regexp.MustCompile(`^([A-Za-z0-9]([-A-Za-z0-9_.]*[A-Za-z0-9])?)?$`)
	ociDigestRegex    = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
)

// CreateClusterInput defines parameters for registering a managed cluster.
type CreateClusterInput struct {
	ProjectID       string `json:"project_id"`
	Name            string `json:"name"`
	RuntimeKind     string `json:"runtime_kind"`
	Distribution    string `json:"distribution"`
	Topology        string `json:"topology"`
	APIEndpoint     string `json:"api_endpoint"`
	BootstrapMethod string `json:"bootstrap_method"`
	CreatedBy       string `json:"created_by"`
}

// ImportClusterInput defines parameters for importing an existing cluster with optional kubeconfig.
type ImportClusterInput struct {
	ClusterID            string `json:"cluster_id,omitempty"`
	ProjectID            string `json:"project_id"`
	Name                 string `json:"name"`
	RuntimeKind          string `json:"runtime_kind"`
	Distribution         string `json:"distribution"`
	Topology             string `json:"topology"`
	APIEndpoint          string `json:"api_endpoint"`
	Kubeconfig           string `json:"kubeconfig"`
	K8sVersion           string `json:"k8s_version"`
	CNI                  string `json:"cni"`
	Ingress              string `json:"ingress"`
	StorageClass         string `json:"storage_class"`
	HostMetricsAvailable bool   `json:"host_metrics_available"`
	ExecSupported        bool   `json:"exec_supported"`
	CreatedBy            string `json:"created_by"`
}

// ClusterInstallStageInput advances a managed cluster through its install state machine.
type ClusterInstallStageInput struct {
	ClusterID string `json:"cluster_id"`
	Stage     string `json:"stage"`
	Revision  int64  `json:"revision"`
	ActorID   string `json:"actor_id"`
	Error     string `json:"error,omitempty"`
}

// InstallStageResult returns the updated cluster and optional project operation record.
type InstallStageResult struct {
	Cluster   domain.Cluster    `json:"cluster"`
	Operation *domain.Operation `json:"operation,omitempty"`
}

// CreateNodeCommandInput defines a strictly typed, declarative node command.
type CreateNodeCommandInput struct {
	NodeID         string          `json:"node_id"`
	Action         string          `json:"action"`
	ProjectID      string          `json:"project_id"`
	EnvironmentID  string          `json:"environment_id"`
	Generation     int64           `json:"generation"`
	IdempotencyKey string          `json:"idempotency_key"`
	Payload        json.RawMessage `json:"payload"`
	ActorID        string          `json:"actor_id"`
	TTLSeconds     int             `json:"ttl_seconds"`
}

// RegisterDockerResourceInput registers a project/team-owned Docker resource on a node.
type RegisterDockerResourceInput struct {
	NodeID        string `json:"node_id"`
	ProjectID     string `json:"project_id"`
	TeamID        string `json:"team_id"`
	EnvironmentID string `json:"environment_id"`
	Kind          string `json:"kind"`
	LogicalName   string `json:"logical_name"`
	PhysicalID    string `json:"physical_id"`
	Status        string `json:"status"`
}

// GrantDockerMountInput authorizes a safe host path mount for a project on a Docker host.
type GrantDockerMountInput struct {
	NodeID    string `json:"node_id"`
	ProjectID string `json:"project_id"`
	HostPath  string `json:"host_path"`
	ReadOnly  *bool  `json:"read_only"`
	CreatedBy string `json:"created_by"`
}

// AllocateDockerPortInput reserves a unique host port on a Docker host node.
type AllocateDockerPortInput struct {
	NodeID     string `json:"node_id"`
	ProjectID  string `json:"project_id"`
	Protocol   string `json:"protocol"`
	HostIP     string `json:"host_ip"`
	HostPort   int    `json:"host_port"`
	ResourceID string `json:"resource_id"`
}

// CreateRegistryRobotInput creates a pull-only project registry robot account.
type CreateRegistryRobotInput struct {
	ProjectID     string `json:"project_id"`
	EnvironmentID string `json:"environment_id"`
	Name          string `json:"name"`
	Scopes        string `json:"scopes"`
	TTLDays       int    `json:"ttl_days"`
	CreatedBy     string `json:"created_by"`
}

// RegistryRobotSecretResult returns robot metadata and a one-time plaintext secret.
type RegistryRobotSecretResult struct {
	Robot  domain.RegistryRobot `json:"robot"`
	Secret string               `json:"secret,omitempty"`
}

// ValidateClusterAPIEndpoint rejects non-HTTPS, loopback, link-local, metadata, and malformed endpoints.
func ValidateClusterAPIEndpoint(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed != raw || strings.ContainsAny(trimmed, "\\\r\n\t ") {
		return "", clusterError("VALIDATION_FAILED", "集群 API 端点格式无效")
	}
	u, err := url.Parse(trimmed)
	if err != nil || strings.ToLower(u.Scheme) != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", clusterError("VALIDATION_FAILED", "集群 API 端点必须为无查询参数的 HTTPS 地址")
	}
	host := u.Hostname()
	if isLoopbackHost(host) || isForbiddenMetadataOrLinkLocal(host) {
		return "", clusterError("VALIDATION_FAILED", "集群 API 端点禁止使用回环、链路本地或元数据地址")
	}
	if port := u.Port(); port != "" {
		n, convErr := strconv.Atoi(port)
		if convErr != nil || n < 1 || n > 65535 {
			return "", clusterError("VALIDATION_FAILED", "集群 API 端点端口无效")
		}
	}
	return trimmed, nil
}

var forbiddenKubeconfigKeys = map[string]bool{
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

func inspectKubeconfigNode(v any, depth int) error {
	if depth > 16 {
		return clusterError("VALIDATION_FAILED", "kubeconfig 嵌套层级过深")
	}
	switch node := v.(type) {
	case map[string]any:
		for k, child := range node {
			lower := strings.ToLower(strings.TrimSpace(k))
			if forbiddenKubeconfigKeys[lower] {
				return clusterError("VALIDATION_FAILED", "kubeconfig 包含禁止的 exec、auth-provider 或宿主机文件路径字段: "+k)
			}
			if lower == "certificate-authority-data" || lower == "client-certificate-data" || lower == "client-key-data" {
				s, ok := child.(string)
				if !ok || strings.TrimSpace(s) == "" {
					return clusterError("VALIDATION_FAILED", "kubeconfig 证书数据字段必须为非空 Base64 字符串")
				}
				if _, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s)); err != nil {
					return clusterError("VALIDATION_FAILED", "kubeconfig 证书数据 Base64 编码无效")
				}
			}
			if err := inspectKubeconfigNode(child, depth+1); err != nil {
				return err
			}
		}
	case map[any]any:
		for rawK, child := range node {
			k, ok := rawK.(string)
			if !ok {
				return clusterError("VALIDATION_FAILED", "kubeconfig 仅支持字符串键名")
			}
			lower := strings.ToLower(strings.TrimSpace(k))
			if forbiddenKubeconfigKeys[lower] {
				return clusterError("VALIDATION_FAILED", "kubeconfig 包含禁止的 exec、auth-provider 或宿主机文件路径字段: "+k)
			}
			if err := inspectKubeconfigNode(child, depth+1); err != nil {
				return err
			}
		}
	case []any:
		for _, item := range node {
			if err := inspectKubeconfigNode(item, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

// ValidateKubeconfigText validates YAML/JSON kubeconfig safety and extracts the first server URL.
func ValidateKubeconfigText(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > 128*1024 {
		return "", clusterError("VALIDATION_FAILED", "kubeconfig 不能为空且不能超过 128 KiB")
	}
	var parsed map[string]any
	if err := yaml.Unmarshal([]byte(trimmed), &parsed); err != nil || len(parsed) == 0 {
		return "", clusterError("VALIDATION_FAILED", "kubeconfig 必须为有效的 YAML 或 JSON 对象")
	}
	if err := inspectKubeconfigNode(parsed, 0); err != nil {
		return "", err
	}
	clustersRaw, ok := parsed["clusters"].([]any)
	if !ok || len(clustersRaw) == 0 {
		return "", clusterError("VALIDATION_FAILED", "kubeconfig 必须包含至少一个集群 server 定义")
	}
	firstEndpoint := ""
	for _, entry := range clustersRaw {
		item, ok := entry.(map[string]any)
		if !ok {
			return "", clusterError("VALIDATION_FAILED", "kubeconfig clusters 项格式无效")
		}
		clusterObj, ok := item["cluster"].(map[string]any)
		if !ok {
			return "", clusterError("VALIDATION_FAILED", "kubeconfig 缺少 cluster 对象")
		}
		server, ok := clusterObj["server"].(string)
		if !ok {
			return "", clusterError("VALIDATION_FAILED", "kubeconfig 缺少 cluster.server 地址")
		}
		cleanServer, err := ValidateClusterAPIEndpoint(server)
		if err != nil {
			return "", err
		}
		if firstEndpoint == "" {
			firstEndpoint = cleanServer
		}
	}
	return firstEndpoint, nil
}

func validateClusterProjectAndCreator(tx *gorm.DB, projectID, createdBy string) error {
	if !validUUID(createdBy) {
		return clusterError("VALIDATION_FAILED", "创建人 ID 无效")
	}
	var creator domain.User
	if err := tx.First(&creator, "id = ? AND status = ?", createdBy, "active").Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return clusterError("NOT_FOUND", "创建人不存在或已停用")
		}
		return err
	}
	if projectID != "" {
		if !validUUID(projectID) {
			return clusterError("VALIDATION_FAILED", "项目 ID 无效")
		}
		var count int64
		if err := tx.Model(&domain.Project{}).Where("id = ?", projectID).Count(&count).Error; err != nil {
			return err
		}
		if count != 1 {
			return clusterError("NOT_FOUND", "项目不存在")
		}
	}
	return nil
}

// CreateManagedCluster creates a managed Docker or Kubernetes cluster in planned status.
func CreateManagedCluster(tx *gorm.DB, in CreateClusterInput) (*domain.Cluster, error) {
	in.Name = strings.TrimSpace(in.Name)
	in.Topology = strings.TrimSpace(in.Topology)
	if in.Topology == "" {
		in.Topology = "single"
	}
	if in.RuntimeKind == "docker" && in.Distribution == "" {
		in.Distribution = "other"
	}
	if !validEntityName(in.Name) || (in.RuntimeKind != "docker" && in.RuntimeKind != "kubernetes") || (in.Distribution != "k3s" && in.Distribution != "upstream" && in.Distribution != "other") {
		return nil, clusterError("VALIDATION_FAILED", "集群名称、运行时类型或发行版无效")
	}
	if in.Topology != "single" && in.Topology != "ha" && in.Topology != "multi" {
		return nil, clusterError("VALIDATION_FAILED", "集群拓扑必须为 single、ha 或 multi")
	}
	bootstrapMethod, err := ValidateBootstrapMethod(in.BootstrapMethod, true)
	if err != nil {
		return nil, err
	}
	if in.RuntimeKind == "docker" && bootstrapMethod != "" {
		return nil, clusterError("VALIDATION_FAILED", "仅 Kubernetes 集群支持引导安装方式")
	}
	if err := validateClusterProjectAndCreator(tx, in.ProjectID, in.CreatedBy); err != nil {
		return nil, err
	}
	endpoint := ""
	if in.APIEndpoint != "" {
		var err error
		endpoint, err = ValidateClusterAPIEndpoint(in.APIEndpoint)
		if err != nil {
			return nil, err
		}
	}
	var count int64
	if err := tx.Model(&domain.Cluster{}).Where("name = ?", in.Name).Count(&count).Error; err != nil {
		return nil, err
	}
	if count != 0 {
		return nil, clusterError("OPERATION_CONFLICT", "集群名称已存在")
	}
	now, err := pipelineDBNow(tx)
	if err != nil {
		return nil, err
	}
	cluster := domain.Cluster{
		ID:               uuid.NewString(),
		ProjectID:        in.ProjectID,
		Name:             in.Name,
		RuntimeKind:      in.RuntimeKind,
		Distribution:     in.Distribution,
		ProvisioningMode: "managed",
		Topology:         in.Topology,
		APIEndpoint:      endpoint,
		BootstrapMethod:  bootstrapMethod,
		Status:           "planned",
		InstallStage:     "planned",
		Revision:         1,
		CreatedBy:        in.CreatedBy,
		CreatedAt:        now,
		UpdatedAt:        now,
	}
	if err := tx.Create(&cluster).Error; err != nil {
		return nil, err
	}
	return &cluster, nil
}

// ImportCluster validates endpoints and kubeconfig (rejecting exec/auth-provider/host paths)
// and encrypts kubeconfig material via SecretKeyring.
func ImportCluster(tx *gorm.DB, keyring *SecretKeyring, in ImportClusterInput) (*domain.Cluster, error) {
	in.Name = strings.TrimSpace(in.Name)
	in.Topology = strings.TrimSpace(in.Topology)
	if in.Topology == "" {
		in.Topology = "single"
	}
	if in.RuntimeKind == "docker" && in.Distribution == "" {
		in.Distribution = "other"
	}
	if (in.RuntimeKind != "docker" && in.RuntimeKind != "kubernetes") || (in.Distribution != "k3s" && in.Distribution != "upstream" && in.Distribution != "other") {
		return nil, clusterError("VALIDATION_FAILED", "集群运行时类型或发行版无效")
	}
	if err := validateClusterProjectAndCreator(tx, in.ProjectID, in.CreatedBy); err != nil {
		return nil, err
	}
	endpoint := ""
	if in.APIEndpoint != "" {
		var err error
		endpoint, err = ValidateClusterAPIEndpoint(in.APIEndpoint)
		if err != nil {
			return nil, err
		}
	}
	var kubeServer string
	if strings.TrimSpace(in.Kubeconfig) != "" {
		if keyring == nil {
			return nil, clusterError("SECRET_VAULT_UNAVAILABLE", "主密钥库未配置，无法加密存储 kubeconfig")
		}
		var err error
		kubeServer, err = ValidateKubeconfigText(in.Kubeconfig)
		if err != nil {
			return nil, err
		}
		if endpoint == "" {
			endpoint = kubeServer
		}
	}
	if in.RuntimeKind == "kubernetes" && endpoint == "" {
		return nil, clusterError("VALIDATION_FAILED", "导入 Kubernetes 集群必须提供合法的 HTTPS api_endpoint 或 kubeconfig")
	}
	now, err := pipelineDBNow(tx)
	if err != nil {
		return nil, err
	}

	var cluster domain.Cluster
	creating := true
	if in.ClusterID != "" {
		if !validUUID(in.ClusterID) {
			return nil, clusterError("VALIDATION_FAILED", "集群 ID 无效")
		}
		err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&cluster, "id = ?", in.ClusterID).Error
		if err == nil {
			creating = false
			if cluster.ProvisioningMode == "managed" && cluster.Status != "planned" {
				return nil, clusterError("INVALID_STATE", "已进入安装的托管集群不可覆盖为导入模式")
			}
			if in.ProjectID != "" && cluster.ProjectID != "" && in.ProjectID != cluster.ProjectID {
				return nil, clusterError("FORBIDDEN", "集群不属于指定项目")
			}
		} else if !errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, err
		}
	}

	if creating {
		if !validEntityName(in.Name) {
			return nil, clusterError("VALIDATION_FAILED", "集群名称无效")
		}
		var count int64
		if err := tx.Model(&domain.Cluster{}).Where("name = ?", in.Name).Count(&count).Error; err != nil {
			return nil, err
		}
		if count != 0 {
			return nil, clusterError("OPERATION_CONFLICT", "集群名称已存在")
		}
		id := in.ClusterID
		if id == "" {
			id = uuid.NewString()
		}
		cluster = domain.Cluster{
			ID:               id,
			ProjectID:        in.ProjectID,
			Name:             in.Name,
			RuntimeKind:      in.RuntimeKind,
			Distribution:     in.Distribution,
			ProvisioningMode: "imported",
			Topology:         in.Topology,
			APIEndpoint:      endpoint,
			Status:           "imported",
			InstallStage:     "imported",
			Revision:         1,
			CreatedBy:        in.CreatedBy,
			CreatedAt:        now,
			UpdatedAt:        now,
		}
	} else {
		cluster.ProvisioningMode = "imported"
		cluster.RuntimeKind = in.RuntimeKind
		cluster.Distribution = in.Distribution
		cluster.Topology = in.Topology
		if endpoint != "" {
			cluster.APIEndpoint = endpoint
		}
		cluster.Status = "imported"
		cluster.InstallStage = "imported"
		cluster.Revision++
		cluster.UpdatedAt = now
	}

	if strings.TrimSpace(in.Kubeconfig) != "" {
		env, err := keyring.Seal(cluster.ProjectID, cluster.ID, "cluster:kubeconfig", 1, SecretValue{Username: "kubeconfig", Secret: in.Kubeconfig})
		if err != nil {
			return nil, clusterError("SECRET_VAULT_UNAVAILABLE", "kubeconfig 加密失败")
		}
		cluster.KubeconfigKeyVersion = env.KeyVersion
		cluster.KubeconfigNonce = env.Nonce
		cluster.KubeconfigCiphertext = env.Ciphertext
	}

	if creating {
		if err := tx.Create(&cluster).Error; err != nil {
			return nil, err
		}
	} else {
		if err := tx.Save(&cluster).Error; err != nil {
			return nil, err
		}
	}

	capRecord := domain.ClusterCapability{
		ClusterID:            cluster.ID,
		K8sVersion:           strings.TrimSpace(in.K8sVersion),
		CNI:                  strings.TrimSpace(in.CNI),
		Ingress:              strings.TrimSpace(in.Ingress),
		StorageClass:         strings.TrimSpace(in.StorageClass),
		HostMetricsAvailable: in.HostMetricsAvailable,
		ExecSupported:        in.ExecSupported,
		DetectedAt:           now,
	}
	if err := tx.Clauses(clause.OnConflict{UpdateAll: true}).Create(&capRecord).Error; err != nil {
		return nil, err
	}
	return &cluster, nil
}

// DecryptClusterKubeconfig decrypts a cluster's sealed kubeconfig for internal control-plane operations.
func DecryptClusterKubeconfig(db *gorm.DB, keyring *SecretKeyring, clusterID string) (string, error) {
	if keyring == nil {
		return "", clusterError("SECRET_VAULT_UNAVAILABLE", "主密钥库未配置")
	}
	var cluster domain.Cluster
	if err := db.First(&cluster, "id = ?", clusterID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return "", clusterError("NOT_FOUND", "集群不存在")
		}
		return "", err
	}
	if len(cluster.KubeconfigCiphertext) == 0 {
		return "", clusterError("NOT_FOUND", "集群未配置 kubeconfig")
	}
	val, err := keyring.Open(cluster.ProjectID, cluster.ID, "cluster:kubeconfig", 1, SecretEnvelope{
		KeyVersion: cluster.KubeconfigKeyVersion,
		Nonce:      cluster.KubeconfigNonce,
		Ciphertext: cluster.KubeconfigCiphertext,
	})
	if err != nil {
		return "", clusterError("SECRET_VAULT_UNAVAILABLE", "kubeconfig 解密失败")
	}
	return val.Secret, nil
}

var installStageNext = map[string]string{
	"planned":     "preflight",
	"preflight":   "downloading",
	"downloading": "verifying",
	"verifying":   "installing",
	"installing":  "joining",
	"joining":     "validating",
	"validating":  "succeeded",
}

func clusterStatusForStage(stage string) string {
	switch stage {
	case "planned":
		return "planned"
	case "preflight":
		return "preflight"
	case "downloading", "verifying", "installing", "joining", "validating":
		return "installing"
	case "succeeded":
		return "ready"
	default:
		return "failed"
	}
}

// RunClusterInstallStage enforces the strict managed-cluster install state machine
// (planned -> preflight -> downloading -> verifying -> installing -> joining -> validating -> succeeded)
// and persists Operation progress when the cluster is scoped to a project.
func RunClusterInstallStage(tx *gorm.DB, in ClusterInstallStageInput) (*InstallStageResult, error) {
	if !validUUID(in.ClusterID) || !validUUID(in.ActorID) || in.Revision < 1 {
		return nil, clusterError("VALIDATION_FAILED", "集群 ID、操作人或版本无效")
	}
	var cluster domain.Cluster
	if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&cluster, "id = ?", in.ClusterID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, clusterError("NOT_FOUND", "集群不存在")
		}
		return nil, err
	}
	if cluster.ProvisioningMode != "managed" {
		return nil, clusterError("INVALID_STATE", "仅托管集群支持安装阶段流转")
	}
	if cluster.Revision != in.Revision {
		return nil, clusterError("REVISION_CONFLICT", "集群状态已变更，请刷新")
	}
	current := cluster.InstallStage
	if current == "" {
		current = "planned"
	}
	if current == "succeeded" || current == "failed" {
		return nil, clusterError("INVALID_STATE", "集群安装已处于终态")
	}
	nextStage := strings.TrimSpace(in.Stage)
	if nextStage == "failed" {
		if strings.TrimSpace(in.Error) == "" {
			in.Error = "install stage failed"
		}
	} else {
		want, ok := installStageNext[current]
		if !ok || nextStage != want {
			return nil, clusterError("INVALID_STATE", fmt.Sprintf("非法安装阶段流转: %s -> %s", current, nextStage))
		}
	}
	now, err := pipelineDBNow(tx)
	if err != nil {
		return nil, err
	}
	nextStatus := clusterStatusForStage(nextStage)
	res := tx.Model(&domain.Cluster{}).Where("id = ? AND revision = ?", cluster.ID, in.Revision).Updates(map[string]any{
		"install_stage": nextStage,
		"status":        nextStatus,
		"revision":      gorm.Expr("revision + 1"),
		"updated_at":    now,
	})
	if res.Error != nil {
		return nil, res.Error
	}
	if res.RowsAffected != 1 {
		return nil, clusterError("REVISION_CONFLICT", "集群状态已变更")
	}
	cluster.InstallStage = nextStage
	cluster.Status = nextStatus
	cluster.Revision++
	cluster.UpdatedAt = now

	var opPtr *domain.Operation
	if cluster.ProjectID != "" {
		opStatus := "running"
		if nextStage == "succeeded" {
			opStatus = "succeeded"
		} else if nextStage == "failed" {
			opStatus = "failed"
		}
		var op domain.Operation
		err := tx.Where("project_id = ? AND kind = ? AND target_id = ?", cluster.ProjectID, "cluster.install", cluster.ID).Order("created_at DESC").First(&op).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			op = domain.Operation{
				ID:        uuid.NewString(),
				ProjectID: cluster.ProjectID,
				ActorID:   in.ActorID,
				Kind:      "cluster.install",
				TargetID:  cluster.ID,
				Status:    opStatus,
				Stage:     nextStage,
				Error:     strings.TrimSpace(in.Error),
				Revision:  1,
				CreatedAt: now,
				UpdatedAt: now,
			}
			if err := tx.Create(&op).Error; err != nil {
				return nil, err
			}
		} else if err != nil {
			return nil, err
		} else {
			if err := tx.Model(&op).Updates(map[string]any{
				"status":     opStatus,
				"stage":      nextStage,
				"error":      strings.TrimSpace(in.Error),
				"revision":   op.Revision + 1,
				"updated_at": now,
			}).Error; err != nil {
				return nil, err
			}
			op.Status = opStatus
			op.Stage = nextStage
			op.Error = strings.TrimSpace(in.Error)
			op.Revision++
			op.UpdatedAt = now
		}
		opPtr = &op
	}
	return &InstallStageResult{Cluster: cluster, Operation: opPtr}, nil
}

func decodeStrictJSONPayload(raw json.RawMessage, target any) error {
	if len(raw) == 0 || len(raw) > 32768 {
		return clusterError("VALIDATION_FAILED", "命令参数不能为空且不能超过 32 KiB")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(target); err != nil {
		return clusterError("VALIDATION_FAILED", "命令参数格式无效或包含未允许字段")
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return clusterError("VALIDATION_FAILED", "命令参数必须为单个 JSON 对象")
	}
	return nil
}

func containsShellMetacharacters(s string) bool {
	return strings.ContainsAny(s, ";|&`$><\r\n\x00")
}

func validateNodeCommandPayload(action string, raw json.RawMessage) (string, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		raw = json.RawMessage(`{}`)
	}
	var canonical any
	switch action {
	case "cordon":
		var p struct {
			Reason string `json:"reason"`
		}
		if err := decodeStrictJSONPayload(raw, &p); err != nil {
			return "", err
		}
		p.Reason = strings.TrimSpace(p.Reason)
		if len(p.Reason) > 500 || containsShellMetacharacters(p.Reason) {
			return "", clusterError("VALIDATION_FAILED", "cordon reason 无效")
		}
		canonical = p
	case "drain":
		var p struct {
			GracePeriodSeconds  int  `json:"grace_period_seconds"`
			DeleteEmptyDirData  bool `json:"delete_empty_dir_data"`
			IgnoreDaemonsets    bool `json:"ignore_daemonsets"`
		}
		if err := decodeStrictJSONPayload(raw, &p); err != nil {
			return "", err
		}
		if p.GracePeriodSeconds < 0 || p.GracePeriodSeconds > 3600 {
			return "", clusterError("VALIDATION_FAILED", "drain grace_period_seconds 须在 0-3600 之间")
		}
		canonical = p
	case "label":
		var p struct {
			Labels map[string]string `json:"labels"`
		}
		if err := decodeStrictJSONPayload(raw, &p); err != nil {
			return "", err
		}
		if len(p.Labels) == 0 || len(p.Labels) > 32 {
			return "", clusterError("VALIDATION_FAILED", "label 命令须包含 1-32 个标签")
		}
		for k, v := range p.Labels {
			if len(k) > 253 || len(v) > 63 || !k8sLabelKeyRegex.MatchString(k) || !k8sLabelValRegex.MatchString(v) {
				return "", clusterError("VALIDATION_FAILED", "标签键值不符合规范")
			}
		}
		canonical = p
	case "taint":
		type taintSpec struct {
			Key    string `json:"key"`
			Value  string `json:"value"`
			Effect string `json:"effect"`
		}
		var p struct {
			Taints []taintSpec `json:"taints"`
		}
		if err := decodeStrictJSONPayload(raw, &p); err != nil {
			return "", err
		}
		if len(p.Taints) == 0 || len(p.Taints) > 16 {
			return "", clusterError("VALIDATION_FAILED", "taint 命令须包含 1-16 个污点")
		}
		for _, t := range p.Taints {
			if !k8sLabelKeyRegex.MatchString(t.Key) || !k8sLabelValRegex.MatchString(t.Value) || (t.Effect != "NoSchedule" && t.Effect != "PreferNoSchedule" && t.Effect != "NoExecute") {
				return "", clusterError("VALIDATION_FAILED", "污点键值或 effect 无效")
			}
		}
		canonical = p
	case "rotate_cert":
		var p struct {
			OperationID string `json:"operation_id"`
		}
		if err := decodeStrictJSONPayload(raw, &p); err != nil {
			return "", err
		}
		if p.OperationID != "" && !validUUID(p.OperationID) {
			return "", clusterError("VALIDATION_FAILED", "rotate_cert operation_id 须为 UUID")
		}
		canonical = p
	case "docker_apply":
		var p struct {
			ResourceID  string `json:"resource_id"`
			ImageDigest string `json:"image_digest"`
			CommandArgs []string `json:"command_args,omitempty"`
		}
		if err := decodeStrictJSONPayload(raw, &p); err != nil {
			return "", err
		}
		if !validUUID(p.ResourceID) || !ociDigestRegex.MatchString(p.ImageDigest) {
			return "", clusterError("VALIDATION_FAILED", "docker_apply 必须指定有效 resource_id 与 sha256 image_digest")
		}
		for _, arg := range p.CommandArgs {
			if len(arg) > 512 || containsShellMetacharacters(arg) {
				return "", clusterError("VALIDATION_FAILED", "docker_apply 参数禁止包含控制或 shell 元字符")
			}
		}
		canonical = p
	case "docker_stop":
		var p struct {
			ResourceID string `json:"resource_id"`
		}
		if err := decodeStrictJSONPayload(raw, &p); err != nil {
			return "", err
		}
		if !validUUID(p.ResourceID) {
			return "", clusterError("VALIDATION_FAILED", "docker_stop 必须指定有效 resource_id")
		}
		canonical = p
	case "install_stage":
		var p struct {
			Stage string `json:"stage"`
		}
		if err := decodeStrictJSONPayload(raw, &p); err != nil {
			return "", err
		}
		switch p.Stage {
		case "preflight", "downloading", "verifying", "installing", "joining", "validating":
		default:
			return "", clusterError("VALIDATION_FAILED", "install_stage 阶段名称无效")
		}
		canonical = p
	default:
		return "", clusterError("VALIDATION_FAILED", "不支持的节点命令动作")
	}
	encoded, err := json.Marshal(canonical)
	if err != nil {
		return "", clusterError("VALIDATION_FAILED", "命令参数序列化失败")
	}
	return string(encoded), nil
}

func authorizeNodeCommandActor(tx *gorm.DB, actor domain.User, cluster domain.Cluster, node domain.ClusterNode, action, projectID string) error {
	if actor.Status != "active" || actor.MustChangePassword {
		return clusterError("FORBIDDEN", "操作人账号当前不可用")
	}
	if actor.Role == "system_admin" {
		return nil
	}
	// Cluster-scoped node governance actions require cluster_operator privileges
	// (explicit cluster:manage/cluster:admin resource policy on node), never ordinary developer.
	switch action {
	case "cordon", "drain", "taint", "label", "rotate_cert", "install_stage":
		effectiveProject := cluster.ProjectID
		if effectiveProject == "" {
			effectiveProject = projectID
		}
		if effectiveProject == "" {
			return clusterError("FORBIDDEN", "仅系统管理员或集群运维员可执行节点调度与维护操作")
		}
		for _, polAction := range []string{"cluster:manage", "cluster:admin"} {
			res, err := EvaluateResourcePolicy(tx, domain.PolicyEvalInput{
				ProjectID:    effectiveProject,
				UserID:       actor.ID,
				Action:       polAction,
				ResourceType: "node",
				ResourceID:   node.ID,
				ClusterID:    cluster.ID,
			})
			if err != nil {
				return err
			}
			if res.Allowed {
				return nil
			}
		}
		return clusterError("FORBIDDEN", "需要 system_admin 或 cluster_operator 权限，普通开发者禁止执行 "+action)
	case "docker_apply", "docker_stop":
		effectiveProject := projectID
		if effectiveProject == "" {
			effectiveProject = cluster.ProjectID
		}
		if effectiveProject == "" {
			return clusterError("FORBIDDEN", "Docker 容器命令必须绑定有效项目权限")
		}
		enforcer, err := NewEnforcer()
		if err != nil {
			return err
		}
		if !Allowed(tx, enforcer, actor, effectiveProject, "build:trigger") {
			return clusterError("FORBIDDEN", "无权在该项目执行 Docker 运行时操作")
		}
		return nil
	default:
		return clusterError("VALIDATION_FAILED", "不支持的节点命令动作")
	}
}

// CreateNodeCommand validates the allowlisted action, enforces RBAC (cordon/drain/taint require
// system_admin or cluster_operator), rejects raw shell payloads, and ensures idempotency.
func CreateNodeCommand(tx *gorm.DB, in CreateNodeCommandInput) (*domain.NodeCommand, error) {
	if !validUUID(in.NodeID) || !validUUID(in.ActorID) || len(in.IdempotencyKey) < 8 || len(in.IdempotencyKey) > 128 {
		return nil, clusterError("VALIDATION_FAILED", "节点 ID、操作人或 idempotency_key 无效")
	}
	cluster, node, err := lockClusterAndNode(tx, in.NodeID)
	if err != nil {
		return nil, err
	}
	if node.Status == "revoked" || node.RevokedAt != nil {
		return nil, clusterError("INVALID_STATE", "已吊销节点禁止下发命令")
	}
	var actor domain.User
	if err := tx.First(&actor, "id = ?", in.ActorID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, clusterError("NOT_FOUND", "操作人不存在")
		}
		return nil, err
	}
	if err := authorizeNodeCommandActor(tx, actor, *cluster, *node, in.Action, in.ProjectID); err != nil {
		return nil, err
	}
	payloadJSON, err := validateNodeCommandPayload(in.Action, in.Payload)
	if err != nil {
		return nil, err
	}
	payloadHash := Hash(in.Action + "|" + payloadJSON)

	var existing domain.NodeCommand
	err = tx.Where("node_id = ? AND idempotency_key = ?", node.ID, in.IdempotencyKey).First(&existing).Error
	if err == nil {
		if existing.PayloadHash != payloadHash || existing.Action != in.Action {
			return nil, clusterError("OPERATION_CONFLICT", "idempotency_key 已绑定不同命令内容")
		}
		return &existing, nil
	} else if !errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, err
	}

	var maxGen int64
	if err := tx.Model(&domain.NodeCommand{}).
		Where("node_id = ? AND environment_id = ?", node.ID, in.EnvironmentID).
		Select("COALESCE(MAX(generation), 0)").Scan(&maxGen).Error; err != nil {
		return nil, err
	}
	gen := in.Generation
	if gen == 0 {
		gen = maxGen + 1
	} else if gen <= maxGen {
		return nil, clusterError("OPERATION_CONFLICT", "命令 generation 必须严格递增")
	}
	ttl := 10 * time.Minute
	if in.TTLSeconds > 0 {
		if in.TTLSeconds > 86400 {
			return nil, clusterError("VALIDATION_FAILED", "ttl_seconds 不能超过 86400")
		}
		ttl = time.Duration(in.TTLSeconds) * time.Second
	}
	now, err := pipelineDBNow(tx)
	if err != nil {
		return nil, err
	}
	cmd := domain.NodeCommand{
		ID:             uuid.NewString(),
		ClusterID:      cluster.ID,
		NodeID:         node.ID,
		Action:         in.Action,
		ProjectID:      in.ProjectID,
		EnvironmentID:  in.EnvironmentID,
		Generation:     gen,
		IdempotencyKey: in.IdempotencyKey,
		PayloadJSON:    payloadJSON,
		PayloadHash:    payloadHash,
		Status:         "pending",
		CreatedBy:      actor.ID,
		DeadlineAt:     now.Add(ttl),
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	if err := tx.Create(&cmd).Error; err != nil {
		return nil, err
	}
	return &cmd, nil
}

// RegisterDockerResource registers a container, volume, or network owned by a project & team.
func RegisterDockerResource(tx *gorm.DB, in RegisterDockerResourceInput) (*domain.DockerResource, error) {
	in.LogicalName = strings.TrimSpace(in.LogicalName)
	if in.Status == "" {
		in.Status = "planned"
	}
	if !validUUID(in.NodeID) || !validUUID(in.ProjectID) || !validUUID(in.TeamID) || !dockerNamePattern.MatchString(in.LogicalName) {
		return nil, clusterError("VALIDATION_FAILED", "节点、项目、团队或资源名称无效")
	}
	if in.Kind != "container" && in.Kind != "volume" && in.Kind != "network" {
		return nil, clusterError("VALIDATION_FAILED", "Docker 资源类型必须为 container、volume 或 network")
	}
	if in.Status != "planned" && in.Status != "running" && in.Status != "stopped" && in.Status != "removed" {
		return nil, clusterError("VALIDATION_FAILED", "Docker 资源状态无效")
	}
	cluster, node, err := lockClusterAndNode(tx, in.NodeID)
	if err != nil {
		return nil, err
	}
	if node.Status == "revoked" || node.RevokedAt != nil {
		return nil, clusterError("INVALID_STATE", "已吊销节点不可登记 Docker 资源")
	}
	if cluster.RuntimeKind != "docker" && node.Role != "docker_host" {
		return nil, clusterError("VALIDATION_FAILED", "仅 Docker 主机节点可登记 Docker 资源")
	}
	if cluster.ProjectID != "" && cluster.ProjectID != in.ProjectID {
		return nil, clusterError("FORBIDDEN", "节点所属集群与项目不匹配")
	}
	var team domain.Team
	if err := tx.First(&team, "id = ? AND project_id = ?", in.TeamID, in.ProjectID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, clusterError("NOT_FOUND", "团队不存在或不属于指定项目")
		}
		return nil, err
	}
	var existing int64
	if err := tx.Model(&domain.DockerResource{}).Where("node_id = ? AND kind = ? AND logical_name = ?", node.ID, in.Kind, in.LogicalName).Count(&existing).Error; err != nil {
		return nil, err
	}
	if existing != 0 {
		return nil, clusterError("OPERATION_CONFLICT", "同节点同类型 Docker 资源名称已存在")
	}
	now, err := pipelineDBNow(tx)
	if err != nil {
		return nil, err
	}
	res := domain.DockerResource{
		ID:            uuid.NewString(),
		NodeID:        node.ID,
		ProjectID:     in.ProjectID,
		TeamID:        in.TeamID,
		EnvironmentID: in.EnvironmentID,
		Kind:          in.Kind,
		LogicalName:   in.LogicalName,
		PhysicalID:    strings.TrimSpace(in.PhysicalID),
		Status:        in.Status,
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	if err := tx.Create(&res).Error; err != nil {
		return nil, err
	}
	return &res, nil
}

func validateSafeDockerHostPath(raw string) (string, error) {
	if raw == "" || len(raw) > 512 || !strings.HasPrefix(raw, "/") || strings.ContainsAny(raw, "\\:\r\n\t\x00") {
		return "", clusterError("VALIDATION_FAILED", "挂载宿主机路径必须为安全绝对路径")
	}
	for _, r := range raw {
		if unicode.IsControl(r) {
			return "", clusterError("VALIDATION_FAILED", "挂载路径禁止包含控制字符")
		}
	}
	for _, seg := range strings.Split(raw, "/") {
		if seg == ".." {
			return "", clusterError("VALIDATION_FAILED", "挂载路径禁止包含 .. 遍历")
		}
	}
	cleaned := path.Clean(raw)
	lower := strings.ToLower(cleaned)
	if cleaned == "/" {
		return "", clusterError("VALIDATION_FAILED", "禁止挂载宿主机根目录 /")
	}
	if strings.Contains(lower, "docker.sock") || strings.Contains(lower, "containerd.sock") || strings.Contains(lower, "crio.sock") || strings.Contains(lower, "podman.sock") {
		return "", clusterError("VALIDATION_FAILED", "禁止挂载容器运行时 socket")
	}
	forbiddenPrefixes := []string{
		"/etc", "/proc", "/sys", "/dev", "/boot", "/root",
		"/bin", "/sbin", "/usr", "/lib", "/lib64", "/var/run", "/run",
	}
	for _, prefix := range forbiddenPrefixes {
		if lower == prefix || strings.HasPrefix(lower, prefix+"/") {
			return "", clusterError("VALIDATION_FAILED", "禁止挂载系统敏感目录: "+prefix)
		}
	}
	return cleaned, nil
}

// GrantDockerMount validates and records an explicit project host-path mount grant,
// rejecting docker.sock, root "/", and sensitive system directories.
func GrantDockerMount(tx *gorm.DB, in GrantDockerMountInput) (*domain.DockerMountGrant, error) {
	if !validUUID(in.NodeID) || !validUUID(in.ProjectID) || !validUUID(in.CreatedBy) {
		return nil, clusterError("VALIDATION_FAILED", "节点、项目或创建人 ID 无效")
	}
	cleanPath, err := validateSafeDockerHostPath(in.HostPath)
	if err != nil {
		return nil, err
	}
	cluster, node, err := lockClusterAndNode(tx, in.NodeID)
	if err != nil {
		return nil, err
	}
	if node.Status == "revoked" || node.RevokedAt != nil {
		return nil, clusterError("INVALID_STATE", "已吊销节点不可授予挂载权限")
	}
	if cluster.ProjectID != "" && cluster.ProjectID != in.ProjectID {
		return nil, clusterError("FORBIDDEN", "节点所属集群与项目不匹配")
	}
	var projCount int64
	if err := tx.Model(&domain.Project{}).Where("id = ?", in.ProjectID).Count(&projCount).Error; err != nil {
		return nil, err
	}
	if projCount != 1 {
		return nil, clusterError("NOT_FOUND", "项目不存在")
	}
	readOnly := true
	if in.ReadOnly != nil {
		readOnly = *in.ReadOnly
	}
	var existing int64
	if err := tx.Model(&domain.DockerMountGrant{}).Where("node_id = ? AND project_id = ? AND host_path = ?", node.ID, in.ProjectID, cleanPath).Count(&existing).Error; err != nil {
		return nil, err
	}
	if existing != 0 {
		return nil, clusterError("OPERATION_CONFLICT", "该宿主机路径挂载授权已存在")
	}
	now, err := pipelineDBNow(tx)
	if err != nil {
		return nil, err
	}
	grant := domain.DockerMountGrant{
		ID:        uuid.NewString(),
		NodeID:    node.ID,
		ProjectID: in.ProjectID,
		HostPath:  cleanPath,
		ReadOnly:  readOnly,
		CreatedBy: in.CreatedBy,
		CreatedAt: now,
	}
	if err := tx.Create(&grant).Error; err != nil {
		return nil, err
	}
	return &grant, nil
}

// AllocateDockerPort reserves a collision-free host port bound to a project-owned Docker resource.
func AllocateDockerPort(tx *gorm.DB, in AllocateDockerPortInput) (*domain.DockerPortAllocation, error) {
	if !validUUID(in.NodeID) || !validUUID(in.ProjectID) || !validUUID(in.ResourceID) {
		return nil, clusterError("VALIDATION_FAILED", "节点、项目或资源 ID 无效")
	}
	if in.Protocol != "tcp" && in.Protocol != "udp" {
		return nil, clusterError("VALIDATION_FAILED", "端口协议必须为 tcp 或 udp")
	}
	if in.HostPort < 1 || in.HostPort > 65535 {
		return nil, clusterError("VALIDATION_FAILED", "宿主机端口必须在 1-65535 之间")
	}
	hostIP := strings.TrimSpace(in.HostIP)
	if hostIP == "" {
		hostIP = "0.0.0.0"
	}
	if net.ParseIP(hostIP) == nil {
		return nil, clusterError("VALIDATION_FAILED", "host_ip 格式无效")
	}
	_, node, err := lockClusterAndNode(tx, in.NodeID)
	if err != nil {
		return nil, err
	}
	if node.Status == "revoked" || node.RevokedAt != nil {
		return nil, clusterError("INVALID_STATE", "已吊销节点不可分配端口")
	}
	var res domain.DockerResource
	if err := tx.First(&res, "id = ?", in.ResourceID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, clusterError("NOT_FOUND", "Docker 资源不存在")
		}
		return nil, err
	}
	if res.NodeID != in.NodeID || res.ProjectID != in.ProjectID {
		return nil, clusterError("FORBIDDEN", "Docker 资源不属于当前节点或项目")
	}
	var conflictCount int64
	q := tx.Model(&domain.DockerPortAllocation{}).Where("node_id = ? AND protocol = ? AND host_port = ?", in.NodeID, in.Protocol, in.HostPort)
	if hostIP != "0.0.0.0" {
		q = q.Where("host_ip = ? OR host_ip = ?", hostIP, "0.0.0.0")
	}
	if err := q.Count(&conflictCount).Error; err != nil {
		return nil, err
	}
	if conflictCount != 0 {
		return nil, clusterError("OPERATION_CONFLICT", "宿主机端口已被占用")
	}
	now, err := pipelineDBNow(tx)
	if err != nil {
		return nil, err
	}
	alloc := domain.DockerPortAllocation{
		ID:         uuid.NewString(),
		NodeID:     in.NodeID,
		ProjectID:  in.ProjectID,
		Protocol:   in.Protocol,
		HostIP:     hostIP,
		HostPort:   in.HostPort,
		ResourceID: in.ResourceID,
		CreatedAt:  now,
	}
	if err := tx.Create(&alloc).Error; err != nil {
		return nil, err
	}
	return &alloc, nil
}

// CreateRegistryRobot creates a pull-only registry robot credential with a 30-day default TTL
// and returns the raw secret exactly once.
func CreateRegistryRobot(tx *gorm.DB, in CreateRegistryRobotInput) (*RegistryRobotSecretResult, error) {
	in.Name = strings.TrimSpace(in.Name)
	in.Scopes = strings.TrimSpace(in.Scopes)
	if in.Scopes == "" {
		in.Scopes = "pull"
	}
	if in.Scopes != "pull" {
		return nil, clusterError("VALIDATION_FAILED", "Registry Robot 仅允许 pull 只读权限")
	}
	if !validUUID(in.ProjectID) || !validUUID(in.CreatedBy) || !robotNamePattern.MatchString(in.Name) {
		return nil, clusterError("VALIDATION_FAILED", "项目 ID、创建人或 Robot 名称无效")
	}
	ttlDays := in.TTLDays
	if ttlDays == 0 {
		ttlDays = 30
	}
	if ttlDays < 1 || ttlDays > 365 {
		return nil, clusterError("VALIDATION_FAILED", "Robot 有效期须在 1-365 天之间")
	}
	var project domain.Project
	if err := tx.First(&project, "id = ?", in.ProjectID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, clusterError("NOT_FOUND", "项目不存在")
		}
		return nil, err
	}
	var dup int64
	if err := tx.Model(&domain.RegistryRobot{}).Where("project_id = ? AND name = ?", project.ID, in.Name).Count(&dup).Error; err != nil {
		return nil, err
	}
	if dup != 0 {
		return nil, clusterError("OPERATION_CONFLICT", "同项目 Robot 名称已存在")
	}
	now, err := pipelineDBNow(tx)
	if err != nil {
		return nil, err
	}
	rawSecret := "srr_" + Token()
	robot := domain.RegistryRobot{
		ID:            uuid.NewString(),
		ProjectID:     project.ID,
		EnvironmentID: in.EnvironmentID,
		Name:          in.Name,
		Username:      "robot$" + project.Slug + "+" + in.Name,
		SecretHash:    Hash(rawSecret),
		Scopes:        "pull",
		ExpiresAt:     now.Add(time.Duration(ttlDays) * 24 * time.Hour),
		CreatedBy:     in.CreatedBy,
		CreatedAt:     now,
	}
	if err := tx.Create(&robot).Error; err != nil {
		return nil, err
	}
	return &RegistryRobotSecretResult{Robot: robot, Secret: rawSecret}, nil
}

// RotateRegistryRobot replaces the robot secret while retaining previous_secret_hash for a 24-hour overlap window.
func RotateRegistryRobot(tx *gorm.DB, robotID string) (*RegistryRobotSecretResult, error) {
	if !validUUID(robotID) {
		return nil, clusterError("VALIDATION_FAILED", "Robot ID 无效")
	}
	var robot domain.RegistryRobot
	if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&robot, "id = ?", robotID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, clusterError("NOT_FOUND", "Registry Robot 不存在")
		}
		return nil, err
	}
	now, err := pipelineDBNow(tx)
	if err != nil {
		return nil, err
	}
	if robot.RevokedAt != nil {
		return nil, clusterError("INVALID_STATE", "已吊销 Robot 不可轮换凭证")
	}
	if !robot.ExpiresAt.After(now) {
		return nil, clusterError("INVALID_STATE", "已过期 Robot 不可轮换凭证")
	}
	rawSecret := "srr_" + Token()
	prevUntil := now.Add(24 * time.Hour)
	newExpiry := now.Add(30 * 24 * time.Hour)
	if robot.ExpiresAt.After(newExpiry) {
		newExpiry = robot.ExpiresAt
	}
	res := tx.Model(&domain.RegistryRobot{}).Where("id = ? AND revoked_at IS NULL", robot.ID).Updates(map[string]any{
		"previous_secret_hash": robot.SecretHash,
		"previous_valid_until": prevUntil,
		"secret_hash":          Hash(rawSecret),
		"expires_at":           newExpiry,
	})
	if res.Error != nil {
		return nil, res.Error
	}
	if res.RowsAffected != 1 {
		return nil, clusterError("INVALID_STATE", "Robot 状态已变更")
	}
	robot.PreviousSecretHash = robot.SecretHash
	robot.PreviousValidUntil = &prevUntil
	robot.SecretHash = Hash(rawSecret)
	robot.ExpiresAt = newExpiry
	return &RegistryRobotSecretResult{Robot: robot, Secret: rawSecret}, nil
}

// RevokeRegistryRobot immediately revokes both current and previous robot secrets.
func RevokeRegistryRobot(tx *gorm.DB, robotID string) (*domain.RegistryRobot, error) {
	if !validUUID(robotID) {
		return nil, clusterError("VALIDATION_FAILED", "Robot ID 无效")
	}
	var robot domain.RegistryRobot
	if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&robot, "id = ?", robotID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, clusterError("NOT_FOUND", "Registry Robot 不存在")
		}
		return nil, err
	}
	if robot.RevokedAt != nil {
		return nil, clusterError("INVALID_STATE", "Robot 已吊销")
	}
	now, err := pipelineDBNow(tx)
	if err != nil {
		return nil, err
	}
	res := tx.Model(&domain.RegistryRobot{}).Where("id = ? AND revoked_at IS NULL", robot.ID).Updates(map[string]any{
		"revoked_at":           now,
		"previous_secret_hash": "",
		"previous_valid_until": nil,
	})
	if res.Error != nil {
		return nil, res.Error
	}
	if res.RowsAffected != 1 {
		return nil, clusterError("INVALID_STATE", "Robot 状态已变更")
	}
	robot.RevokedAt = &now
	robot.PreviousSecretHash = ""
	robot.PreviousValidUntil = nil
	return &robot, nil
}

// AuthenticateRegistryRobot verifies a pull-only robot username and secret against active or overlap hashes.
func AuthenticateRegistryRobot(tx *gorm.DB, username, rawSecret string) (*domain.RegistryRobot, error) {
	if !strings.HasPrefix(rawSecret, "srr_") || len(rawSecret) != 47 || strings.TrimSpace(username) == "" {
		return nil, clusterError("INVALID_CREDENTIAL", "Robot 凭证无效")
	}
	var robot domain.RegistryRobot
	if err := tx.First(&robot, "username = ?", username).Error; err != nil {
		return nil, clusterError("INVALID_CREDENTIAL", "Robot 凭证无效")
	}
	now, err := pipelineDBNow(tx)
	if err != nil {
		return nil, err
	}
	if robot.RevokedAt != nil || !robot.ExpiresAt.After(now) {
		return nil, clusterError("INVALID_CREDENTIAL", "Robot 已吊销或已过期")
	}
	gotHash := Hash(rawSecret)
	currentMatch := subtle.ConstantTimeCompare([]byte(gotHash), []byte(robot.SecretHash)) == 1
	prevMatch := robot.PreviousSecretHash != "" && robot.PreviousValidUntil != nil && now.Before(*robot.PreviousValidUntil) && subtle.ConstantTimeCompare([]byte(gotHash), []byte(robot.PreviousSecretHash)) == 1
	if !currentMatch && !prevMatch {
		return nil, clusterError("INVALID_CREDENTIAL", "Robot 密钥不匹配")
	}
	return &robot, nil
}
