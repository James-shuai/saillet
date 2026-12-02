package domain

import (
	"time"

	"gorm.io/gorm"
)

// Cluster represents a managed or imported Docker/Kubernetes runtime cluster.
type Cluster struct {
	ID                   string    `json:"id" gorm:"column:id;primaryKey"`
	ProjectID            string    `json:"project_id" gorm:"column:project_id"`
	Name                 string    `json:"name" gorm:"column:name"`
	RuntimeKind          string    `json:"runtime_kind" gorm:"column:runtime_kind"`
	Distribution         string    `json:"distribution" gorm:"column:distribution"`
	ProvisioningMode     string    `json:"provisioning_mode" gorm:"column:provisioning_mode"`
	Topology             string    `json:"topology" gorm:"column:topology"`
	APIEndpoint          string    `json:"api_endpoint" gorm:"column:api_endpoint"`
	BootstrapMethod      string    `json:"bootstrap_method" gorm:"column:bootstrap_method"`
	HasJoinConfig        bool      `json:"has_join_config" gorm:"-"`
	KubeconfigKeyVersion string    `json:"-" gorm:"column:kubeconfig_key_version"`
	KubeconfigNonce      []byte    `json:"-" gorm:"column:kubeconfig_nonce"`
	KubeconfigCiphertext []byte    `json:"-" gorm:"column:kubeconfig_ciphertext"`
	JoinKeyVersion       string    `json:"-" gorm:"column:join_key_version"`
	JoinNonce            []byte    `json:"-" gorm:"column:join_nonce"`
	JoinCiphertext       []byte    `json:"-" gorm:"column:join_ciphertext"`
	Status               string    `json:"status" gorm:"column:status"`
	InstallStage         string    `json:"install_stage" gorm:"column:install_stage"`
	Revision             int64     `json:"revision" gorm:"column:revision"`
	CreatedBy            string    `json:"created_by" gorm:"column:created_by"`
	CreatedAt            time.Time `json:"created_at" gorm:"column:created_at"`
	UpdatedAt            time.Time `json:"updated_at" gorm:"column:updated_at"`
}

func (Cluster) TableName() string { return "clusters" }

// AfterFind populates computed presentation flags from persisted encrypted join metadata.
func (c *Cluster) AfterFind(_ *gorm.DB) error {
	c.HasJoinConfig = len(c.JoinCiphertext) > 0
	return nil
}

// ClusterJoinConfig stores encrypted join metadata used by worker nodes joining a Kubernetes cluster.
type ClusterJoinConfig struct {
	Method      string `json:"method"`
	MasterURL   string `json:"master_url"`
	JoinToken   string `json:"join_token"`
	CACertHash  string `json:"ca_cert_hash"`
	JoinCommand string `json:"join_command"`
}

// ClusterCapability records detected capabilities for a Kubernetes/Docker cluster.
type ClusterCapability struct {
	ClusterID            string    `json:"cluster_id" gorm:"column:cluster_id;primaryKey"`
	K8sVersion           string    `json:"k8s_version" gorm:"column:k8s_version"`
	CNI                  string    `json:"cni" gorm:"column:cni"`
	Ingress              string    `json:"ingress" gorm:"column:ingress"`
	StorageClass         string    `json:"storage_class" gorm:"column:storage_class"`
	HostMetricsAvailable bool      `json:"host_metrics_available" gorm:"column:host_metrics_available"`
	ExecSupported        bool      `json:"exec_supported" gorm:"column:exec_supported"`
	DetectedAt           time.Time `json:"detected_at" gorm:"column:detected_at"`
}

func (ClusterCapability) TableName() string { return "cluster_capabilities" }

// ClusterNode represents an enrolled or pending host/node managed by a Saillet Agent.
type ClusterNode struct {
	ID                   string     `json:"id" gorm:"column:id;primaryKey"`
	ClusterID            string     `json:"cluster_id" gorm:"column:cluster_id"`
	Name                 string     `json:"name" gorm:"column:name"`
	Role                 string     `json:"role" gorm:"column:role"`
	Architecture         string     `json:"architecture" gorm:"column:architecture"`
	OS                   string     `json:"os" gorm:"column:os"`
	Status               string     `json:"status" gorm:"column:status"`
	PubkeyFingerprint    string     `json:"pubkey_fingerprint" gorm:"column:pubkey_fingerprint"`
	CertificateSerial    string     `json:"certificate_serial" gorm:"column:certificate_serial"`
	CertificateExpiresAt *time.Time `json:"certificate_expires_at" gorm:"column:certificate_expires_at"`
	LastHeartbeatAt      *time.Time `json:"last_heartbeat_at" gorm:"column:last_heartbeat_at"`
	LastCPUPercent       *float64   `json:"last_cpu_percent" gorm:"column:last_cpu_percent"`
	LastMemoryUsedBytes  *int64     `json:"last_memory_used_bytes" gorm:"column:last_memory_used_bytes"`
	LastDiskUsedBytes    *int64     `json:"last_disk_used_bytes" gorm:"column:last_disk_used_bytes"`
	LastMemoryTotalBytes *int64     `json:"last_memory_total_bytes" gorm:"column:last_memory_total_bytes"`
	LastDiskTotalBytes   *int64     `json:"last_disk_total_bytes" gorm:"column:last_disk_total_bytes"`
	LastMemoryPercent    *float64   `json:"last_memory_percent" gorm:"column:last_memory_percent"`
	LastDiskPercent      *float64   `json:"last_disk_percent" gorm:"column:last_disk_percent"`
	LabelsJSON           string     `json:"labels_json" gorm:"column:labels_json"`
	TaintsJSON           string     `json:"taints_json" gorm:"column:taints_json"`
	Revision             int64      `json:"revision" gorm:"column:revision"`
	RevokedAt            *time.Time `json:"revoked_at" gorm:"column:revoked_at"`
	CreatedAt            time.Time  `json:"created_at" gorm:"column:created_at"`
	UpdatedAt            time.Time  `json:"updated_at" gorm:"column:updated_at"`
}

func (ClusterNode) TableName() string { return "cluster_nodes" }

// NodeEnrollment stores single-use bootstrap or recovery token metadata (never plaintext tokens).
type NodeEnrollment struct {
	ID                string     `json:"id" gorm:"column:id;primaryKey"`
	ClusterID         string     `json:"cluster_id" gorm:"column:cluster_id"`
	NodeID            string     `json:"node_id" gorm:"column:node_id"`
	Purpose           string     `json:"purpose" gorm:"column:purpose"`
	TokenHash         string     `json:"-" gorm:"column:token_hash"`
	PubkeyFingerprint string     `json:"pubkey_fingerprint" gorm:"column:pubkey_fingerprint"`
	CSRHash           string     `json:"-" gorm:"column:csr_hash"`
	CertificateSerial string     `json:"-" gorm:"column:certificate_serial"`
	ExpiresAt         time.Time  `json:"expires_at" gorm:"column:expires_at"`
	UsedAt            *time.Time `json:"used_at" gorm:"column:used_at"`
	RevokedAt         *time.Time `json:"revoked_at" gorm:"column:revoked_at"`
	CreatedBy         string     `json:"created_by" gorm:"column:created_by"`
	CreatedAt         time.Time  `json:"created_at" gorm:"column:created_at"`
}

func (NodeEnrollment) TableName() string { return "node_enrollments" }

// NodeCertificate tracks issued, pending, superseded, and revoked Agent mTLS certificates.
type NodeCertificate struct {
	ID                string     `json:"id" gorm:"column:id;primaryKey"`
	NodeID            string     `json:"node_id" gorm:"column:node_id"`
	Serial            string     `json:"serial" gorm:"column:serial"`
	PubkeyFingerprint string     `json:"pubkey_fingerprint" gorm:"column:pubkey_fingerprint"`
	CertificatePEM    string     `json:"certificate_pem" gorm:"column:certificate_pem"`
	CSRHash           string     `json:"-" gorm:"column:csr_hash"`
	PreviousSerial    string     `json:"previous_serial" gorm:"column:previous_serial"`
	Status            string     `json:"status" gorm:"column:status"`
	OperationID       string     `json:"operation_id" gorm:"column:operation_id"`
	NotBefore         time.Time  `json:"not_before" gorm:"column:not_before"`
	NotAfter          time.Time  `json:"not_after" gorm:"column:not_after"`
	OverlapUntil      *time.Time `json:"overlap_until" gorm:"column:overlap_until"`
	CreatedAt         time.Time  `json:"created_at" gorm:"column:created_at"`
	ConfirmedAt       *time.Time `json:"confirmed_at" gorm:"column:confirmed_at"`
	RevokedAt         *time.Time `json:"revoked_at" gorm:"column:revoked_at"`
}

func (NodeCertificate) TableName() string { return "node_certificates" }

// NodeCommand represents a declarative, allowlisted operation queued for a node agent.
type NodeCommand struct {
	ID             string    `json:"id" gorm:"column:id;primaryKey"`
	ClusterID      string    `json:"cluster_id" gorm:"column:cluster_id"`
	NodeID         string    `json:"node_id" gorm:"column:node_id"`
	Action         string    `json:"action" gorm:"column:action"`
	ProjectID      string    `json:"project_id" gorm:"column:project_id"`
	EnvironmentID  string    `json:"environment_id" gorm:"column:environment_id"`
	Generation     int64     `json:"generation" gorm:"column:generation"`
	IdempotencyKey string    `json:"idempotency_key" gorm:"column:idempotency_key"`
	PayloadJSON    string    `json:"payload_json" gorm:"column:payload_json"`
	PayloadHash    string    `json:"payload_hash" gorm:"column:payload_hash"`
	Status         string    `json:"status" gorm:"column:status"`
	EvidenceRef    string    `json:"evidence_ref" gorm:"column:evidence_ref"`
	ErrorMessage   string    `json:"error_message,omitempty" gorm:"column:error_message"`
	CreatedBy      string    `json:"created_by" gorm:"column:created_by"`
	DeadlineAt     time.Time `json:"deadline_at" gorm:"column:deadline_at"`
	CreatedAt      time.Time `json:"created_at" gorm:"column:created_at"`
	UpdatedAt      time.Time `json:"updated_at" gorm:"column:updated_at"`
}

func (NodeCommand) TableName() string { return "node_commands" }

// DockerResource represents a governed container, volume, or network owned by a project/team.
type DockerResource struct {
	ID            string    `json:"id" gorm:"column:id;primaryKey"`
	NodeID        string    `json:"node_id" gorm:"column:node_id"`
	ProjectID     string    `json:"project_id" gorm:"column:project_id"`
	TeamID        string    `json:"team_id" gorm:"column:team_id"`
	EnvironmentID string    `json:"environment_id" gorm:"column:environment_id"`
	Kind          string    `json:"kind" gorm:"column:kind"`
	LogicalName   string    `json:"logical_name" gorm:"column:logical_name"`
	PhysicalID    string    `json:"physical_id" gorm:"column:physical_id"`
	Status        string    `json:"status" gorm:"column:status"`
	CreatedAt     time.Time `json:"created_at" gorm:"column:created_at"`
	UpdatedAt     time.Time `json:"updated_at" gorm:"column:updated_at"`
}

func (DockerResource) TableName() string { return "docker_resources" }

// DockerMountGrant authorizes a specific host path for a project on a Docker host node.
type DockerMountGrant struct {
	ID        string    `json:"id" gorm:"column:id;primaryKey"`
	NodeID    string    `json:"node_id" gorm:"column:node_id"`
	ProjectID string    `json:"project_id" gorm:"column:project_id"`
	HostPath  string    `json:"host_path" gorm:"column:host_path"`
	ReadOnly  bool      `json:"read_only" gorm:"column:read_only"`
	CreatedBy string    `json:"created_by" gorm:"column:created_by"`
	CreatedAt time.Time `json:"created_at" gorm:"column:created_at"`
}

func (DockerMountGrant) TableName() string { return "docker_mount_grants" }

// DockerPortAllocation reserves a unique (node, protocol, host_ip, host_port) for a Docker resource.
type DockerPortAllocation struct {
	ID         string    `json:"id" gorm:"column:id;primaryKey"`
	NodeID     string    `json:"node_id" gorm:"column:node_id"`
	ProjectID  string    `json:"project_id" gorm:"column:project_id"`
	Protocol   string    `json:"protocol" gorm:"column:protocol"`
	HostIP     string    `json:"host_ip" gorm:"column:host_ip"`
	HostPort   int       `json:"host_port" gorm:"column:host_port"`
	ResourceID string    `json:"resource_id" gorm:"column:resource_id"`
	CreatedAt  time.Time `json:"created_at" gorm:"column:created_at"`
}

func (DockerPortAllocation) TableName() string { return "docker_port_allocations" }

// MetricSample records a sequenced host telemetry sample reported by a node agent.
type MetricSample struct {
	ID               string    `json:"id" gorm:"column:id;primaryKey"`
	NodeID           string    `json:"node_id" gorm:"column:node_id"`
	Sequence         int64     `json:"sequence" gorm:"column:sequence"`
	SampledAt        time.Time `json:"sampled_at" gorm:"column:sampled_at"`
	ReceivedAt       time.Time `json:"received_at" gorm:"column:received_at"`
	CPUPercent       *float64  `json:"cpu_percent" gorm:"column:cpu_percent"`
	MemoryUsedBytes  *int64    `json:"memory_used_bytes" gorm:"column:memory_used_bytes"`
	DiskUsedBytes    *int64    `json:"disk_used_bytes" gorm:"column:disk_used_bytes"`
	MemoryTotalBytes *int64    `json:"memory_total_bytes,omitempty" gorm:"column:memory_total_bytes"`
	DiskTotalBytes   *int64    `json:"disk_total_bytes,omitempty" gorm:"column:disk_total_bytes"`
	MemoryPercent    *float64  `json:"memory_percent,omitempty" gorm:"column:memory_percent"`
	DiskPercent      *float64  `json:"disk_percent,omitempty" gorm:"column:disk_percent"`
	NetworkRXBytes   *int64    `json:"network_rx_bytes" gorm:"column:network_rx_bytes"`
	NetworkTXBytes   *int64    `json:"network_tx_bytes" gorm:"column:network_tx_bytes"`
	ContainerCount   *int      `json:"container_count" gorm:"column:container_count"`
}

func (MetricSample) TableName() string { return "metric_samples" }

// AlertRule defines a threshold-based operational alert rule.
type AlertRule struct {
	ID              string    `json:"id" gorm:"column:id;primaryKey"`
	ProjectID       string    `json:"project_id" gorm:"column:project_id"`
	Name            string    `json:"name" gorm:"column:name"`
	Metric          string    `json:"metric" gorm:"column:metric"`
	Threshold       float64   `json:"threshold" gorm:"column:threshold"`
	DurationSeconds int       `json:"duration_seconds" gorm:"column:duration_seconds"`
	Severity        string    `json:"severity" gorm:"column:severity"`
	Enabled         bool      `json:"enabled" gorm:"column:enabled"`
	CreatedBy       string    `json:"created_by" gorm:"column:created_by"`
	CreatedAt       time.Time `json:"created_at" gorm:"column:created_at"`
}

func (AlertRule) TableName() string { return "alert_rules" }

// AlertEvent tracks firing, resolved, or suppressed alert instances.
type AlertEvent struct {
	ID          string     `json:"id" gorm:"column:id;primaryKey"`
	RuleID      string     `json:"rule_id" gorm:"column:rule_id"`
	NodeID      string     `json:"node_id" gorm:"column:node_id"`
	ProjectID   string     `json:"project_id" gorm:"column:project_id"`
	Fingerprint string     `json:"fingerprint" gorm:"column:fingerprint"`
	Status      string     `json:"status" gorm:"column:status"`
	Message     string     `json:"message" gorm:"column:message"`
	FiredAt     time.Time  `json:"fired_at" gorm:"column:fired_at"`
	ResolvedAt  *time.Time `json:"resolved_at" gorm:"column:resolved_at"`
}

func (AlertEvent) TableName() string { return "alert_events" }

// RegistryRobot represents a pull-only project registry robot credential.
type RegistryRobot struct {
	ID                 string     `json:"id" gorm:"column:id;primaryKey"`
	ProjectID          string     `json:"project_id" gorm:"column:project_id"`
	EnvironmentID      string     `json:"environment_id" gorm:"column:environment_id"`
	Name               string     `json:"name" gorm:"column:name"`
	Username           string     `json:"username" gorm:"column:username"`
	SecretHash         string     `json:"-" gorm:"column:secret_hash"`
	PreviousSecretHash string     `json:"-" gorm:"column:previous_secret_hash"`
	PreviousValidUntil *time.Time `json:"previous_valid_until" gorm:"column:previous_valid_until"`
	Scopes             string     `json:"scopes" gorm:"column:scopes"`
	ExpiresAt          time.Time  `json:"expires_at" gorm:"column:expires_at"`
	RevokedAt          *time.Time `json:"revoked_at" gorm:"column:revoked_at"`
	CreatedBy          string     `json:"created_by" gorm:"column:created_by"`
	CreatedAt          time.Time  `json:"created_at" gorm:"column:created_at"`
}

func (RegistryRobot) TableName() string { return "registry_robots" }
