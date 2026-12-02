package domain

import "time"

// OIDCProvider represents a configured OpenID Connect identity provider.
type OIDCProvider struct {
	ID               string    `json:"id" gorm:"primaryKey"`
	Name             string    `json:"name"`
	Issuer           string    `json:"issuer"`
	AuthURL          string    `json:"auth_url"`
	TokenURL         string    `json:"token_url"`
	JWKSURL          string    `json:"jwks_url"`
	ClientID         string    `json:"client_id"`
	SecretKeyVersion string    `json:"-"`
	SecretNonce      []byte    `json:"-"`
	SecretCiphertext []byte    `json:"-"`
	Scopes           string    `json:"scopes"`
	Status           string    `json:"status"`
	Revision         int64     `json:"revision"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
}

func (OIDCProvider) TableName() string { return "oidc_providers" }

// OIDCIdentity maps an external OIDC (issuer, subject) pair to a local User.
type OIDCIdentity struct {
	ID         string    `json:"id" gorm:"primaryKey"`
	ProviderID string    `json:"provider_id"`
	Issuer     string    `json:"issuer"`
	Subject    string    `json:"subject"`
	UserID     string    `json:"user_id"`
	CreatedAt  time.Time `json:"created_at"`
}

func (OIDCIdentity) TableName() string { return "oidc_identities" }

// OIDCState stores single-use PKCE/nonce/state material for an OIDC login flow.
type OIDCState struct {
	ID           string     `json:"id" gorm:"primaryKey"`
	ProviderID   string     `json:"provider_id"`
	StateHash    string     `json:"-"`
	NonceHash    string     `json:"-"`
	CodeVerifier string     `json:"-"`
	RedirectURI  string     `json:"redirect_uri"`
	ExpiresAt    time.Time  `json:"expires_at"`
	UsedAt       *time.Time `json:"used_at,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
}

func (OIDCState) TableName() string { return "oidc_states" }

// Group represents a global user group that can be bound to project teams.
type Group struct {
	ID          string    `json:"id" gorm:"primaryKey"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	CreatedAt   time.Time `json:"created_at"`
}

func (Group) TableName() string { return "groups" }

// GroupMember links a user to a global group.
type GroupMember struct {
	GroupID   string    `json:"group_id" gorm:"primaryKey"`
	UserID    string    `json:"user_id" gorm:"primaryKey"`
	CreatedAt time.Time `json:"created_at"`
}

func (GroupMember) TableName() string { return "group_members" }

// TeamMember links a project member directly to a project team with a role.
type TeamMember struct {
	TeamID    string    `json:"team_id" gorm:"primaryKey"`
	UserID    string    `json:"user_id" gorm:"primaryKey"`
	Role      string    `json:"role"`
	CreatedAt time.Time `json:"created_at"`
}

func (TeamMember) TableName() string { return "team_members" }

// TeamGroupBinding binds a global group to a project team with a role.
type TeamGroupBinding struct {
	TeamID    string    `json:"team_id" gorm:"primaryKey"`
	GroupID   string    `json:"group_id" gorm:"primaryKey"`
	Role      string    `json:"role"`
	CreatedAt time.Time `json:"created_at"`
}

func (TeamGroupBinding) TableName() string { return "team_group_bindings" }

// LabelExpression defines a Kubernetes-style set-based label selector requirement.
type LabelExpression struct {
	Key      string   `json:"key"`
	Operator string   `json:"operator"`
	Values   []string `json:"values,omitempty"`
}

// ResourcePolicy defines a 5D authorization rule scoped to a project.
type ResourcePolicy struct {
	ID               string     `json:"id" gorm:"primaryKey"`
	ProjectID        string     `json:"project_id"`
	SubjectType      string     `json:"subject_type"`
	SubjectID        string     `json:"subject_id"`
	Effect           string     `json:"effect"`
	Action           string     `json:"action"`
	ResourceType     string     `json:"resource_type"`
	ResourceID       string     `json:"resource_id"`
	ClusterID        string     `json:"cluster_id"`
	Namespace        string     `json:"namespace"`
	APIGroup         string     `json:"api_group"`
	Subresource      string     `json:"subresource"`
	MatchLabels      string     `json:"match_labels"`
	MatchExpressions string     `json:"match_expressions"`
	Status           string     `json:"status"`
	CreatedBy        string     `json:"created_by"`
	CreatedAt        time.Time  `json:"created_at"`
	RevokedAt        *time.Time `json:"revoked_at,omitempty"`
}

func (ResourcePolicy) TableName() string { return "resource_policies" }

// PolicyRevision tracks monotonic policy revision per project.
type PolicyRevision struct {
	ProjectID string    `json:"project_id" gorm:"primaryKey"`
	Revision  int64     `json:"revision"`
	UpdatedAt time.Time `json:"updated_at"`
}

func (PolicyRevision) TableName() string { return "policy_revisions" }

// PolicyEvalInput represents a 5D resource policy evaluation query.
type PolicyEvalInput struct {
	ProjectID    string            `json:"project_id"`
	UserID       string            `json:"user_id"`
	UserRole     string            `json:"user_role,omitempty"`
	Action       string            `json:"action"`
	ResourceType string            `json:"resource_type"`
	ResourceID   string            `json:"resource_id,omitempty"`
	ClusterID    string            `json:"cluster_id,omitempty"`
	Namespace    string            `json:"namespace,omitempty"`
	APIGroup     string            `json:"api_group,omitempty"`
	Subresource  string            `json:"subresource,omitempty"`
	Labels       map[string]string `json:"labels,omitempty"`
	Context      map[string]string `json:"context,omitempty"`
}

// PolicyEvalResult contains the outcome of a 5D policy evaluation.
type PolicyEvalResult struct {
	Allowed          bool   `json:"allowed"`
	Reason           string `json:"reason"`
	MatchedPolicyID  string `json:"matched_policy_id,omitempty"`
	DeniedByPolicyID string `json:"denied_by_policy_id,omitempty"`
	PolicyRevision   int64  `json:"policy_revision"`
}

// CrossTeamResourceRef represents an explicitly approved cross-team resource reference.
type CrossTeamResourceRef struct {
	ResourceType string `json:"resource_type"`
	Name         string `json:"name"`
	OwnerTeamID  string `json:"owner_team_id,omitempty"`
	Action       string `json:"action,omitempty"`
}

// K8sVolumeInput describes a volume in a K8s PodSpec.
type K8sVolumeInput struct {
	Name        string `json:"name"`
	Type        string `json:"type"`
	HostPath    string `json:"host_path,omitempty"`
	TargetName  string `json:"target_name,omitempty"`
	OwnerTeamID string `json:"owner_team_id,omitempty"`
}

// K8sEnvRefInput describes an envFrom or env valueFrom reference in a K8s container.
type K8sEnvRefInput struct {
	Kind        string `json:"kind"`
	Name        string `json:"name"`
	OwnerTeamID string `json:"owner_team_id,omitempty"`
}

// K8sNamedRef describes a named K8s reference with optional owner team metadata.
type K8sNamedRef struct {
	Name        string `json:"name"`
	OwnerTeamID string `json:"owner_team_id,omitempty"`
}

// K8sContainerInput describes a container security and reference profile for K8s admission.
type K8sContainerInput struct {
	Name            string           `json:"name"`
	Image           string           `json:"image,omitempty"`
	Privileged      bool             `json:"privileged,omitempty"`
	CapabilitiesAdd []string         `json:"capabilities_add,omitempty"`
	HostDevices     []string         `json:"host_devices,omitempty"`
	EnvFrom         []K8sEnvRefInput `json:"env_from,omitempty"`
	EnvValueFrom    []K8sEnvRefInput `json:"env_value_from,omitempty"`
}

// K8sPodSpecInput describes a PodSpec for K8s admission validation.
type K8sPodSpecInput struct {
	ServiceAccountName           string              `json:"service_account_name,omitempty"`
	ServiceAccountTeamID         string              `json:"service_account_team_id,omitempty"`
	AutomountServiceAccountToken *bool               `json:"automount_service_account_token,omitempty"`
	HostNetwork                  bool                `json:"host_network,omitempty"`
	HostPID                      bool                `json:"host_pid,omitempty"`
	HostIPC                      bool                `json:"host_ipc,omitempty"`
	Volumes                      []K8sVolumeInput    `json:"volumes,omitempty"`
	Containers                   []K8sContainerInput `json:"containers,omitempty"`
	InitContainers               []K8sContainerInput `json:"init_containers,omitempty"`
	EphemeralContainers          []K8sContainerInput `json:"ephemeral_containers,omitempty"`
	ImagePullSecrets             []K8sNamedRef       `json:"image_pull_secrets,omitempty"`
}

// K8sServiceInput describes a Kubernetes Service selector for admission validation.
type K8sServiceInput struct {
	Selector map[string]string `json:"selector,omitempty"`
}

// K8sAdmissionInput represents the admission validation payload for a K8s object.
type K8sAdmissionInput struct {
	ProjectID                       string                 `json:"project_id"`
	TeamID                          string                 `json:"team_id"`
	ApplicationID                   string                 `json:"application_id,omitempty"`
	EnvironmentID                   string                 `json:"environment_id,omitempty"`
	IsRelease                       bool                   `json:"is_release,omitempty"`
	Operation                       string                 `json:"operation,omitempty"`
	IsClusterAdmin                  bool                   `json:"is_cluster_admin,omitempty"`
	AllowAutomountServiceAccountToken bool                 `json:"allow_automount_service_account_token,omitempty"`
	Kind                            string                 `json:"kind"`
	APIGroup                        string                 `json:"api_group,omitempty"`
	Namespace                       string                 `json:"namespace,omitempty"`
	Name                            string                 `json:"name,omitempty"`
	Labels                          map[string]string      `json:"labels,omitempty"`
	ExistingLabels                  map[string]string      `json:"existing_labels,omitempty"`
	TemplateLabels                  map[string]string      `json:"template_labels,omitempty"`
	JobTemplateLabels               map[string]string      `json:"job_template_labels,omitempty"`
	PodSpec                         *K8sPodSpecInput       `json:"pod_spec,omitempty"`
	Service                         *K8sServiceInput       `json:"service,omitempty"`
	ApprovedCrossTeamRefs           []CrossTeamResourceRef `json:"approved_cross_team_refs,omitempty"`
	ResourceTeamMap                 map[string]string      `json:"resource_team_map,omitempty"`
}

// DockerMountInput describes a container mount for Docker admission.
type DockerMountInput struct {
	Type           string `json:"type"`
	Source         string `json:"source"`
	Target         string `json:"target"`
	OwnerProjectID string `json:"owner_project_id,omitempty"`
	Shared         bool   `json:"shared,omitempty"`
	ReadOnly       bool   `json:"read_only,omitempty"`
}

// DockerVolumeFromInput describes a volumes-from container reference.
type DockerVolumeFromInput struct {
	Container      string `json:"container"`
	OwnerProjectID string `json:"owner_project_id,omitempty"`
}

// DockerNetworkInput describes a Docker network attachment.
type DockerNetworkInput struct {
	Name           string `json:"name"`
	OwnerProjectID string `json:"owner_project_id,omitempty"`
	Shared         bool   `json:"shared,omitempty"`
}

// DockerPortBinding describes a host-to-container port mapping.
type DockerPortBinding struct {
	HostIP        string `json:"host_ip,omitempty"`
	HostPort      int    `json:"host_port"`
	ContainerPort int    `json:"container_port"`
	Protocol      string `json:"protocol,omitempty"`
}

// DockerAdmissionInput represents the admission validation payload for a Docker container.
type DockerAdmissionInput struct {
	ProjectID         string                  `json:"project_id"`
	TeamID            string                  `json:"team_id,omitempty"`
	IsAdmin           bool                    `json:"is_admin,omitempty"`
	ContainerName     string                  `json:"container_name,omitempty"`
	Image             string                  `json:"image,omitempty"`
	Privileged        bool                    `json:"privileged,omitempty"`
	NetworkMode       string                  `json:"network_mode,omitempty"`
	PidMode           string                  `json:"pid_mode,omitempty"`
	IpcMode           string                  `json:"ipc_mode,omitempty"`
	CapabilitiesAdd   []string                `json:"capabilities_add,omitempty"`
	Devices           []string                `json:"devices,omitempty"`
	Mounts            []DockerMountInput      `json:"mounts,omitempty"`
	VolumesFrom       []DockerVolumeFromInput `json:"volumes_from,omitempty"`
	Networks          []DockerNetworkInput    `json:"networks,omitempty"`
	ApprovedHostPaths []string                `json:"approved_host_paths,omitempty"`
	PortBindings      []DockerPortBinding     `json:"port_bindings,omitempty"`
	UsedHostPorts     []int                   `json:"used_host_ports,omitempty"`
}

// AdmissionDecision is the result of K8s or Docker admission validation.
type AdmissionDecision struct {
	Allowed          bool              `json:"allowed"`
	Violations       []string          `json:"violations,omitempty"`
	NormalizedLabels map[string]string `json:"normalized_labels,omitempty"`
}
