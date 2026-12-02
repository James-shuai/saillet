package domain

import (
	"time"

	"gorm.io/gorm"
)

const (
	EnvStatusReady         = "ready"
	EnvStatusUnknownFrozen = "unknown_frozen"

	ReleaseStatusPending         = "pending"
	ReleaseStatusPreparing       = "preparing"
	ReleaseStatusApplying        = "applying"
	ReleaseStatusVerifying       = "verifying"
	ReleaseStatusHealthy         = "healthy"
	ReleaseStatusFailed          = "failed"
	ReleaseStatusUnknown         = "unknown"
	ReleaseStatusRollbackPending = "rollback_pending"
	ReleaseStatusRolledBack      = "rolled_back"

	ReleaseResourcePlanned = "planned"
	ReleaseResourceApplied = "applied"
	ReleaseResourceHealthy = "healthy"
	ReleaseResourceFailed  = "failed"
	ReleaseResourceUnknown = "unknown"
)

// CanTransitionRelease reports whether an AppRelease may transition from one state to another.
func CanTransitionRelease(from, to string) bool {
	switch from {
	case ReleaseStatusPending, ReleaseStatusRollbackPending:
		return to == ReleaseStatusPreparing || to == ReleaseStatusFailed
	case ReleaseStatusPreparing:
		return to == ReleaseStatusApplying || to == ReleaseStatusFailed
	case ReleaseStatusApplying:
		return to == ReleaseStatusVerifying || to == ReleaseStatusFailed || to == ReleaseStatusUnknown
	case ReleaseStatusVerifying:
		return to == ReleaseStatusHealthy || to == ReleaseStatusFailed || to == ReleaseStatusUnknown
	case ReleaseStatusUnknown:
		return to == ReleaseStatusHealthy || to == ReleaseStatusFailed
	case ReleaseStatusHealthy:
		return to == ReleaseStatusRolledBack
	}
	return false
}

// Application represents a deployable application scoped to a project and owning team.
type Application struct {
	ID                          string    `json:"id" gorm:"column:id;primaryKey"`
	ProjectID                   string    `json:"project_id" gorm:"column:project_id"`
	TeamID                      string    `json:"team_id" gorm:"column:team_id"`
	Name                        string    `json:"name" gorm:"column:name"`
	Slug                        string    `json:"slug" gorm:"column:slug"`
	Description                 string    `json:"description" gorm:"column:description"`
	DefaultRegistryRepositoryID string    `json:"default_registry_repository_id" gorm:"column:default_registry_repository_id"`
	DefaultImageTag             string    `json:"default_image_tag" gorm:"column:default_image_tag"`
	Revision                    int64     `json:"revision" gorm:"column:revision"`
	CreatedAt                   time.Time `json:"created_at" gorm:"column:created_at"`
}

func (Application) TableName() string { return "applications" }

// Environment represents a deployment target environment for an application.
type Environment struct {
	ID                string    `json:"id" gorm:"column:id;primaryKey"`
	ProjectID         string    `json:"project_id" gorm:"column:project_id"`
	ApplicationID     string    `json:"application_id" gorm:"column:application_id"`
	TeamID            string    `json:"team_id" gorm:"column:team_id"`
	Name              string    `json:"name" gorm:"column:name"`
	TargetKind        string    `json:"target_kind" gorm:"column:target_kind"`
	ClusterID         string    `json:"cluster_id" gorm:"column:cluster_id"`
	Namespace         string    `json:"namespace" gorm:"column:namespace"`
	DockerNodeID      string    `json:"docker_node_id" gorm:"column:docker_node_id"`
	DeployStrategy    string    `json:"deploy_strategy" gorm:"column:deploy_strategy"`
	RequireApproval   bool      `json:"require_approval" gorm:"column:require_approval"`
	NextGeneration    int64     `json:"next_generation" gorm:"column:next_generation"`
	DesiredReleaseID  string    `json:"desired_release_id" gorm:"column:desired_release_id"`
	CurrentReleaseID  string    `json:"current_release_id" gorm:"column:current_release_id"`
	ActiveOperationID string    `json:"active_operation_id" gorm:"column:active_operation_id"`
	Status            string    `json:"status" gorm:"column:status"`
	Revision          int64     `json:"revision" gorm:"column:revision"`
	CreatedAt         time.Time `json:"created_at" gorm:"column:created_at"`
	UpdatedAt         time.Time `json:"updated_at" gorm:"column:updated_at"`
}

func (Environment) TableName() string { return "environments" }

// EnvironmentPermission configures per-environment deploy, approve, and rollback grants.
type EnvironmentPermission struct {
	ID            string `json:"id" gorm:"column:id;primaryKey"`
	EnvironmentID string `json:"environment_id" gorm:"column:environment_id"`
	SubjectType   string `json:"subject_type" gorm:"column:subject_type"`
	SubjectID     string `json:"subject_id" gorm:"column:subject_id"`
	CanDeploy     bool   `json:"can_deploy" gorm:"column:can_deploy"`
	CanApprove    bool   `json:"can_approve" gorm:"column:can_approve"`
	CanRollback   bool   `json:"can_rollback" gorm:"column:can_rollback"`
}

func (EnvironmentPermission) TableName() string { return "environment_permissions" }

// ConfigVersion stores an immutable versioned configuration object for a project.
type ConfigVersion struct {
	ID          string    `json:"id" gorm:"column:id;primaryKey"`
	ProjectID   string    `json:"project_id" gorm:"column:project_id"`
	Name        string    `json:"name" gorm:"column:name"`
	Version     int64     `json:"version" gorm:"column:version"`
	DataJSON    string    `json:"data_json" gorm:"column:data_json"`
	ContentHash string    `json:"content_hash" gorm:"column:content_hash"`
	CreatedBy   string    `json:"created_by" gorm:"column:created_by"`
	CreatedAt   time.Time `json:"created_at" gorm:"column:created_at"`
}

func (ConfigVersion) TableName() string { return "config_versions" }

// SecretVersion stores an encrypted secret version. Sensitive fields are never serialized.
type SecretVersion struct {
	ID          string    `json:"id" gorm:"column:id;primaryKey"`
	ProjectID   string    `json:"project_id" gorm:"column:project_id"`
	Name        string    `json:"name" gorm:"column:name"`
	Version     int64     `json:"version" gorm:"column:version"`
	KeyVersion  string    `json:"-" gorm:"column:key_version"`
	Nonce       []byte    `json:"-" gorm:"column:nonce"`
	Ciphertext  []byte    `json:"-" gorm:"column:ciphertext"`
	ContentHash string    `json:"content_hash" gorm:"column:content_hash"`
	HasSecret   bool      `json:"has_secret" gorm:"-"`
	CreatedBy   string    `json:"created_by" gorm:"column:created_by"`
	CreatedAt   time.Time `json:"created_at" gorm:"column:created_at"`
}

func (SecretVersion) TableName() string { return "secret_versions" }

// AfterFind populates HasSecret without exposing encrypted bytes.
func (s *SecretVersion) AfterFind(_ *gorm.DB) error {
	s.HasSecret = len(s.Ciphertext) > 0
	return nil
}

// Metadata returns a metadata-only representation of SecretVersion.
func (s SecretVersion) Metadata() SecretVersionMetadata {
	return SecretVersionMetadata{
		ID:          s.ID,
		ProjectID:   s.ProjectID,
		Name:        s.Name,
		Version:     s.Version,
		ContentHash: s.ContentHash,
		HasSecret:   s.HasSecret || len(s.Ciphertext) > 0,
		CreatedBy:   s.CreatedBy,
		CreatedAt:   s.CreatedAt,
	}
}

// SecretVersionMetadata is a safe metadata-only DTO for secret versions.
type SecretVersionMetadata struct {
	ID          string    `json:"id"`
	ProjectID   string    `json:"project_id"`
	Name        string    `json:"name"`
	Version     int64     `json:"version"`
	ContentHash string    `json:"content_hash"`
	HasSecret   bool      `json:"has_secret"`
	CreatedBy   string    `json:"created_by"`
	CreatedAt   time.Time `json:"created_at"`
}

// AppRelease represents an immutable generation-ordered deployment or rollback release.
type AppRelease struct {
	ID                   string    `json:"id" gorm:"column:id;primaryKey"`
	ProjectID            string    `json:"project_id" gorm:"column:project_id"`
	ApplicationID        string    `json:"application_id" gorm:"column:application_id"`
	EnvironmentID        string    `json:"environment_id" gorm:"column:environment_id"`
	Generation           int64     `json:"generation" gorm:"column:generation"`
	PreviousReleaseID    string    `json:"previous_release_id" gorm:"column:previous_release_id"`
	RollbackOfReleaseID  string    `json:"rollback_of_release_id" gorm:"column:rollback_of_release_id"`
	RegistryRepositoryID string    `json:"registry_repository_id" gorm:"column:registry_repository_id"`
	ImageDigest          string    `json:"image_digest" gorm:"column:image_digest"`
	ConfigVersionID      string    `json:"config_version_id" gorm:"column:config_version_id"`
	SecretVersionID      string    `json:"secret_version_id" gorm:"column:secret_version_id"`
	ApprovalID           string    `json:"approval_id" gorm:"column:approval_id"`
	ManifestJSON         string    `json:"manifest_json" gorm:"column:manifest_json"`
	PlanHash             string    `json:"plan_hash" gorm:"column:plan_hash"`
	Status               string    `json:"status" gorm:"column:status"`
	Error                string    `json:"error,omitempty" gorm:"column:error"`
	OperationID          string    `json:"operation_id" gorm:"column:operation_id"`
	ActorID              string    `json:"actor_id" gorm:"column:actor_id"`
	Revision             int64     `json:"revision" gorm:"column:revision"`
	CreatedAt            time.Time `json:"created_at" gorm:"column:created_at"`
	UpdatedAt            time.Time `json:"updated_at" gorm:"column:updated_at"`
}

func (AppRelease) TableName() string { return "app_releases" }

// ReleaseResource tracks an individual target resource belonging to an AppRelease.
type ReleaseResource struct {
	ID              string    `json:"id" gorm:"column:id;primaryKey"`
	ReleaseID       string    `json:"release_id" gorm:"column:release_id"`
	EnvironmentID   string    `json:"environment_id" gorm:"column:environment_id"`
	APIGroup        string    `json:"api_group" gorm:"column:api_group"`
	ResourceKind    string    `json:"resource_kind" gorm:"column:resource_kind"`
	Namespace       string    `json:"namespace" gorm:"column:namespace"`
	Name            string    `json:"name" gorm:"column:name"`
	TargetUID       string    `json:"target_uid" gorm:"column:target_uid"`
	ResourceVersion string    `json:"resource_version" gorm:"column:resource_version"`
	Status          string    `json:"status" gorm:"column:status"`
	UpdatedAt       time.Time `json:"updated_at" gorm:"column:updated_at"`
}

func (ReleaseResource) TableName() string { return "release_resources" }

// ResourceOwnership enforces exclusive environment ownership over a target resource coordinate.
type ResourceOwnership struct {
	ID            string    `json:"id" gorm:"column:id;primaryKey"`
	ClusterID     string    `json:"cluster_id" gorm:"column:cluster_id"`
	APIGroup      string    `json:"api_group" gorm:"column:api_group"`
	ResourceKind  string    `json:"resource_kind" gorm:"column:resource_kind"`
	Namespace     string    `json:"namespace" gorm:"column:namespace"`
	Name          string    `json:"name" gorm:"column:name"`
	ProjectID     string    `json:"project_id" gorm:"column:project_id"`
	TeamID        string    `json:"team_id" gorm:"column:team_id"`
	EnvironmentID string    `json:"environment_id" gorm:"column:environment_id"`
	TargetUID     string    `json:"target_uid" gorm:"column:target_uid"`
	UpdatedAt     time.Time `json:"updated_at" gorm:"column:updated_at"`
}

func (ResourceOwnership) TableName() string { return "resource_ownerships" }

// ResourceReference records dependencies from an environment to configs, secrets, or PVCs.
type ResourceReference struct {
	ID                  string    `json:"id" gorm:"column:id;primaryKey"`
	ProjectID           string    `json:"project_id" gorm:"column:project_id"`
	SourceEnvironmentID string    `json:"source_environment_id" gorm:"column:source_environment_id"`
	TargetKind          string    `json:"target_kind" gorm:"column:target_kind"`
	TargetID            string    `json:"target_id" gorm:"column:target_id"`
	ExternalManaged     bool      `json:"external_managed" gorm:"column:external_managed"`
	CreatedAt           time.Time `json:"created_at" gorm:"column:created_at"`
}

func (ResourceReference) TableName() string { return "resource_references" }
