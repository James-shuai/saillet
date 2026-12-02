package domain

import "time"

// RegistryNamespace tracks logical quota and reservations per project.
type RegistryNamespace struct {
	ID            string    `json:"id" gorm:"column:id;primaryKey"`
	ProjectID     string    `json:"project_id" gorm:"column:project_id"`
	QuotaBytes    int64     `json:"quota_bytes" gorm:"column:quota_bytes"`
	UsedBytes     int64     `json:"used_bytes" gorm:"column:used_bytes"`
	ReservedBytes int64     `json:"reserved_bytes" gorm:"column:reserved_bytes"`
	Revision      int64     `json:"revision" gorm:"column:revision"`
	UpdatedAt     time.Time `json:"updated_at" gorm:"column:updated_at"`
}

func (RegistryNamespace) TableName() string { return "registry_namespaces" }

// RegistryRepository represents a logical OCI repository scoped to a project.
type RegistryRepository struct {
	ID          string    `json:"id" gorm:"column:id;primaryKey"`
	ProjectID   string    `json:"project_id" gorm:"column:project_id"`
	Name        string    `json:"name" gorm:"column:name"`
	FullPath    string    `json:"full_path" gorm:"column:full_path"`
	Visibility  string    `json:"visibility" gorm:"column:visibility"`
	Description string    `json:"description" gorm:"column:description"`
	CreatedAt   time.Time `json:"created_at" gorm:"column:created_at"`
}

func (RegistryRepository) TableName() string { return "registry_repositories" }

// OCIObject represents a content-addressed blob, manifest, or image index.
type OCIObject struct {
	Digest    string    `json:"digest" gorm:"column:digest;primaryKey"`
	MediaType string    `json:"media_type" gorm:"column:media_type"`
	SizeBytes int64     `json:"size_bytes" gorm:"column:size_bytes"`
	Kind      string    `json:"kind" gorm:"column:kind"`
	CreatedAt time.Time `json:"created_at" gorm:"column:created_at"`
}

func (OCIObject) TableName() string { return "oci_objects" }

// OCIEdge records a parent-to-child reference edge in the OCI DAG.
type OCIEdge struct {
	ParentDigest string `json:"parent_digest" gorm:"column:parent_digest;primaryKey"`
	ChildDigest  string `json:"child_digest" gorm:"column:child_digest;primaryKey"`
	Ordinal      int    `json:"ordinal" gorm:"column:ordinal"`
}

func (OCIEdge) TableName() string { return "oci_edges" }

// OCITag maps a mutable tag name in a repository to an immutable digest.
type OCITag struct {
	ID           string    `json:"id" gorm:"column:id;primaryKey"`
	RepositoryID string    `json:"repository_id" gorm:"column:repository_id"`
	Tag          string    `json:"tag" gorm:"column:tag"`
	Digest       string    `json:"digest" gorm:"column:digest"`
	UpdatedBy    string    `json:"updated_by" gorm:"column:updated_by"`
	UpdatedAt    time.Time `json:"updated_at" gorm:"column:updated_at"`
}

func (OCITag) TableName() string { return "oci_tags" }

// ProjectObjectRef tracks deduplicated logical byte accounting per project and digest.
type ProjectObjectRef struct {
	ProjectID string `json:"project_id" gorm:"column:project_id;primaryKey"`
	Digest    string `json:"digest" gorm:"column:digest;primaryKey"`
	SizeBytes int64  `json:"size_bytes" gorm:"column:size_bytes"`
	RefCount  int    `json:"ref_count" gorm:"column:ref_count"`
}

func (ProjectObjectRef) TableName() string { return "project_object_refs" }

// OCIUpload tracks an active or completed OCI blob upload session mapped to upstream.
type OCIUpload struct {
	ID              string    `json:"id" gorm:"column:id;primaryKey"`
	ProjectID       string    `json:"project_id" gorm:"column:project_id"`
	RepositoryID    string    `json:"repository_id" gorm:"column:repository_id"`
	BackendUUID     string    `json:"-" gorm:"column:backend_uuid"`
	BackendLocation string    `json:"-" gorm:"column:backend_location"`
	ActorID         string    `json:"actor_id" gorm:"column:actor_id"`
	OffsetBytes     int64     `json:"offset_bytes" gorm:"column:offset_bytes"`
	ReservedBytes   int64     `json:"reserved_bytes" gorm:"column:reserved_bytes"`
	CandidateDigest string    `json:"candidate_digest" gorm:"column:candidate_digest"`
	Status          string    `json:"status" gorm:"column:status"`
	ExpiresAt       time.Time `json:"expires_at" gorm:"column:expires_at"`
	CreatedAt       time.Time `json:"created_at" gorm:"column:created_at"`
	UpdatedAt       time.Time `json:"updated_at" gorm:"column:updated_at"`
}

func (OCIUpload) TableName() string { return "oci_uploads" }

// QuotaReservation records a logical byte reservation for an upload or operation.
type QuotaReservation struct {
	ID          string    `json:"id" gorm:"column:id;primaryKey"`
	ProjectID   string    `json:"project_id" gorm:"column:project_id"`
	UploadID    string    `json:"upload_id" gorm:"column:upload_id"`
	OperationID string    `json:"operation_id" gorm:"column:operation_id"`
	Bytes       int64     `json:"bytes" gorm:"column:bytes"`
	Status      string    `json:"status" gorm:"column:status"`
	ExpiresAt   time.Time `json:"expires_at" gorm:"column:expires_at"`
	CreatedAt   time.Time `json:"created_at" gorm:"column:created_at"`
	UpdatedAt   time.Time `json:"updated_at" gorm:"column:updated_at"`
}

func (QuotaReservation) TableName() string { return "quota_reservations" }

// RegistryOperation records durable intent and reconciliation status for registry writes.
type RegistryOperation struct {
	ID            string    `json:"id" gorm:"column:id;primaryKey"`
	ProjectID     string    `json:"project_id" gorm:"column:project_id"`
	RepositoryID  string    `json:"repository_id" gorm:"column:repository_id"`
	Kind          string    `json:"kind" gorm:"column:kind"`
	TargetRef     string    `json:"target_ref" gorm:"column:target_ref"`
	Digest        string    `json:"digest" gorm:"column:digest"`
	ReservedBytes int64     `json:"reserved_bytes" gorm:"column:reserved_bytes"`
	Status        string    `json:"status" gorm:"column:status"`
	Error         string    `json:"error,omitempty" gorm:"column:error"`
	CreatedAt     time.Time `json:"created_at" gorm:"column:created_at"`
	UpdatedAt     time.Time `json:"updated_at" gorm:"column:updated_at"`
}

func (RegistryOperation) TableName() string { return "registry_operations" }

// ArtifactPin protects an artifact digest (and its closure) from deletion and retention cleanup.
type ArtifactPin struct {
	ID           string     `json:"id" gorm:"column:id;primaryKey"`
	ProjectID    string     `json:"project_id" gorm:"column:project_id"`
	RepositoryID string     `json:"repository_id" gorm:"column:repository_id"`
	Digest       string     `json:"digest" gorm:"column:digest"`
	PinTag       string     `json:"pin_tag" gorm:"column:pin_tag"`
	Reason       string     `json:"reason" gorm:"column:reason"`
	SourceKind   string     `json:"source_kind" gorm:"column:source_kind"`
	SourceID     string     `json:"source_id" gorm:"column:source_id"`
	Active       bool       `json:"active" gorm:"column:active"`
	CreatedBy    string     `json:"created_by" gorm:"column:created_by"`
	CreatedAt    time.Time  `json:"created_at" gorm:"column:created_at"`
	ReleasedAt   *time.Time `json:"released_at,omitempty" gorm:"column:released_at"`
}

func (ArtifactPin) TableName() string { return "artifact_pins" }

// RetentionPolicy defines per-project or per-repository artifact retention rules.
type RetentionPolicy struct {
	ID           string    `json:"id" gorm:"column:id;primaryKey"`
	ProjectID    string    `json:"project_id" gorm:"column:project_id"`
	RepositoryID string    `json:"repository_id" gorm:"column:repository_id"`
	KeepLastN    int       `json:"keep_last_n" gorm:"column:keep_last_n"`
	MaxAgeDays   int       `json:"max_age_days" gorm:"column:max_age_days"`
	Revision     int64     `json:"revision" gorm:"column:revision"`
	CreatedBy    string    `json:"created_by" gorm:"column:created_by"`
	CreatedAt    time.Time `json:"created_at" gorm:"column:created_at"`
	UpdatedAt    time.Time `json:"updated_at" gorm:"column:updated_at"`
}

func (RetentionPolicy) TableName() string { return "retention_policies" }

// ScanReport stores vulnerability scan evidence bound to digest, arch, scanner, and vuln DB timestamp.
type ScanReport struct {
	ID              string    `json:"id" gorm:"column:id;primaryKey"`
	ProjectID       string    `json:"project_id" gorm:"column:project_id"`
	RepositoryID    string    `json:"repository_id" gorm:"column:repository_id"`
	Digest          string    `json:"digest" gorm:"column:digest"`
	Architecture    string    `json:"architecture" gorm:"column:architecture"`
	ScannerVersion  string    `json:"scanner_version" gorm:"column:scanner_version"`
	VulnDBUpdatedAt time.Time `json:"vuln_db_updated_at" gorm:"column:vuln_db_updated_at"`
	Status          string    `json:"status" gorm:"column:status"`
	CriticalCount   int       `json:"critical_count" gorm:"column:critical_count"`
	HighCount       int       `json:"high_count" gorm:"column:high_count"`
	MediumCount     int       `json:"medium_count" gorm:"column:medium_count"`
	LowCount        int       `json:"low_count" gorm:"column:low_count"`
	SummaryJSON     string    `json:"summary_json" gorm:"column:summary_json"`
	ScannedAt       time.Time `json:"scanned_at" gorm:"column:scanned_at"`
}

func (ScanReport) TableName() string { return "scan_reports" }

// ScanException records a time-bounded, audited waiver allowing deployment despite a failed/missing scan.
type ScanException struct {
	ID         string     `json:"id" gorm:"column:id;primaryKey"`
	ProjectID  string     `json:"project_id" gorm:"column:project_id"`
	Digest     string     `json:"digest" gorm:"column:digest"`
	Reason     string     `json:"reason" gorm:"column:reason"`
	ApprovedBy string     `json:"approved_by" gorm:"column:approved_by"`
	ExpiresAt  time.Time  `json:"expires_at" gorm:"column:expires_at"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty" gorm:"column:revoked_at"`
	CreatedAt  time.Time  `json:"created_at" gorm:"column:created_at"`
}

func (ScanException) TableName() string { return "scan_exceptions" }
