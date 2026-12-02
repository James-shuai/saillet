package domain

import "time"

// PipelineSpec is a deliberately bounded definition for queued, read-only
// source checkout and Dockerfile builds. Execution is a separate capability.
type PipelineSpec struct {
	SchemaVersion int                `json:"schema_version"`
	Steps         []PipelineStepSpec `json:"steps"`
}
type PipelineStepSpec struct {
	ID             string   `json:"id"`
	Type           string   `json:"type"`
	DependsOn      []string `json:"depends_on"`
	Context        string   `json:"context,omitempty"`
	Dockerfile     string   `json:"dockerfile,omitempty"`
	TimeoutSeconds int      `json:"timeout_seconds"`
}
type PipelineDefinition struct {
	ID            string    `json:"id" gorm:"primaryKey"`
	ProjectID     string    `json:"project_id"`
	Name          string    `json:"name"`
	RepositoryID  string    `json:"repository_id"`
	Revision      int64     `json:"revision"`
	LatestVersion int64     `json:"latest_version"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}
type PipelineVersion struct {
	ID            string       `json:"id" gorm:"primaryKey"`
	PipelineID    string       `json:"pipeline_id"`
	ProjectID     string       `json:"project_id"`
	RepositoryID  string       `json:"repository_id"`
	Version       int64        `json:"version"`
	SchemaVersion int          `json:"schema_version"`
	Definition    PipelineSpec `json:"definition" gorm:"serializer:json;type:text"`
	InputHash     string       `json:"input_hash"`
	CreatedBy     string       `json:"created_by"`
	CreatedAt     time.Time    `json:"created_at"`
}
type PipelineRun struct {
	ID                string     `json:"id" gorm:"primaryKey"`
	ProjectID         string     `json:"project_id"`
	PipelineID        string     `json:"pipeline_id"`
	PipelineVersionID string     `json:"pipeline_version_id"`
	Version           int64      `json:"version"`
	RepositoryID      string     `json:"repository_id"`
	SourceRef         string     `json:"source_ref"`
	CommitSHA         string     `json:"commit_sha" gorm:"column:commit_sha"`
	DefinitionHash    string     `json:"definition_hash"`
	InputHash         string     `json:"input_hash"`
	Status            RunState   `json:"status"`
	RequestedBy       string     `json:"requested_by"`
	RetryOf           string     `json:"retry_of"`
	Revision          int64      `json:"revision"`
	QueueReason       string     `json:"queue_reason"`
	CreatedAt         time.Time  `json:"created_at"`
	UpdatedAt         time.Time  `json:"updated_at"`
	CanceledAt        *time.Time `json:"canceled_at"`
}
type PipelineJob struct {
	ID         string    `json:"id" gorm:"primaryKey"`
	ProjectID  string    `json:"project_id"`
	RunID      string    `json:"run_id"`
	StepID     string    `json:"step_id"`
	Type       string    `json:"type"`
	DependsOn  []string  `json:"depends_on" gorm:"serializer:json;type:text"`
	Status     string    `json:"status"`
	Attempt    int       `json:"attempt"`
	Generation int64     `json:"generation"`
	InputHash  string    `json:"input_hash"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// PipelineInbox/Outbox persist accepted manual commands and scheduling intent.
// Pending outbox rows are intentionally not evidence of Runner execution.
type PipelineInbox struct {
	ID        string    `json:"id" gorm:"primaryKey"`
	ProjectID string    `json:"project_id"`
	RunID     string    `json:"run_id"`
	Kind      string    `json:"kind"`
	ActorID   string    `json:"actor_id"`
	RequestID string    `json:"request_id"`
	CreatedAt time.Time `json:"created_at"`
}
type PipelineOutbox struct {
	ID          string     `json:"id" gorm:"primaryKey"`
	ProjectID   string     `json:"project_id"`
	RunID       string     `json:"run_id"`
	Kind        string     `json:"kind"`
	Status      string     `json:"status"`
	CreatedAt   time.Time  `json:"created_at"`
	ProcessedAt *time.Time `json:"processed_at"`
}
