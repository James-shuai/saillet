package domain

import "time"

// RunnerSourceSnapshot describes an immutable, pre-execution source archive.
// It contains no filesystem path or credential and never records checkout completion.
type RunnerSourceSnapshot struct {
	ID                string    `json:"id" gorm:"primaryKey"`
	ProjectID         string    `json:"project_id"`
	RunID             string    `json:"run_id"`
	JobID             string    `json:"job_id"`
	LeaseID           string    `json:"lease_id"`
	RunnerID          string    `json:"runner_id"`
	RepositoryID      string    `json:"repository_id"`
	CommitSHA         string    `json:"commit_sha" gorm:"column:commit_sha"`
	Attempt           int       `json:"attempt"`
	Generation        int64     `json:"generation"`
	InputHash         string    `json:"input_hash"`
	RunInputHash      string    `json:"run_input_hash"`
	DefinitionHash    string    `json:"definition_hash"`
	PipelineVersionID string    `json:"pipeline_version_id"`
	Format            string    `json:"format"`
	SHA256            string    `json:"sha256" gorm:"column:sha256"`
	SizeBytes         int64     `json:"size_bytes"`
	FileCount         int       `json:"file_count"`
	Status            string    `json:"status"`
	CreatedAt         time.Time `json:"created_at"`
}

// RunnerSourceCommand stores successful semantic decisions. Rotating task tickets
// are validated on every request and are never persisted in command receipts.
type RunnerSourceCommand struct {
	ID          string `gorm:"primaryKey"`
	RunnerID    string
	OperationID string
	RequestHash string
	LeaseID     string
	SnapshotID  string
	CreatedAt   time.Time
}
