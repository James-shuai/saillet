package domain

import "time"

// RunnerCheckoutOutput is a trusted Runner's report that it verified and
// safely materialized the fixed source snapshot. It is not a build result.
// The referenced archive is server-held, so future consumers need not rely on
// the reporting Runner's ephemeral work directory.
type RunnerCheckoutOutput struct {
	ID                string    `json:"id" gorm:"primaryKey"`
	ProjectID         string    `json:"project_id"`
	RunID             string    `json:"run_id"`
	JobID             string    `json:"job_id"`
	LeaseID           string    `json:"lease_id"`
	RunnerID          string    `json:"runner_id"`
	SourceSnapshotID  string    `json:"source_snapshot_id"`
	RepositoryID      string    `json:"repository_id"`
	CommitSHA         string    `json:"commit_sha" gorm:"column:commit_sha"`
	PipelineVersionID string    `json:"pipeline_version_id"`
	DefinitionHash    string    `json:"definition_hash"`
	RunInputHash      string    `json:"run_input_hash"`
	InputHash         string    `json:"input_hash"`
	Attempt           int       `json:"attempt"`
	Generation        int64     `json:"generation"`
	SourceSHA256      string    `json:"source_sha256" gorm:"column:source_sha256"`
	SourceSizeBytes   int64     `json:"source_size_bytes"`
	CreatedAt         time.Time `json:"created_at"`
}

// The keyed semantic hash excludes the rotating task ticket; every request,
// including replay, must present a valid ticket and current Runner identity.
type RunnerCheckoutCommand struct {
	ID          string `gorm:"primaryKey"`
	RunnerID    string
	OperationID string
	RequestHash string
	OutputID    string
	CreatedAt   time.Time
}
