package domain

import "time"

// RunnerLease reserves a still-queued job. It never authorizes starting user
// code. Expiry can therefore reclaim this reservation without claiming a
// possibly running BuildKit process has stopped.
type RunnerLease struct {
	ID                string           `json:"id" gorm:"primaryKey"`
	ProjectID         string           `json:"project_id"`
	PoolID            string           `json:"pool_id"`
	RunnerID          string           `json:"runner_id"`
	RunID             string           `json:"run_id"`
	JobID             string           `json:"job_id"`
	StepID            string           `json:"step_id"`
	Type              string           `json:"type"`
	Status            string           `json:"status"`
	Attempt           int              `json:"attempt"`
	Generation        int64            `json:"generation"`
	InputHash         string           `json:"input_hash"`
	Revision          int64            `json:"revision"`
	RepositoryID      string           `json:"repository_id"`
	CommitSHA         string           `json:"commit_sha" gorm:"column:commit_sha"`
	PipelineVersionID string           `json:"pipeline_version_id"`
	DefinitionHash    string           `json:"definition_hash"`
	RunInputHash      string           `json:"run_input_hash"`
	Step              PipelineStepSpec `json:"step" gorm:"serializer:json;type:text"`
	Nonce             string           `json:"-"`
	CreatedAt         time.Time        `json:"created_at"`
	UpdatedAt         time.Time        `json:"updated_at"`
	ExpiresAt         time.Time        `json:"expires_at"`
	DeadlineAt        time.Time        `json:"deadline_at"`
	LastHeartbeatAt   time.Time        `json:"last_heartbeat_at"`
	EndedAt           *time.Time       `json:"ended_at"`
	EndReason         string           `json:"end_reason"`
}

// Receipts remember the decision, not a raw task ticket. RequestHash is keyed.
type RunnerLeaseCommand struct {
	ID          string `gorm:"primaryKey"`
	RunnerID    string
	OperationID string
	Kind        string
	RequestHash string
	LeaseID     string
	Reason      string
	CreatedAt   time.Time
}

type RunnerSchedulerReceipt struct {
	OutboxID  string `gorm:"primaryKey"`
	RunID     string
	ProjectID string
	EventHash string
	CreatedAt time.Time
}
