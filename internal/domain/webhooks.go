package domain

import "time"

// WebhookRegistration stores webhook routing metadata and an encrypted signing secret.
// Encrypted secret fields are never serialized to JSON responses, audits or replays.
type WebhookRegistration struct {
	ID               string     `json:"id" gorm:"primaryKey"`
	ProjectID        string     `json:"project_id"`
	Provider         string     `json:"provider"`
	RepositoryID     string     `json:"repository_id"`
	IntegrationID    string     `json:"integration_id"`
	PipelineID       string     `json:"pipeline_id"`
	TargetRef        string     `json:"target_ref"`
	SecretKeyVersion string     `json:"-"`
	SecretNonce      []byte     `json:"-"`
	SecretCiphertext []byte     `json:"-"`
	SecretVersion    int64      `json:"secret_version"`
	Status           string     `json:"status"`
	CreatedBy        string     `json:"created_by"`
	CreatedAt        time.Time  `json:"created_at"`
	RevokedAt        *time.Time `json:"revoked_at"`
}

func (WebhookRegistration) TableName() string { return "webhook_registrations" }

// EventInbox persists verified inbound webhook deliveries for deduplication and replay.
type EventInbox struct {
	ID             string     `json:"id" gorm:"primaryKey"`
	RegistrationID string     `json:"registration_id"`
	ProjectID      string     `json:"project_id"`
	Provider       string     `json:"provider"`
	DeliveryKey    string     `json:"delivery_key"`
	EventType      string     `json:"event_type"`
	Ref            string     `json:"ref"`
	CommitSHA      string     `json:"commit_sha" gorm:"column:commit_sha"`
	PayloadSHA256  string     `json:"payload_sha256" gorm:"column:payload_sha256"`
	PayloadJSON    string     `json:"payload_json" gorm:"column:payload_json"`
	Status         string     `json:"status"`
	RunID          string     `json:"run_id"`
	Error          string     `json:"error"`
	ReceivedAt     time.Time  `json:"received_at"`
	ProcessedAt    *time.Time `json:"processed_at"`
}

func (EventInbox) TableName() string { return "event_inbox" }
