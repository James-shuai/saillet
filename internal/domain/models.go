package domain

import "time"

type User struct {
	ID                 string    `json:"id" gorm:"primaryKey"`
	Username           string    `json:"username"`
	DisplayName        string    `json:"display_name"`
	PasswordHash       string    `json:"-"`
	Role               string    `json:"role"`
	Status             string    `json:"status"`
	MustChangePassword bool      `json:"must_change_password"`
	CreatedAt          time.Time `json:"created_at"`
}
type Session struct {
	ID             string `gorm:"primaryKey"`
	UserID         string
	AccessHash     string
	RefreshHash    string
	CSRFHash       string
	AccessExpires  time.Time
	RefreshExpires time.Time
	RevokedAt      *time.Time
}
type Project struct {
	ID          string    `json:"id" gorm:"primaryKey"`
	Name        string    `json:"name"`
	Slug        string    `json:"slug"`
	Description string    `json:"description"`
	Revision    int64     `json:"revision"`
	CreatedAt   time.Time `json:"created_at"`
}
type ProjectMember struct {
	ProjectID string `json:"project_id" gorm:"primaryKey"`
	UserID    string `json:"user_id" gorm:"primaryKey"`
	Role      string `json:"role"`
}
type Team struct {
	ID        string `json:"id" gorm:"primaryKey"`
	ProjectID string `json:"project_id"`
	Name      string `json:"name"`
}
type AuditEvent struct {
	ID        string    `json:"id" gorm:"primaryKey"`
	ActorID   string    `json:"actor_id"`
	ProjectID string    `json:"project_id"`
	Action    string    `json:"action"`
	TargetID  string    `json:"target_id"`
	Result    string    `json:"result"`
	RequestID string    `json:"request_id"`
	CreatedAt time.Time `json:"created_at"`
}
type IdempotencyRecord struct {
	ID          string `gorm:"primaryKey"`
	ActorID     string
	Route       string
	Key         string
	RequestHash string
	Response    string
	Status      int
	CreatedAt   time.Time
}
type Operation struct {
	ID        string    `json:"id" gorm:"primaryKey"`
	ProjectID string    `json:"project_id"`
	ActorID   string    `json:"actor_id"`
	Kind      string    `json:"kind"`
	TargetID  string    `json:"target_id"`
	Status    string    `json:"status"`
	Stage     string    `json:"stage"`
	Error     string    `json:"error,omitempty"`
	Revision  int64     `json:"revision"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}
type GitRepository struct {
	ID            string    `json:"id" gorm:"primaryKey"`
	ProjectID     string    `json:"project_id"`
	Name          string    `json:"name"`
	Provider      string    `json:"provider"`
	DefaultBranch string    `json:"default_branch"`
	Visibility    string    `json:"visibility"`
	Status        string    `json:"status"`
	CreatedAt     time.Time `json:"created_at"`
}

// These are the contract states. External executors are required to supply health evidence.
type RunState string

const (
	RunPending         RunState = "pending"
	RunRunning         RunState = "running"
	RunWaitingApproval RunState = "waiting_approval"
	RunSucceeded       RunState = "succeeded"
	RunFailed          RunState = "failed"
	RunCanceled        RunState = "canceled"
)

func CanTransition(from, to RunState) bool {
	switch from {
	case RunPending:
		return to == RunRunning || to == RunCanceled
	case RunRunning:
		return to == RunWaitingApproval || to == RunSucceeded || to == RunFailed || to == RunCanceled
	case RunWaitingApproval:
		return to == RunRunning || to == RunFailed || to == RunCanceled
	}
	return false
}
