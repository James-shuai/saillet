package domain

import "time"

type GitBranchRule struct {
	ID                string    `json:"id" gorm:"primaryKey;column:id"`
	ProjectID         string    `json:"project_id" gorm:"column:project_id"`
	RepositoryID      string    `json:"repository_id" gorm:"column:repository_id"`
	BranchPattern     string    `json:"branch_pattern" gorm:"column:branch_pattern"`
	ProtectPush       bool      `json:"protect_push" gorm:"column:protect_push"`
	AllowForcePush    bool      `json:"allow_force_push" gorm:"column:allow_force_push"`
	AllowDelete       bool      `json:"allow_delete" gorm:"column:allow_delete"`
	RequiredApprovals int       `json:"required_approvals" gorm:"column:required_approvals"`
	RequireChecks     bool      `json:"require_checks" gorm:"column:require_checks"`
	CreatedBy         string    `json:"created_by" gorm:"column:created_by"`
	CreatedAt         time.Time `json:"created_at" gorm:"column:created_at"`
}

func (GitBranchRule) TableName() string { return "git_branch_rules" }

type MergeRequest struct {
	ID            string     `json:"id" gorm:"primaryKey;column:id"`
	ProjectID     string     `json:"project_id" gorm:"column:project_id"`
	RepositoryID  string     `json:"repository_id" gorm:"column:repository_id"`
	MRNumber      int64      `json:"mr_number" gorm:"column:mr_number"`
	Title         string     `json:"title" gorm:"column:title"`
	Description   string     `json:"description" gorm:"column:description"`
	SourceBranch  string     `json:"source_branch" gorm:"column:source_branch"`
	TargetBranch  string     `json:"target_branch" gorm:"column:target_branch"`
	SourceHeadSHA string     `json:"source_head_sha" gorm:"column:source_head_sha"`
	TargetBaseSHA string     `json:"target_base_sha" gorm:"column:target_base_sha"`
	CandidateSHA  string     `json:"candidate_sha" gorm:"column:candidate_sha"`
	AuthorID      string     `json:"author_id" gorm:"column:author_id"`
	Status        string     `json:"status" gorm:"column:status"`
	Revision      int64      `json:"revision" gorm:"column:revision"`
	MergedBy      string     `json:"merged_by" gorm:"column:merged_by"`
	MergedAt      *time.Time `json:"merged_at" gorm:"column:merged_at"`
	ClosedAt      *time.Time `json:"closed_at" gorm:"column:closed_at"`
	CreatedAt     time.Time  `json:"created_at" gorm:"column:created_at"`
	UpdatedAt     time.Time  `json:"updated_at" gorm:"column:updated_at"`
}

func (MergeRequest) TableName() string { return "merge_requests" }

type MRReview struct {
	ID            string    `json:"id" gorm:"primaryKey;column:id"`
	MRID          string    `json:"mr_id" gorm:"column:mr_id"`
	ProjectID     string    `json:"project_id" gorm:"column:project_id"`
	ReviewerID    string    `json:"reviewer_id" gorm:"column:reviewer_id"`
	Decision      string    `json:"decision" gorm:"column:decision"`
	Comment       string    `json:"comment" gorm:"column:comment"`
	SourceHeadSHA string    `json:"source_head_sha" gorm:"column:source_head_sha"`
	TargetBaseSHA string    `json:"target_base_sha" gorm:"column:target_base_sha"`
	Valid         bool      `json:"valid" gorm:"column:valid"`
	CreatedAt     time.Time `json:"created_at" gorm:"column:created_at"`
}

func (MRReview) TableName() string { return "mr_reviews" }

type MRCheck struct {
	ID            string    `json:"id" gorm:"primaryKey;column:id"`
	MRID          string    `json:"mr_id" gorm:"column:mr_id"`
	ProjectID     string    `json:"project_id" gorm:"column:project_id"`
	Name          string    `json:"name" gorm:"column:name"`
	Status        string    `json:"status" gorm:"column:status"`
	SourceHeadSHA string    `json:"source_head_sha" gorm:"column:source_head_sha"`
	TargetBaseSHA string    `json:"target_base_sha" gorm:"column:target_base_sha"`
	CandidateSHA  string    `json:"candidate_sha" gorm:"column:candidate_sha"`
	Valid         bool      `json:"valid" gorm:"column:valid"`
	UpdatedAt     time.Time `json:"updated_at" gorm:"column:updated_at"`
}

func (MRCheck) TableName() string { return "mr_checks" }

type GitRefOperation struct {
	ID             string    `json:"id" gorm:"primaryKey;column:id"`
	ProjectID      string    `json:"project_id" gorm:"column:project_id"`
	RepositoryID   string    `json:"repository_id" gorm:"column:repository_id"`
	MRID           string    `json:"mr_id" gorm:"column:mr_id"`
	RefName        string    `json:"ref_name" gorm:"column:ref_name"`
	OldOID         string    `json:"old_oid" gorm:"column:old_oid"`
	NewOID         string    `json:"new_oid" gorm:"column:new_oid"`
	ActorID        string    `json:"actor_id" gorm:"column:actor_id"`
	IdempotencyKey string    `json:"idempotency_key" gorm:"column:idempotency_key"`
	Status         string    `json:"status" gorm:"column:status"`
	CreatedAt      time.Time `json:"created_at" gorm:"column:created_at"`
	UpdatedAt      time.Time `json:"updated_at" gorm:"column:updated_at"`
}

func (GitRefOperation) TableName() string { return "git_ref_operations" }
