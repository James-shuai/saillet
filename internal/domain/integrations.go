package domain

import "time"

// ProviderEndpoint is an administrator-owned outbound allowlist entry. It never
// stores an external credential or a caller-provided proxy/redirect target.
type ProviderEndpoint struct {
	ID             string    `json:"id" gorm:"primaryKey"`
	ProjectID      string    `json:"project_id"`
	Name           string    `json:"name"`
	Provider       string    `json:"provider"`
	BaseURL        string    `json:"base_url"`
	AllowedCIDRs   []string  `json:"allowed_cidrs" gorm:"column:allowed_cidrs;serializer:json;type:text"`
	OrganizationID string    `json:"organization_id"`
	CreatedAt      time.Time `json:"created_at"`
}

// GitIntegration references a project-owned credential; decrypted secrets and
// remote error response bodies must never be assigned to these fields.
type GitIntegration struct {
	ID                string     `json:"id" gorm:"primaryKey"`
	ProjectID         string     `json:"project_id"`
	Name              string     `json:"name"`
	Provider          string     `json:"provider"`
	EndpointID        string     `json:"endpoint_id"`
	CredentialID      string     `json:"credential_id"`
	RepositoryURL     string     `json:"repository_url"`
	Revision          int64      `json:"revision"`
	Status            string     `json:"status"`
	CredentialVersion int64      `json:"credential_version"`
	LastCheckedAt     *time.Time `json:"last_checked_at"`
	LastErrorCode     string     `json:"last_error_code"`
	RevokedAt         *time.Time `json:"revoked_at"`
	CreatedAt         time.Time  `json:"created_at"`
	UpdatedAt         time.Time  `json:"updated_at"`
}
