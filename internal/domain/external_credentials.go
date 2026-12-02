package domain

import "time"

// ExternalCredential is safe metadata. Recoverable secrets live only in encrypted versions.
type ExternalCredential struct {
	ID             string     `json:"id" gorm:"primaryKey"`
	ProjectID      string     `json:"project_id"`
	Name           string     `json:"name"`
	Provider       string     `json:"provider"`
	Kind           string     `json:"kind"`
	Username       string     `json:"username"`
	Revision       int64      `json:"revision"`
	CurrentVersion int64      `json:"current_version"`
	ExpiresAt      *time.Time `json:"expires_at"`
	RevokedAt      *time.Time `json:"revoked_at"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

// Every encrypted version has a separate nonce and an authenticated key version.
// None of these fields are serialized into API, audit or idempotency responses.
type ExternalCredentialVersion struct {
	ID           string    `json:"-" gorm:"primaryKey"`
	CredentialID string    `json:"-"`
	Version      int64     `json:"-"`
	KeyVersion   string    `json:"-"`
	Nonce        []byte    `json:"-"`
	Ciphertext   []byte    `json:"-"`
	CreatedAt    time.Time `json:"-"`
}
