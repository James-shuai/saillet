package domain

import "time"

// SSHKey stores a validated user SSH public key for Git SSH authentication.
type SSHKey struct {
	ID                string     `json:"id" gorm:"primaryKey;column:id"`
	UserID            string     `json:"user_id" gorm:"column:user_id"`
	Title             string     `json:"title" gorm:"column:title"`
	KeyType           string     `json:"key_type" gorm:"column:key_type"`
	FingerprintSHA256 string     `json:"fingerprint_sha256" gorm:"column:fingerprint_sha256"`
	PublicKey         string     `json:"public_key" gorm:"column:public_key"`
	LastUsedAt        *time.Time `json:"last_used_at" gorm:"column:last_used_at"`
	RevokedAt         *time.Time `json:"revoked_at" gorm:"column:revoked_at"`
	CreatedAt         time.Time  `json:"created_at" gorm:"column:created_at"`
}

// TableName binds SSHKey explicitly to the ssh_keys table.
func (SSHKey) TableName() string { return "ssh_keys" }
