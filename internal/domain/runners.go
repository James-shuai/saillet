package domain

import "time"

// RunnerPool describes an administrator-approved execution scope. Capacity is
// declared configuration; it is not evidence that a worker enforces limits.
type RunnerPool struct {
	ID            string     `json:"id" gorm:"primaryKey"`
	ProjectID     string     `json:"project_id"`
	Name          string     `json:"name"`
	OS            string     `json:"os"`
	Architecture  string     `json:"architecture"`
	TrustLevel    string     `json:"trust_level"`
	MaxConcurrent int        `json:"max_concurrent"`
	CPUMillis     int64      `json:"cpu_millis" gorm:"column:cpu_millis"`
	MemoryBytes   int64      `json:"memory_bytes"`
	DiskBytes     int64      `json:"disk_bytes"`
	Status        string     `json:"status"`
	Revision      int64      `json:"revision"`
	CreatedAt     time.Time  `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
	RevokedAt     *time.Time `json:"revoked_at"`
}

type RunnerIdentity struct {
	ID                   string     `json:"id" gorm:"primaryKey"`
	PoolID               string     `json:"pool_id"`
	ProjectID            string     `json:"project_id"`
	Name                 string     `json:"name"`
	Status               string     `json:"status"`
	KeyFingerprint       string     `json:"key_fingerprint"`
	CertificateSerial    string     `json:"certificate_serial"`
	CertificateExpiresAt *time.Time `json:"certificate_expires_at"`
	Revision             int64      `json:"revision"`
	CreatedAt            time.Time  `json:"created_at"`
	UpdatedAt            time.Time  `json:"updated_at"`
	EnrolledAt           *time.Time `json:"enrolled_at"`
	RevokedAt            *time.Time `json:"revoked_at"`
}

// Bootstrap values are never stored in plaintext, exported in metadata, audit,
// or idempotency records. Replays can only recover the already-issued public
// certificate for the same CSR while the original token remains unexpired.
type RunnerBootstrap struct {
	ID                  string     `json:"id" gorm:"primaryKey"`
	RunnerID            string     `json:"runner_id"`
	PoolID              string     `json:"pool_id"`
	ProjectID           string     `json:"project_id"`
	TokenHash           string     `json:"-"`
	Purpose             string     `json:"purpose"`
	ExpectedFingerprint string     `json:"-"`
	CSRHash             string     `json:"-" gorm:"column:csr_hash"`
	CertificateSerial   string     `json:"-"`
	ExpiresAt           time.Time  `json:"expires_at"`
	UsedAt              *time.Time `json:"used_at"`
	RevokedAt           *time.Time `json:"revoked_at"`
	CreatedAt           time.Time  `json:"created_at"`
}

type RunnerCertificate struct {
	ID             string     `json:"id" gorm:"primaryKey"`
	RunnerID       string     `json:"runner_id"`
	PoolID         string     `json:"pool_id"`
	ProjectID      string     `json:"project_id"`
	Serial         string     `json:"serial"`
	CertificatePEM string     `json:"certificate_pem" gorm:"column:certificate_pem"`
	CSRHash        string     `json:"-" gorm:"column:csr_hash"`
	KeyFingerprint string     `json:"key_fingerprint"`
	Status         string     `json:"status"`
	OperationID    string     `json:"operation_id"`
	PreviousSerial string     `json:"previous_serial"`
	NotBefore      time.Time  `json:"not_before"`
	NotAfter       time.Time  `json:"not_after"`
	CreatedAt      time.Time  `json:"created_at"`
	ConfirmedAt    *time.Time `json:"confirmed_at"`
}
