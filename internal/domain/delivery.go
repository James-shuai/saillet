package domain

import "time"

// BackupRecord persists metadata and verification state for a platform backup.
type BackupRecord struct {
	ID             string     `json:"id" gorm:"primaryKey"`
	ActorID        string     `json:"actor_id"`
	Kind           string     `json:"kind"`
	Status         string     `json:"status"`
	OutputDir      string     `json:"output_dir"`
	ManifestSHA256 string     `json:"manifest_sha256" gorm:"column:manifest_sha256"`
	FileCount      int        `json:"file_count"`
	SizeBytes      int64      `json:"size_bytes"`
	KeysExcluded   bool       `json:"keys_excluded"`
	Error          string     `json:"error"`
	CreatedAt      time.Time  `json:"created_at"`
	VerifiedAt     *time.Time `json:"verified_at"`
}

func (BackupRecord) TableName() string { return "backups" }

// BackupManifestFile records a single file inside a backup bundle.
type BackupManifestFile struct {
	Path      string `json:"path"`
	SHA256    string `json:"sha256"`
	SizeBytes int64  `json:"size_bytes"`
}

// BackupManifest describes the contents and integrity digests of a backup bundle.
type BackupManifest struct {
	FormatVersion    int                  `json:"format_version"`
	CreatedAt        time.Time            `json:"created_at"`
	DBDriver         string               `json:"db_driver"`
	DatabaseSnapshot string               `json:"database_snapshot,omitempty"`
	DatabaseNotice   string               `json:"database_notice,omitempty"`
	KeysExcluded     bool                 `json:"keys_excluded"`
	KeyBackupNotice  string               `json:"key_backup_notice"`
	FileCount        int                  `json:"file_count"`
	SizeBytes        int64                `json:"size_bytes"`
	Dirs             []string             `json:"dirs,omitempty"`
	Files            []BackupManifestFile `json:"files"`
}

// OfflinePackage tracks a registered offline delivery bundle and its verification state.
type OfflinePackage struct {
	ID                string     `json:"id" gorm:"primaryKey"`
	Name              string     `json:"name"`
	Version           string     `json:"version"`
	Architecture      string     `json:"architecture"`
	OS                string     `json:"os" gorm:"column:os"`
	ManifestSHA256    string     `json:"manifest_sha256" gorm:"column:manifest_sha256"`
	SignatureVerified bool       `json:"signature_verified"`
	Status            string     `json:"status"`
	PackageDir        string     `json:"package_dir"`
	Error             string     `json:"error"`
	CreatedBy         string     `json:"created_by"`
	CreatedAt         time.Time  `json:"created_at"`
	VerifiedAt        *time.Time `json:"verified_at"`
}

func (OfflinePackage) TableName() string { return "offline_packages" }

// OfflinePackageFile describes a single file inside an offline delivery bundle.
type OfflinePackageFile struct {
	Path       string `json:"path"`
	SHA256     string `json:"sha256"`
	SizeBytes  int64  `json:"size_bytes"`
	Executable bool   `json:"executable,omitempty"`
}

// OfflinePackageManifest is the signed manifest for an offline delivery bundle.
type OfflinePackageManifest struct {
	FormatVersion int                  `json:"format_version"`
	Name          string               `json:"name"`
	Version       string               `json:"version"`
	OS            string               `json:"os"`
	Architecture  string               `json:"architecture"`
	CreatedAt     time.Time            `json:"created_at"`
	Files         []OfflinePackageFile `json:"files"`
}

// CompatibilityEntry describes a toolchain or external component support status.
type CompatibilityEntry struct {
	Component       string `json:"component"`
	Category        string `json:"category"`
	Version         string `json:"version,omitempty"`
	TargetMajor     string `json:"target_major,omitempty"`
	InitialBaseline string `json:"initial_baseline,omitempty"`
	Architecture    string `json:"architecture,omitempty"`
	Digest          string `json:"digest,omitempty"`
	Verification    string `json:"verification,omitempty"`
	Status          string `json:"status"`
	Verified        bool   `json:"verified"`
	Notes           string `json:"notes,omitempty"`
}
