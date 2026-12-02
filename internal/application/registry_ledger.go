package application

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"saillet/internal/domain"
)

const (
	MaxOCIManifestBytes    = 4 * 1024 * 1024
	MaxOCIIndexDepth       = 8
	OCIChunkSizeBytes      = 1 << 20 // 1 MiB
	DefaultUploadIdleTTL   = 2 * time.Hour
	DefaultUploadMaxTTL    = 24 * time.Hour
	DefaultProjectQuotaCap = int64(10 * 1024 * 1024 * 1024) // 10 GiB
)

var (
	ErrQuotaExceeded           = errors.New("project registry quota exceeded")
	ErrUploadNotFound          = errors.New("oci upload not found")
	ErrUploadOwnershipMismatch = errors.New("oci upload ownership mismatch")
	ErrUploadStateConflict     = errors.New("oci upload state conflict")
	ErrInvalidDigest           = errors.New("invalid oci digest")
	ErrInvalidManifest         = errors.New("invalid oci manifest")
	ErrManifestCycle           = errors.New("oci manifest index cycle detected")
	ErrManifestDepthExceeded   = errors.New("oci manifest index depth exceeds maximum")
	ErrMissingReferencedObject = errors.New("referenced oci object missing")
	ErrSizeMismatch            = errors.New("oci object size mismatch")
	ErrPinProtected            = errors.New("artifact is protected by an active pin")
	ErrReservedPinPrefix       = errors.New("pin tag prefix _platform_release_ is reserved")
	ErrTagNotFound             = errors.New("oci tag not found")
	ErrRegistryNotFound        = errors.New("registry resource not found")
	ErrRegistryForbidden       = errors.New("registry action forbidden")
	ErrOperationUncertain      = errors.New("registry operation status uncertain")

	ociDigestRe = regexp.MustCompile(`^(sha256:[a-f0-9]{64}|sha512:[a-f0-9]{128})$`)
	ociTagRe    = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$`)
)

// RegistryError pairs a machine-readable code with a sentinel error.
type RegistryError struct {
	Code    string
	Message string
	Err     error
}

func (e *RegistryError) Error() string {
	if e.Message != "" {
		return e.Message
	}
	if e.Err != nil {
		return e.Err.Error()
	}
	return e.Code
}

func (e *RegistryError) Unwrap() error { return e.Err }

func regErr(err error, code, msg string) error {
	return &RegistryError{Code: code, Message: msg, Err: err}
}

// IsValidOCIDigest checks whether s is a valid lowercase sha256 or sha512 OCI digest.
func IsValidOCIDigest(s string) bool {
	return ociDigestRe.MatchString(s)
}

// IsValidOCITag checks whether s matches OCI Distribution tag syntax.
func IsValidOCITag(s string) bool {
	return ociTagRe.MatchString(s)
}

// IsIndexMediaType reports whether mediaType represents an OCI image index or Docker manifest list.
func IsIndexMediaType(mediaType string) bool {
	switch mediaType {
	case "application/vnd.oci.image.index.v1+json",
		"application/vnd.docker.distribution.manifest.list.v2+json":
		return true
	default:
		return false
	}
}

// IsManifestMediaType reports whether mediaType represents a single OCI or Docker v2 manifest.
func IsManifestMediaType(mediaType string) bool {
	switch mediaType {
	case "application/vnd.oci.image.manifest.v1+json",
		"application/vnd.docker.distribution.manifest.v2+json":
		return true
	default:
		return false
	}
}

// EnsureRegistryNamespace creates a project's registry quota namespace if it does not yet exist.
func EnsureRegistryNamespace(tx *gorm.DB, projectID string, defaultQuotaBytes int64) (domain.RegistryNamespace, error) {
	if strings.TrimSpace(projectID) == "" || defaultQuotaBytes < 0 {
		return domain.RegistryNamespace{}, regErr(ErrInvalidManifest, "VALIDATION_FAILED", "invalid project or quota")
	}
	var count int64
	if err := tx.Model(&domain.Project{}).Where("id = ?", projectID).Count(&count).Error; err != nil {
		return domain.RegistryNamespace{}, err
	}
	if count != 1 {
		return domain.RegistryNamespace{}, regErr(ErrRegistryNotFound, "NOT_FOUND", "project not found")
	}
	now := time.Now().UTC()
	ns := domain.RegistryNamespace{
		ID:            uuid.NewString(),
		ProjectID:     projectID,
		QuotaBytes:    defaultQuotaBytes,
		UsedBytes:     0,
		ReservedBytes: 0,
		Revision:      1,
		UpdatedAt:     now,
	}
	if err := tx.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "project_id"}}, DoNothing: true}).Create(&ns).Error; err != nil {
		return domain.RegistryNamespace{}, err
	}
	var loaded domain.RegistryNamespace
	if err := tx.First(&loaded, "project_id = ?", projectID).Error; err != nil {
		return domain.RegistryNamespace{}, err
	}
	return loaded, nil
}

// SetProjectQuota updates a project's logical registry quota ceiling atomically.
func SetProjectQuota(tx *gorm.DB, projectID string, quotaBytes int64) (domain.RegistryNamespace, error) {
	if quotaBytes < 0 {
		return domain.RegistryNamespace{}, regErr(ErrInvalidManifest, "VALIDATION_FAILED", "quota_bytes must be non-negative")
	}
	if _, err := EnsureRegistryNamespace(tx, projectID, quotaBytes); err != nil {
		return domain.RegistryNamespace{}, err
	}
	ns, err := lockRegistryNamespace(tx, projectID)
	if err != nil {
		return domain.RegistryNamespace{}, err
	}
	now := time.Now().UTC()
	if err := tx.Model(&domain.RegistryNamespace{}).Where("project_id = ?", projectID).Updates(map[string]any{
		"quota_bytes": quotaBytes,
		"revision":    ns.Revision + 1,
		"updated_at":  now,
	}).Error; err != nil {
		return domain.RegistryNamespace{}, err
	}
	if err := tx.First(&ns, "project_id = ?", projectID).Error; err != nil {
		return domain.RegistryNamespace{}, err
	}
	return ns, nil
}

// lockRegistryNamespace acquires a write lock on the project's namespace row in both SQLite and Postgres.
func lockRegistryNamespace(tx *gorm.DB, projectID string) (domain.RegistryNamespace, error) {
	now := time.Now().UTC()
	res := tx.Model(&domain.RegistryNamespace{}).Where("project_id = ?", projectID).Update("updated_at", now)
	if res.Error != nil {
		return domain.RegistryNamespace{}, res.Error
	}
	if res.RowsAffected == 0 {
		return domain.RegistryNamespace{}, regErr(ErrRegistryNotFound, "NOT_FOUND", "registry namespace not found")
	}
	var ns domain.RegistryNamespace
	if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&ns, "project_id = ?", projectID).Error; err != nil {
		return domain.RegistryNamespace{}, err
	}
	return ns, nil
}

func recomputeNamespaceUsage(tx *gorm.DB, projectID string, now time.Time) (domain.RegistryNamespace, error) {
	var usedSum int64
	if err := tx.Model(&domain.ProjectObjectRef{}).
		Select("COALESCE(SUM(size_bytes), 0)").
		Where("project_id = ?", projectID).
		Scan(&usedSum).Error; err != nil {
		return domain.RegistryNamespace{}, err
	}
	var reservedSum int64
	if err := tx.Model(&domain.QuotaReservation{}).
		Select("COALESCE(SUM(bytes), 0)").
		Where("project_id = ? AND status IN ?", projectID, []string{"active", "uncertain"}).
		Scan(&reservedSum).Error; err != nil {
		return domain.RegistryNamespace{}, err
	}
	var ns domain.RegistryNamespace
	if err := tx.First(&ns, "project_id = ?", projectID).Error; err != nil {
		return domain.RegistryNamespace{}, err
	}
	if err := tx.Model(&domain.RegistryNamespace{}).Where("project_id = ?", projectID).Updates(map[string]any{
		"used_bytes":     usedSum,
		"reserved_bytes": reservedSum,
		"revision":       ns.Revision + 1,
		"updated_at":     now,
	}).Error; err != nil {
		return domain.RegistryNamespace{}, err
	}
	if err := tx.First(&ns, "project_id = ?", projectID).Error; err != nil {
		return domain.RegistryNamespace{}, err
	}
	return ns, nil
}

func checkQuotaRoom(ns domain.RegistryNamespace, delta int64) error {
	if delta < 0 {
		return nil
	}
	available := ns.QuotaBytes - ns.UsedBytes - ns.ReservedBytes
	if delta > available {
		return regErr(ErrQuotaExceeded, "QUOTA_EXCEEDED", fmt.Sprintf("project quota exceeded: need %d bytes, available %d bytes", delta, maxInt64(0, available)))
	}
	return nil
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

// ReserveUploadQuota locks the project's quota namespace, verifies quota availability,
// increments reserved_bytes, and creates oci_uploads + quota_reservations records.
func ReserveUploadQuota(tx *gorm.DB, projectID, repoID, uploadID, backendUUID, actorID string, deltaBytes int64, ttl time.Duration) (domain.OCIUpload, domain.QuotaReservation, error) {
	if projectID == "" || repoID == "" || uploadID == "" || backendUUID == "" || actorID == "" || deltaBytes < 0 || ttl <= 0 {
		return domain.OCIUpload{}, domain.QuotaReservation{}, regErr(ErrInvalidManifest, "VALIDATION_FAILED", "invalid upload reservation parameters")
	}
	var repo domain.RegistryRepository
	if err := tx.First(&repo, "id = ? AND project_id = ?", repoID, projectID).Error; err != nil {
		return domain.OCIUpload{}, domain.QuotaReservation{}, regErr(ErrRegistryNotFound, "NAME_UNKNOWN", "repository not found")
	}
	ns, err := lockRegistryNamespace(tx, projectID)
	if err != nil {
		return domain.OCIUpload{}, domain.QuotaReservation{}, err
	}
	if err := checkQuotaRoom(ns, deltaBytes); err != nil {
		return domain.OCIUpload{}, domain.QuotaReservation{}, err
	}
	now := time.Now().UTC()
	if ttl > DefaultUploadMaxTTL {
		ttl = DefaultUploadMaxTTL
	}
	expiresAt := now.Add(ttl)

	res := tx.Model(&domain.RegistryNamespace{}).
		Where("project_id = ? AND used_bytes + reserved_bytes + ? <= quota_bytes", projectID, deltaBytes).
		Updates(map[string]any{
			"reserved_bytes": gorm.Expr("reserved_bytes + ?", deltaBytes),
			"revision":       ns.Revision + 1,
			"updated_at":     now,
		})
	if res.Error != nil {
		return domain.OCIUpload{}, domain.QuotaReservation{}, res.Error
	}
	if res.RowsAffected != 1 {
		return domain.OCIUpload{}, domain.QuotaReservation{}, regErr(ErrQuotaExceeded, "QUOTA_EXCEEDED", "project quota exceeded")
	}

	upload := domain.OCIUpload{
		ID:            uploadID,
		ProjectID:     projectID,
		RepositoryID:  repoID,
		BackendUUID:   backendUUID,
		ActorID:       actorID,
		OffsetBytes:   0,
		ReservedBytes: deltaBytes,
		Status:        "uploading",
		ExpiresAt:     expiresAt,
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	if err := tx.Create(&upload).Error; err != nil {
		return domain.OCIUpload{}, domain.QuotaReservation{}, err
	}
	reservation := domain.QuotaReservation{
		ID:        uuid.NewString(),
		ProjectID: projectID,
		UploadID:  uploadID,
		Bytes:     deltaBytes,
		Status:    "active",
		ExpiresAt: expiresAt,
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := tx.Create(&reservation).Error; err != nil {
		return domain.OCIUpload{}, domain.QuotaReservation{}, err
	}
	return upload, reservation, nil
}

// AddChunkReservation reserves additional bytes for an active upload before forwarding a chunk upstream.
func AddChunkReservation(tx *gorm.DB, uploadID string, additionalBytes int64) (domain.OCIUpload, domain.QuotaReservation, error) {
	if uploadID == "" || additionalBytes <= 0 {
		return domain.OCIUpload{}, domain.QuotaReservation{}, regErr(ErrUploadStateConflict, "BLOB_UPLOAD_INVALID", "invalid chunk reservation parameters")
	}
	var upload domain.OCIUpload
	if err := tx.First(&upload, "id = ?", uploadID).Error; err != nil {
		return domain.OCIUpload{}, domain.QuotaReservation{}, regErr(ErrUploadNotFound, "BLOB_UPLOAD_UNKNOWN", "upload not found")
	}
	now := time.Now().UTC()
	if upload.Status != "uploading" || !upload.ExpiresAt.After(now) {
		return domain.OCIUpload{}, domain.QuotaReservation{}, regErr(ErrUploadStateConflict, "BLOB_UPLOAD_INVALID", "upload is not active")
	}
	ns, err := lockRegistryNamespace(tx, upload.ProjectID)
	if err != nil {
		return domain.OCIUpload{}, domain.QuotaReservation{}, err
	}
	if err := checkQuotaRoom(ns, additionalBytes); err != nil {
		return domain.OCIUpload{}, domain.QuotaReservation{}, err
	}

	res := tx.Model(&domain.RegistryNamespace{}).
		Where("project_id = ? AND used_bytes + reserved_bytes + ? <= quota_bytes", upload.ProjectID, additionalBytes).
		Updates(map[string]any{
			"reserved_bytes": gorm.Expr("reserved_bytes + ?", additionalBytes),
			"revision":       ns.Revision + 1,
			"updated_at":     now,
		})
	if res.Error != nil {
		return domain.OCIUpload{}, domain.QuotaReservation{}, res.Error
	}
	if res.RowsAffected != 1 {
		return domain.OCIUpload{}, domain.QuotaReservation{}, regErr(ErrQuotaExceeded, "QUOTA_EXCEEDED", "project quota exceeded")
	}

	if err := tx.Model(&domain.OCIUpload{}).Where("id = ?", upload.ID).Updates(map[string]any{
		"reserved_bytes": gorm.Expr("reserved_bytes + ?", additionalBytes),
		"updated_at":     now,
	}).Error; err != nil {
		return domain.OCIUpload{}, domain.QuotaReservation{}, err
	}
	upload.ReservedBytes += additionalBytes
	upload.UpdatedAt = now

	var reservation domain.QuotaReservation
	if err := tx.Where("upload_id = ? AND status = ?", upload.ID, "active").First(&reservation).Error; err != nil {
		reservation = domain.QuotaReservation{
			ID:        uuid.NewString(),
			ProjectID: upload.ProjectID,
			UploadID:  upload.ID,
			Bytes:     additionalBytes,
			Status:    "active",
			ExpiresAt: upload.ExpiresAt,
			CreatedAt: now,
			UpdatedAt: now,
		}
		if err := tx.Create(&reservation).Error; err != nil {
			return domain.OCIUpload{}, domain.QuotaReservation{}, err
		}
	} else {
		if err := tx.Model(&domain.QuotaReservation{}).Where("id = ?", reservation.ID).Updates(map[string]any{
			"bytes":      gorm.Expr("bytes + ?", additionalBytes),
			"updated_at": now,
		}).Error; err != nil {
			return domain.OCIUpload{}, domain.QuotaReservation{}, err
		}
		reservation.Bytes += additionalBytes
		reservation.UpdatedAt = now
	}
	return upload, reservation, nil
}

// UpdateUploadProgress advances an upload's confirmed upstream offset and idle expiration.
func UpdateUploadProgress(tx *gorm.DB, uploadID string, newOffsetBytes int64, backendLocation string, idleTTL time.Duration) error {
	var upload domain.OCIUpload
	if err := tx.First(&upload, "id = ?", uploadID).Error; err != nil {
		return regErr(ErrUploadNotFound, "BLOB_UPLOAD_UNKNOWN", "upload not found")
	}
	now := time.Now().UTC()
	if idleTTL <= 0 {
		idleTTL = DefaultUploadIdleTTL
	}
	nextExp := now.Add(idleTTL)
	hardCap := upload.CreatedAt.Add(DefaultUploadMaxTTL)
	if nextExp.After(hardCap) {
		nextExp = hardCap
	}
	updates := map[string]any{
		"offset_bytes": newOffsetBytes,
		"expires_at":   nextExp,
		"updated_at":   now,
	}
	if backendLocation != "" {
		updates["backend_location"] = backendLocation
	}
	if err := tx.Model(&domain.OCIUpload{}).Where("id = ?", uploadID).Updates(updates).Error; err != nil {
		return err
	}
	return tx.Model(&domain.QuotaReservation{}).Where("upload_id = ? AND status = ?", uploadID, "active").Updates(map[string]any{
		"expires_at": nextExp,
		"updated_at": now,
	}).Error
}

// CancelUploadReservation marks an upload canceled and releases its active/uncertain reservation.
func CancelUploadReservation(tx *gorm.DB, uploadID string) error {
	var upload domain.OCIUpload
	if err := tx.First(&upload, "id = ?", uploadID).Error; err != nil {
		return regErr(ErrUploadNotFound, "BLOB_UPLOAD_UNKNOWN", "upload not found")
	}
	if _, err := lockRegistryNamespace(tx, upload.ProjectID); err != nil {
		return err
	}
	now := time.Now().UTC()
	if err := tx.Model(&domain.OCIUpload{}).Where("id = ?", upload.ID).Updates(map[string]any{
		"status":         "canceled",
		"reserved_bytes": 0,
		"updated_at":     now,
	}).Error; err != nil {
		return err
	}
	if err := tx.Model(&domain.QuotaReservation{}).
		Where("upload_id = ? AND status IN ?", upload.ID, []string{"active", "uncertain"}).
		Updates(map[string]any{"status": "released", "updated_at": now}).Error; err != nil {
		return err
	}
	_, err := recomputeNamespaceUsage(tx, upload.ProjectID, now)
	return err
}

// CommitBlobResult summarizes the outcome of finalizing an uploaded blob.
type CommitBlobResult struct {
	Digest        string `json:"digest"`
	SizeBytes     int64  `json:"size_bytes"`
	Deduplicated  bool   `json:"deduplicated"`
	ReleasedBytes int64  `json:"released_bytes"`
	RetainedBytes int64  `json:"retained_bytes"`
}

// CommitUploadBlob records the verified blob object, releases duplicate reservations if the
// digest is already counted in the project, or retains the exact verified reservation until manifest commit.
func CommitUploadBlob(tx *gorm.DB, uploadID, verifiedDigest string, verifiedSize int64) (CommitBlobResult, error) {
	if !IsValidOCIDigest(verifiedDigest) || verifiedSize < 0 {
		return CommitBlobResult{}, regErr(ErrInvalidDigest, "DIGEST_INVALID", "invalid blob digest or size")
	}
	var upload domain.OCIUpload
	if err := tx.First(&upload, "id = ?", uploadID).Error; err != nil {
		return CommitBlobResult{}, regErr(ErrUploadNotFound, "BLOB_UPLOAD_UNKNOWN", "upload not found")
	}
	if upload.Status != "uploading" && upload.Status != "uncertain" {
		return CommitBlobResult{}, regErr(ErrUploadStateConflict, "BLOB_UPLOAD_INVALID", "upload cannot be committed in current status")
	}
	ns, err := lockRegistryNamespace(tx, upload.ProjectID)
	if err != nil {
		return CommitBlobResult{}, err
	}
	now := time.Now().UTC()

	var obj domain.OCIObject
	if err := tx.First(&obj, "digest = ?", verifiedDigest).Error; err != nil {
		if !errors.Is(err, gorm.ErrRecordNotFound) {
			return CommitBlobResult{}, err
		}
		obj = domain.OCIObject{
			Digest:    verifiedDigest,
			MediaType: "application/octet-stream",
			SizeBytes: verifiedSize,
			Kind:      "blob",
			CreatedAt: now,
		}
		if err := tx.Create(&obj).Error; err != nil {
			return CommitBlobResult{}, err
		}
	} else if obj.SizeBytes != verifiedSize {
		return CommitBlobResult{}, regErr(ErrSizeMismatch, "SIZE_INVALID", "blob size does not match recorded digest size")
	}

	var existingRefCount int64
	if err := tx.Model(&domain.ProjectObjectRef{}).
		Where("project_id = ? AND digest = ?", upload.ProjectID, verifiedDigest).
		Count(&existingRefCount).Error; err != nil {
		return CommitBlobResult{}, err
	}

	op := domain.RegistryOperation{
		ID:           uuid.NewString(),
		ProjectID:    upload.ProjectID,
		RepositoryID: upload.RepositoryID,
		Kind:         "blob_commit",
		TargetRef:    upload.ID,
		Digest:       verifiedDigest,
		Status:       "succeeded",
		CreatedAt:    now,
		UpdatedAt:    now,
	}

	if existingRefCount > 0 {
		released := upload.ReservedBytes
		if err := tx.Model(&domain.OCIUpload{}).Where("id = ?", upload.ID).Updates(map[string]any{
			"status":           "committed",
			"candidate_digest": verifiedDigest,
			"offset_bytes":     verifiedSize,
			"reserved_bytes":   0,
			"updated_at":       now,
		}).Error; err != nil {
			return CommitBlobResult{}, err
		}
		if err := tx.Model(&domain.QuotaReservation{}).
			Where("upload_id = ? AND status IN ?", upload.ID, []string{"active", "uncertain"}).
			Updates(map[string]any{"status": "released", "operation_id": op.ID, "updated_at": now}).Error; err != nil {
			return CommitBlobResult{}, err
		}
		if err := tx.Create(&op).Error; err != nil {
			return CommitBlobResult{}, err
		}
		if _, err := recomputeNamespaceUsage(tx, upload.ProjectID, now); err != nil {
			return CommitBlobResult{}, err
		}
		return CommitBlobResult{
			Digest:        verifiedDigest,
			SizeBytes:     verifiedSize,
			Deduplicated:  true,
			ReleasedBytes: released,
		}, nil
	}

	diff := verifiedSize - upload.ReservedBytes
	if diff > 0 {
		if err := checkQuotaRoom(ns, diff); err != nil {
			return CommitBlobResult{}, err
		}
	}

	var resRow domain.QuotaReservation
	if err := tx.Where("upload_id = ? AND status IN ?", upload.ID, []string{"active", "uncertain"}).First(&resRow).Error; err != nil {
		resRow = domain.QuotaReservation{
			ID:          uuid.NewString(),
			ProjectID:   upload.ProjectID,
			UploadID:    upload.ID,
			OperationID: op.ID,
			Bytes:       verifiedSize,
			Status:      "active",
			ExpiresAt:   upload.ExpiresAt,
			CreatedAt:   now,
			UpdatedAt:   now,
		}
		if err := tx.Create(&resRow).Error; err != nil {
			return CommitBlobResult{}, err
		}
	} else {
		if err := tx.Model(&domain.QuotaReservation{}).Where("id = ?", resRow.ID).Updates(map[string]any{
			"bytes":        verifiedSize,
			"status":       "active",
			"operation_id": op.ID,
			"updated_at":   now,
		}).Error; err != nil {
			return CommitBlobResult{}, err
		}
	}

	if err := tx.Model(&domain.OCIUpload{}).Where("id = ?", upload.ID).Updates(map[string]any{
		"status":           "uploaded",
		"candidate_digest": verifiedDigest,
		"offset_bytes":     verifiedSize,
		"reserved_bytes":   verifiedSize,
		"updated_at":       now,
	}).Error; err != nil {
		return CommitBlobResult{}, err
	}
	op.ReservedBytes = verifiedSize
	if err := tx.Create(&op).Error; err != nil {
		return CommitBlobResult{}, err
	}
	if _, err := recomputeNamespaceUsage(tx, upload.ProjectID, now); err != nil {
		return CommitBlobResult{}, err
	}
	return CommitBlobResult{
		Digest:        verifiedDigest,
		SizeBytes:     verifiedSize,
		Deduplicated:  false,
		RetainedBytes: verifiedSize,
	}, nil
}

// MountBlobResult summarizes a cross-repository blob mount.
type MountBlobResult struct {
	Mounted        bool  `json:"mounted"`
	AlreadyPresent bool  `json:"already_present"`
	SizeBytes      int64 `json:"size_bytes"`
}

// MountBlob validates source read and target push permissions, checks target project
// deduplication and quota, and records project_object_refs when mounting a blob across repositories.
func MountBlob(tx *gorm.DB, srcRepoID, dstProjectID, dstRepoID, digest string, actor *domain.User) (MountBlobResult, error) {
	if !IsValidOCIDigest(digest) {
		return MountBlobResult{}, regErr(ErrInvalidDigest, "DIGEST_INVALID", "invalid blob digest")
	}
	var srcRepo domain.RegistryRepository
	if err := tx.First(&srcRepo, "id = ?", srcRepoID).Error; err != nil {
		return MountBlobResult{}, regErr(ErrRegistryNotFound, "NAME_UNKNOWN", "source repository not found")
	}
	var dstRepo domain.RegistryRepository
	if err := tx.First(&dstRepo, "id = ? AND project_id = ?", dstRepoID, dstProjectID).Error; err != nil {
		return MountBlobResult{}, regErr(ErrRegistryNotFound, "NAME_UNKNOWN", "target repository not found")
	}

	if actor != nil {
		enforcer, err := NewEnforcer()
		if err != nil {
			return MountBlobResult{}, err
		}
		canReadSrc := srcRepo.Visibility == "public" || srcRepo.Visibility == "internal" || Allowed(tx, enforcer, *actor, srcRepo.ProjectID, "read")
		if !canReadSrc {
			return MountBlobResult{}, regErr(ErrRegistryForbidden, "DENIED", "source repository read denied")
		}
		canPushDst := Allowed(tx, enforcer, *actor, dstProjectID, "repo:write") || Allowed(tx, enforcer, *actor, dstProjectID, "pipeline:manage")
		if !canPushDst {
			return MountBlobResult{}, regErr(ErrRegistryForbidden, "DENIED", "target repository push denied")
		}
	}

	var srcRef domain.ProjectObjectRef
	if err := tx.First(&srcRef, "project_id = ? AND digest = ?", srcRepo.ProjectID, digest).Error; err != nil {
		return MountBlobResult{}, regErr(ErrMissingReferencedObject, "BLOB_UNKNOWN", "source blob not found in source project")
	}
	var obj domain.OCIObject
	if err := tx.First(&obj, "digest = ?", digest).Error; err != nil {
		return MountBlobResult{}, regErr(ErrMissingReferencedObject, "BLOB_UNKNOWN", "source blob object missing")
	}

	ns, err := lockRegistryNamespace(tx, dstProjectID)
	if err != nil {
		return MountBlobResult{}, err
	}

	var dstRef domain.ProjectObjectRef
	if err := tx.First(&dstRef, "project_id = ? AND digest = ?", dstProjectID, digest).Error; err == nil {
		return MountBlobResult{Mounted: true, AlreadyPresent: true, SizeBytes: obj.SizeBytes}, nil
	} else if !errors.Is(err, gorm.ErrRecordNotFound) {
		return MountBlobResult{}, err
	}

	if err := checkQuotaRoom(ns, obj.SizeBytes); err != nil {
		return MountBlobResult{}, err
	}
	now := time.Now().UTC()
	dstRef = domain.ProjectObjectRef{
		ProjectID: dstProjectID,
		Digest:    digest,
		SizeBytes: obj.SizeBytes,
		RefCount:  1,
	}
	if err := tx.Create(&dstRef).Error; err != nil {
		return MountBlobResult{}, err
	}
	op := domain.RegistryOperation{
		ID:           uuid.NewString(),
		ProjectID:    dstProjectID,
		RepositoryID: dstRepoID,
		Kind:         "mount",
		TargetRef:    "mounted:" + dstRepoID,
		Digest:       digest,
		Status:       "succeeded",
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	if err := tx.Create(&op).Error; err != nil {
		return MountBlobResult{}, err
	}
	if _, err := recomputeNamespaceUsage(tx, dstProjectID, now); err != nil {
		return MountBlobResult{}, err
	}
	return MountBlobResult{Mounted: true, AlreadyPresent: false, SizeBytes: obj.SizeBytes}, nil
}

type ociDescriptor struct {
	MediaType string `json:"mediaType"`
	Digest    string `json:"digest"`
	Size      int64  `json:"size"`
}

type ociManifestPayload struct {
	SchemaVersion int             `json:"schemaVersion"`
	MediaType     string          `json:"mediaType"`
	Config        *ociDescriptor  `json:"config"`
	Layers        []ociDescriptor `json:"layers"`
	Manifests     []ociDescriptor `json:"manifests"`
}

// ManifestClosure describes a validated OCI manifest or index and its transitive object closure.
type ManifestClosure struct {
	Digest              string   `json:"digest"`
	MediaType           string   `json:"media_type"`
	Kind                string   `json:"kind"`
	SizeBytes           int64    `json:"size_bytes"`
	DirectChildren      []string `json:"direct_children"`
	AllReachableDigests []string `json:"all_reachable_digests"`
}

// ParseAndValidateManifestClosure parses an OCI/Docker manifest or index, enforces valid
// descriptors, verifies existence and exact sizes in oci_objects, and rejects cycles or index depth > 8.
func ParseAndValidateManifestClosure(tx *gorm.DB, manifestBytes []byte, contentType string) (ManifestClosure, error) {
	if len(manifestBytes) == 0 || len(manifestBytes) > MaxOCIManifestBytes {
		return ManifestClosure{}, regErr(ErrInvalidManifest, "MANIFEST_INVALID", "manifest size is empty or exceeds limit")
	}

	var payload ociManifestPayload
	if err := json.Unmarshal(manifestBytes, &payload); err != nil {
		return ManifestClosure{}, regErr(ErrInvalidManifest, "MANIFEST_INVALID", "malformed manifest JSON")
	}

	mediaType := ""
	if strings.TrimSpace(contentType) != "" {
		parsed, _, err := mime.ParseMediaType(contentType)
		if err != nil {
			return ManifestClosure{}, regErr(ErrInvalidManifest, "MANIFEST_INVALID", "invalid content-type header")
		}
		mediaType = parsed
	}
	if mediaType == "" || mediaType == "application/json" {
		mediaType = strings.TrimSpace(payload.MediaType)
	}
	if mediaType == "" {
		switch {
		case len(payload.Manifests) > 0:
			mediaType = "application/vnd.oci.image.index.v1+json"
		case payload.Config != nil:
			mediaType = "application/vnd.oci.image.manifest.v1+json"
		}
	}

	if payload.SchemaVersion != 2 {
		return ManifestClosure{}, regErr(ErrInvalidManifest, "MANIFEST_INVALID", "unsupported manifest schemaVersion")
	}

	sum := sha256.Sum256(manifestBytes)
	manifestDigest := fmt.Sprintf("sha256:%x", sum)

	var descriptors []ociDescriptor
	kind := "manifest"
	switch {
	case IsManifestMediaType(mediaType):
		if payload.Config == nil || len(payload.Manifests) > 0 {
			return ManifestClosure{}, regErr(ErrInvalidManifest, "MANIFEST_INVALID", "manifest missing config or invalid manifests field")
		}
		descriptors = append(descriptors, *payload.Config)
		descriptors = append(descriptors, payload.Layers...)
	case IsIndexMediaType(mediaType):
		kind = "index"
		if payload.Config != nil || len(payload.Layers) > 0 || len(payload.Manifests) == 0 {
			return ManifestClosure{}, regErr(ErrInvalidManifest, "MANIFEST_INVALID", "index must contain manifests without config/layers")
		}
		descriptors = append(descriptors, payload.Manifests...)
	default:
		return ManifestClosure{}, regErr(ErrInvalidManifest, "MANIFEST_INVALID", "unsupported manifest mediaType")
	}

	directChildren := make([]string, 0, len(descriptors))
	directSeen := make(map[string]struct{}, len(descriptors))
	reachableSet := map[string]struct{}{manifestDigest: {}}
	allReachable := []string{manifestDigest}

	maxChildIndexDepth := 0
	for _, desc := range descriptors {
		if !IsValidOCIDigest(desc.Digest) || desc.Size < 0 {
			return ManifestClosure{}, regErr(ErrInvalidDigest, "DIGEST_INVALID", "invalid descriptor digest or size")
		}
		if desc.Digest == manifestDigest {
			return ManifestClosure{}, regErr(ErrManifestCycle, "MANIFEST_INVALID", "manifest references itself")
		}
		var obj domain.OCIObject
		if err := tx.First(&obj, "digest = ?", desc.Digest).Error; err != nil {
			return ManifestClosure{}, regErr(ErrMissingReferencedObject, "MANIFEST_BLOB_UNKNOWN", fmt.Sprintf("referenced object %s not found", desc.Digest))
		}
		if obj.SizeBytes != desc.Size {
			return ManifestClosure{}, regErr(ErrSizeMismatch, "SIZE_INVALID", fmt.Sprintf("forged or mismatched size for %s: got %d want %d", desc.Digest, desc.Size, obj.SizeBytes))
		}
		if _, ok := directSeen[desc.Digest]; !ok {
			directSeen[desc.Digest] = struct{}{}
			directChildren = append(directChildren, desc.Digest)
		}

		childDepth, descendants, err := inspectChildDAG(tx, desc.Digest, map[string]bool{manifestDigest: true})
		if err != nil {
			return ManifestClosure{}, err
		}
		if childDepth > maxChildIndexDepth {
			maxChildIndexDepth = childDepth
		}
		for _, d := range descendants {
			if _, ok := reachableSet[d]; !ok {
				reachableSet[d] = struct{}{}
				allReachable = append(allReachable, d)
			}
		}
	}

	if kind == "index" && (1+maxChildIndexDepth) > MaxOCIIndexDepth {
		return ManifestClosure{}, regErr(ErrManifestDepthExceeded, "MANIFEST_INVALID", "oci index nesting depth exceeds 8")
	}

	return ManifestClosure{
		Digest:              manifestDigest,
		MediaType:           mediaType,
		Kind:                kind,
		SizeBytes:           int64(len(manifestBytes)),
		DirectChildren:      directChildren,
		AllReachableDigests: allReachable,
	}, nil
}

func inspectChildDAG(tx *gorm.DB, digest string, activePath map[string]bool) (int, []string, error) {
	if activePath[digest] {
		return 0, nil, regErr(ErrManifestCycle, "MANIFEST_INVALID", "cycle detected in oci object graph")
	}
	var obj domain.OCIObject
	if err := tx.First(&obj, "digest = ?", digest).Error; err != nil {
		return 0, nil, regErr(ErrMissingReferencedObject, "MANIFEST_BLOB_UNKNOWN", fmt.Sprintf("referenced object %s not found", digest))
	}
	activePath[digest] = true
	defer delete(activePath, digest)

	var edges []domain.OCIEdge
	if err := tx.Where("parent_digest = ?", digest).Order("ordinal ASC, child_digest ASC").Find(&edges).Error; err != nil {
		return 0, nil, err
	}
	collected := []string{digest}
	seen := map[string]struct{}{digest: {}}
	maxSubIndexDepth := 0
	for _, edge := range edges {
		subDepth, subNodes, err := inspectChildDAG(tx, edge.ChildDigest, activePath)
		if err != nil {
			return 0, nil, err
		}
		if subDepth > maxSubIndexDepth {
			maxSubIndexDepth = subDepth
		}
		for _, n := range subNodes {
			if _, ok := seen[n]; !ok {
				seen[n] = struct{}{}
				collected = append(collected, n)
			}
		}
	}
	indexDepth := 0
	if obj.Kind == "index" {
		indexDepth = 1 + maxSubIndexDepth
	}
	return indexDepth, collected, nil
}

func collectTransitiveClosure(tx *gorm.DB, rootDigests []string) ([]string, error) {
	seen := make(map[string]struct{}, len(rootDigests))
	queue := make([]string, 0, len(rootDigests))
	out := make([]string, 0, len(rootDigests))
	for _, d := range rootDigests {
		if d == "" {
			continue
		}
		if _, ok := seen[d]; !ok {
			seen[d] = struct{}{}
			queue = append(queue, d)
			out = append(out, d)
		}
	}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		var edges []domain.OCIEdge
		if err := tx.Where("parent_digest = ?", cur).Order("ordinal ASC, child_digest ASC").Find(&edges).Error; err != nil {
			return nil, err
		}
		for _, e := range edges {
			if _, ok := seen[e.ChildDigest]; !ok {
				seen[e.ChildDigest] = struct{}{}
				queue = append(queue, e.ChildDigest)
				out = append(out, e.ChildDigest)
			}
		}
	}
	return out, nil
}

func computeManifestNetNewQuota(tx *gorm.DB, projectID, manifestDigest string, manifestSize int64, closure []string) (int64, error) {
	existingRefs := make(map[string]struct{})
	var refs []domain.ProjectObjectRef
	if len(closure) > 0 {
		if err := tx.Where("project_id = ? AND digest IN ?", projectID, closure).Find(&refs).Error; err != nil {
			return 0, err
		}
		for _, r := range refs {
			existingRefs[r.Digest] = struct{}{}
		}
	}

	var totalNewBytes int64
	newDigests := make([]string, 0, len(closure))
	if _, ok := existingRefs[manifestDigest]; !ok {
		totalNewBytes += manifestSize
		newDigests = append(newDigests, manifestDigest)
	}
	for _, d := range closure {
		if d == manifestDigest {
			continue
		}
		if _, ok := existingRefs[d]; ok {
			continue
		}
		var obj domain.OCIObject
		if err := tx.First(&obj, "digest = ?", d).Error; err != nil {
			return 0, regErr(ErrMissingReferencedObject, "MANIFEST_BLOB_UNKNOWN", fmt.Sprintf("referenced object %s not found", d))
		}
		totalNewBytes += obj.SizeBytes
		newDigests = append(newDigests, d)
	}

	var coveredReserved int64
	if len(newDigests) > 0 {
		var uploads []domain.OCIUpload
		if err := tx.Where("project_id = ? AND status = ? AND candidate_digest IN ?", projectID, "uploaded", newDigests).Find(&uploads).Error; err != nil {
			return 0, err
		}
		coveredSeen := make(map[string]struct{})
		for _, u := range uploads {
			if _, ok := coveredSeen[u.CandidateDigest]; !ok {
				coveredSeen[u.CandidateDigest] = struct{}{}
				coveredReserved += u.ReservedBytes
			}
		}
	}
	netNew := totalNewBytes - coveredReserved
	if netNew < 0 {
		return 0, nil
	}
	return netNew, nil
}

// BeginManifestOperation reserves net-new manifest quota and records a pending operation
// before forwarding the manifest PUT to upstream.
func BeginManifestOperation(tx *gorm.DB, projectID, repoID, targetRef string, closure ManifestClosure) (domain.RegistryOperation, error) {
	var repo domain.RegistryRepository
	if err := tx.First(&repo, "id = ? AND project_id = ?", repoID, projectID).Error; err != nil {
		return domain.RegistryOperation{}, regErr(ErrRegistryNotFound, "NAME_UNKNOWN", "repository not found")
	}
	if strings.HasPrefix(targetRef, "_platform_release_") {
		return domain.RegistryOperation{}, regErr(ErrReservedPinPrefix, "DENIED", "tag prefix _platform_release_ is reserved")
	}
	ns, err := lockRegistryNamespace(tx, projectID)
	if err != nil {
		return domain.RegistryOperation{}, err
	}
	netNew, err := computeManifestNetNewQuota(tx, projectID, closure.Digest, closure.SizeBytes, closure.AllReachableDigests)
	if err != nil {
		return domain.RegistryOperation{}, err
	}
	if err := checkQuotaRoom(ns, netNew); err != nil {
		return domain.RegistryOperation{}, err
	}

	now := time.Now().UTC()
	op := domain.RegistryOperation{
		ID:            uuid.NewString(),
		ProjectID:     projectID,
		RepositoryID:  repoID,
		Kind:          "manifest_put",
		TargetRef:     targetRef,
		Digest:        closure.Digest,
		ReservedBytes: netNew,
		Status:        "pending",
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	if err := tx.Create(&op).Error; err != nil {
		return domain.RegistryOperation{}, err
	}
	if netNew > 0 {
		res := domain.QuotaReservation{
			ID:          uuid.NewString(),
			ProjectID:   projectID,
			OperationID: op.ID,
			Bytes:       netNew,
			Status:      "active",
			ExpiresAt:   now.Add(DefaultUploadMaxTTL),
			CreatedAt:   now,
			UpdatedAt:   now,
		}
		if err := tx.Create(&res).Error; err != nil {
			return domain.RegistryOperation{}, err
		}
		if _, err := recomputeNamespaceUsage(tx, projectID, now); err != nil {
			return domain.RegistryOperation{}, err
		}
	}
	return op, nil
}

// FailManifestOperation releases a pending manifest operation's reservation on explicit upstream error.
func FailManifestOperation(tx *gorm.DB, opID, errMsg string) error {
	var op domain.RegistryOperation
	if err := tx.First(&op, "id = ?", opID).Error; err != nil {
		return err
	}
	if _, err := lockRegistryNamespace(tx, op.ProjectID); err != nil {
		return err
	}
	now := time.Now().UTC()
	if err := tx.Model(&domain.RegistryOperation{}).Where("id = ?", op.ID).Updates(map[string]any{
		"status":         "failed",
		"error":          errMsg,
		"reserved_bytes": 0,
		"updated_at":     now,
	}).Error; err != nil {
		return err
	}
	if err := tx.Model(&domain.QuotaReservation{}).
		Where("operation_id = ? AND status IN ?", op.ID, []string{"active", "uncertain"}).
		Updates(map[string]any{"status": "released", "updated_at": now}).Error; err != nil {
		return err
	}
	_, err := recomputeNamespaceUsage(tx, op.ProjectID, now)
	return err
}

// FinalizeManifestOperation releases the temporary pending op reservation and commits the manifest atomically.
func FinalizeManifestOperation(tx *gorm.DB, opID, tagOrDigest, manifestDigest, mediaType string, sizeBytes int64, childDigests []string, actorID string) (domain.RegistryOperation, error) {
	var op domain.RegistryOperation
	if err := tx.First(&op, "id = ?", opID).Error; err != nil {
		return domain.RegistryOperation{}, err
	}
	if _, err := lockRegistryNamespace(tx, op.ProjectID); err != nil {
		return domain.RegistryOperation{}, err
	}
	now := time.Now().UTC()
	if err := tx.Model(&domain.QuotaReservation{}).
		Where("operation_id = ? AND status IN ?", op.ID, []string{"active", "uncertain"}).
		Updates(map[string]any{"status": "committed", "updated_at": now}).Error; err != nil {
		return domain.RegistryOperation{}, err
	}
	if _, err := recomputeNamespaceUsage(tx, op.ProjectID, now); err != nil {
		return domain.RegistryOperation{}, err
	}
	committedOp, err := CommitManifest(tx, op.ProjectID, op.RepositoryID, tagOrDigest, manifestDigest, mediaType, sizeBytes, childDigests, actorID)
	if err != nil {
		return domain.RegistryOperation{}, err
	}
	if err := tx.Model(&domain.RegistryOperation{}).Where("id = ?", op.ID).Updates(map[string]any{
		"status":         "succeeded",
		"reserved_bytes": 0,
		"error":          "",
		"updated_at":     now,
	}).Error; err != nil {
		return domain.RegistryOperation{}, err
	}
	return committedOp, nil
}

// CommitManifest atomically records the manifest/index object, DAG edges, tag mapping,
// deduplicated project_object_refs, commits matching upload reservations, and updates used_bytes.
func CommitManifest(tx *gorm.DB, projectID, repoID, tagOrDigest, manifestDigest, mediaType string, sizeBytes int64, childDigests []string, actorID string) (domain.RegistryOperation, error) {
	if !IsValidOCIDigest(manifestDigest) || sizeBytes < 0 {
		return domain.RegistryOperation{}, regErr(ErrInvalidDigest, "DIGEST_INVALID", "invalid manifest digest or size")
	}
	if !IsManifestMediaType(mediaType) && !IsIndexMediaType(mediaType) {
		return domain.RegistryOperation{}, regErr(ErrInvalidManifest, "MANIFEST_INVALID", "unsupported manifest mediaType")
	}
	var repo domain.RegistryRepository
	if err := tx.First(&repo, "id = ? AND project_id = ?", repoID, projectID).Error; err != nil {
		return domain.RegistryOperation{}, regErr(ErrRegistryNotFound, "NAME_UNKNOWN", "repository not found")
	}

	isDigestRef := tagOrDigest == "" || IsValidOCIDigest(tagOrDigest)
	if !isDigestRef {
		if strings.HasPrefix(tagOrDigest, "_platform_release_") {
			return domain.RegistryOperation{}, regErr(ErrReservedPinPrefix, "DENIED", "tag prefix _platform_release_ is reserved")
		}
		if !IsValidOCITag(tagOrDigest) {
			return domain.RegistryOperation{}, regErr(ErrInvalidManifest, "TAG_INVALID", "invalid tag format")
		}
	}

	ns, err := lockRegistryNamespace(tx, projectID)
	if err != nil {
		return domain.RegistryOperation{}, err
	}
	now := time.Now().UTC()

	kind := "manifest"
	if IsIndexMediaType(mediaType) {
		kind = "index"
	}

	// Expand full transitive closure of children from existing edges.
	childClosure, err := collectTransitiveClosure(tx, childDigests)
	if err != nil {
		return domain.RegistryOperation{}, err
	}
	fullClosure := append([]string{manifestDigest}, childClosure...)

	// Validate children exist in oci_objects before committing.
	for _, cd := range childClosure {
		var childObj domain.OCIObject
		if err := tx.First(&childObj, "digest = ?", cd).Error; err != nil {
			return domain.RegistryOperation{}, regErr(ErrMissingReferencedObject, "MANIFEST_BLOB_UNKNOWN", fmt.Sprintf("referenced object %s not found", cd))
		}
	}

	netNew, err := computeManifestNetNewQuota(tx, projectID, manifestDigest, sizeBytes, fullClosure)
	if err != nil {
		return domain.RegistryOperation{}, err
	}
	if err := checkQuotaRoom(ns, netNew); err != nil {
		return domain.RegistryOperation{}, err
	}

	// Upsert manifest object.
	var existingObj domain.OCIObject
	if err := tx.First(&existingObj, "digest = ?", manifestDigest).Error; err != nil {
		if !errors.Is(err, gorm.ErrRecordNotFound) {
			return domain.RegistryOperation{}, err
		}
		existingObj = domain.OCIObject{
			Digest:    manifestDigest,
			MediaType: mediaType,
			SizeBytes: sizeBytes,
			Kind:      kind,
			CreatedAt: now,
		}
		if err := tx.Create(&existingObj).Error; err != nil {
			return domain.RegistryOperation{}, err
		}
	} else if existingObj.SizeBytes != sizeBytes {
		return domain.RegistryOperation{}, regErr(ErrSizeMismatch, "SIZE_INVALID", "manifest size mismatch")
	}

	// Record direct edges.
	for idx, cd := range childDigests {
		edge := domain.OCIEdge{
			ParentDigest: manifestDigest,
			ChildDigest:  cd,
			Ordinal:      idx,
		}
		if err := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&edge).Error; err != nil {
			return domain.RegistryOperation{}, err
		}
	}

	// Track whether ref_count should increment for this manifest/tag commit.
	shouldAddRefs := false
	oldTagDigest := ""
	if isDigestRef {
		var existingManifestRef int64
		if err := tx.Model(&domain.ProjectObjectRef{}).
			Where("project_id = ? AND digest = ?", projectID, manifestDigest).
			Count(&existingManifestRef).Error; err != nil {
			return domain.RegistryOperation{}, err
		}
		if existingManifestRef == 0 {
			shouldAddRefs = true
		}
	} else {
		var tagRow domain.OCITag
		if err := tx.First(&tagRow, "repository_id = ? AND tag = ?", repoID, tagOrDigest).Error; err != nil {
			if !errors.Is(err, gorm.ErrRecordNotFound) {
				return domain.RegistryOperation{}, err
			}
			tagRow = domain.OCITag{
				ID:           uuid.NewString(),
				RepositoryID: repoID,
				Tag:          tagOrDigest,
				Digest:       manifestDigest,
				UpdatedBy:    actorID,
				UpdatedAt:    now,
			}
			if err := tx.Create(&tagRow).Error; err != nil {
				return domain.RegistryOperation{}, err
			}
			shouldAddRefs = true
		} else {
			oldTagDigest = tagRow.Digest
			if err := tx.Model(&domain.OCITag{}).Where("id = ?", tagRow.ID).Updates(map[string]any{
				"digest":     manifestDigest,
				"updated_by": actorID,
				"updated_at": now,
			}).Error; err != nil {
				return domain.RegistryOperation{}, err
			}
			if oldTagDigest != manifestDigest {
				shouldAddRefs = true
			}
		}
	}

	if shouldAddRefs {
		if err := incrementProjectObjectRefs(tx, projectID, repoID, fullClosure); err != nil {
			return domain.RegistryOperation{}, err
		}
	}
	if oldTagDigest != "" && oldTagDigest != manifestDigest {
		oldClosure, err := collectTransitiveClosure(tx, []string{oldTagDigest})
		if err != nil {
			return domain.RegistryOperation{}, err
		}
		if err := decrementProjectObjectRefs(tx, projectID, oldClosure); err != nil {
			return domain.RegistryOperation{}, err
		}
	}

	// Commit/release uploaded blob reservations covered by this closure.
	var uploads []domain.OCIUpload
	if err := tx.Where("project_id = ? AND status = ? AND candidate_digest IN ?", projectID, "uploaded", fullClosure).Find(&uploads).Error; err != nil {
		return domain.RegistryOperation{}, err
	}
	if len(uploads) > 0 {
		uploadIDs := make([]string, 0, len(uploads))
		for _, u := range uploads {
			uploadIDs = append(uploadIDs, u.ID)
		}
		if err := tx.Model(&domain.OCIUpload{}).Where("id IN ?", uploadIDs).Updates(map[string]any{
			"status":         "committed",
			"reserved_bytes": 0,
			"updated_at":     now,
		}).Error; err != nil {
			return domain.RegistryOperation{}, err
		}
		if err := tx.Model(&domain.QuotaReservation{}).
			Where("upload_id IN ? AND status IN ?", uploadIDs, []string{"active", "uncertain"}).
			Updates(map[string]any{"status": "committed", "updated_at": now}).Error; err != nil {
			return domain.RegistryOperation{}, err
		}
	}

	ns, err = recomputeNamespaceUsage(tx, projectID, now)
	if err != nil {
		return domain.RegistryOperation{}, err
	}
	if ns.UsedBytes+ns.ReservedBytes > ns.QuotaBytes {
		return domain.RegistryOperation{}, regErr(ErrQuotaExceeded, "QUOTA_EXCEEDED", "project quota exceeded on manifest commit")
	}

	op := domain.RegistryOperation{
		ID:           uuid.NewString(),
		ProjectID:    projectID,
		RepositoryID: repoID,
		Kind:         "manifest_put",
		TargetRef:    tagOrDigest,
		Digest:       manifestDigest,
		Status:       "succeeded",
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	if err := tx.Create(&op).Error; err != nil {
		return domain.RegistryOperation{}, err
	}
	return op, nil
}

func incrementProjectObjectRefs(tx *gorm.DB, projectID, repoID string, digests []string) error {
	seen := make(map[string]struct{}, len(digests))
	for _, d := range digests {
		if _, ok := seen[d]; ok {
			continue
		}
		seen[d] = struct{}{}

		// If this digest has an unconsumed mount marker in this repo, consume it instead of double-counting.
		var mountOp domain.RegistryOperation
		if err := tx.Where("project_id = ? AND kind = ? AND target_ref = ? AND digest = ? AND status = ?",
			projectID, "mount", "mounted:"+repoID, d, "succeeded").First(&mountOp).Error; err == nil {
			if err := tx.Model(&domain.RegistryOperation{}).Where("id = ?", mountOp.ID).Update("target_ref", "consumed:"+repoID).Error; err != nil {
				return err
			}
			continue
		}

		var ref domain.ProjectObjectRef
		err := tx.First(&ref, "project_id = ? AND digest = ?", projectID, d).Error
		if err == nil {
			if err := tx.Model(&domain.ProjectObjectRef{}).
				Where("project_id = ? AND digest = ?", projectID, d).
				Update("ref_count", gorm.Expr("ref_count + 1")).Error; err != nil {
				return err
			}
		} else if errors.Is(err, gorm.ErrRecordNotFound) {
			var obj domain.OCIObject
			if err := tx.First(&obj, "digest = ?", d).Error; err != nil {
				return regErr(ErrMissingReferencedObject, "MANIFEST_BLOB_UNKNOWN", fmt.Sprintf("object %s not found", d))
			}
			if err := tx.Create(&domain.ProjectObjectRef{
				ProjectID: projectID,
				Digest:    d,
				SizeBytes: obj.SizeBytes,
				RefCount:  1,
			}).Error; err != nil {
				return err
			}
		} else {
			return err
		}
	}
	return nil
}

func decrementProjectObjectRefs(tx *gorm.DB, projectID string, digests []string) error {
	seen := make(map[string]struct{}, len(digests))
	for _, d := range digests {
		if _, ok := seen[d]; ok {
			continue
		}
		seen[d] = struct{}{}
		var ref domain.ProjectObjectRef
		if err := tx.First(&ref, "project_id = ? AND digest = ?", projectID, d).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				continue
			}
			return err
		}
		if ref.RefCount <= 1 {
			if err := tx.Delete(&domain.ProjectObjectRef{}, "project_id = ? AND digest = ?", projectID, d).Error; err != nil {
				return err
			}
		} else {
			if err := tx.Model(&domain.ProjectObjectRef{}).
				Where("project_id = ? AND digest = ?", projectID, d).
				Update("ref_count", gorm.Expr("ref_count - 1")).Error; err != nil {
				return err
			}
		}
	}
	return nil
}

// MarkOperationUncertain marks a registry operation and its quota reservations uncertain so quota is
// conservatively retained until reconciliation confirms upstream state.
func MarkOperationUncertain(tx *gorm.DB, opID, errMsg string) error {
	var op domain.RegistryOperation
	if err := tx.First(&op, "id = ?", opID).Error; err != nil {
		return err
	}
	if _, err := lockRegistryNamespace(tx, op.ProjectID); err != nil {
		return err
	}
	now := time.Now().UTC()
	if err := tx.Model(&domain.RegistryOperation{}).Where("id = ?", op.ID).Updates(map[string]any{
		"status":     "uncertain",
		"error":      errMsg,
		"updated_at": now,
	}).Error; err != nil {
		return err
	}
	if err := tx.Model(&domain.QuotaReservation{}).
		Where("operation_id = ? AND status = ?", op.ID, "active").
		Updates(map[string]any{"status": "uncertain", "updated_at": now}).Error; err != nil {
		return err
	}
	if op.Kind == "blob_commit" && op.TargetRef != "" {
		var upload domain.OCIUpload
		if tx.First(&upload, "id = ?", op.TargetRef).Error == nil {
			_ = tx.Model(&domain.OCIUpload{}).Where("id = ?", upload.ID).Updates(map[string]any{
				"status":     "uncertain",
				"updated_at": now,
			}).Error
			_ = tx.Model(&domain.QuotaReservation{}).
				Where("upload_id = ? AND status = ?", upload.ID, "active").
				Updates(map[string]any{"status": "uncertain", "operation_id": op.ID, "updated_at": now}).Error
		}
	}
	_, err := recomputeNamespaceUsage(tx, op.ProjectID, now)
	return err
}

// MarkUploadUncertain creates or marks an uncertain blob_commit operation for an upload that timed out upstream.
func MarkUploadUncertain(tx *gorm.DB, uploadID, candidateDigest, errMsg string) (domain.RegistryOperation, error) {
	var upload domain.OCIUpload
	if err := tx.First(&upload, "id = ?", uploadID).Error; err != nil {
		return domain.RegistryOperation{}, err
	}
	now := time.Now().UTC()
	op := domain.RegistryOperation{
		ID:            uuid.NewString(),
		ProjectID:     upload.ProjectID,
		RepositoryID:  upload.RepositoryID,
		Kind:          "blob_commit",
		TargetRef:     upload.ID,
		Digest:        candidateDigest,
		ReservedBytes: upload.ReservedBytes,
		Status:        "uncertain",
		Error:         errMsg,
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	if err := tx.Create(&op).Error; err != nil {
		return domain.RegistryOperation{}, err
	}
	if err := tx.Model(&domain.QuotaReservation{}).
		Where("upload_id = ? AND status IN ?", upload.ID, []string{"active", "uncertain"}).
		Updates(map[string]any{"operation_id": op.ID, "status": "uncertain", "updated_at": now}).Error; err != nil {
		return domain.RegistryOperation{}, err
	}
	if err := tx.Model(&domain.OCIUpload{}).Where("id = ?", upload.ID).Updates(map[string]any{
		"status":           "uncertain",
		"candidate_digest": candidateDigest,
		"updated_at":       now,
	}).Error; err != nil {
		return domain.RegistryOperation{}, err
	}
	if _, err := recomputeNamespaceUsage(tx, upload.ProjectID, now); err != nil {
		return domain.RegistryOperation{}, err
	}
	return op, nil
}

// UpstreamStatus reports what the backing OCI registry actually stored for an uncertain operation.
type UpstreamStatus struct {
	Exists    bool
	Digest    string
	SizeBytes int64
	MediaType string
	Children  []string
}

// UpstreamQueryFunc queries the backing registry to reconcile an uncertain operation.
type UpstreamQueryFunc func(ctx context.Context, op domain.RegistryOperation) (UpstreamStatus, error)

// ReconcileReport summarizes actions taken by ReconcileRegistryLedger.
type ReconcileReport struct {
	Committed      int `json:"committed"`
	Released       int `json:"released"`
	StillUncertain int `json:"still_uncertain"`
	ExpiredUploads int `json:"expired_uploads"`
}

// ReconcileRegistryLedger reconciles uncertain operations against upstream and expires stale uploads.
func ReconcileRegistryLedger(ctx context.Context, db *gorm.DB, upstreamQueryFunc UpstreamQueryFunc) (ReconcileReport, error) {
	var report ReconcileReport
	var uncertainOps []domain.RegistryOperation
	if err := db.Where("status = ?", "uncertain").Order("created_at ASC, id ASC").Find(&uncertainOps).Error; err != nil {
		return report, err
	}

	for _, op := range uncertainOps {
		if upstreamQueryFunc == nil {
			report.StillUncertain++
			continue
		}
		status, qErr := upstreamQueryFunc(ctx, op)
		if qErr != nil {
			report.StillUncertain++
			continue
		}

		err := db.Transaction(func(tx *gorm.DB) error {
			if _, err := lockRegistryNamespace(tx, op.ProjectID); err != nil {
				return err
			}
			now := time.Now().UTC()
			if !status.Exists {
				if err := tx.Model(&domain.RegistryOperation{}).Where("id = ?", op.ID).Updates(map[string]any{
					"status":         "failed",
					"error":          "confirmed absent upstream during reconciliation",
					"reserved_bytes": 0,
					"updated_at":     now,
				}).Error; err != nil {
					return err
				}
				if err := tx.Model(&domain.QuotaReservation{}).
					Where("operation_id = ? AND status IN ?", op.ID, []string{"active", "uncertain"}).
					Updates(map[string]any{"status": "released", "updated_at": now}).Error; err != nil {
					return err
				}
				if op.Kind == "blob_commit" && op.TargetRef != "" {
					_ = tx.Model(&domain.OCIUpload{}).Where("id = ?", op.TargetRef).Updates(map[string]any{
						"status":         "expired",
						"reserved_bytes": 0,
						"updated_at":     now,
					}).Error
				}
				if _, err := recomputeNamespaceUsage(tx, op.ProjectID, now); err != nil {
					return err
				}
				report.Released++
				return nil
			}

			switch op.Kind {
			case "blob_commit":
				digest := status.Digest
				if digest == "" {
					digest = op.Digest
				}
				if op.TargetRef != "" {
					if _, err := CommitUploadBlob(tx, op.TargetRef, digest, status.SizeBytes); err != nil {
						return err
					}
				}
				if err := tx.Model(&domain.RegistryOperation{}).Where("id = ?", op.ID).Updates(map[string]any{
					"status":         "succeeded",
					"error":          "",
					"reserved_bytes": 0,
					"updated_at":     now,
				}).Error; err != nil {
					return err
				}
			case "manifest_put":
				digest := status.Digest
				if digest == "" {
					digest = op.Digest
				}
				mediaType := status.MediaType
				if mediaType == "" {
					mediaType = "application/vnd.oci.image.manifest.v1+json"
				}
				if _, err := FinalizeManifestOperation(tx, op.ID, op.TargetRef, digest, mediaType, status.SizeBytes, status.Children, "system"); err != nil {
					return err
				}
			default:
				if err := tx.Model(&domain.RegistryOperation{}).Where("id = ?", op.ID).Updates(map[string]any{
					"status":     "succeeded",
					"error":      "",
					"updated_at": now,
				}).Error; err != nil {
					return err
				}
			}
			report.Committed++
			return nil
		})
		if err != nil {
			return report, err
		}
	}

	now := time.Now().UTC()
	idleCutoff := now.Add(-DefaultUploadIdleTTL)
	maxAgeCutoff := now.Add(-DefaultUploadMaxTTL)
	var staleUploads []domain.OCIUpload
	if err := db.Where("status IN ? AND (expires_at <= ? OR created_at <= ? OR updated_at <= ?)",
		[]string{"uploading", "uploaded"}, now, maxAgeCutoff, idleCutoff).
		Order("created_at ASC, id ASC").Find(&staleUploads).Error; err != nil {
		return report, err
	}

	for _, up := range staleUploads {
		err := db.Transaction(func(tx *gorm.DB) error {
			if _, err := lockRegistryNamespace(tx, up.ProjectID); err != nil {
				return err
			}
			tNow := time.Now().UTC()
			res := tx.Model(&domain.OCIUpload{}).
				Where("id = ? AND status IN ?", up.ID, []string{"uploading", "uploaded"}).
				Updates(map[string]any{
					"status":         "expired",
					"reserved_bytes": 0,
					"updated_at":     tNow,
				})
			if res.Error != nil {
				return res.Error
			}
			if res.RowsAffected == 0 {
				return nil
			}
			if err := tx.Model(&domain.QuotaReservation{}).
				Where("upload_id = ? AND status IN ?", up.ID, []string{"active", "uncertain"}).
				Updates(map[string]any{"status": "released", "updated_at": tNow}).Error; err != nil {
				return err
			}
			if _, err := recomputeNamespaceUsage(tx, up.ProjectID, tNow); err != nil {
				return err
			}
			report.ExpiredUploads++
			return nil
		})
		if err != nil {
			return report, err
		}
	}

	return report, nil
}
