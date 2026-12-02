package application

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
	"saillet/internal/domain"
)

const (
	SystemReleasePinPrefix = "_platform_release_"
	DefaultRollbackKeepN   = 15
	LogicalReclaimNotice   = "Estimated logical quota reclaim only; physical storage is reclaimed asynchronously after registry garbage collection."
)

// CreatePinInput holds parameters for creating a manual, external, rollback, or operation pin.
type CreatePinInput struct {
	ProjectID    string `json:"project_id"`
	RepositoryID string `json:"repository_id"`
	Digest       string `json:"digest"`
	PinTag       string `json:"pin_tag"`
	Reason       string `json:"reason"`
	SourceKind   string `json:"source_kind"`
	SourceID     string `json:"source_id"`
	CreatedBy    string `json:"created_by"`
}

// CreatePin creates an artifact pin, rejecting user attempts to use the reserved _platform_release_ prefix or release source_kind.
func CreatePin(tx *gorm.DB, in CreatePinInput) (domain.ArtifactPin, error) {
	pinTag := strings.TrimSpace(in.PinTag)
	reason := strings.TrimSpace(in.Reason)
	sourceKind := strings.TrimSpace(in.SourceKind)
	if sourceKind == "" {
		sourceKind = "manual"
	}
	if strings.HasPrefix(pinTag, SystemReleasePinPrefix) || sourceKind == "release" {
		return domain.ArtifactPin{}, regErr(ErrReservedPinPrefix, "RESERVED_PIN_PREFIX", "pin tag prefix _platform_release_ and release source_kind are reserved for platform deployments")
	}
	switch sourceKind {
	case "rollback", "operation", "manual", "external":
	default:
		return domain.ArtifactPin{}, regErr(ErrInvalidManifest, "VALIDATION_FAILED", "invalid pin source_kind")
	}
	return createPinInternal(tx, CreatePinInput{
		ProjectID:    in.ProjectID,
		RepositoryID: in.RepositoryID,
		Digest:       in.Digest,
		PinTag:       pinTag,
		Reason:       reason,
		SourceKind:   sourceKind,
		SourceID:     strings.TrimSpace(in.SourceID),
		CreatedBy:    in.CreatedBy,
	})
}

// CreateSystemReleasePin creates an exclusive platform release pin using _platform_release_<releaseID>.
func CreateSystemReleasePin(tx *gorm.DB, projectID, repoID, digest, releaseID, reason, actorID string) (domain.ArtifactPin, error) {
	releaseID = strings.TrimSpace(releaseID)
	if releaseID == "" {
		return domain.ArtifactPin{}, regErr(ErrInvalidManifest, "VALIDATION_FAILED", "release_id is required")
	}
	if strings.TrimSpace(reason) == "" {
		reason = "platform release " + releaseID
	}
	return createPinInternal(tx, CreatePinInput{
		ProjectID:    projectID,
		RepositoryID: repoID,
		Digest:       digest,
		PinTag:       SystemReleasePinPrefix + releaseID,
		Reason:       reason,
		SourceKind:   "release",
		SourceID:     releaseID,
		CreatedBy:    actorID,
	})
}

func createPinInternal(tx *gorm.DB, in CreatePinInput) (domain.ArtifactPin, error) {
	if in.ProjectID == "" || in.RepositoryID == "" || !IsValidOCIDigest(in.Digest) || !IsValidOCITag(in.PinTag) || in.Reason == "" || len(in.Reason) > 500 || in.CreatedBy == "" {
		return domain.ArtifactPin{}, regErr(ErrInvalidManifest, "VALIDATION_FAILED", "invalid pin parameters")
	}
	var repo domain.RegistryRepository
	if err := tx.First(&repo, "id = ? AND project_id = ?", in.RepositoryID, in.ProjectID).Error; err != nil {
		return domain.ArtifactPin{}, regErr(ErrRegistryNotFound, "NOT_FOUND", "repository not found")
	}
	var obj domain.OCIObject
	if err := tx.First(&obj, "digest = ?", in.Digest).Error; err != nil {
		return domain.ArtifactPin{}, regErr(ErrMissingReferencedObject, "NOT_FOUND", "artifact digest not found")
	}
	now := time.Now().UTC()
	pin := domain.ArtifactPin{
		ID:           uuid.NewString(),
		ProjectID:    in.ProjectID,
		RepositoryID: in.RepositoryID,
		Digest:       in.Digest,
		PinTag:       in.PinTag,
		Reason:       in.Reason,
		SourceKind:   in.SourceKind,
		SourceID:     in.SourceID,
		Active:       true,
		CreatedBy:    in.CreatedBy,
		CreatedAt:    now,
	}
	if err := tx.Create(&pin).Error; err != nil {
		return domain.ArtifactPin{}, err
	}
	return pin, nil
}

// ReleasePin deactivates a user-managed pin; system release pins cannot be released through this path.
func ReleasePin(tx *gorm.DB, projectID, pinID string) (domain.ArtifactPin, error) {
	var pin domain.ArtifactPin
	if err := tx.First(&pin, "id = ? AND project_id = ?", pinID, projectID).Error; err != nil {
		return domain.ArtifactPin{}, regErr(ErrRegistryNotFound, "NOT_FOUND", "pin not found")
	}
	if strings.HasPrefix(pin.PinTag, SystemReleasePinPrefix) || pin.SourceKind == "release" {
		return domain.ArtifactPin{}, regErr(ErrReservedPinPrefix, "RESERVED_PIN_PREFIX", "system release pins cannot be released manually")
	}
	return deactivatePin(tx, pin)
}

// ReleaseSystemReleasePin deactivates a platform release pin after deployment cleanup/supersedence.
func ReleaseSystemReleasePin(tx *gorm.DB, projectID, pinID string) (domain.ArtifactPin, error) {
	var pin domain.ArtifactPin
	if err := tx.First(&pin, "id = ? AND project_id = ?", pinID, projectID).Error; err != nil {
		return domain.ArtifactPin{}, regErr(ErrRegistryNotFound, "NOT_FOUND", "pin not found")
	}
	return deactivatePin(tx, pin)
}

func deactivatePin(tx *gorm.DB, pin domain.ArtifactPin) (domain.ArtifactPin, error) {
	if !pin.Active {
		return pin, nil
	}
	now := time.Now().UTC()
	if err := tx.Model(&domain.ArtifactPin{}).Where("id = ?", pin.ID).Updates(map[string]any{
		"active":      false,
		"released_at": now,
	}).Error; err != nil {
		return domain.ArtifactPin{}, err
	}
	pin.Active = false
	pin.ReleasedAt = &now
	return pin, nil
}

// IsDigestProtectedByPin checks whether targetDigest is directly pinned or a transitive descendant
// (via oci_edges) of any active pin in repoID.
func IsDigestProtectedByPin(db *gorm.DB, repoID, targetDigest string) (bool, []domain.ArtifactPin, error) {
	var pins []domain.ArtifactPin
	if err := db.Where("repository_id = ? AND active = ?", repoID, true).Find(&pins).Error; err != nil {
		return false, nil, err
	}
	var matching []domain.ArtifactPin
	for _, pin := range pins {
		if pin.Digest == targetDigest {
			matching = append(matching, pin)
			continue
		}
		closure, err := collectTransitiveClosure(db, []string{pin.Digest})
		if err != nil {
			return false, nil, err
		}
		for _, d := range closure {
			if d == targetDigest {
				matching = append(matching, pin)
				break
			}
		}
	}
	return len(matching) > 0, matching, nil
}

// DeleteTagResult summarizes a tag deletion and logical byte reclamation.
type DeleteTagResult struct {
	DeletedTag            string `json:"deleted_tag"`
	Digest                string `json:"digest"`
	ReclaimedLogicalBytes int64  `json:"reclaimed_logical_bytes"`
	UsedBytes             int64  `json:"used_bytes"`
}

// DeleteTag deletes a tag if not reserved or pin-protected, decrements project_object_refs,
// and recalculates project logical used_bytes.
func DeleteTag(tx *gorm.DB, projectID, repoID, tag, actorID string) (DeleteTagResult, error) {
	if strings.HasPrefix(tag, SystemReleasePinPrefix) {
		return DeleteTagResult{}, regErr(ErrPinProtected, "PIN_PROTECTED", "system release tags cannot be deleted")
	}
	var repo domain.RegistryRepository
	if err := tx.First(&repo, "id = ? AND project_id = ?", repoID, projectID).Error; err != nil {
		return DeleteTagResult{}, regErr(ErrRegistryNotFound, "NOT_FOUND", "repository not found")
	}
	var tagRow domain.OCITag
	if err := tx.First(&tagRow, "repository_id = ? AND tag = ?", repoID, tag).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return DeleteTagResult{}, regErr(ErrTagNotFound, "MANIFEST_UNKNOWN", "tag not found")
		}
		return DeleteTagResult{}, err
	}
	protected, pins, err := IsDigestProtectedByPin(tx, repoID, tagRow.Digest)
	if err != nil {
		return DeleteTagResult{}, err
	}
	if protected {
		return DeleteTagResult{}, regErr(ErrPinProtected, "PIN_PROTECTED", fmt.Sprintf("artifact protected by active pin %s", pins[0].PinTag))
	}

	nsBefore, err := lockRegistryNamespace(tx, projectID)
	if err != nil {
		return DeleteTagResult{}, err
	}
	if err := tx.Delete(&domain.OCITag{}, "id = ?", tagRow.ID).Error; err != nil {
		return DeleteTagResult{}, err
	}
	closure, err := collectTransitiveClosure(tx, []string{tagRow.Digest})
	if err != nil {
		return DeleteTagResult{}, err
	}
	if err := decrementProjectObjectRefs(tx, projectID, closure); err != nil {
		return DeleteTagResult{}, err
	}
	now := time.Now().UTC()
	nsAfter, err := recomputeNamespaceUsage(tx, projectID, now)
	if err != nil {
		return DeleteTagResult{}, err
	}
	op := domain.RegistryOperation{
		ID:           uuid.NewString(),
		ProjectID:    projectID,
		RepositoryID: repoID,
		Kind:         "tag_delete",
		TargetRef:    tag,
		Digest:       tagRow.Digest,
		Status:       "succeeded",
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	if err := tx.Create(&op).Error; err != nil {
		return DeleteTagResult{}, err
	}
	reclaimed := nsBefore.UsedBytes - nsAfter.UsedBytes
	if reclaimed < 0 {
		reclaimed = 0
	}
	return DeleteTagResult{
		DeletedTag:            tag,
		Digest:                tagRow.Digest,
		ReclaimedLogicalBytes: reclaimed,
		UsedBytes:             nsAfter.UsedBytes,
	}, nil
}

// UpsertRetentionPolicyInput configures a project or repository retention policy.
type UpsertRetentionPolicyInput struct {
	ProjectID    string `json:"project_id"`
	RepositoryID string `json:"repository_id"`
	KeepLastN    int    `json:"keep_last_n"`
	MaxAgeDays   int    `json:"max_age_days"`
	CreatedBy    string `json:"created_by"`
}

// UpsertRetentionPolicy creates or updates a retention policy for a project or repository.
func UpsertRetentionPolicy(tx *gorm.DB, in UpsertRetentionPolicyInput) (domain.RetentionPolicy, error) {
	if in.ProjectID == "" || in.KeepLastN < 0 || in.MaxAgeDays < 0 || in.CreatedBy == "" {
		return domain.RetentionPolicy{}, regErr(ErrInvalidManifest, "VALIDATION_FAILED", "invalid retention policy parameters")
	}
	var pCount int64
	if err := tx.Model(&domain.Project{}).Where("id = ?", in.ProjectID).Count(&pCount).Error; err != nil {
		return domain.RetentionPolicy{}, err
	}
	if pCount != 1 {
		return domain.RetentionPolicy{}, regErr(ErrRegistryNotFound, "NOT_FOUND", "project not found")
	}
	if in.RepositoryID != "" {
		var rCount int64
		if err := tx.Model(&domain.RegistryRepository{}).Where("id = ? AND project_id = ?", in.RepositoryID, in.ProjectID).Count(&rCount).Error; err != nil {
			return domain.RetentionPolicy{}, err
		}
		if rCount != 1 {
			return domain.RetentionPolicy{}, regErr(ErrRegistryNotFound, "NOT_FOUND", "repository not found in project")
		}
	}
	now := time.Now().UTC()
	var existing domain.RetentionPolicy
	if err := tx.Where("project_id = ? AND repository_id = ?", in.ProjectID, in.RepositoryID).First(&existing).Error; err == nil {
		if err := tx.Model(&domain.RetentionPolicy{}).Where("id = ?", existing.ID).Updates(map[string]any{
			"keep_last_n":  in.KeepLastN,
			"max_age_days": in.MaxAgeDays,
			"revision":     existing.Revision + 1,
			"updated_at":   now,
		}).Error; err != nil {
			return domain.RetentionPolicy{}, err
		}
		if err := tx.First(&existing, "id = ?", existing.ID).Error; err != nil {
			return domain.RetentionPolicy{}, err
		}
		return existing, nil
	} else if !errors.Is(err, gorm.ErrRecordNotFound) {
		return domain.RetentionPolicy{}, err
	}

	pol := domain.RetentionPolicy{
		ID:           uuid.NewString(),
		ProjectID:    in.ProjectID,
		RepositoryID: in.RepositoryID,
		KeepLastN:    in.KeepLastN,
		MaxAgeDays:   in.MaxAgeDays,
		Revision:     1,
		CreatedBy:    in.CreatedBy,
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	if err := tx.Create(&pol).Error; err != nil {
		return domain.RetentionPolicy{}, err
	}
	return pol, nil
}

// RetentionTagItem represents a tag candidate for retention deletion.
type RetentionTagItem struct {
	RepositoryID   string    `json:"repository_id"`
	RepositoryPath string    `json:"repository_path"`
	Tag            string    `json:"tag"`
	Digest         string    `json:"digest"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// RetentionProtectedItem represents a protected tag and why it cannot be purged.
type RetentionProtectedItem struct {
	RepositoryID   string   `json:"repository_id"`
	RepositoryPath string   `json:"repository_path"`
	Tag            string   `json:"tag"`
	Digest         string   `json:"digest"`
	Reasons        []string `json:"reasons"`
}

// RetentionPreview summarizes the dry-run result of evaluating a retention policy.
type RetentionPreview struct {
	PolicyID                    string                   `json:"policy_id"`
	ProjectID                   string                   `json:"project_id"`
	DeletableTags               []RetentionTagItem       `json:"deletable_tags"`
	ProtectedItems              []RetentionProtectedItem `json:"protected_items"`
	EstimatedLogicalReclaimBytes int64                    `json:"estimated_logical_reclaim_bytes"`
	LogicalReclaimNote          string                   `json:"logical_reclaim_note"`
}

// RetentionExecuteResult summarizes the applied deletion of unprotected tags.
type RetentionExecuteResult struct {
	PolicyID             string             `json:"policy_id"`
	DeletedTags          []RetentionTagItem `json:"deleted_tags"`
	ProtectedCount       int                `json:"protected_count"`
	ReclaimedLogicalBytes int64             `json:"reclaimed_logical_bytes"`
	LogicalReclaimNote   string             `json:"logical_reclaim_note"`
}

func computeRetentionPlan(db *gorm.DB, policy domain.RetentionPolicy, now time.Time) (RetentionPreview, error) {
	preview := RetentionPreview{
		PolicyID:           policy.ID,
		ProjectID:          policy.ProjectID,
		DeletableTags:      []RetentionTagItem{},
		ProtectedItems:     []RetentionProtectedItem{},
		LogicalReclaimNote: LogicalReclaimNotice,
	}

	var repos []domain.RegistryRepository
	q := db.Where("project_id = ?", policy.ProjectID).Order("id ASC")
	if policy.RepositoryID != "" {
		q = q.Where("id = ?", policy.RepositoryID)
	}
	if err := q.Find(&repos).Error; err != nil {
		return preview, err
	}

	protectedProjectDigests := make(map[string]struct{})
	deletableClosures := make([][]string, 0)

	for _, repo := range repos {
		tagReasons := make(map[string][]string)
		digestReasons := make(map[string][]string)
		addTagReason := func(tag, reason string) {
			for _, r := range tagReasons[tag] {
				if r == reason {
					return
				}
			}
			tagReasons[tag] = append(tagReasons[tag], reason)
		}
		addDigestReason := func(digest, reason string) {
			for _, r := range digestReasons[digest] {
				if r == reason {
					return
				}
			}
			digestReasons[digest] = append(digestReasons[digest], reason)
		}

		// 1. Active pins (release, rollback, operation, manual, external).
		var activePins []domain.ArtifactPin
		if err := db.Where("repository_id = ? AND active = ?", repo.ID, true).Find(&activePins).Error; err != nil {
			return preview, err
		}
		for _, pin := range activePins {
			reason := pin.SourceKind + "_pin"
			addDigestReason(pin.Digest, reason)
			addTagReason(pin.PinTag, reason)
		}

		// 2. Recent 15 rollback pins.
		var rollbackPins []domain.ArtifactPin
		if err := db.Where("repository_id = ? AND source_kind = ?", repo.ID, "rollback").
			Order("created_at DESC, id DESC").Limit(DefaultRollbackKeepN).Find(&rollbackPins).Error; err != nil {
			return preview, err
		}
		for _, pin := range rollbackPins {
			addDigestReason(pin.Digest, "rollback_history_15")
		}

		// 3. Pending or uncertain operations.
		var pendingOps []domain.RegistryOperation
		if err := db.Where("repository_id = ? AND status IN ?", repo.ID, []string{"pending", "uncertain"}).Find(&pendingOps).Error; err != nil {
			return preview, err
		}
		for _, op := range pendingOps {
			if op.Digest != "" {
				addDigestReason(op.Digest, "pending_operation")
			}
			if op.TargetRef != "" && !IsValidOCIDigest(op.TargetRef) {
				addTagReason(op.TargetRef, "pending_operation")
			}
		}

		// 4. Tags in repository ordered newest first.
		var tags []domain.OCITag
		if err := db.Where("repository_id = ?", repo.ID).Order("updated_at DESC, id DESC").Find(&tags).Error; err != nil {
			return preview, err
		}
		ageCutoff := now.Add(-time.Duration(policy.MaxAgeDays) * 24 * time.Hour)
		for idx, tag := range tags {
			if strings.HasPrefix(tag.Tag, SystemReleasePinPrefix) {
				addTagReason(tag.Tag, "system_release_tag")
				addDigestReason(tag.Digest, "system_release_tag")
			}
			if idx < policy.KeepLastN {
				addTagReason(tag.Tag, "keep_last_n")
				addDigestReason(tag.Digest, "keep_last_n")
			}
			if policy.MaxAgeDays > 0 && tag.UpdatedAt.After(ageCutoff) {
				addTagReason(tag.Tag, "within_max_age")
				addDigestReason(tag.Digest, "within_max_age")
			}
		}

		// 5. Expand transitive closure of all protected digests via oci_edges.
		seedDigests := make([]string, 0, len(digestReasons))
		for d := range digestReasons {
			seedDigests = append(seedDigests, d)
		}
		for _, rootDigest := range seedDigests {
			closure, err := collectTransitiveClosure(db, []string{rootDigest})
			if err != nil {
				return preview, err
			}
			for _, descDigest := range closure {
				protectedProjectDigests[descDigest] = struct{}{}
				for _, r := range digestReasons[rootDigest] {
					addDigestReason(descDigest, r)
				}
			}
		}

		// 6. Classify tags.
		for _, tag := range tags {
			reasons := append([]string{}, tagReasons[tag.Tag]...)
			for _, dr := range digestReasons[tag.Digest] {
				exists := false
				for _, cur := range reasons {
					if cur == dr {
						exists = true
						break
					}
				}
				if !exists {
					reasons = append(reasons, dr)
				}
			}
			if len(reasons) > 0 {
				preview.ProtectedItems = append(preview.ProtectedItems, RetentionProtectedItem{
					RepositoryID:   repo.ID,
					RepositoryPath: repo.FullPath,
					Tag:            tag.Tag,
					Digest:         tag.Digest,
					Reasons:        reasons,
				})
			} else {
				preview.DeletableTags = append(preview.DeletableTags, RetentionTagItem{
					RepositoryID:   repo.ID,
					RepositoryPath: repo.FullPath,
					Tag:            tag.Tag,
					Digest:         tag.Digest,
					UpdatedAt:      tag.UpdatedAt,
				})
				cl, err := collectTransitiveClosure(db, []string{tag.Digest})
				if err != nil {
					return preview, err
				}
				deletableClosures = append(deletableClosures, cl)
			}
		}
	}

	// Simulate logical byte reclaim across project_object_refs.
	var refs []domain.ProjectObjectRef
	if err := db.Where("project_id = ?", policy.ProjectID).Find(&refs).Error; err != nil {
		return preview, err
	}
	simCounts := make(map[string]int, len(refs))
	refSizes := make(map[string]int64, len(refs))
	for _, r := range refs {
		simCounts[r.Digest] = r.RefCount
		refSizes[r.Digest] = r.SizeBytes
	}
	for _, cl := range deletableClosures {
		seen := make(map[string]struct{}, len(cl))
		for _, d := range cl {
			if _, ok := seen[d]; ok {
				continue
			}
			seen[d] = struct{}{}
			if simCounts[d] > 0 {
				simCounts[d]--
			}
		}
	}
	for digest, remaining := range simCounts {
		if _, protected := protectedProjectDigests[digest]; protected {
			continue
		}
		if remaining <= 0 {
			preview.EstimatedLogicalReclaimBytes += refSizes[digest]
		}
	}

	return preview, nil
}

// PreviewRetentionPolicy evaluates a retention policy without deleting any tags or objects.
func PreviewRetentionPolicy(db *gorm.DB, policyID string) (RetentionPreview, error) {
	var policy domain.RetentionPolicy
	if err := db.First(&policy, "id = ?", policyID).Error; err != nil {
		return RetentionPreview{}, regErr(ErrRegistryNotFound, "NOT_FOUND", "retention policy not found")
	}
	return computeRetentionPlan(db, policy, time.Now().UTC())
}

// ExecuteRetentionPolicy re-evaluates protection closure under transaction and deletes eligible tags.
func ExecuteRetentionPolicy(tx *gorm.DB, policyID, actorID string) (RetentionExecuteResult, error) {
	var policy domain.RetentionPolicy
	if err := tx.First(&policy, "id = ?", policyID).Error; err != nil {
		return RetentionExecuteResult{}, regErr(ErrRegistryNotFound, "NOT_FOUND", "retention policy not found")
	}
	nsBefore, err := lockRegistryNamespace(tx, policy.ProjectID)
	if err != nil {
		return RetentionExecuteResult{}, err
	}
	plan, err := computeRetentionPlan(tx, policy, time.Now().UTC())
	if err != nil {
		return RetentionExecuteResult{}, err
	}
	deleted := make([]RetentionTagItem, 0, len(plan.DeletableTags))
	for _, item := range plan.DeletableTags {
		if _, err := DeleteTag(tx, policy.ProjectID, item.RepositoryID, item.Tag, actorID); err != nil {
			if errors.Is(err, ErrPinProtected) || errors.Is(err, ErrTagNotFound) {
				continue
			}
			return RetentionExecuteResult{}, err
		}
		deleted = append(deleted, item)
	}
	var nsAfter domain.RegistryNamespace
	if err := tx.First(&nsAfter, "project_id = ?", policy.ProjectID).Error; err != nil {
		return RetentionExecuteResult{}, err
	}
	reclaimed := nsBefore.UsedBytes - nsAfter.UsedBytes
	if reclaimed < 0 {
		reclaimed = 0
	}
	return RetentionExecuteResult{
		PolicyID:              policy.ID,
		DeletedTags:           deleted,
		ProtectedCount:        len(plan.ProtectedItems),
		ReclaimedLogicalBytes: reclaimed,
		LogicalReclaimNote:    LogicalReclaimNotice,
	}, nil
}

// RecordScanReportInput captures vulnerability scan metadata for a repository artifact digest.
type RecordScanReportInput struct {
	ProjectID       string    `json:"project_id"`
	RepositoryID    string    `json:"repository_id"`
	Digest          string    `json:"digest"`
	Architecture    string    `json:"architecture"`
	ScannerVersion  string    `json:"scanner_version"`
	VulnDBUpdatedAt time.Time `json:"vuln_db_updated_at"`
	Status          string    `json:"status"`
	CriticalCount   int       `json:"critical_count"`
	HighCount       int       `json:"high_count"`
	MediumCount     int       `json:"medium_count"`
	LowCount        int       `json:"low_count"`
	SummaryJSON     string    `json:"summary_json"`
	ScannedAt       time.Time `json:"scanned_at"`
}

// RecordScanReport validates and persists an artifact vulnerability scan report.
func RecordScanReport(tx *gorm.DB, in RecordScanReportInput) (domain.ScanReport, error) {
	if in.ProjectID == "" || in.RepositoryID == "" || !IsValidOCIDigest(in.Digest) || strings.TrimSpace(in.ScannerVersion) == "" || in.VulnDBUpdatedAt.IsZero() {
		return domain.ScanReport{}, regErr(ErrInvalidManifest, "VALIDATION_FAILED", "invalid scan report metadata")
	}
	switch in.Status {
	case "pending", "passed", "failed", "error":
	default:
		return domain.ScanReport{}, regErr(ErrInvalidManifest, "VALIDATION_FAILED", "invalid scan status")
	}
	if in.CriticalCount < 0 || in.HighCount < 0 || in.MediumCount < 0 || in.LowCount < 0 {
		return domain.ScanReport{}, regErr(ErrInvalidManifest, "VALIDATION_FAILED", "vulnerability counts must be non-negative")
	}
	var repo domain.RegistryRepository
	if err := tx.First(&repo, "id = ? AND project_id = ?", in.RepositoryID, in.ProjectID).Error; err != nil {
		return domain.ScanReport{}, regErr(ErrRegistryNotFound, "NOT_FOUND", "repository not found")
	}
	arch := strings.TrimSpace(in.Architecture)
	if arch == "" {
		arch = "amd64"
	}
	summary := strings.TrimSpace(in.SummaryJSON)
	if summary == "" {
		summary = "{}"
	}
	if !json.Valid([]byte(summary)) {
		return domain.ScanReport{}, regErr(ErrInvalidManifest, "VALIDATION_FAILED", "summary_json must be valid JSON")
	}
	scannedAt := in.ScannedAt.UTC()
	if scannedAt.IsZero() {
		scannedAt = time.Now().UTC()
	}

	report := domain.ScanReport{
		ID:              uuid.NewString(),
		ProjectID:       in.ProjectID,
		RepositoryID:    in.RepositoryID,
		Digest:          in.Digest,
		Architecture:    arch,
		ScannerVersion:  strings.TrimSpace(in.ScannerVersion),
		VulnDBUpdatedAt: in.VulnDBUpdatedAt.UTC(),
		Status:          in.Status,
		CriticalCount:   in.CriticalCount,
		HighCount:       in.HighCount,
		MediumCount:     in.MediumCount,
		LowCount:        in.LowCount,
		SummaryJSON:     summary,
		ScannedAt:       scannedAt,
	}
	if err := tx.Create(&report).Error; err != nil {
		return domain.ScanReport{}, err
	}
	return report, nil
}

// ScanGateResult describes whether a digest passes the production security scan gate.
type ScanGateResult struct {
	Allowed             bool   `json:"allowed"`
	ScanStatus          string `json:"scan_status"`
	HasValidReport      bool   `json:"has_valid_report"`
	CriticalCount       *int   `json:"critical_count,omitempty"`
	VulnDBStale         bool   `json:"vuln_db_stale"`
	ExceptionApplied    bool   `json:"exception_applied"`
	ExceptionID         string `json:"exception_id,omitempty"`
	Reason              string `json:"reason"`
	LatestReportID      string `json:"latest_report_id,omitempty"`
}

// EvaluateProductionScanGate enforces production deployment scan safety:
// blocks missing, non-passed, critical-containing, or stale-DB reports unless an active exception exists.
// Never reports "0 vulnerabilities" when scan status is failed/error/pending.
func EvaluateProductionScanGate(db *gorm.DB, projectID, digest string, maxDBAge time.Duration) (ScanGateResult, error) {
	if projectID == "" || !IsValidOCIDigest(digest) {
		return ScanGateResult{Allowed: false, ScanStatus: "invalid", Reason: "invalid project or digest"}, nil
	}
	now := time.Now().UTC()
	var exc domain.ScanException
	if err := db.Where("project_id = ? AND digest = ? AND revoked_at IS NULL AND expires_at > ?", projectID, digest, now).
		Order("expires_at DESC, id DESC").First(&exc).Error; err == nil {
		return ScanGateResult{
			Allowed:          true,
			ScanStatus:       "waived",
			ExceptionApplied: true,
			ExceptionID:      exc.ID,
			Reason:           "active approved scan exception",
		}, nil
	}

	var report domain.ScanReport
	if err := db.Where("project_id = ? AND digest = ?", projectID, digest).
		Order("scanned_at DESC, id DESC").First(&report).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ScanGateResult{
				Allowed:        false,
				ScanStatus:     "missing",
				HasValidReport: false,
				Reason:         "no vulnerability scan report found",
			}, nil
		}
		return ScanGateResult{}, err
	}

	if report.Status != "passed" {
		return ScanGateResult{
			Allowed:        false,
			ScanStatus:     report.Status,
			HasValidReport: false,
			Reason:         fmt.Sprintf("scan status is %s; vulnerability data unavailable or failed", report.Status),
			LatestReportID: report.ID,
		}, nil
	}

	crit := report.CriticalCount
	if crit > 0 {
		return ScanGateResult{
			Allowed:        false,
			ScanStatus:     report.Status,
			HasValidReport: true,
			CriticalCount:  &crit,
			Reason:         fmt.Sprintf("artifact has %d critical vulnerabilities", crit),
			LatestReportID: report.ID,
		}, nil
	}

	if maxDBAge > 0 && now.Sub(report.VulnDBUpdatedAt) > maxDBAge {
		return ScanGateResult{
			Allowed:        false,
			ScanStatus:     report.Status,
			HasValidReport: true,
			CriticalCount:  &crit,
			VulnDBStale:    true,
			Reason:         "vulnerability database snapshot is stale",
			LatestReportID: report.ID,
		}, nil
	}

	return ScanGateResult{
		Allowed:        true,
		ScanStatus:     report.Status,
		HasValidReport: true,
		CriticalCount:  &crit,
		Reason:         "scan passed",
		LatestReportID: report.ID,
	}, nil
}

// CreateScanExceptionInput configures a temporary, audited waiver for a digest.
type CreateScanExceptionInput struct {
	ProjectID  string    `json:"project_id"`
	Digest     string    `json:"digest"`
	Reason     string    `json:"reason"`
	ApprovedBy string    `json:"approved_by"`
	ExpiresAt  time.Time `json:"expires_at"`
}

// CreateScanException records a time-bounded scan exception approved by an authorized project maintainer/owner.
func CreateScanException(tx *gorm.DB, in CreateScanExceptionInput) (domain.ScanException, error) {
	reason := strings.TrimSpace(in.Reason)
	now := time.Now().UTC()
	if in.ProjectID == "" || !IsValidOCIDigest(in.Digest) || reason == "" || len(reason) > 500 || in.ApprovedBy == "" || !in.ExpiresAt.After(now) {
		return domain.ScanException{}, regErr(ErrInvalidManifest, "VALIDATION_FAILED", "invalid scan exception parameters")
	}
	var approver domain.User
	if err := tx.First(&approver, "id = ? AND status = ?", in.ApprovedBy, "active").Error; err != nil {
		return domain.ScanException{}, regErr(ErrRegistryForbidden, "FORBIDDEN", "approver user not active")
	}
	enforcer, err := NewEnforcer()
	if err != nil {
		return domain.ScanException{}, err
	}
	if !Allowed(tx, enforcer, approver, in.ProjectID, "repo:protect") {
		return domain.ScanException{}, regErr(ErrRegistryForbidden, "FORBIDDEN", "approver lacks repo:protect permission")
	}
	exc := domain.ScanException{
		ID:         uuid.NewString(),
		ProjectID:  in.ProjectID,
		Digest:     in.Digest,
		Reason:     reason,
		ApprovedBy: in.ApprovedBy,
		ExpiresAt:  in.ExpiresAt.UTC(),
		CreatedAt:  now,
	}
	if err := tx.Create(&exc).Error; err != nil {
		return domain.ScanException{}, err
	}
	return exc, nil
}
