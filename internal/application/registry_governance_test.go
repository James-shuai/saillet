package application

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
	"saillet/internal/domain"
)

func seedGovernanceArtifact(t *testing.T, db *gorm.DB, projID, repoID, tag, actorID string, layerSize int64, layerSeed string) (manifestDigest, layerDigest string) {
	t.Helper()
	now := time.Now().UTC()
	cfgDigest := makeDigest("cfg-" + layerSeed)
	layerDigest = makeDigest("layer-" + layerSeed)
	manifestDigest = makeDigest("man-" + tag + "-" + layerSeed)

	if err := db.Transaction(func(tx *gorm.DB) error {
		for _, obj := range []domain.OCIObject{
			{Digest: cfgDigest, MediaType: "application/vnd.oci.image.config.v1+json", SizeBytes: 100, Kind: "blob", CreatedAt: now},
			{Digest: layerDigest, MediaType: "application/vnd.oci.image.layer.v1.tar+gzip", SizeBytes: layerSize, Kind: "blob", CreatedAt: now},
		} {
			if err := tx.FirstOrCreate(&obj, "digest = ?", obj.Digest).Error; err != nil {
				return err
			}
		}
		_, err := CommitManifest(tx, projID, repoID, tag, manifestDigest, "application/vnd.oci.image.manifest.v1+json", 200, []string{cfgDigest, layerDigest}, actorID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return manifestDigest, layerDigest
}

func TestPinReservedPrefixAndIndexChildProtection(t *testing.T) {
	db, _ := openRegistryTestDB(t)
	proj, repo, u := seedRegistryProjectAndRepo(t, db, "gov-proj", "web", "private", 100000)

	manAmd, layerAmd := seedGovernanceArtifact(t, db, proj.ID, repo.ID, "v1-amd64", u.ID, 1000, "amd64")
	manArm, _ := seedGovernanceArtifact(t, db, proj.ID, repo.ID, "v1-arm64", u.ID, 1200, "arm64")

	// Create multi-arch index referencing both manifests.
	idxDigest := makeDigest("idx-v1")
	if err := db.Transaction(func(tx *gorm.DB) error {
		_, err := CommitManifest(tx, proj.ID, repo.ID, "v1", idxDigest, "application/vnd.oci.image.index.v1+json", 300, []string{manAmd, manArm}, u.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}

	// User CreatePin with _platform_release_ prefix must be rejected.
	if err := db.Transaction(func(tx *gorm.DB) error {
		_, err := CreatePin(tx, CreatePinInput{
			ProjectID:    proj.ID,
			RepositoryID: repo.ID,
			Digest:       idxDigest,
			PinTag:       "_platform_release_rel-1",
			Reason:       "spoof",
			SourceKind:   "manual",
			CreatedBy:    u.ID,
		})
		return err
	}); !errors.Is(err, ErrReservedPinPrefix) {
		t.Fatalf("expected ErrReservedPinPrefix, got %v", err)
	}

	// System release pin succeeds.
	var sysPin domain.ArtifactPin
	if err := db.Transaction(func(tx *gorm.DB) error {
		var e error
		sysPin, e = CreateSystemReleasePin(tx, proj.ID, repo.ID, idxDigest, "rel-1", "prod deploy", u.ID)
		return e
	}); err != nil {
		t.Fatalf("CreateSystemReleasePin failed: %v", err)
	}

	// Deleting child manifest tag v1-amd64 must be blocked because parent index idxDigest is pinned!
	if err := db.Transaction(func(tx *gorm.DB) error {
		_, err := DeleteTag(tx, proj.ID, repo.ID, "v1-amd64", u.ID)
		return err
	}); !errors.Is(err, ErrPinProtected) {
		t.Fatalf("expected ErrPinProtected deleting child of pinned index, got %v", err)
	}

	// User ReleasePin cannot release system release pin.
	if err := db.Transaction(func(tx *gorm.DB) error {
		_, err := ReleasePin(tx, proj.ID, sysPin.ID)
		return err
	}); !errors.Is(err, ErrReservedPinPrefix) {
		t.Fatalf("expected ErrReservedPinPrefix releasing system pin, got %v", err)
	}

	// System releases the pin -> now child tag v1-amd64 can be deleted, while idxDigest still references layerAmd via v1!
	if err := db.Transaction(func(tx *gorm.DB) error {
		_, err := ReleaseSystemReleasePin(tx, proj.ID, sysPin.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.Transaction(func(tx *gorm.DB) error {
		_, err := DeleteTag(tx, proj.ID, repo.ID, "v1-amd64", u.ID)
		return err
	}); err != nil {
		t.Fatalf("expected DeleteTag to succeed after pin release, got %v", err)
	}

	// layerAmd is still referenced by v1 index -> ref_count should still be >= 1.
	var ref domain.ProjectObjectRef
	if err := db.First(&ref, "project_id = ? AND digest = ?", proj.ID, layerAmd).Error; err != nil {
		t.Fatalf("expected layerAmd still referenced by v1 index: %v", err)
	}
}

func TestRetentionPreviewAndExecute(t *testing.T) {
	db, _ := openRegistryTestDB(t)
	proj, repo, u := seedRegistryProjectAndRepo(t, db, "ret-proj", "svc", "private", 1000000)

	// Create 4 old tags + 1 newest tag, with a shared layer between old-1 and pinned old-2.
	now := time.Now().UTC()
	manOld1, _ := seedGovernanceArtifact(t, db, proj.ID, repo.ID, "old-1", u.ID, 5000, "old1")
	manOld2, _ := seedGovernanceArtifact(t, db, proj.ID, repo.ID, "old-2-pinned", u.ID, 4000, "old2")
	_, _ = seedGovernanceArtifact(t, db, proj.ID, repo.ID, "old-3", u.ID, 3000, "old3")
	_, _ = seedGovernanceArtifact(t, db, proj.ID, repo.ID, "keep-newest", u.ID, 2000, "newest")

	// Backdate the old tags to 40 days ago so max_age_days=30 doesn't protect them.
	oldTime := now.Add(-40 * 24 * time.Hour)
	for i, tag := range []string{"old-1", "old-2-pinned", "old-3"} {
		_ = db.Model(&domain.OCITag{}).Where("repository_id = ? AND tag = ?", repo.ID, tag).
			Update("updated_at", oldTime.Add(time.Duration(i)*time.Minute)).Error
	}

	// Pin old-2-pinned manually.
	if err := db.Transaction(func(tx *gorm.DB) error {
		_, err := CreatePin(tx, CreatePinInput{
			ProjectID:    proj.ID,
			RepositoryID: repo.ID,
			Digest:       manOld2,
			PinTag:       "manual-keep",
			Reason:       "compliance hold",
			SourceKind:   "manual",
			CreatedBy:    u.ID,
		})
		return err
	}); err != nil {
		t.Fatal(err)
	}

	// KeepLastN = 1, MaxAgeDays = 30.
	var pol domain.RetentionPolicy
	if err := db.Transaction(func(tx *gorm.DB) error {
		var e error
		pol, e = UpsertRetentionPolicy(tx, UpsertRetentionPolicyInput{
			ProjectID:    proj.ID,
			RepositoryID: repo.ID,
			KeepLastN:    1,
			MaxAgeDays:   30,
			CreatedBy:    u.ID,
		})
		return e
	}); err != nil {
		t.Fatal(err)
	}

	preview, err := PreviewRetentionPolicy(db, pol.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(preview.DeletableTags) != 2 {
		t.Fatalf("expected 2 deletable tags (old-1, old-3), got %+v", preview.DeletableTags)
	}
	if len(preview.ProtectedItems) != 2 {
		t.Fatalf("expected 2 protected tags (old-2-pinned, keep-newest), got %+v", preview.ProtectedItems)
	}
	// old-1: 100+5000+200 = 5300; old-3: 100+3000+200 = 3300 => total 8600.
	if preview.EstimatedLogicalReclaimBytes != 8600 {
		t.Fatalf("expected 8600 estimated logical reclaim bytes, got %d", preview.EstimatedLogicalReclaimBytes)
	}
	if !strings.Contains(strings.ToLower(preview.LogicalReclaimNote), "logical") || !strings.Contains(strings.ToLower(preview.LogicalReclaimNote), "physical") {
		t.Fatalf("expected note distinguishing logical vs physical reclaim, got %q", preview.LogicalReclaimNote)
	}
	_ = manOld1

	// Execute retention policy and confirm actual reclaim matches preview.
	var execRes RetentionExecuteResult
	if err := db.Transaction(func(tx *gorm.DB) error {
		var e error
		execRes, e = ExecuteRetentionPolicy(tx, pol.ID, u.ID)
		return e
	}); err != nil {
		t.Fatal(err)
	}
	if len(execRes.DeletedTags) != 2 || execRes.ReclaimedLogicalBytes != 8600 {
		t.Fatalf("unexpected retention execute result: %+v", execRes)
	}
}

func TestScanGateAndExceptions(t *testing.T) {
	db, _ := openRegistryTestDB(t)
	proj, repo, _ := seedRegistryProjectAndRepo(t, db, "scan-proj", "api", "private", 100000)

	dev := domain.User{ID: uuid.NewString(), Username: "dev-scan", DisplayName: "Dev", PasswordHash: PasswordHash("Password_12345"), Role: "user", Status: "active", CreatedAt: time.Now().UTC()}
	_ = db.Create(&dev).Error
	_ = db.Create(&domain.ProjectMember{ProjectID: proj.ID, UserID: dev.ID, Role: "developer"}).Error

	digest := makeDigest("scan-art")
	now := time.Now().UTC()

	// 1. Missing report blocks prod.
	g, err := EvaluateProductionScanGate(db, proj.ID, digest, 24*time.Hour)
	if err != nil || g.Allowed || g.ScanStatus != "missing" {
		t.Fatalf("expected missing scan to block, got %+v err=%v", g, err)
	}

	// 2. Scan error status blocks prod and MUST NOT report 0 vulnerabilities (HasValidReport=false, CriticalCount=nil).
	if err := db.Transaction(func(tx *gorm.DB) error {
		_, e := RecordScanReport(tx, RecordScanReportInput{
			ProjectID:       proj.ID,
			RepositoryID:    repo.ID,
			Digest:          digest,
			ScannerVersion:  "trivy-0.55.0",
			VulnDBUpdatedAt: now,
			Status:          "error",
			CriticalCount:   0,
			ScannedAt:       now,
		})
		return e
	}); err != nil {
		t.Fatal(err)
	}
	g, err = EvaluateProductionScanGate(db, proj.ID, digest, 24*time.Hour)
	if err != nil || g.Allowed || g.HasValidReport || g.CriticalCount != nil {
		t.Fatalf("expected error scan to block without reporting 0 vulns, got %+v err=%v", g, err)
	}

	// 3. Passed report with stale DB blocks prod.
	if err := db.Transaction(func(tx *gorm.DB) error {
		_, e := RecordScanReport(tx, RecordScanReportInput{
			ProjectID:       proj.ID,
			RepositoryID:    repo.ID,
			Digest:          digest,
			ScannerVersion:  "trivy-0.55.0",
			VulnDBUpdatedAt: now.Add(-48 * time.Hour),
			Status:          "passed",
			CriticalCount:   0,
			ScannedAt:       now.Add(time.Second),
		})
		return e
	}); err != nil {
		t.Fatal(err)
	}
	g, err = EvaluateProductionScanGate(db, proj.ID, digest, 24*time.Hour)
	if err != nil || g.Allowed || !g.VulnDBStale {
		t.Fatalf("expected stale vuln DB to block, got %+v err=%v", g, err)
	}

	// 4. Passed report with critical_count > 0 blocks prod.
	if err := db.Transaction(func(tx *gorm.DB) error {
		_, e := RecordScanReport(tx, RecordScanReportInput{
			ProjectID:       proj.ID,
			RepositoryID:    repo.ID,
			Digest:          digest,
			ScannerVersion:  "trivy-0.55.0",
			VulnDBUpdatedAt: now,
			Status:          "passed",
			CriticalCount:   2,
			ScannedAt:       now.Add(2 * time.Second),
		})
		return e
	}); err != nil {
		t.Fatal(err)
	}
	g, err = EvaluateProductionScanGate(db, proj.ID, digest, 24*time.Hour)
	if err != nil || g.Allowed || g.CriticalCount == nil || *g.CriticalCount != 2 {
		t.Fatalf("expected critical vulns to block, got %+v err=%v", g, err)
	}

	// 5. Non-member cannot approve scan exception; project member can.
	outsider := domain.User{ID: uuid.NewString(), Username: "outsider-scan", DisplayName: "Outsider", PasswordHash: PasswordHash("Password_12345"), Role: "user", Status: "active", CreatedAt: now}
	_ = db.Create(&outsider).Error
	if err := db.Transaction(func(tx *gorm.DB) error {
		_, e := CreateScanException(tx, CreateScanExceptionInput{
			ProjectID:  proj.ID,
			Digest:     digest,
			Reason:     "hotfix",
			ApprovedBy: outsider.ID,
			ExpiresAt:  now.Add(time.Hour),
		})
		return e
	}); !errors.Is(err, ErrRegistryForbidden) {
		t.Fatalf("expected non-member exception approval to fail with ErrRegistryForbidden, got %v", err)
	}

	var exc domain.ScanException
	if err := db.Transaction(func(tx *gorm.DB) error {
		var e error
		exc, e = CreateScanException(tx, CreateScanExceptionInput{
			ProjectID:  proj.ID,
			Digest:     digest,
			Reason:     "emergency hotfix accepted",
			ApprovedBy: dev.ID,
			ExpiresAt:  now.Add(time.Hour),
		})
		return e
	}); err != nil {
		t.Fatal(err)
	}
	g, err = EvaluateProductionScanGate(db, proj.ID, digest, 24*time.Hour)
	if err != nil || !g.Allowed || !g.ExceptionApplied || g.ExceptionID != exc.ID {
		t.Fatalf("expected active exception to allow, got %+v err=%v", g, err)
	}

	// Revoking exception blocks prod again.
	_ = db.Model(&domain.ScanException{}).Where("id = ?", exc.ID).Update("revoked_at", now).Error
	g, err = EvaluateProductionScanGate(db, proj.ID, digest, 24*time.Hour)
	if err != nil || g.Allowed {
		t.Fatalf("expected revoked exception to block again, got %+v err=%v", g, err)
	}
}
