package application

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
	"saillet/internal/domain"
)

func seedRegistryProjectAndRepo(t *testing.T, db *gorm.DB, slug, repoName, visibility string, quota int64) (domain.Project, domain.RegistryRepository, domain.User) {
	t.Helper()
	now := time.Now().UTC()
	u := domain.User{
		ID:           uuid.NewString(),
		Username:     "user-" + uuid.NewString()[:8],
		DisplayName:  "User",
		PasswordHash: PasswordHash("Password_12345"),
		Role:         "user",
		Status:       "active",
		CreatedAt:    now,
	}
	if err := db.Create(&u).Error; err != nil {
		t.Fatal(err)
	}
	p := domain.Project{
		ID:        uuid.NewString(),
		Name:      slug,
		Slug:      slug,
		Revision:  1,
		CreatedAt: now,
	}
	if err := db.Create(&p).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&domain.ProjectMember{ProjectID: p.ID, UserID: u.ID, Role: "maintainer"}).Error; err != nil {
		t.Fatal(err)
	}
	if _, err := EnsureRegistryNamespace(db, p.ID, quota); err != nil {
		t.Fatal(err)
	}
	repo := domain.RegistryRepository{
		ID:         uuid.NewString(),
		ProjectID:  p.ID,
		Name:       repoName,
		FullPath:   slug + "/" + repoName,
		Visibility: visibility,
		CreatedAt:  now,
	}
	if err := db.Create(&repo).Error; err != nil {
		t.Fatal(err)
	}
	return p, repo, u
}

func makeDigest(seed string) string {
	return fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(seed)))
}

func TestLedgerConcurrentQuotaContention(t *testing.T) {
	db, _ := openRegistryTestDB(t)
	proj, repo, u := seedRegistryProjectAndRepo(t, db, "proj-conc", "app", "private", 1000)

	const workers = 10
	const reqBytes = 300 // max 3 can succeed (900 <= 1000, 4th would be 1200)
	var succeeded atomic.Int32
	var quotaDenied atomic.Int32
	var wg sync.WaitGroup

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			err := db.Transaction(func(tx *gorm.DB) error {
				_, _, err := ReserveUploadQuota(tx, proj.ID, repo.ID, uuid.NewString(), uuid.NewString(), u.ID, reqBytes, time.Hour)
				return err
			})
			if err == nil {
				succeeded.Add(1)
			} else if errors.Is(err, ErrQuotaExceeded) {
				quotaDenied.Add(1)
			} else {
				t.Errorf("unexpected error: %v", err)
			}
		}(i)
	}
	wg.Wait()

	if succeeded.Load() != 3 || quotaDenied.Load() != 7 {
		t.Fatalf("expected 3 succeeded and 7 denied, got succeeded=%d denied=%d", succeeded.Load(), quotaDenied.Load())
	}

	var ns domain.RegistryNamespace
	if err := db.First(&ns, "project_id = ?", proj.ID).Error; err != nil {
		t.Fatal(err)
	}
	if ns.ReservedBytes != 900 || ns.UsedBytes != 0 {
		t.Fatalf("unexpected namespace usage: %+v", ns)
	}
}

func TestLedgerChunkReservationAndDedupRelease(t *testing.T) {
	db, _ := openRegistryTestDB(t)
	proj, repo, u := seedRegistryProjectAndRepo(t, db, "proj-chunk", "app", "private", 2500)

	// Start upload with 0 bytes reserved, then reserve chunks of 1000 + 1000 + 1000 (3rd exceeds 2500).
	up1 := uuid.NewString()
	err := db.Transaction(func(tx *gorm.DB) error {
		_, _, err := ReserveUploadQuota(tx, proj.ID, repo.ID, up1, "be-1", u.ID, 0, time.Hour)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := db.Transaction(func(tx *gorm.DB) error {
			_, _, err := AddChunkReservation(tx, up1, 1000)
			return err
		}); err != nil {
			t.Fatalf("chunk %d failed: %v", i, err)
		}
	}
	if err := db.Transaction(func(tx *gorm.DB) error {
		_, _, err := AddChunkReservation(tx, up1, 1000)
		return err
	}); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded on 3rd chunk, got %v", err)
	}

	// Commit blob1 (actual size 1800 <= 2000 reserved) -> adjusts reservation down to 1800.
	blob1 := makeDigest("blob-1")
	var blobRes CommitBlobResult
	if err := db.Transaction(func(tx *gorm.DB) error {
		var e error
		blobRes, e = CommitUploadBlob(tx, up1, blob1, 1800)
		return e
	}); err != nil {
		t.Fatal(err)
	}
	if blobRes.Deduplicated || blobRes.RetainedBytes != 1800 {
		t.Fatalf("unexpected commit blob result: %+v", blobRes)
	}

	// Commit a manifest referencing blob1 (config + layer) so blob1 enters project_object_refs.
	cfgDigest := makeDigest("cfg-1")
	if err := db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Create(&domain.OCIObject{Digest: cfgDigest, MediaType: "application/vnd.oci.image.config.v1+json", SizeBytes: 100, Kind: "blob", CreatedAt: time.Now().UTC()}).Error; err != nil {
			return err
		}
		_, err := CommitManifest(tx, proj.ID, repo.ID, "v1", makeDigest("man-1"), "application/vnd.oci.image.manifest.v1+json", 200, []string{cfgDigest, blob1}, u.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}

	var ns domain.RegistryNamespace
	if err := db.First(&ns, "project_id = ?", proj.ID).Error; err != nil {
		t.Fatal(err)
	}
	// Used: 1800 (blob1) + 100 (cfg) + 200 (man1) = 2100. Reserved: 0.
	if ns.UsedBytes != 2100 || ns.ReservedBytes != 0 {
		t.Fatalf("expected used=2100 reserved=0, got used=%d reserved=%d", ns.UsedBytes, ns.ReservedBytes)
	}

	// Now push a duplicate upload of blob1 with 400 reserved -> CommitUploadBlob must release duplicate reservation immediately.
	up2 := uuid.NewString()
	if err := db.Transaction(func(tx *gorm.DB) error {
		_, _, err := ReserveUploadQuota(tx, proj.ID, repo.ID, up2, "be-2", u.ID, 400, time.Hour)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var dupRes CommitBlobResult
	if err := db.Transaction(func(tx *gorm.DB) error {
		var e error
		dupRes, e = CommitUploadBlob(tx, up2, blob1, 1800)
		return e
	}); err != nil {
		t.Fatal(err)
	}
	if !dupRes.Deduplicated || dupRes.ReleasedBytes != 400 {
		t.Fatalf("expected deduplicated release of 400 bytes, got %+v", dupRes)
	}
	if err := db.First(&ns, "project_id = ?", proj.ID).Error; err != nil {
		t.Fatal(err)
	}
	if ns.ReservedBytes != 0 || ns.UsedBytes != 2100 {
		t.Fatalf("expected reserved=0 used=2100 after dedup, got %+v", ns)
	}
}

func TestLedgerMountBlobAndPermissions(t *testing.T) {
	db, _ := openRegistryTestDB(t)
	srcProj, srcRepo, srcUser := seedRegistryProjectAndRepo(t, db, "src-proj", "lib", "private", 5000)
	dstProj, dstRepo, _ := seedRegistryProjectAndRepo(t, db, "dst-proj", "app", "private", 500)
	// Grant srcUser push permission on dstProj as well.
	if err := db.Create(&domain.ProjectMember{ProjectID: dstProj.ID, UserID: srcUser.ID, Role: "developer"}).Error; err != nil {
		t.Fatal(err)
	}
	outsider := domain.User{ID: uuid.NewString(), Username: "outsider", DisplayName: "Out", PasswordHash: PasswordHash("Password_12345"), Role: "user", Status: "active", CreatedAt: time.Now().UTC()}
	if err := db.Create(&outsider).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&domain.ProjectMember{ProjectID: dstProj.ID, UserID: outsider.ID, Role: "developer"}).Error; err != nil {
		t.Fatal(err)
	}

	blob := makeDigest("mount-blob")
	if err := db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Create(&domain.OCIObject{Digest: blob, MediaType: "application/octet-stream", SizeBytes: 400, Kind: "blob", CreatedAt: time.Now().UTC()}).Error; err != nil {
			return err
		}
		return tx.Create(&domain.ProjectObjectRef{ProjectID: srcProj.ID, Digest: blob, SizeBytes: 400, RefCount: 1}).Error
	}); err != nil {
		t.Fatal(err)
	}

	// Outsider lacks read on private srcRepo -> forbidden.
	if err := db.Transaction(func(tx *gorm.DB) error {
		_, err := MountBlob(tx, srcRepo.ID, dstProj.ID, dstRepo.ID, blob, &outsider)
		return err
	}); !errors.Is(err, ErrRegistryForbidden) {
		t.Fatalf("expected ErrRegistryForbidden for unauthorized source read, got %v", err)
	}

	// Authorized user mounts 400-byte blob into 500-byte dstProj -> succeeds.
	var res MountBlobResult
	if err := db.Transaction(func(tx *gorm.DB) error {
		var e error
		res, e = MountBlob(tx, srcRepo.ID, dstProj.ID, dstRepo.ID, blob, &srcUser)
		return e
	}); err != nil {
		t.Fatal(err)
	}
	if !res.Mounted || res.AlreadyPresent || res.SizeBytes != 400 {
		t.Fatalf("unexpected mount result: %+v", res)
	}

	// Mounting again into dstProj sees already present (0 additional quota).
	if err := db.Transaction(func(tx *gorm.DB) error {
		var e error
		res, e = MountBlob(tx, srcRepo.ID, dstProj.ID, dstRepo.ID, blob, &srcUser)
		return e
	}); err != nil || !res.AlreadyPresent {
		t.Fatalf("expected AlreadyPresent=true on re-mount, got %+v err=%v", res, err)
	}

	// Mounting another 200-byte blob exceeds remaining 100 bytes in dstProj -> ErrQuotaExceeded.
	blob2 := makeDigest("mount-blob-2")
	if err := db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Create(&domain.OCIObject{Digest: blob2, MediaType: "application/octet-stream", SizeBytes: 200, Kind: "blob", CreatedAt: time.Now().UTC()}).Error; err != nil {
			return err
		}
		return tx.Create(&domain.ProjectObjectRef{ProjectID: srcProj.ID, Digest: blob2, SizeBytes: 200, RefCount: 1}).Error
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.Transaction(func(tx *gorm.DB) error {
		_, err := MountBlob(tx, srcRepo.ID, dstProj.ID, dstRepo.ID, blob2, &srcUser)
		return err
	}); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded on oversized mount, got %v", err)
	}
}

func TestParseManifestClosureValidationCycleDepthAndForgedSize(t *testing.T) {
	db, _ := openRegistryTestDB(t)
	now := time.Now().UTC()

	cfg := makeDigest("cfg")
	layer := makeDigest("layer")
	for _, obj := range []domain.OCIObject{
		{Digest: cfg, MediaType: "application/vnd.oci.image.config.v1+json", SizeBytes: 120, Kind: "blob", CreatedAt: now},
		{Digest: layer, MediaType: "application/vnd.oci.image.layer.v1.tar+gzip", SizeBytes: 2048, Kind: "blob", CreatedAt: now},
	} {
		if err := db.Create(&obj).Error; err != nil {
			t.Fatal(err)
		}
	}

	// Forged size rejected.
	forgedManifest, _ := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     "application/vnd.oci.image.manifest.v1+json",
		"config":        map[string]any{"mediaType": "application/vnd.oci.image.config.v1+json", "digest": cfg, "size": 120},
		"layers":        []any{map[string]any{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": layer, "size": 1}},
	})
	if _, err := ParseAndValidateManifestClosure(db, forgedManifest, "application/vnd.oci.image.manifest.v1+json"); !errors.Is(err, ErrSizeMismatch) {
		t.Fatalf("expected ErrSizeMismatch, got %v", err)
	}

	// Missing referenced object rejected.
	missingManifest, _ := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     "application/vnd.oci.image.manifest.v1+json",
		"config":        map[string]any{"mediaType": "application/vnd.oci.image.config.v1+json", "digest": cfg, "size": 120},
		"layers":        []any{map[string]any{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": makeDigest("missing"), "size": 100}},
	})
	if _, err := ParseAndValidateManifestClosure(db, missingManifest, ""); !errors.Is(err, ErrMissingReferencedObject) {
		t.Fatalf("expected ErrMissingReferencedObject, got %v", err)
	}

	// Valid manifest succeeds.
	validManifest, _ := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     "application/vnd.oci.image.manifest.v1+json",
		"config":        map[string]any{"mediaType": "application/vnd.oci.image.config.v1+json", "digest": cfg, "size": 120},
		"layers":        []any{map[string]any{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": layer, "size": 2048}},
	})
	cl, err := ParseAndValidateManifestClosure(db, validManifest, "application/vnd.oci.image.manifest.v1+json")
	if err != nil {
		t.Fatalf("valid manifest failed: %v", err)
	}
	if cl.Kind != "manifest" || len(cl.DirectChildren) != 2 {
		t.Fatalf("unexpected closure: %+v", cl)
	}
	if err := db.Create(&domain.OCIObject{Digest: cl.Digest, MediaType: cl.MediaType, SizeBytes: cl.SizeBytes, Kind: "manifest", CreatedAt: now}).Error; err != nil {
		t.Fatal(err)
	}
	for i, cd := range cl.DirectChildren {
		_ = db.Create(&domain.OCIEdge{ParentDigest: cl.Digest, ChildDigest: cd, Ordinal: i}).Error
	}

	// Build a chain of 8 nested indexes -> depth 8 allowed, 9th index -> rejected!
	prevDigest := cl.Digest
	prevSize := cl.SizeBytes
	for level := 1; level <= 8; level++ {
		idxBytes, _ := json.Marshal(map[string]any{
			"schemaVersion": 2,
			"mediaType":     "application/vnd.oci.image.index.v1+json",
			"manifests": []any{
				map[string]any{"mediaType": "application/vnd.oci.image.index.v1+json", "digest": prevDigest, "size": prevSize},
			},
		})
		idxCl, err := ParseAndValidateManifestClosure(db, idxBytes, "application/vnd.oci.image.index.v1+json")
		if err != nil {
			t.Fatalf("index level %d should succeed, got %v", level, err)
		}
		if err := db.Create(&domain.OCIObject{Digest: idxCl.Digest, MediaType: idxCl.MediaType, SizeBytes: idxCl.SizeBytes, Kind: "index", CreatedAt: now}).Error; err != nil {
			t.Fatal(err)
		}
		if err := db.Create(&domain.OCIEdge{ParentDigest: idxCl.Digest, ChildDigest: prevDigest, Ordinal: 0}).Error; err != nil {
			t.Fatal(err)
		}
		prevDigest = idxCl.Digest
		prevSize = idxCl.SizeBytes
	}

	// 9th index level must fail with ErrManifestDepthExceeded.
	idx9Bytes, _ := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     "application/vnd.oci.image.index.v1+json",
		"manifests": []any{
			map[string]any{"mediaType": "application/vnd.oci.image.index.v1+json", "digest": prevDigest, "size": prevSize},
		},
	})
	if _, err := ParseAndValidateManifestClosure(db, idx9Bytes, ""); !errors.Is(err, ErrManifestDepthExceeded) {
		t.Fatalf("expected ErrManifestDepthExceeded at depth 9, got %v", err)
	}

	// Cycle detection: create edge from leaf child back to index parent.
	cycA := makeDigest("cyc-a")
	cycB := makeDigest("cyc-b")
	_ = db.Create(&domain.OCIObject{Digest: cycA, MediaType: "application/vnd.oci.image.index.v1+json", SizeBytes: 50, Kind: "index", CreatedAt: now}).Error
	_ = db.Create(&domain.OCIObject{Digest: cycB, MediaType: "application/vnd.oci.image.index.v1+json", SizeBytes: 50, Kind: "index", CreatedAt: now}).Error
	_ = db.Create(&domain.OCIEdge{ParentDigest: cycA, ChildDigest: cycB, Ordinal: 0}).Error
	_ = db.Create(&domain.OCIEdge{ParentDigest: cycB, ChildDigest: cycA, Ordinal: 0}).Error
	cycBytes, _ := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     "application/vnd.oci.image.index.v1+json",
		"manifests":     []any{map[string]any{"mediaType": "application/vnd.oci.image.index.v1+json", "digest": cycA, "size": 50}},
	})
	if _, err := ParseAndValidateManifestClosure(db, cycBytes, ""); !errors.Is(err, ErrManifestCycle) {
		t.Fatalf("expected ErrManifestCycle, got %v", err)
	}
}

func TestUncertainOperationAndReconcileLedger(t *testing.T) {
	db, _ := openRegistryTestDB(t)
	proj, repo, u := seedRegistryProjectAndRepo(t, db, "proj-rec", "app", "private", 5000)

	// 1. Upload times out -> MarkUploadUncertain retains reservation.
	upID := uuid.NewString()
	blobDigest := makeDigest("uncertain-blob")
	if err := db.Transaction(func(tx *gorm.DB) error {
		if _, _, err := ReserveUploadQuota(tx, proj.ID, repo.ID, upID, "be-u", u.ID, 600, time.Hour); err != nil {
			return err
		}
		_, err := MarkUploadUncertain(tx, upID, blobDigest, "upstream timeout")
		return err
	}); err != nil {
		t.Fatal(err)
	}

	// 2. Stale idle upload (> 2h idle) -> should be expired by reconciler.
	staleID := uuid.NewString()
	if err := db.Transaction(func(tx *gorm.DB) error {
		if _, _, err := ReserveUploadQuota(tx, proj.ID, repo.ID, staleID, "be-stale", u.ID, 300, time.Hour); err != nil {
			return err
		}
		oldTime := time.Now().UTC().Add(-3 * time.Hour)
		return tx.Model(&domain.OCIUpload{}).Where("id = ?", staleID).Update("updated_at", oldTime).Error
	}); err != nil {
		t.Fatal(err)
	}

	// Reconcile when upstream query returns an error -> uncertain reservation must remain reserved, stale upload still expired.
	repErr, err := ReconcileRegistryLedger(context.Background(), db, func(ctx context.Context, op domain.RegistryOperation) (UpstreamStatus, error) {
		return UpstreamStatus{}, errors.New("upstream still unreachable")
	})
	if err != nil {
		t.Fatal(err)
	}
	if repErr.StillUncertain != 1 || repErr.ExpiredUploads != 1 {
		t.Fatalf("unexpected reconcile report on query error: %+v", repErr)
	}
	var ns domain.RegistryNamespace
	if err := db.First(&ns, "project_id = ?", proj.ID).Error; err != nil {
		t.Fatal(err)
	}
	if ns.ReservedBytes != 600 {
		t.Fatalf("expected 600 uncertain bytes retained, got %d", ns.ReservedBytes)
	}

	// Reconcile confirming blob exists upstream -> commits blob upload & keeps 600 reserved as uploaded awaiting manifest (or updates size).
	repOk, err := ReconcileRegistryLedger(context.Background(), db, func(ctx context.Context, op domain.RegistryOperation) (UpstreamStatus, error) {
		return UpstreamStatus{Exists: true, Digest: blobDigest, SizeBytes: 600}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if repOk.Committed != 1 {
		t.Fatalf("expected 1 committed, got %+v", repOk)
	}

	// Test uncertain manifest_put confirmed absent upstream -> releases reservation.
	blobCfg := makeDigest("rec-cfg")
	_ = db.Create(&domain.OCIObject{Digest: blobCfg, MediaType: "application/vnd.oci.image.config.v1+json", SizeBytes: 100, Kind: "blob", CreatedAt: time.Now().UTC()}).Error
	manBytes, _ := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     "application/vnd.oci.image.manifest.v1+json",
		"config":        map[string]any{"mediaType": "application/vnd.oci.image.config.v1+json", "digest": blobCfg, "size": 100},
		"layers":        []any{},
	})
	var manOp domain.RegistryOperation
	if err := db.Transaction(func(tx *gorm.DB) error {
		cl, err := ParseAndValidateManifestClosure(tx, manBytes, "")
		if err != nil {
			return err
		}
		manOp, err = BeginManifestOperation(tx, proj.ID, repo.ID, "v2", cl)
		if err != nil {
			return err
		}
		return MarkOperationUncertain(tx, manOp.ID, "gateway timeout")
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.First(&ns, "project_id = ?", proj.ID).Error; err != nil {
		t.Fatal(err)
	}
	if ns.ReservedBytes <= 600 {
		t.Fatalf("expected manifest reservation added to reserved_bytes, got %d", ns.ReservedBytes)
	}

	repAbsent, err := ReconcileRegistryLedger(context.Background(), db, func(ctx context.Context, op domain.RegistryOperation) (UpstreamStatus, error) {
		return UpstreamStatus{Exists: false}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if repAbsent.Released != 1 {
		t.Fatalf("expected 1 released when absent upstream, got %+v", repAbsent)
	}
	if err := db.First(&ns, "project_id = ?", proj.ID).Error; err != nil {
		t.Fatal(err)
	}
	if ns.ReservedBytes != 600 {
		t.Fatalf("expected reserved_bytes back to 600 after absent manifest release, got %d", ns.ReservedBytes)
	}
}
