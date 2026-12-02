package publisher

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
	"saillet/internal/application"
	"saillet/internal/domain"
	"saillet/internal/infrastructure"
	"saillet/migrations"
)

type fakeTargetDriver struct {
	inspectFn func(ctx context.Context, env domain.Environment, res domain.ReleaseResource) (ObservedResource, error)
	applyFn   func(ctx context.Context, env domain.Environment, release domain.AppRelease, res domain.ReleaseResource, expectedRV, expectedUID string) (ApplyOutcome, error)
	verifyFn  func(ctx context.Context, env domain.Environment, release domain.AppRelease) (bool, string, error)

	inspectCalls int
	applyCalls   int
	verifyCalls  int
	lastRV       string
	lastUID      string
}

func (f *fakeTargetDriver) InspectResource(ctx context.Context, env domain.Environment, res domain.ReleaseResource) (ObservedResource, error) {
	f.inspectCalls++
	if f.inspectFn != nil {
		return f.inspectFn(ctx, env, res)
	}
	return ObservedResource{Exists: false}, nil
}

func (f *fakeTargetDriver) ApplyResource(ctx context.Context, env domain.Environment, release domain.AppRelease, res domain.ReleaseResource, expectedRV, expectedUID string) (ApplyOutcome, error) {
	f.applyCalls++
	f.lastRV = expectedRV
	f.lastUID = expectedUID
	if f.applyFn != nil {
		return f.applyFn(ctx, env, release, res, expectedRV, expectedUID)
	}
	return ApplyOutcomeApplied, nil
}

func (f *fakeTargetDriver) VerifyHealth(ctx context.Context, env domain.Environment, release domain.AppRelease) (bool, string, error) {
	f.verifyCalls++
	if f.verifyFn != nil {
		return f.verifyFn(ctx, env, release)
	}
	return true, "healthy", nil
}

func openPublisherFixture(t *testing.T) (*gorm.DB, *application.SecretKeyring, domain.Project, domain.User, domain.Environment, domain.RegistryRepository, string) {
	t.Helper()
	dir := t.TempDir()
	db, err := infrastructure.Open("sqlite", filepath.Join(dir, "pub.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := migrations.Apply(db, "sqlite"); err != nil {
		t.Fatal(err)
	}
	conn, _ := db.DB()
	t.Cleanup(func() { _ = conn.Close() })

	ringPath := filepath.Join(dir, "master-keyring.json")
	if err := application.InitSecretKeyring(ringPath); err != nil {
		t.Fatal(err)
	}
	vault, err := application.LoadSecretKeyring(ringPath)
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	u := domain.User{
		ID: uuid.NewString(), Username: "pub-owner", DisplayName: "Pub Owner",
		PasswordHash: application.PasswordHash("Password_123456"), Role: "system_admin", Status: "active", CreatedAt: now,
	}
	_ = db.Create(&u).Error
	proj := domain.Project{ID: uuid.NewString(), Name: "Pub Proj", Slug: "pub-proj", Revision: 1, CreatedAt: now}
	_ = db.Create(&proj).Error
	_ = db.Create(&domain.ProjectMember{ProjectID: proj.ID, UserID: u.ID, Role: "project_owner"}).Error
	team := domain.Team{ID: uuid.NewString(), ProjectID: proj.ID, Name: "default"}
	_ = db.Create(&team).Error

	var repo domain.RegistryRepository
	digest := "sha256:" + strings.Repeat("a", 64)
	if err := db.Transaction(func(tx *gorm.DB) error {
		if _, err := application.EnsureRegistryNamespace(tx, proj.ID, application.DefaultProjectQuotaCap); err != nil {
			return err
		}
		repo = domain.RegistryRepository{
			ID: uuid.NewString(), ProjectID: proj.ID, Name: "app", FullPath: "pub-proj/app", Visibility: "private", CreatedAt: now,
		}
		if err := tx.Create(&repo).Error; err != nil {
			return err
		}
		cfgDigest := "sha256:" + strings.Repeat("b", 64)
		for _, obj := range []domain.OCIObject{
			{Digest: cfgDigest, MediaType: "application/vnd.oci.image.config.v1+json", SizeBytes: 100, Kind: "blob", CreatedAt: now},
			{Digest: digest, MediaType: "application/vnd.oci.image.manifest.v1+json", SizeBytes: 200, Kind: "manifest", CreatedAt: now},
		} {
			if err := tx.Create(&obj).Error; err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	var env domain.Environment
	if err := db.Transaction(func(tx *gorm.DB) error {
		app, err := application.CreateApplication(tx, application.CreateApplicationInput{
			ProjectID: proj.ID, TeamID: team.ID, Name: "Pub App", Slug: "pub-app",
		})
		if err != nil {
			return err
		}
		env, err = application.CreateEnvironment(tx, application.CreateEnvironmentInput{
			ApplicationID: app.ID, Name: "staging", TargetKind: "kubernetes", ClusterID: "cls-1", Namespace: "ns-1",
		})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return db, vault, proj, u, env, repo, digest
}

func TestExecuteReleaseHappyPathAndRollbackNewGeneration(t *testing.T) {
	db, vault, _, u, env, repo, d1 := openPublisherFixture(t)
	d2 := "sha256:" + strings.Repeat("c", 64)

	var r1, r2 application.CreateReleaseResult
	if err := db.Transaction(func(tx *gorm.DB) error {
		var err error
		r1, err = application.CreateRelease(tx, vault, application.CreateReleaseInput{
			EnvironmentID: env.ID, RegistryRepositoryID: repo.ID, ImageDigest: d1, ActorID: u.ID,
		})
		return err
	}); err != nil {
		t.Fatal(err)
	}

	driver := &fakeTargetDriver{
		inspectFn: func(_ context.Context, _ domain.Environment, _ domain.ReleaseResource) (ObservedResource, error) {
			return ObservedResource{Exists: true, UID: "uid-1", ResourceVersion: "rv-1", AppliedGeneration: 0}, nil
		},
	}
	if err := ExecuteRelease(context.Background(), db, driver, r1.Release.ID); err != nil {
		t.Fatalf("ExecuteRelease r1 failed: %v", err)
	}
	if driver.lastRV != "rv-1" || driver.lastUID != "uid-1" {
		t.Fatalf("expected resourceVersion/UID precondition passed to ApplyResource, got rv=%q uid=%q", driver.lastRV, driver.lastUID)
	}

	var updatedEnv domain.Environment
	_ = db.First(&updatedEnv, "id = ?", env.ID).Error
	if updatedEnv.CurrentReleaseID != r1.Release.ID || updatedEnv.ActiveOperationID != "" || updatedEnv.NextGeneration != 2 {
		t.Fatalf("unexpected env after r1: %+v", updatedEnv)
	}

	// Release 2.
	if err := db.Transaction(func(tx *gorm.DB) error {
		var err error
		r2, err = application.CreateRelease(tx, vault, application.CreateReleaseInput{
			EnvironmentID: env.ID, ImageDigest: d2, ActorID: u.ID,
		})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := ExecuteRelease(context.Background(), db, driver, r2.Release.ID); err != nil {
		t.Fatalf("ExecuteRelease r2 failed: %v", err)
	}

	// Rollback from R2 to R1 creates gen 3 without mutating current_release_id yet.
	var r3 application.CreateReleaseResult
	if err := db.Transaction(func(tx *gorm.DB) error {
		var err error
		r3, err = application.RollbackRelease(tx, vault, r2.Release.ID, r1.Release.ID, u.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if r3.Release.Generation != 3 || r3.Release.Status != domain.ReleaseStatusRollbackPending {
		t.Fatalf("unexpected rollback release: %+v", r3.Release)
	}
	_ = db.First(&updatedEnv, "id = ?", env.ID).Error
	if updatedEnv.CurrentReleaseID != r2.Release.ID {
		t.Fatalf("current_release_id mutated prematurely: %s", updatedEnv.CurrentReleaseID)
	}

	if err := ExecuteRelease(context.Background(), db, driver, r3.Release.ID); err != nil {
		t.Fatalf("ExecuteRelease rollback r3 failed: %v", err)
	}
	var updatedEnv2 domain.Environment
	if err := db.First(&updatedEnv2, "id = ?", env.ID).Error; err != nil {
		t.Fatal(err)
	}
	if updatedEnv2.CurrentReleaseID != r3.Release.ID || updatedEnv2.NextGeneration != 4 {
		t.Fatalf("expected env current_release_id=%s gen=4, got %+v", r3.Release.ID, updatedEnv2)
	}
	var r2After domain.AppRelease
	_ = db.First(&r2After, "id = ?", r2.Release.ID).Error
	if r2After.Status != domain.ReleaseStatusRolledBack {
		t.Fatalf("expected r2 status rolled_back, got %s", r2After.Status)
	}
}

func TestFaultBreakpoint1FailureBeforeTargetCall(t *testing.T) {
	db, vault, proj, u, env, repo, d1 := openPublisherFixture(t)

	var r1 application.CreateReleaseResult
	if err := db.Transaction(func(tx *gorm.DB) error {
		var err error
		r1, err = application.CreateRelease(tx, vault, application.CreateReleaseInput{
			EnvironmentID: env.ID, RegistryRepositoryID: repo.ID, ImageDigest: d1, ActorID: u.ID,
		})
		return err
	}); err != nil {
		t.Fatal(err)
	}

	driver := &fakeTargetDriver{
		inspectFn: func(_ context.Context, _ domain.Environment, _ domain.ReleaseResource) (ObservedResource, error) {
			return ObservedResource{}, errors.New("k8s apiserver unreachable before apply")
		},
	}
	err := ExecuteRelease(context.Background(), db, driver, r1.Release.ID)
	if err == nil {
		t.Fatal("expected inspect error")
	}
	if driver.applyCalls != 0 {
		t.Fatalf("ApplyResource must not be called on Breakpoint 1 failure; got %d", driver.applyCalls)
	}

	var rel domain.AppRelease
	var updatedEnv domain.Environment
	_ = db.First(&rel, "id = ?", r1.Release.ID).Error
	_ = db.First(&updatedEnv, "id = ?", env.ID).Error
	if rel.Status != domain.ReleaseStatusFailed {
		t.Fatalf("expected failed status, got %s", rel.Status)
	}
	if updatedEnv.Status != domain.EnvStatusReady || updatedEnv.CurrentReleaseID != "" || updatedEnv.ActiveOperationID != "" {
		t.Fatalf("environment should remain ready with cleared active operation: %+v", updatedEnv)
	}
	var pin domain.ArtifactPin
	_ = db.First(&pin, "project_id = ? AND source_id = ?", proj.ID, rel.ID).Error
	if pin.Active {
		t.Fatal("expected failed release pin to be deactivated")
	}
}

func TestFaultBreakpoint2UncertainOutcomeFreezesEnvironment(t *testing.T) {
	db, vault, _, u, env, _, d1 := openPublisherFixture(t)

	var r1 application.CreateReleaseResult
	if err := db.Transaction(func(tx *gorm.DB) error {
		var err error
		r1, err = application.CreateRelease(tx, vault, application.CreateReleaseInput{
			EnvironmentID: env.ID, ImageDigest: d1, ActorID: u.ID,
		})
		return err
	}); err != nil {
		t.Fatal(err)
	}

	driver := &fakeTargetDriver{
		applyFn: func(_ context.Context, _ domain.Environment, _ domain.AppRelease, _ domain.ReleaseResource, _, _ string) (ApplyOutcome, error) {
			return ApplyOutcomeUncertain, fmt.Errorf("%w: connection reset after request sent", ErrOutcomeUncertain)
		},
	}
	err := ExecuteRelease(context.Background(), db, driver, r1.Release.ID)
	if !errors.Is(err, ErrOutcomeUncertain) {
		t.Fatalf("expected ErrOutcomeUncertain, got %v", err)
	}

	var rel domain.AppRelease
	var updatedEnv domain.Environment
	_ = db.First(&rel, "id = ?", r1.Release.ID).Error
	_ = db.First(&updatedEnv, "id = ?", env.ID).Error
	if rel.Status != domain.ReleaseStatusUnknown {
		t.Fatalf("expected release unknown, got %s", rel.Status)
	}
	if updatedEnv.Status != domain.EnvStatusUnknownFrozen || updatedEnv.CurrentReleaseID != "" {
		t.Fatalf("expected environment unknown_frozen with empty current_release_id, got %+v", updatedEnv)
	}

	// Subsequent release must be rejected with ENV_FROZEN_UNKNOWN.
	if err := db.Transaction(func(tx *gorm.DB) error {
		_, e := application.CreateRelease(tx, vault, application.CreateReleaseInput{
			EnvironmentID: env.ID, ImageDigest: d1, ActorID: u.ID,
		})
		return e
	}); err == nil || !strings.Contains(err.Error(), "frozen") {
		t.Fatalf("expected ENV_FROZEN_UNKNOWN rejection, got %v", err)
	}

	// Reconcile as unhealthy -> ready, current_release_id remains empty, new release allowed.
	if err := db.Transaction(func(tx *gorm.DB) error {
		_, e := application.ReconcileUnknownEnvironment(tx, env.ID, false, u.ID)
		return e
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.Transaction(func(tx *gorm.DB) error {
		_, e := application.CreateRelease(tx, vault, application.CreateReleaseInput{
			EnvironmentID: env.ID, ImageDigest: d1, ActorID: u.ID,
		})
		return e
	}); err != nil {
		t.Fatalf("expected release to succeed after reconciliation, got %v", err)
	}
}

func TestFaultBreakpoint3ResponseBeforeDBCommitAndUnhealthy(t *testing.T) {
	db, vault, _, u, env, _, d1 := openPublisherFixture(t)

	var r1 application.CreateReleaseResult
	if err := db.Transaction(func(tx *gorm.DB) error {
		var err error
		r1, err = application.CreateRelease(tx, vault, application.CreateReleaseInput{
			EnvironmentID: env.ID, ImageDigest: d1, ActorID: u.ID,
		})
		return err
	}); err != nil {
		t.Fatal(err)
	}

	// Inject crash right after VerifyHealth returns healthy=true, before final DB commit.
	driver := &fakeTargetDriver{}
	err := ExecuteReleaseWithOptions(context.Background(), db, driver, r1.Release.ID, ExecuteOptions{
		BeforeHealthyCommit: func(_ context.Context) error {
			return errors.New("simulated process crash before commit")
		},
	})
	if err == nil {
		t.Fatal("expected injected commit error")
	}

	var rel domain.AppRelease
	var updatedEnv domain.Environment
	if err := db.First(&rel, "id = ?", r1.Release.ID).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.First(&updatedEnv, "id = ?", env.ID).Error; err != nil {
		t.Fatal(err)
	}
	if rel.Status != domain.ReleaseStatusVerifying || updatedEnv.CurrentReleaseID != "" {
		t.Fatalf("expected release in verifying and current_release_id untouched after crash before commit; rel=%s env=%+v", rel.Status, updatedEnv)
	}

	// Also verify unhealthy VerifyHealth fails release and never updates current_release_id.
	var r2 application.CreateReleaseResult
	if err := db.Model(&domain.Environment{}).Where("id = ?", env.ID).Updates(map[string]any{"active_operation_id": "", "revision": updatedEnv.Revision + 1}).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Transaction(func(tx *gorm.DB) error {
		var err error
		r2, err = application.CreateRelease(tx, vault, application.CreateReleaseInput{
			EnvironmentID: env.ID, ImageDigest: d1, ActorID: u.ID,
		})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	unhealthyDriver := &fakeTargetDriver{
		verifyFn: func(_ context.Context, _ domain.Environment, _ domain.AppRelease) (bool, string, error) {
			return false, "readiness probe failed", nil
		},
	}
	if err := ExecuteRelease(context.Background(), db, unhealthyDriver, r2.Release.ID); !errors.Is(err, ErrHealthCheckFailed) {
		t.Fatalf("expected ErrHealthCheckFailed, got %v", err)
	}
	var rel2 domain.AppRelease
	var envAfterR2 domain.Environment
	if err := db.First(&rel2, "id = ?", r2.Release.ID).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.First(&envAfterR2, "id = ?", env.ID).Error; err != nil {
		t.Fatal(err)
	}
	if rel2.Status != domain.ReleaseStatusFailed || envAfterR2.CurrentReleaseID != "" {
		t.Fatalf("expected failed r2 with empty current_release_id; rel=%s env=%+v", rel2.Status, envAfterR2)
	}
}

func TestStaleGenerationRejectionAndOwnershipConflict(t *testing.T) {
	db, vault, proj, u, env, _, d1 := openPublisherFixture(t)

	// Case 1: Stale generation superseded before applying.
	var r1 application.CreateReleaseResult
	if err := db.Transaction(func(tx *gorm.DB) error {
		var err error
		r1, err = application.CreateRelease(tx, vault, application.CreateReleaseInput{
			EnvironmentID: env.ID, ImageDigest: d1, ActorID: u.ID,
		})
		return err
	}); err != nil {
		t.Fatal(err)
	}

	driver := &fakeTargetDriver{}
	err := ExecuteReleaseWithOptions(context.Background(), db, driver, r1.Release.ID, ExecuteOptions{
		BeforeApplyingHook: func(_ context.Context) error {
			// Simulate newer generation 2 allocated on environment concurrently.
			return db.Model(&domain.Environment{}).Where("id = ?", env.ID).Updates(map[string]any{
				"next_generation":    3,
				"desired_release_id": uuid.NewString(),
			}).Error
		},
	})
	if !errors.Is(err, ErrStaleGeneration) {
		t.Fatalf("expected ErrStaleGeneration, got %v", err)
	}
	if driver.applyCalls != 0 {
		t.Fatalf("stale generation must not call ApplyResource; got %d", driver.applyCalls)
	}

	// Case 2: Target already has AppliedGeneration > release.Generation.
	_ = db.Model(&domain.Environment{}).Where("id = ?", env.ID).Updates(map[string]any{
		"active_operation_id": "", "desired_release_id": r1.Release.ID,
	}).Error
	var r2 application.CreateReleaseResult
	if err := db.Transaction(func(tx *gorm.DB) error {
		var err error
		r2, err = application.CreateRelease(tx, vault, application.CreateReleaseInput{
			EnvironmentID: env.ID, ImageDigest: d1, ActorID: u.ID,
		})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	staleTargetDriver := &fakeTargetDriver{
		inspectFn: func(_ context.Context, _ domain.Environment, _ domain.ReleaseResource) (ObservedResource, error) {
			return ObservedResource{Exists: true, UID: "uid-x", ResourceVersion: "9", AppliedGeneration: 99}, nil
		},
	}
	if err := ExecuteRelease(context.Background(), db, staleTargetDriver, r2.Release.ID); !errors.Is(err, ErrStaleGeneration) {
		t.Fatalf("expected ErrStaleGeneration when target AppliedGeneration > release.Generation, got %v", err)
	}
	if staleTargetDriver.applyCalls != 0 {
		t.Fatal("stale target generation must not call ApplyResource")
	}

	// Case 3: Ownership conflict reported by InspectResource against another environment.
	otherEnv := domain.Environment{
		ID: uuid.NewString(), ProjectID: proj.ID, ApplicationID: env.ApplicationID, TeamID: env.TeamID,
		Name: "other", TargetKind: "kubernetes", ClusterID: "cls-1", Namespace: "ns-1",
		DeployStrategy: "rolling", NextGeneration: 1, Status: domain.EnvStatusReady, Revision: 1,
		CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	}
	_ = db.Create(&otherEnv).Error
	var r3 application.CreateReleaseResult
	if err := db.Transaction(func(tx *gorm.DB) error {
		var err error
		r3, err = application.CreateRelease(tx, vault, application.CreateReleaseInput{
			EnvironmentID: env.ID, ImageDigest: d1, ActorID: u.ID,
		})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	conflictDriver := &fakeTargetDriver{
		inspectFn: func(_ context.Context, _ domain.Environment, _ domain.ReleaseResource) (ObservedResource, error) {
			return ObservedResource{Exists: true, UID: "uid-other", ResourceVersion: "1", OwnerEnvironmentID: otherEnv.ID}, nil
		},
	}
	if err := ExecuteRelease(context.Background(), db, conflictDriver, r3.Release.ID); !errors.Is(err, ErrOwnershipConflict) {
		t.Fatalf("expected ErrOwnershipConflict, got %v", err)
	}
	if conflictDriver.applyCalls != 0 {
		t.Fatal("ownership conflict must block ApplyResource")
	}
}
