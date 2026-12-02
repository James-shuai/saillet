package application

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
	"saillet/internal/domain"
	"saillet/internal/infrastructure"
	"saillet/migrations"
)

func openReleaseTestDB(t *testing.T) (*gorm.DB, *SecretKeyring) {
	t.Helper()
	dir := t.TempDir()
	db, err := infrastructure.Open("sqlite", filepath.Join(dir, "releases.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := migrations.Apply(db, "sqlite"); err != nil {
		t.Fatal(err)
	}
	conn, _ := db.DB()
	t.Cleanup(func() { _ = conn.Close() })

	ringPath := filepath.Join(dir, "master-keyring.json")
	if err := InitSecretKeyring(ringPath); err != nil {
		t.Fatal(err)
	}
	ring, err := LoadSecretKeyring(ringPath)
	if err != nil {
		t.Fatal(err)
	}
	return db, ring
}

func seedReleaseProjectActors(t *testing.T, db *gorm.DB) (proj domain.Project, team domain.Team, owner, maint, dev, rep domain.User) {
	t.Helper()
	now := time.Now().UTC()
	owner = domain.User{ID: uuid.NewString(), Username: "owner-" + uuid.NewString()[:6], DisplayName: "Owner", PasswordHash: PasswordHash("Password_123456"), Role: "user", Status: "active", CreatedAt: now}
	maint = domain.User{ID: uuid.NewString(), Username: "maint-" + uuid.NewString()[:6], DisplayName: "Maint", PasswordHash: PasswordHash("Password_123456"), Role: "user", Status: "active", CreatedAt: now}
	dev = domain.User{ID: uuid.NewString(), Username: "dev-" + uuid.NewString()[:6], DisplayName: "Dev", PasswordHash: PasswordHash("Password_123456"), Role: "user", Status: "active", CreatedAt: now}
	rep = domain.User{ID: uuid.NewString(), Username: "rep-" + uuid.NewString()[:6], DisplayName: "Rep", PasswordHash: PasswordHash("Password_123456"), Role: "user", Status: "active", CreatedAt: now}
	for _, u := range []domain.User{owner, maint, dev, rep} {
		if err := db.Create(&u).Error; err != nil {
			t.Fatal(err)
		}
	}
	proj = domain.Project{ID: uuid.NewString(), Name: "Order Platform", Slug: "order-" + uuid.NewString()[:6], Revision: 1, CreatedAt: now}
	if err := db.Create(&proj).Error; err != nil {
		t.Fatal(err)
	}
	for _, pm := range []domain.ProjectMember{
		{ProjectID: proj.ID, UserID: owner.ID, Role: "project_owner"},
		{ProjectID: proj.ID, UserID: maint.ID, Role: "maintainer"},
		{ProjectID: proj.ID, UserID: dev.ID, Role: "developer"},
		{ProjectID: proj.ID, UserID: rep.ID, Role: "reporter"},
	} {
		if err := db.Create(&pm).Error; err != nil {
			t.Fatal(err)
		}
	}
	team = domain.Team{ID: uuid.NewString(), ProjectID: proj.ID, Name: "platform-team"}
	if err := db.Create(&team).Error; err != nil {
		t.Fatal(err)
	}
	return proj, team, owner, maint, dev, rep
}

func seedRegistryDigestForRelease(t *testing.T, db *gorm.DB, projID, repoName, tag, actorID, seed string) (domain.RegistryRepository, string) {
	t.Helper()
	now := time.Now().UTC()
	var repo domain.RegistryRepository
	err := db.Transaction(func(tx *gorm.DB) error {
		if _, err := EnsureRegistryNamespace(tx, projID, DefaultProjectQuotaCap); err != nil {
			return err
		}
		repo = domain.RegistryRepository{
			ID: uuid.NewString(), ProjectID: projID, Name: repoName,
			FullPath: projID[:8] + "/" + repoName, Visibility: "private", CreatedAt: now,
		}
		if err := tx.Create(&repo).Error; err != nil {
			return err
		}
		cfg := makeDigest("cfg-" + seed)
		lay := makeDigest("lay-" + seed)
		man := makeDigest("man-" + seed)
		for _, o := range []domain.OCIObject{
			{Digest: cfg, MediaType: "application/vnd.oci.image.config.v1+json", SizeBytes: 64, Kind: "blob", CreatedAt: now},
			{Digest: lay, MediaType: "application/vnd.oci.image.layer.v1.tar+gzip", SizeBytes: 512, Kind: "blob", CreatedAt: now},
		} {
			if err := tx.FirstOrCreate(&o, "digest = ?", o.Digest).Error; err != nil {
				return err
			}
		}
		_, err := CommitManifest(tx, projID, repo.ID, tag, man, "application/vnd.oci.image.manifest.v1+json", 128, []string{cfg, lay}, actorID)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return repo, makeDigest("man-" + seed)
}

func TestApplicationEnvironmentConfigAndSecretLifecycle(t *testing.T) {
	db, vault := openReleaseTestDB(t)
	proj, team, owner, _, _, _ := seedReleaseProjectActors(t, db)

	var app domain.Application
	if err := db.Transaction(func(tx *gorm.DB) error {
		var err error
		app, err = CreateApplication(tx, CreateApplicationInput{
			ProjectID: proj.ID, TeamID: team.ID, Name: "Checkout API", Slug: "checkout-api", Description: "core service",
		})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if app.Revision != 1 || app.TeamID != team.ID {
		t.Fatalf("unexpected application: %+v", app)
	}

	// Duplicate slug rejected.
	if err := db.Transaction(func(tx *gorm.DB) error {
		_, err := CreateApplication(tx, CreateApplicationInput{ProjectID: proj.ID, Name: "Dup", Slug: "checkout-api"})
		return err
	}); !errors.Is(err, ErrReleaseConflict) {
		t.Fatalf("expected ErrReleaseConflict on duplicate slug, got %v", err)
	}

	// Create Kubernetes and Docker environments.
	var k8sEnv, dockerEnv domain.Environment
	if err := db.Transaction(func(tx *gorm.DB) error {
		var err error
		k8sEnv, err = CreateEnvironment(tx, CreateEnvironmentInput{
			ApplicationID: app.ID, Name: "prod", TargetKind: "kubernetes",
			ClusterID: "k8s-prod-1", Namespace: "checkout", DeployStrategy: "rolling", RequireApproval: true,
		})
		if err != nil {
			return err
		}
		dockerEnv, err = CreateEnvironment(tx, CreateEnvironmentInput{
			ApplicationID: app.ID, Name: "dev", TargetKind: "docker",
			DockerNodeID: "docker-dev-1", DeployStrategy: "recreate",
		})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if k8sEnv.NextGeneration != 1 || k8sEnv.Status != domain.EnvStatusReady || dockerEnv.NextGeneration != 1 {
		t.Fatalf("unexpected environment state: k8s=%+v docker=%+v", k8sEnv, dockerEnv)
	}

	// ConfigVersion increments version monotonically.
	var cv1, cv2 domain.ConfigVersion
	if err := db.Transaction(func(tx *gorm.DB) error {
		var err error
		cv1, err = CreateConfigVersion(tx, CreateConfigVersionInput{
			ProjectID: proj.ID, Name: "app-cfg", Data: json.RawMessage(`{"PORT":"8080","MODE":"dev"}`), CreatedBy: owner.ID,
		})
		if err != nil {
			return err
		}
		cv2, err = CreateConfigVersion(tx, CreateConfigVersionInput{
			ProjectID: proj.ID, Name: "app-cfg", Data: json.RawMessage(`{"PORT":"9090","MODE":"prod"}`), CreatedBy: owner.ID,
		})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if cv1.Version != 1 || cv2.Version != 2 || cv1.ContentHash == cv2.ContentHash {
		t.Fatalf("unexpected config versions: cv1=%+v cv2=%+v", cv1, cv2)
	}

	// SecretVersion requires keyring (fail closed when nil).
	if err := db.Transaction(func(tx *gorm.DB) error {
		_, err := CreateSecretVersion(tx, nil, CreateSecretVersionInput{
			ProjectID: proj.ID, Name: "db-secret", Data: json.RawMessage(`{"DB_PASS":"top-secret"}`), CreatedBy: owner.ID,
		})
		return err
	}); !errors.Is(err, ErrSecretVaultRequired) {
		t.Fatalf("expected ErrSecretVaultRequired when vault is nil, got %v", err)
	}

	var sv domain.SecretVersion
	if err := db.Transaction(func(tx *gorm.DB) error {
		var err error
		sv, err = CreateSecretVersion(tx, vault, CreateSecretVersionInput{
			ProjectID: proj.ID, Name: "db-secret", Data: json.RawMessage(`{"DB_PASS":"top-secret-value"}`), CreatedBy: owner.ID,
		})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if sv.Version != 1 || !sv.HasSecret || len(sv.Ciphertext) == 0 {
		t.Fatalf("unexpected secret version: %+v", sv)
	}

	// Serialized JSON must never leak ciphertext, nonce, key_version, or plaintext.
	encoded, err := json.Marshal(sv)
	if err != nil {
		t.Fatal(err)
	}
	jsonStr := string(encoded)
	for _, forbidden := range []string{"top-secret-value", "ciphertext", "nonce", "key_version"} {
		if strings.Contains(jsonStr, forbidden) {
			t.Fatalf("secret JSON leaked %q: %s", forbidden, jsonStr)
		}
	}
	if !strings.Contains(jsonStr, `"has_secret":true`) {
		t.Fatalf("expected has_secret:true in %s", jsonStr)
	}

	// Decryption works with exact AAD, fails if bound fields are tampered.
	plaintext, err := OpenSecretVersion(vault, sv)
	if err != nil || !strings.Contains(plaintext, "top-secret-value") {
		t.Fatalf("OpenSecretVersion failed: %v %q", err, plaintext)
	}
	tampered := sv
	tampered.Version = 2
	if _, err := OpenSecretVersion(vault, tampered); err == nil {
		t.Fatal("expected AAD mismatch when version modified")
	}
	tampered = sv
	tampered.ProjectID = uuid.NewString()
	if _, err := OpenSecretVersion(vault, tampered); err == nil {
		t.Fatal("expected AAD mismatch when project_id modified")
	}
}

func TestDeleteConfigOrSecretVersionInUseBlocked(t *testing.T) {
	db, vault := openReleaseTestDB(t)
	proj, team, owner, _, _, _ := seedReleaseProjectActors(t, db)
	digest1 := makeDigest("del-1")
	digest2 := makeDigest("del-2")

	var env domain.Environment
	var cv1, cv2 domain.ConfigVersion
	var sv1 domain.SecretVersion
	if err := db.Transaction(func(tx *gorm.DB) error {
		app, err := CreateApplication(tx, CreateApplicationInput{ProjectID: proj.ID, TeamID: team.ID, Name: "Svc", Slug: "svc"})
		if err != nil {
			return err
		}
		env, err = CreateEnvironment(tx, CreateEnvironmentInput{
			ApplicationID: app.ID, Name: "dev", TargetKind: "docker", DockerNodeID: "node-1",
		})
		if err != nil {
			return err
		}
		cv1, err = CreateConfigVersion(tx, CreateConfigVersionInput{ProjectID: proj.ID, Name: "cfg", Data: json.RawMessage(`{"K":"1"}`), CreatedBy: owner.ID})
		if err != nil {
			return err
		}
		cv2, err = CreateConfigVersion(tx, CreateConfigVersionInput{ProjectID: proj.ID, Name: "cfg", Data: json.RawMessage(`{"K":"2"}`), CreatedBy: owner.ID})
		if err != nil {
			return err
		}
		sv1, err = CreateSecretVersion(tx, vault, CreateSecretVersionInput{ProjectID: proj.ID, Name: "sec", Data: json.RawMessage(`{"S":"1"}`), CreatedBy: owner.ID})
		return err
	}); err != nil {
		t.Fatal(err)
	}

	var r1 CreateReleaseResult
	if err := db.Transaction(func(tx *gorm.DB) error {
		var err error
		r1, err = CreateRelease(tx, vault, CreateReleaseInput{
			EnvironmentID: env.ID, ImageDigest: digest1, ConfigVersionID: cv1.ID, SecretVersionID: sv1.ID, ActorID: owner.ID,
		})
		return err
	}); err != nil {
		t.Fatal(err)
	}

	// Both cv1 and sv1 are referenced by desired_release_id -> deletion blocked.
	for _, tc := range []struct{ kind, id string }{{"config_version", cv1.ID}, {"secret_version", sv1.ID}} {
		if err := db.Transaction(func(tx *gorm.DB) error {
			return DeleteConfigOrSecretVersion(tx, proj.ID, tc.kind, tc.id, owner.ID)
		}); !errors.Is(err, ErrReleaseConflict) {
			t.Fatalf("expected RESOURCE_IN_USE deleting active %s, got %v", tc.kind, err)
		}
	}

	// Simulate R1 becoming healthy and then R2 (using cv2, no secret) superseding R1 as both desired and current.
	now := time.Now().UTC()
	_ = db.Model(&domain.AppRelease{}).Where("id = ?", r1.Release.ID).Updates(map[string]any{"status": domain.ReleaseStatusHealthy, "updated_at": now}).Error
	_ = db.Model(&domain.Environment{}).Where("id = ?", env.ID).Updates(map[string]any{"current_release_id": r1.Release.ID, "active_operation_id": "", "revision": 3}).Error

	var r2 CreateReleaseResult
	if err := db.Transaction(func(tx *gorm.DB) error {
		var err error
		r2, err = CreateRelease(tx, vault, CreateReleaseInput{
			EnvironmentID: env.ID, ImageDigest: digest2, ConfigVersionID: cv2.ID, ActorID: owner.ID,
		})
		return err
	}); err != nil {
		t.Fatal(err)
	}

	// R1 is still current_release_id -> cv1 & sv1 still blocked.
	if err := db.Transaction(func(tx *gorm.DB) error {
		return DeleteConfigOrSecretVersion(tx, proj.ID, "config_version", cv1.ID, owner.ID)
	}); !errors.Is(err, ErrReleaseConflict) {
		t.Fatalf("expected cv1 still blocked while R1 is current_release_id, got %v", err)
	}

	// Advance current_release_id to R2 -> cv1 and sv1 are no longer desired or current and can be deleted.
	_ = db.Model(&domain.AppRelease{}).Where("id = ?", r2.Release.ID).Updates(map[string]any{"status": domain.ReleaseStatusHealthy, "updated_at": now}).Error
	_ = db.Model(&domain.Environment{}).Where("id = ?", env.ID).Updates(map[string]any{"current_release_id": r2.Release.ID, "active_operation_id": "", "revision": 5}).Error

	for _, tc := range []struct{ kind, id string }{{"config_version", cv1.ID}, {"secret_version", sv1.ID}} {
		if err := db.Transaction(func(tx *gorm.DB) error {
			return DeleteConfigOrSecretVersion(tx, proj.ID, tc.kind, tc.id, owner.ID)
		}); err != nil {
			t.Fatalf("expected deletion of unused %s to succeed, got %v", tc.kind, err)
		}
	}
}

func TestCreateReleaseGatesPermissionsOwnershipAndPins(t *testing.T) {
	db, vault := openReleaseTestDB(t)
	proj, team, owner, maint, dev, rep := seedReleaseProjectActors(t, db)
	repo, digest := seedRegistryDigestForRelease(t, db, proj.ID, "payments", "v1", owner.ID, "prod-img")

	var app domain.Application
	var prodEnv, stagingEnv domain.Environment
	if err := db.Transaction(func(tx *gorm.DB) error {
		if _, err := AddTeamMember(tx, team.ID, maint.ID, "maintainer"); err != nil {
			return err
		}
		var err error
		app, err = CreateApplication(tx, CreateApplicationInput{ProjectID: proj.ID, TeamID: team.ID, Name: "Payments", Slug: "payments"})
		if err != nil {
			return err
		}
		// Only team members can deploy/approve/rollback on prodEnv.
		prodEnv, err = CreateEnvironment(tx, CreateEnvironmentInput{
			ApplicationID:   app.ID,
			Name:            "prod",
			TargetKind:      "kubernetes",
			ClusterID:       "cluster-a",
			Namespace:       "payments",
			DeployStrategy:  "rolling",
			RequireApproval: true,
			Permissions: []EnvironmentPermissionInput{
				{SubjectType: "team", SubjectID: team.ID, CanDeploy: true, CanApprove: true, CanRollback: true},
				{SubjectType: "user", SubjectID: owner.ID, CanDeploy: true, CanApprove: true, CanRollback: true},
			},
		})
		if err != nil {
			return err
		}
		stagingEnv, err = CreateEnvironment(tx, CreateEnvironmentInput{
			ApplicationID:  app.ID,
			Name:           "staging",
			TargetKind:     "kubernetes",
			ClusterID:      "cluster-a",
			Namespace:      "payments",
			DeployStrategy: "rolling",
		})
		return err
	}); err != nil {
		t.Fatal(err)
	}

	if prodEnv.RequireApproval {
		t.Fatalf("expected prodEnv.RequireApproval to be forced false")
	}

	manifestRaw := json.RawMessage(`{"replicas":2}`)
	if _, _, err := BuildReleaseManifest(app, prodEnv, manifestRaw, nil); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	outsider := domain.User{ID: uuid.NewString(), Username: "outsider-" + uuid.NewString()[:6], DisplayName: "Outsider", PasswordHash: PasswordHash("Password_123456"), Role: "user", Status: "active", CreatedAt: now}
	if err := db.Create(&outsider).Error; err != nil {
		t.Fatal(err)
	}

	// 1. Non-member outsider is denied on prodEnv.
	if err := db.Transaction(func(tx *gorm.DB) error {
		_, e := CreateRelease(tx, vault, CreateReleaseInput{
			EnvironmentID: prodEnv.ID, RegistryRepositoryID: repo.ID, ImageDigest: digest, Manifest: manifestRaw, ActorID: outsider.ID,
		})
		return e
	}); !errors.Is(err, ErrReleaseForbidden) {
		t.Fatalf("expected ErrReleaseForbidden for outsider, got %v", err)
	}

	// 2. Joined project member (dev) deploys directly without approval or mandatory scan gate and creates _platform_release_<id> pin.
	var relRes CreateReleaseResult
	if err := db.Transaction(func(tx *gorm.DB) error {
		var err error
		relRes, err = CreateRelease(tx, vault, CreateReleaseInput{
			EnvironmentID: prodEnv.ID, RegistryRepositoryID: repo.ID, ImageDigest: digest, Manifest: manifestRaw, ActorID: dev.ID,
		})
		return err
	}); err != nil {
		t.Fatalf("expected direct prod release by project member to succeed: %v", err)
	}
	var pin domain.ArtifactPin
	if err := db.First(&pin, "project_id = ? AND source_kind = ? AND source_id = ?", proj.ID, "release", relRes.Release.ID).Error; err != nil {
		t.Fatalf("expected system release pin to exist: %v", err)
	}
	if pin.PinTag != SystemReleasePinPrefix+relRes.Release.ID || !pin.Active {
		t.Fatalf("unexpected pin: %+v", pin)
	}

	// 3. Second concurrent release on prodEnv (by another member rep) blocked by RELEASE_IN_PROGRESS.
	if err := db.Transaction(func(tx *gorm.DB) error {
		_, e := CreateRelease(tx, vault, CreateReleaseInput{
			EnvironmentID: prodEnv.ID, RegistryRepositoryID: repo.ID, ImageDigest: digest, Manifest: manifestRaw, ActorID: rep.ID,
		})
		return e
	}); !errors.Is(err, ErrReleaseConflict) {
		t.Fatalf("expected RELEASE_IN_PROGRESS conflict, got %v", err)
	}

	// 4. Staging environment trying to claim same cluster/namespace/kind/name resource rejected by OWNERSHIP_CONFLICT!
	if err := db.Transaction(func(tx *gorm.DB) error {
		_, e := CreateRelease(tx, vault, CreateReleaseInput{
			EnvironmentID: stagingEnv.ID,
			ImageDigest:   digest,
			Resources: []ReleaseResourceSpec{{
				APIGroup: "apps", ResourceKind: "Deployment", Namespace: "payments", Name: "payments-prod",
			}},
			ActorID: maint.ID,
		})
		return e
	}); !errors.Is(err, ErrReleaseConflict) {
		t.Fatalf("expected OWNERSHIP_CONFLICT on shared resource coordinate, got %v", err)
	}
}

func TestRollbackAndReconcileUnknownApplication(t *testing.T) {
	db, vault := openReleaseTestDB(t)
	proj, team, owner, _, _, _ := seedReleaseProjectActors(t, db)
	repo, d1 := seedRegistryDigestForRelease(t, db, proj.ID, "web", "v1", owner.ID, "rb-1")
	d2 := makeDigest("rb-2")

	var env domain.Environment
	var sv domain.SecretVersion
	if err := db.Transaction(func(tx *gorm.DB) error {
		app, err := CreateApplication(tx, CreateApplicationInput{ProjectID: proj.ID, TeamID: team.ID, Name: "Web", Slug: "web"})
		if err != nil {
			return err
		}
		env, err = CreateEnvironment(tx, CreateEnvironmentInput{
			ApplicationID: app.ID, Name: "dev", TargetKind: "docker", DockerNodeID: "docker-1",
		})
		if err != nil {
			return err
		}
		sv, err = CreateSecretVersion(tx, vault, CreateSecretVersionInput{
			ProjectID: proj.ID, Name: "web-sec", Data: json.RawMessage(`{"KEY":"v1"}`), CreatedBy: owner.ID,
		})
		return err
	}); err != nil {
		t.Fatal(err)
	}

	// Seed R1 as healthy current release.
	var r1 CreateReleaseResult
	if err := db.Transaction(func(tx *gorm.DB) error {
		var err error
		r1, err = CreateRelease(tx, vault, CreateReleaseInput{
			EnvironmentID: env.ID, RegistryRepositoryID: repo.ID, ImageDigest: d1, SecretVersionID: sv.ID, ActorID: owner.ID,
		})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	_ = db.Model(&domain.AppRelease{}).Where("id = ?", r1.Release.ID).Updates(map[string]any{"status": domain.ReleaseStatusHealthy, "updated_at": now}).Error
	_ = db.Model(&domain.Environment{}).Where("id = ?", env.ID).Updates(map[string]any{"current_release_id": r1.Release.ID, "active_operation_id": "", "revision": 3}).Error

	// Seed R2 as healthy current release.
	var r2 CreateReleaseResult
	if err := db.Transaction(func(tx *gorm.DB) error {
		var err error
		r2, err = CreateRelease(tx, vault, CreateReleaseInput{
			EnvironmentID: env.ID, ImageDigest: d2, ActorID: owner.ID,
		})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	_ = db.Model(&domain.AppRelease{}).Where("id = ?", r2.Release.ID).Updates(map[string]any{"status": domain.ReleaseStatusHealthy, "updated_at": now}).Error
	_ = db.Model(&domain.Environment{}).Where("id = ?", env.ID).Updates(map[string]any{"current_release_id": r2.Release.ID, "active_operation_id": "", "revision": 5}).Error

	// Rollback without vault fails because target R1 uses secret_version_id.
	if err := db.Transaction(func(tx *gorm.DB) error {
		_, err := RollbackRelease(tx, nil, r2.Release.ID, r1.Release.ID, owner.ID)
		return err
	}); !errors.Is(err, ErrSecretVaultRequired) {
		t.Fatalf("expected ErrSecretVaultRequired rolling back to secret-bearing release without vault, got %v", err)
	}

	// Rollback with vault creates gen 3 rollback_pending WITHOUT mutating current_release_id!
	var r3 CreateReleaseResult
	if err := db.Transaction(func(tx *gorm.DB) error {
		var err error
		r3, err = RollbackRelease(tx, vault, r2.Release.ID, r1.Release.ID, owner.ID)
		return err
	}); err != nil {
		t.Fatalf("RollbackRelease failed: %v", err)
	}
	if r3.Release.Generation != 3 || r3.Release.RollbackOfReleaseID != r1.Release.ID || r3.Release.ImageDigest != d1 || r3.Release.SecretVersionID != sv.ID {
		t.Fatalf("unexpected rollback release: %+v", r3.Release)
	}
	if r3.Environment.CurrentReleaseID != r2.Release.ID {
		t.Fatalf("rollback must not mutate current_release_id directly; got %s want %s", r3.Environment.CurrentReleaseID, r2.Release.ID)
	}

	// Freeze environment with R3 unknown, then reconcile targetStateHealthy=true.
	_ = db.Model(&domain.AppRelease{}).Where("id = ?", r3.Release.ID).Updates(map[string]any{"status": domain.ReleaseStatusUnknown, "updated_at": now}).Error
	_ = db.Model(&domain.Environment{}).Where("id = ?", env.ID).Updates(map[string]any{"status": domain.EnvStatusUnknownFrozen, "revision": 7}).Error

	var reconciled domain.Environment
	if err := db.Transaction(func(tx *gorm.DB) error {
		var err error
		reconciled, err = ReconcileUnknownEnvironment(tx, env.ID, true, owner.ID)
		return err
	}); err != nil {
		t.Fatalf("ReconcileUnknownEnvironment failed: %v", err)
	}
	if reconciled.Status != domain.EnvStatusReady || reconciled.CurrentReleaseID != r3.Release.ID || reconciled.ActiveOperationID != "" {
		t.Fatalf("unexpected reconciled environment: %+v", reconciled)
	}
	var updatedR3 domain.AppRelease
	_ = db.First(&updatedR3, "id = ?", r3.Release.ID).Error
	if updatedR3.Status != domain.ReleaseStatusHealthy {
		t.Fatalf("expected R3 healthy after positive reconcile, got %s", updatedR3.Status)
	}
}
