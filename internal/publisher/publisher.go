package publisher

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"saillet/internal/application"
	"saillet/internal/domain"
)

var (
	ErrStaleGeneration   = errors.New("stale release generation")
	ErrOwnershipConflict = errors.New("target resource ownership conflict")
	ErrOutcomeUncertain  = errors.New("target apply outcome uncertain")
	ErrApplyFailed       = errors.New("target apply failed")
	ErrHealthCheckFailed = errors.New("release health verification failed")
)

// ObservedResource describes the live state of a target resource inspected from the runtime.
type ObservedResource struct {
	Exists             bool
	UID                string
	ResourceVersion    string
	AppliedGeneration  int64
	OwnerEnvironmentID string
	Healthy            bool
}

// ApplyOutcome classifies the result of applying a resource to a target runtime.
type ApplyOutcome string

const (
	ApplyOutcomeApplied   ApplyOutcome = "applied"
	ApplyOutcomeUncertain ApplyOutcome = "uncertain"
	ApplyOutcomeConflict  ApplyOutcome = "conflict"
	ApplyOutcomeFailed    ApplyOutcome = "failed"
)

// TargetDriver abstracts the concrete runtime target (Kubernetes or Docker) for release execution.
type TargetDriver interface {
	InspectResource(ctx context.Context, env domain.Environment, res domain.ReleaseResource) (ObservedResource, error)
	ApplyResource(ctx context.Context, env domain.Environment, release domain.AppRelease, res domain.ReleaseResource, expectedRV, expectedUID string) (ApplyOutcome, error)
	VerifyHealth(ctx context.Context, env domain.Environment, release domain.AppRelease) (bool, string, error)
}

// ExecuteOptions allows deterministic fault-injection hooks in tests.
type ExecuteOptions struct {
	BeforeApplyingHook  func(ctx context.Context) error
	BeforeHealthyCommit func(ctx context.Context) error
}

// ExecuteRelease executes a pending or rollback_pending release through the state machine:
// pending/rollback_pending -> preparing -> applying -> verifying -> healthy (or failed/unknown).
func ExecuteRelease(ctx context.Context, db *gorm.DB, driver TargetDriver, releaseID string) error {
	return ExecuteReleaseWithOptions(ctx, db, driver, releaseID, ExecuteOptions{})
}

// ExecuteReleaseWithOptions runs ExecuteRelease with optional fault-injection hooks.
func ExecuteReleaseWithOptions(ctx context.Context, db *gorm.DB, driver TargetDriver, releaseID string, opts ExecuteOptions) error {
	if driver == nil {
		return fmt.Errorf("target driver is required")
	}

	var env domain.Environment
	var release domain.AppRelease
	var resources []domain.ReleaseResource

	// 1. Transition pending/rollback_pending -> preparing, checking generation freshness.
	if err := db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&release, "id = ?", releaseID).Error; err != nil {
			return err
		}
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&env, "id = ?", release.EnvironmentID).Error; err != nil {
			return err
		}
		if err := verifyFreshRelease(env, release, domain.ReleaseStatusPending, domain.ReleaseStatusRollbackPending); err != nil {
			return err
		}
		now := dbNow(tx)
		relRes := tx.Model(&domain.AppRelease{}).
			Where("id = ? AND revision = ?", release.ID, release.Revision).
			Updates(map[string]any{
				"status":     domain.ReleaseStatusPreparing,
				"revision":   release.Revision + 1,
				"updated_at": now,
			})
		if relRes.Error != nil {
			return relRes.Error
		}
		if relRes.RowsAffected != 1 {
			return ErrStaleGeneration
		}
		release.Status = domain.ReleaseStatusPreparing
		release.Revision++
		release.UpdatedAt = now

		if release.OperationID != "" {
			_ = tx.Model(&domain.Operation{}).Where("id = ?", release.OperationID).Updates(map[string]any{
				"status":     "running",
				"stage":      domain.ReleaseStatusPreparing,
				"updated_at": now,
			}).Error
		}
		return tx.Where("release_id = ?", release.ID).Order("id").Find(&resources).Error
	}); err != nil {
		return err
	}

	// 2. Inspect target resources BEFORE any target mutation (Breakpoint 1 safety).
	clusterKey := application.EnvironmentClusterKey(env)
	observed := make(map[string]ObservedResource, len(resources))
	for _, res := range resources {
		obs, err := driver.InspectResource(ctx, env, res)
		if err != nil {
			_ = failRelease(ctx, db, env.ID, release.ID, res.ID, "inspect failed: "+err.Error())
			return err
		}
		if obs.Exists {
			if obs.OwnerEnvironmentID != "" && obs.OwnerEnvironmentID != env.ID {
				_ = failRelease(ctx, db, env.ID, release.ID, res.ID, fmt.Sprintf("resource owned by environment %s", obs.OwnerEnvironmentID))
				return ErrOwnershipConflict
			}
			if obs.AppliedGeneration > release.Generation {
				_ = failRelease(ctx, db, env.ID, release.ID, res.ID, fmt.Sprintf("target already at generation %d > %d", obs.AppliedGeneration, release.Generation))
				return ErrStaleGeneration
			}
			if res.TargetUID != "" && obs.UID != "" && res.TargetUID != obs.UID {
				_ = failRelease(ctx, db, env.ID, release.ID, res.ID, "target resource UID mismatch")
				return ErrOwnershipConflict
			}
			var own domain.ResourceOwnership
			if err := db.WithContext(ctx).Where(
				"cluster_id = ? AND api_group = ? AND resource_kind = ? AND namespace = ? AND name = ?",
				clusterKey, res.APIGroup, res.ResourceKind, res.Namespace, res.Name,
			).First(&own).Error; err == nil {
				if own.EnvironmentID != env.ID {
					_ = failRelease(ctx, db, env.ID, release.ID, res.ID, fmt.Sprintf("ownership conflict with environment %s", own.EnvironmentID))
					return ErrOwnershipConflict
				}
			}
			if obs.UID != "" {
				var uidCount int64
				if err := db.WithContext(ctx).Model(&domain.ResourceOwnership{}).
					Where("cluster_id = ? AND target_uid = ? AND environment_id <> ?", clusterKey, obs.UID, env.ID).
					Count(&uidCount).Error; err == nil && uidCount > 0 {
					_ = failRelease(ctx, db, env.ID, release.ID, res.ID, "target UID belongs to another environment")
					return ErrOwnershipConflict
				}
			}
		}
		observed[res.ID] = obs
	}

	if opts.BeforeApplyingHook != nil {
		if err := opts.BeforeApplyingHook(ctx); err != nil {
			_ = failRelease(ctx, db, env.ID, release.ID, "", "pre-apply aborted: "+err.Error())
			return err
		}
	}

	// 3. Transition preparing -> applying, re-verifying generation freshness.
	if err := db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&release, "id = ?", releaseID).Error; err != nil {
			return err
		}
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&env, "id = ?", release.EnvironmentID).Error; err != nil {
			return err
		}
		if err := verifyFreshRelease(env, release, domain.ReleaseStatusPreparing); err != nil {
			return err
		}
		now := dbNow(tx)
		relRes := tx.Model(&domain.AppRelease{}).
			Where("id = ? AND revision = ?", release.ID, release.Revision).
			Updates(map[string]any{
				"status":     domain.ReleaseStatusApplying,
				"revision":   release.Revision + 1,
				"updated_at": now,
			})
		if relRes.Error != nil {
			return relRes.Error
		}
		if relRes.RowsAffected != 1 {
			return ErrStaleGeneration
		}
		release.Status = domain.ReleaseStatusApplying
		release.Revision++
		release.UpdatedAt = now
		if release.OperationID != "" {
			_ = tx.Model(&domain.Operation{}).Where("id = ?", release.OperationID).Updates(map[string]any{
				"stage":      domain.ReleaseStatusApplying,
				"updated_at": now,
			}).Error
		}
		return nil
	}); err != nil {
		if errors.Is(err, ErrStaleGeneration) {
			_ = failReleaseIfPendingOrPreparing(ctx, db, release.ID, "stale generation detected before apply")
		}
		return err
	}

	// 4. Apply each resource with optimistic resourceVersion/UID preconditions.
	for _, res := range resources {
		obs := observed[res.ID]
		expectedRV := ""
		expectedUID := ""
		if obs.Exists {
			expectedRV = obs.ResourceVersion
			expectedUID = obs.UID
		}
		outcome, err := driver.ApplyResource(ctx, env, release, res, expectedRV, expectedUID)
		if outcome == ApplyOutcomeUncertain || errors.Is(err, ErrOutcomeUncertain) {
			msg := "target apply outcome uncertain"
			if err != nil {
				msg = err.Error()
			}
			_ = freezeUnknownRelease(ctx, db, env.ID, release.ID, res.ID, msg)
			if err != nil {
				return err
			}
			return ErrOutcomeUncertain
		}
		if err != nil || outcome == ApplyOutcomeConflict || outcome == ApplyOutcomeFailed || outcome != ApplyOutcomeApplied {
			msg := fmt.Sprintf("apply failed with outcome %q", outcome)
			if err != nil {
				msg = err.Error()
			}
			_ = failRelease(ctx, db, env.ID, release.ID, res.ID, msg)
			if err != nil {
				return err
			}
			return ErrApplyFailed
		}
		now := time.Now().UTC()
		_ = db.WithContext(ctx).Model(&domain.ReleaseResource{}).Where("id = ?", res.ID).Updates(map[string]any{
			"status":           domain.ReleaseResourceApplied,
			"target_uid":       expectedUID,
			"resource_version": expectedRV,
			"updated_at":       now,
		}).Error
	}

	// 5. Transition applying -> verifying and verify runtime health.
	if err := db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&release, "id = ?", releaseID).Error; err != nil {
			return err
		}
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&env, "id = ?", release.EnvironmentID).Error; err != nil {
			return err
		}
		if err := verifyFreshRelease(env, release, domain.ReleaseStatusApplying); err != nil {
			return err
		}
		now := dbNow(tx)
		relRes := tx.Model(&domain.AppRelease{}).
			Where("id = ? AND revision = ?", release.ID, release.Revision).
			Updates(map[string]any{
				"status":     domain.ReleaseStatusVerifying,
				"revision":   release.Revision + 1,
				"updated_at": now,
			})
		if relRes.Error != nil {
			return relRes.Error
		}
		if relRes.RowsAffected != 1 {
			return ErrStaleGeneration
		}
		release.Status = domain.ReleaseStatusVerifying
		release.Revision++
		release.UpdatedAt = now
		if release.OperationID != "" {
			_ = tx.Model(&domain.Operation{}).Where("id = ?", release.OperationID).Updates(map[string]any{
				"stage":      domain.ReleaseStatusVerifying,
				"updated_at": now,
			}).Error
		}
		return nil
	}); err != nil {
		return err
	}

	healthy, reason, err := driver.VerifyHealth(ctx, env, release)
	if errors.Is(err, ErrOutcomeUncertain) {
		_ = freezeUnknownRelease(ctx, db, env.ID, release.ID, "", "health verification uncertain: "+err.Error())
		return err
	}
	if err != nil {
		_ = failRelease(ctx, db, env.ID, release.ID, "", "health check error: "+err.Error())
		return err
	}
	if !healthy {
		if strings.TrimSpace(reason) == "" {
			reason = "target reported unhealthy"
		}
		_ = failRelease(ctx, db, env.ID, release.ID, "", reason)
		return fmt.Errorf("%w: %s", ErrHealthCheckFailed, reason)
	}

	// Breakpoint 3 fault-injection point: after VerifyHealth returned healthy=true, before final DB commit.
	if opts.BeforeHealthyCommit != nil {
		if err := opts.BeforeHealthyCommit(ctx); err != nil {
			return err
		}
	}

	// 6. ONLY after VerifyHealth returns healthy=true, conditionally commit healthy + current_release_id.
	return db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&release, "id = ?", releaseID).Error; err != nil {
			return err
		}
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&env, "id = ?", release.EnvironmentID).Error; err != nil {
			return err
		}
		if err := verifyFreshRelease(env, release, domain.ReleaseStatusVerifying); err != nil {
			return err
		}
		now := dbNow(tx)

		envRes := tx.Model(&domain.Environment{}).
			Where("id = ? AND desired_release_id = ? AND next_generation = ? AND status = ? AND revision = ?",
				env.ID, release.ID, release.Generation+1, domain.EnvStatusReady, env.Revision).
			Updates(map[string]any{
				"current_release_id":  release.ID,
				"active_operation_id": "",
				"revision":            env.Revision + 1,
				"updated_at":          now,
			})
		if envRes.Error != nil {
			return envRes.Error
		}
		if envRes.RowsAffected != 1 {
			return ErrStaleGeneration
		}

		relRes := tx.Model(&domain.AppRelease{}).
			Where("id = ? AND status = ? AND revision = ?", release.ID, domain.ReleaseStatusVerifying, release.Revision).
			Updates(map[string]any{
				"status":     domain.ReleaseStatusHealthy,
				"error":      "",
				"revision":   release.Revision + 1,
				"updated_at": now,
			})
		if relRes.Error != nil {
			return relRes.Error
		}
		if relRes.RowsAffected != 1 {
			return ErrStaleGeneration
		}

		if err := tx.Model(&domain.ReleaseResource{}).
			Where("release_id = ?", release.ID).
			Updates(map[string]any{
				"status":     domain.ReleaseResourceHealthy,
				"updated_at": now,
			}).Error; err != nil {
			return err
		}

		if release.OperationID != "" {
			if err := tx.Model(&domain.Operation{}).
				Where("id = ?", release.OperationID).
				Updates(map[string]any{
					"status":     "succeeded",
					"stage":      domain.ReleaseStatusHealthy,
					"error":      "",
					"updated_at": now,
				}).Error; err != nil {
				return err
			}
		}

		if release.RollbackOfReleaseID != "" && release.PreviousReleaseID != "" && release.PreviousReleaseID != release.ID {
			_ = tx.Model(&domain.AppRelease{}).
				Where("id = ? AND status = ?", release.PreviousReleaseID, domain.ReleaseStatusHealthy).
				Updates(map[string]any{
					"status":     domain.ReleaseStatusRolledBack,
					"updated_at": now,
				}).Error
		}

		// Retain up to DefaultRollbackKeepN recent healthy/rolled_back releases' pins; release older pins.
		var older []domain.AppRelease
		if err := tx.Where("environment_id = ? AND id <> ? AND status IN ?",
			env.ID, release.ID, []string{domain.ReleaseStatusHealthy, domain.ReleaseStatusRolledBack}).
			Order("generation DESC").
			Offset(application.DefaultRollbackKeepN).
			Find(&older).Error; err == nil {
			for _, oldRel := range older {
				if err := application.ReleasePinForAppRelease(tx, env.ProjectID, oldRel.ID, release.ID); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

func verifyFreshRelease(env domain.Environment, release domain.AppRelease, allowedStatuses ...string) error {
	if env.Status == domain.EnvStatusUnknownFrozen {
		return fmt.Errorf("%w: environment %s is unknown_frozen", ErrStaleGeneration, env.ID)
	}
	if env.Status != domain.EnvStatusReady {
		return fmt.Errorf("%w: environment status %s", ErrStaleGeneration, env.Status)
	}
	if release.ID != env.DesiredReleaseID {
		return fmt.Errorf("%w: release %s is not desired_release_id %s", ErrStaleGeneration, release.ID, env.DesiredReleaseID)
	}
	if release.Generation != env.NextGeneration-1 {
		return fmt.Errorf("%w: release generation %d != next_generation-1 (%d)", ErrStaleGeneration, release.Generation, env.NextGeneration-1)
	}
	for _, s := range allowedStatuses {
		if release.Status == s {
			return nil
		}
	}
	return fmt.Errorf("%w: unexpected release status %s", ErrStaleGeneration, release.Status)
}

func failReleaseIfPendingOrPreparing(ctx context.Context, db *gorm.DB, releaseID, reason string) error {
	return db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var rel domain.AppRelease
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&rel, "id = ?", releaseID).Error; err != nil {
			return err
		}
		if rel.Status != domain.ReleaseStatusPending && rel.Status != domain.ReleaseStatusRollbackPending && rel.Status != domain.ReleaseStatusPreparing {
			return nil
		}
		now := dbNow(tx)
		if err := tx.Model(&domain.AppRelease{}).Where("id = ?", rel.ID).Updates(map[string]any{
			"status":     domain.ReleaseStatusFailed,
			"error":      reason,
			"revision":   rel.Revision + 1,
			"updated_at": now,
		}).Error; err != nil {
			return err
		}
		if rel.OperationID != "" {
			_ = tx.Model(&domain.Operation{}).Where("id = ?", rel.OperationID).Updates(map[string]any{
				"status":     "failed",
				"stage":      domain.ReleaseStatusFailed,
				"error":      reason,
				"updated_at": now,
			}).Error
		}
		var env domain.Environment
		if err := tx.First(&env, "id = ?", rel.EnvironmentID).Error; err == nil {
			return application.ReleasePinForAppRelease(tx, env.ProjectID, rel.ID, env.CurrentReleaseID)
		}
		return nil
	})
}

func failRelease(ctx context.Context, db *gorm.DB, envID, releaseID, failedResourceID, reason string) error {
	return db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var rel domain.AppRelease
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&rel, "id = ?", releaseID).Error; err != nil {
			return err
		}
		var env domain.Environment
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&env, "id = ?", envID).Error; err != nil {
			return err
		}
		now := dbNow(tx)
		if err := tx.Model(&domain.AppRelease{}).Where("id = ?", rel.ID).Updates(map[string]any{
			"status":     domain.ReleaseStatusFailed,
			"error":      reason,
			"revision":   rel.Revision + 1,
			"updated_at": now,
		}).Error; err != nil {
			return err
		}
		if failedResourceID != "" {
			_ = tx.Model(&domain.ReleaseResource{}).Where("id = ?", failedResourceID).Updates(map[string]any{
				"status":     domain.ReleaseResourceFailed,
				"updated_at": now,
			}).Error
		} else {
			_ = tx.Model(&domain.ReleaseResource{}).Where("release_id = ? AND status IN ?", rel.ID, []string{domain.ReleaseResourcePlanned, domain.ReleaseResourceApplied}).Updates(map[string]any{
				"status":     domain.ReleaseResourceFailed,
				"updated_at": now,
			}).Error
		}
		if rel.OperationID != "" {
			_ = tx.Model(&domain.Operation{}).Where("id = ?", rel.OperationID).Updates(map[string]any{
				"status":     "failed",
				"stage":      domain.ReleaseStatusFailed,
				"error":      reason,
				"updated_at": now,
			}).Error
		}
		updates := map[string]any{
			"revision":   env.Revision + 1,
			"updated_at": now,
		}
		if env.ActiveOperationID == rel.OperationID {
			updates["active_operation_id"] = ""
		}
		if env.DesiredReleaseID == rel.ID {
			updates["desired_release_id"] = env.CurrentReleaseID
		}
		if err := tx.Model(&domain.Environment{}).Where("id = ?", env.ID).Updates(updates).Error; err != nil {
			return err
		}
		return application.ReleasePinForAppRelease(tx, env.ProjectID, rel.ID, env.CurrentReleaseID)
	})
}

func freezeUnknownRelease(ctx context.Context, db *gorm.DB, envID, releaseID, unknownResourceID, reason string) error {
	return db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var rel domain.AppRelease
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&rel, "id = ?", releaseID).Error; err != nil {
			return err
		}
		var env domain.Environment
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&env, "id = ?", envID).Error; err != nil {
			return err
		}
		now := dbNow(tx)
		if err := tx.Model(&domain.AppRelease{}).Where("id = ?", rel.ID).Updates(map[string]any{
			"status":     domain.ReleaseStatusUnknown,
			"error":      reason,
			"revision":   rel.Revision + 1,
			"updated_at": now,
		}).Error; err != nil {
			return err
		}
		if unknownResourceID != "" {
			_ = tx.Model(&domain.ReleaseResource{}).Where("id = ?", unknownResourceID).Updates(map[string]any{
				"status":     domain.ReleaseResourceUnknown,
				"updated_at": now,
			}).Error
		} else {
			_ = tx.Model(&domain.ReleaseResource{}).Where("release_id = ?", rel.ID).Updates(map[string]any{
				"status":     domain.ReleaseResourceUnknown,
				"updated_at": now,
			}).Error
		}
		if rel.OperationID != "" {
			_ = tx.Model(&domain.Operation{}).Where("id = ?", rel.OperationID).Updates(map[string]any{
				"status":     "unknown",
				"stage":      domain.ReleaseStatusApplying,
				"error":      reason,
				"updated_at": now,
			}).Error
		}
		// Freeze environment as unknown_frozen and NEVER advance current_release_id.
		return tx.Model(&domain.Environment{}).Where("id = ?", env.ID).Updates(map[string]any{
			"status":     domain.EnvStatusUnknownFrozen,
			"revision":   env.Revision + 1,
			"updated_at": now,
		}).Error
	})
}

func dbNow(tx *gorm.DB) time.Time {
	if tx.Dialector.Name() == "sqlite" {
		var raw string
		if err := tx.Raw("SELECT strftime('%Y-%m-%dT%H:%M:%fZ','now')").Scan(&raw).Error; err == nil {
			if parsed, perr := time.Parse(time.RFC3339Nano, raw); perr == nil {
				return parsed
			}
		}
	} else {
		var now time.Time
		if err := tx.Raw("SELECT clock_timestamp()").Scan(&now).Error; err == nil {
			return now.UTC()
		}
	}
	return time.Now().UTC()
}
