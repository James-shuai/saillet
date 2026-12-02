package application

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"saillet/internal/domain"
)

var (
	ErrReleaseNotFound     = errors.New("release resource not found")
	ErrReleaseForbidden    = errors.New("release action forbidden")
	ErrReleaseValidation   = errors.New("release validation failed")
	ErrReleaseConflict     = errors.New("release state or ownership conflict")
	ErrSecretVaultRequired = errors.New("secret vault is unavailable")

	appSlugPattern       = regexp.MustCompile(`^[a-z][a-z0-9-]{1,47}$`)
	envNamePattern       = regexp.MustCompile(`^[a-z][a-z0-9-]{0,63}$`)
	versionedNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)
)

const (
	maxConfigJSONBytes = 64 * 1024
	maxSecretJSONBytes = 32 * 1024
	maxManifestBytes   = 64 * 1024
)

// ReleaseError pairs a machine-readable error code with a sentinel error.
type ReleaseError struct {
	Code    string
	Message string
	Err     error
}

func (e *ReleaseError) Error() string {
	if e.Message != "" {
		return e.Message
	}
	if e.Err != nil {
		return e.Err.Error()
	}
	return e.Code
}

func (e *ReleaseError) Unwrap() error { return e.Err }

func relErr(err error, code, msg string) error {
	return &ReleaseError{Code: code, Message: msg, Err: err}
}

// EnvironmentClusterKey returns the ownership cluster coordinate for an environment.
func EnvironmentClusterKey(env domain.Environment) string {
	if env.TargetKind == "docker" && strings.TrimSpace(env.ClusterID) == "" {
		return "docker:" + strings.TrimSpace(env.DockerNodeID)
	}
	return strings.TrimSpace(env.ClusterID)
}

func validateReleaseShortText(value, field string, maxLen int, allowSpace bool) error {
	if len(value) > maxLen || !utf8.ValidString(value) {
		return relErr(ErrReleaseValidation, "VALIDATION_FAILED", fmt.Sprintf("%s length or encoding is invalid", field))
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return relErr(ErrReleaseValidation, "VALIDATION_FAILED", fmt.Sprintf("%s must not contain control characters", field))
		}
		if !allowSpace && unicode.IsSpace(r) {
			return relErr(ErrReleaseValidation, "VALIDATION_FAILED", fmt.Sprintf("%s must not contain whitespace", field))
		}
	}
	return nil
}

func canonicalizeJSONObject(raw json.RawMessage, allowEmpty bool, maxBytes int) (string, map[string]any, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		if !allowEmpty {
			return "", nil, relErr(ErrReleaseValidation, "VALIDATION_FAILED", "json object payload is required")
		}
		return "{}", map[string]any{}, nil
	}
	if len(trimmed) > maxBytes {
		return "", nil, relErr(ErrReleaseValidation, "VALIDATION_FAILED", "json payload exceeds maximum size")
	}
	var obj map[string]any
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&obj); err != nil || obj == nil {
		return "", nil, relErr(ErrReleaseValidation, "VALIDATION_FAILED", "payload must be a valid JSON object")
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return "", nil, relErr(ErrReleaseValidation, "VALIDATION_FAILED", "payload must contain a single JSON object")
	}
	if !allowEmpty && len(obj) == 0 {
		return "", nil, relErr(ErrReleaseValidation, "VALIDATION_FAILED", "json object must not be empty")
	}
	canonical, err := json.Marshal(obj)
	if err != nil {
		return "", nil, err
	}
	return string(canonical), obj, nil
}

// CreateApplicationInput defines parameters for creating an Application.
type CreateApplicationInput struct {
	ProjectID                   string `json:"project_id"`
	TeamID                      string `json:"team_id"`
	Name                        string `json:"name"`
	Slug                        string `json:"slug"`
	Description                 string `json:"description"`
	DefaultRegistryRepositoryID string `json:"default_registry_repository_id"`
	DefaultImageTag             string `json:"default_image_tag"`
}

func validateApplicationImageDefaults(tx *gorm.DB, projectID, repoID, tag string) (string, string, error) {
	repoID = strings.TrimSpace(repoID)
	tag = strings.TrimSpace(tag)
	if repoID != "" {
		var rCount int64
		if err := tx.Model(&domain.RegistryRepository{}).Where("id = ? AND project_id = ?", repoID, projectID).Count(&rCount).Error; err != nil {
			return "", "", err
		}
		if rCount != 1 {
			return "", "", relErr(ErrReleaseNotFound, "NOT_FOUND", "default registry repository not found in project")
		}
	}
	if tag != "" && !IsValidOCITag(tag) {
		return "", "", relErr(ErrReleaseValidation, "VALIDATION_FAILED", "default_image_tag is not a valid OCI tag")
	}
	return repoID, tag, nil
}

// CreateApplication validates and creates an application scoped to a project and team.
func CreateApplication(tx *gorm.DB, in CreateApplicationInput) (domain.Application, error) {
	in.ProjectID = strings.TrimSpace(in.ProjectID)
	in.TeamID = strings.TrimSpace(in.TeamID)
	in.Name = strings.TrimSpace(in.Name)
	in.Slug = strings.TrimSpace(in.Slug)

	var pCount int64
	if err := tx.Model(&domain.Project{}).Where("id = ?", in.ProjectID).Count(&pCount).Error; err != nil {
		return domain.Application{}, err
	}
	if pCount != 1 {
		return domain.Application{}, relErr(ErrReleaseNotFound, "NOT_FOUND", "project not found")
	}
	if in.Name == "" || len(in.Name) > 100 || !utf8.ValidString(in.Name) {
		return domain.Application{}, relErr(ErrReleaseValidation, "VALIDATION_FAILED", "application name must be 1 to 100 characters")
	}
	if err := validateReleaseShortText(in.Name, "name", 100, true); err != nil {
		return domain.Application{}, err
	}
	if !appSlugPattern.MatchString(in.Slug) {
		return domain.Application{}, relErr(ErrReleaseValidation, "VALIDATION_FAILED", "slug must match ^[a-z][a-z0-9-]{1,47}$")
	}
	if len(in.Description) > 1000 || !utf8.ValidString(in.Description) {
		return domain.Application{}, relErr(ErrReleaseValidation, "VALIDATION_FAILED", "description must not exceed 1000 characters")
	}
	defRepoID, defTag, err := validateApplicationImageDefaults(tx, in.ProjectID, in.DefaultRegistryRepositoryID, in.DefaultImageTag)
	if err != nil {
		return domain.Application{}, err
	}

	var team domain.Team
	if in.TeamID == "" {
		if err := tx.Where("project_id = ?", in.ProjectID).Order("id").First(&team).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return domain.Application{}, relErr(ErrReleaseValidation, "VALIDATION_FAILED", "project has no team available")
			}
			return domain.Application{}, err
		}
		in.TeamID = team.ID
	} else {
		if err := tx.First(&team, "id = ? AND project_id = ?", in.TeamID, in.ProjectID).Error; err != nil {
			return domain.Application{}, relErr(ErrReleaseValidation, "VALIDATION_FAILED", "team not found in project")
		}
	}

	var dupCount int64
	if err := tx.Model(&domain.Application{}).Where("project_id = ? AND slug = ?", in.ProjectID, in.Slug).Count(&dupCount).Error; err != nil {
		return domain.Application{}, err
	}
	if dupCount > 0 {
		return domain.Application{}, relErr(ErrReleaseConflict, "ALREADY_EXISTS", "application slug already exists in project")
	}

	now, err := pipelineDBNow(tx)
	if err != nil {
		return domain.Application{}, err
	}
	app := domain.Application{
		ID:                          uuid.NewString(),
		ProjectID:                   in.ProjectID,
		TeamID:                      in.TeamID,
		Name:                        in.Name,
		Slug:                        in.Slug,
		Description:                 in.Description,
		DefaultRegistryRepositoryID: defRepoID,
		DefaultImageTag:             defTag,
		Revision:                    1,
		CreatedAt:                   now,
	}
	if err := tx.Create(&app).Error; err != nil {
		return domain.Application{}, err
	}
	return app, nil
}

// UpdateApplicationInput defines editable application metadata and default image bindings.
type UpdateApplicationInput struct {
	ProjectID                   string  `json:"project_id"`
	ApplicationID               string  `json:"application_id"`
	Name                        *string `json:"name,omitempty"`
	Description                 *string `json:"description,omitempty"`
	DefaultRegistryRepositoryID *string `json:"default_registry_repository_id,omitempty"`
	DefaultImageTag             *string `json:"default_image_tag,omitempty"`
}

// UpdateApplication updates application metadata and default OCI image repository/tag bindings.
func UpdateApplication(tx *gorm.DB, in UpdateApplicationInput) (domain.Application, error) {
	var app domain.Application
	if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&app, "id = ? AND project_id = ?", in.ApplicationID, in.ProjectID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return domain.Application{}, relErr(ErrReleaseNotFound, "NOT_FOUND", "application not found")
		}
		return domain.Application{}, err
	}
	if in.Name != nil {
		name := strings.TrimSpace(*in.Name)
		if name == "" || len(name) > 100 || !utf8.ValidString(name) {
			return domain.Application{}, relErr(ErrReleaseValidation, "VALIDATION_FAILED", "application name must be 1 to 100 characters")
		}
		if err := validateReleaseShortText(name, "name", 100, true); err != nil {
			return domain.Application{}, err
		}
		app.Name = name
	}
	if in.Description != nil {
		desc := strings.TrimSpace(*in.Description)
		if len(desc) > 1000 || !utf8.ValidString(desc) {
			return domain.Application{}, relErr(ErrReleaseValidation, "VALIDATION_FAILED", "description must not exceed 1000 characters")
		}
		app.Description = desc
	}
	nextRepo := app.DefaultRegistryRepositoryID
	if in.DefaultRegistryRepositoryID != nil {
		nextRepo = *in.DefaultRegistryRepositoryID
	}
	nextTag := app.DefaultImageTag
	if in.DefaultImageTag != nil {
		nextTag = *in.DefaultImageTag
	}
	defRepo, defTag, err := validateApplicationImageDefaults(tx, app.ProjectID, nextRepo, nextTag)
	if err != nil {
		return domain.Application{}, err
	}
	app.DefaultRegistryRepositoryID = defRepo
	app.DefaultImageTag = defTag
	app.Revision++
	if err := tx.Model(&domain.Application{}).Where("id = ?", app.ID).Updates(map[string]any{
		"name":                           app.Name,
		"description":                    app.Description,
		"default_registry_repository_id": app.DefaultRegistryRepositoryID,
		"default_image_tag":              app.DefaultImageTag,
		"revision":                       app.Revision,
	}).Error; err != nil {
		return domain.Application{}, err
	}
	return app, nil
}

// DeleteApplication deletes an application and its non-active environments/releases.
func DeleteApplication(tx *gorm.DB, projectID, appID string) error {
	var app domain.Application
	if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&app, "id = ? AND project_id = ?", appID, projectID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return relErr(ErrReleaseNotFound, "NOT_FOUND", "application not found")
		}
		return err
	}
	var envs []domain.Environment
	if err := tx.Where("application_id = ?", app.ID).Find(&envs).Error; err != nil {
		return err
	}
	envIDs := make([]string, 0, len(envs))
	for _, e := range envs {
		if e.ActiveOperationID != "" {
			return relErr(ErrReleaseConflict, "RELEASE_IN_PROGRESS", "application environment has an active release operation")
		}
		envIDs = append(envIDs, e.ID)
	}
	var relIDs []string
	if len(envIDs) > 0 {
		_ = tx.Model(&domain.AppRelease{}).Where("environment_id IN ?", envIDs).Pluck("id", &relIDs).Error
		var inProg int64
		if err := tx.Model(&domain.AppRelease{}).Where("environment_id IN ? AND status IN ?", envIDs, []string{
			domain.ReleaseStatusPending, domain.ReleaseStatusPreparing, domain.ReleaseStatusApplying,
			domain.ReleaseStatusVerifying, domain.ReleaseStatusRollbackPending,
		}).Count(&inProg).Error; err != nil {
			return err
		}
		if inProg > 0 {
			return relErr(ErrReleaseConflict, "RELEASE_IN_PROGRESS", "application still has in-progress releases")
		}
		if len(relIDs) > 0 {
			_ = tx.Where("source_kind = ? AND source_id IN ?", "release", relIDs).Delete(&domain.ArtifactPin{}).Error
			_ = tx.Where("release_id IN ?", relIDs).Delete(&domain.ReleaseResource{}).Error
		}
		_ = tx.Where("environment_id IN ?", envIDs).Delete(&domain.ResourceOwnership{}).Error
		_ = tx.Where("source_environment_id IN ?", envIDs).Delete(&domain.ResourceReference{}).Error
		_ = tx.Where("environment_id IN ?", envIDs).Delete(&domain.EnvironmentPermission{}).Error
		_ = tx.Where("environment_id IN ?", envIDs).Delete(&domain.AppRelease{}).Error
		_ = tx.Where("id IN ?", envIDs).Delete(&domain.Environment{}).Error
	}
	return tx.Where("id = ?", app.ID).Delete(&domain.Application{}).Error
}

// EnvironmentPermissionInput configures deploy/approve/rollback permissions on an environment.
type EnvironmentPermissionInput struct {
	SubjectType string `json:"subject_type"`
	SubjectID   string `json:"subject_id"`
	CanDeploy   bool   `json:"can_deploy"`
	CanApprove  bool   `json:"can_approve"`
	CanRollback bool   `json:"can_rollback"`
}

// CreateEnvironmentInput defines parameters for creating a deployment environment.
type CreateEnvironmentInput struct {
	ApplicationID   string                       `json:"application_id"`
	TeamID          string                       `json:"team_id"`
	Name            string                       `json:"name"`
	TargetKind      string                       `json:"target_kind"`
	ClusterID       string                       `json:"cluster_id"`
	Namespace       string                       `json:"namespace"`
	DockerNodeID    string                       `json:"docker_node_id"`
	DeployStrategy  string                       `json:"deploy_strategy"`
	RequireApproval bool                         `json:"require_approval"`
	Permissions     []EnvironmentPermissionInput `json:"permissions,omitempty"`
}

// CreateEnvironment creates an environment under an application and optional permission rules.
func CreateEnvironment(tx *gorm.DB, in CreateEnvironmentInput) (domain.Environment, error) {
	in.ApplicationID = strings.TrimSpace(in.ApplicationID)
	in.TeamID = strings.TrimSpace(in.TeamID)
	in.Name = strings.TrimSpace(in.Name)
	in.TargetKind = strings.TrimSpace(in.TargetKind)
	in.ClusterID = strings.TrimSpace(in.ClusterID)
	in.Namespace = strings.TrimSpace(in.Namespace)
	in.DockerNodeID = strings.TrimSpace(in.DockerNodeID)
	in.DeployStrategy = strings.TrimSpace(in.DeployStrategy)

	var app domain.Application
	if err := tx.First(&app, "id = ?", in.ApplicationID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return domain.Environment{}, relErr(ErrReleaseNotFound, "NOT_FOUND", "application not found")
		}
		return domain.Environment{}, err
	}
	if !envNamePattern.MatchString(in.Name) {
		return domain.Environment{}, relErr(ErrReleaseValidation, "VALIDATION_FAILED", "environment name must match ^[a-z][a-z0-9-]{0,63}$")
	}
	if in.TargetKind != "docker" && in.TargetKind != "kubernetes" {
		return domain.Environment{}, relErr(ErrReleaseValidation, "VALIDATION_FAILED", "target_kind must be docker or kubernetes")
	}
	if in.DeployStrategy == "" {
		in.DeployStrategy = "rolling"
	}
	switch in.DeployStrategy {
	case "rolling", "recreate", "traefik_canary":
	default:
		return domain.Environment{}, relErr(ErrReleaseValidation, "VALIDATION_FAILED", "deploy_strategy must be rolling, recreate, or traefik_canary")
	}
	if in.TargetKind == "kubernetes" {
		if in.ClusterID == "" || in.Namespace == "" {
			return domain.Environment{}, relErr(ErrReleaseValidation, "VALIDATION_FAILED", "kubernetes environment requires cluster_id and namespace")
		}
		if err := validateReleaseShortText(in.ClusterID, "cluster_id", 128, false); err != nil {
			return domain.Environment{}, err
		}
		if err := validateReleaseShortText(in.Namespace, "namespace", 128, false); err != nil {
			return domain.Environment{}, err
		}
	} else {
		if in.DockerNodeID == "" {
			return domain.Environment{}, relErr(ErrReleaseValidation, "VALIDATION_FAILED", "docker environment requires docker_node_id")
		}
		if err := validateReleaseShortText(in.DockerNodeID, "docker_node_id", 128, false); err != nil {
			return domain.Environment{}, err
		}
		if in.ClusterID != "" {
			if err := validateReleaseShortText(in.ClusterID, "cluster_id", 128, false); err != nil {
				return domain.Environment{}, err
			}
		}
	}

	teamID := app.TeamID
	if in.TeamID != "" {
		var team domain.Team
		if err := tx.First(&team, "id = ? AND project_id = ?", in.TeamID, app.ProjectID).Error; err != nil {
			return domain.Environment{}, relErr(ErrReleaseValidation, "VALIDATION_FAILED", "team not found in project")
		}
		teamID = team.ID
	}

	var dupCount int64
	if err := tx.Model(&domain.Environment{}).Where("application_id = ? AND name = ?", app.ID, in.Name).Count(&dupCount).Error; err != nil {
		return domain.Environment{}, err
	}
	if dupCount > 0 {
		return domain.Environment{}, relErr(ErrReleaseConflict, "ALREADY_EXISTS", "environment name already exists in application")
	}

	now, err := pipelineDBNow(tx)
	if err != nil {
		return domain.Environment{}, err
	}
	env := domain.Environment{
		ID:              uuid.NewString(),
		ProjectID:       app.ProjectID,
		ApplicationID:   app.ID,
		TeamID:          teamID,
		Name:            in.Name,
		TargetKind:      in.TargetKind,
		ClusterID:       in.ClusterID,
		Namespace:       in.Namespace,
		DockerNodeID:    in.DockerNodeID,
		DeployStrategy:  in.DeployStrategy,
		RequireApproval: false,
		NextGeneration:  1,
		Status:          domain.EnvStatusReady,
		Revision:        1,
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	if err := tx.Create(&env).Error; err != nil {
		return domain.Environment{}, err
	}
	if len(in.Permissions) > 0 {
		if _, err := SetEnvironmentPermissions(tx, env.ID, in.Permissions); err != nil {
			return domain.Environment{}, err
		}
	}
	return env, nil
}

// SetEnvironmentPermissions validates and replaces environment-level permission rules.
func SetEnvironmentPermissions(tx *gorm.DB, envID string, perms []EnvironmentPermissionInput) ([]domain.EnvironmentPermission, error) {
	var env domain.Environment
	if err := tx.First(&env, "id = ?", envID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, relErr(ErrReleaseNotFound, "NOT_FOUND", "environment not found")
		}
		return nil, err
	}
	if err := tx.Where("environment_id = ?", env.ID).Delete(&domain.EnvironmentPermission{}).Error; err != nil {
		return nil, err
	}
	seen := make(map[string]bool, len(perms))
	out := make([]domain.EnvironmentPermission, 0, len(perms))
	for _, p := range perms {
		p.SubjectType = strings.TrimSpace(p.SubjectType)
		p.SubjectID = strings.TrimSpace(p.SubjectID)
		if p.SubjectID == "" {
			return nil, relErr(ErrReleaseValidation, "VALIDATION_FAILED", "permission subject_id is required")
		}
		switch p.SubjectType {
		case "user":
			var count int64
			if err := tx.Model(&domain.User{}).Where("id = ?", p.SubjectID).Count(&count).Error; err != nil {
				return nil, err
			}
			if count != 1 {
				return nil, relErr(ErrReleaseValidation, "VALIDATION_FAILED", "permission user not found")
			}
		case "role":
			switch p.SubjectID {
			case "project_owner", "maintainer", "developer", "reporter":
			default:
				return nil, relErr(ErrReleaseValidation, "VALIDATION_FAILED", "invalid permission role")
			}
		case "team":
			var count int64
			if err := tx.Model(&domain.Team{}).Where("id = ? AND project_id = ?", p.SubjectID, env.ProjectID).Count(&count).Error; err != nil {
				return nil, err
			}
			if count != 1 {
				return nil, relErr(ErrReleaseValidation, "VALIDATION_FAILED", "permission team not found in project")
			}
		default:
			return nil, relErr(ErrReleaseValidation, "VALIDATION_FAILED", "subject_type must be user, role, or team")
		}
		key := p.SubjectType + ":" + p.SubjectID
		if seen[key] {
			return nil, relErr(ErrReleaseValidation, "VALIDATION_FAILED", "duplicate environment permission subject")
		}
		seen[key] = true
		row := domain.EnvironmentPermission{
			ID:            uuid.NewString(),
			EnvironmentID: env.ID,
			SubjectType:   p.SubjectType,
			SubjectID:     p.SubjectID,
			CanDeploy:     p.CanDeploy,
			CanApprove:    p.CanApprove,
			CanRollback:   p.CanRollback,
		}
		if err := tx.Create(&row).Error; err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, nil
}

// CreateConfigVersionInput defines parameters for creating an immutable config version.
type CreateConfigVersionInput struct {
	ProjectID string          `json:"project_id"`
	Name      string          `json:"name"`
	Data      json.RawMessage `json:"data"`
	CreatedBy string          `json:"created_by"`
}

// CreateConfigVersion creates a new immutable version of a named configuration in a project.
func CreateConfigVersion(tx *gorm.DB, in CreateConfigVersionInput) (domain.ConfigVersion, error) {
	in.ProjectID = strings.TrimSpace(in.ProjectID)
	in.Name = strings.TrimSpace(in.Name)
	in.CreatedBy = strings.TrimSpace(in.CreatedBy)

	var pCount int64
	if err := tx.Model(&domain.Project{}).Where("id = ?", in.ProjectID).Count(&pCount).Error; err != nil {
		return domain.ConfigVersion{}, err
	}
	if pCount != 1 {
		return domain.ConfigVersion{}, relErr(ErrReleaseNotFound, "NOT_FOUND", "project not found")
	}
	if err := ensureActiveReleaseActor(tx, in.CreatedBy); err != nil {
		return domain.ConfigVersion{}, err
	}
	if !versionedNamePattern.MatchString(in.Name) {
		return domain.ConfigVersion{}, relErr(ErrReleaseValidation, "VALIDATION_FAILED", "config name must be 1 to 100 valid identifier characters")
	}
	canonical, _, err := canonicalizeJSONObject(in.Data, true, maxConfigJSONBytes)
	if err != nil {
		return domain.ConfigVersion{}, err
	}
	var maxVer int64
	if err := tx.Model(&domain.ConfigVersion{}).
		Where("project_id = ? AND name = ?", in.ProjectID, in.Name).
		Select("COALESCE(MAX(version), 0)").
		Scan(&maxVer).Error; err != nil {
		return domain.ConfigVersion{}, err
	}
	now, err := pipelineDBNow(tx)
	if err != nil {
		return domain.ConfigVersion{}, err
	}
	cv := domain.ConfigVersion{
		ID:          uuid.NewString(),
		ProjectID:   in.ProjectID,
		Name:        in.Name,
		Version:     maxVer + 1,
		DataJSON:    canonical,
		ContentHash: Hash(canonical),
		CreatedBy:   in.CreatedBy,
		CreatedAt:   now,
	}
	if err := tx.Create(&cv).Error; err != nil {
		return domain.ConfigVersion{}, err
	}
	return cv, nil
}

// CreateSecretVersionInput defines parameters for creating an encrypted immutable secret version.
type CreateSecretVersionInput struct {
	ProjectID string          `json:"project_id"`
	Name      string          `json:"name"`
	Data      json.RawMessage `json:"data"`
	CreatedBy string          `json:"created_by"`
}

// CreateSecretVersion encrypts JSON secret data with AES-256-GCM AAD bound to
// (project_id, secret_id, "secret_version", version) and persists only ciphertext and metadata.
func CreateSecretVersion(tx *gorm.DB, vault *SecretKeyring, in CreateSecretVersionInput) (domain.SecretVersion, error) {
	if vault == nil {
		return domain.SecretVersion{}, relErr(ErrSecretVaultRequired, "SECRET_VAULT_UNAVAILABLE", "secret keyring is not configured")
	}
	in.ProjectID = strings.TrimSpace(in.ProjectID)
	in.Name = strings.TrimSpace(in.Name)
	in.CreatedBy = strings.TrimSpace(in.CreatedBy)

	var pCount int64
	if err := tx.Model(&domain.Project{}).Where("id = ?", in.ProjectID).Count(&pCount).Error; err != nil {
		return domain.SecretVersion{}, err
	}
	if pCount != 1 {
		return domain.SecretVersion{}, relErr(ErrReleaseNotFound, "NOT_FOUND", "project not found")
	}
	if err := ensureActiveReleaseActor(tx, in.CreatedBy); err != nil {
		return domain.SecretVersion{}, err
	}
	if !versionedNamePattern.MatchString(in.Name) {
		return domain.SecretVersion{}, relErr(ErrReleaseValidation, "VALIDATION_FAILED", "secret name must be 1 to 100 valid identifier characters")
	}
	canonical, _, err := canonicalizeJSONObject(in.Data, false, maxSecretJSONBytes)
	if err != nil {
		return domain.SecretVersion{}, err
	}

	var maxVer int64
	if err := tx.Model(&domain.SecretVersion{}).
		Where("project_id = ? AND name = ?", in.ProjectID, in.Name).
		Select("COALESCE(MAX(version), 0)").
		Scan(&maxVer).Error; err != nil {
		return domain.SecretVersion{}, err
	}
	nextVer := maxVer + 1
	secretID := uuid.NewString()
	envelope, err := vault.Seal(in.ProjectID, secretID, "secret_version", nextVer, SecretValue{Secret: canonical})
	if err != nil {
		return domain.SecretVersion{}, relErr(ErrSecretVaultRequired, "SECRET_VAULT_UNAVAILABLE", "failed to encrypt secret version")
	}
	now, err := pipelineDBNow(tx)
	if err != nil {
		return domain.SecretVersion{}, err
	}
	sv := domain.SecretVersion{
		ID:          secretID,
		ProjectID:   in.ProjectID,
		Name:        in.Name,
		Version:     nextVer,
		KeyVersion:  envelope.KeyVersion,
		Nonce:       envelope.Nonce,
		Ciphertext:  envelope.Ciphertext,
		ContentHash: Hash(canonical),
		HasSecret:   true,
		CreatedBy:   in.CreatedBy,
		CreatedAt:   now,
	}
	if err := tx.Create(&sv).Error; err != nil {
		return domain.SecretVersion{}, err
	}
	return sv, nil
}

// OpenSecretVersion decrypts a SecretVersion using its bound AAD.
func OpenSecretVersion(vault *SecretKeyring, sv domain.SecretVersion) (string, error) {
	if vault == nil {
		return "", relErr(ErrSecretVaultRequired, "SECRET_VAULT_UNAVAILABLE", "secret keyring is not configured")
	}
	val, err := vault.Open(sv.ProjectID, sv.ID, "secret_version", sv.Version, SecretEnvelope{
		KeyVersion: sv.KeyVersion,
		Nonce:      sv.Nonce,
		Ciphertext: sv.Ciphertext,
	})
	if err != nil {
		return "", relErr(ErrSecretVaultRequired, "SECRET_UNAVAILABLE", "secret version cannot be decrypted")
	}
	return val.Secret, nil
}

// DeleteConfigOrSecretVersion deletes a config_version or secret_version unless it is
// referenced by any environment's desired_release_id or current_release_id or an active release.
func DeleteConfigOrSecretVersion(tx *gorm.DB, projectID, kind, id, actorID string) error {
	projectID = strings.TrimSpace(projectID)
	kind = strings.TrimSpace(kind)
	id = strings.TrimSpace(id)
	actorID = strings.TrimSpace(actorID)

	if kind != "config_version" && kind != "secret_version" {
		return relErr(ErrReleaseValidation, "VALIDATION_FAILED", "kind must be config_version or secret_version")
	}
	if err := ensureActiveReleaseActor(tx, actorID); err != nil {
		return err
	}

	var col string
	if kind == "config_version" {
		var cv domain.ConfigVersion
		if err := tx.First(&cv, "id = ? AND project_id = ?", id, projectID).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return relErr(ErrReleaseNotFound, "NOT_FOUND", "config version not found")
			}
			return err
		}
		col = "config_version_id"
	} else {
		var sv domain.SecretVersion
		if err := tx.First(&sv, "id = ? AND project_id = ?", id, projectID).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return relErr(ErrReleaseNotFound, "NOT_FOUND", "secret version not found")
			}
			return err
		}
		col = "secret_version_id"
	}

	var activeRefCount int64
	if err := tx.Model(&domain.AppRelease{}).
		Where(col+" = ? AND project_id = ?", id, projectID).
		Where(
			"id IN (SELECT desired_release_id FROM environments WHERE project_id = ? AND desired_release_id <> '') OR "+
				"id IN (SELECT current_release_id FROM environments WHERE project_id = ? AND current_release_id <> '') OR "+
				"status IN ?",
			projectID,
			projectID,
			[]string{
				domain.ReleaseStatusPending,
				domain.ReleaseStatusPreparing,
				domain.ReleaseStatusApplying,
				domain.ReleaseStatusVerifying,
				domain.ReleaseStatusRollbackPending,
				domain.ReleaseStatusUnknown,
			},
		).
		Count(&activeRefCount).Error; err != nil {
		return err
	}
	if activeRefCount > 0 {
		return relErr(ErrReleaseConflict, "RESOURCE_IN_USE", "version is referenced by an active desired or current release")
	}

	if err := tx.Where("project_id = ? AND target_kind = ? AND target_id = ?", projectID, kind, id).
		Delete(&domain.ResourceReference{}).Error; err != nil {
		return err
	}
	if kind == "config_version" {
		return tx.Delete(&domain.ConfigVersion{}, "id = ? AND project_id = ?", id, projectID).Error
	}
	return tx.Delete(&domain.SecretVersion{}, "id = ? AND project_id = ?", id, projectID).Error
}

func ensureActiveReleaseActor(tx *gorm.DB, actorID string) error {
	if strings.TrimSpace(actorID) == "" {
		return relErr(ErrReleaseForbidden, "FORBIDDEN", "actor is required")
	}
	var count int64
	if err := tx.Model(&domain.User{}).Where("id = ? AND status = ?", actorID, "active").Count(&count).Error; err != nil {
		return err
	}
	if count != 1 {
		return relErr(ErrReleaseForbidden, "FORBIDDEN", "actor is not active")
	}
	return nil
}

// AuthorizeEnvironmentAction verifies project membership so system admins and any active project member can manage releases.
func AuthorizeEnvironmentAction(tx *gorm.DB, env domain.Environment, actorID, action string) error {
	switch action {
	case "deploy", "approve", "rollback":
	default:
		return relErr(ErrReleaseForbidden, "FORBIDDEN", "unsupported environment action")
	}
	var actor domain.User
	if err := tx.First(&actor, "id = ? AND status = ?", strings.TrimSpace(actorID), "active").Error; err != nil {
		return relErr(ErrReleaseForbidden, "FORBIDDEN", "actor is not active")
	}
	enforcer, err := NewEnforcer()
	if err != nil {
		return err
	}
	if actor.Role == "system_admin" && Allowed(tx, enforcer, actor, env.ProjectID, "deploy") {
		return nil
	}
	var pm domain.ProjectMember
	if err := tx.First(&pm, "project_id = ? AND user_id = ?", env.ProjectID, actor.ID).Error; err != nil {
		return relErr(ErrReleaseForbidden, "FORBIDDEN", "actor is not a member of the project")
	}
	if !Allowed(tx, enforcer, actor, env.ProjectID, "deploy") {
		return relErr(ErrReleaseForbidden, "FORBIDDEN", "project member lacks permission to "+action)
	}
	return nil
}

// ReleaseResourceSpec describes a target workload/service resource in a release manifest.
type ReleaseResourceSpec struct {
	APIGroup     string `json:"api_group"`
	ResourceKind string `json:"resource_kind"`
	Namespace    string `json:"namespace"`
	Name         string `json:"name"`
}

// BuildReleaseManifest normalizes a release manifest and its concrete target resources.
func BuildReleaseManifest(app domain.Application, env domain.Environment, rawManifest json.RawMessage, resources []ReleaseResourceSpec) (string, []ReleaseResourceSpec, error) {
	canonical, obj, err := canonicalizeJSONObject(rawManifest, true, maxManifestBytes)
	if err != nil {
		return "", nil, err
	}
	if len(resources) == 0 {
		if rawRes, ok := obj["resources"]; ok && rawRes != nil {
			resBytes, err := json.Marshal(rawRes)
			if err != nil {
				return "", nil, relErr(ErrReleaseValidation, "VALIDATION_FAILED", "manifest resources are invalid")
			}
			if err := json.Unmarshal(resBytes, &resources); err != nil {
				return "", nil, relErr(ErrReleaseValidation, "VALIDATION_FAILED", "manifest resources must be an array of resource descriptors")
			}
		}
	}
	if len(resources) == 0 {
		defaultKind := "Deployment"
		defaultGroup := "apps"
		defaultNS := env.Namespace
		if env.TargetKind == "docker" {
			defaultKind = "Container"
			defaultGroup = ""
			defaultNS = ""
		}
		resources = []ReleaseResourceSpec{{
			APIGroup:     defaultGroup,
			ResourceKind: defaultKind,
			Namespace:    defaultNS,
			Name:         app.Slug + "-" + env.Name,
		}}
	}
	if len(resources) > 64 {
		return "", nil, relErr(ErrReleaseValidation, "VALIDATION_FAILED", "release cannot exceed 64 target resources")
	}

	seen := make(map[string]bool, len(resources))
	normalized := make([]ReleaseResourceSpec, 0, len(resources))
	for _, r := range resources {
		r.APIGroup = strings.TrimSpace(r.APIGroup)
		r.ResourceKind = strings.TrimSpace(r.ResourceKind)
		r.Namespace = strings.TrimSpace(r.Namespace)
		r.Name = strings.TrimSpace(r.Name)
		if r.Namespace == "" && env.TargetKind == "kubernetes" {
			r.Namespace = env.Namespace
		}
		if r.ResourceKind == "" || r.Name == "" {
			return "", nil, relErr(ErrReleaseValidation, "VALIDATION_FAILED", "each release resource requires resource_kind and name")
		}
		if err := validateReleaseShortText(r.APIGroup, "api_group", 64, false); err != nil {
			return "", nil, err
		}
		if err := validateReleaseShortText(r.ResourceKind, "resource_kind", 64, false); err != nil {
			return "", nil, err
		}
		if err := validateReleaseShortText(r.Namespace, "namespace", 128, false); err != nil {
			return "", nil, err
		}
		if err := validateReleaseShortText(r.Name, "name", 128, false); err != nil {
			return "", nil, err
		}
		coord := r.APIGroup + "|" + r.ResourceKind + "|" + r.Namespace + "|" + r.Name
		if seen[coord] {
			return "", nil, relErr(ErrReleaseValidation, "VALIDATION_FAILED", "duplicate target resource in release manifest")
		}
		seen[coord] = true
		normalized = append(normalized, r)
	}

	obj["resources"] = normalized
	finalManifest, err := json.Marshal(obj)
	if err != nil {
		return "", nil, err
	}
	_ = canonical
	return string(finalManifest), normalized, nil
}

// ComputeReleasePlanHash computes the deterministic hash of a release deployment plan.
func ComputeReleasePlanHash(environmentID, imageDigest, configHash, secretHash, manifestJSON string) string {
	raw, _ := json.Marshal([]string{
		"saillet.release.plan.v1",
		environmentID,
		imageDigest,
		configHash,
		secretHash,
		manifestJSON,
	})
	return Hash(string(raw))
}

// CreateReleaseInput defines parameters for creating a new generation-ordered AppRelease.
type CreateReleaseInput struct {
	EnvironmentID        string                `json:"environment_id"`
	RegistryRepositoryID string                `json:"registry_repository_id"`
	ImageDigest          string                `json:"image_digest"`
	ConfigVersionID      string                `json:"config_version_id"`
	SecretVersionID      string                `json:"secret_version_id"`
	ApprovalID           string                `json:"approval_id"`
	PlanHash             string                `json:"plan_hash"`
	Manifest             json.RawMessage       `json:"manifest"`
	Resources            []ReleaseResourceSpec `json:"resources"`
	ActorID              string                `json:"actor_id"`
}

// CreateReleaseResult groups the persisted objects created when queueing a release or rollback.
type CreateReleaseResult struct {
	Environment domain.Environment       `json:"environment"`
	Release     domain.AppRelease        `json:"release"`
	Resources   []domain.ReleaseResource `json:"resources"`
	Operation   domain.Operation         `json:"operation"`
}

// CreateRelease atomically validates gates/permissions/ownerships, pins the artifact if needed,
// allocates the next environment generation, and persists the pending release and operation.
func CreateRelease(tx *gorm.DB, vault *SecretKeyring, in CreateReleaseInput) (CreateReleaseResult, error) {
	in.EnvironmentID = strings.TrimSpace(in.EnvironmentID)
	in.RegistryRepositoryID = strings.TrimSpace(in.RegistryRepositoryID)
	in.ImageDigest = strings.TrimSpace(in.ImageDigest)
	in.ConfigVersionID = strings.TrimSpace(in.ConfigVersionID)
	in.SecretVersionID = strings.TrimSpace(in.SecretVersionID)
	in.ApprovalID = strings.TrimSpace(in.ApprovalID)
	in.PlanHash = strings.TrimSpace(in.PlanHash)
	in.ActorID = strings.TrimSpace(in.ActorID)

	var env domain.Environment
	if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&env, "id = ?", in.EnvironmentID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return CreateReleaseResult{}, relErr(ErrReleaseNotFound, "NOT_FOUND", "environment not found")
		}
		return CreateReleaseResult{}, err
	}
	if env.Status == domain.EnvStatusUnknownFrozen {
		return CreateReleaseResult{}, relErr(ErrReleaseConflict, "ENV_FROZEN_UNKNOWN", "environment is frozen in unknown state and requires reconciliation")
	}
	if env.Status != domain.EnvStatusReady {
		return CreateReleaseResult{}, relErr(ErrReleaseConflict, "INVALID_STATE", "environment is not ready")
	}
	if env.ActiveOperationID != "" {
		return CreateReleaseResult{}, relErr(ErrReleaseConflict, "RELEASE_IN_PROGRESS", "another release operation is already in progress on this environment")
	}
	if err := AuthorizeEnvironmentAction(tx, env, in.ActorID, "deploy"); err != nil {
		return CreateReleaseResult{}, err
	}

	if !strings.HasPrefix(in.ImageDigest, "sha256:") || !IsValidOCIDigest(in.ImageDigest) {
		return CreateReleaseResult{}, relErr(ErrReleaseValidation, "VALIDATION_FAILED", "image_digest must be a valid sha256:<64-hex> digest")
	}
	if in.RegistryRepositoryID != "" {
		var repo domain.RegistryRepository
		if err := tx.First(&repo, "id = ? AND project_id = ?", in.RegistryRepositoryID, env.ProjectID).Error; err != nil {
			return CreateReleaseResult{}, relErr(ErrReleaseNotFound, "NOT_FOUND", "registry repository not found in project")
		}
	}

	configHash, secretHash, err := validateReleaseConfigsAndSecrets(tx, vault, env.ProjectID, in.ConfigVersionID, in.SecretVersionID)
	if err != nil {
		return CreateReleaseResult{}, err
	}

	var app domain.Application
	if err := tx.First(&app, "id = ?", env.ApplicationID).Error; err != nil {
		return CreateReleaseResult{}, err
	}
	manifestJSON, resources, err := BuildReleaseManifest(app, env, in.Manifest, in.Resources)
	if err != nil {
		return CreateReleaseResult{}, err
	}
	planHash := ComputeReleasePlanHash(env.ID, in.ImageDigest, configHash, secretHash, manifestJSON)
	if in.PlanHash != "" && subtle.ConstantTimeCompare([]byte(in.PlanHash), []byte(planHash)) != 1 {
		return CreateReleaseResult{}, relErr(ErrReleaseConflict, "PLAN_HASH_MISMATCH", "provided plan_hash does not match computed release plan")
	}

	return persistNewRelease(tx, env, persistReleaseParams{
		RegistryRepositoryID: in.RegistryRepositoryID,
		ImageDigest:          in.ImageDigest,
		ConfigVersionID:      in.ConfigVersionID,
		SecretVersionID:      in.SecretVersionID,
		ApprovalID:           in.ApprovalID,
		ManifestJSON:         manifestJSON,
		PlanHash:             planHash,
		Resources:            resources,
		InitialStatus:        domain.ReleaseStatusPending,
		OperationKind:        "release.deploy",
		AuditAction:          "release.create",
		ActorID:              in.ActorID,
	})
}

func validateReleaseConfigsAndSecrets(tx *gorm.DB, vault *SecretKeyring, projectID, configVersionID, secretVersionID string) (configHash, secretHash string, err error) {
	if configVersionID != "" {
		var cv domain.ConfigVersion
		if err := tx.First(&cv, "id = ? AND project_id = ?", configVersionID, projectID).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return "", "", relErr(ErrReleaseNotFound, "NOT_FOUND", "config_version not found in project")
			}
			return "", "", err
		}
		configHash = cv.ContentHash
	}
	if secretVersionID != "" {
		var sv domain.SecretVersion
		if err := tx.First(&sv, "id = ? AND project_id = ?", secretVersionID, projectID).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return "", "", relErr(ErrReleaseNotFound, "NOT_FOUND", "secret_version not found in project")
			}
			return "", "", err
		}
		if _, err := OpenSecretVersion(vault, sv); err != nil {
			return "", "", err
		}
		secretHash = sv.ContentHash
	}
	return configHash, secretHash, nil
}

type persistReleaseParams struct {
	RollbackOfReleaseID  string
	RegistryRepositoryID string
	ImageDigest          string
	ConfigVersionID      string
	SecretVersionID      string
	ApprovalID           string
	ManifestJSON         string
	PlanHash             string
	Resources            []ReleaseResourceSpec
	InitialStatus        string
	OperationKind        string
	AuditAction          string
	ActorID              string
}

func persistNewRelease(tx *gorm.DB, env domain.Environment, p persistReleaseParams) (CreateReleaseResult, error) {
	now, err := pipelineDBNow(tx)
	if err != nil {
		return CreateReleaseResult{}, err
	}

	clusterKey := EnvironmentClusterKey(env)
	for _, r := range p.Resources {
		var existing domain.ResourceOwnership
		err := tx.Where(
			"cluster_id = ? AND api_group = ? AND resource_kind = ? AND namespace = ? AND name = ?",
			clusterKey, r.APIGroup, r.ResourceKind, r.Namespace, r.Name,
		).First(&existing).Error
		if err == nil {
			if existing.EnvironmentID != env.ID {
				return CreateReleaseResult{}, relErr(ErrReleaseConflict, "OWNERSHIP_CONFLICT", fmt.Sprintf("resource %s/%s in namespace %s is already owned by environment %s", r.ResourceKind, r.Name, r.Namespace, existing.EnvironmentID))
			}
			if err := tx.Model(&domain.ResourceOwnership{}).Where("id = ?", existing.ID).Updates(map[string]any{
				"team_id":    env.TeamID,
				"updated_at": now,
			}).Error; err != nil {
				return CreateReleaseResult{}, err
			}
		} else if errors.Is(err, gorm.ErrRecordNotFound) {
			own := domain.ResourceOwnership{
				ID:            uuid.NewString(),
				ClusterID:     clusterKey,
				APIGroup:      r.APIGroup,
				ResourceKind:  r.ResourceKind,
				Namespace:     r.Namespace,
				Name:          r.Name,
				ProjectID:     env.ProjectID,
				TeamID:        env.TeamID,
				EnvironmentID: env.ID,
				UpdatedAt:     now,
			}
			if err := tx.Create(&own).Error; err != nil {
				return CreateReleaseResult{}, err
			}
		} else {
			return CreateReleaseResult{}, err
		}
	}

	releaseID := uuid.NewString()
	if p.RegistryRepositoryID != "" {
		if _, err := CreateSystemReleasePin(tx, env.ProjectID, p.RegistryRepositoryID, p.ImageDigest, releaseID, "platform release "+releaseID, p.ActorID); err != nil {
			return CreateReleaseResult{}, err
		}
	}

	if err := ensureResourceReference(tx, env.ProjectID, env.ID, "config_version", p.ConfigVersionID, now); err != nil {
		return CreateReleaseResult{}, err
	}
	if err := ensureResourceReference(tx, env.ProjectID, env.ID, "secret_version", p.SecretVersionID, now); err != nil {
		return CreateReleaseResult{}, err
	}

	op := domain.Operation{
		ID:        uuid.NewString(),
		ProjectID: env.ProjectID,
		ActorID:   p.ActorID,
		Kind:      p.OperationKind,
		TargetID:  releaseID,
		Status:    "pending",
		Stage:     p.InitialStatus,
		Revision:  1,
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := tx.Create(&op).Error; err != nil {
		return CreateReleaseResult{}, err
	}

	generation := env.NextGeneration
	rel := domain.AppRelease{
		ID:                   releaseID,
		ProjectID:            env.ProjectID,
		ApplicationID:        env.ApplicationID,
		EnvironmentID:        env.ID,
		Generation:           generation,
		PreviousReleaseID:    env.CurrentReleaseID,
		RollbackOfReleaseID:  p.RollbackOfReleaseID,
		RegistryRepositoryID: p.RegistryRepositoryID,
		ImageDigest:          p.ImageDigest,
		ConfigVersionID:      p.ConfigVersionID,
		SecretVersionID:      p.SecretVersionID,
		ApprovalID:           p.ApprovalID,
		ManifestJSON:         p.ManifestJSON,
		PlanHash:             p.PlanHash,
		Status:               p.InitialStatus,
		OperationID:          op.ID,
		ActorID:              p.ActorID,
		Revision:             1,
		CreatedAt:            now,
		UpdatedAt:            now,
	}
	if err := tx.Create(&rel).Error; err != nil {
		return CreateReleaseResult{}, err
	}

	resRows := make([]domain.ReleaseResource, 0, len(p.Resources))
	for _, r := range p.Resources {
		row := domain.ReleaseResource{
			ID:            uuid.NewString(),
			ReleaseID:     rel.ID,
			EnvironmentID: env.ID,
			APIGroup:      r.APIGroup,
			ResourceKind:  r.ResourceKind,
			Namespace:     r.Namespace,
			Name:          r.Name,
			Status:        domain.ReleaseResourcePlanned,
			UpdatedAt:     now,
		}
		if err := tx.Create(&row).Error; err != nil {
			return CreateReleaseResult{}, err
		}
		resRows = append(resRows, row)
	}

	envRes := tx.Model(&domain.Environment{}).
		Where("id = ? AND revision = ? AND next_generation = ?", env.ID, env.Revision, env.NextGeneration).
		Updates(map[string]any{
			"next_generation":     generation + 1,
			"desired_release_id":  rel.ID,
			"active_operation_id": op.ID,
			"revision":            env.Revision + 1,
			"updated_at":          now,
		})
	if envRes.Error != nil {
		return CreateReleaseResult{}, envRes.Error
	}
	if envRes.RowsAffected != 1 {
		return CreateReleaseResult{}, relErr(ErrReleaseConflict, "REVISION_CONFLICT", "environment changed concurrently")
	}
	env.NextGeneration = generation + 1
	env.DesiredReleaseID = rel.ID
	env.ActiveOperationID = op.ID
	env.Revision++
	env.UpdatedAt = now

	if err := tx.Create(&domain.AuditEvent{
		ID:        uuid.NewString(),
		ActorID:   p.ActorID,
		ProjectID: env.ProjectID,
		Action:    p.AuditAction,
		TargetID:  rel.ID,
		Result:    "succeeded",
		RequestID: "",
		CreatedAt: now,
	}).Error; err != nil {
		return CreateReleaseResult{}, err
	}

	return CreateReleaseResult{
		Environment: env,
		Release:     rel,
		Resources:   resRows,
		Operation:   op,
	}, nil
}

func ensureResourceReference(tx *gorm.DB, projectID, envID, kind, targetID string, now time.Time) error {
	if targetID == "" {
		return nil
	}
	var count int64
	if err := tx.Model(&domain.ResourceReference{}).
		Where("project_id = ? AND source_environment_id = ? AND target_kind = ? AND target_id = ?", projectID, envID, kind, targetID).
		Count(&count).Error; err != nil {
		return err
	}
	if count > 0 {
		return nil
	}
	return tx.Create(&domain.ResourceReference{
		ID:                  uuid.NewString(),
		ProjectID:           projectID,
		SourceEnvironmentID: envID,
		TargetKind:          kind,
		TargetID:            targetID,
		ExternalManaged:     false,
		CreatedAt:           now,
	}).Error
}

// RollbackRelease creates a brand-new generation-ordered AppRelease targeting an earlier release's
// digest, config, secret, and manifest, re-checking authorization, secret decryption, and ownerships.
func RollbackRelease(tx *gorm.DB, vault *SecretKeyring, releaseID, targetReleaseID, actorID string) (CreateReleaseResult, error) {
	releaseID = strings.TrimSpace(releaseID)
	targetReleaseID = strings.TrimSpace(targetReleaseID)
	actorID = strings.TrimSpace(actorID)

	var origin domain.AppRelease
	if err := tx.First(&origin, "id = ?", releaseID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return CreateReleaseResult{}, relErr(ErrReleaseNotFound, "NOT_FOUND", "release not found")
		}
		return CreateReleaseResult{}, err
	}
	if targetReleaseID == "" {
		targetReleaseID = origin.PreviousReleaseID
	}
	if targetReleaseID == "" {
		return CreateReleaseResult{}, relErr(ErrReleaseValidation, "VALIDATION_FAILED", "target_release_id is required when no previous release exists")
	}

	var target domain.AppRelease
	if err := tx.First(&target, "id = ? AND environment_id = ?", targetReleaseID, origin.EnvironmentID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return CreateReleaseResult{}, relErr(ErrReleaseNotFound, "NOT_FOUND", "target rollback release not found in environment")
		}
		return CreateReleaseResult{}, err
	}
	if target.Status != domain.ReleaseStatusHealthy && target.Status != domain.ReleaseStatusRolledBack {
		return CreateReleaseResult{}, relErr(ErrReleaseConflict, "INVALID_STATE", "target release is not a previously healthy release")
	}

	var env domain.Environment
	if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&env, "id = ?", origin.EnvironmentID).Error; err != nil {
		return CreateReleaseResult{}, err
	}
	if env.Status == domain.EnvStatusUnknownFrozen {
		return CreateReleaseResult{}, relErr(ErrReleaseConflict, "ENV_FROZEN_UNKNOWN", "environment is frozen in unknown state and requires reconciliation")
	}
	if env.Status != domain.EnvStatusReady {
		return CreateReleaseResult{}, relErr(ErrReleaseConflict, "INVALID_STATE", "environment is not ready")
	}
	if env.CurrentReleaseID != "" && target.ID == env.CurrentReleaseID {
		return CreateReleaseResult{}, relErr(ErrReleaseConflict, "INVALID_STATE", "target release is already active in environment")
	}
	if env.ActiveOperationID != "" {
		return CreateReleaseResult{}, relErr(ErrReleaseConflict, "RELEASE_IN_PROGRESS", "another release operation is already in progress on this environment")
	}
	if err := AuthorizeEnvironmentAction(tx, env, actorID, "rollback"); err != nil {
		return CreateReleaseResult{}, err
	}

	configHash, secretHash, err := validateReleaseConfigsAndSecrets(tx, vault, env.ProjectID, target.ConfigVersionID, target.SecretVersionID)
	if err != nil {
		return CreateReleaseResult{}, err
	}

	var app domain.Application
	if err := tx.First(&app, "id = ?", env.ApplicationID).Error; err != nil {
		return CreateReleaseResult{}, err
	}
	var targetRes []domain.ReleaseResource
	if err := tx.Where("release_id = ?", target.ID).Order("id").Find(&targetRes).Error; err != nil {
		return CreateReleaseResult{}, err
	}
	resSpecs := make([]ReleaseResourceSpec, 0, len(targetRes))
	for _, r := range targetRes {
		resSpecs = append(resSpecs, ReleaseResourceSpec{
			APIGroup:     r.APIGroup,
			ResourceKind: r.ResourceKind,
			Namespace:    r.Namespace,
			Name:         r.Name,
		})
	}
	manifestJSON, normalizedRes, err := BuildReleaseManifest(app, env, json.RawMessage(target.ManifestJSON), resSpecs)
	if err != nil {
		return CreateReleaseResult{}, err
	}
	planHash := ComputeReleasePlanHash(env.ID, target.ImageDigest, configHash, secretHash, manifestJSON)

	return persistNewRelease(tx, env, persistReleaseParams{
		RollbackOfReleaseID:  target.ID,
		RegistryRepositoryID: target.RegistryRepositoryID,
		ImageDigest:          target.ImageDigest,
		ConfigVersionID:      target.ConfigVersionID,
		SecretVersionID:      target.SecretVersionID,
		ManifestJSON:         manifestJSON,
		PlanHash:             planHash,
		Resources:            normalizedRes,
		InitialStatus:        domain.ReleaseStatusRollbackPending,
		OperationKind:        "release.rollback",
		AuditAction:          "release.rollback",
		ActorID:              actorID,
	})
}

// ReconcileUnknownEnvironment clears an environment from unknown_frozen back to ready
// after operator or reconciler verification of the target state.
func ReconcileUnknownEnvironment(tx *gorm.DB, envID string, targetStateHealthy bool, actorID string) (domain.Environment, error) {
	envID = strings.TrimSpace(envID)
	actorID = strings.TrimSpace(actorID)

	var env domain.Environment
	if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&env, "id = ?", envID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return domain.Environment{}, relErr(ErrReleaseNotFound, "NOT_FOUND", "environment not found")
		}
		return domain.Environment{}, err
	}
	if env.Status != domain.EnvStatusUnknownFrozen {
		return domain.Environment{}, relErr(ErrReleaseConflict, "INVALID_STATE", "environment is not in unknown_frozen state")
	}
	if err := AuthorizeEnvironmentAction(tx, env, actorID, "deploy"); err != nil {
		return domain.Environment{}, err
	}

	now, err := pipelineDBNow(tx)
	if err != nil {
		return domain.Environment{}, err
	}

	var unknownReleases []domain.AppRelease
	if err := tx.Where("environment_id = ? AND status = ?", env.ID, domain.ReleaseStatusUnknown).
		Order("generation DESC").Find(&unknownReleases).Error; err != nil {
		return domain.Environment{}, err
	}

	nextCurrentID := env.CurrentReleaseID
	nextDesiredID := env.DesiredReleaseID

	for i, rel := range unknownReleases {
		if targetStateHealthy && i == 0 && (env.DesiredReleaseID == "" || rel.ID == env.DesiredReleaseID) {
			if err := tx.Model(&domain.AppRelease{}).Where("id = ?", rel.ID).Updates(map[string]any{
				"status":     domain.ReleaseStatusHealthy,
				"error":      "",
				"revision":   rel.Revision + 1,
				"updated_at": now,
			}).Error; err != nil {
				return domain.Environment{}, err
			}
			if err := tx.Model(&domain.ReleaseResource{}).Where("release_id = ?", rel.ID).Updates(map[string]any{
				"status":     domain.ReleaseResourceHealthy,
				"updated_at": now,
			}).Error; err != nil {
				return domain.Environment{}, err
			}
			if rel.OperationID != "" {
				_ = tx.Model(&domain.Operation{}).Where("id = ?", rel.OperationID).Updates(map[string]any{
					"status":     "succeeded",
					"stage":      domain.ReleaseStatusHealthy,
					"error":      "",
					"updated_at": now,
				}).Error
			}
			nextCurrentID = rel.ID
			nextDesiredID = rel.ID
			if rel.RollbackOfReleaseID != "" && rel.PreviousReleaseID != "" && rel.PreviousReleaseID != rel.ID {
				_ = tx.Model(&domain.AppRelease{}).
					Where("id = ? AND status = ?", rel.PreviousReleaseID, domain.ReleaseStatusHealthy).
					Updates(map[string]any{"status": domain.ReleaseStatusRolledBack, "updated_at": now}).Error
			}
			continue
		}

		if err := tx.Model(&domain.AppRelease{}).Where("id = ?", rel.ID).Updates(map[string]any{
			"status":     domain.ReleaseStatusFailed,
			"error":      "reconciled as failed after unknown state",
			"revision":   rel.Revision + 1,
			"updated_at": now,
		}).Error; err != nil {
			return domain.Environment{}, err
		}
		if err := tx.Model(&domain.ReleaseResource{}).Where("release_id = ?", rel.ID).Updates(map[string]any{
			"status":     domain.ReleaseResourceFailed,
			"updated_at": now,
		}).Error; err != nil {
			return domain.Environment{}, err
		}
		if rel.OperationID != "" {
			_ = tx.Model(&domain.Operation{}).Where("id = ?", rel.OperationID).Updates(map[string]any{
				"status":     "failed",
				"stage":      domain.ReleaseStatusFailed,
				"error":      "reconciled as failed after unknown state",
				"updated_at": now,
			}).Error
		}
		if nextDesiredID == rel.ID {
			nextDesiredID = nextCurrentID
		}
		if err := ReleasePinForAppRelease(tx, env.ProjectID, rel.ID, nextCurrentID); err != nil {
			return domain.Environment{}, err
		}
	}

	if !targetStateHealthy && len(unknownReleases) == 0 {
		nextDesiredID = nextCurrentID
	}

	res := tx.Model(&domain.Environment{}).
		Where("id = ? AND revision = ?", env.ID, env.Revision).
		Updates(map[string]any{
			"status":              domain.EnvStatusReady,
			"current_release_id":  nextCurrentID,
			"desired_release_id":  nextDesiredID,
			"active_operation_id": "",
			"revision":            env.Revision + 1,
			"updated_at":          now,
		})
	if res.Error != nil {
		return domain.Environment{}, res.Error
	}
	if res.RowsAffected != 1 {
		return domain.Environment{}, relErr(ErrReleaseConflict, "REVISION_CONFLICT", "environment changed concurrently")
	}

	env.Status = domain.EnvStatusReady
	env.CurrentReleaseID = nextCurrentID
	env.DesiredReleaseID = nextDesiredID
	env.ActiveOperationID = ""
	env.Revision++
	env.UpdatedAt = now

	if err := tx.Create(&domain.AuditEvent{
		ID:        uuid.NewString(),
		ActorID:   actorID,
		ProjectID: env.ProjectID,
		Action:    "environment.reconcile",
		TargetID:  env.ID,
		Result:    "succeeded",
		RequestID: "",
		CreatedAt: now,
	}).Error; err != nil {
		return domain.Environment{}, err
	}
	return env, nil
}

// ReleasePinForAppRelease deactivates a system release pin for a non-current release.
func ReleasePinForAppRelease(tx *gorm.DB, projectID, releaseID, keepReleaseID string) error {
	if releaseID == "" || releaseID == keepReleaseID {
		return nil
	}
	var pin domain.ArtifactPin
	err := tx.Where("project_id = ? AND source_kind = ? AND source_id = ? AND active = ?", projectID, "release", releaseID, true).First(&pin).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil
		}
		return err
	}
	_, err = ReleaseSystemReleasePin(tx, projectID, pin.ID)
	return err
}
