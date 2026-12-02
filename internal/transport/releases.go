package transport

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"saillet/internal/application"
	"saillet/internal/domain"
	"saillet/internal/publisher"
)

func (a *API) registerReleaseRoutes(auth *gin.RouterGroup) {
	auth.GET("/projects/:id/applications", a.listApplications)
	auth.POST("/projects/:id/applications", a.createApplication)
	auth.PATCH("/applications/:id", a.updateApplication)
	auth.DELETE("/applications/:id", a.deleteApplication)
	auth.GET("/applications/:id/environments", a.listEnvironments)
	auth.POST("/applications/:id/environments", a.createEnvironment)
	auth.PATCH("/environments/:id", a.updateEnvironment)
	auth.DELETE("/environments/:id", a.deleteEnvironment)
	auth.GET("/environments/:id/workloads", a.getEnvironmentWorkloads)
	auth.GET("/environments/:id/logs", a.getEnvironmentLogs)
	auth.GET("/environments/:id/logs/stream", a.streamEnvironmentLogs)
	auth.POST("/environments/:id/restart", a.restartEnvironment)
	auth.POST("/environments/:id/scale", a.scaleEnvironment)
	auth.GET("/projects/:id/configs", a.listConfigVersions)
	auth.POST("/projects/:id/configs", a.createConfigVersion)
	auth.DELETE("/configs/:id", a.deleteConfigVersion)
	auth.GET("/projects/:id/secrets", a.listSecretVersions)
	auth.POST("/projects/:id/secrets", a.createSecretVersion)
	auth.DELETE("/secrets/:id", a.deleteSecretVersion)
	auth.GET("/environments/:id/releases", a.listReleases)
	auth.POST("/environments/:id/releases", a.createRelease)
	auth.GET("/releases/:id", a.getRelease)
	auth.POST("/releases/:id/rollback", a.rollbackRelease)
	auth.POST("/environments/:id/reconcile", a.reconcileEnvironment)
}

func releaseAPIError(err error) error {
	var re *application.ReleaseError
	if errors.As(err, &re) {
		status := http.StatusUnprocessableEntity
		switch re.Code {
		case "NOT_FOUND":
			status = http.StatusNotFound
		case "FORBIDDEN", "SELF_APPROVAL_DENIED":
			status = http.StatusForbidden
		case "ENV_FROZEN_UNKNOWN",
			"RELEASE_IN_PROGRESS",
			"OWNERSHIP_CONFLICT",
			"RESOURCE_IN_USE",
			"STALE_GENERATION",
			"PLAN_HASH_MISMATCH",
			"INVALID_STATE",
			"REVISION_CONFLICT",
			"ALREADY_EXISTS",
			"APPROVAL_MISMATCH",
			"DIGEST_MISMATCH",
			"SCAN_GATE_BLOCKED":
			status = http.StatusConflict
		case "SECRET_VAULT_UNAVAILABLE", "SECRET_UNAVAILABLE":
			status = http.StatusServiceUnavailable
		case "APPROVAL_REQUIRED", "VALIDATION_FAILED":
			status = http.StatusUnprocessableEntity
		}
		return problem(status, re.Code, re.Message)
	}
	var reg *application.RegistryError
	if errors.As(err, &reg) {
		return registryAPIError(err)
	}
	return err
}

func (a *API) bindOptionalJSONObject(c *gin.Context, v any) bool {
	if c.Request.Body == nil {
		return true
	}
	raw, err := io.ReadAll(io.LimitReader(c.Request.Body, 65537))
	if err != nil || len(raw) > 65536 {
		a.fail(c, 400, "INVALID_REQUEST", "请求体过大或不可读")
		return false
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return true
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(v) != nil || dec.Decode(new(any)) != io.EOF {
		a.fail(c, 400, "INVALID_REQUEST", "请求格式无效或包含未知字段")
		return false
	}
	return true
}

func (a *API) listApplications(c *gin.Context) {
	projectID := c.Param("id")
	if !a.guard(c, projectID, "read") {
		return
	}
	items := []domain.Application{}
	q := a.DB.Where("project_id = ?", projectID).Order("id")
	if cur := c.Query("cursor"); cur != "" {
		q = q.Where("id > ?", cur)
	}
	if q.Limit(101).Find(&items).Error != nil {
		a.fail(c, 503, "DATABASE_UNAVAILABLE", "应用列表暂不可用")
		return
	}
	next := ""
	if len(items) > 100 {
		next = items[99].ID
		items = items[:100]
	}
	a.ok(c, http.StatusOK, gin.H{"items": items, "next_cursor": next})
}

func (a *API) createApplication(c *gin.Context) {
	projectID := c.Param("id")
	if !a.guard(c, projectID, "pipeline:manage") {
		return
	}
	var in struct {
		TeamID                      string `json:"team_id"`
		Name                        string `json:"name"`
		Slug                        string `json:"slug"`
		Description                 string `json:"description"`
		DefaultRegistryRepositoryID string `json:"default_registry_repository_id"`
		DefaultImageTag             string `json:"default_image_tag"`
	}
	if !a.bind(c, &in) {
		return
	}
	a.mutate(c, gin.H{"project_id": projectID, "input": in}, func(tx *gorm.DB) (any, int, error) {
		var current domain.User
		if tx.First(&current, "id = ? AND status = ?", user(c).ID, "active").Error != nil ||
			!application.Allowed(tx, a.Enforcer, current, projectID, "pipeline:manage") {
			return nil, 0, problem(404, "NOT_FOUND", "资源不存在或无权访问")
		}
		app, err := application.CreateApplication(tx, application.CreateApplicationInput{
			ProjectID:                   projectID,
			TeamID:                      in.TeamID,
			Name:                        in.Name,
			Slug:                        in.Slug,
			Description:                 in.Description,
			DefaultRegistryRepositoryID: in.DefaultRegistryRepositoryID,
			DefaultImageTag:             in.DefaultImageTag,
		})
		if err != nil {
			return nil, 0, releaseAPIError(err)
		}
		return app, http.StatusCreated, audit(tx, c, current.ID, projectID, "application.create", app.ID, "succeeded")
	})
}

func (a *API) updateApplication(c *gin.Context) {
	var existing domain.Application
	if a.DB.First(&existing, "id = ?", c.Param("id")).Error != nil {
		a.fail(c, 404, "NOT_FOUND", "应用不存在或无权访问")
		return
	}
	if !a.guard(c, existing.ProjectID, "pipeline:manage") {
		return
	}
	var in struct {
		Name                        *string `json:"name"`
		Description                 *string `json:"description"`
		DefaultRegistryRepositoryID *string `json:"default_registry_repository_id"`
		DefaultImageTag             *string `json:"default_image_tag"`
	}
	if !a.bind(c, &in) {
		return
	}
	a.mutate(c, gin.H{"application_id": existing.ID, "input": in}, func(tx *gorm.DB) (any, int, error) {
		var current domain.User
		if tx.First(&current, "id = ? AND status = ?", user(c).ID, "active").Error != nil ||
			!application.Allowed(tx, a.Enforcer, current, existing.ProjectID, "pipeline:manage") {
			return nil, 0, problem(404, "NOT_FOUND", "资源不存在或无权访问")
		}
		updated, err := application.UpdateApplication(tx, application.UpdateApplicationInput{
			ProjectID:                   existing.ProjectID,
			ApplicationID:               existing.ID,
			Name:                        in.Name,
			Description:                 in.Description,
			DefaultRegistryRepositoryID: in.DefaultRegistryRepositoryID,
			DefaultImageTag:             in.DefaultImageTag,
		})
		if err != nil {
			return nil, 0, releaseAPIError(err)
		}
		return updated, http.StatusOK, audit(tx, c, current.ID, existing.ProjectID, "application.update", updated.ID, "succeeded")
	})
}

func (a *API) deleteApplication(c *gin.Context) {
	var existing domain.Application
	if a.DB.First(&existing, "id = ?", c.Param("id")).Error != nil {
		a.fail(c, 404, "NOT_FOUND", "应用不存在或无权访问")
		return
	}
	if !a.guard(c, existing.ProjectID, "pipeline:manage") {
		return
	}
	a.mutate(c, gin.H{"application_id": existing.ID}, func(tx *gorm.DB) (any, int, error) {
		var current domain.User
		if tx.First(&current, "id = ? AND status = ?", user(c).ID, "active").Error != nil ||
			!application.Allowed(tx, a.Enforcer, current, existing.ProjectID, "pipeline:manage") {
			return nil, 0, problem(404, "NOT_FOUND", "资源不存在或无权访问")
		}
		if err := application.DeleteApplication(tx, existing.ProjectID, existing.ID); err != nil {
			return nil, 0, releaseAPIError(err)
		}
		return gin.H{"deleted_id": existing.ID, "name": existing.Name}, http.StatusOK, audit(tx, c, current.ID, existing.ProjectID, "application.delete", existing.ID, "succeeded")
	})
}

func (a *API) listEnvironments(c *gin.Context) {
	var app domain.Application
	if a.DB.First(&app, "id = ?", c.Param("id")).Error != nil {
		a.fail(c, 404, "NOT_FOUND", "应用不存在或无权访问")
		return
	}
	if !a.guard(c, app.ProjectID, "read") {
		return
	}
	items := []domain.Environment{}
	q := a.DB.Where("application_id = ?", app.ID).Order("id")
	if cur := c.Query("cursor"); cur != "" {
		q = q.Where("id > ?", cur)
	}
	if q.Limit(101).Find(&items).Error != nil {
		a.fail(c, 503, "DATABASE_UNAVAILABLE", "环境列表暂不可用")
		return
	}
	next := ""
	if len(items) > 100 {
		next = items[99].ID
		items = items[:100]
	}
	a.ok(c, http.StatusOK, gin.H{"items": items, "next_cursor": next})
}

func (a *API) createEnvironment(c *gin.Context) {
	var app domain.Application
	if a.DB.First(&app, "id = ?", c.Param("id")).Error != nil {
		a.fail(c, 404, "NOT_FOUND", "应用不存在或无权访问")
		return
	}
	if !a.guard(c, app.ProjectID, "pipeline:manage") {
		return
	}
	var in struct {
		TeamID          string                                 `json:"team_id"`
		Name            string                                 `json:"name"`
		TargetKind      string                                 `json:"target_kind"`
		ClusterID       string                                 `json:"cluster_id"`
		Namespace       string                                 `json:"namespace"`
		DockerNodeID    string                                 `json:"docker_node_id"`
		DeployStrategy  string                                 `json:"deploy_strategy"`
		RequireApproval bool                                   `json:"require_approval"`
		Permissions     []application.EnvironmentPermissionInput `json:"permissions"`
	}
	if !a.bind(c, &in) {
		return
	}
	a.mutate(c, gin.H{"application_id": app.ID, "input": in}, func(tx *gorm.DB) (any, int, error) {
		var current domain.User
		if tx.First(&current, "id = ? AND status = ?", user(c).ID, "active").Error != nil ||
			!application.Allowed(tx, a.Enforcer, current, app.ProjectID, "pipeline:manage") {
			return nil, 0, problem(404, "NOT_FOUND", "资源不存在或无权访问")
		}
		env, err := application.CreateEnvironment(tx, application.CreateEnvironmentInput{
			ApplicationID:   app.ID,
			TeamID:          in.TeamID,
			Name:            in.Name,
			TargetKind:      in.TargetKind,
			ClusterID:       in.ClusterID,
			Namespace:       in.Namespace,
			DockerNodeID:    in.DockerNodeID,
			DeployStrategy:  in.DeployStrategy,
			RequireApproval: in.RequireApproval,
			Permissions:     in.Permissions,
		})
		if err != nil {
			return nil, 0, releaseAPIError(err)
		}
		return env, http.StatusCreated, audit(tx, c, current.ID, app.ProjectID, "environment.create", env.ID, "succeeded")
	})
}

func (a *API) updateEnvironment(c *gin.Context) {
	var env domain.Environment
	if a.DB.First(&env, "id = ?", c.Param("id")).Error != nil {
		a.fail(c, 404, "NOT_FOUND", "运行环境不存在或无权访问")
		return
	}
	if !a.guard(c, env.ProjectID, "pipeline:manage") {
		return
	}
	var in struct {
		Name           *string `json:"name"`
		ClusterID      *string `json:"cluster_id"`
		Namespace      *string `json:"namespace"`
		DockerNodeID   *string `json:"docker_node_id"`
		DeployStrategy *string `json:"deploy_strategy"`
	}
	if !a.bind(c, &in) {
		return
	}
	a.mutate(c, gin.H{"environment_id": env.ID, "input": in}, func(tx *gorm.DB) (any, int, error) {
		var cur domain.Environment
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&cur, "id = ?", env.ID).Error; err != nil {
			return nil, 0, problem(404, "NOT_FOUND", "运行环境不存在")
		}
		if in.Name != nil {
			name := strings.TrimSpace(*in.Name)
			if name == "" || len(name) > 80 {
				return nil, 0, problem(422, "VALIDATION_FAILED", "环境名称须为 1–80 个字符")
			}
			var dup int64
			if err := tx.Model(&domain.Environment{}).Where("application_id = ? AND name = ? AND id != ?", cur.ApplicationID, name, cur.ID).Count(&dup).Error; err != nil {
				return nil, 0, err
			}
			if dup != 0 {
				return nil, 0, problem(409, "ALREADY_EXISTS", "同应用下环境名称已存在")
			}
			cur.Name = name
		}
		if in.ClusterID != nil && cur.TargetKind == "kubernetes" {
			cid := strings.TrimSpace(*in.ClusterID)
			if cid == "" {
				return nil, 0, problem(422, "VALIDATION_FAILED", "Kubernetes 环境必须指定目标集群")
			}
			cur.ClusterID = cid
		}
		if in.Namespace != nil && cur.TargetKind == "kubernetes" {
			ns := strings.TrimSpace(*in.Namespace)
			if ns == "" {
				return nil, 0, problem(422, "VALIDATION_FAILED", "Kubernetes 环境必须填写命名空间")
			}
			cur.Namespace = ns
		}
		if in.DockerNodeID != nil && cur.TargetKind == "docker" {
			cur.DockerNodeID = strings.TrimSpace(*in.DockerNodeID)
		}
		if in.DeployStrategy != nil {
			ds := strings.TrimSpace(*in.DeployStrategy)
			if ds != "rolling" && ds != "recreate" {
				return nil, 0, problem(422, "VALIDATION_FAILED", "发布策略仅支持 rolling 或 recreate")
			}
			cur.DeployStrategy = ds
		}
		cur.RequireApproval = false
		cur.Revision++
		cur.UpdatedAt = time.Now().UTC()
		if err := tx.Save(&cur).Error; err != nil {
			return nil, 0, err
		}
		return cur, http.StatusOK, audit(tx, c, user(c).ID, cur.ProjectID, "environment.update", cur.ID, "succeeded")
	})
}

func (a *API) deleteEnvironment(c *gin.Context) {
	var env domain.Environment
	if a.DB.First(&env, "id = ?", c.Param("id")).Error != nil {
		a.fail(c, 404, "NOT_FOUND", "运行环境不存在或无权访问")
		return
	}
	if !a.guard(c, env.ProjectID, "pipeline:manage") {
		return
	}
	a.mutate(c, gin.H{"environment_id": env.ID}, func(tx *gorm.DB) (any, int, error) {
		var cur domain.Environment
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&cur, "id = ?", env.ID).Error; err != nil {
			return nil, 0, problem(404, "NOT_FOUND", "运行环境不存在")
		}
		if cur.ActiveOperationID != "" {
			return nil, 0, problem(409, "RELEASE_IN_PROGRESS", "当前环境存在进行中的发布，请等待或核对后再删除")
		}
		for _, stmt := range []func(*gorm.DB) *gorm.DB{
			func(d *gorm.DB) *gorm.DB { return d.Where("source_environment_id = ?", cur.ID).Delete(&domain.ResourceReference{}) },
			func(d *gorm.DB) *gorm.DB { return d.Where("environment_id = ?", cur.ID).Delete(&domain.ResourceOwnership{}) },
			func(d *gorm.DB) *gorm.DB { return d.Where("environment_id = ?", cur.ID).Delete(&domain.ReleaseResource{}) },
			func(d *gorm.DB) *gorm.DB { return d.Where("environment_id = ?", cur.ID).Delete(&domain.AppRelease{}) },
			func(d *gorm.DB) *gorm.DB { return d.Where("environment_id = ?", cur.ID).Delete(&domain.EnvironmentPermission{}) },
			func(d *gorm.DB) *gorm.DB { return d.Where("id = ?", cur.ID).Delete(&domain.Environment{}) },
		} {
			if err := stmt(tx).Error; err != nil {
				return nil, 0, err
			}
		}
		return gin.H{"deleted_id": cur.ID, "name": cur.Name}, http.StatusOK, audit(tx, c, user(c).ID, cur.ProjectID, "environment.delete", cur.ID, "succeeded")
	})
}

func (a *API) deleteConfigOrSecret(c *gin.Context, kind string) {
	id := c.Param("id")
	var projectID string
	if kind == "config_version" {
		var cv domain.ConfigVersion
		if a.DB.First(&cv, "id = ?", id).Error != nil {
			a.fail(c, 404, "NOT_FOUND", "配置版本不存在")
			return
		}
		projectID = cv.ProjectID
	} else {
		var sv domain.SecretVersion
		if a.DB.First(&sv, "id = ?", id).Error != nil {
			a.fail(c, 404, "NOT_FOUND", "机密版本不存在")
			return
		}
		projectID = sv.ProjectID
	}
	if !a.guard(c, projectID, "deploy") {
		return
	}
	a.mutate(c, gin.H{"kind": kind, "id": id}, func(tx *gorm.DB) (any, int, error) {
		if err := application.DeleteConfigOrSecretVersion(tx, projectID, kind, id, user(c).ID); err != nil {
			return nil, 0, releaseAPIError(err)
		}
		action := "config.delete"
		if kind == "secret_version" {
			action = "secret.delete"
		}
		return gin.H{"deleted_id": id, "kind": kind}, http.StatusOK, audit(tx, c, user(c).ID, projectID, action, id, "succeeded")
	})
}

func (a *API) deleteConfigVersion(c *gin.Context) {
	a.deleteConfigOrSecret(c, "config_version")
}

func (a *API) deleteSecretVersion(c *gin.Context) {
	a.deleteConfigOrSecret(c, "secret_version")
}

func (a *API) listConfigVersions(c *gin.Context) {
	projectID := c.Param("id")
	if !a.guard(c, projectID, "read") {
		return
	}
	items := []domain.ConfigVersion{}
	q := a.DB.Where("project_id = ?", projectID).Order("id")
	if name := strings.TrimSpace(c.Query("name")); name != "" {
		q = q.Where("name = ?", name)
	}
	if cur := c.Query("cursor"); cur != "" {
		q = q.Where("id > ?", cur)
	}
	if q.Limit(101).Find(&items).Error != nil {
		a.fail(c, 503, "DATABASE_UNAVAILABLE", "配置版本列表暂不可用")
		return
	}
	next := ""
	if len(items) > 100 {
		next = items[99].ID
		items = items[:100]
	}
	a.ok(c, http.StatusOK, gin.H{"items": items, "next_cursor": next})
}

func (a *API) createConfigVersion(c *gin.Context) {
	projectID := c.Param("id")
	if !a.guard(c, projectID, "pipeline:manage") {
		return
	}
	var in struct {
		Name string          `json:"name"`
		Data json.RawMessage `json:"data"`
	}
	if !a.bind(c, &in) {
		return
	}
	a.mutate(c, gin.H{"project_id": projectID, "name": in.Name, "data": in.Data}, func(tx *gorm.DB) (any, int, error) {
		var current domain.User
		if tx.First(&current, "id = ? AND status = ?", user(c).ID, "active").Error != nil ||
			!application.Allowed(tx, a.Enforcer, current, projectID, "pipeline:manage") {
			return nil, 0, problem(404, "NOT_FOUND", "资源不存在或无权访问")
		}
		cv, err := application.CreateConfigVersion(tx, application.CreateConfigVersionInput{
			ProjectID: projectID,
			Name:      in.Name,
			Data:      in.Data,
			CreatedBy: current.ID,
		})
		if err != nil {
			return nil, 0, releaseAPIError(err)
		}
		return cv, http.StatusCreated, audit(tx, c, current.ID, projectID, "config_version.create", cv.ID, "succeeded")
	})
}

func (a *API) listSecretVersions(c *gin.Context) {
	projectID := c.Param("id")
	if !a.guard(c, projectID, "read") {
		return
	}
	rows := []domain.SecretVersion{}
	q := a.DB.Where("project_id = ?", projectID).Order("id")
	if name := strings.TrimSpace(c.Query("name")); name != "" {
		q = q.Where("name = ?", name)
	}
	if cur := c.Query("cursor"); cur != "" {
		q = q.Where("id > ?", cur)
	}
	if q.Limit(101).Find(&rows).Error != nil {
		a.fail(c, 503, "DATABASE_UNAVAILABLE", "密钥版本列表暂不可用")
		return
	}
	next := ""
	if len(rows) > 100 {
		next = rows[99].ID
		rows = rows[:100]
	}
	items := make([]domain.SecretVersionMetadata, 0, len(rows))
	for _, row := range rows {
		items = append(items, row.Metadata())
	}
	a.ok(c, http.StatusOK, gin.H{"items": items, "next_cursor": next})
}

func (a *API) createSecretVersion(c *gin.Context) {
	projectID := c.Param("id")
	if !a.guard(c, projectID, "credential:manage") {
		return
	}
	var in struct {
		Name string          `json:"name"`
		Data json.RawMessage `json:"data"`
	}
	if !a.bind(c, &in) {
		return
	}
	a.mutate(c, gin.H{"project_id": projectID, "name": in.Name, "data": in.Data}, func(tx *gorm.DB) (any, int, error) {
		var current domain.User
		if tx.First(&current, "id = ? AND status = ?", user(c).ID, "active").Error != nil ||
			!application.Allowed(tx, a.Enforcer, current, projectID, "credential:manage") {
			return nil, 0, problem(404, "NOT_FOUND", "资源不存在或无权访问")
		}
		sv, err := application.CreateSecretVersion(tx, a.SecretVault, application.CreateSecretVersionInput{
			ProjectID: projectID,
			Name:      in.Name,
			Data:      in.Data,
			CreatedBy: current.ID,
		})
		if err != nil {
			return nil, 0, releaseAPIError(err)
		}
		// Persist only metadata and never log plaintext secrets in audit or idempotency responses.
		return sv.Metadata(), http.StatusCreated, audit(tx, c, current.ID, projectID, "secret_version.create", sv.ID, "succeeded")
	})
}

func (a *API) listReleases(c *gin.Context) {
	var env domain.Environment
	if a.DB.First(&env, "id = ?", c.Param("id")).Error != nil {
		a.fail(c, 404, "NOT_FOUND", "环境不存在或无权访问")
		return
	}
	if !a.guard(c, env.ProjectID, "read") {
		return
	}
	items := []domain.AppRelease{}
	q := a.DB.Where("environment_id = ?", env.ID).Order("generation DESC, id DESC")
	if cur := c.Query("cursor"); cur != "" {
		q = q.Where("id < ?", cur)
	}
	if q.Limit(101).Find(&items).Error != nil {
		a.fail(c, 503, "DATABASE_UNAVAILABLE", "发布列表暂不可用")
		return
	}
	next := ""
	if len(items) > 100 {
		next = items[99].ID
		items = items[:100]
	}
	a.ok(c, http.StatusOK, gin.H{"items": items, "next_cursor": next})
}

func (a *API) createRelease(c *gin.Context) {
	// CRITICAL: always look up Environment first and return 404 before binding/validating body.
	var env domain.Environment
	if a.DB.First(&env, "id = ?", c.Param("id")).Error != nil {
		a.fail(c, 404, "NOT_FOUND", "环境不存在或无权访问")
		return
	}
	if !a.guard(c, env.ProjectID, "read") {
		return
	}
	var in struct {
		RegistryRepositoryID string                            `json:"registry_repository_id"`
		ImageDigest          string                            `json:"image_digest"`
		ConfigVersionID      string                            `json:"config_version_id"`
		SecretVersionID      string                            `json:"secret_version_id"`
		ApprovalID           string                            `json:"approval_id"`
		PlanHash             string                            `json:"plan_hash"`
		Manifest             json.RawMessage                   `json:"manifest"`
		Resources            []application.ReleaseResourceSpec `json:"resources"`
	}
	if !a.bind(c, &in) {
		return
	}
	a.mutateRelease(c, gin.H{"environment_id": env.ID, "input": in}, func(tx *gorm.DB) (application.CreateReleaseResult, int, error) {
		res, err := application.CreateRelease(tx, a.SecretVault, application.CreateReleaseInput{
			EnvironmentID:        env.ID,
			RegistryRepositoryID: in.RegistryRepositoryID,
			ImageDigest:          in.ImageDigest,
			ConfigVersionID:      in.ConfigVersionID,
			SecretVersionID:      in.SecretVersionID,
			ApprovalID:           in.ApprovalID,
			PlanHash:             in.PlanHash,
			Manifest:             in.Manifest,
			Resources:            in.Resources,
			ActorID:              user(c).ID,
		})
		if err != nil {
			return application.CreateReleaseResult{}, 0, releaseAPIError(err)
		}
		return res, http.StatusCreated, nil
	})
}

func (a *API) getRelease(c *gin.Context) {
	var rel domain.AppRelease
	if a.DB.First(&rel, "id = ?", c.Param("id")).Error != nil {
		a.fail(c, 404, "NOT_FOUND", "发布记录不存在或无权访问")
		return
	}
	if !a.guard(c, rel.ProjectID, "read") {
		return
	}
	resources := []domain.ReleaseResource{}
	if a.DB.Where("release_id = ?", rel.ID).Order("id").Find(&resources).Error != nil {
		a.fail(c, 503, "DATABASE_UNAVAILABLE", "发布资源暂不可用")
		return
	}
	a.ok(c, http.StatusOK, gin.H{"release": rel, "resources": resources})
}

func (a *API) rollbackRelease(c *gin.Context) {
	var rel domain.AppRelease
	if a.DB.First(&rel, "id = ?", c.Param("id")).Error != nil {
		a.fail(c, 404, "NOT_FOUND", "发布记录不存在或无权访问")
		return
	}
	if !a.guard(c, rel.ProjectID, "read") {
		return
	}
	var in struct {
		TargetReleaseID string `json:"target_release_id"`
	}
	if !a.bindOptionalJSONObject(c, &in) {
		return
	}
	a.mutateRelease(c, gin.H{"release_id": rel.ID, "target_release_id": in.TargetReleaseID}, func(tx *gorm.DB) (application.CreateReleaseResult, int, error) {
		res, err := application.RollbackRelease(tx, a.SecretVault, rel.ID, in.TargetReleaseID, user(c).ID)
		if err != nil {
			return application.CreateReleaseResult{}, 0, releaseAPIError(err)
		}
		return res, http.StatusCreated, nil
	})
}

func (a *API) mutateRelease(c *gin.Context, input any, fn func(*gorm.DB) (application.CreateReleaseResult, int, error)) {
	if os.Getenv("SAILLET_REAL_PUBLISHER") != "1" {
		a.mutate(c, input, func(tx *gorm.DB) (any, int, error) {
			return fn(tx)
		})
		return
	}

	key := c.GetHeader("Idempotency-Key")
	if len(key) < 8 || len(key) > 128 {
		a.fail(c, 400, "IDEMPOTENCY_KEY_REQUIRED", "请提供 8–128 字符的 Idempotency-Key")
		return
	}
	b, _ := json.Marshal(input)
	route := c.Request.Method + " " + c.Request.URL.Path
	hash := application.KeyedHash(a.RequestHashKey, string(b))

	var (
		recID    string
		body     string
		status   = http.StatusCreated
		replayed = false
		created  application.CreateReleaseResult
	)
	err := a.DB.Transaction(func(tx *gorm.DB) error {
		rec := domain.IdempotencyRecord{
			ID:          uuid.NewString(),
			ActorID:     user(c).ID,
			Route:       route,
			Key:         key,
			RequestHash: hash,
			Response:    "",
			Status:      0,
			CreatedAt:   time.Now().UTC(),
		}
		result := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&rec)
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected == 0 {
			rec = domain.IdempotencyRecord{}
			if e := tx.Where("actor_id = ? AND route = ? AND key = ?", user(c).ID, route, key).First(&rec).Error; e != nil {
				return e
			}
			if rec.RequestHash != hash {
				return problem(409, "IDEMPOTENCY_CONFLICT", "同一幂等键不能用于不同请求")
			}
			body, status, replayed = rec.Response, rec.Status, true
			return nil
		}
		res, s, e := fn(tx)
		if e != nil {
			return e
		}
		encoded, e := json.Marshal(res)
		if e != nil {
			return e
		}
		recID = rec.ID
		created = res
		body, status = string(encoded), s
		return tx.Model(&rec).Updates(map[string]any{"response": body, "status": status}).Error
	})
	if err != nil {
		var p *apiError
		if errors.As(err, &p) {
			a.fail(c, p.Status, p.Code, p.Message)
		} else {
			a.fail(c, 409, "WRITE_CONFLICT", "写入失败，名称可能已存在；请刷新后重试")
		}
		return
	}
	if replayed {
		c.Header("X-Idempotent-Replayed", "true")
		a.ok(c, status, json.RawMessage(body))
		return
	}

	if created.Environment.TargetKind == "kubernetes" && created.Environment.ClusterID != "" && a.SecretVault != nil {
		a.applyLiveKubernetesRelease(c.Request.Context(), &created)
		if updatedBody, mErr := json.Marshal(created); mErr == nil {
			body = string(updatedBody)
			if recID != "" {
				_ = a.DB.Model(&domain.IdempotencyRecord{}).Where("id = ?", recID).Update("response", body).Error
			}
		}
	}
	a.ok(c, status, json.RawMessage(body))
}

func (a *API) applyLiveKubernetesRelease(ctx context.Context, created *application.CreateReleaseResult) {
	rel := &created.Release
	env := &created.Environment

	// 1. Load target cluster and decrypt kubeconfig with matching AAD.
	var cluster domain.Cluster
	if err := a.DB.WithContext(ctx).First(&cluster, "id = ?", env.ClusterID).Error; err != nil {
		a.finalizeLiveReleaseError(ctx, created, fmt.Errorf("load cluster %s: %w", env.ClusterID, err), false)
		return
	}
	kubeRaw, err := a.decryptClusterKubeconfig(cluster)
	if err != nil {
		a.finalizeLiveReleaseError(ctx, created, err, false)
		return
	}

	// 2. Resolve image reference, deployment name, replicas, config & secret env vars.
	imageRef, replicas, containerPort, nodePort, memoryLimit, err := a.resolveLiveReleaseSpec(ctx, *rel)
	if err != nil {
		a.finalizeLiveReleaseError(ctx, created, err, false)
		return
	}
	namespace := env.Namespace
	deployName := ""
	for _, r := range created.Resources {
		if strings.EqualFold(r.ResourceKind, "Deployment") {
			if r.Namespace != "" {
				namespace = r.Namespace
			}
			deployName = r.Name
			break
		}
	}
	if deployName == "" && len(created.Resources) > 0 {
		if created.Resources[0].Namespace != "" {
			namespace = created.Resources[0].Namespace
		}
		deployName = created.Resources[0].Name
	}
	if deployName == "" {
		deployName = env.Name
	}

	var configData map[string]string
	if rel.ConfigVersionID != "" {
		var cv domain.ConfigVersion
		if err := a.DB.WithContext(ctx).First(&cv, "id = ? AND project_id = ?", rel.ConfigVersionID, env.ProjectID).Error; err != nil {
			a.finalizeLiveReleaseError(ctx, created, fmt.Errorf("load config version: %w", err), false)
			return
		}
		configData = parseStringMapJSON(cv.DataJSON)
	}

	var secretData map[string]string
	if rel.SecretVersionID != "" {
		var sv domain.SecretVersion
		if err := a.DB.WithContext(ctx).First(&sv, "id = ? AND project_id = ?", rel.SecretVersionID, env.ProjectID).Error; err != nil {
			a.finalizeLiveReleaseError(ctx, created, fmt.Errorf("load secret version: %w", err), false)
			return
		}
		plainSecret, err := application.OpenSecretVersion(a.SecretVault, sv)
		if err != nil {
			a.finalizeLiveReleaseError(ctx, created, fmt.Errorf("decrypt secret version failed"), false)
			return
		}
		secretData = parseStringMapJSON(plainSecret)
	}

	// 3. Apply and wait for readiness against the live Kubernetes API server.
	applyRes, applyErr := publisher.ApplyKubernetesRelease(ctx, kubeRaw, publisher.K8sReleaseSpec{
		Namespace:      namespace,
		DeploymentName: deployName,
		EnvironmentID:  env.ID,
		ReleaseID:      rel.ID,
		Generation:     rel.Generation,
		ImageRef:       imageRef,
		Replicas:       replicas,
		ContainerPort:  containerPort,
		NodePort:       nodePort,
		MemoryLimit:    memoryLimit,
		ConfigData:     configData,
		SecretData:     secretData,
	})
	if applyErr != nil || applyRes == nil || !applyRes.Healthy {
		if applyErr == nil {
			applyErr = fmt.Errorf("kubernetes deployment did not reach healthy state")
		}
		uncertain := isUncertainLiveError(applyErr)
		a.finalizeLiveReleaseError(ctx, created, applyErr, uncertain)
		return
	}

	// 4. Mark release healthy and advance environment current_release_id.
	now := time.Now().UTC()
	_ = a.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Model(&domain.AppRelease{}).Where("id = ?", rel.ID).Updates(map[string]any{
			"status":     domain.ReleaseStatusHealthy,
			"error":      "",
			"revision":   rel.Revision + 1,
			"updated_at": now,
		}).Error; err != nil {
			return err
		}
		resUpdates := map[string]any{
			"status":     domain.ReleaseResourceHealthy,
			"updated_at": now,
		}
		if applyRes.UID != "" {
			resUpdates["target_uid"] = applyRes.UID
		}
		if applyRes.ResourceVersion != "" {
			resUpdates["resource_version"] = applyRes.ResourceVersion
		}
		if err := tx.Model(&domain.ReleaseResource{}).Where("release_id = ?", rel.ID).Updates(resUpdates).Error; err != nil {
			return err
		}
		if rel.OperationID != "" {
			_ = tx.Model(&domain.Operation{}).Where("id = ?", rel.OperationID).Updates(map[string]any{
				"status":     "succeeded",
				"stage":      domain.ReleaseStatusHealthy,
				"error":      "",
				"updated_at": now,
			}).Error
		}
		if err := tx.Model(&domain.Environment{}).Where("id = ?", env.ID).Updates(map[string]any{
			"current_release_id":  rel.ID,
			"active_operation_id": "",
			"status":              domain.EnvStatusReady,
			"revision":            env.Revision + 1,
			"updated_at":          now,
		}).Error; err != nil {
			return err
		}
		if rel.RollbackOfReleaseID != "" && rel.PreviousReleaseID != "" && rel.PreviousReleaseID != rel.ID {
			_ = tx.Model(&domain.AppRelease{}).
				Where("id = ? AND status = ?", rel.PreviousReleaseID, domain.ReleaseStatusHealthy).
				Updates(map[string]any{"status": domain.ReleaseStatusRolledBack, "updated_at": now}).Error
		}
		return nil
	})

	rel.Status = domain.ReleaseStatusHealthy
	rel.Error = ""
	rel.Revision++
	rel.UpdatedAt = now
	env.CurrentReleaseID = rel.ID
	env.ActiveOperationID = ""
	env.Status = domain.EnvStatusReady
	env.Revision++
	env.UpdatedAt = now
	created.Operation.Status = "succeeded"
	created.Operation.Stage = domain.ReleaseStatusHealthy
	created.Operation.Error = ""
	created.Operation.UpdatedAt = now
	for i := range created.Resources {
		created.Resources[i].Status = domain.ReleaseResourceHealthy
		if applyRes.UID != "" {
			created.Resources[i].TargetUID = applyRes.UID
		}
		if applyRes.ResourceVersion != "" {
			created.Resources[i].ResourceVersion = applyRes.ResourceVersion
		}
		created.Resources[i].UpdatedAt = now
	}
}

func (a *API) finalizeLiveReleaseError(ctx context.Context, created *application.CreateReleaseResult, err error, uncertain bool) {
	rel := &created.Release
	env := &created.Environment
	now := time.Now().UTC()
	msg := strings.TrimSpace(err.Error())
	if len(msg) > 512 {
		msg = msg[:512]
	}

	if uncertain {
		_ = a.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
			if err := tx.Model(&domain.AppRelease{}).Where("id = ?", rel.ID).Updates(map[string]any{
				"status":     domain.ReleaseStatusUnknown,
				"error":      msg,
				"revision":   rel.Revision + 1,
				"updated_at": now,
			}).Error; err != nil {
				return err
			}
			_ = tx.Model(&domain.ReleaseResource{}).Where("release_id = ?", rel.ID).Updates(map[string]any{
				"status":     domain.ReleaseResourceUnknown,
				"updated_at": now,
			}).Error
			if rel.OperationID != "" {
				_ = tx.Model(&domain.Operation{}).Where("id = ?", rel.OperationID).Updates(map[string]any{
					"status":     "unknown",
					"stage":      domain.ReleaseStatusVerifying,
					"error":      msg,
					"updated_at": now,
				}).Error
			}
			return tx.Model(&domain.Environment{}).Where("id = ?", env.ID).Updates(map[string]any{
				"status":     domain.EnvStatusUnknownFrozen,
				"revision":   env.Revision + 1,
				"updated_at": now,
			}).Error
		})
		rel.Status = domain.ReleaseStatusUnknown
		rel.Error = msg
		rel.Revision++
		rel.UpdatedAt = now
		env.Status = domain.EnvStatusUnknownFrozen
		env.Revision++
		env.UpdatedAt = now
		created.Operation.Status = "unknown"
		created.Operation.Stage = domain.ReleaseStatusVerifying
		created.Operation.Error = msg
		created.Operation.UpdatedAt = now
		for i := range created.Resources {
			created.Resources[i].Status = domain.ReleaseResourceUnknown
			created.Resources[i].UpdatedAt = now
		}
		return
	}

	_ = a.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Model(&domain.AppRelease{}).Where("id = ?", rel.ID).Updates(map[string]any{
			"status":     domain.ReleaseStatusFailed,
			"error":      msg,
			"revision":   rel.Revision + 1,
			"updated_at": now,
		}).Error; err != nil {
			return err
		}
		_ = tx.Model(&domain.ReleaseResource{}).Where("release_id = ?", rel.ID).Updates(map[string]any{
			"status":     domain.ReleaseResourceFailed,
			"updated_at": now,
		}).Error
		if rel.OperationID != "" {
			_ = tx.Model(&domain.Operation{}).Where("id = ?", rel.OperationID).Updates(map[string]any{
				"status":     "failed",
				"stage":      domain.ReleaseStatusFailed,
				"error":      msg,
				"updated_at": now,
			}).Error
		}
		envUpdates := map[string]any{
			"active_operation_id": "",
			"revision":            env.Revision + 1,
			"updated_at":          now,
		}
		if env.DesiredReleaseID == rel.ID {
			envUpdates["desired_release_id"] = env.CurrentReleaseID
		}
		if err := tx.Model(&domain.Environment{}).Where("id = ?", env.ID).Updates(envUpdates).Error; err != nil {
			return err
		}
		return application.ReleasePinForAppRelease(tx, env.ProjectID, rel.ID, env.CurrentReleaseID)
	})
	rel.Status = domain.ReleaseStatusFailed
	rel.Error = msg
	rel.Revision++
	rel.UpdatedAt = now
	if env.DesiredReleaseID == rel.ID {
		env.DesiredReleaseID = env.CurrentReleaseID
	}
	env.ActiveOperationID = ""
	env.Revision++
	env.UpdatedAt = now
	created.Operation.Status = "failed"
	created.Operation.Stage = domain.ReleaseStatusFailed
	created.Operation.Error = msg
	created.Operation.UpdatedAt = now
	for i := range created.Resources {
		created.Resources[i].Status = domain.ReleaseResourceFailed
		created.Resources[i].UpdatedAt = now
	}
}

func (a *API) resolveLiveReleaseSpec(ctx context.Context, rel domain.AppRelease) (imageRef string, replicas int32, containerPort int32, nodePort int32, memoryLimit string, err error) {
	replicas = 1
	if strings.TrimSpace(rel.ManifestJSON) != "" {
		var manifest map[string]any
		dec := json.NewDecoder(strings.NewReader(rel.ManifestJSON))
		dec.UseNumber()
		if dec.Decode(&manifest) == nil {
			if rawRef, ok := manifest["image_ref"].(string); ok && strings.TrimSpace(rawRef) != "" {
				imageRef = strings.TrimSpace(rawRef)
			}
			if rawRep, ok := manifest["replicas"].(json.Number); ok {
				if n, nErr := rawRep.Int64(); nErr == nil && n > 0 {
					replicas = int32(n)
				}
			}
			if rawPort, ok := manifest["container_port"].(json.Number); ok {
				if n, nErr := rawPort.Int64(); nErr == nil && n > 0 && n <= 65535 {
					containerPort = int32(n)
				}
			}
			if rawNP, ok := manifest["node_port"].(json.Number); ok {
				if n, nErr := rawNP.Int64(); nErr == nil && n >= 30000 && n <= 32767 {
					nodePort = int32(n)
				}
			}
			if rawMem, ok := manifest["memory_limit"].(string); ok && strings.TrimSpace(rawMem) != "" {
				memoryLimit = strings.TrimSpace(rawMem)
			}
		}
	}
	if imageRef != "" {
		return imageRef, replicas, containerPort, nodePort, memoryLimit, nil
	}
	if rel.RegistryRepositoryID == "" {
		return "", replicas, containerPort, nodePort, memoryLimit, fmt.Errorf("release has neither manifest.image_ref nor registry_repository_id")
	}
	var repo domain.RegistryRepository
	if err := a.DB.WithContext(ctx).First(&repo, "id = ?", rel.RegistryRepositoryID).Error; err != nil {
		return "", replicas, containerPort, nodePort, memoryLimit, fmt.Errorf("load registry repository: %w", err)
	}
	repoPath := strings.Trim(strings.TrimSpace(repo.FullPath), "/")
	if repoPath == "" {
		repoPath = strings.Trim(strings.TrimSpace(repo.Name), "/")
	}
	if repoPath == "" {
		return "", replicas, containerPort, nodePort, memoryLimit, fmt.Errorf("registry repository has empty name")
	}
	pullHost := strings.TrimSpace(os.Getenv("SAILLET_OCI_PULL_HOST"))
	pullHost = strings.TrimPrefix(pullHost, "https://")
	pullHost = strings.TrimPrefix(pullHost, "http://")
	pullHost = strings.TrimRight(pullHost, "/")
	if pullHost != "" {
		return pullHost + "/" + repoPath + "@" + rel.ImageDigest, replicas, containerPort, nodePort, memoryLimit, nil
	}
	return repoPath + "@" + rel.ImageDigest, replicas, containerPort, nodePort, memoryLimit, nil
}

func parseStringMapJSON(raw string) map[string]string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var obj map[string]any
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&obj); err != nil || len(obj) == 0 {
		return nil
	}
	out := make(map[string]string, len(obj))
	for k, v := range obj {
		k = strings.TrimSpace(k)
		if k == "" || v == nil {
			continue
		}
		switch val := v.(type) {
		case string:
			out[k] = val
		case json.Number:
			out[k] = val.String()
		case bool:
			if val {
				out[k] = "true"
			} else {
				out[k] = "false"
			}
		default:
			if b, err := json.Marshal(val); err == nil {
				out[k] = string(b)
			}
		}
	}
	return out
}

func isUncertainLiveError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, publisher.ErrOutcomeUncertain) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func (a *API) reconcileEnvironment(c *gin.Context) {
	var env domain.Environment
	if a.DB.First(&env, "id = ?", c.Param("id")).Error != nil {
		a.fail(c, 404, "NOT_FOUND", "环境不存在或无权访问")
		return
	}
	if !a.guard(c, env.ProjectID, "read") {
		return
	}
	var in struct {
		TargetStateHealthy *bool `json:"target_state_healthy"`
	}
	if !a.bind(c, &in) {
		return
	}
	if in.TargetStateHealthy == nil {
		a.fail(c, 422, "VALIDATION_FAILED", "必须明确提供 target_state_healthy")
		return
	}
	a.mutate(c, gin.H{"environment_id": env.ID, "target_state_healthy": *in.TargetStateHealthy}, func(tx *gorm.DB) (any, int, error) {
		updated, err := application.ReconcileUnknownEnvironment(tx, env.ID, *in.TargetStateHealthy, user(c).ID)
		if err != nil {
			return nil, 0, releaseAPIError(err)
		}
		return updated, http.StatusOK, nil
	})
}

func (a *API) resolveEnvironmentWorkloadTarget(env domain.Environment) (domain.Cluster, string, string, string, error) {
	var cluster domain.Cluster
	if a.DB.First(&cluster, "id = ?", env.ClusterID).Error != nil {
		return cluster, "", "", "", problem(404, "NOT_FOUND", "绑定的集群不存在")
	}
	kubeRaw, err := a.decryptClusterKubeconfig(cluster)
	if err != nil {
		return cluster, "", "", "", problem(409, "KUBECONFIG_UNAVAILABLE", "目标集群尚未配置 Kubeconfig")
	}
	ns := strings.TrimSpace(env.Namespace)
	deployName := ""
	releaseID := env.CurrentReleaseID
	if releaseID == "" {
		releaseID = env.DesiredReleaseID
	}
	if releaseID != "" {
		var rr domain.ReleaseResource
		if a.DB.Where("release_id = ? AND LOWER(resource_kind) = ?", releaseID, "deployment").First(&rr).Error == nil {
			if strings.TrimSpace(rr.Namespace) != "" {
				ns = strings.TrimSpace(rr.Namespace)
			}
			deployName = strings.TrimSpace(rr.Name)
		}
	}
	if deployName == "" {
		var app domain.Application
		if a.DB.First(&app, "id = ?", env.ApplicationID).Error == nil && strings.TrimSpace(app.Slug) != "" {
			deployName = app.Slug + "-" + env.Name
		} else {
			deployName = env.Name
		}
	}
	if ns == "" {
		ns = "default"
	}
	return cluster, kubeRaw, ns, deployName, nil
}

func (a *API) getEnvironmentWorkloads(c *gin.Context) {
	var env domain.Environment
	if a.DB.First(&env, "id = ?", c.Param("id")).Error != nil {
		a.fail(c, 404, "NOT_FOUND", "运行环境不存在")
		return
	}
	if !a.guard(c, env.ProjectID, "read") {
		return
	}
	if env.TargetKind == "docker" {
		var node domain.ClusterNode
		var nodePtr *domain.ClusterNode
		if env.DockerNodeID != "" && a.DB.First(&node, "id = ?", env.DockerNodeID).Error == nil {
			nodePtr = &node
		}
		resources := []domain.DockerResource{}
		_ = a.DB.Where("environment_id = ? OR (node_id != '' AND node_id = ?)", env.ID, env.DockerNodeID).Order("created_at DESC").Limit(50).Find(&resources).Error
		a.ok(c, http.StatusOK, gin.H{
			"target_kind": "docker",
			"reachable":   nodePtr != nil,
			"node":        nodePtr,
			"resources":   resources,
		})
		return
	}
	_, kubeRaw, ns, deployName, probErr := a.resolveEnvironmentWorkloadTarget(env)
	if probErr != nil {
		var p *apiError
		if errors.As(probErr, &p) {
			a.ok(c, http.StatusOK, gin.H{"target_kind": "kubernetes", "namespace": env.Namespace, "reachable": false, "pods": []any{}, "events": []any{}, "error": p.Message})
			return
		}
		a.fail(c, 500, "INTERNAL_ERROR", probErr.Error())
		return
	}
	wl, _ := publisher.InspectKubernetesWorkload(c.Request.Context(), kubeRaw, ns, deployName)
	a.ok(c, http.StatusOK, gin.H{
		"target_kind":     "kubernetes",
		"namespace":       ns,
		"deployment_name": deployName,
		"reachable":       wl != nil && wl.Reachable,
		"deployment":      wl.Deployment,
		"pods":            wl.Pods,
		"events":          wl.Events,
		"checked_at":      wl.CheckedAt,
		"error":           wl.Error,
	})
}

func (a *API) resolveEnvironmentLogRequest(c *gin.Context) (kubeRaw, ns string, wl *publisher.K8sWorkloadStatus, chosenPod *publisher.K8sPodSummary, reqContainer string, tail int, timestamps bool, ok bool) {
	var env domain.Environment
	if a.DB.First(&env, "id = ?", c.Param("id")).Error != nil {
		a.fail(c, 404, "NOT_FOUND", "运行环境不存在")
		return "", "", nil, nil, "", 0, false, false
	}
	if !a.guard(c, env.ProjectID, "read") {
		return "", "", nil, nil, "", 0, false, false
	}
	if env.TargetKind != "kubernetes" {
		a.fail(c, 422, "VALIDATION_FAILED", "当前环境非 Kubernetes 目标，无法读取 Pod 日志")
		return "", "", nil, nil, "", 0, false, false
	}
	_, kubeRaw, ns, deployName, probErr := a.resolveEnvironmentWorkloadTarget(env)
	if probErr != nil {
		var p *apiError
		if errors.As(probErr, &p) {
			a.fail(c, p.Status, p.Code, p.Message)
			return "", "", nil, nil, "", 0, false, false
		}
		a.fail(c, 500, "INTERNAL_ERROR", probErr.Error())
		return "", "", nil, nil, "", 0, false, false
	}
	wl, err := publisher.InspectKubernetesWorkload(c.Request.Context(), kubeRaw, ns, deployName)
	if err != nil || wl == nil || !wl.Reachable {
		msg := "无法连接 Kubernetes API 读取 Pod 列表"
		if wl != nil && wl.Error != "" {
			msg = wl.Error
		}
		a.fail(c, 502, "KUBERNETES_UNREACHABLE", msg)
		return "", "", nil, nil, "", 0, false, false
	}
	tail = 200
	if rawTail := strings.TrimSpace(c.Query("tail")); rawTail != "" {
		if parsed, convErr := strconv.Atoi(rawTail); convErr == nil {
			tail = parsed
		}
	}
	timestamps = c.Query("timestamps") != "false"
	if len(wl.Pods) == 0 {
		return kubeRaw, ns, wl, nil, "", tail, timestamps, true
	}
	reqPod := strings.TrimSpace(c.Query("pod"))
	if reqPod != "" {
		for i := range wl.Pods {
			if wl.Pods[i].Name == reqPod {
				chosenPod = &wl.Pods[i]
				break
			}
		}
		if chosenPod == nil {
			a.fail(c, 404, "NOT_FOUND", "指定的 Pod 不属于当前应用环境")
			return "", "", nil, nil, "", 0, false, false
		}
	} else {
		chosenPod = &wl.Pods[0]
		for i := range wl.Pods {
			if wl.Pods[i].Ready || strings.EqualFold(wl.Pods[i].Phase, "Running") {
				chosenPod = &wl.Pods[i]
				break
			}
		}
	}
	reqContainer = strings.TrimSpace(c.Query("container"))
	if reqContainer == "" && len(chosenPod.Containers) > 0 {
		reqContainer = chosenPod.Containers[0]
	}
	return kubeRaw, ns, wl, chosenPod, reqContainer, tail, timestamps, true
}

func readBoundedLogLine(br *bufio.Reader, maxBytes int) (string, error) {
	var buf []byte
	for {
		frag, err := br.ReadSlice('\n')
		buf = append(buf, frag...)
		if err == bufio.ErrBufferFull {
			if len(buf) >= maxBytes {
				return strings.TrimRight(string(buf), "\r\n"), nil
			}
			continue
		}
		if len(buf) > 0 {
			line := strings.TrimRight(string(buf), "\r\n")
			if err == io.EOF {
				return line, nil
			}
			return line, err
		}
		return "", err
	}
}

func (a *API) getEnvironmentLogs(c *gin.Context) {
	kubeRaw, ns, wl, chosenPod, reqContainer, tail, timestamps, ok := a.resolveEnvironmentLogRequest(c)
	if !ok {
		return
	}
	if chosenPod == nil {
		a.ok(c, http.StatusOK, gin.H{"pod": "", "container": "", "containers": []string{}, "logs": "", "truncated": false})
		return
	}
	logs, truncated, logErr := publisher.FetchKubernetesPodLogs(c.Request.Context(), kubeRaw, ns, chosenPod.Name, reqContainer, tail, timestamps)
	if logErr != nil {
		a.fail(c, 502, "KUBERNETES_LOG_ERROR", logErr.Error())
		return
	}
	a.ok(c, http.StatusOK, gin.H{
		"pod":        chosenPod.Name,
		"container":  reqContainer,
		"containers": chosenPod.Containers,
		"pods":       wl.Pods,
		"logs":       logs,
		"truncated":  truncated,
	})
}

func (a *API) streamEnvironmentLogs(c *gin.Context) {
	kubeRaw, ns, wl, chosenPod, reqContainer, tail, timestamps, ok := a.resolveEnvironmentLogRequest(c)
	if !ok {
		return
	}
	if chosenPod == nil || len(wl.Pods) == 0 {
		a.fail(c, 404, "NO_RUNNING_POD", "当前环境暂无运行中的 Pod")
		return
	}

	streamCtx, cancelStream := context.WithCancel(c.Request.Context())
	defer cancelStream()

	stream, logErr := publisher.OpenKubernetesPodLogStream(streamCtx, kubeRaw, ns, chosenPod.Name, reqContainer, tail, timestamps)
	if logErr != nil {
		a.fail(c, 502, "KUBERNETES_LOG_ERROR", logErr.Error())
		return
	}

	rc := http.NewResponseController(c.Writer)
	_ = rc.SetWriteDeadline(time.Time{})

	c.Header("Content-Type", "text/event-stream; charset=utf-8")
	c.Header("Cache-Control", "no-cache, no-store, must-revalidate")
	c.Header("Connection", "keep-alive")
	c.Header("X-Accel-Buffering", "no")
	c.Status(http.StatusOK)
	c.Writer.Flush()

	writeSSE := func(event string, payload any) bool {
		encoded, err := json.Marshal(payload)
		if err != nil {
			return false
		}
		if _, err := fmt.Fprintf(c.Writer, "event: %s\ndata: %s\n\n", event, encoded); err != nil {
			return false
		}
		c.Writer.Flush()
		return true
	}

	if !writeSSE("meta", gin.H{
		"pod":        chosenPod.Name,
		"container":  reqContainer,
		"containers": chosenPod.Containers,
	}) {
		_ = stream.Close()
		return
	}

	type logChunk struct {
		line string
		err  error
	}
	chunks := make(chan logChunk, 64)
	readDone := make(chan struct{})
	defer func() {
		cancelStream()
		_ = stream.Close()
		<-readDone
	}()

	go func() {
		defer close(readDone)
		br := bufio.NewReaderSize(stream, 16*1024)
		for {
			line, rErr := readBoundedLogLine(br, 64*1024)
			if rErr != nil {
				select {
				case chunks <- logChunk{err: rErr}:
				case <-streamCtx.Done():
				}
				return
			}
			select {
			case chunks <- logChunk{line: line}:
			case <-streamCtx.Done():
				return
			}
		}
	}()

	keepalive := time.NewTicker(15 * time.Second)
	defer keepalive.Stop()

	flushTerminal := func(tErr error) {
		if errors.Is(tErr, io.EOF) {
			_ = writeSSE("end", gin.H{"reason": "eof"})
		} else if streamCtx.Err() == nil {
			_ = writeSSE("error", gin.H{"message": tErr.Error()})
		}
	}

	for {
		select {
		case <-streamCtx.Done():
			return
		case <-keepalive.C:
			if _, wErr := io.WriteString(c.Writer, ": keepalive\n\n"); wErr != nil {
				return
			}
			c.Writer.Flush()
		case ch := <-chunks:
			if ch.err != nil {
				flushTerminal(ch.err)
				return
			}
			batch := make([]string, 1, 64)
			batch[0] = ch.line
			var terminalErr error
		drain:
			for len(batch) < 64 {
				select {
				case next := <-chunks:
					if next.err != nil {
						terminalErr = next.err
						break drain
					}
					batch = append(batch, next.line)
				default:
					break drain
				}
			}
			if !writeSSE("log", gin.H{"lines": batch}) {
				return
			}
			if terminalErr != nil {
				flushTerminal(terminalErr)
				return
			}
		}
	}
}

func (a *API) restartEnvironment(c *gin.Context) {
	var env domain.Environment
	if a.DB.First(&env, "id = ?", c.Param("id")).Error != nil {
		a.fail(c, 404, "NOT_FOUND", "运行环境不存在")
		return
	}
	if !a.guard(c, env.ProjectID, "deploy") {
		return
	}
	if env.TargetKind != "kubernetes" {
		a.fail(c, 422, "VALIDATION_FAILED", "仅 Kubernetes 环境支持滚动重启")
		return
	}
	_, kubeRaw, ns, deployName, probErr := a.resolveEnvironmentWorkloadTarget(env)
	if probErr != nil {
		var p *apiError
		if errors.As(probErr, &p) {
			a.fail(c, p.Status, p.Code, p.Message)
			return
		}
		a.fail(c, 500, "INTERNAL_ERROR", probErr.Error())
		return
	}
	if err := publisher.RestartKubernetesDeployment(c.Request.Context(), kubeRaw, ns, deployName); err != nil {
		a.fail(c, 502, "KUBERNETES_OP_FAILED", err.Error())
		return
	}
	_ = a.DB.Transaction(func(tx *gorm.DB) error {
		return audit(tx, c, user(c).ID, env.ProjectID, "environment.restart", env.ID, "succeeded")
	})
	a.ok(c, http.StatusOK, gin.H{"restarted": true, "namespace": ns, "deployment": deployName, "restarted_at": time.Now().UTC()})
}

func (a *API) scaleEnvironment(c *gin.Context) {
	var env domain.Environment
	if a.DB.First(&env, "id = ?", c.Param("id")).Error != nil {
		a.fail(c, 404, "NOT_FOUND", "运行环境不存在")
		return
	}
	if !a.guard(c, env.ProjectID, "deploy") {
		return
	}
	if env.TargetKind != "kubernetes" {
		a.fail(c, 422, "VALIDATION_FAILED", "仅 Kubernetes 环境支持副本扩缩容")
		return
	}
	var in struct {
		Replicas *int32 `json:"replicas"`
	}
	if !a.bind(c, &in) || in.Replicas == nil || *in.Replicas < 0 || *in.Replicas > 20 {
		a.fail(c, 422, "VALIDATION_FAILED", "副本数须在 0–20 之间")
		return
	}
	_, kubeRaw, ns, deployName, probErr := a.resolveEnvironmentWorkloadTarget(env)
	if probErr != nil {
		var p *apiError
		if errors.As(probErr, &p) {
			a.fail(c, p.Status, p.Code, p.Message)
			return
		}
		a.fail(c, 500, "INTERNAL_ERROR", probErr.Error())
		return
	}
	if err := publisher.ScaleKubernetesDeployment(c.Request.Context(), kubeRaw, ns, deployName, *in.Replicas); err != nil {
		a.fail(c, 502, "KUBERNETES_OP_FAILED", err.Error())
		return
	}
	_ = a.DB.Transaction(func(tx *gorm.DB) error {
		return audit(tx, c, user(c).ID, env.ProjectID, "environment.scale", env.ID, "succeeded")
	})
	a.ok(c, http.StatusOK, gin.H{"scaled": true, "namespace": ns, "deployment": deployName, "replicas": *in.Replicas})
}
