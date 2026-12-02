package transport

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"gorm.io/gorm"
	"saillet/internal/application"
	"saillet/internal/domain"
)

func (a *API) registerRegistryRoutes(auth *gin.RouterGroup) {
	auth.GET("/registry/projects/:id/usage", a.registryProjectUsage)
	auth.PATCH("/registry/projects/:id/quota", a.updateRegistryProjectQuota)

	auth.GET("/projects/:id/registry/repositories", a.listRegistryRepositories)
	auth.POST("/projects/:id/registry/repositories", a.createRegistryRepository)
	auth.PATCH("/registry/repositories/:id", a.updateRegistryRepository)
	auth.DELETE("/registry/repositories/:id", a.deleteRegistryRepository)

	auth.GET("/registry/repositories/:id/tags", a.listRegistryRepositoryTags)
	auth.GET("/registry/repositories/:id/artifacts/:digest", a.getRegistryArtifactDetail)
	auth.DELETE("/registry/repositories/:id/artifacts/:digest", a.deleteRegistryArtifact)
	auth.DELETE("/registry/repositories/:id/tags/:tag", a.deleteRegistryRepositoryTag)
	auth.GET("/registry/repositories/:id/images/:ref/inspect", a.inspectRegistryImage)
	auth.GET("/registry/repositories/:id/images/:ref/export", a.exportRegistryImageTar)

	auth.GET("/projects/:id/registry/pins", a.listRegistryPins)
	auth.POST("/projects/:id/registry/pins", a.createRegistryPin)
	auth.DELETE("/registry/pins/:id", a.deleteRegistryPin)

	auth.GET("/projects/:id/registry/retention-policies", a.listRetentionPolicies)
	auth.POST("/projects/:id/registry/retention-policies", a.upsertRetentionPolicy)
	auth.POST("/registry/retention-policies/:id/preview", a.previewRetentionPolicy)
	auth.POST("/registry/retention-policies/:id/execute", a.executeRetentionPolicy)

	auth.GET("/projects/:id/registry/scans", a.listRegistryScans)
	auth.POST("/projects/:id/registry/scans", a.recordRegistryScan)
	auth.POST("/projects/:id/registry/scans/run", a.runRegistryScan)
	auth.GET("/registry/scans/:id", a.getRegistryScan)
	auth.GET("/registry/scans/:id/report.pdf", a.downloadRegistryScanPDF)
	auth.POST("/projects/:id/registry/scan-exceptions", a.createRegistryScanException)
}

func registryAPIError(err error) error {
	var re *application.RegistryError
	if !errors.As(err, &re) {
		return err
	}
	status := http.StatusUnprocessableEntity
	switch {
	case errors.Is(err, application.ErrRegistryNotFound), errors.Is(err, application.ErrTagNotFound):
		status = http.StatusNotFound
	case errors.Is(err, application.ErrRegistryForbidden):
		status = http.StatusForbidden
	case errors.Is(err, application.ErrReservedPinPrefix):
		status = http.StatusForbidden
	case errors.Is(err, application.ErrPinProtected):
		status = http.StatusConflict
	case errors.Is(err, application.ErrQuotaExceeded):
		status = http.StatusUnprocessableEntity
	}
	return problem(status, re.Code, re.Message)
}

func (a *API) bindRegistryOptionalEmpty(c *gin.Context) bool {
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
	var empty struct{}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&empty) != nil || dec.Decode(new(any)) != io.EOF {
		a.fail(c, 400, "INVALID_REQUEST", "请求格式无效或包含未知字段")
		return false
	}
	return true
}

func (a *API) registryProjectUsage(c *gin.Context) {
	projectID := c.Param("id")
	if !a.guard(c, projectID, "read") {
		return
	}
	ns, err := application.EnsureRegistryNamespace(a.DB, projectID, application.DefaultProjectQuotaCap)
	if err != nil {
		if errors.Is(err, application.ErrRegistryNotFound) {
			a.fail(c, 404, "NOT_FOUND", "项目不存在或无权访问")
			return
		}
		a.fail(c, 503, "DATABASE_UNAVAILABLE", "镜像配额信息暂不可用")
		return
	}
	var repoCount, pinCount int64
	_ = a.DB.Model(&domain.RegistryRepository{}).Where("project_id = ?", projectID).Count(&repoCount).Error
	_ = a.DB.Model(&domain.ArtifactPin{}).Where("project_id = ? AND active = ?", projectID, true).Count(&pinCount).Error
	a.ok(c, 200, gin.H{
		"namespace":      ns,
		"repositories":   repoCount,
		"active_pins":    pinCount,
		"available_bytes": maxInt64Zero(ns.QuotaBytes - ns.UsedBytes - ns.ReservedBytes),
	})
}

func maxInt64Zero(v int64) int64 {
	if v < 0 {
		return 0
	}
	return v
}

func (a *API) updateRegistryProjectQuota(c *gin.Context) {
	projectID := c.Param("id")
	if !a.guard(c, projectID, "project:edit") {
		return
	}
	var in struct {
		QuotaBytes int64 `json:"quota_bytes"`
	}
	if !a.bind(c, &in) {
		return
	}
	if in.QuotaBytes < 0 {
		a.fail(c, 422, "VALIDATION_FAILED", "quota_bytes 不能为负数")
		return
	}
	a.mutate(c, gin.H{"project_id": projectID, "quota_bytes": in.QuotaBytes}, func(tx *gorm.DB) (any, int, error) {
		ns, err := application.SetProjectQuota(tx, projectID, in.QuotaBytes)
		if err != nil {
			return nil, 0, registryAPIError(err)
		}
		return ns, 200, audit(tx, c, user(c).ID, projectID, "registry.quota.update", ns.ID, "succeeded")
	})
}

func (a *API) listRegistryRepositories(c *gin.Context) {
	projectID := c.Param("id")
	if !a.guard(c, projectID, "read") {
		return
	}
	items := []domain.RegistryRepository{}
	q := a.DB.Where("project_id = ?", projectID).Order("id")
	if cur := c.Query("cursor"); cur != "" {
		q = q.Where("id > ?", cur)
	}
	if q.Limit(101).Find(&items).Error != nil {
		a.fail(c, 503, "DATABASE_UNAVAILABLE", "镜像仓库暂不可用")
		return
	}
	next := ""
	if len(items) > 100 {
		next = items[99].ID
		items = items[:100]
	}
	a.ok(c, 200, gin.H{"items": items, "next_cursor": next})
}

func (a *API) createRegistryRepository(c *gin.Context) {
	projectID := c.Param("id")
	if !a.guard(c, projectID, "repo:create") {
		return
	}
	var in struct {
		Name        string `json:"name"`
		Visibility  string `json:"visibility"`
		Description string `json:"description"`
	}
	if !a.bind(c, &in) {
		return
	}
	in.Name = strings.TrimSpace(in.Name)
	in.Visibility = strings.TrimSpace(in.Visibility)
	in.Description = strings.TrimSpace(in.Description)
	if len(in.Description) > 500 {
		a.fail(c, 422, "VALIDATION_FAILED", "仓库描述长度不得超过 500 字符")
		return
	}
	if in.Visibility == "" {
		in.Visibility = "private"
	}
	if in.Visibility != "private" && in.Visibility != "internal" && in.Visibility != "public" {
		a.fail(c, 422, "VALIDATION_FAILED", "visibility 必须为 private、internal 或 public")
		return
	}
	var project domain.Project
	if a.DB.First(&project, "id = ?", projectID).Error != nil {
		a.fail(c, 404, "NOT_FOUND", "项目不存在或无权访问")
		return
	}
	if _, _, err := application.NormalizeOCIRepoPath(project.Slug + "/" + in.Name); err != nil {
		a.fail(c, 422, "VALIDATION_FAILED", "镜像仓库名称不符合 OCI 命名规范")
		return
	}

	a.mutate(c, gin.H{"project_id": projectID, "name": in.Name, "visibility": in.Visibility, "description": in.Description}, func(tx *gorm.DB) (any, int, error) {
		if _, err := application.EnsureRegistryNamespace(tx, projectID, application.DefaultProjectQuotaCap); err != nil {
			return nil, 0, registryAPIError(err)
		}
		repo := domain.RegistryRepository{
			ID:          uuid.NewString(),
			ProjectID:   projectID,
			Name:        in.Name,
			FullPath:    project.Slug + "/" + in.Name,
			Visibility:  in.Visibility,
			Description: in.Description,
			CreatedAt:   time.Now().UTC(),
		}
		if err := tx.Create(&repo).Error; err != nil {
			return nil, 0, err
		}
		return repo, 201, audit(tx, c, user(c).ID, projectID, "registry.repository.create", repo.ID, "succeeded")
	})
}

func (a *API) listRegistryRepositoryTags(c *gin.Context) {
	var repo domain.RegistryRepository
	if a.DB.First(&repo, "id = ?", c.Param("id")).Error != nil {
		a.fail(c, 404, "NOT_FOUND", "镜像仓库不存在")
		return
	}
	if !a.guard(c, repo.ProjectID, "read") {
		return
	}
	tags := []domain.OCITag{}
	if a.DB.Where("repository_id = ?", repo.ID).Order("updated_at DESC, id DESC").Limit(200).Find(&tags).Error != nil {
		a.fail(c, 503, "DATABASE_UNAVAILABLE", "标签列表暂不可用")
		return
	}
	type tagSummary struct {
		ID            string `json:"id"`
		Tag           string `json:"tag"`
		Digest        string `json:"digest"`
		SizeBytes     int64  `json:"size_bytes"`
		Pinned        bool   `json:"pinned"`
		LatestScanID  string `json:"latest_scan_id,omitempty"`
		ScanStatus    string `json:"scan_status,omitempty"`
		CriticalCount int    `json:"critical_count"`
		HighCount     int    `json:"high_count"`
	}
	summaries := make([]tagSummary, 0, len(tags))
	for _, tg := range tags {
		var obj domain.OCIObject
		_ = a.DB.First(&obj, "digest = ?", tg.Digest).Error
		var totalSize int64 = obj.SizeBytes
		var edges []domain.OCIEdge
		if a.DB.Where("parent_digest = ?", tg.Digest).Find(&edges).Error == nil {
			for _, e := range edges {
				var child domain.OCIObject
				if a.DB.First(&child, "digest = ?", e.ChildDigest).Error == nil {
					totalSize += child.SizeBytes
				}
			}
		}
		var pinCount int64
		_ = a.DB.Model(&domain.ArtifactPin{}).Where("repository_id = ? AND digest = ? AND active = ?", repo.ID, tg.Digest, true).Count(&pinCount).Error
		var scan domain.ScanReport
		ts := tagSummary{
			ID:        tg.ID,
			Tag:       tg.Tag,
			Digest:    tg.Digest,
			SizeBytes: totalSize,
			Pinned:    pinCount > 0,
		}
		if a.DB.Where("project_id = ? AND digest = ?", repo.ProjectID, tg.Digest).Order("scanned_at DESC, id DESC").First(&scan).Error == nil {
			ts.LatestScanID = scan.ID
			ts.ScanStatus = scan.Status
			if scan.Status == "passed" || scan.Status == "failed" {
				ts.CriticalCount = scan.CriticalCount
				ts.HighCount = scan.HighCount
			}
		}
		summaries = append(summaries, ts)
	}
	a.ok(c, 200, gin.H{"items": tags, "tag_summaries": summaries, "next_cursor": ""})
}

func (a *API) getRegistryArtifactDetail(c *gin.Context) {
	var repo domain.RegistryRepository
	if a.DB.First(&repo, "id = ?", c.Param("id")).Error != nil {
		a.fail(c, 404, "NOT_FOUND", "镜像仓库不存在")
		return
	}
	if !a.guard(c, repo.ProjectID, "read") {
		return
	}
	digest := c.Param("digest")
	if !application.IsValidOCIDigest(digest) {
		a.fail(c, 400, "DIGEST_INVALID", "无效的制品 digest")
		return
	}
	var obj domain.OCIObject
	if a.DB.First(&obj, "digest = ?", digest).Error != nil {
		a.fail(c, 404, "NOT_FOUND", "制品不存在")
		return
	}
	var refCount int64
	_ = a.DB.Model(&domain.ProjectObjectRef{}).Where("project_id = ? AND digest = ?", repo.ProjectID, digest).Count(&refCount).Error
	var tagCount int64
	_ = a.DB.Model(&domain.OCITag{}).Where("repository_id = ? AND digest = ?", repo.ID, digest).Count(&tagCount).Error
	if refCount == 0 && tagCount == 0 {
		a.fail(c, 404, "NOT_FOUND", "制品不属于当前仓库或项目")
		return
	}
	var edges []domain.OCIEdge
	_ = a.DB.Where("parent_digest = ?", digest).Order("ordinal ASC, child_digest ASC").Find(&edges).Error
	var tags []domain.OCITag
	_ = a.DB.Where("repository_id = ? AND digest = ?", repo.ID, digest).Order("tag ASC").Find(&tags).Error
	var pins []domain.ArtifactPin
	_ = a.DB.Where("repository_id = ? AND digest = ? AND active = ?", repo.ID, digest, true).Find(&pins).Error
	gate, _ := application.EvaluateProductionScanGate(a.DB, repo.ProjectID, digest, 24*time.Hour)

	a.ok(c, 200, gin.H{
		"repository": repo,
		"object":     obj,
		"children":   edges,
		"tags":       tags,
		"pins":       pins,
		"scan_gate":  gate,
	})
}

func (a *API) deleteRegistryRepositoryTag(c *gin.Context) {
	var repo domain.RegistryRepository
	if a.DB.First(&repo, "id = ?", c.Param("id")).Error != nil {
		a.fail(c, 404, "NOT_FOUND", "镜像仓库不存在")
		return
	}
	if !a.guard(c, repo.ProjectID, "repo:write") {
		return
	}
	tag := c.Param("tag")
	var deletedDigest string
	a.mutate(c, gin.H{"repository_id": repo.ID, "tag": tag}, func(tx *gorm.DB) (any, int, error) {
		res, err := application.DeleteTag(tx, repo.ProjectID, repo.ID, tag, user(c).ID)
		if err != nil {
			return nil, 0, registryAPIError(err)
		}
		deletedDigest = res.Digest
		return res, 200, audit(tx, c, user(c).ID, repo.ProjectID, "registry.tag.delete", repo.ID+":"+tag, "succeeded")
	})
	if deletedDigest != "" && a.RegistryUpstreamURL != "" {
		var remaining int64
		_ = a.DB.Model(&domain.OCITag{}).Where("repository_id = ? AND digest = ?", repo.ID, deletedDigest).Count(&remaining).Error
		if remaining == 0 {
			_ = application.DeleteUpstreamManifest(c.Request.Context(), a.RegistryHTTPClient, a.RegistryUpstreamURL, repo.FullPath, deletedDigest)
		}
	}
}

func (a *API) listRegistryPins(c *gin.Context) {
	projectID := c.Param("id")
	if !a.guard(c, projectID, "read") {
		return
	}
	items := []domain.ArtifactPin{}
	q := a.DB.Where("project_id = ?", projectID)
	if repoID := c.Query("repository_id"); repoID != "" {
		q = q.Where("repository_id = ?", repoID)
	}
	if active := c.Query("active"); active == "true" {
		q = q.Where("active = ?", true)
	} else if active == "false" {
		q = q.Where("active = ?", false)
	}
	if q.Order("created_at DESC, id DESC").Limit(200).Find(&items).Error != nil {
		a.fail(c, 503, "DATABASE_UNAVAILABLE", "保护 pin 暂不可用")
		return
	}
	a.ok(c, 200, list(items))
}

func (a *API) createRegistryPin(c *gin.Context) {
	projectID := c.Param("id")
	if !a.guard(c, projectID, "repo:protect") {
		return
	}
	var in struct {
		RepositoryID string `json:"repository_id"`
		Digest       string `json:"digest"`
		PinTag       string `json:"pin_tag"`
		Reason       string `json:"reason"`
		SourceKind   string `json:"source_kind"`
		SourceID     string `json:"source_id"`
	}
	if !a.bind(c, &in) {
		return
	}
	a.mutate(c, gin.H{"project_id": projectID, "input": in}, func(tx *gorm.DB) (any, int, error) {
		pin, err := application.CreatePin(tx, application.CreatePinInput{
			ProjectID:    projectID,
			RepositoryID: in.RepositoryID,
			Digest:       in.Digest,
			PinTag:       in.PinTag,
			Reason:       in.Reason,
			SourceKind:   in.SourceKind,
			SourceID:     in.SourceID,
			CreatedBy:    user(c).ID,
		})
		if err != nil {
			return nil, 0, registryAPIError(err)
		}
		return pin, 201, audit(tx, c, user(c).ID, projectID, "registry.pin.create", pin.ID, "succeeded")
	})
}

func (a *API) deleteRegistryPin(c *gin.Context) {
	var pin domain.ArtifactPin
	if a.DB.First(&pin, "id = ?", c.Param("id")).Error != nil {
		a.fail(c, 404, "NOT_FOUND", "pin 不存在")
		return
	}
	if !a.guard(c, pin.ProjectID, "repo:protect") {
		return
	}
	a.mutate(c, gin.H{"pin_id": pin.ID}, func(tx *gorm.DB) (any, int, error) {
		released, err := application.ReleasePin(tx, pin.ProjectID, pin.ID)
		if err != nil {
			return nil, 0, registryAPIError(err)
		}
		return released, 200, audit(tx, c, user(c).ID, pin.ProjectID, "registry.pin.release", pin.ID, "succeeded")
	})
}

func (a *API) listRetentionPolicies(c *gin.Context) {
	projectID := c.Param("id")
	if !a.guard(c, projectID, "read") {
		return
	}
	items := []domain.RetentionPolicy{}
	if a.DB.Where("project_id = ?", projectID).Order("id ASC").Limit(100).Find(&items).Error != nil {
		a.fail(c, 503, "DATABASE_UNAVAILABLE", "保留策略暂不可用")
		return
	}
	a.ok(c, 200, list(items))
}

func (a *API) upsertRetentionPolicy(c *gin.Context) {
	projectID := c.Param("id")
	if !a.guard(c, projectID, "repo:protect") {
		return
	}
	var in struct {
		RepositoryID string `json:"repository_id"`
		KeepLastN    int    `json:"keep_last_n"`
		MaxAgeDays   int    `json:"max_age_days"`
	}
	if !a.bind(c, &in) {
		return
	}
	a.mutate(c, gin.H{"project_id": projectID, "input": in}, func(tx *gorm.DB) (any, int, error) {
		pol, err := application.UpsertRetentionPolicy(tx, application.UpsertRetentionPolicyInput{
			ProjectID:    projectID,
			RepositoryID: in.RepositoryID,
			KeepLastN:    in.KeepLastN,
			MaxAgeDays:   in.MaxAgeDays,
			CreatedBy:    user(c).ID,
		})
		if err != nil {
			return nil, 0, registryAPIError(err)
		}
		return pol, 200, audit(tx, c, user(c).ID, projectID, "registry.retention.upsert", pol.ID, "succeeded")
	})
}

func (a *API) previewRetentionPolicy(c *gin.Context) {
	var pol domain.RetentionPolicy
	if a.DB.First(&pol, "id = ?", c.Param("id")).Error != nil {
		a.fail(c, 404, "NOT_FOUND", "保留策略不存在")
		return
	}
	if !a.guard(c, pol.ProjectID, "read") {
		return
	}
	if !a.bindRegistryOptionalEmpty(c) {
		return
	}
	preview, err := application.PreviewRetentionPolicy(a.DB, pol.ID)
	if err != nil {
		a.fail(c, 503, "DATABASE_UNAVAILABLE", "预览保留策略失败")
		return
	}
	a.ok(c, 200, preview)
}

func (a *API) executeRetentionPolicy(c *gin.Context) {
	var pol domain.RetentionPolicy
	if a.DB.First(&pol, "id = ?", c.Param("id")).Error != nil {
		a.fail(c, 404, "NOT_FOUND", "保留策略不存在")
		return
	}
	if !a.guard(c, pol.ProjectID, "repo:protect") {
		return
	}
	if !a.bindRegistryOptionalEmpty(c) {
		return
	}
	a.mutate(c, gin.H{"policy_id": pol.ID}, func(tx *gorm.DB) (any, int, error) {
		res, err := application.ExecuteRetentionPolicy(tx, pol.ID, user(c).ID)
		if err != nil {
			return nil, 0, registryAPIError(err)
		}
		return res, 200, audit(tx, c, user(c).ID, pol.ProjectID, "registry.retention.execute", pol.ID, "succeeded")
	})
}

func sanitizeScanReportView(r domain.ScanReport) gin.H {
	countsValid := r.Status == "passed" || r.Status == "failed"
	view := gin.H{
		"id":                 r.ID,
		"project_id":         r.ProjectID,
		"repository_id":      r.RepositoryID,
		"digest":             r.Digest,
		"architecture":       r.Architecture,
		"scanner_version":    r.ScannerVersion,
		"vuln_db_updated_at": r.VulnDBUpdatedAt,
		"status":             r.Status,
		"counts_valid":       countsValid,
		"summary_json":       r.SummaryJSON,
		"scanned_at":         r.ScannedAt,
	}
	if countsValid {
		view["critical_count"] = r.CriticalCount
		view["high_count"] = r.HighCount
		view["medium_count"] = r.MediumCount
		view["low_count"] = r.LowCount
	}
	return view
}

func (a *API) listRegistryScans(c *gin.Context) {
	projectID := c.Param("id")
	if !a.guard(c, projectID, "read") {
		return
	}
	items := []domain.ScanReport{}
	q := a.DB.Where("project_id = ?", projectID)
	if repoID := c.Query("repository_id"); repoID != "" {
		q = q.Where("repository_id = ?", repoID)
	}
	if digest := c.Query("digest"); digest != "" {
		q = q.Where("digest = ?", digest)
	}
	if q.Order("scanned_at DESC, id DESC").Limit(100).Find(&items).Error != nil {
		a.fail(c, 503, "DATABASE_UNAVAILABLE", "扫描报告暂不可用")
		return
	}
	out := make([]gin.H, 0, len(items))
	for _, item := range items {
		out = append(out, sanitizeScanReportView(item))
	}
	a.ok(c, 200, list(out))
}

func (a *API) recordRegistryScan(c *gin.Context) {
	projectID := c.Param("id")
	if !a.guard(c, projectID, "repo:write") {
		return
	}
	var in struct {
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
	}
	if !a.bind(c, &in) {
		return
	}
	a.mutate(c, gin.H{"project_id": projectID, "input": in}, func(tx *gorm.DB) (any, int, error) {
		report, err := application.RecordScanReport(tx, application.RecordScanReportInput{
			ProjectID:       projectID,
			RepositoryID:    in.RepositoryID,
			Digest:          in.Digest,
			Architecture:    in.Architecture,
			ScannerVersion:  in.ScannerVersion,
			VulnDBUpdatedAt: in.VulnDBUpdatedAt,
			Status:          in.Status,
			CriticalCount:   in.CriticalCount,
			HighCount:       in.HighCount,
			MediumCount:     in.MediumCount,
			LowCount:        in.LowCount,
			SummaryJSON:     in.SummaryJSON,
			ScannedAt:       time.Now().UTC(),
		})
		if err != nil {
			return nil, 0, registryAPIError(err)
		}
		return sanitizeScanReportView(report), 201, audit(tx, c, user(c).ID, projectID, "registry.scan.record", report.ID, "succeeded")
	})
}

func (a *API) createRegistryScanException(c *gin.Context) {
	projectID := c.Param("id")
	if !a.guard(c, projectID, "repo:protect") {
		return
	}
	var in struct {
		Digest    string    `json:"digest"`
		Reason    string    `json:"reason"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	if !a.bind(c, &in) {
		return
	}
	a.mutate(c, gin.H{"project_id": projectID, "input": in}, func(tx *gorm.DB) (any, int, error) {
		exc, err := application.CreateScanException(tx, application.CreateScanExceptionInput{
			ProjectID:  projectID,
			Digest:     in.Digest,
			Reason:     in.Reason,
			ApprovedBy: user(c).ID,
			ExpiresAt:  in.ExpiresAt,
		})
		if err != nil {
			return nil, 0, registryAPIError(err)
		}
		return exc, 201, audit(tx, c, user(c).ID, projectID, "registry.scan_exception.create", exc.ID, "succeeded")
	})
}
