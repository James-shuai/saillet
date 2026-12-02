package transport

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
	"saillet/internal/application"
	"saillet/internal/domain"
)

var safeFilenameChars = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

func sanitizeDownloadName(s string) string {
	cleaned := safeFilenameChars.ReplaceAllString(strings.TrimSpace(s), "-")
	cleaned = strings.Trim(cleaned, ".-")
	if cleaned == "" {
		return "image"
	}
	return cleaned
}

func (a *API) resolveRepoImageRef(repo domain.RegistryRepository, ref string) (digest string, tagName string, ok bool) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return "", "", false
	}
	if application.IsValidOCIDigest(ref) {
		var tagRow domain.OCITag
		if a.DB.Where("repository_id = ? AND digest = ?", repo.ID, ref).Order("updated_at DESC").First(&tagRow).Error == nil {
			tagName = tagRow.Tag
		}
		var refCount, tagCount int64
		_ = a.DB.Model(&domain.ProjectObjectRef{}).Where("project_id = ? AND digest = ?", repo.ProjectID, ref).Count(&refCount).Error
		_ = a.DB.Model(&domain.OCITag{}).Where("repository_id = ? AND digest = ?", repo.ID, ref).Count(&tagCount).Error
		return ref, tagName, refCount > 0 || tagCount > 0
	}
	if !application.IsValidOCITag(ref) {
		return "", "", false
	}
	var tagRow domain.OCITag
	if a.DB.Where("repository_id = ? AND tag = ?", repo.ID, ref).First(&tagRow).Error != nil {
		return "", "", false
	}
	return tagRow.Digest, tagRow.Tag, true
}

func (a *API) updateRegistryRepository(c *gin.Context) {
	var repo domain.RegistryRepository
	if a.DB.First(&repo, "id = ?", c.Param("id")).Error != nil {
		a.fail(c, http.StatusNotFound, "NOT_FOUND", "镜像仓库不存在")
		return
	}
	if !a.guard(c, repo.ProjectID, "repo:write") {
		return
	}
	var in struct {
		Visibility  *string `json:"visibility"`
		Description *string `json:"description"`
	}
	if !a.bind(c, &in) {
		return
	}
	newVis := repo.Visibility
	if in.Visibility != nil {
		newVis = strings.TrimSpace(*in.Visibility)
		if newVis != "private" && newVis != "internal" && newVis != "public" {
			a.fail(c, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "visibility 必须为 private、internal 或 public")
			return
		}
	}
	newDesc := repo.Description
	if in.Description != nil {
		newDesc = strings.TrimSpace(*in.Description)
		if len(newDesc) > 500 {
			a.fail(c, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "仓库描述长度不得超过 500 字符")
			return
		}
	}

	a.mutate(c, gin.H{"repository_id": repo.ID, "visibility": newVis, "description": newDesc}, func(tx *gorm.DB) (any, int, error) {
		if err := tx.Model(&domain.RegistryRepository{}).Where("id = ?", repo.ID).Updates(map[string]any{
			"visibility":  newVis,
			"description": newDesc,
		}).Error; err != nil {
			return nil, 0, err
		}
		repo.Visibility = newVis
		repo.Description = newDesc
		return repo, http.StatusOK, audit(tx, c, user(c).ID, repo.ProjectID, "registry.repository.update", repo.ID, "succeeded")
	})
}

func (a *API) deleteRegistryRepository(c *gin.Context) {
	var repo domain.RegistryRepository
	if a.DB.First(&repo, "id = ?", c.Param("id")).Error != nil {
		a.fail(c, http.StatusNotFound, "NOT_FOUND", "镜像仓库不存在")
		return
	}
	if !a.guard(c, repo.ProjectID, "repo:write") {
		return
	}
	var deletedTags []string
	var deletedDigests []string
	a.mutate(c, gin.H{"repository_id": repo.ID}, func(tx *gorm.DB) (any, int, error) {
		var pinCount int64
		if err := tx.Model(&domain.ArtifactPin{}).Where("repository_id = ? AND active = ?", repo.ID, true).Count(&pinCount).Error; err != nil {
			return nil, 0, err
		}
		if pinCount > 0 {
			return nil, 0, problem(http.StatusConflict, "PIN_PROTECTED", "镜像仓库下仍存在受保护的 Pin 制品，请先解除保护再删除")
		}
		var activeUploads int64
		if err := tx.Model(&domain.OCIUpload{}).Where("repository_id = ? AND status = ? AND expires_at > ?", repo.ID, "uploading", time.Now().UTC()).Count(&activeUploads).Error; err != nil {
			return nil, 0, err
		}
		if activeUploads > 0 {
			return nil, 0, problem(http.StatusConflict, "INVALID_STATE", "镜像仓库仍有正在进行的推送上传任务，请稍后重试")
		}
		var tags []domain.OCITag
		if err := tx.Where("repository_id = ?", repo.ID).Find(&tags).Error; err != nil {
			return nil, 0, err
		}
		seenDigest := map[string]bool{}
		for _, tg := range tags {
			deletedTags = append(deletedTags, tg.Tag)
			if !seenDigest[tg.Digest] {
				seenDigest[tg.Digest] = true
				deletedDigests = append(deletedDigests, tg.Digest)
			}
			if _, err := application.DeleteTag(tx, repo.ProjectID, repo.ID, tg.Tag, user(c).ID); err != nil {
				return nil, 0, registryAPIError(err)
			}
		}
		for _, model := range []any{
			&domain.ScanReport{},
			&domain.ArtifactPin{},
			&domain.RetentionPolicy{},
			&domain.RegistryOperation{},
			&domain.OCIUpload{},
		} {
			if err := tx.Where("repository_id = ?", repo.ID).Delete(model).Error; err != nil {
				return nil, 0, err
			}
		}
		if err := tx.Where("id = ?", repo.ID).Delete(&domain.RegistryRepository{}).Error; err != nil {
			return nil, 0, err
		}
		return gin.H{"deleted_id": repo.ID, "full_path": repo.FullPath, "deleted_tags": len(deletedTags)},
			http.StatusOK, audit(tx, c, user(c).ID, repo.ProjectID, "registry.repository.delete", repo.ID, "succeeded")
	})

	if a.RegistryUpstreamURL != "" {
		for _, dg := range deletedDigests {
			var remaining int64
			_ = a.DB.Model(&domain.OCITag{}).Where("repository_id = ? AND digest = ?", repo.ID, dg).Count(&remaining).Error
			if remaining == 0 {
				_ = application.DeleteUpstreamManifest(c.Request.Context(), a.RegistryHTTPClient, a.RegistryUpstreamURL, repo.FullPath, dg)
			}
		}
	}
}

func (a *API) deleteRegistryArtifact(c *gin.Context) {
	var repo domain.RegistryRepository
	if a.DB.First(&repo, "id = ?", c.Param("id")).Error != nil {
		a.fail(c, http.StatusNotFound, "NOT_FOUND", "镜像仓库不存在")
		return
	}
	if !a.guard(c, repo.ProjectID, "repo:write") {
		return
	}
	digest := strings.TrimSpace(c.Param("digest"))
	if !application.IsValidOCIDigest(digest) {
		a.fail(c, http.StatusBadRequest, "DIGEST_INVALID", "无效的镜像 digest")
		return
	}
	var deletedTags []string
	var reclaimed int64
	deletedOK := false
	a.mutate(c, gin.H{"repository_id": repo.ID, "digest": digest}, func(tx *gorm.DB) (any, int, error) {
		protected, pins, err := application.IsDigestProtectedByPin(tx, repo.ID, digest)
		if err != nil {
			return nil, 0, err
		}
		if protected {
			return nil, 0, problem(http.StatusConflict, "PIN_PROTECTED", fmt.Sprintf("制品受保护 Pin (%s) 保护，无法删除", pins[0].PinTag))
		}
		var tags []domain.OCITag
		if err := tx.Where("repository_id = ? AND digest = ?", repo.ID, digest).Find(&tags).Error; err != nil {
			return nil, 0, err
		}
		if len(tags) == 0 {
			return nil, 0, problem(http.StatusNotFound, "NOT_FOUND", "当前仓库中未找到指向该 digest 的镜像标签")
		}
		for _, tg := range tags {
			res, err := application.DeleteTag(tx, repo.ProjectID, repo.ID, tg.Tag, user(c).ID)
			if err != nil {
				return nil, 0, registryAPIError(err)
			}
			deletedTags = append(deletedTags, tg.Tag)
			reclaimed += res.ReclaimedLogicalBytes
		}
		deletedOK = true
		return gin.H{"digest": digest, "deleted_tags": deletedTags, "reclaimed_logical_bytes": reclaimed},
			http.StatusOK, audit(tx, c, user(c).ID, repo.ProjectID, "registry.artifact.delete", repo.ID+"@"+digest, "succeeded")
	})

	if deletedOK && a.RegistryUpstreamURL != "" {
		var remaining int64
		_ = a.DB.Model(&domain.OCITag{}).Where("repository_id = ? AND digest = ?", repo.ID, digest).Count(&remaining).Error
		if remaining == 0 {
			_ = application.DeleteUpstreamManifest(c.Request.Context(), a.RegistryHTTPClient, a.RegistryUpstreamURL, repo.FullPath, digest)
		}
	}
}

func (a *API) inspectRegistryImage(c *gin.Context) {
	var repo domain.RegistryRepository
	if a.DB.First(&repo, "id = ?", c.Param("id")).Error != nil {
		a.fail(c, http.StatusNotFound, "NOT_FOUND", "镜像仓库不存在")
		return
	}
	if !a.guard(c, repo.ProjectID, "read") {
		return
	}
	digest, tagName, ok := a.resolveRepoImageRef(repo, c.Param("ref"))
	if !ok {
		a.fail(c, http.StatusNotFound, "MANIFEST_UNKNOWN", "镜像或标签不存在")
		return
	}

	var inspect *application.ImageInspectResult
	if a.RegistryUpstreamURL != "" {
		res, err := application.InspectUpstreamImage(c.Request.Context(), a.RegistryHTTPClient, a.RegistryUpstreamURL, repo.FullPath, digest, tagName)
		if err == nil {
			inspect = res
		}
	}
	if inspect == nil {
		var obj domain.OCIObject
		_ = a.DB.First(&obj, "digest = ?", digest).Error
		var edges []domain.OCIEdge
		_ = a.DB.Where("parent_digest = ?", digest).Order("ordinal ASC").Find(&edges).Error
		layers := make([]application.ImageLayerInfo, 0, len(edges))
		var total int64 = obj.SizeBytes
		for _, e := range edges {
			var child domain.OCIObject
			if a.DB.First(&child, "digest = ?", e.ChildDigest).Error == nil {
				layers = append(layers, application.ImageLayerInfo{Digest: child.Digest, MediaType: child.MediaType, SizeBytes: child.SizeBytes})
				total += child.SizeBytes
			}
		}
		inspect = &application.ImageInspectResult{
			RepositoryFullPath: repo.FullPath,
			Tag:                tagName,
			Digest:             digest,
			MediaType:          obj.MediaType,
			Architecture:       "amd64",
			OS:                 "linux",
			TotalSizeBytes:     total,
			Layers:             layers,
		}
	}

	var tags []domain.OCITag
	_ = a.DB.Where("repository_id = ? AND digest = ?", repo.ID, digest).Order("tag ASC").Find(&tags).Error
	var pins []domain.ArtifactPin
	_ = a.DB.Where("repository_id = ? AND digest = ? AND active = ?", repo.ID, digest, true).Find(&pins).Error
	var latestScan domain.ScanReport
	var scanView any
	if a.DB.Where("project_id = ? AND digest = ?", repo.ProjectID, digest).Order("scanned_at DESC, id DESC").First(&latestScan).Error == nil {
		scanView = sanitizeScanReportView(latestScan)
	}
	gate, _ := application.EvaluateProductionScanGate(a.DB, repo.ProjectID, digest, 24*time.Hour)

	a.ok(c, http.StatusOK, gin.H{
		"repository":  repo,
		"inspect":     inspect,
		"tags":        tags,
		"pins":        pins,
		"latest_scan": scanView,
		"scan_gate":   gate,
	})
}

func (a *API) exportRegistryImageTar(c *gin.Context) {
	var repo domain.RegistryRepository
	if a.DB.First(&repo, "id = ?", c.Param("id")).Error != nil {
		a.fail(c, http.StatusNotFound, "NOT_FOUND", "镜像仓库不存在")
		return
	}
	if !a.guard(c, repo.ProjectID, "read") {
		return
	}
	digest, tagName, ok := a.resolveRepoImageRef(repo, c.Param("ref"))
	if !ok {
		a.fail(c, http.StatusNotFound, "MANIFEST_UNKNOWN", "镜像或标签不存在")
		return
	}
	if a.RegistryUpstreamURL == "" {
		a.fail(c, http.StatusServiceUnavailable, "REGISTRY_UNAVAILABLE", "OCI 镜像后端存储未配置，无法导出镜像包")
		return
	}

	refLabel := tagName
	if refLabel == "" {
		refLabel = strings.TrimPrefix(digest, "sha256:")
		if len(refLabel) > 12 {
			refLabel = refLabel[:12]
		}
	}
	filename := fmt.Sprintf("%s-%s.tar", sanitizeDownloadName(repo.Name), sanitizeDownloadName(refLabel))
	c.Header("Content-Type", "application/x-tar")
	c.Header("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	c.Header("Cache-Control", "no-store")
	c.Status(http.StatusOK)
	if err := application.ExportUpstreamImageTar(c.Request.Context(), a.RegistryHTTPClient, a.RegistryUpstreamURL, repo.FullPath, tagName, digest, c.Writer); err != nil {
		// Response headers already sent; connection closes cleanly if stream interrupted.
		_ = err
	}
}

func (a *API) runRegistryScan(c *gin.Context) {
	projectID := c.Param("id")
	if !a.guard(c, projectID, "repo:write") {
		return
	}
	var in struct {
		RepositoryID string `json:"repository_id"`
		Tag          string `json:"tag"`
		Digest       string `json:"digest"`
		SourceMode   string `json:"source_mode"`
	}
	if !a.bind(c, &in) {
		return
	}
	var repo domain.RegistryRepository
	if a.DB.First(&repo, "id = ? AND project_id = ?", strings.TrimSpace(in.RepositoryID), projectID).Error != nil {
		a.fail(c, http.StatusNotFound, "NOT_FOUND", "镜像仓库不存在或不属于当前项目")
		return
	}
	ref := strings.TrimSpace(in.Digest)
	if ref == "" {
		ref = strings.TrimSpace(in.Tag)
	}
	if ref == "" {
		a.fail(c, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "请指定要扫描的镜像标签或 digest")
		return
	}
	digest, resolvedTag, ok := a.resolveRepoImageRef(repo, ref)
	if !ok {
		a.fail(c, http.StatusNotFound, "MANIFEST_UNKNOWN", "未在当前仓库找到该镜像标签或 digest")
		return
	}
	if resolvedTag == "" {
		resolvedTag = strings.TrimSpace(in.Tag)
	}
	sourceMode := strings.TrimSpace(in.SourceMode)
	if sourceMode == "" {
		sourceMode = "auto"
	}

	var summary *application.ImageScanSummary
	var status string
	var crit, high, med, low int

	if a.RegistryUpstreamURL != "" {
		var err error
		summary, status, crit, high, med, low, err = application.ScanUpstreamImage(
			c.Request.Context(), a.RegistryHTTPClient, a.RegistryUpstreamURL, repo.FullPath, resolvedTag, digest, sourceMode,
		)
		if err != nil {
			a.fail(c, http.StatusBadGateway, "SCAN_FAILED", err.Error())
			return
		}
	} else {
		summary = &application.ImageScanSummary{
			Engine:          application.ScannerEngineName,
			IntelSource:     "metadata-only",
			OSDistro:        "unknown",
			ImageRef:        repo.FullPath,
			Tag:             resolvedTag,
			Digest:          digest,
			Architecture:    "amd64",
			Vulnerabilities: []application.ImageVulnerability{},
			ScannedAt:       time.Now().UTC(),
		}
		status = "passed"
	}

	summaryBytes, _ := json.Marshal(summary)
	a.mutate(c, gin.H{"project_id": projectID, "repository_id": repo.ID, "digest": digest, "source_mode": sourceMode}, func(tx *gorm.DB) (any, int, error) {
		report, err := application.RecordScanReport(tx, application.RecordScanReportInput{
			ProjectID:       projectID,
			RepositoryID:    repo.ID,
			Digest:          digest,
			Architecture:    summary.Architecture,
			ScannerVersion:  summary.Engine,
			VulnDBUpdatedAt: time.Now().UTC(),
			Status:          status,
			CriticalCount:   crit,
			HighCount:       high,
			MediumCount:     med,
			LowCount:        low,
			SummaryJSON:     string(summaryBytes),
			ScannedAt:       time.Now().UTC(),
		})
		if err != nil {
			return nil, 0, registryAPIError(err)
		}
		view := sanitizeScanReportView(report)
		view["summary"] = summary
		return view, http.StatusCreated, audit(tx, c, user(c).ID, projectID, "registry.scan.run", report.ID, "succeeded")
	})
}

func (a *API) getRegistryScan(c *gin.Context) {
	var report domain.ScanReport
	if a.DB.First(&report, "id = ?", c.Param("id")).Error != nil {
		a.fail(c, http.StatusNotFound, "NOT_FOUND", "扫描报告不存在")
		return
	}
	if !a.guard(c, report.ProjectID, "read") {
		return
	}
	var summary application.ImageScanSummary
	var summaryPtr any
	if json.Unmarshal([]byte(report.SummaryJSON), &summary) == nil && summary.Engine != "" {
		summaryPtr = &summary
	}
	view := sanitizeScanReportView(report)
	view["summary"] = summaryPtr
	a.ok(c, http.StatusOK, view)
}

func (a *API) downloadRegistryScanPDF(c *gin.Context) {
	var report domain.ScanReport
	if a.DB.First(&report, "id = ?", c.Param("id")).Error != nil {
		a.fail(c, http.StatusNotFound, "NOT_FOUND", "扫描报告不存在")
		return
	}
	if !a.guard(c, report.ProjectID, "read") {
		return
	}
	var repo domain.RegistryRepository
	_ = a.DB.First(&repo, "id = ?", report.RepositoryID).Error
	repoName := repo.FullPath
	if repoName == "" {
		repoName = report.RepositoryID
	}

	var summary application.ImageScanSummary
	var summaryPtr *application.ImageScanSummary
	if json.Unmarshal([]byte(report.SummaryJSON), &summary) == nil && summary.Engine != "" {
		summaryPtr = &summary
	}
	lang := strings.TrimSpace(c.Query("lang"))
	if lang == "" {
		lang = "zh-CN"
	}
	if strings.HasPrefix(strings.ToLower(lang), "zh") {
		lang = "zh-CN"
	} else {
		lang = "en-US"
	}
	pdfBytes := application.GenerateScanReportPDF(report, summaryPtr, repoName, lang)
	shortID := report.ID
	if len(shortID) > 8 {
		shortID = shortID[:8]
	}
	filename := fmt.Sprintf("saillet-cve-report-%s-%s.pdf", sanitizeDownloadName(shortID), lang)
	c.Header("Content-Type", "application/pdf")
	c.Header("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	c.Header("Cache-Control", "no-store")
	c.Data(http.StatusOK, "application/pdf", pdfBytes)
}
