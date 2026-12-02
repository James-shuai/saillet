package transport

import (
	"errors"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"saillet/internal/application"
	"saillet/internal/domain"
)

func (a *API) registerGitBrowseRoutes(auth *gin.RouterGroup) {
	auth.GET("/repositories/:id/tree", a.repositoryTree)
	auth.GET("/repositories/:id/blob", a.repositoryBlob)
	auth.GET("/repositories/:id/raw", a.repositoryRaw)
	auth.GET("/repositories/:id/commits", a.repositoryCommits)
	auth.GET("/repositories/:id/diff", a.repositoryDiff)
}
func (a *API) browseRepository(c *gin.Context) (*domain.GitRepository, bool) {
	var repo domain.GitRepository
	if a.DB.First(&repo, "id = ?", c.Param("id")).Error != nil {
		a.fail(c, 404, "NOT_FOUND", "仓库不存在或无权访问")
		return nil, false
	}
	if !a.guard(c, repo.ProjectID, "read") {
		return nil, false
	}
	if repo.Status != "ready" {
		a.fail(c, 409, "REPOSITORY_NOT_READY", "仓库尚未就绪")
		return nil, false
	}
	return &repo, true
}
func (a *API) browseResponse(c *gin.Context, result any, err error) {
	if err == nil {
		a.ok(c, 200, result)
		return
	}
	var be *application.GitBrowseError
	if errors.As(err, &be) {
		status := 422
		switch be.Code {
		case "REF_NOT_FOUND", "PATH_NOT_FOUND":
			status = 404
		case "GIT_READ_FAILED", "GIT_UNAVAILABLE":
			status = 503
		}
		a.fail(c, status, be.Code, be.Message)
		return
	}
	a.fail(c, 503, "GIT_UNAVAILABLE", "Git 暂不可用")
}
func (a *API) repositoryTree(c *gin.Context) {
	repo, ok := a.browseRepository(c)
	if !ok {
		return
	}
	result, err := application.BrowseGitTree(c.Request.Context(), a.DataDir, repo.ID, c.DefaultQuery("ref", repo.DefaultBranch), c.Query("path"))
	a.browseResponse(c, result, err)
}
func (a *API) repositoryBlob(c *gin.Context) {
	repo, ok := a.browseRepository(c)
	if !ok {
		return
	}
	partial := c.Query("partial") == "1" || c.Query("partial") == "true"
	result, err := application.BrowseGitBlobWithOptions(c.Request.Context(), a.DataDir, repo.ID, c.DefaultQuery("ref", repo.DefaultBranch), c.Query("path"), partial)
	a.browseResponse(c, result, err)
}

func rawContentDisposition(filePath string) string {
	base := path.Base(filePath)
	if base == "" || base == "." || base == "/" {
		base = "download"
	}
	var cleanUTF8 strings.Builder
	var cleanASCII strings.Builder
	nonASCII := false
	for _, r := range base {
		if r < 0x20 || r == 0x7f || r == '"' || r == '\\' || r == ';' || r == '/' {
			cleanUTF8.WriteByte('_')
			cleanASCII.WriteByte('_')
			continue
		}
		cleanUTF8.WriteRune(r)
		if r > 0x7e {
			nonASCII = true
			cleanASCII.WriteByte('_')
		} else {
			cleanASCII.WriteRune(r)
		}
	}
	asciiName := cleanASCII.String()
	if asciiName == "" {
		asciiName = "download"
	}
	if !nonASCII {
		return `attachment; filename="` + asciiName + `"`
	}
	return `attachment; filename="` + asciiName + `"; filename*=UTF-8''` + url.PathEscape(cleanUTF8.String())
}

func (a *API) repositoryRaw(c *gin.Context) {
	repo, ok := a.browseRepository(c)
	if !ok {
		return
	}
	raw, err := application.BrowseGitRaw(c.Request.Context(), a.DataDir, repo.ID, c.DefaultQuery("ref", repo.DefaultBranch), c.Query("path"))
	if err != nil {
		a.browseResponse(c, nil, err)
		return
	}
	c.Header("Content-Disposition", rawContentDisposition(raw.Path))
	c.Header("X-Content-Type-Options", "nosniff")
	c.Data(http.StatusOK, "application/octet-stream", raw.Content)
}
func (a *API) repositoryCommits(c *gin.Context) {
	repo, ok := a.browseRepository(c)
	if !ok {
		return
	}
	limit := 30
	if value := c.Query("limit"); value != "" {
		var err error
		limit, err = strconv.Atoi(value)
		if err != nil {
			a.fail(c, 422, "INVALID_LIMIT", "每页提交数须为 1–100")
			return
		}
	}
	result, err := application.BrowseGitCommits(c.Request.Context(), a.DataDir, repo.ID, c.DefaultQuery("ref", repo.DefaultBranch), c.Query("cursor"), limit)
	a.browseResponse(c, result, err)
}
func (a *API) repositoryDiff(c *gin.Context) {
	repo, ok := a.browseRepository(c)
	if !ok {
		return
	}
	result, err := application.BrowseGitDiff(c.Request.Context(), a.DataDir, repo.ID, c.Query("base"), c.Query("head"))
	a.browseResponse(c, result, err)
}
