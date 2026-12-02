package transport

import (
	"bytes"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"gorm.io/gorm"
	"saillet/internal/application"
	"saillet/internal/domain"
)

// OCIGatewayOptions configures the OCI v2 proxy gateway and Bearer token issuer.
type OCIGatewayOptions struct {
	UpstreamURL       string
	PublicURL         string
	TokenSigningKey   *application.RegistrySigningKey
	DefaultQuotaBytes int64
	HTTPClient        *http.Client
}

type ociErrorEntry struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Detail  any    `json:"detail,omitempty"`
}

func ociWriteError(c *gin.Context, status int, code, message string) {
	c.Header("Docker-Distribution-Api-Version", "registry/2.0")
	c.AbortWithStatusJSON(status, gin.H{
		"errors": []ociErrorEntry{{Code: code, Message: message}},
	})
}

func ociServiceAudience(publicURL string) string {
	u, err := url.Parse(strings.TrimSpace(publicURL))
	if err == nil && u.Host != "" {
		return u.Host
	}
	return "localhost"
}

func (a *API) registerOCIGatewayRoutes(r *gin.Engine, opts OCIGatewayOptions) {
	publicURL := strings.TrimRight(strings.TrimSpace(opts.PublicURL), "/")
	if publicURL == "" {
		publicURL = strings.TrimRight(a.PublicURL, "/")
	}
	defaultQuota := opts.DefaultQuotaBytes
	if defaultQuota <= 0 {
		defaultQuota = application.DefaultProjectQuotaCap
	}
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 2 * time.Minute}
	}
	a.RegistryUpstreamURL = strings.TrimRight(strings.TrimSpace(opts.UpstreamURL), "/")
	a.RegistryHTTPClient = client

	r.GET("/api/v1/registry/token", func(c *gin.Context) {
		a.handleRegistryToken(c, opts.TokenSigningKey, publicURL)
	})

	v2Handler := func(c *gin.Context) {
		c.Header("Docker-Distribution-Api-Version", "registry/2.0")
		if strings.TrimSpace(opts.UpstreamURL) == "" || opts.TokenSigningKey == nil {
			ociWriteError(c, http.StatusServiceUnavailable, "UNAVAILABLE", "OCI registry gateway upstream or signing key is not configured")
			return
		}
		a.dispatchOCIV2(c, opts.UpstreamURL, publicURL, opts.TokenSigningKey, defaultQuota, client)
	}
	r.GET("/v2", v2Handler)
	r.Any("/v2/*ocipath", v2Handler)
}

func (a *API) handleRegistryToken(c *gin.Context, signingKey *application.RegistrySigningKey, publicURL string) {
	c.Header("Cache-Control", "no-store")
	if signingKey == nil {
		ociWriteError(c, http.StatusServiceUnavailable, "UNAVAILABLE", "registry token signing key is not configured")
		return
	}
	service := strings.TrimSpace(c.Query("service"))
	if service == "" {
		service = ociServiceAudience(publicURL)
	}

	var requestedScopes []string
	for _, raw := range c.QueryArray("scope") {
		for _, part := range strings.Fields(raw) {
			if part != "" {
				requestedScopes = append(requestedScopes, part)
			}
		}
	}

	var actor *domain.User
	if c.GetHeader("Authorization") != "" {
		username, secret, basicOK := c.Request.BasicAuth()
		if !basicOK || username == "" || secret == "" || !strings.HasPrefix(secret, "slt_") || len(secret) != 47 {
			ociWriteError(c, http.StatusUnauthorized, "UNAUTHORIZED", "invalid registry credentials")
			return
		}
		var pat domain.PersonalAccessToken
		now := time.Now().UTC()
		if a.DB.Where("token_hash = ? AND revoked_at IS NULL AND expires_at > ?", application.Hash(secret), now).First(&pat).Error != nil {
			ociWriteError(c, http.StatusUnauthorized, "UNAUTHORIZED", "invalid registry credentials")
			return
		}
		u, err := application.AuthenticatePAT(a.DB, secret, pat.ProjectID, "git:read")
		if err != nil || subtle.ConstantTimeCompare([]byte(u.Username), []byte(username)) != 1 {
			ociWriteError(c, http.StatusUnauthorized, "UNAUTHORIZED", "invalid registry credentials")
			return
		}
		actor = &u

		// Constrain requested scopes to the PAT's bound project and granted scopes.
		patHasWrite := false
		for _, sc := range pat.Scopes {
			if sc == "git:write" {
				patHasWrite = true
			}
		}
		var proj domain.Project
		if a.DB.First(&proj, "id = ?", pat.ProjectID).Error != nil {
			ociWriteError(c, http.StatusUnauthorized, "UNAUTHORIZED", "invalid registry credentials")
			return
		}
		filtered := make([]string, 0, len(requestedScopes))
		for _, sc := range requestedScopes {
			parts := strings.SplitN(sc, ":", 3)
			if len(parts) != 3 || parts[0] != "repository" {
				continue
			}
			slug, _, err := application.NormalizeOCIRepoPath(parts[1])
			if err != nil || slug != proj.Slug {
				continue
			}
			if patHasWrite {
				filtered = append(filtered, sc)
			} else {
				var readOnlyActs []string
				for _, act := range strings.Split(parts[2], ",") {
					if strings.TrimSpace(act) == "pull" {
						readOnlyActs = append(readOnlyActs, "pull")
					}
				}
				if len(readOnlyActs) > 0 {
					filtered = append(filtered, "repository:"+parts[1]+":"+strings.Join(readOnlyActs, ","))
				}
			}
		}
		requestedScopes = filtered
	}

	res, err := application.IssueRegistryToken(a.DB, signingKey, service, actor, requestedScopes)
	if err != nil {
		if errors.Is(err, application.ErrRegistryUnauthorized) {
			ociWriteError(c, http.StatusUnauthorized, "UNAUTHORIZED", "unauthorized")
			return
		}
		ociWriteError(c, http.StatusInternalServerError, "UNKNOWN", "failed to issue registry token")
		return
	}
	c.JSON(http.StatusOK, res)
}

type ociParsedRoute struct {
	routeType string
	repoPath  string
	project   string
	repoName  string
	param     string
}

func parseOCIRoute(method, rawEscapedPath string) (ociParsedRoute, bool) {
	lowerRaw := strings.ToLower(rawEscapedPath)
	if strings.Contains(lowerRaw, "%2f") || strings.Contains(lowerRaw, "%2e") || strings.Contains(rawEscapedPath, "..") || strings.Contains(rawEscapedPath, "\\") || strings.Contains(rawEscapedPath, "//") {
		return ociParsedRoute{}, false
	}
	if rawEscapedPath == "/v2" || rawEscapedPath == "/v2/" {
		return ociParsedRoute{routeType: "ping"}, true
	}
	if !strings.HasPrefix(rawEscapedPath, "/v2/") {
		return ociParsedRoute{}, false
	}
	rest := strings.TrimPrefix(rawEscapedPath, "/v2/")

	var out ociParsedRoute
	switch {
	case strings.HasSuffix(rest, "/blobs/uploads/") || strings.HasSuffix(rest, "/blobs/uploads"):
		if method != http.MethodPost {
			return ociParsedRoute{}, false
		}
		repoPath := strings.TrimSuffix(rest, "/blobs/uploads/")
		repoPath = strings.TrimSuffix(repoPath, "/blobs/uploads")
		out.routeType = "upload_init"
		out.repoPath = repoPath
	case strings.Contains(rest, "/blobs/uploads/"):
		idx := strings.LastIndex(rest, "/blobs/uploads/")
		out.repoPath = rest[:idx]
		out.param = rest[idx+len("/blobs/uploads/"):]
		if out.param == "" || strings.Contains(out.param, "/") {
			return ociParsedRoute{}, false
		}
		out.routeType = "upload_session"
	case strings.Contains(rest, "/blobs/"):
		idx := strings.LastIndex(rest, "/blobs/")
		out.repoPath = rest[:idx]
		out.param = rest[idx+len("/blobs/"):]
		if !application.IsValidOCIDigest(out.param) {
			return ociParsedRoute{}, false
		}
		out.routeType = "blob"
	case strings.Contains(rest, "/manifests/"):
		idx := strings.LastIndex(rest, "/manifests/")
		out.repoPath = rest[:idx]
		out.param = rest[idx+len("/manifests/"):]
		if !application.IsValidOCIDigest(out.param) && !application.IsValidOCITag(out.param) {
			return ociParsedRoute{}, false
		}
		out.routeType = "manifest"
	default:
		return ociParsedRoute{}, false
	}

	proj, repo, err := application.NormalizeOCIRepoPath(out.repoPath)
	if err != nil {
		return ociParsedRoute{}, false
	}
	out.project = proj
	out.repoName = repo
	return out, true
}

func (a *API) dispatchOCIV2(c *gin.Context, upstreamURL, publicURL string, signingKey *application.RegistrySigningKey, defaultQuota int64, client *http.Client) {
	route, ok := parseOCIRoute(c.Request.Method, c.Request.URL.EscapedPath())
	if !ok {
		ociWriteError(c, http.StatusNotFound, "NAME_UNKNOWN", "invalid OCI registry route or repository name")
		return
	}
	service := ociServiceAudience(publicURL)

	if route.routeType == "ping" {
		if c.Request.Method != http.MethodGet && c.Request.Method != http.MethodHead {
			ociWriteError(c, http.StatusMethodNotAllowed, "UNSUPPORTED", "method not allowed")
			return
		}
		tok, hasBearer := extractBearerToken(c.GetHeader("Authorization"))
		if !hasBearer {
			c.Header("WWW-Authenticate", fmt.Sprintf(`Bearer realm="%s/api/v1/registry/token",service="%s"`, publicURL, service))
			ociWriteError(c, http.StatusUnauthorized, "UNAUTHORIZED", "authentication required")
			return
		}
		if _, err := application.VerifyRegistryToken(signingKey.PublicKey, service, tok); err != nil {
			c.Header("WWW-Authenticate", fmt.Sprintf(`Bearer realm="%s/api/v1/registry/token",service="%s"`, publicURL, service))
			ociWriteError(c, http.StatusUnauthorized, "UNAUTHORIZED", "invalid bearer token")
			return
		}
		c.JSON(http.StatusOK, gin.H{})
		return
	}

	requiredAction := "pull"
	switch route.routeType {
	case "upload_init", "upload_session":
		requiredAction = "push"
	case "manifest":
		if c.Request.Method == http.MethodPut {
			requiredAction = "push"
		} else if c.Request.Method == http.MethodDelete {
			requiredAction = "*"
		}
	}

	challenge := fmt.Sprintf(`Bearer realm="%s/api/v1/registry/token",service="%s",scope="repository:%s:%s"`, publicURL, service, route.repoPath, requiredAction)
	tok, hasBearer := extractBearerToken(c.GetHeader("Authorization"))
	if !hasBearer {
		c.Header("WWW-Authenticate", challenge)
		ociWriteError(c, http.StatusUnauthorized, "UNAUTHORIZED", "authentication required")
		return
	}
	claims, err := application.VerifyRegistryToken(signingKey.PublicKey, service, tok)
	if err != nil {
		c.Header("WWW-Authenticate", challenge)
		ociWriteError(c, http.StatusUnauthorized, "UNAUTHORIZED", "invalid or expired bearer token")
		return
	}
	allowed := claims.Allows(route.repoPath, requiredAction)
	if !allowed && requiredAction == "*" {
		allowed = claims.Allows(route.repoPath, "delete")
	}
	if !allowed {
		c.Header("WWW-Authenticate", challenge)
		ociWriteError(c, http.StatusUnauthorized, "UNAUTHORIZED", "insufficient repository scope")
		return
	}

	var project domain.Project
	if a.DB.First(&project, "slug = ?", route.project).Error != nil {
		ociWriteError(c, http.StatusNotFound, "NAME_UNKNOWN", "repository not found")
		return
	}
	var repo domain.RegistryRepository
	if a.DB.First(&repo, "project_id = ? AND name = ?", project.ID, route.repoName).Error != nil {
		ociWriteError(c, http.StatusNotFound, "NAME_UNKNOWN", "repository not found")
		return
	}

	var actor domain.User
	if claims.Subject == "anonymous" {
		if requiredAction != "pull" || repo.Visibility != "public" {
			c.Header("WWW-Authenticate", challenge)
			ociWriteError(c, http.StatusUnauthorized, "UNAUTHORIZED", "anonymous access denied")
			return
		}
	} else {
		if a.DB.First(&actor, "username = ? AND status = ?", claims.Subject, "active").Error != nil {
			if a.DB.First(&actor, "id = ? AND status = ?", claims.Subject, "active").Error != nil {
				c.Header("WWW-Authenticate", challenge)
				ociWriteError(c, http.StatusUnauthorized, "UNAUTHORIZED", "actor no longer active")
				return
			}
		}
		if !a.checkCurrentRegistryPermission(actor, project.ID, repo.Visibility, requiredAction) {
			c.Header("WWW-Authenticate", challenge)
			ociWriteError(c, http.StatusUnauthorized, "UNAUTHORIZED", "permission revoked")
			return
		}
	}

	if _, err := application.EnsureRegistryNamespace(a.DB, project.ID, defaultQuota); err != nil {
		ociWriteError(c, http.StatusInternalServerError, "UNKNOWN", "failed to initialize project namespace")
		return
	}

	switch route.routeType {
	case "blob":
		if c.Request.Method != http.MethodGet && c.Request.Method != http.MethodHead {
			ociWriteError(c, http.StatusMethodNotAllowed, "UNSUPPORTED", "method not allowed")
			return
		}
		a.proxyOCIRead(c, upstreamURL, client)
	case "upload_init":
		a.handleOCIUploadInit(c, upstreamURL, publicURL, client, project, repo, actor)
	case "upload_session":
		switch c.Request.Method {
		case http.MethodPatch:
			a.handleOCIUploadPatch(c, upstreamURL, publicURL, client, project, repo, actor, route.param)
		case http.MethodPut:
			a.handleOCIUploadPut(c, upstreamURL, publicURL, client, project, repo, actor, route.param)
		case http.MethodDelete:
			a.handleOCIUploadDelete(c, upstreamURL, client, project, repo, actor, route.param)
		default:
			ociWriteError(c, http.StatusMethodNotAllowed, "UNSUPPORTED", "method not allowed")
		}
	case "manifest":
		switch c.Request.Method {
		case http.MethodGet, http.MethodHead:
			a.proxyOCIRead(c, upstreamURL, client)
		case http.MethodPut:
			a.handleOCIManifestPut(c, upstreamURL, publicURL, client, project, repo, actor, route.param)
		case http.MethodDelete:
			a.handleOCIManifestDelete(c, upstreamURL, client, project, repo, actor, route.param)
		default:
			ociWriteError(c, http.StatusMethodNotAllowed, "UNSUPPORTED", "method not allowed")
		}
	}
}

func (a *API) checkCurrentRegistryPermission(actor domain.User, projectID, visibility, requiredAction string) bool {
	if requiredAction == "pull" && (visibility == "public" || visibility == "internal") {
		return true
	}
	switch requiredAction {
	case "pull":
		return application.Allowed(a.DB, a.Enforcer, actor, projectID, "read")
	case "push":
		return application.Allowed(a.DB, a.Enforcer, actor, projectID, "repo:write") ||
			application.Allowed(a.DB, a.Enforcer, actor, projectID, "pipeline:manage")
	case "*", "delete":
		return application.Allowed(a.DB, a.Enforcer, actor, projectID, "repo:protect")
	default:
		return false
	}
}

func extractBearerToken(authHeader string) (string, bool) {
	if len(authHeader) < 8 || !strings.EqualFold(authHeader[:7], "Bearer ") {
		return "", false
	}
	tok := strings.TrimSpace(authHeader[7:])
	return tok, tok != ""
}

func resolveUpstreamURL(baseURL, targetPath string) (string, error) {
	base, err := url.Parse(strings.TrimRight(baseURL, "/"))
	if err != nil {
		return "", err
	}
	ref, err := url.Parse(targetPath)
	if err != nil {
		return "", err
	}
	return base.ResolveReference(ref).String(), nil
}

func copyOCIProxyHeaders(dst, src http.Header, keys ...string) {
	for _, k := range keys {
		if vals := src.Values(k); len(vals) > 0 {
			for _, v := range vals {
				dst.Add(k, v)
			}
		}
	}
}

func writeRegistryAppError(c *gin.Context, err error) {
	var re *application.RegistryError
	if errors.As(err, &re) {
		status := http.StatusBadRequest
		switch {
		case errors.Is(err, application.ErrQuotaExceeded):
			status = http.StatusUnprocessableEntity
			ociWriteError(c, status, "DENIED", "QUOTA_EXCEEDED: "+re.Message)
			return
		case errors.Is(err, application.ErrReservedPinPrefix), errors.Is(err, application.ErrPinProtected):
			status = http.StatusConflict
		case errors.Is(err, application.ErrRegistryForbidden):
			status = http.StatusForbidden
		case errors.Is(err, application.ErrRegistryNotFound), errors.Is(err, application.ErrTagNotFound), errors.Is(err, application.ErrUploadNotFound):
			status = http.StatusNotFound
		case errors.Is(err, application.ErrMissingReferencedObject), errors.Is(err, application.ErrInvalidManifest), errors.Is(err, application.ErrSizeMismatch), errors.Is(err, application.ErrInvalidDigest), errors.Is(err, application.ErrManifestCycle), errors.Is(err, application.ErrManifestDepthExceeded):
			status = http.StatusBadRequest
		}
		ociWriteError(c, status, re.Code, re.Message)
		return
	}
	ociWriteError(c, http.StatusInternalServerError, "UNKNOWN", err.Error())
}

func (a *API) proxyOCIRead(c *gin.Context, upstreamURL string, client *http.Client) {
	target, err := resolveUpstreamURL(upstreamURL, c.Request.URL.RequestURI())
	if err != nil {
		ociWriteError(c, http.StatusBadGateway, "UNAVAILABLE", "invalid upstream target")
		return
	}
	req, err := http.NewRequestWithContext(c.Request.Context(), c.Request.Method, target, nil)
	if err != nil {
		ociWriteError(c, http.StatusBadGateway, "UNAVAILABLE", "cannot build upstream request")
		return
	}
	copyOCIProxyHeaders(req.Header, c.Request.Header, "Accept", "Range", "If-None-Match", "Authorization")

	resp, err := client.Do(req)
	if err != nil {
		ociWriteError(c, http.StatusGatewayTimeout, "UNAVAILABLE", "upstream registry unreachable")
		return
	}
	defer resp.Body.Close()

	copyOCIProxyHeaders(c.Writer.Header(), resp.Header,
		"Content-Type", "Content-Length", "Content-Range", "Accept-Ranges",
		"Docker-Content-Digest", "ETag", "Docker-Distribution-Api-Version",
	)
	c.Status(resp.StatusCode)
	if c.Request.Method != http.MethodHead {
		_, _ = io.Copy(c.Writer, resp.Body)
	}
}

func (a *API) handleOCIUploadInit(c *gin.Context, upstreamURL, publicURL string, client *http.Client, project domain.Project, repo domain.RegistryRepository, actor domain.User) {
	mountDigest := strings.TrimSpace(c.Query("mount"))
	fromPath := strings.TrimSpace(c.Query("from"))
	monolithDigest := strings.TrimSpace(c.Query("digest"))

	// 1. Cross-repository blob mount.
	if mountDigest != "" && fromPath != "" {
		srcSlug, srcName, err := application.NormalizeOCIRepoPath(fromPath)
		if err != nil {
			ociWriteError(c, http.StatusBadRequest, "NAME_INVALID", "invalid source repository path")
			return
		}
		var srcProj domain.Project
		var srcRepo domain.RegistryRepository
		if a.DB.First(&srcProj, "slug = ?", srcSlug).Error != nil ||
			a.DB.First(&srcRepo, "project_id = ? AND name = ?", srcProj.ID, srcName).Error != nil {
			ociWriteError(c, http.StatusNotFound, "NAME_UNKNOWN", "source repository not found")
			return
		}
		if !a.checkCurrentRegistryPermission(actor, srcProj.ID, srcRepo.Visibility, "pull") {
			ociWriteError(c, http.StatusForbidden, "DENIED", "source repository read denied")
			return
		}
		if !application.IsValidOCIDigest(mountDigest) {
			ociWriteError(c, http.StatusBadRequest, "DIGEST_INVALID", "invalid mount digest")
			return
		}
		var obj domain.OCIObject
		if a.DB.First(&obj, "digest = ?", mountDigest).Error != nil {
			ociWriteError(c, http.StatusNotFound, "BLOB_UNKNOWN", "source blob not found")
			return
		}
		var existingRef int64
		if a.DB.Model(&domain.ProjectObjectRef{}).Where("project_id = ? AND digest = ?", project.ID, mountDigest).Count(&existingRef).Error != nil {
			ociWriteError(c, http.StatusInternalServerError, "UNKNOWN", "quota lookup failed")
			return
		}
		if existingRef == 0 {
			var ns domain.RegistryNamespace
			if a.DB.First(&ns, "project_id = ?", project.ID).Error == nil {
				if ns.UsedBytes+ns.ReservedBytes+obj.SizeBytes > ns.QuotaBytes {
					ociWriteError(c, http.StatusUnprocessableEntity, "DENIED", "QUOTA_EXCEEDED: project quota exceeded")
					return
				}
			}
		}

		target, _ := resolveUpstreamURL(upstreamURL, c.Request.URL.RequestURI())
		req, _ := http.NewRequestWithContext(c.Request.Context(), http.MethodPost, target, nil)
		copyOCIProxyHeaders(req.Header, c.Request.Header, "Authorization", "Content-Type")
		resp, err := client.Do(req)
		if err != nil {
			ociWriteError(c, http.StatusGatewayTimeout, "UNAVAILABLE", "upstream registry timeout during mount")
			return
		}
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusCreated {
			if err := a.DB.Transaction(func(tx *gorm.DB) error {
				_, err := application.MountBlob(tx, srcRepo.ID, project.ID, repo.ID, mountDigest, &actor)
				return err
			}); err != nil {
				writeRegistryAppError(c, err)
				return
			}
			c.Header("Location", fmt.Sprintf("%s/v2/%s/blobs/%s", publicURL, repo.FullPath, mountDigest))
			c.Header("Docker-Content-Digest", mountDigest)
			c.Status(http.StatusCreated)
			return
		}
		if resp.StatusCode != http.StatusAccepted {
			copyOCIProxyHeaders(c.Writer.Header(), resp.Header, "Content-Type")
			c.Status(resp.StatusCode)
			_, _ = io.Copy(c.Writer, resp.Body)
			return
		}
		// Upstream fell back to 202 upload initiation.
		a.saveInitiatedUploadFromUpstream(c, resp, upstreamURL, publicURL, project.ID, repo.ID, repo.FullPath, actor.ID, 0)
		return
	}

	// 2. Monolith upload initiation (?digest=...).
	if monolithDigest != "" {
		if !application.IsValidOCIDigest(monolithDigest) {
			ociWriteError(c, http.StatusBadRequest, "DIGEST_INVALID", "invalid digest")
			return
		}
		bodyBytes, err := io.ReadAll(io.LimitReader(c.Request.Body, 64*1024*1024+1))
		if err != nil || len(bodyBytes) > 64*1024*1024 {
			ociWriteError(c, http.StatusRequestEntityTooLarge, "SIZE_INVALID", "monolith blob upload too large")
			return
		}
		uploadID := uuid.NewString()
		if err := a.DB.Transaction(func(tx *gorm.DB) error {
			_, _, err := application.ReserveUploadQuota(tx, project.ID, repo.ID, uploadID, "monolith", actor.ID, int64(len(bodyBytes)), application.DefaultUploadIdleTTL)
			return err
		}); err != nil {
			writeRegistryAppError(c, err)
			return
		}

		target, _ := resolveUpstreamURL(upstreamURL, c.Request.URL.RequestURI())
		req, _ := http.NewRequestWithContext(c.Request.Context(), http.MethodPost, target, bytes.NewReader(bodyBytes))
		req.ContentLength = int64(len(bodyBytes))
		copyOCIProxyHeaders(req.Header, c.Request.Header, "Authorization", "Content-Type")
		resp, err := client.Do(req)
		if err != nil {
			_ = a.DB.Transaction(func(tx *gorm.DB) error {
				_, e := application.MarkUploadUncertain(tx, uploadID, monolithDigest, err.Error())
				return e
			})
			ociWriteError(c, http.StatusGatewayTimeout, "UNAVAILABLE", "upstream timeout during monolith upload")
			return
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusCreated {
			_ = a.DB.Transaction(func(tx *gorm.DB) error {
				return application.CancelUploadReservation(tx, uploadID)
			})
			copyOCIProxyHeaders(c.Writer.Header(), resp.Header, "Content-Type")
			c.Status(resp.StatusCode)
			_, _ = io.Copy(c.Writer, resp.Body)
			return
		}

		verifiedDigest := resp.Header.Get("Docker-Content-Digest")
		if verifiedDigest == "" {
			verifiedDigest = monolithDigest
		}
		if err := a.DB.Transaction(func(tx *gorm.DB) error {
			_, err := application.CommitUploadBlob(tx, uploadID, verifiedDigest, int64(len(bodyBytes)))
			return err
		}); err != nil {
			writeRegistryAppError(c, err)
			return
		}
		c.Header("Location", fmt.Sprintf("%s/v2/%s/blobs/%s", publicURL, repo.FullPath, verifiedDigest))
		c.Header("Docker-Content-Digest", verifiedDigest)
		c.Status(http.StatusCreated)
		return
	}

	// 3. Chunked/resumable upload initiation.
	initReserve := int64(0)
	if c.Request.ContentLength > 0 {
		initReserve = c.Request.ContentLength
	}
	publicUploadID := uuid.NewString()
	if err := a.DB.Transaction(func(tx *gorm.DB) error {
		_, _, err := application.ReserveUploadQuota(tx, project.ID, repo.ID, publicUploadID, "pending", actor.ID, initReserve, application.DefaultUploadIdleTTL)
		return err
	}); err != nil {
		writeRegistryAppError(c, err)
		return
	}

	target, _ := resolveUpstreamURL(upstreamURL, c.Request.URL.RequestURI())
	req, _ := http.NewRequestWithContext(c.Request.Context(), http.MethodPost, target, nil)
	copyOCIProxyHeaders(req.Header, c.Request.Header, "Authorization", "Content-Type")
	resp, err := client.Do(req)
	if err != nil {
		_ = a.DB.Transaction(func(tx *gorm.DB) error {
			return application.CancelUploadReservation(tx, publicUploadID)
		})
		ociWriteError(c, http.StatusGatewayTimeout, "UNAVAILABLE", "upstream timeout initiating blob upload")
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusAccepted {
		_ = a.DB.Transaction(func(tx *gorm.DB) error {
			return application.CancelUploadReservation(tx, publicUploadID)
		})
		copyOCIProxyHeaders(c.Writer.Header(), resp.Header, "Content-Type")
		c.Status(resp.StatusCode)
		_, _ = io.Copy(c.Writer, resp.Body)
		return
	}

	backendLoc, _ := resolveUpstreamURL(upstreamURL, resp.Header.Get("Location"))
	backendUUID := resp.Header.Get("Docker-Upload-UUID")
	if backendUUID == "" {
		backendUUID = uuid.NewString()
	}
	if err := a.DB.Model(&domain.OCIUpload{}).Where("id = ?", publicUploadID).Updates(map[string]any{
		"backend_uuid":     backendUUID,
		"backend_location": backendLoc,
		"updated_at":       time.Now().UTC(),
	}).Error; err != nil {
		ociWriteError(c, http.StatusInternalServerError, "UNKNOWN", "failed to persist upload session")
		return
	}

	c.Header("Location", fmt.Sprintf("%s/v2/%s/blobs/uploads/%s", publicURL, repo.FullPath, publicUploadID))
	c.Header("Docker-Upload-UUID", publicUploadID)
	c.Header("Range", "0-0")
	c.Status(http.StatusAccepted)
}

func (a *API) saveInitiatedUploadFromUpstream(c *gin.Context, resp *http.Response, upstreamURL, publicURL, projectID, repoID, repoFullPath, actorID string, reserved int64) {
	publicUploadID := uuid.NewString()
	backendLoc, _ := resolveUpstreamURL(upstreamURL, resp.Header.Get("Location"))
	backendUUID := resp.Header.Get("Docker-Upload-UUID")
	if backendUUID == "" {
		backendUUID = uuid.NewString()
	}
	if err := a.DB.Transaction(func(tx *gorm.DB) error {
		_, _, err := application.ReserveUploadQuota(tx, projectID, repoID, publicUploadID, backendUUID, actorID, reserved, application.DefaultUploadIdleTTL)
		if err != nil {
			return err
		}
		return tx.Model(&domain.OCIUpload{}).Where("id = ?", publicUploadID).Update("backend_location", backendLoc).Error
	}); err != nil {
		writeRegistryAppError(c, err)
		return
	}
	c.Header("Location", fmt.Sprintf("%s/v2/%s/blobs/uploads/%s", publicURL, repoFullPath, publicUploadID))
	c.Header("Docker-Upload-UUID", publicUploadID)
	c.Header("Range", "0-0")
	c.Status(http.StatusAccepted)
}

func (a *API) loadOwnedUpload(projectID, repoID, actorID, uploadID string) (domain.OCIUpload, bool) {
	var upload domain.OCIUpload
	if a.DB.First(&upload, "id = ? AND project_id = ? AND repository_id = ? AND actor_id = ?", uploadID, projectID, repoID, actorID).Error != nil {
		return domain.OCIUpload{}, false
	}
	return upload, true
}

func (a *API) handleOCIUploadPatch(c *gin.Context, upstreamURL, publicURL string, client *http.Client, project domain.Project, repo domain.RegistryRepository, actor domain.User, uploadID string) {
	upload, ok := a.loadOwnedUpload(project.ID, repo.ID, actor.ID, uploadID)
	if !ok {
		ociWriteError(c, http.StatusNotFound, "BLOB_UPLOAD_UNKNOWN", "upload session not found")
		return
	}
	if upload.Status != "uploading" || !upload.ExpiresAt.After(time.Now().UTC()) {
		ociWriteError(c, http.StatusBadRequest, "BLOB_UPLOAD_INVALID", "upload session is not active")
		return
	}

	offset, ok := a.streamReservedChunks(c, client, upload, upstreamURL)
	if !ok {
		return
	}

	c.Header("Location", fmt.Sprintf("%s/v2/%s/blobs/uploads/%s", publicURL, repo.FullPath, upload.ID))
	c.Header("Docker-Upload-UUID", upload.ID)
	if offset > 0 {
		c.Header("Range", fmt.Sprintf("0-%d", offset-1))
	} else {
		c.Header("Range", "0-0")
	}
	c.Status(http.StatusAccepted)
}

func (a *API) streamReservedChunks(c *gin.Context, client *http.Client, upload domain.OCIUpload, upstreamURL string) (int64, bool) {
	offset := upload.OffsetBytes
	backendLoc := upload.BackendLocation
	buf := make([]byte, application.OCIChunkSizeBytes)

	for {
		n, readErr := io.ReadFull(c.Request.Body, buf)
		if n > 0 {
			chunk := buf[:n]
			// Strictly reserve quota BEFORE forwarding chunk to upstream.
			if err := a.DB.Transaction(func(tx *gorm.DB) error {
				_, _, err := application.AddChunkReservation(tx, upload.ID, int64(n))
				return err
			}); err != nil {
				writeRegistryAppError(c, err)
				return offset, false
			}

			req, err := http.NewRequestWithContext(c.Request.Context(), http.MethodPatch, backendLoc, bytes.NewReader(chunk))
			if err != nil {
				ociWriteError(c, http.StatusBadGateway, "UNAVAILABLE", "invalid upstream upload location")
				return offset, false
			}
			req.ContentLength = int64(n)
			req.Header.Set("Content-Type", "application/octet-stream")
			req.Header.Set("Content-Range", fmt.Sprintf("%d-%d", offset, offset+int64(n)-1))
			copyOCIProxyHeaders(req.Header, c.Request.Header, "Authorization")

			resp, err := client.Do(req)
			if err != nil {
				_ = a.DB.Transaction(func(tx *gorm.DB) error {
					_, e := application.MarkUploadUncertain(tx, upload.ID, "", err.Error())
					return e
				})
				ociWriteError(c, http.StatusGatewayTimeout, "UNAVAILABLE", "upstream timeout forwarding chunk")
				return offset, false
			}
			respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
			_ = resp.Body.Close()

			if resp.StatusCode != http.StatusAccepted && resp.StatusCode != http.StatusNoContent {
				c.Data(resp.StatusCode, "application/json", respBody)
				c.Abort()
				return offset, false
			}
			if newLoc := resp.Header.Get("Location"); newLoc != "" {
				if resolved, rErr := resolveUpstreamURL(upstreamURL, newLoc); rErr == nil {
					backendLoc = resolved
				}
			}
			offset += int64(n)
			if err := a.DB.Transaction(func(tx *gorm.DB) error {
				return application.UpdateUploadProgress(tx, upload.ID, offset, backendLoc, application.DefaultUploadIdleTTL)
			}); err != nil {
				ociWriteError(c, http.StatusInternalServerError, "UNKNOWN", "failed to update upload progress")
				return offset, false
			}
		}
		if readErr == io.EOF || readErr == io.ErrUnexpectedEOF {
			break
		}
		if readErr != nil {
			ociWriteError(c, http.StatusBadRequest, "BLOB_UPLOAD_INVALID", "failed to read upload stream")
			return offset, false
		}
	}
	return offset, true
}

func (a *API) handleOCIUploadPut(c *gin.Context, upstreamURL, publicURL string, client *http.Client, project domain.Project, repo domain.RegistryRepository, actor domain.User, uploadID string) {
	digest := strings.TrimSpace(c.Query("digest"))
	if !application.IsValidOCIDigest(digest) {
		ociWriteError(c, http.StatusBadRequest, "DIGEST_INVALID", "valid digest query parameter required")
		return
	}
	upload, ok := a.loadOwnedUpload(project.ID, repo.ID, actor.ID, uploadID)
	if !ok {
		ociWriteError(c, http.StatusNotFound, "BLOB_UPLOAD_UNKNOWN", "upload session not found")
		return
	}
	if upload.Status != "uploading" || !upload.ExpiresAt.After(time.Now().UTC()) {
		ociWriteError(c, http.StatusBadRequest, "BLOB_UPLOAD_INVALID", "upload session is not active")
		return
	}

	offset := upload.OffsetBytes
	if c.Request.Body != nil {
		var streamOK bool
		offset, streamOK = a.streamReservedChunks(c, client, upload, upstreamURL)
		if !streamOK {
			return
		}
	}
	// Reload latest backend_location after streaming any final PATCH chunks.
	if err := a.DB.First(&upload, "id = ?", upload.ID).Error; err != nil {
		ociWriteError(c, http.StatusNotFound, "BLOB_UPLOAD_UNKNOWN", "upload session disappeared")
		return
	}

	putURL, err := url.Parse(upload.BackendLocation)
	if err != nil {
		ociWriteError(c, http.StatusBadGateway, "UNAVAILABLE", "invalid upstream location")
		return
	}
	q := putURL.Query()
	q.Set("digest", digest)
	putURL.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(c.Request.Context(), http.MethodPut, putURL.String(), nil)
	if err != nil {
		ociWriteError(c, http.StatusBadGateway, "UNAVAILABLE", "cannot build upstream finalize request")
		return
	}
	copyOCIProxyHeaders(req.Header, c.Request.Header, "Authorization")

	resp, err := client.Do(req)
	if err != nil {
		_ = a.DB.Transaction(func(tx *gorm.DB) error {
			_, e := application.MarkUploadUncertain(tx, upload.ID, digest, err.Error())
			return e
		})
		ociWriteError(c, http.StatusGatewayTimeout, "UNAVAILABLE", "upstream timeout finalizing blob upload")
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusCreated {
		copyOCIProxyHeaders(c.Writer.Header(), resp.Header, "Content-Type")
		c.Status(resp.StatusCode)
		_, _ = io.Copy(c.Writer, resp.Body)
		return
	}

	verifiedDigest := resp.Header.Get("Docker-Content-Digest")
	if verifiedDigest == "" {
		verifiedDigest = digest
	}
	if verifiedDigest != digest {
		ociWriteError(c, http.StatusBadGateway, "DIGEST_INVALID", "upstream returned mismatched digest")
		return
	}

	if err := a.DB.Transaction(func(tx *gorm.DB) error {
		_, err := application.CommitUploadBlob(tx, upload.ID, verifiedDigest, offset)
		return err
	}); err != nil {
		writeRegistryAppError(c, err)
		return
	}

	c.Header("Location", fmt.Sprintf("%s/v2/%s/blobs/%s", publicURL, repo.FullPath, verifiedDigest))
	c.Header("Docker-Content-Digest", verifiedDigest)
	c.Status(http.StatusCreated)
}

func (a *API) handleOCIUploadDelete(c *gin.Context, upstreamURL string, client *http.Client, project domain.Project, repo domain.RegistryRepository, actor domain.User, uploadID string) {
	upload, ok := a.loadOwnedUpload(project.ID, repo.ID, actor.ID, uploadID)
	if !ok {
		ociWriteError(c, http.StatusNotFound, "BLOB_UPLOAD_UNKNOWN", "upload session not found")
		return
	}
	req, err := http.NewRequestWithContext(c.Request.Context(), http.MethodDelete, upload.BackendLocation, nil)
	if err == nil {
		copyOCIProxyHeaders(req.Header, c.Request.Header, "Authorization")
		resp, err := client.Do(req)
		if err != nil {
			_ = a.DB.Transaction(func(tx *gorm.DB) error {
				_, e := application.MarkUploadUncertain(tx, upload.ID, upload.CandidateDigest, err.Error())
				return e
			})
			ociWriteError(c, http.StatusGatewayTimeout, "UNAVAILABLE", "upstream timeout canceling upload")
			return
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusNotFound && resp.StatusCode != http.StatusOK {
			ociWriteError(c, resp.StatusCode, "BLOB_UPLOAD_INVALID", "upstream refused upload cancel")
			return
		}
	}
	if err := a.DB.Transaction(func(tx *gorm.DB) error {
		return application.CancelUploadReservation(tx, upload.ID)
	}); err != nil {
		writeRegistryAppError(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

func (a *API) handleOCIManifestPut(c *gin.Context, upstreamURL, publicURL string, client *http.Client, project domain.Project, repo domain.RegistryRepository, actor domain.User, ref string) {
	if strings.HasPrefix(ref, application.SystemReleasePinPrefix) {
		ociWriteError(c, http.StatusForbidden, "DENIED", "tag prefix _platform_release_ is reserved")
		return
	}
	bodyBytes, err := io.ReadAll(io.LimitReader(c.Request.Body, application.MaxOCIManifestBytes+1))
	if err != nil || len(bodyBytes) > application.MaxOCIManifestBytes {
		ociWriteError(c, http.StatusRequestEntityTooLarge, "MANIFEST_INVALID", "manifest exceeds 4 MiB limit")
		return
	}

	var closure application.ManifestClosure
	var op domain.RegistryOperation
	if err := a.DB.Transaction(func(tx *gorm.DB) error {
		var e error
		closure, e = application.ParseAndValidateManifestClosure(tx, bodyBytes, c.GetHeader("Content-Type"))
		if e != nil {
			return e
		}
		op, e = application.BeginManifestOperation(tx, project.ID, repo.ID, ref, closure)
		return e
	}); err != nil {
		writeRegistryAppError(c, err)
		return
	}

	target, _ := resolveUpstreamURL(upstreamURL, c.Request.URL.RequestURI())
	req, err := http.NewRequestWithContext(c.Request.Context(), http.MethodPut, target, bytes.NewReader(bodyBytes))
	if err != nil {
		_ = a.DB.Transaction(func(tx *gorm.DB) error {
			return application.FailManifestOperation(tx, op.ID, err.Error())
		})
		ociWriteError(c, http.StatusBadGateway, "UNAVAILABLE", "cannot build upstream manifest request")
		return
	}
	req.ContentLength = int64(len(bodyBytes))
	ct := c.GetHeader("Content-Type")
	if ct == "" {
		ct = closure.MediaType
	}
	req.Header.Set("Content-Type", ct)
	copyOCIProxyHeaders(req.Header, c.Request.Header, "Authorization")

	resp, err := client.Do(req)
	if err != nil {
		_ = a.DB.Transaction(func(tx *gorm.DB) error {
			return application.MarkOperationUncertain(tx, op.ID, err.Error())
		})
		ociWriteError(c, http.StatusGatewayTimeout, "UNAVAILABLE", "upstream timeout pushing manifest")
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusCreated {
		_ = a.DB.Transaction(func(tx *gorm.DB) error {
			return application.FailManifestOperation(tx, op.ID, fmt.Sprintf("upstream status %d", resp.StatusCode))
		})
		copyOCIProxyHeaders(c.Writer.Header(), resp.Header, "Content-Type")
		c.Status(resp.StatusCode)
		_, _ = io.Copy(c.Writer, resp.Body)
		return
	}

	if upstreamDigest := resp.Header.Get("Docker-Content-Digest"); upstreamDigest != "" && upstreamDigest != closure.Digest {
		_ = a.DB.Transaction(func(tx *gorm.DB) error {
			return application.MarkOperationUncertain(tx, op.ID, "upstream returned mismatched digest")
		})
		ociWriteError(c, http.StatusBadGateway, "DIGEST_INVALID", "upstream digest mismatch")
		return
	}

	if err := a.DB.Transaction(func(tx *gorm.DB) error {
		_, err := application.FinalizeManifestOperation(tx, op.ID, ref, closure.Digest, closure.MediaType, closure.SizeBytes, closure.DirectChildren, actor.ID)
		return err
	}); err != nil {
		writeRegistryAppError(c, err)
		return
	}

	c.Header("Location", fmt.Sprintf("%s/v2/%s/manifests/%s", publicURL, repo.FullPath, closure.Digest))
	c.Header("Docker-Content-Digest", closure.Digest)
	c.Status(http.StatusCreated)
}

func (a *API) handleOCIManifestDelete(c *gin.Context, upstreamURL string, client *http.Client, project domain.Project, repo domain.RegistryRepository, actor domain.User, ref string) {
	if strings.HasPrefix(ref, application.SystemReleasePinPrefix) {
		ociWriteError(c, http.StatusConflict, "DENIED", "PIN_PROTECTED: system release tags cannot be deleted")
		return
	}
	targetDigest := ref
	isTag := !application.IsValidOCIDigest(ref)
	if isTag {
		var tagRow domain.OCITag
		if a.DB.First(&tagRow, "repository_id = ? AND tag = ?", repo.ID, ref).Error != nil {
			ociWriteError(c, http.StatusNotFound, "MANIFEST_UNKNOWN", "tag not found")
			return
		}
		targetDigest = tagRow.Digest
	}
	protected, pins, err := application.IsDigestProtectedByPin(a.DB, repo.ID, targetDigest)
	if err != nil {
		ociWriteError(c, http.StatusInternalServerError, "UNKNOWN", "failed to evaluate pin protection")
		return
	}
	if protected {
		ociWriteError(c, http.StatusConflict, "DENIED", fmt.Sprintf("PIN_PROTECTED: artifact protected by pin %s", pins[0].PinTag))
		return
	}

	target, _ := resolveUpstreamURL(upstreamURL, c.Request.URL.RequestURI())
	req, _ := http.NewRequestWithContext(c.Request.Context(), http.MethodDelete, target, nil)
	copyOCIProxyHeaders(req.Header, c.Request.Header, "Authorization")
	resp, err := client.Do(req)
	if err != nil {
		ociWriteError(c, http.StatusGatewayTimeout, "UNAVAILABLE", "upstream timeout deleting manifest")
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusAccepted && resp.StatusCode != http.StatusOK {
		copyOCIProxyHeaders(c.Writer.Header(), resp.Header, "Content-Type")
		c.Status(resp.StatusCode)
		_, _ = io.Copy(c.Writer, resp.Body)
		return
	}

	if isTag {
		if err := a.DB.Transaction(func(tx *gorm.DB) error {
			_, err := application.DeleteTag(tx, project.ID, repo.ID, ref, actor.ID)
			return err
		}); err != nil {
			writeRegistryAppError(c, err)
			return
		}
	}
	c.Status(resp.StatusCode)
}
