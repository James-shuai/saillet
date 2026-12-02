package providers

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const pageSize = 50
const maxResponseBytes = 2 << 20

var slots = make(chan struct{}, 8)
var shaPattern = regexp.MustCompile(`^[a-fA-F0-9]{40}$`)
var segmentPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,199}$`)

type Client struct {
	config     Config
	credential Credential
	base       *url.URL
	http       *http.Client
}

func NewClient(config Config, credential Credential) (*Client, error) {
	config.Endpoint.AllowedCIDRs = append([]string(nil), config.Endpoint.AllowedCIDRs...)
	switch config.Provider {
	case "github", "gitlab", "gitee", "codeup", "generic":
	default:
		return nil, unsupported()
	}
	if err := ValidateEndpoint(config.Endpoint); err != nil {
		return nil, err
	}
	base, err := cleanHTTPS(config.Endpoint.BaseURL)
	if err != nil {
		return nil, err
	}
	c := &Client{config: config, credential: credential, base: base, http: newSafeHTTP(base, config.Endpoint)}
	if config.Provider == "generic" {
		if _, err := c.repositoryURL(config.RepositoryURL); err != nil {
			return nil, err
		}
	}
	return c, nil
}
func validRef(ref string) bool {
	if !utf8.ValidString(ref) || ref == "@" || ref == "" || len(ref) > 255 || strings.HasPrefix(ref, "-") || strings.HasPrefix(ref, "/") || strings.HasSuffix(ref, "/") || strings.HasSuffix(ref, ".") || strings.Contains(ref, "..") || strings.Contains(ref, "//") || strings.Contains(ref, "@{") || strings.ContainsAny(ref, "~^:?*[\\") {
		return false
	}
	for _, r := range ref {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return false
		}
	}
	for _, part := range strings.Split(ref, "/") {
		if part == "" || strings.HasPrefix(part, ".") || strings.HasSuffix(part, ".lock") {
			return false
		}
	}
	return true
}
func (c *Client) repositoryPath(repository string) (string, error) {
	if len(repository) > 512 {
		return "", failure("invalid_repository", "仓库标识无效")
	}
	parts := strings.Split(repository, "/")
	if c.config.Provider == "github" || c.config.Provider == "gitee" {
		if len(parts) != 2 {
			return "", failure("invalid_repository", "仓库标识须为 owner/repository")
		}
	} else if c.config.Provider == "gitlab" {
		if len(parts) < 1 {
			return "", failure("invalid_repository", "仓库标识无效")
		}
	}
	for _, part := range parts {
		if !segmentPattern.MatchString(part) || part == "." || part == ".." {
			return "", failure("invalid_repository", "仓库标识无效")
		}
	}
	if c.config.Provider == "gitlab" {
		return "/projects/" + url.PathEscape(repository), nil
	}
	return "/repos/" + url.PathEscape(parts[0]) + "/" + url.PathEscape(parts[1]), nil
}
func (c *Client) apiURL(suffix string, query url.Values) *url.URL {
	u := *c.base
	u.RawPath = c.base.EscapedPath() + suffix
	u.Path, _ = url.PathUnescape(u.RawPath)
	u.RawQuery = query.Encode()
	return &u
}
func (c *Client) fetch(ctx context.Context, u *url.URL, accept string) ([]byte, http.Header, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if len(c.credential.Secret) == 0 || len(c.credential.Secret) > 16384 || strings.IndexFunc(c.credential.Secret, unicode.IsControl) >= 0 || len(c.credential.Username) > 256 || strings.IndexFunc(c.credential.Username, unicode.IsControl) >= 0 || strings.Contains(c.credential.Username, ":") {
		return nil, nil, failure("provider_authentication_failed", "代码源凭证无效或缺失")
	}
	if !sameOrigin(u, c.base) || !strings.HasPrefix(u.Path, c.base.Path+"/") {
		return nil, nil, failure("endpoint_denied", "请求超出登记的端点范围")
	}
	select {
	case slots <- struct{}{}:
		defer func() { <-slots }()
	case <-ctx.Done():
		return nil, nil, failure("provider_unavailable", "代码源请求已取消")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, nil, failure("invalid_endpoint", "代码源请求地址无效")
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("User-Agent", "Saillet/0.1 external-git-reader")
	switch c.config.Provider {
	case "github":
		req.Header.Set("Authorization", "Bearer "+c.credential.Secret)
		req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	case "gitlab":
		req.Header.Set("PRIVATE-TOKEN", c.credential.Secret)
	case "generic":
		username := c.credential.Username
		if username == "" {
			username = "git"
		}
		req.SetBasicAuth(username, c.credential.Secret)
	default:
		return nil, nil, unsupported()
	}
	response, err := c.http.Do(req)
	if err != nil {
		var denied *Error
		if errors.As(err, &denied) && denied.Code == "endpoint_denied" {
			return nil, nil, denied
		}
		return nil, nil, failure("provider_unavailable", "无法安全连接代码源，请核对已登记端点与网络")
	}
	defer response.Body.Close()
	if response.StatusCode == 401 || response.StatusCode == 403 {
		return nil, nil, failure("provider_authentication_failed", "代码源拒绝凭证或当前凭证权限不足")
	}
	if response.StatusCode == 429 {
		return nil, nil, failure("provider_rate_limited", "代码源请求频率受限，请稍后重试")
	}
	if response.StatusCode >= 300 && response.StatusCode < 400 {
		return nil, nil, failure("endpoint_denied", "代码源重定向不被允许")
	}
	if response.StatusCode != 200 {
		return nil, nil, failure("provider_unavailable", "代码源返回不可用响应，请核对仓库和端点配置")
	}
	if response.ContentLength > maxResponseBytes {
		return nil, nil, failure("response_too_large", "代码源响应超过读取限制")
	}
	contentType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || accept == "application/json" && contentType != "application/json" && !strings.HasSuffix(contentType, "+json") || accept != "application/json" && contentType != accept {
		return nil, nil, failure("provider_unavailable", "代码源返回不支持的响应类型")
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes+1))
	if err != nil {
		return nil, nil, failure("provider_unavailable", "代码源响应读取失败")
	}
	if len(body) > maxResponseBytes {
		return nil, nil, failure("response_too_large", "代码源响应超过读取限制")
	}
	return body, response.Header, nil
}
func (c *Client) getJSON(ctx context.Context, suffix string, query url.Values, target any) (http.Header, error) {
	body, headers, err := c.fetch(ctx, c.apiURL(suffix, query), "application/json")
	if err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	if decoder.Decode(target) != nil || decoder.Decode(new(any)) != io.EOF {
		return nil, failure("provider_unavailable", "代码源 JSON 响应无效")
	}
	return headers, nil
}
func (c *Client) ValidateCredential(ctx context.Context) error {
	if !c.Capabilities().ReadRefs {
		return unsupported()
	}
	if c.config.Provider == "generic" {
		_, _, err := c.genericRefs(ctx, c.config.RepositoryURL)
		return err
	}
	var identity struct {
		ID json.RawMessage `json:"id"`
	}
	if _, err := c.getJSON(ctx, "/user", nil, &identity); err != nil {
		return err
	}
	var number json.Number
	if json.Unmarshal(identity.ID, &number) != nil {
		return failure("provider_unavailable", "代码源身份响应无效")
	}
	id, parseErr := strconv.ParseUint(number.String(), 10, 64)
	if parseErr != nil || id == 0 {
		return failure("provider_unavailable", "代码源身份响应无效")
	}
	return nil
}

type cursor struct {
	Provider   string `json:"provider"`
	Repository string `json:"repository"`
	Kind       string `json:"kind"`
	Page       int    `json:"page"`
}

func (c *Client) pageCursor(raw, repository, kind string) (cursor, error) {
	result := cursor{Provider: c.config.Provider, Repository: repository, Kind: kind, Page: 1}
	if raw == "" {
		return result, nil
	}
	if len(raw) > 1500 {
		return result, failure("invalid_cursor", "分页游标无效")
	}
	b, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return result, failure("invalid_cursor", "分页游标无效")
	}
	decoder := json.NewDecoder(bytes.NewReader(b))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&result) != nil || decoder.Decode(new(any)) != io.EOF || result.Provider != c.config.Provider || result.Repository != repository || result.Page < 1 || result.Page > 10000 || result.Kind != kind && !(kind == "branches" && result.Kind == "tags") {
		return result, failure("invalid_cursor", "分页游标无效")
	}
	return result, nil
}
func nextCursor(value cursor) string {
	b, _ := json.Marshal(value)
	return base64.RawURLEncoding.EncodeToString(b)
}
func pageQuery(page int) url.Values {
	return url.Values{"page": {strconv.Itoa(page)}, "per_page": {strconv.Itoa(pageSize)}}
}
func hasMore(headers http.Header, length int) bool {
	if values, ok := headers["X-Next-Page"]; ok {
		return len(values) > 0 && values[0] != ""
	}
	// Never follow Link URLs. Their only effect is whether to request our next
	// bounded numeric page under the same registered endpoint.
	if links := headers.Get("Link"); links != "" {
		return strings.Contains(links, `rel="next"`)
	}
	return length == pageSize
}
func safeCloneURL(raw string) string {
	u, err := cleanHTTPS(raw)
	if err != nil {
		return ""
	}
	return u.String()
}
func (c *Client) ListRepositories(ctx context.Context, rawCursor string) (RepositoryPage, error) {
	result := RepositoryPage{Items: []Repository{}}
	if !c.Capabilities().RepositoryDiscovery {
		return result, unsupported()
	}
	current, err := c.pageCursor(rawCursor, "", "repositories")
	if err != nil {
		return result, err
	}
	query := pageQuery(current.Page)
	suffix := "/user/repos"
	if c.config.Provider == "gitlab" {
		suffix = "/projects"
		query.Set("membership", "true")
		query.Set("order_by", "id")
		query.Set("sort", "asc")
	} else {
		query.Set("sort", "full_name")
		query.Set("direction", "asc")
	}
	var records []struct {
		ID                json.RawMessage `json:"id"`
		Name              string          `json:"name"`
		FullName          string          `json:"full_name"`
		PathWithNamespace string          `json:"path_with_namespace"`
		CloneURL          string          `json:"clone_url"`
		HTTPURL           string          `json:"http_url_to_repo"`
		DefaultBranch     string          `json:"default_branch"`
	}
	headers, err := c.getJSON(ctx, suffix, query, &records)
	if err != nil {
		return result, err
	}
	if records == nil {
		return result, failure("provider_unavailable", "代码源列表响应无效")
	}
	if len(records) > pageSize {
		return result, failure("response_too_large", "代码源单页结果超出读取限制")
	}
	for _, record := range records {
		fullName := record.FullName
		if c.config.Provider == "gitlab" {
			fullName = record.PathWithNamespace
		}
		id := fullName
		if c.config.Provider == "gitlab" {
			var number json.Number
			if json.Unmarshal(record.ID, &number) == nil {
				id = number.String()
			} else {
				var str string
				if json.Unmarshal(record.ID, &str) == nil {
					id = str
				}
			}
		}
		if _, err := c.repositoryPath(id); err != nil || record.Name == "" || len(record.Name) > 256 || len(fullName) > 512 {
			return result, failure("provider_unavailable", "代码源仓库记录无效")
		}
		clone := record.CloneURL
		if c.config.Provider == "gitlab" {
			clone = record.HTTPURL
		}
		result.Items = append(result.Items, Repository{ID: id, Name: record.Name, FullName: fullName, CloneURL: safeCloneURL(clone), DefaultBranch: record.DefaultBranch})
	}
	if hasMore(headers, len(records)) && current.Page < 10000 {
		current.Page++
		result.NextCursor = nextCursor(current)
	}
	return result, nil
}
func (c *Client) ListRefs(ctx context.Context, repository, rawCursor string) (RefPage, error) {
	result := RefPage{Items: []Ref{}}
	if !c.Capabilities().ReadRefs {
		return result, unsupported()
	}
	if c.config.Provider == "generic" {
		return c.genericRefPage(ctx, repository, rawCursor)
	}
	prefix, err := c.repositoryPath(repository)
	if err != nil {
		return result, err
	}
	current, err := c.pageCursor(rawCursor, repository, "branches")
	if err != nil {
		return result, err
	}
	suffix := prefix + "/" + current.Kind
	if c.config.Provider == "gitlab" {
		suffix = prefix + "/repository/" + current.Kind
	}
	var records []struct {
		Name   string `json:"name"`
		Commit struct {
			SHA string `json:"sha"`
			ID  string `json:"id"`
		} `json:"commit"`
	}
	headers, err := c.getJSON(ctx, suffix, pageQuery(current.Page), &records)
	if err != nil {
		return result, err
	}
	if records == nil {
		return result, failure("provider_unavailable", "代码源列表响应无效")
	}
	if len(records) > pageSize {
		return result, failure("response_too_large", "代码源单页引用超出限制")
	}
	for _, record := range records {
		sha := record.Commit.SHA
		if c.config.Provider == "gitlab" {
			sha = record.Commit.ID
		}
		if !validRef(record.Name) || !shaPattern.MatchString(sha) {
			return result, failure("provider_unavailable", "代码源引用记录无效")
		}
		namespace, kind := "refs/heads/", "branch"
		if current.Kind == "tags" {
			namespace, kind = "refs/tags/", "tag"
		}
		result.Items = append(result.Items, Ref{Name: namespace + record.Name, Commit: strings.ToLower(sha), Kind: kind})
	}
	if hasMore(headers, len(records)) && current.Page < 10000 {
		current.Page++
		result.NextCursor = nextCursor(current)
	} else if current.Kind == "branches" {
		current.Page = 1
		current.Kind = "tags"
		result.NextCursor = nextCursor(current)
	}
	return result, nil
}
func (c *Client) ResolveCommit(ctx context.Context, repository, reference string) (string, error) {
	if !c.Capabilities().ResolveCommit {
		return "", unsupported()
	}
	if !validRef(reference) {
		return "", failure("invalid_ref", "请选择有效分支、Tag 或完整 SHA")
	}
	if c.config.Provider == "generic" {
		return c.resolveGeneric(ctx, repository, reference)
	}
	prefix, err := c.repositoryPath(repository)
	if err != nil {
		return "", err
	}
	// GitHub/Gitee expect short ref names; GitLab accepts branch/tag names too.
	reference = strings.TrimPrefix(strings.TrimPrefix(reference, "refs/heads/"), "refs/tags/")
	suffix := prefix + "/commits/" + url.PathEscape(reference)
	if c.config.Provider == "gitlab" {
		suffix = prefix + "/repository/commits/" + url.PathEscape(reference)
	}
	var record struct {
		SHA string `json:"sha"`
		ID  string `json:"id"`
	}
	if _, err := c.getJSON(ctx, suffix, nil, &record); err != nil {
		return "", err
	}
	sha := record.SHA
	if c.config.Provider == "gitlab" {
		sha = record.ID
	}
	if !shaPattern.MatchString(sha) {
		return "", failure("provider_unavailable", "代码源提交响应无效")
	}
	return strings.ToLower(sha), nil
}
