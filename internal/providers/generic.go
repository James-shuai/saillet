package providers

import (
	"bytes"
	"context"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

const gitAdvertisementType = "application/x-git-upload-pack-advertisement"
const zeroSHA = "0000000000000000000000000000000000000000"

// genericRefs only reads the single registered HTTPS repository. It does not run
// git, follow clone URLs, negotiate packs, or send tokens to another origin.
func (c *Client) genericRefs(ctx context.Context, repository string) ([]Ref, string, error) {
	u, err := c.repositoryURL(repository)
	if err != nil {
		return nil, "", err
	}
	registered, err := c.repositoryURL(c.config.RepositoryURL)
	if err != nil || u.String() != registered.String() {
		return nil, "", failure("invalid_repository", "仅允许读取此集成已登记的仓库")
	}
	u.Path += "/info/refs"
	u.RawQuery = url.Values{"service": {"git-upload-pack"}}.Encode()
	body, _, err := c.fetch(ctx, u, gitAdvertisementType)
	if err != nil {
		return nil, "", err
	}
	return parseAdvertisement(body)
}

func advertisementError() error {
	return failure("provider_unavailable", "Git 引用发现响应无效或协议不受支持")
}

// Only smart HTTP protocol v0/v1 with SHA-1 object IDs is supported. Each pkt-line
// is bounded by its four hex byte length and the entire response by fetch.
func parseAdvertisement(body []byte) ([]Ref, string, error) {
	if len(body) > maxResponseBytes {
		return nil, "", failure("response_too_large", "Git 引用发现响应超过读取限制")
	}
	offset := 0
	packet := func() ([]byte, bool, error) {
		if len(body)-offset < 4 {
			return nil, false, advertisementError()
		}
		raw := body[offset : offset+4]
		for _, b := range raw {
			if !(b >= '0' && b <= '9' || b >= 'a' && b <= 'f' || b >= 'A' && b <= 'F') {
				return nil, false, advertisementError()
			}
		}
		n, err := strconv.ParseUint(string(raw), 16, 16)
		offset += 4
		if err != nil {
			return nil, false, advertisementError()
		}
		if n == 0 {
			return nil, true, nil
		}
		if n < 4 || n > 65520 || int(n)-4 > len(body)-offset {
			return nil, false, advertisementError()
		}
		payload := body[offset : offset+int(n)-4]
		offset += int(n) - 4
		return payload, false, nil
	}
	service, flush, err := packet()
	if err != nil || flush || string(service) != "# service=git-upload-pack\n" {
		return nil, "", advertisementError()
	}
	if _, flush, err = packet(); err != nil || !flush {
		return nil, "", advertisementError()
	}
	refs := map[string]Ref{}
	peeled := map[string]string{}
	seen := map[string]bool{}
	head := ""
	count := 0
	first := true
	for {
		payload, flush, err := packet()
		if err != nil {
			return nil, "", err
		}
		if flush {
			if offset != len(body) {
				return nil, "", advertisementError()
			}
			break
		}
		if first && string(payload) == "version 1\n" {
			first = false
			continue
		}
		count++
		if count > 10000 {
			return nil, "", failure("response_too_large", "Git 引用数量超过读取限制")
		}
		line := strings.TrimSuffix(string(payload), "\n")
		if i := strings.IndexByte(line, 0); i >= 0 {
			if count != 1 || strings.IndexByte(line[i+1:], 0) >= 0 {
				return nil, "", advertisementError()
			}
			// Capabilities are never interpreted as instructions or reflected to callers.
			if len(line[i+1:]) > 16384 || bytes.IndexAny([]byte(line[i+1:]), "\r\n") >= 0 {
				return nil, "", advertisementError()
			}
			line = line[:i]
		}
		first = false
		if len(line) < 42 || line[40] != ' ' || !shaPattern.MatchString(line[:40]) {
			return nil, "", advertisementError()
		}
		sha, name := strings.ToLower(line[:40]), line[41:]
		if sha == zeroSHA && name == "capabilities^{}" && count == 1 {
			continue
		}
		if sha == zeroSHA || seen[name] {
			return nil, "", advertisementError()
		}
		seen[name] = true
		if name == "HEAD" {
			head = sha
			continue
		}
		isPeeled := strings.HasSuffix(name, "^{}")
		original := strings.TrimSuffix(name, "^{}")
		if !validRef(original) || !strings.HasPrefix(original, "refs/") || !strings.Contains(strings.TrimPrefix(original, "refs/"), "/") {
			return nil, "", advertisementError()
		}
		kind := ""
		if strings.HasPrefix(original, "refs/heads/") {
			kind = "branch"
		}
		if strings.HasPrefix(original, "refs/tags/") {
			kind = "tag"
		}
		if isPeeled {
			if kind != "tag" {
				return nil, "", advertisementError()
			}
			peeled[original] = sha
		} else if kind != "" {
			refs[original] = Ref{Name: original, Commit: sha, Kind: kind}
		}
	}
	for name, sha := range peeled {
		ref, ok := refs[name]
		if !ok {
			return nil, "", advertisementError()
		}
		ref.Commit = sha
		refs[name] = ref
	}
	result := make([]Ref, 0, len(refs))
	for _, ref := range refs {
		result = append(result, ref)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Name < result[j].Name })
	return result, head, nil
}

func (c *Client) genericRefPage(ctx context.Context, repository, rawCursor string) (RefPage, error) {
	result := RefPage{Items: []Ref{}}
	current, err := c.pageCursor(rawCursor, repository, "refs")
	if err != nil {
		return result, err
	}
	refs, _, err := c.genericRefs(ctx, repository)
	if err != nil {
		return result, err
	}
	start := (current.Page - 1) * pageSize
	if start > len(refs) {
		return result, failure("invalid_cursor", "分页游标超出当前引用范围")
	}
	end := start + pageSize
	if end > len(refs) {
		end = len(refs)
	}
	result.Items = append(result.Items, refs[start:end]...)
	if end < len(refs) && current.Page < 10000 {
		current.Page++
		result.NextCursor = nextCursor(current)
	}
	return result, nil
}
func (c *Client) resolveGeneric(ctx context.Context, repository, reference string) (string, error) {
	refs, head, err := c.genericRefs(ctx, repository)
	if err != nil {
		return "", err
	}
	if reference == "HEAD" && head != "" {
		return head, nil
	}
	// A short branch name takes precedence over a tag with the same name.
	for _, candidate := range []string{reference, "refs/heads/" + reference, "refs/tags/" + reference} {
		for _, ref := range refs {
			if ref.Name == candidate {
				return ref.Commit, nil
			}
		}
	}
	if shaPattern.MatchString(reference) {
		sha := strings.ToLower(reference)
		if head == sha {
			return sha, nil
		}
		for _, ref := range refs {
			if ref.Commit == sha {
				return sha, nil
			}
		}
		return "", failure("capability_not_supported", "通用 Git 仅能确认远程已公开引用的完整 SHA")
	}
	return "", failure("invalid_ref", "远程未公开所选引用")
}
