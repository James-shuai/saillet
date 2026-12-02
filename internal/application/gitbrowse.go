package application

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const GitBlobPreviewLimit = 256 * 1024
const MaxRawBlobBytes int64 = 32 << 20
const gitBrowseOutputLimit = 2 * 1024 * 1024

var gitBrowseSlots = make(chan struct{}, 4)
var gitObjectID = regexp.MustCompile(`^(?:[a-fA-F0-9]{40}|[a-fA-F0-9]{64})$`)

// GitBrowseError carries a public code without leaking a repository's local path.
type GitBrowseError struct {
	Code    string
	Message string
}

func (e *GitBrowseError) Error() string      { return e.Message }
func browseError(code, message string) error { return &GitBrowseError{Code: code, Message: message} }

var errGitOutputLimit = errors.New("git output exceeds limit")

type gitBrowseBuffer struct {
	buffer   bytes.Buffer
	limit    int
	exceeded bool
}

func (b *gitBrowseBuffer) Write(p []byte) (int, error) {
	if len(p) > b.limit-b.buffer.Len() {
		b.exceeded = true
		return 0, errGitOutputLimit
	}
	return b.buffer.Write(p)
}

// Every browser subprocess is read-only, bounded, and detached from user Git configuration.
func runGitBrowse[T any](ctx context.Context, dataDir, id string, args []string, fn func(cmd *exec.Cmd, cmdCtx context.Context, cancel context.CancelFunc) (T, error)) (T, error) {
	var zero T
	repository, err := RepositoryPath(dataDir, id)
	if err != nil {
		return zero, browseError("INVALID_REQUEST", "仓库标识无效")
	}
	cmdCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	select {
	case gitBrowseSlots <- struct{}{}:
		defer func() { <-gitBrowseSlots }()
	case <-cmdCtx.Done():
		return zero, browseError("GIT_UNAVAILABLE", "Git 读取繁忙或超时")
	}
	cmdArgs := []string{"-c", "core.pager=cat", "-c", "core.attributesfile=/dev/null", "--literal-pathspecs", "--git-dir=" + repository}
	cmd := exec.CommandContext(cmdCtx, "git", append(cmdArgs, args...)...)
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(entry, "GIT_") {
			cmd.Env = append(cmd.Env, entry)
		}
	}
	cmd.Env = append(cmd.Env, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_OPTIONAL_LOCKS=0", "GIT_NO_REPLACE_OBJECTS=1", "GIT_TERMINAL_PROMPT=0")
	return fn(cmd, cmdCtx, cancel)
}

func gitBrowseCommand(ctx context.Context, dataDir, id string, limit int, args ...string) ([]byte, error) {
	return runGitBrowse(ctx, dataDir, id, args, func(cmd *exec.Cmd, cmdCtx context.Context, _ context.CancelFunc) ([]byte, error) {
		out, stderr := &gitBrowseBuffer{limit: limit}, &gitBrowseBuffer{limit: 4096}
		cmd.Stdout, cmd.Stderr = out, stderr
		err := cmd.Run()
		if out.exceeded || errors.Is(err, errGitOutputLimit) {
			return nil, browseError("OUTPUT_TOO_LARGE", "结果超过预览限制，请缩小查询范围")
		}
		if cmdCtx.Err() != nil {
			return nil, browseError("GIT_UNAVAILABLE", "Git 读取超时")
		}
		if err != nil {
			return nil, browseError("GIT_READ_FAILED", "Git 读取失败或指定对象不存在")
		}
		return out.buffer.Bytes(), nil
	})
}

func gitBrowsePrefix(ctx context.Context, dataDir, id string, limit int, args ...string) ([]byte, error) {
	return runGitBrowse(ctx, dataDir, id, args, func(cmd *exec.Cmd, cmdCtx context.Context, cancel context.CancelFunc) ([]byte, error) {
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			return nil, browseError("GIT_UNAVAILABLE", "Git 读取失败")
		}
		cmd.Stderr = &gitBrowseBuffer{limit: 4096}
		if err := cmd.Start(); err != nil {
			return nil, browseError("GIT_UNAVAILABLE", "Git 启动失败")
		}
		buf := make([]byte, limit)
		n, readErr := io.ReadFull(stdout, buf)
		if readErr == nil {
			cancel()
			_ = cmd.Wait()
			return buf[:n], nil
		}
		if errors.Is(readErr, io.EOF) || errors.Is(readErr, io.ErrUnexpectedEOF) {
			if waitErr := cmd.Wait(); waitErr != nil {
				if cmdCtx.Err() != nil {
					return nil, browseError("GIT_UNAVAILABLE", "Git 读取超时")
				}
				return nil, browseError("GIT_READ_FAILED", "Git 读取失败或指定对象不存在")
			}
			return buf[:n], nil
		}
		cancel()
		_ = cmd.Wait()
		if cmdCtx.Err() != nil {
			return nil, browseError("GIT_UNAVAILABLE", "Git 读取超时")
		}
		return nil, browseError("GIT_READ_FAILED", "Git 读取失败或指定对象不存在")
	})
}

func ValidateGitBrowsePath(path string) error {
	if len(path) > 4096 || !utf8.ValidString(path) || strings.HasPrefix(path, "/") || strings.Contains(path, "\\") {
		return browseError("INVALID_PATH", "请使用仓库内的相对路径")
	}
	for _, r := range path {
		if unicode.IsControl(r) {
			return browseError("INVALID_PATH", "路径包含无效字符")
		}
	}
	if path != "" {
		for _, part := range strings.Split(path, "/") {
			if part == "" || part == "." || part == ".." {
				return browseError("INVALID_PATH", "路径包含无效层级")
			}
		}
	}
	return nil
}
func validateGitBrowseRef(ref string) error {
	if ref == "" || len(ref) > 255 || !utf8.ValidString(ref) || strings.HasPrefix(ref, "-") || strings.HasPrefix(ref, "/") || strings.HasSuffix(ref, "/") || strings.HasSuffix(ref, ".") || strings.Contains(ref, "..") || strings.Contains(ref, "@{") || strings.Contains(ref, "//") || strings.ContainsAny(ref, "~^:?*[\\") {
		return browseError("INVALID_REF", "请选择分支、Tag 或完整提交 SHA")
	}
	for _, r := range ref {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return browseError("INVALID_REF", "引用包含无效字符")
		}
	}
	for _, part := range strings.Split(ref, "/") {
		if strings.HasPrefix(part, ".") || strings.HasSuffix(part, ".lock") {
			return browseError("INVALID_REF", "引用包含无效字符")
		}
	}
	return nil
}
func resolveGitCommit(ctx context.Context, dataDir, id, ref string) (string, bool, error) {
	if err := validateGitBrowseRef(ref); err != nil {
		return "", false, err
	}
	refs := []string{ref}
	if ref != "HEAD" && !strings.HasPrefix(ref, "refs/") && !gitObjectID.MatchString(ref) {
		refs = []string{"refs/heads/" + ref, "refs/tags/" + ref}
	}
	for _, candidate := range refs {
		out, err := gitBrowseCommand(ctx, dataDir, id, 256, "rev-parse", "--verify", "--end-of-options", candidate+"^{commit}")
		if err == nil && gitObjectID.MatchString(strings.TrimSpace(string(out))) {
			return strings.TrimSpace(string(out)), false, nil
		}
		var be *GitBrowseError
		if errors.As(err, &be) && be.Code != "GIT_READ_FAILED" {
			return "", false, err
		}
	}
	out, err := gitBrowseCommand(ctx, dataDir, id, 256, "for-each-ref", "--format=%(objectname)", "--count=1")
	if err != nil {
		return "", false, err
	}
	if len(bytes.TrimSpace(out)) == 0 {
		return "", true, nil
	}
	return "", false, browseError("REF_NOT_FOUND", "分支、Tag 或提交不存在")
}

type GitTreeEntry struct {
	Name     string `json:"name"`
	Path     string `json:"path"`
	Type     string `json:"type"`
	Mode     string `json:"mode"`
	ObjectID string `json:"object_id"`
	Size     int64  `json:"size"`
}
type GitTreeResult struct {
	Commit  string         `json:"commit"`
	Ref     string         `json:"ref"`
	Path    string         `json:"path"`
	Empty   bool           `json:"empty"`
	Entries []GitTreeEntry `json:"entries"`
}

func parseGitTree(raw []byte, prefix string) ([]GitTreeEntry, error) {
	result := []GitTreeEntry{}
	for _, line := range bytes.Split(raw, []byte{0}) {
		if len(line) == 0 {
			continue
		}
		parts := bytes.SplitN(line, []byte{'\t'}, 2)
		if len(parts) != 2 {
			return nil, browseError("GIT_UNAVAILABLE", "无法读取 Git 目录")
		}
		fields := strings.Fields(string(parts[0]))
		if len(fields) != 4 || !gitObjectID.MatchString(fields[2]) {
			return nil, browseError("GIT_UNAVAILABLE", "无法读取 Git 目录")
		}
		name := string(parts[1])
		kind := fields[1]
		size := int64(0)
		if fields[3] != "-" {
			var err error
			size, err = strconv.ParseInt(fields[3], 10, 64)
			if err != nil || size < 0 {
				return nil, browseError("GIT_UNAVAILABLE", "Git 对象大小无效")
			}
		}
		if fields[0] == "120000" {
			kind = "symlink"
		}
		if fields[0] == "160000" {
			kind = "submodule"
		}
		path := name
		if prefix != "" {
			path = prefix + "/" + name
		}
		result = append(result, GitTreeEntry{Name: name, Path: path, Type: kind, Mode: fields[0], ObjectID: fields[2], Size: size})
	}
	return result, nil
}
func gitLookupPath(ctx context.Context, dataDir, id, commit, path string) (*GitTreeEntry, error) {
	raw, err := gitBrowseCommand(ctx, dataDir, id, gitBrowseOutputLimit, "ls-tree", "-l", "-z", commit, "--", path)
	if err != nil {
		return nil, err
	}
	entries, err := parseGitTree(raw, "")
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if entry.Path == path {
			entry.Name = path[strings.LastIndex(path, "/")+1:]
			return &entry, nil
		}
	}
	return nil, browseError("PATH_NOT_FOUND", "路径不存在")
}
func BrowseGitTree(ctx context.Context, dataDir, id, ref, path string) (*GitTreeResult, error) {
	if err := ValidateGitBrowsePath(path); err != nil {
		return nil, err
	}
	commit, empty, err := resolveGitCommit(ctx, dataDir, id, ref)
	if err != nil {
		return nil, err
	}
	result := &GitTreeResult{Commit: commit, Ref: ref, Path: path, Empty: empty, Entries: []GitTreeEntry{}}
	if empty {
		return result, nil
	}
	tree := commit
	if path != "" {
		entry, e := gitLookupPath(ctx, dataDir, id, commit, path)
		if e != nil {
			return nil, e
		}
		if entry.Type != "tree" {
			return nil, browseError("NOT_A_DIRECTORY", "所选路径不是目录")
		}
		tree = entry.ObjectID
	}
	raw, err := gitBrowseCommand(ctx, dataDir, id, gitBrowseOutputLimit, "ls-tree", "-l", "-z", tree)
	if err != nil {
		return nil, err
	}
	result.Entries, err = parseGitTree(raw, path)
	if err != nil {
		return nil, err
	}
	if len(result.Entries) > 2000 {
		return nil, browseError("OUTPUT_TOO_LARGE", "目录超过 2000 项，请通过 Git 客户端读取")
	}
	return result, nil
}

type GitBlobResult struct {
	Commit    string  `json:"commit"`
	Path      string  `json:"path"`
	ObjectID  string  `json:"object_id"`
	Size      int64   `json:"size"`
	Binary    bool    `json:"binary"`
	Truncated bool    `json:"truncated"`
	Encoding  string  `json:"encoding"`
	Content   *string `json:"content,omitempty"`
}

type GitRawResult struct {
	Commit   string
	Path     string
	ObjectID string
	Size     int64
	Content  []byte
}

func resolveGitBlobEntry(ctx context.Context, dataDir, id, ref, path string) (*GitTreeEntry, string, bool, error) {
	if err := ValidateGitBrowsePath(path); err != nil {
		return nil, "", false, err
	}
	if path == "" {
		return nil, "", false, browseError("INVALID_PATH", "请选择文件路径")
	}
	commit, empty, err := resolveGitCommit(ctx, dataDir, id, ref)
	if err != nil {
		return nil, "", false, err
	}
	if empty {
		return nil, commit, true, nil
	}
	entry, err := gitLookupPath(ctx, dataDir, id, commit, path)
	if err != nil {
		return nil, "", false, err
	}
	if entry.Type != "blob" {
		return nil, "", false, browseError("UNSUPPORTED_OBJECT", "仅预览普通文件；符号链接和子模块请通过 Git 客户端读取")
	}
	return entry, commit, false, nil
}

func utf8LeadWidth(b byte) int {
	switch {
	case b >= 0xC2 && b <= 0xDF:
		return 2
	case b >= 0xE0 && b <= 0xEF:
		return 3
	case b >= 0xF0 && b <= 0xF4:
		return 4
	default:
		return 0
	}
}

func trimUTF8PreviewPrefix(raw []byte) ([]byte, bool) {
	if bytes.IndexByte(raw, 0) >= 0 {
		return nil, false
	}
	if utf8.Valid(raw) {
		return raw, true
	}
	for trim := 1; trim < utf8.UTFMax && trim <= len(raw); trim++ {
		tail := raw[len(raw)-trim:]
		width := utf8LeadWidth(tail[0])
		if width <= trim {
			continue
		}
		if (tail[0] == 0xE0 && len(tail) >= 2 && tail[1] < 0xA0) ||
			(tail[0] == 0xED && len(tail) >= 2 && tail[1] > 0x9F) ||
			(tail[0] == 0xF0 && len(tail) >= 2 && tail[1] < 0x90) ||
			(tail[0] == 0xF4 && len(tail) >= 2 && tail[1] > 0x8F) {
			continue
		}
		continuationValid := true
		for _, b := range tail[1:] {
			if (b & 0xC0) != 0x80 {
				continuationValid = false
				break
			}
		}
		if !continuationValid {
			continue
		}
		candidate := raw[:len(raw)-trim]
		if utf8.Valid(candidate) {
			return candidate, true
		}
	}
	return nil, false
}

func BrowseGitBlob(ctx context.Context, dataDir, id, ref, path string) (*GitBlobResult, error) {
	return BrowseGitBlobWithOptions(ctx, dataDir, id, ref, path, false)
}

func BrowseGitBlobWithOptions(ctx context.Context, dataDir, id, ref, path string, allowPartial bool) (*GitBlobResult, error) {
	entry, commit, empty, err := resolveGitBlobEntry(ctx, dataDir, id, ref, path)
	if err != nil {
		return nil, err
	}
	if empty {
		return nil, browseError("PATH_NOT_FOUND", "仓库暂无文件")
	}
	result := &GitBlobResult{Commit: commit, Path: path, ObjectID: entry.ObjectID, Size: entry.Size, Encoding: "utf-8"}
	if entry.Size > GitBlobPreviewLimit {
		result.Truncated = true
		if !allowPartial {
			result.Encoding = "unavailable"
			return result, nil
		}
		prefix, err := gitBrowsePrefix(ctx, dataDir, id, GitBlobPreviewLimit, "cat-file", "blob", entry.ObjectID)
		if err != nil {
			return nil, err
		}
		validPrefix, ok := trimUTF8PreviewPrefix(prefix)
		if !ok {
			result.Binary = true
			result.Encoding = "binary"
			return result, nil
		}
		content := string(validPrefix)
		result.Content = &content
		return result, nil
	}
	raw, err := gitBrowseCommand(ctx, dataDir, id, GitBlobPreviewLimit, "cat-file", "blob", entry.ObjectID)
	if err != nil {
		return nil, err
	}
	if bytes.IndexByte(raw, 0) >= 0 || !utf8.Valid(raw) {
		result.Binary = true
		result.Encoding = "binary"
		return result, nil
	}
	content := string(raw)
	result.Content = &content
	return result, nil
}

func BrowseGitRaw(ctx context.Context, dataDir, id, ref, path string) (*GitRawResult, error) {
	entry, commit, empty, err := resolveGitBlobEntry(ctx, dataDir, id, ref, path)
	if err != nil {
		return nil, err
	}
	if empty {
		return nil, browseError("PATH_NOT_FOUND", "仓库暂无文件")
	}
	if entry.Size > MaxRawBlobBytes {
		return nil, browseError("OUTPUT_TOO_LARGE", "文件超过 32 MiB 下载限制，请通过 Git 客户端读取")
	}
	raw, err := gitBrowseCommand(ctx, dataDir, id, int(MaxRawBlobBytes), "cat-file", "blob", entry.ObjectID)
	if err != nil {
		return nil, err
	}
	return &GitRawResult{
		Commit:   commit,
		Path:     path,
		ObjectID: entry.ObjectID,
		Size:     entry.Size,
		Content:  raw,
	}, nil
}

type GitCommit struct {
	SHA         string   `json:"sha"`
	Parents     []string `json:"parents"`
	AuthorName  string   `json:"author_name"`
	AuthorEmail string   `json:"author_email"`
	CommittedAt string   `json:"committed_at"`
	Message     string   `json:"message"`
}
type GitCommitsResult struct {
	Commit     string      `json:"commit"`
	Empty      bool        `json:"empty"`
	Items      []GitCommit `json:"items"`
	NextCursor string      `json:"next_cursor"`
}
type gitHistoryCursor struct {
	Commit string `json:"commit"`
	Offset int    `json:"offset"`
}

func BrowseGitCommits(ctx context.Context, dataDir, id, ref, cursor string, limit int) (*GitCommitsResult, error) {
	if err := validateGitBrowseRef(ref); err != nil {
		return nil, err
	}
	if limit < 1 || limit > 100 {
		return nil, browseError("INVALID_LIMIT", "每页提交数须为 1–100")
	}
	result := &GitCommitsResult{Items: []GitCommit{}}
	offset := 0
	if cursor != "" {
		if len(cursor) > 512 {
			return nil, browseError("INVALID_CURSOR", "分页游标无效")
		}
		raw, err := base64.RawURLEncoding.DecodeString(cursor)
		if err != nil {
			return nil, browseError("INVALID_CURSOR", "分页游标无效")
		}
		var c gitHistoryCursor
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&c) != nil || !gitObjectID.MatchString(c.Commit) || c.Offset < 1 || c.Offset > 1000000 {
			return nil, browseError("INVALID_CURSOR", "分页游标无效")
		}
		commit, _, err := resolveGitCommit(ctx, dataDir, id, c.Commit)
		if err != nil {
			return nil, err
		}
		result.Commit = commit
		offset = c.Offset
	} else {
		commit, empty, err := resolveGitCommit(ctx, dataDir, id, ref)
		if err != nil {
			return nil, err
		}
		result.Commit, result.Empty = commit, empty
		if empty {
			return result, nil
		}
	}
	raw, err := gitBrowseCommand(ctx, dataDir, id, gitBrowseOutputLimit, "log", "--no-show-signature", "--topo-order", "--format=%H%x00%P%x00%an%x00%ae%x00%cI%x00%B%x00", "--max-count="+strconv.Itoa(limit+1), "--skip="+strconv.Itoa(offset), result.Commit, "--")
	if err != nil {
		return nil, err
	}
	fields := bytes.Split(raw, []byte{0})
	for len(fields) > 1 {
		if len(fields) < 7 {
			return nil, browseError("GIT_UNAVAILABLE", "提交记录格式无效")
		}
		sha := strings.TrimPrefix(string(fields[0]), "\n")
		if !gitObjectID.MatchString(sha) {
			return nil, browseError("GIT_UNAVAILABLE", "提交记录格式无效")
		}
		parents := strings.Fields(string(fields[1]))
		if parents == nil {
			parents = []string{}
		}
		result.Items = append(result.Items, GitCommit{SHA: sha, Parents: parents, AuthorName: string(fields[2]), AuthorEmail: string(fields[3]), CommittedAt: string(fields[4]), Message: strings.TrimSuffix(string(fields[5]), "\n")})
		fields = fields[6:]
	}
	if len(result.Items) > limit {
		result.Items = result.Items[:limit]
		next, _ := json.Marshal(gitHistoryCursor{Commit: result.Commit, Offset: offset + limit})
		result.NextCursor = base64.RawURLEncoding.EncodeToString(next)
	}
	return result, nil
}

type GitDiffResult struct {
	Base      string `json:"base"`
	Head      string `json:"head"`
	Patch     string `json:"patch"`
	Truncated bool   `json:"truncated"`
}

func BrowseGitDiff(ctx context.Context, dataDir, id, base, head string) (*GitDiffResult, error) {
	baseCommit, empty, err := resolveGitCommit(ctx, dataDir, id, base)
	if err != nil {
		return nil, err
	}
	if empty {
		return nil, browseError("REF_NOT_FOUND", "仓库暂无提交")
	}
	headCommit, _, err := resolveGitCommit(ctx, dataDir, id, head)
	if err != nil {
		return nil, err
	}
	raw, err := gitBrowseCommand(ctx, dataDir, id, gitBrowseOutputLimit, "diff", "--no-ext-diff", "--no-textconv", "--no-color", "--src-prefix=a/", "--dst-prefix=b/", baseCommit, headCommit, "--")
	if err != nil {
		return nil, err
	}
	if !utf8.Valid(raw) {
		return nil, browseError("UNSUPPORTED_ENCODING", "差异包含非 UTF-8 文本，请通过 Git 客户端读取")
	}
	return &GitDiffResult{Base: baseCommit, Head: headCommit, Patch: string(raw)}, nil
}
