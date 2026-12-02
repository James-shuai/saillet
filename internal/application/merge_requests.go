package application

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"saillet/internal/domain"
)

type MergeRequestError struct {
	Code    string
	Message string
}

func (e *MergeRequestError) Error() string { return e.Message }
func mrError(code, message string) error   { return &MergeRequestError{Code: code, Message: message} }

func mrActor(tx *gorm.DB, id string) (domain.User, error) {
	var actor domain.User
	if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&actor, "id = ?", id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return actor, mrError("NOT_FOUND", "操作主体不存在")
		}
		return actor, err
	}
	if actor.Status != "active" || actor.MustChangePassword {
		return actor, mrError("INVALID_STATE", "操作主体当前不可用")
	}
	return actor, nil
}

func mrProjectRole(db *gorm.DB, actor domain.User, projectID string) (string, error) {
	if actor.Role == "system_admin" {
		return "system_admin", nil
	}
	var member domain.ProjectMember
	if err := db.Where("project_id = ? AND user_id = ?", projectID, actor.ID).First(&member).Error; err != nil {
		return "", err
	}
	return member.Role, nil
}

func mrCheckPermission(tx *gorm.DB, actorID, projectID, action string) (domain.User, string, error) {
	actor, err := mrActor(tx, actorID)
	if err != nil {
		return actor, "", err
	}
	en, err := NewEnforcer()
	if err != nil {
		return actor, "", err
	}
	if !Allowed(tx, en, actor, projectID, action) {
		return actor, "", mrError("FORBIDDEN", "当前角色无权执行此操作")
	}
	role, err := mrProjectRole(tx, actor, projectID)
	if err != nil {
		return actor, "", mrError("FORBIDDEN", "当前角色无权访问该项目")
	}
	return actor, role, nil
}

func mrRepository(tx *gorm.DB, projectID, repoID string) (domain.GitRepository, error) {
	var repo domain.GitRepository
	q := tx.Where("id = ?", repoID)
	if projectID != "" {
		q = q.Where("project_id = ?", projectID)
	}
	if err := q.First(&repo).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return repo, mrError("NOT_FOUND", "仓库不存在或不属于当前项目")
		}
		return repo, err
	}
	if repo.Provider != "internal" || repo.Status != "ready" {
		return repo, mrError("INVALID_STATE", "当前仅支持已就绪的内置仓库")
	}
	return repo, nil
}

func validateBranchPattern(pattern string) error {
	if pattern == "" || len(pattern) > 128 || !utf8.ValidString(pattern) || strings.HasPrefix(pattern, "-") || strings.HasPrefix(pattern, "/") || strings.HasSuffix(pattern, "/") || strings.HasSuffix(pattern, ".") || strings.HasPrefix(pattern, "refs/") || strings.Contains(pattern, "..") || strings.Contains(pattern, "//") || strings.Contains(pattern, "@{") || strings.ContainsAny(pattern, "~^:\\") {
		return mrError("VALIDATION_FAILED", "分支匹配模式无效")
	}
	for _, r := range pattern {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return mrError("VALIDATION_FAILED", "分支匹配模式包含无效字符")
		}
	}
	for _, part := range strings.Split(pattern, "/") {
		if part == "" || strings.HasPrefix(part, ".") || strings.HasSuffix(part, ".lock") {
			return mrError("VALIDATION_FAILED", "分支匹配模式包含无效层级")
		}
	}
	if _, err := filepath.Match(pattern, "main"); err != nil {
		return mrError("VALIDATION_FAILED", "分支匹配模式语法无效")
	}
	return nil
}

func branchRuleMatches(pattern, branch string) bool {
	if pattern == branch {
		return true
	}
	ok, err := filepath.Match(pattern, branch)
	return err == nil && ok
}

type CreateBranchRuleInput struct {
	ProjectID         string
	RepositoryID      string
	BranchPattern     string
	ProtectPush       *bool
	AllowForcePush    *bool
	AllowDelete       *bool
	RequiredApprovals *int
	RequireChecks     *bool
	ActorID           string
	Role              string
}

func CreateBranchRule(tx *gorm.DB, in CreateBranchRuleInput) (*domain.GitBranchRule, error) {
	if err := validateBranchPattern(in.BranchPattern); err != nil {
		return nil, err
	}
	if in.Role != "" && !isMergeAuthorizedRole(in.Role) {
		return nil, mrError("FORBIDDEN", "需要仓库保护权限")
	}
	if _, _, err := mrCheckPermission(tx, in.ActorID, in.ProjectID, "repo:protect"); err != nil {
		return nil, err
	}
	repo, err := mrRepository(tx, in.ProjectID, in.RepositoryID)
	if err != nil {
		return nil, err
	}
	protectPush := true
	if in.ProtectPush != nil {
		protectPush = *in.ProtectPush
	}
	allowForcePush := false
	if in.AllowForcePush != nil {
		allowForcePush = *in.AllowForcePush
	}
	allowDelete := false
	if in.AllowDelete != nil {
		allowDelete = *in.AllowDelete
	}
	requiredApprovals := 1
	if in.RequiredApprovals != nil {
		requiredApprovals = *in.RequiredApprovals
	}
	requireChecks := true
	if in.RequireChecks != nil {
		requireChecks = *in.RequireChecks
	}
	if requiredApprovals < 0 || requiredApprovals > 20 {
		return nil, mrError("VALIDATION_FAILED", "所需审批人数须为 0 至 20")
	}
	if branchRuleMatches(in.BranchPattern, repo.DefaultBranch) && (!protectPush || allowForcePush || allowDelete) {
		return nil, mrError("VALIDATION_FAILED", "不能放宽默认分支的基础保护规则")
	}
	var existing int64
	if err := tx.Model(&domain.GitBranchRule{}).Where("repository_id = ? AND branch_pattern = ?", repo.ID, in.BranchPattern).Count(&existing).Error; err != nil {
		return nil, err
	}
	if existing > 0 {
		return nil, mrError("REVISION_CONFLICT", "该仓库已存在相同分支保护模式")
	}
	now, err := pipelineDBNow(tx)
	if err != nil {
		return nil, err
	}
	rule := &domain.GitBranchRule{
		ID:                uuid.NewString(),
		ProjectID:         repo.ProjectID,
		RepositoryID:      repo.ID,
		BranchPattern:     in.BranchPattern,
		ProtectPush:       protectPush,
		AllowForcePush:    allowForcePush,
		AllowDelete:       allowDelete,
		RequiredApprovals: requiredApprovals,
		RequireChecks:     requireChecks,
		CreatedBy:         in.ActorID,
		CreatedAt:         now,
	}
	if err := tx.Create(rule).Error; err != nil {
		return nil, err
	}
	return rule, nil
}

func ListBranchRules(db *gorm.DB, projectID, repoID string) ([]domain.GitBranchRule, error) {
	if _, err := mrRepository(db, projectID, repoID); err != nil {
		return nil, err
	}
	rules := []domain.GitBranchRule{}
	if err := db.Where("repository_id = ? AND project_id = ?", repoID, projectID).Order("created_at ASC, id ASC").Find(&rules).Error; err != nil {
		return nil, err
	}
	return rules, nil
}

// AuthorizeRefChangeWithRules enforces default branch protection and repository branch rules.
func AuthorizeRefChangeWithRules(ctx context.Context, tx *gorm.DB, repositoryPath string, repo domain.GitRepository, role string, change domain.RefChange) error {
	if err := AuthorizeRefChange(ctx, repositoryPath, repo.DefaultBranch, role, change); err != nil {
		return err
	}
	if !strings.HasPrefix(change.Ref, "refs/heads/") {
		return nil
	}
	branch := strings.TrimPrefix(change.Ref, "refs/heads/")
	var rules []domain.GitBranchRule
	if err := tx.Where("repository_id = ?", repo.ID).Order("created_at ASC, id ASC").Find(&rules).Error; err != nil {
		return err
	}
	for _, rule := range rules {
		if !branchRuleMatches(rule.BranchPattern, branch) {
			continue
		}
		if !rule.AllowDelete && isZeroOID(change.NewOID) {
			return fmt.Errorf("protected branch %q cannot be deleted", branch)
		}
		if !rule.AllowForcePush && !isZeroOID(change.OldOID) && !isZeroOID(change.NewOID) {
			if _, err := gitTransportRead(ctx, repositoryPath, "merge-base", "--is-ancestor", change.OldOID, change.NewOID); err != nil {
				return fmt.Errorf("protected branch %q rejects non-fast-forward updates", branch)
			}
		}
	}
	return nil
}

func runGitMR(ctx context.Context, repoPath string, extraEnv []string, stdin string, args ...string) (string, int, error) {
	runCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(runCtx, "git", append([]string{"--git-dir=" + repoPath}, args...)...)
	cmd.Env = append(isolatedGitEnvironment(), extraEnv...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var out, errBuf limitedBuffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	err := cmd.Run()
	exitCode := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			exitCode = -1
		}
	}
	return strings.TrimSpace(out.String()), exitCode, err
}

func validateBranchName(branch string) error {
	if err := validateGitBrowseRef(branch); err != nil {
		return mrError("VALIDATION_FAILED", "分支名称无效")
	}
	if branch == "HEAD" || strings.HasPrefix(branch, "refs/") || gitObjectID.MatchString(branch) {
		return mrError("VALIDATION_FAILED", "请提供分支短名称")
	}
	return nil
}

func resolveBranchCommit(ctx context.Context, repoPath, branch string) (string, error) {
	out, _, err := runGitMR(ctx, repoPath, nil, "", "rev-parse", "--verify", "--end-of-options", "refs/heads/"+branch+"^{commit}")
	if err != nil || !gitObjectID.MatchString(out) {
		return "", mrError("REF_NOT_FOUND", fmt.Sprintf("分支 %s 不存在", branch))
	}
	return strings.ToLower(out), nil
}

func resolveRefExact(ctx context.Context, repoPath, refName string) (string, bool) {
	out, _, err := runGitMR(ctx, repoPath, nil, "", "rev-parse", "--verify", "--end-of-options", refName)
	if err != nil || !gitObjectID.MatchString(out) {
		return "", false
	}
	return strings.ToLower(out), true
}

func sanitizeGitLine(value, fallback string) string {
	cleaned := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == '<' || r == '>' {
			return -1
		}
		return r
	}, strings.TrimSpace(value))
	if cleaned == "" {
		return fallback
	}
	if len(cleaned) > 120 {
		return cleaned[:120]
	}
	return cleaned
}

type CreateMergeRequestInput struct {
	ProjectID    string
	RepositoryID string
	Title        string
	Description  string
	SourceBranch string
	TargetBranch string
	AuthorID     string
}

func CreateMergeRequest(ctx context.Context, db *gorm.DB, dataDir string, in CreateMergeRequestInput) (*domain.MergeRequest, error) {
	title := strings.TrimSpace(in.Title)
	if title == "" || len(title) > 200 || !utf8.ValidString(title) || strings.IndexFunc(title, unicode.IsControl) >= 0 {
		return nil, mrError("VALIDATION_FAILED", "合并请求标题须为 1 至 200 字节且不含控制字符")
	}
	if len(in.Description) > 10000 || !utf8.ValidString(in.Description) {
		return nil, mrError("VALIDATION_FAILED", "合并请求描述过长或编码无效")
	}
	if err := validateBranchName(in.SourceBranch); err != nil {
		return nil, err
	}
	if err := validateBranchName(in.TargetBranch); err != nil {
		return nil, err
	}
	if in.SourceBranch == in.TargetBranch {
		return nil, mrError("VALIDATION_FAILED", "源分支与目标分支不能相同")
	}
	repoPath, err := RepositoryPath(dataDir, in.RepositoryID)
	if err != nil {
		return nil, mrError("NOT_FOUND", "仓库不存在")
	}
	if _, _, err := mrCheckPermission(db, in.AuthorID, in.ProjectID, "repo:write"); err != nil {
		return nil, err
	}
	repo, err := mrRepository(db, in.ProjectID, in.RepositoryID)
	if err != nil {
		return nil, err
	}
	sourceSHA, err := resolveBranchCommit(ctx, repoPath, in.SourceBranch)
	if err != nil {
		return nil, err
	}
	targetSHA, err := resolveBranchCommit(ctx, repoPath, in.TargetBranch)
	if err != nil {
		return nil, err
	}
	var created *domain.MergeRequest
	err = db.Transaction(func(tx *gorm.DB) error {
		var lockedRepo domain.GitRepository
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&lockedRepo, "id = ? AND project_id = ?", repo.ID, repo.ProjectID).Error; err != nil {
			return err
		}
		var maxNumber int64
		if err := tx.Raw("SELECT COALESCE(MAX(mr_number), 0) FROM merge_requests WHERE repository_id = ?", repo.ID).Scan(&maxNumber).Error; err != nil {
			return err
		}
		now, err := pipelineDBNow(tx)
		if err != nil {
			return err
		}
		mr := &domain.MergeRequest{
			ID:            uuid.NewString(),
			ProjectID:     repo.ProjectID,
			RepositoryID:  repo.ID,
			MRNumber:      maxNumber + 1,
			Title:         title,
			Description:   in.Description,
			SourceBranch:  in.SourceBranch,
			TargetBranch:  in.TargetBranch,
			SourceHeadSHA: sourceSHA,
			TargetBaseSHA: targetSHA,
			CandidateSHA:  "",
			AuthorID:      in.AuthorID,
			Status:        "open",
			Revision:      1,
			CreatedAt:     now,
			UpdatedAt:     now,
		}
		if err := tx.Create(mr).Error; err != nil {
			return err
		}
		created = mr
		return nil
	})
	if err != nil {
		return nil, err
	}
	return created, nil
}

func invalidateMRArtifacts(tx *gorm.DB, mrID string) error {
	if err := tx.Model(&domain.MRReview{}).Where("mr_id = ? AND valid = ?", mrID, true).Update("valid", false).Error; err != nil {
		return err
	}
	return tx.Model(&domain.MRCheck{}).Where("mr_id = ? AND valid = ?", mrID, true).Update("valid", false).Error
}

func CheckMergeRequest(ctx context.Context, db *gorm.DB, dataDir, mrID, actorID string) (*domain.MergeRequest, error) {
	var mr domain.MergeRequest
	if err := db.First(&mr, "id = ?", mrID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, mrError("NOT_FOUND", "合并请求不存在")
		}
		return nil, err
	}
	actor, _, err := mrCheckPermission(db, actorID, mr.ProjectID, "repo:write")
	if err != nil {
		return nil, err
	}
	if _, err := mrRepository(db, mr.ProjectID, mr.RepositoryID); err != nil {
		return nil, err
	}
	if mr.Status == "merged" || mr.Status == "closed" {
		return nil, mrError("INVALID_STATE", "已合并或已关闭的合并请求不能检查")
	}
	repoPath, err := RepositoryPath(dataDir, mr.RepositoryID)
	if err != nil {
		return nil, mrError("NOT_FOUND", "仓库路径无效")
	}
	lock, err := LockRepository(ctx, dataDir, mr.RepositoryID)
	if err != nil {
		return nil, mrError("GIT_UNAVAILABLE", "无法获取仓库写入锁")
	}
	defer lock.Close()

	if err := db.First(&mr, "id = ?", mrID).Error; err != nil {
		return nil, err
	}
	if mr.Status == "merged" || mr.Status == "closed" {
		return nil, mrError("INVALID_STATE", "已合并或已关闭的合并请求不能检查")
	}
	sourceSHA, err := resolveBranchCommit(ctx, repoPath, mr.SourceBranch)
	if err != nil {
		return nil, err
	}
	targetSHA, err := resolveBranchCommit(ctx, repoPath, mr.TargetBranch)
	if err != nil {
		return nil, err
	}
	moved := sourceSHA != mr.SourceHeadSHA || targetSHA != mr.TargetBaseSHA
	candidateRef := "refs/saillet/mr/" + mr.ID + "/candidate"
	if !moved && mr.Status == "mergeable" && mr.CandidateSHA != "" {
		if existingCandidate, ok := resolveRefExact(ctx, repoPath, candidateRef); ok && existingCandidate == mr.CandidateSHA {
			return &mr, nil
		}
	}

	out, exitCode, mergeErr := runGitMR(ctx, repoPath, nil, "", "merge-tree", "--write-tree", "--no-messages", targetSHA, sourceSHA)
	newStatus := "conflicted"
	candidateSHA := ""
	if mergeErr == nil {
		firstLine := strings.TrimSpace(strings.SplitN(out, "\n", 2)[0])
		if !gitObjectID.MatchString(firstLine) {
			return nil, mrError("GIT_UNAVAILABLE", "Git 合并树输出无效")
		}
		authorName := sanitizeGitLine(actor.DisplayName, sanitizeGitLine(actor.Username, "Saillet Merge"))
		authorEmail := sanitizeGitLine(actor.Username, "merge") + "@saillet.local"
		msg := fmt.Sprintf("Merge branch '%s' into %s (!%d)", sanitizeGitLine(mr.SourceBranch, "source"), sanitizeGitLine(mr.TargetBranch, "target"), mr.MRNumber)
		env := []string{
			"GIT_AUTHOR_NAME=" + authorName,
			"GIT_AUTHOR_EMAIL=" + authorEmail,
			"GIT_COMMITTER_NAME=" + authorName,
			"GIT_COMMITTER_EMAIL=" + authorEmail,
		}
		commitOut, _, commitErr := runGitMR(ctx, repoPath, env, "", "commit-tree", firstLine, "-p", targetSHA, "-p", sourceSHA, "-m", msg)
		if commitErr != nil || !gitObjectID.MatchString(commitOut) {
			return nil, mrError("GIT_UNAVAILABLE", "创建合并候选提交失败")
		}
		candidateSHA = strings.ToLower(commitOut)
		if _, _, refErr := runGitMR(ctx, repoPath, nil, "", "update-ref", candidateRef, candidateSHA); refErr != nil {
			return nil, mrError("GIT_UNAVAILABLE", "保存合并候选引用失败")
		}
		newStatus = "mergeable"
	} else if exitCode != 1 {
		return nil, mrError("GIT_UNAVAILABLE", "Git 合并预演失败")
	}

	var updated *domain.MergeRequest
	err = db.Transaction(func(tx *gorm.DB) error {
		var locked domain.MergeRequest
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&locked, "id = ?", mr.ID).Error; err != nil {
			return err
		}
		if locked.Status == "merged" || locked.Status == "closed" {
			return mrError("INVALID_STATE", "已合并或已关闭的合并请求不能检查")
		}
		if locked.Revision != mr.Revision {
			return mrError("REVISION_CONFLICT", "合并请求已变更，请重试")
		}
		if moved {
			if err := invalidateMRArtifacts(tx, locked.ID); err != nil {
				return err
			}
		}
		now, err := pipelineDBNow(tx)
		if err != nil {
			return err
		}
		res := tx.Model(&domain.MergeRequest{}).Where("id = ? AND revision = ?", locked.ID, locked.Revision).Updates(map[string]any{
			"source_head_sha": sourceSHA,
			"target_base_sha": targetSHA,
			"candidate_sha":   candidateSHA,
			"status":          newStatus,
			"revision":        locked.Revision + 1,
			"updated_at":      now,
		})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected != 1 {
			return mrError("REVISION_CONFLICT", "合并请求已变更，请重试")
		}
		var outMR domain.MergeRequest
		if err := tx.First(&outMR, "id = ?", locked.ID).Error; err != nil {
			return err
		}
		updated = &outMR
		return nil
	})
	if err != nil {
		return nil, err
	}
	return updated, nil
}

type SubmitMRReviewInput struct {
	ProjectID  string
	MRID       string
	ReviewerID string
	Decision   string
	Comment    string
}

func SubmitMRReview(tx *gorm.DB, in SubmitMRReviewInput) (*domain.MRReview, error) {
	if in.Decision != "approved" && in.Decision != "changes_requested" {
		return nil, mrError("VALIDATION_FAILED", "审批结论须为 approved 或 changes_requested")
	}
	if len(in.Comment) > 5000 || !utf8.ValidString(in.Comment) {
		return nil, mrError("VALIDATION_FAILED", "审批意见长度或编码无效")
	}
	var mr domain.MergeRequest
	q := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("id = ?", in.MRID)
	if in.ProjectID != "" {
		q = q.Where("project_id = ?", in.ProjectID)
	}
	if err := q.First(&mr).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, mrError("NOT_FOUND", "合并请求不存在")
		}
		return nil, err
	}
	if _, _, err := mrCheckPermission(tx, in.ReviewerID, mr.ProjectID, "repo:write"); err != nil {
		return nil, err
	}
	if mr.Status == "merged" || mr.Status == "closed" {
		return nil, mrError("INVALID_STATE", "已合并或已关闭的合并请求不能审批")
	}
	if in.Decision == "approved" && in.ReviewerID == mr.AuthorID {
		return nil, mrError("FORBIDDEN", "合并请求作者不能批准自己的合并请求")
	}
	now, err := pipelineDBNow(tx)
	if err != nil {
		return nil, err
	}
	var existing domain.MRReview
	err = tx.Where("mr_id = ? AND reviewer_id = ? AND source_head_sha = ? AND target_base_sha = ?", mr.ID, in.ReviewerID, mr.SourceHeadSHA, mr.TargetBaseSHA).First(&existing).Error
	if err == nil {
		if err := tx.Model(&existing).Updates(map[string]any{
			"decision":   in.Decision,
			"comment":    in.Comment,
			"valid":      true,
			"created_at": now,
		}).Error; err != nil {
			return nil, err
		}
		existing.Decision = in.Decision
		existing.Comment = in.Comment
		existing.Valid = true
		existing.CreatedAt = now
		return &existing, nil
	}
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, err
	}
	review := &domain.MRReview{
		ID:            uuid.NewString(),
		MRID:          mr.ID,
		ProjectID:     mr.ProjectID,
		ReviewerID:    in.ReviewerID,
		Decision:      in.Decision,
		Comment:       in.Comment,
		SourceHeadSHA: mr.SourceHeadSHA,
		TargetBaseSHA: mr.TargetBaseSHA,
		Valid:         true,
		CreatedAt:     now,
	}
	if err := tx.Create(review).Error; err != nil {
		return nil, err
	}
	return review, nil
}

type ReportMRCheckInput struct {
	ProjectID     string
	MRID          string
	ActorID       string
	Name          string
	Status        string
	SourceHeadSHA string
	TargetBaseSHA string
	CandidateSHA  string
}

func ReportMRCheck(tx *gorm.DB, in ReportMRCheckInput) (*domain.MRCheck, error) {
	name := strings.TrimSpace(in.Name)
	if name == "" || len(name) > 128 || !utf8.ValidString(name) || strings.IndexFunc(name, unicode.IsControl) >= 0 {
		return nil, mrError("VALIDATION_FAILED", "检查项名称须为 1 至 128 字节且不含控制字符")
	}
	if in.Status != "pending" && in.Status != "passed" && in.Status != "failed" {
		return nil, mrError("VALIDATION_FAILED", "检查状态须为 pending、passed 或 failed")
	}
	var mr domain.MergeRequest
	q := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("id = ?", in.MRID)
	if in.ProjectID != "" {
		q = q.Where("project_id = ?", in.ProjectID)
	}
	if err := q.First(&mr).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, mrError("NOT_FOUND", "合并请求不存在")
		}
		return nil, err
	}
	if _, _, err := mrCheckPermission(tx, in.ActorID, mr.ProjectID, "repo:write"); err != nil {
		return nil, err
	}
	if mr.Status == "merged" || mr.Status == "closed" {
		return nil, mrError("INVALID_STATE", "已合并或已关闭的合并请求不能上报检查结果")
	}
	srcSHA := strings.ToLower(strings.TrimSpace(in.SourceHeadSHA))
	if srcSHA == "" {
		srcSHA = mr.SourceHeadSHA
	} else if srcSHA != mr.SourceHeadSHA {
		return nil, mrError("SHA_MOVED", "源分支提交已变更，检查结果已过期")
	}
	tgtSHA := strings.ToLower(strings.TrimSpace(in.TargetBaseSHA))
	if tgtSHA == "" {
		tgtSHA = mr.TargetBaseSHA
	} else if tgtSHA != mr.TargetBaseSHA {
		return nil, mrError("SHA_MOVED", "目标分支提交已变更，检查结果已过期")
	}
	candSHA := strings.ToLower(strings.TrimSpace(in.CandidateSHA))
	if candSHA == "" {
		candSHA = mr.CandidateSHA
	} else if mr.CandidateSHA != "" && candSHA != mr.CandidateSHA {
		return nil, mrError("SHA_MOVED", "候选合并提交已变更，检查结果已过期")
	}
	now, err := pipelineDBNow(tx)
	if err != nil {
		return nil, err
	}
	var existing domain.MRCheck
	err = tx.Where("mr_id = ? AND name = ? AND source_head_sha = ? AND target_base_sha = ?", mr.ID, name, srcSHA, tgtSHA).First(&existing).Error
	if err == nil {
		if err := tx.Model(&existing).Updates(map[string]any{
			"status":        in.Status,
			"candidate_sha": candSHA,
			"valid":         true,
			"updated_at":    now,
		}).Error; err != nil {
			return nil, err
		}
		existing.Status = in.Status
		existing.CandidateSHA = candSHA
		existing.Valid = true
		existing.UpdatedAt = now
		return &existing, nil
	}
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, err
	}
	check := &domain.MRCheck{
		ID:            uuid.NewString(),
		MRID:          mr.ID,
		ProjectID:     mr.ProjectID,
		Name:          name,
		Status:        in.Status,
		SourceHeadSHA: srcSHA,
		TargetBaseSHA: tgtSHA,
		CandidateSHA:  candSHA,
		Valid:         true,
		UpdatedAt:     now,
	}
	if err := tx.Create(check).Error; err != nil {
		return nil, err
	}
	return check, nil
}

type MergeMergeRequestInput struct {
	ProjectID      string
	MRID           string
	ActorID        string
	Revision       int64
	IdempotencyKey string
}

func isMergeAuthorizedRole(role string) bool {
	return role == "system_admin" || role == "project_owner" || role == "maintainer" || role == "developer" || role == "reporter"
}

func reconcileMRMergedInTx(tx *gorm.DB, mrID, actorID, opID, repoID, projectID, refName, oldOID, newOID, idempotencyKey string) (*domain.MergeRequest, error) {
	now, err := pipelineDBNow(tx)
	if err != nil {
		return nil, err
	}
	var locked domain.MergeRequest
	if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&locked, "id = ?", mrID).Error; err != nil {
		return nil, err
	}
	if locked.Status != "merged" {
		res := tx.Model(&domain.MergeRequest{}).Where("id = ? AND revision = ?", locked.ID, locked.Revision).Updates(map[string]any{
			"status":     "merged",
			"merged_by":  actorID,
			"merged_at":  now,
			"revision":   locked.Revision + 1,
			"updated_at": now,
		})
		if res.Error != nil {
			return nil, res.Error
		}
		if res.RowsAffected != 1 {
			return nil, mrError("REVISION_CONFLICT", "合并请求版本冲突")
		}
	}
	if opID != "" {
		if err := tx.Model(&domain.GitRefOperation{}).Where("id = ?", opID).Updates(map[string]any{
			"status":     "succeeded",
			"updated_at": now,
		}).Error; err != nil {
			return nil, err
		}
	} else if idempotencyKey != "" {
		op := domain.GitRefOperation{
			ID:             uuid.NewString(),
			ProjectID:      projectID,
			RepositoryID:   repoID,
			MRID:           mrID,
			RefName:        refName,
			OldOID:         oldOID,
			NewOID:         newOID,
			ActorID:        actorID,
			IdempotencyKey: idempotencyKey,
			Status:         "succeeded",
			CreatedAt:      now,
			UpdatedAt:      now,
		}
		if err := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&op).Error; err != nil {
			return nil, err
		}
	}
	_ = tx.Model(&domain.GitRefOperation{}).Where("mr_id = ? AND status IN ?", mrID, []string{"pending", "unknown"}).Updates(map[string]any{
		"status":     "succeeded",
		"updated_at": now,
	}).Error
	if err := tx.Create(&domain.AuditEvent{
		ID:        uuid.NewString(),
		ActorID:   actorID,
		ProjectID: projectID,
		Action:    "mr.merge",
		TargetID:  mrID,
		Result:    "succeeded",
		RequestID: idempotencyKey,
		CreatedAt: now,
	}).Error; err != nil {
		return nil, err
	}
	var updated domain.MergeRequest
	if err := tx.First(&updated, "id = ?", mrID).Error; err != nil {
		return nil, err
	}
	return &updated, nil
}

func MergeMergeRequest(ctx context.Context, db *gorm.DB, dataDir string, in MergeMergeRequestInput) (*domain.MergeRequest, error) {
	if in.Revision < 1 {
		return nil, mrError("REVISION_REQUIRED", "请提供当前版本 If-Match")
	}
	if strings.TrimSpace(in.IdempotencyKey) == "" {
		return nil, mrError("VALIDATION_FAILED", "合并操作需要 Idempotency-Key")
	}
	var mr domain.MergeRequest
	q := db.Where("id = ?", in.MRID)
	if in.ProjectID != "" {
		q = q.Where("project_id = ?", in.ProjectID)
	}
	if err := q.First(&mr).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, mrError("NOT_FOUND", "合并请求不存在")
		}
		return nil, err
	}
	_, role, err := mrCheckPermission(db, in.ActorID, mr.ProjectID, "repo:protect")
	if err != nil {
		return nil, err
	}
	if !isMergeAuthorizedRole(role) {
		return nil, mrError("FORBIDDEN", "只有维护者、项目所有者或系统管理员可以合并")
	}
	if _, err := mrRepository(db, mr.ProjectID, mr.RepositoryID); err != nil {
		return nil, err
	}
	repoPath, err := RepositoryPath(dataDir, mr.RepositoryID)
	if err != nil {
		return nil, mrError("NOT_FOUND", "仓库路径无效")
	}

	lock, err := LockRepository(ctx, dataDir, mr.RepositoryID)
	if err != nil {
		return nil, mrError("GIT_UNAVAILABLE", "无法获取仓库写入锁")
	}
	defer lock.Close()

	if err := db.First(&mr, "id = ?", in.MRID).Error; err != nil {
		return nil, err
	}

	targetRef := "refs/heads/" + mr.TargetBranch
	actualTarget, targetExists := resolveRefExact(ctx, repoPath, targetRef)

	// Crash/retry recovery 1: existing git_ref_operations for (repository_id, idempotency_key).
	var existingOp domain.GitRefOperation
	opErr := db.Where("repository_id = ? AND idempotency_key = ?", mr.RepositoryID, in.IdempotencyKey).First(&existingOp).Error
	if opErr == nil {
		if existingOp.MRID != mr.ID {
			return nil, mrError("IDEMPOTENCY_CONFLICT", "同一幂等键已用于其他合并请求")
		}
		if existingOp.Status == "succeeded" && mr.Status == "merged" {
			return &mr, nil
		}
		if targetExists && existingOp.NewOID != "" && actualTarget == existingOp.NewOID {
			var reconciled *domain.MergeRequest
			if err := db.Transaction(func(tx *gorm.DB) error {
				var e error
				reconciled, e = reconcileMRMergedInTx(tx, mr.ID, existingOp.ActorID, existingOp.ID, mr.RepositoryID, mr.ProjectID, targetRef, existingOp.OldOID, existingOp.NewOID, in.IdempotencyKey)
				return e
			}); err != nil {
				return nil, err
			}
			return reconciled, nil
		}
		if existingOp.Status == "failed" {
			return nil, mrError("INVALID_STATE", "该幂等键对应的合并操作已失败，请更换幂等键重试")
		}
	} else if !errors.Is(opErr, gorm.ErrRecordNotFound) {
		return nil, opErr
	}

	// Crash/retry recovery 2: target ref already points to candidate_sha while MR not yet marked merged.
	if mr.Status != "merged" && mr.Status != "closed" && mr.CandidateSHA != "" && targetExists && actualTarget == mr.CandidateSHA {
		if mr.Revision != in.Revision {
			return nil, mrError("REVISION_CONFLICT", "合并请求版本已变更，请刷新后重试")
		}
		var reconciled *domain.MergeRequest
		if err := db.Transaction(func(tx *gorm.DB) error {
			var e error
			reconciled, e = reconcileMRMergedInTx(tx, mr.ID, in.ActorID, "", mr.RepositoryID, mr.ProjectID, targetRef, mr.TargetBaseSHA, mr.CandidateSHA, in.IdempotencyKey)
			return e
		}); err != nil {
			return nil, err
		}
		return reconciled, nil
	}

	if mr.Status == "merged" || mr.Status == "closed" {
		return nil, mrError("INVALID_STATE", "合并请求已合并或已关闭")
	}
	if mr.Revision != in.Revision {
		return nil, mrError("REVISION_CONFLICT", "合并请求版本已变更，请刷新后重试")
	}
	if mr.Status != "mergeable" || mr.CandidateSHA == "" {
		return nil, mrError("INVALID_STATE", "合并请求尚未通过可合并检查或存在冲突")
	}

	// Re-verify source & target branch heads haven't moved since CheckMergeRequest.
	actualSource, sourceExists := resolveRefExact(ctx, repoPath, "refs/heads/"+mr.SourceBranch)
	if !sourceExists || !targetExists || actualSource != mr.SourceHeadSHA || actualTarget != mr.TargetBaseSHA {
		_ = db.Transaction(func(tx *gorm.DB) error {
			if err := invalidateMRArtifacts(tx, mr.ID); err != nil {
				return err
			}
			now, err := pipelineDBNow(tx)
			if err != nil {
				return err
			}
			return tx.Model(&domain.MergeRequest{}).Where("id = ? AND revision = ?", mr.ID, mr.Revision).Updates(map[string]any{
				"status":        "open",
				"candidate_sha": "",
				"revision":      mr.Revision + 1,
				"updated_at":    now,
			}).Error
		})
		return nil, mrError("SHA_MOVED", "源分支或目标分支已更新，请重新执行可合并性检查与审批")
	}

	// Verify candidate commit exists.
	if _, _, err := runGitMR(ctx, repoPath, nil, "", "rev-parse", "--verify", "--end-of-options", mr.CandidateSHA+"^{commit}"); err != nil {
		return nil, mrError("INVALID_STATE", "合并候选提交不存在，请重新检查")
	}

	// Evaluate applicable branch rules for target branch.
	var rules []domain.GitBranchRule
	if err := db.Where("repository_id = ?", mr.RepositoryID).Order("created_at ASC, id ASC").Find(&rules).Error; err != nil {
		return nil, err
	}
	requiredApprovals := 1
	requireChecks := false
	matchedRule := false
	for _, rule := range rules {
		if !branchRuleMatches(rule.BranchPattern, mr.TargetBranch) {
			continue
		}
		if !matchedRule {
			matchedRule = true
			requiredApprovals = rule.RequiredApprovals
		} else if rule.RequiredApprovals > requiredApprovals {
			requiredApprovals = rule.RequiredApprovals
		}
		if rule.RequireChecks {
			requireChecks = true
		}
	}

	// Verify valid non-author approvals for current SHAs.
	var reviews []domain.MRReview
	if err := db.Where("mr_id = ? AND valid = ? AND source_head_sha = ? AND target_base_sha = ?", mr.ID, true, mr.SourceHeadSHA, mr.TargetBaseSHA).Find(&reviews).Error; err != nil {
		return nil, err
	}
	approvedReviewers := map[string]bool{}
	for _, rev := range reviews {
		if rev.Decision == "changes_requested" {
			return nil, mrError("CHANGES_REQUESTED", "存在未解决的修改意见，无法合并")
		}
		if rev.Decision == "approved" && rev.ReviewerID != mr.AuthorID {
			approvedReviewers[rev.ReviewerID] = true
		}
	}
	if len(approvedReviewers) < requiredApprovals {
		return nil, mrError("APPROVAL_REQUIRED", fmt.Sprintf("至少需要 %d 个非作者的有效审批通过", requiredApprovals))
	}

	// Verify valid checks for current SHAs.
	var checks []domain.MRCheck
	if err := db.Where("mr_id = ? AND valid = ? AND source_head_sha = ? AND target_base_sha = ?", mr.ID, true, mr.SourceHeadSHA, mr.TargetBaseSHA).Find(&checks).Error; err != nil {
		return nil, err
	}
	passedChecks := 0
	for _, chk := range checks {
		switch chk.Status {
		case "failed":
			return nil, mrError("CHECKS_FAILED", fmt.Sprintf("检查项 %s 未通过", chk.Name))
		case "pending":
			return nil, mrError("CHECKS_PENDING", fmt.Sprintf("检查项 %s 仍在执行中", chk.Name))
		case "passed":
			passedChecks++
		}
	}
	if requireChecks && passedChecks == 0 {
		return nil, mrError("CHECKS_REQUIRED", "目标分支要求至少一项检查通过后才可合并")
	}

	// Persist pending git_ref_operations before invoking native git update-ref.
	now, err := pipelineDBNow(db)
	if err != nil {
		return nil, err
	}
	refOp := domain.GitRefOperation{
		ID:             uuid.NewString(),
		ProjectID:      mr.ProjectID,
		RepositoryID:   mr.RepositoryID,
		MRID:           mr.ID,
		RefName:        targetRef,
		OldOID:         mr.TargetBaseSHA,
		NewOID:         mr.CandidateSHA,
		ActorID:        in.ActorID,
		IdempotencyKey: in.IdempotencyKey,
		Status:         "pending",
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	if existingOp.ID != "" {
		refOp = existingOp
		if err := db.Model(&domain.GitRefOperation{}).Where("id = ?", existingOp.ID).Updates(map[string]any{
			"old_oid":    mr.TargetBaseSHA,
			"new_oid":    mr.CandidateSHA,
			"status":     "pending",
			"updated_at": now,
		}).Error; err != nil {
			return nil, err
		}
	} else if err := db.Create(&refOp).Error; err != nil {
		return nil, err
	}

	stdin := fmt.Sprintf("verify refs/heads/%s %s\nupdate %s %s %s\n", mr.SourceBranch, mr.SourceHeadSHA, targetRef, mr.CandidateSHA, mr.TargetBaseSHA)
	_, _, updateErr := runGitMR(ctx, repoPath, nil, stdin, "update-ref", "--stdin")
	if updateErr != nil {
		postTarget, postExists := resolveRefExact(ctx, repoPath, targetRef)
		if postExists && postTarget == mr.CandidateSHA {
			var reconciled *domain.MergeRequest
			if err := db.Transaction(func(tx *gorm.DB) error {
				var e error
				reconciled, e = reconcileMRMergedInTx(tx, mr.ID, in.ActorID, refOp.ID, mr.RepositoryID, mr.ProjectID, targetRef, mr.TargetBaseSHA, mr.CandidateSHA, in.IdempotencyKey)
				return e
			}); err != nil {
				return nil, err
			}
			return reconciled, nil
		}
		opStatus := "unknown"
		if postExists && postTarget == mr.TargetBaseSHA {
			opStatus = "failed"
		}
		if failNow, e := pipelineDBNow(db); e == nil {
			_ = db.Model(&domain.GitRefOperation{}).Where("id = ?", refOp.ID).Updates(map[string]any{
				"status":     opStatus,
				"updated_at": failNow,
			}).Error
		}
		if opStatus == "failed" {
			return nil, mrError("SHA_MOVED", "Git 引用原子更新失败，分支可能已变动")
		}
		return nil, mrError("GIT_UNAVAILABLE", "Git 引用更新结果未知，请稍后核实")
	}

	var merged *domain.MergeRequest
	if err := db.Transaction(func(tx *gorm.DB) error {
		var e error
		merged, e = reconcileMRMergedInTx(tx, mr.ID, in.ActorID, refOp.ID, mr.RepositoryID, mr.ProjectID, targetRef, mr.TargetBaseSHA, mr.CandidateSHA, in.IdempotencyKey)
		return e
	}); err != nil {
		return nil, err
	}
	return merged, nil
}

type CloseMergeRequestInput struct {
	ProjectID string
	MRID      string
	ActorID   string
	Revision  int64
}

func CloseMergeRequest(tx *gorm.DB, in CloseMergeRequestInput) (*domain.MergeRequest, error) {
	if in.Revision < 1 {
		return nil, mrError("REVISION_REQUIRED", "请提供当前版本 If-Match")
	}
	var mr domain.MergeRequest
	q := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("id = ?", in.MRID)
	if in.ProjectID != "" {
		q = q.Where("project_id = ?", in.ProjectID)
	}
	if err := q.First(&mr).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, mrError("NOT_FOUND", "合并请求不存在")
		}
		return nil, err
	}
	if _, _, err := mrCheckPermission(tx, in.ActorID, mr.ProjectID, "repo:write"); err != nil {
		return nil, err
	}
	if mr.Status == "merged" || mr.Status == "closed" {
		return nil, mrError("INVALID_STATE", "合并请求已合并或已关闭")
	}
	if mr.Revision != in.Revision {
		return nil, mrError("REVISION_CONFLICT", "合并请求版本已变更，请刷新后重试")
	}
	now, err := pipelineDBNow(tx)
	if err != nil {
		return nil, err
	}
	res := tx.Model(&domain.MergeRequest{}).Where("id = ? AND revision = ?", mr.ID, mr.Revision).Updates(map[string]any{
		"status":     "closed",
		"closed_at":  now,
		"revision":   mr.Revision + 1,
		"updated_at": now,
	})
	if res.Error != nil {
		return nil, res.Error
	}
	if res.RowsAffected != 1 {
		return nil, mrError("REVISION_CONFLICT", "合并请求版本已变更，请刷新后重试")
	}
	var updated domain.MergeRequest
	if err := tx.First(&updated, "id = ?", mr.ID).Error; err != nil {
		return nil, err
	}
	return &updated, nil
}

// ReconcileGitRefOperations inspects pending/unknown git ref operations against
// actual native Git refs after acquiring each repository write lock.
func ReconcileGitRefOperations(ctx context.Context, db *gorm.DB, dataDir string) error {
	var ops []domain.GitRefOperation
	if err := db.Where("status IN ?", []string{"pending", "unknown"}).Order("created_at ASC, id ASC").Find(&ops).Error; err != nil {
		return err
	}
	for _, op := range ops {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		repoPath, err := RepositoryPath(dataDir, op.RepositoryID)
		if err != nil {
			continue
		}
		lock, err := LockRepository(ctx, dataDir, op.RepositoryID)
		if err != nil {
			return fmt.Errorf("waiting for repository lock during ref reconciliation: %w", err)
		}
		err = func() error {
			defer lock.Close()
			actual, exists := resolveRefExact(ctx, repoPath, op.RefName)
			return db.Transaction(func(tx *gorm.DB) error {
				var current domain.GitRefOperation
				if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&current, "id = ?", op.ID).Error; err != nil {
					if errors.Is(err, gorm.ErrRecordNotFound) {
						return nil
					}
					return err
				}
				if current.Status != "pending" && current.Status != "unknown" {
					return nil
				}
				now, err := pipelineDBNow(tx)
				if err != nil {
					return err
				}
				if exists && actual == current.NewOID {
					if current.MRID != "" {
						var mr domain.MergeRequest
						if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&mr, "id = ?", current.MRID).Error; err == nil && mr.Status != "merged" && mr.Status != "closed" {
							if err := tx.Model(&domain.MergeRequest{}).Where("id = ? AND revision = ?", mr.ID, mr.Revision).Updates(map[string]any{
								"status":     "merged",
								"merged_by":  current.ActorID,
								"merged_at":  now,
								"revision":   mr.Revision + 1,
								"updated_at": now,
							}).Error; err != nil {
								return err
							}
						}
					}
					if err := tx.Model(&domain.GitRefOperation{}).Where("id = ?", current.ID).Updates(map[string]any{
						"status":     "succeeded",
						"updated_at": now,
					}).Error; err != nil {
						return err
					}
					targetID := current.MRID
					if targetID == "" {
						targetID = current.RepositoryID
					}
					return tx.Create(&domain.AuditEvent{
						ID:        uuid.NewString(),
						ActorID:   current.ActorID,
						ProjectID: current.ProjectID,
						Action:    "git.ref_op.reconciled",
						TargetID:  targetID,
						Result:    "succeeded",
						RequestID: current.ID,
						CreatedAt: now,
					}).Error
				}
				newStatus := "unknown"
				if exists && actual == current.OldOID {
					newStatus = "failed"
				}
				if err := tx.Model(&domain.GitRefOperation{}).Where("id = ?", current.ID).Updates(map[string]any{
					"status":     newStatus,
					"updated_at": now,
				}).Error; err != nil {
					return err
				}
				targetID := current.MRID
				if targetID == "" {
					targetID = current.RepositoryID
				}
				return tx.Create(&domain.AuditEvent{
					ID:        uuid.NewString(),
					ActorID:   current.ActorID,
					ProjectID: current.ProjectID,
					Action:    "git.ref_op.reconciled",
					TargetID:  targetID,
					Result:    newStatus,
					RequestID: current.ID,
					CreatedAt: now,
				}).Error
			})
		}()
		if err != nil {
			return err
		}
	}
	return nil
}
