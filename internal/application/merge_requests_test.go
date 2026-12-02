package application

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"

	"github.com/google/uuid"
	"gorm.io/gorm"
	"saillet/internal/domain"
	"saillet/internal/infrastructure"
	"saillet/migrations"
)

type mrTestFixture struct {
	t          *testing.T
	db         *gorm.DB
	dataDir    string
	repoPath   string
	projectID  string
	repoID     string
	adminID    string
	maintainer string
	developer  string
	reviewer   string
	reporter   string
	baseSHA    string
}

func runFixtureGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	if dir != "" {
		cmd.Dir = dir
	}
	cmd.Env = append(isolatedGitEnvironment(),
		"GIT_AUTHOR_NAME=Fixture User",
		"GIT_AUTHOR_EMAIL=fixture@saillet.test",
		"GIT_COMMITTER_NAME=Fixture User",
		"GIT_COMMITTER_EMAIL=fixture@saillet.test",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return string(out)
}

func trimGitOut(t *testing.T, dir string, args ...string) string {
	t.Helper()
	out := runFixtureGit(t, dir, args...)
	for len(out) > 0 && (out[len(out)-1] == '\n' || out[len(out)-1] == '\r') {
		out = out[:len(out)-1]
	}
	return out
}

func commitBranchFile(t *testing.T, bareRepo, branch, filename, content, message string) string {
	t.Helper()
	work := t.TempDir()
	runFixtureGit(t, "", "clone", bareRepo, work)
	// Ensure branch exists or checkout -b from current HEAD or target branch
	cmd := exec.Command("git", "rev-parse", "--verify", "refs/remotes/origin/"+branch)
	cmd.Dir = work
	cmd.Env = isolatedGitEnvironment()
	if cmd.Run() == nil {
		runFixtureGit(t, work, "checkout", "-B", branch, "origin/"+branch)
	} else {
		runFixtureGit(t, work, "checkout", "-b", branch)
	}
	if err := os.WriteFile(filepath.Join(work, filename), []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	runFixtureGit(t, work, "add", filename)
	runFixtureGit(t, work, "commit", "-m", message)
	runFixtureGit(t, work, "push", "origin", branch)
	return trimGitOut(t, work, "rev-parse", "HEAD")
}

func newMRTestFixture(t *testing.T) *mrTestFixture {
	t.Helper()
	dataDir := t.TempDir()
	db, err := infrastructure.Open("sqlite", filepath.Join(dataDir, "mr.db"))
	if err != nil {
		t.Fatal(err)
	}
	conn, _ := db.DB()
	t.Cleanup(func() { conn.Close() })
	if err := migrations.Apply(db, "sqlite"); err != nil {
		t.Fatal(err)
	}
	if err := migrations.Verify(db, "sqlite"); err != nil {
		t.Fatal(err)
	}

	f := &mrTestFixture{
		t:          t,
		db:         db,
		dataDir:    dataDir,
		projectID:  uuid.NewString(),
		repoID:     uuid.NewString(),
		adminID:    uuid.NewString(),
		maintainer: uuid.NewString(),
		developer:  uuid.NewString(),
		reviewer:   uuid.NewString(),
		reporter:   uuid.NewString(),
	}
	repoPath, err := RepositoryPath(dataDir, f.repoID)
	if err != nil {
		t.Fatal(err)
	}
	f.repoPath = repoPath
	if err := os.MkdirAll(filepath.Dir(repoPath), 0700); err != nil {
		t.Fatal(err)
	}
	runFixtureGit(t, dataDir, "init", "--bare", "--initial-branch=main", repoPath)

	users := []domain.User{
		{ID: f.adminID, Username: "admin", DisplayName: "Admin", PasswordHash: "x", Role: "system_admin", Status: "active"},
		{ID: f.maintainer, Username: "maint", DisplayName: "Maintainer", PasswordHash: "x", Role: "user", Status: "active"},
		{ID: f.developer, Username: "dev", DisplayName: "Developer", PasswordHash: "x", Role: "user", Status: "active"},
		{ID: f.reviewer, Username: "rev", DisplayName: "Reviewer", PasswordHash: "x", Role: "user", Status: "active"},
		{ID: f.reporter, Username: "rep", DisplayName: "Reporter", PasswordHash: "x", Role: "user", Status: "active"},
	}
	for _, u := range users {
		if err := db.Create(&u).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Create(&domain.Project{ID: f.projectID, Name: "MR Test", Slug: "mr-test", Revision: 1}).Error; err != nil {
		t.Fatal(err)
	}
	members := []domain.ProjectMember{
		{ProjectID: f.projectID, UserID: f.maintainer, Role: "maintainer"},
		{ProjectID: f.projectID, UserID: f.developer, Role: "developer"},
		{ProjectID: f.projectID, UserID: f.reviewer, Role: "developer"},
		{ProjectID: f.projectID, UserID: f.reporter, Role: "reporter"},
	}
	for _, m := range members {
		if err := db.Create(&m).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Create(&domain.GitRepository{
		ID:            f.repoID,
		ProjectID:     f.projectID,
		Name:          "app",
		Provider:      "internal",
		DefaultBranch: "main",
		Visibility:    "private",
		Status:        "ready",
	}).Error; err != nil {
		t.Fatal(err)
	}

	// Seed initial commit on main
	seed := t.TempDir()
	runFixtureGit(t, seed, "init", "--initial-branch=main")
	if err := os.WriteFile(filepath.Join(seed, "README.md"), []byte("line1\nline2\nline3\n"), 0600); err != nil {
		t.Fatal(err)
	}
	runFixtureGit(t, seed, "add", "README.md")
	runFixtureGit(t, seed, "commit", "-m", "init")
	runFixtureGit(t, seed, "remote", "add", "origin", repoPath)
	runFixtureGit(t, seed, "push", "origin", "main")
	f.baseSHA = trimGitOut(t, seed, "rev-parse", "HEAD")

	return f
}

func mrBoolPtr(v bool) *bool { return &v }
func mrIntPtr(v int) *int    { return &v }

func TestBranchRulesAndRefAuthorization(t *testing.T) {
	f := newMRTestFixture(t)
	ctx := context.Background()

	// Outsider (non-member) cannot create branch rule.
	outsiderID := uuid.NewString()
	if err := f.db.Create(&domain.User{ID: outsiderID, Username: "outsider", DisplayName: "Outsider", PasswordHash: "x", Role: "user", Status: "active"}).Error; err != nil {
		t.Fatal(err)
	}
	err := f.db.Transaction(func(tx *gorm.DB) error {
		_, e := CreateBranchRule(tx, CreateBranchRuleInput{
			ProjectID:     f.projectID,
			RepositoryID:  f.repoID,
			BranchPattern: "release/*",
			ActorID:       outsiderID,
		})
		return e
	})
	if err == nil {
		t.Fatal("expected non-member CreateBranchRule to fail")
	}

	// Cannot weaken default branch protection.
	for _, bad := range []CreateBranchRuleInput{
		{ProjectID: f.projectID, RepositoryID: f.repoID, BranchPattern: "main", ProtectPush: mrBoolPtr(false), ActorID: f.maintainer},
		{ProjectID: f.projectID, RepositoryID: f.repoID, BranchPattern: "main", AllowForcePush: mrBoolPtr(true), ActorID: f.maintainer},
		{ProjectID: f.projectID, RepositoryID: f.repoID, BranchPattern: "main", AllowDelete: mrBoolPtr(true), ActorID: f.maintainer},
		{ProjectID: f.projectID, RepositoryID: f.repoID, BranchPattern: "*", AllowDelete: mrBoolPtr(true), ActorID: f.maintainer},
		{ProjectID: f.projectID, RepositoryID: f.repoID, BranchPattern: "../bad", ActorID: f.maintainer},
		{ProjectID: f.projectID, RepositoryID: f.repoID, BranchPattern: "refs/heads/main", ActorID: f.maintainer},
		{ProjectID: f.projectID, RepositoryID: f.repoID, BranchPattern: "", ActorID: f.maintainer},
	} {
		if err := f.db.Transaction(func(tx *gorm.DB) error {
			_, e := CreateBranchRule(tx, bad)
			return e
		}); err == nil {
			t.Fatalf("expected invalid rule %+v to fail", bad)
		}
	}

	// Maintainer or any joined project member creates rule for release/*.
	var rule *domain.GitBranchRule
	if err := f.db.Transaction(func(tx *gorm.DB) error {
		var e error
		rule, e = CreateBranchRule(tx, CreateBranchRuleInput{
			ProjectID:         f.projectID,
			RepositoryID:      f.repoID,
			BranchPattern:     "release/*",
			ProtectPush:       mrBoolPtr(true),
			AllowForcePush:    mrBoolPtr(false),
			AllowDelete:       mrBoolPtr(false),
			RequiredApprovals: mrIntPtr(2),
			RequireChecks:     mrBoolPtr(true),
			ActorID:           f.developer,
		})
		return e
	}); err != nil {
		t.Fatalf("create release/* rule: %v", err)
	}
	if rule.RequiredApprovals != 2 || !rule.ProtectPush {
		t.Fatalf("unexpected rule: %+v", rule)
	}

	rules, err := ListBranchRules(f.db, f.projectID, f.repoID)
	if err != nil || len(rules) != 1 {
		t.Fatalf("list rules: %v %+v", err, rules)
	}

	// Create release/v1 and a second commit for ref tests.
	relSHA1 := commitBranchFile(t, f.repoPath, "release/v1", "rel.txt", "v1\n", "release v1")
	relSHA2 := commitBranchFile(t, f.repoPath, "release/v1", "rel.txt", "v2\n", "release v2")
	featSHA := commitBranchFile(t, f.repoPath, "feature/x", "feat.txt", "x\n", "feat x")
	repo := domain.GitRepository{ID: f.repoID, ProjectID: f.projectID, DefaultBranch: "main"}

	// Developer blocked from pushing to release/v1.
	if err := AuthorizeRefChangeWithRules(ctx, f.db, f.repoPath, repo, "developer", domain.RefChange{
		OldOID: relSHA2,
		NewOID: relSHA1,
		Ref:    "refs/heads/release/v1",
	}); err == nil {
		t.Fatal("expected developer push to protected release/v1 to fail")
	}

	// Maintainer blocked from force-pushing (non-FF) and deleting release/v1.
	if err := AuthorizeRefChangeWithRules(ctx, f.db, f.repoPath, repo, "maintainer", domain.RefChange{
		OldOID: relSHA2,
		NewOID: relSHA1,
		Ref:    "refs/heads/release/v1",
	}); err == nil {
		t.Fatal("expected non-fast-forward update on release/v1 to fail")
	}
	zero := "0000000000000000000000000000000000000000"
	if err := AuthorizeRefChangeWithRules(ctx, f.db, f.repoPath, repo, "maintainer", domain.RefChange{
		OldOID: relSHA2,
		NewOID: zero,
		Ref:    "refs/heads/release/v1",
	}); err == nil {
		t.Fatal("expected delete on protected release/v1 to fail")
	}

	// Developer (project member) can fast-forward main and feature/x, while force-push to main is blocked.
	if err := AuthorizeRefChangeWithRules(ctx, f.db, f.repoPath, repo, "developer", domain.RefChange{
		OldOID: f.baseSHA,
		NewOID: featSHA,
		Ref:    "refs/heads/main",
	}); err != nil {
		t.Fatalf("expected developer fast-forward push to main to pass: %v", err)
	}
	if err := AuthorizeRefChangeWithRules(ctx, f.db, f.repoPath, repo, "developer", domain.RefChange{
		OldOID: featSHA,
		NewOID: f.baseSHA,
		Ref:    "refs/heads/main",
	}); err == nil {
		t.Fatal("expected non-fast-forward push to main to fail")
	}
	featSHA2 := commitBranchFile(t, f.repoPath, "feature/x", "feat2.txt", "y\n", "feat y")
	runFixtureGit(t, "", "--git-dir="+f.repoPath, "update-ref", "refs/heads/feature/x", featSHA)
	if err := AuthorizeRefChangeWithRules(ctx, f.db, f.repoPath, repo, "developer", domain.RefChange{
		OldOID: featSHA,
		NewOID: featSHA2,
		Ref:    "refs/heads/feature/x",
	}); err != nil {
		t.Fatalf("expected developer fast-forward on feature/x to pass: %v", err)
	}
}

func TestMergeRequestCleanMergeLifecycle(t *testing.T) {
	f := newMRTestFixture(t)
	ctx := context.Background()

	// Create branch protection rule on main requiring 1 approval and checks.
	if err := f.db.Transaction(func(tx *gorm.DB) error {
		_, e := CreateBranchRule(tx, CreateBranchRuleInput{
			ProjectID:         f.projectID,
			RepositoryID:      f.repoID,
			BranchPattern:     "main",
			RequiredApprovals: mrIntPtr(1),
			RequireChecks:     mrBoolPtr(true),
			ActorID:           f.maintainer,
		})
		return e
	}); err != nil {
		t.Fatal(err)
	}

	featSHA := commitBranchFile(t, f.repoPath, "feature/clean", "feature.txt", "hello world\n", "add feature")

	// Create MR.
	mr, err := CreateMergeRequest(ctx, f.db, f.dataDir, CreateMergeRequestInput{
		ProjectID:    f.projectID,
		RepositoryID: f.repoID,
		Title:        "Add clean feature",
		Description:  "Details",
		SourceBranch: "feature/clean",
		TargetBranch: "main",
		AuthorID:     f.developer,
	})
	if err != nil {
		t.Fatalf("create MR: %v", err)
	}
	if mr.MRNumber != 1 || mr.Status != "open" || mr.SourceHeadSHA != featSHA || mr.TargetBaseSHA != f.baseSHA {
		t.Fatalf("unexpected MR: %+v", mr)
	}

	// Check MR -> mergeable with candidate_sha.
	mr, err = CheckMergeRequest(ctx, f.db, f.dataDir, mr.ID, f.developer)
	if err != nil {
		t.Fatalf("check MR: %v", err)
	}
	if mr.Status != "mergeable" || mr.CandidateSHA == "" || mr.Revision != 2 {
		t.Fatalf("expected mergeable MR, got %+v", mr)
	}
	candRef := trimGitOut(t, "", "--git-dir="+f.repoPath, "rev-parse", "--verify", "refs/saillet/mr/"+mr.ID+"/candidate")
	if candRef != mr.CandidateSHA {
		t.Fatalf("candidate ref mismatch: %s vs %s", candRef, mr.CandidateSHA)
	}

	// Author cannot approve own MR.
	err = f.db.Transaction(func(tx *gorm.DB) error {
		_, e := SubmitMRReview(tx, SubmitMRReviewInput{
			ProjectID:  f.projectID,
			MRID:       mr.ID,
			ReviewerID: f.developer,
			Decision:   "approved",
		})
		return e
	})
	if err == nil {
		t.Fatal("expected self-approval to fail")
	}

	// Reviewer requests changes -> blocks merge.
	if err := f.db.Transaction(func(tx *gorm.DB) error {
		_, e := SubmitMRReview(tx, SubmitMRReviewInput{
			ProjectID:  f.projectID,
			MRID:       mr.ID,
			ReviewerID: f.reviewer,
			Decision:   "changes_requested",
			Comment:    "Needs fix",
		})
		return e
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := MergeMergeRequest(ctx, f.db, f.dataDir, MergeMergeRequestInput{
		ProjectID: f.projectID, MRID: mr.ID, ActorID: f.maintainer, Revision: mr.Revision, IdempotencyKey: "merge-blocked-1",
	}); err == nil {
		t.Fatal("expected merge to be blocked by changes_requested")
	}

	// Reviewer approves -> still blocked by missing required check.
	if err := f.db.Transaction(func(tx *gorm.DB) error {
		_, e := SubmitMRReview(tx, SubmitMRReviewInput{
			ProjectID:  f.projectID,
			MRID:       mr.ID,
			ReviewerID: f.reviewer,
			Decision:   "approved",
			Comment:    "LGTM",
		})
		return e
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := MergeMergeRequest(ctx, f.db, f.dataDir, MergeMergeRequestInput{
		ProjectID: f.projectID, MRID: mr.ID, ActorID: f.maintainer, Revision: mr.Revision, IdempotencyKey: "merge-blocked-2",
	}); err == nil {
		t.Fatal("expected merge to be blocked when require_checks=true and no checks reported")
	}

	// Report pending and failed checks -> blocked.
	for _, st := range []string{"pending", "failed"} {
		if err := f.db.Transaction(func(tx *gorm.DB) error {
			_, e := ReportMRCheck(tx, ReportMRCheckInput{
				ProjectID: f.projectID, MRID: mr.ID, ActorID: f.developer, Name: "ci/build", Status: st,
			})
			return e
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := MergeMergeRequest(ctx, f.db, f.dataDir, MergeMergeRequestInput{
			ProjectID: f.projectID, MRID: mr.ID, ActorID: f.maintainer, Revision: mr.Revision, IdempotencyKey: "merge-blocked-" + st,
		}); err == nil {
			t.Fatalf("expected merge blocked when check is %s", st)
		}
	}

	// Pass check -> non-member still cannot merge; joined member (developer) merges cleanly.
	if err := f.db.Transaction(func(tx *gorm.DB) error {
		_, e := ReportMRCheck(tx, ReportMRCheckInput{
			ProjectID: f.projectID, MRID: mr.ID, ActorID: f.developer, Name: "ci/build", Status: "passed",
		})
		return e
	}); err != nil {
		t.Fatal(err)
	}
	outsiderMergeID := uuid.NewString()
	if err := f.db.Create(&domain.User{ID: outsiderMergeID, Username: "outsider-mr", DisplayName: "Outsider", PasswordHash: "x", Role: "user", Status: "active"}).Error; err != nil {
		t.Fatal(err)
	}
	if _, err := MergeMergeRequest(ctx, f.db, f.dataDir, MergeMergeRequestInput{
		ProjectID: f.projectID, MRID: mr.ID, ActorID: outsiderMergeID, Revision: mr.Revision, IdempotencyKey: "outsider-merge",
	}); err == nil {
		t.Fatal("expected non-member merge to be forbidden")
	}

	// Joined project member merges cleanly.
	merged, err := MergeMergeRequest(ctx, f.db, f.dataDir, MergeMergeRequestInput{
		ProjectID: f.projectID, MRID: mr.ID, ActorID: f.developer, Revision: mr.Revision, IdempotencyKey: "maint-merge-1",
	})
	if err != nil {
		t.Fatalf("merge MR: %v", err)
	}
	if merged.Status != "merged" || merged.MergedBy != f.developer || merged.MergedAt == nil {
		t.Fatalf("unexpected merged state: %+v", merged)
	}
	mainHead := trimGitOut(t, "", "--git-dir="+f.repoPath, "rev-parse", "refs/heads/main")
	if mainHead != mr.CandidateSHA {
		t.Fatalf("main head %s != candidate %s", mainHead, mr.CandidateSHA)
	}

	// Idempotent replay of merge succeeds.
	replayed, err := MergeMergeRequest(ctx, f.db, f.dataDir, MergeMergeRequestInput{
		ProjectID: f.projectID, MRID: mr.ID, ActorID: f.maintainer, Revision: mr.Revision, IdempotencyKey: "maint-merge-1",
	})
	if err != nil || replayed.Status != "merged" {
		t.Fatalf("idempotent replay failed: %v %+v", err, replayed)
	}
}

func TestMergeRequestConflictDetection(t *testing.T) {
	f := newMRTestFixture(t)
	ctx := context.Background()

	commitBranchFile(t, f.repoPath, "feature/conflict", "README.md", "feature line1\nline2\nline3\n", "feature edit")
	commitBranchFile(t, f.repoPath, "main", "README.md", "main line1\nline2\nline3\n", "main edit")

	mr, err := CreateMergeRequest(ctx, f.db, f.dataDir, CreateMergeRequestInput{
		ProjectID:    f.projectID,
		RepositoryID: f.repoID,
		Title:        "Conflicting MR",
		SourceBranch: "feature/conflict",
		TargetBranch: "main",
		AuthorID:     f.developer,
	})
	if err != nil {
		t.Fatal(err)
	}

	checked, err := CheckMergeRequest(ctx, f.db, f.dataDir, mr.ID, f.developer)
	if err != nil {
		t.Fatalf("check conflict MR: %v", err)
	}
	if checked.Status != "conflicted" || checked.CandidateSHA != "" {
		t.Fatalf("expected conflicted status, got %+v", checked)
	}

	// Approve and attempt merge -> must reject conflicted MR.
	if err := f.db.Transaction(func(tx *gorm.DB) error {
		_, e := SubmitMRReview(tx, SubmitMRReviewInput{
			ProjectID: f.projectID, MRID: mr.ID, ReviewerID: f.reviewer, Decision: "approved",
		})
		return e
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := MergeMergeRequest(ctx, f.db, f.dataDir, MergeMergeRequestInput{
		ProjectID: f.projectID, MRID: mr.ID, ActorID: f.maintainer, Revision: checked.Revision, IdempotencyKey: "conflict-merge",
	}); err == nil {
		t.Fatal("expected merge of conflicted MR to fail")
	}
}

func TestMergeRequestSHAMoveInvalidatesApprovalsAndChecks(t *testing.T) {
	f := newMRTestFixture(t)
	ctx := context.Background()

	commitBranchFile(t, f.repoPath, "feature/move", "a.txt", "1\n", "commit 1")
	mr, err := CreateMergeRequest(ctx, f.db, f.dataDir, CreateMergeRequestInput{
		ProjectID:    f.projectID,
		RepositoryID: f.repoID,
		Title:        "Moving SHA MR",
		SourceBranch: "feature/move",
		TargetBranch: "main",
		AuthorID:     f.developer,
	})
	if err != nil {
		t.Fatal(err)
	}
	mr, err = CheckMergeRequest(ctx, f.db, f.dataDir, mr.ID, f.developer)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.db.Transaction(func(tx *gorm.DB) error {
		if _, e := SubmitMRReview(tx, SubmitMRReviewInput{
			ProjectID: f.projectID, MRID: mr.ID, ReviewerID: f.reviewer, Decision: "approved",
		}); e != nil {
			return e
		}
		_, e := ReportMRCheck(tx, ReportMRCheckInput{
			ProjectID: f.projectID, MRID: mr.ID, ActorID: f.developer, Name: "lint", Status: "passed",
		})
		return e
	}); err != nil {
		t.Fatal(err)
	}

	// Move source branch!
	newFeatSHA := commitBranchFile(t, f.repoPath, "feature/move", "b.txt", "2\n", "commit 2")

	// Merge must detect SHA move, return SHA_MOVED, reset MR to open, and invalidate review & check.
	_, err = MergeMergeRequest(ctx, f.db, f.dataDir, MergeMergeRequestInput{
		ProjectID: f.projectID, MRID: mr.ID, ActorID: f.maintainer, Revision: mr.Revision, IdempotencyKey: "moved-merge-1",
	})
	var mrErr *MergeRequestError
	if !errors.As(err, &mrErr) || mrErr.Code != "SHA_MOVED" {
		t.Fatalf("expected SHA_MOVED, got %v", err)
	}

	var refreshed domain.MergeRequest
	if err := f.db.First(&refreshed, "id = ?", mr.ID).Error; err != nil {
		t.Fatal(err)
	}
	if refreshed.Status != "open" || refreshed.CandidateSHA != "" {
		t.Fatalf("expected open MR with empty candidate, got %+v", refreshed)
	}
	var validReviews, validChecks int64
	f.db.Model(&domain.MRReview{}).Where("mr_id = ? AND valid = ?", mr.ID, true).Count(&validReviews)
	f.db.Model(&domain.MRCheck{}).Where("mr_id = ? AND valid = ?", mr.ID, true).Count(&validChecks)
	if validReviews != 0 || validChecks != 0 {
		t.Fatalf("expected stale reviews/checks invalidated, got reviews=%d checks=%d", validReviews, validChecks)
	}

	// Re-check picks up newFeatSHA, re-approve, and merge succeeds.
	mr, err = CheckMergeRequest(ctx, f.db, f.dataDir, mr.ID, f.developer)
	if err != nil || mr.SourceHeadSHA != newFeatSHA || mr.Status != "mergeable" {
		t.Fatalf("re-check failed: %v %+v", err, mr)
	}
	if err := f.db.Transaction(func(tx *gorm.DB) error {
		_, e := SubmitMRReview(tx, SubmitMRReviewInput{
			ProjectID: f.projectID, MRID: mr.ID, ReviewerID: f.reviewer, Decision: "approved",
		})
		return e
	}); err != nil {
		t.Fatal(err)
	}
	merged, err := MergeMergeRequest(ctx, f.db, f.dataDir, MergeMergeRequestInput{
		ProjectID: f.projectID, MRID: mr.ID, ActorID: f.maintainer, Revision: mr.Revision, IdempotencyKey: "moved-merge-2",
	})
	if err != nil || merged.Status != "merged" {
		t.Fatalf("merge after re-check failed: %v %+v", err, merged)
	}
}

func TestMergeRequestConcurrentMergeCAS(t *testing.T) {
	f := newMRTestFixture(t)
	ctx := context.Background()

	commitBranchFile(t, f.repoPath, "feature/race", "race.txt", "1\n", "race")
	mr, err := CreateMergeRequest(ctx, f.db, f.dataDir, CreateMergeRequestInput{
		ProjectID:    f.projectID,
		RepositoryID: f.repoID,
		Title:        "Concurrent MR",
		SourceBranch: "feature/race",
		TargetBranch: "main",
		AuthorID:     f.developer,
	})
	if err != nil {
		t.Fatal(err)
	}
	mr, err = CheckMergeRequest(ctx, f.db, f.dataDir, mr.ID, f.developer)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.db.Transaction(func(tx *gorm.DB) error {
		_, e := SubmitMRReview(tx, SubmitMRReviewInput{
			ProjectID: f.projectID, MRID: mr.ID, ReviewerID: f.reviewer, Decision: "approved",
		})
		return e
	}); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	errs := make(chan error, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, e := MergeMergeRequest(ctx, f.db, f.dataDir, MergeMergeRequestInput{
				ProjectID:      f.projectID,
				MRID:           mr.ID,
				ActorID:        f.maintainer,
				Revision:       mr.Revision,
				IdempotencyKey: uuid.NewString(),
			})
			errs <- e
		}(i)
	}
	wg.Wait()
	close(errs)

	successes := 0
	failures := 0
	for e := range errs {
		if e == nil {
			successes++
		} else {
			failures++
		}
	}
	if successes != 1 || failures != 3 {
		t.Fatalf("expected exactly 1 success and 3 failures, got successes=%d failures=%d", successes, failures)
	}
}

func TestMergeRequestCrashRecoveryAndReconciliation(t *testing.T) {
	f := newMRTestFixture(t)
	ctx := context.Background()

	// Scenario 1: Crash after git update-ref succeeded, before DB commit; retry MergeMergeRequest.
	commitBranchFile(t, f.repoPath, "feature/crash1", "c1.txt", "c1\n", "c1")
	mr1, err := CreateMergeRequest(ctx, f.db, f.dataDir, CreateMergeRequestInput{
		ProjectID: f.projectID, RepositoryID: f.repoID, Title: "Crash 1",
		SourceBranch: "feature/crash1", TargetBranch: "main", AuthorID: f.developer,
	})
	if err != nil {
		t.Fatal(err)
	}
	mr1, err = CheckMergeRequest(ctx, f.db, f.dataDir, mr1.ID, f.developer)
	if err != nil {
		t.Fatal(err)
	}
	op1 := domain.GitRefOperation{
		ID: uuid.NewString(), ProjectID: f.projectID, RepositoryID: f.repoID, MRID: mr1.ID,
		RefName: "refs/heads/main", OldOID: mr1.TargetBaseSHA, NewOID: mr1.CandidateSHA,
		ActorID: f.maintainer, IdempotencyKey: "crash-key-1", Status: "pending",
	}
	if err := f.db.Create(&op1).Error; err != nil {
		t.Fatal(err)
	}
	// Simulate native git update-ref succeeding before crash.
	runFixtureGit(t, "", "--git-dir="+f.repoPath, "update-ref", "refs/heads/main", mr1.CandidateSHA, mr1.TargetBaseSHA)

	reconciled1, err := MergeMergeRequest(ctx, f.db, f.dataDir, MergeMergeRequestInput{
		ProjectID: f.projectID, MRID: mr1.ID, ActorID: f.maintainer, Revision: mr1.Revision, IdempotencyKey: "crash-key-1",
	})
	if err != nil || reconciled1.Status != "merged" {
		t.Fatalf("expected retry to reconcile merged, got %v %+v", err, reconciled1)
	}
	var op1After domain.GitRefOperation
	if err := f.db.First(&op1After, "id = ?", op1.ID).Error; err != nil || op1After.Status != "succeeded" {
		t.Fatalf("expected op1 succeeded, got %v %+v", err, op1After)
	}

	// Scenario 2: ReconcileGitRefOperations recovers pending op where git ref succeeded.
	commitBranchFile(t, f.repoPath, "feature/crash2", "c2.txt", "c2\n", "c2")
	mr2, err := CreateMergeRequest(ctx, f.db, f.dataDir, CreateMergeRequestInput{
		ProjectID: f.projectID, RepositoryID: f.repoID, Title: "Crash 2",
		SourceBranch: "feature/crash2", TargetBranch: "main", AuthorID: f.developer,
	})
	if err != nil {
		t.Fatal(err)
	}
	mr2, err = CheckMergeRequest(ctx, f.db, f.dataDir, mr2.ID, f.developer)
	if err != nil {
		t.Fatal(err)
	}
	op2 := domain.GitRefOperation{
		ID: uuid.NewString(), ProjectID: f.projectID, RepositoryID: f.repoID, MRID: mr2.ID,
		RefName: "refs/heads/main", OldOID: mr2.TargetBaseSHA, NewOID: mr2.CandidateSHA,
		ActorID: f.maintainer, IdempotencyKey: "crash-key-2", Status: "pending",
	}
	if err := f.db.Create(&op2).Error; err != nil {
		t.Fatal(err)
	}
	runFixtureGit(t, "", "--git-dir="+f.repoPath, "update-ref", "refs/heads/main", mr2.CandidateSHA, mr2.TargetBaseSHA)

	// Also add an unexecuted pending op to verify failed reconciliation.
	op3 := domain.GitRefOperation{
		ID: uuid.NewString(), ProjectID: f.projectID, RepositoryID: f.repoID, MRID: "",
		RefName: "refs/heads/main", OldOID: mr2.CandidateSHA, NewOID: mr1.CandidateSHA,
		ActorID: f.maintainer, IdempotencyKey: "crash-key-3", Status: "pending",
	}
	if err := f.db.Create(&op3).Error; err != nil {
		t.Fatal(err)
	}

	if err := ReconcileGitRefOperations(ctx, f.db, f.dataDir); err != nil {
		t.Fatalf("ReconcileGitRefOperations: %v", err)
	}
	var mr2After domain.MergeRequest
	if err := f.db.First(&mr2After, "id = ?", mr2.ID).Error; err != nil || mr2After.Status != "merged" {
		t.Fatalf("expected mr2 merged after reconciliation, got %v %+v", err, mr2After)
	}
	var op2After, op3After domain.GitRefOperation
	f.db.First(&op2After, "id = ?", op2.ID)
	f.db.First(&op3After, "id = ?", op3.ID)
	if op2After.Status != "succeeded" || op3After.Status != "failed" {
		t.Fatalf("unexpected op statuses: op2=%s op3=%s", op2After.Status, op3After.Status)
	}
}

func TestCloseMergeRequest(t *testing.T) {
	f := newMRTestFixture(t)
	ctx := context.Background()

	commitBranchFile(t, f.repoPath, "feature/close", "cl.txt", "cl\n", "cl")
	mr, err := CreateMergeRequest(ctx, f.db, f.dataDir, CreateMergeRequestInput{
		ProjectID: f.projectID, RepositoryID: f.repoID, Title: "Close me",
		SourceBranch: "feature/close", TargetBranch: "main", AuthorID: f.developer,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Wrong revision fails.
	if err := f.db.Transaction(func(tx *gorm.DB) error {
		_, e := CloseMergeRequest(tx, CloseMergeRequestInput{
			ProjectID: f.projectID, MRID: mr.ID, ActorID: f.developer, Revision: 99,
		})
		return e
	}); err == nil {
		t.Fatal("expected wrong revision close to fail")
	}

	var closed *domain.MergeRequest
	if err := f.db.Transaction(func(tx *gorm.DB) error {
		var e error
		closed, e = CloseMergeRequest(tx, CloseMergeRequestInput{
			ProjectID: f.projectID, MRID: mr.ID, ActorID: f.developer, Revision: mr.Revision,
		})
		return e
	}); err != nil {
		t.Fatalf("close MR: %v", err)
	}
	if closed.Status != "closed" || closed.ClosedAt == nil || closed.Revision != 2 {
		t.Fatalf("unexpected closed MR: %+v", closed)
	}
}
