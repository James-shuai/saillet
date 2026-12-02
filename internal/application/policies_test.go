package application

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"saillet/internal/domain"
)

func TestTeamsGroupsAndProjectMembershipIntersection(t *testing.T) {
	db := openAppTestDB(t)
	now := time.Now().UTC()

	mkUser := func(name, role string) domain.User {
		u := domain.User{
			ID: uuid.NewString(), Username: name, DisplayName: name,
			PasswordHash: PasswordHash("StrongPass_1234"), Role: role, Status: "active", CreatedAt: now,
		}
		if err := db.Create(&u).Error; err != nil {
			t.Fatal(err)
		}
		return u
	}

	owner := mkUser("owner", "user")
	alice := mkUser("alice", "user")
	bob := mkUser("bob", "user")
	outsider := mkUser("outsider", "user")

	proj := domain.Project{ID: uuid.NewString(), Name: "Core", Slug: "core", Revision: 1, CreatedAt: now}
	if err := db.Create(&proj).Error; err != nil {
		t.Fatal(err)
	}
	for _, pm := range []domain.ProjectMember{
		{ProjectID: proj.ID, UserID: owner.ID, Role: "project_owner"},
		{ProjectID: proj.ID, UserID: alice.ID, Role: "developer"},
		{ProjectID: proj.ID, UserID: bob.ID, Role: "reporter"},
	} {
		if err := db.Create(&pm).Error; err != nil {
			t.Fatal(err)
		}
	}

	team, err := CreateProjectTeam(db, proj.ID, "backend")
	if err != nil {
		t.Fatal(err)
	}

	// Outsider is NOT a project member -> AddTeamMember must fail.
	if _, err := AddTeamMember(db, team.ID, outsider.ID, "developer"); err == nil {
		t.Fatal("expected non-project-member AddTeamMember to fail")
	}

	if _, err := AddTeamMember(db, team.ID, alice.ID, "developer"); err != nil {
		t.Fatal(err)
	}

	grp, err := CreateGroup(db, "platform-devs", "Shared group")
	if err != nil {
		t.Fatal(err)
	}
	for _, uid := range []string{alice.ID, bob.ID, outsider.ID} {
		if _, err := AddGroupMember(db, grp.ID, uid); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := BindTeamGroup(db, team.ID, grp.ID, "maintainer"); err != nil {
		t.Fatal(err)
	}

	// Effective members = {alice (both, maintainer), bob (group, maintainer)}; outsider excluded!
	members, err := EffectiveTeamMembers(db, proj.ID, team.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(members) != 2 {
		t.Fatalf("expected 2 effective members, got %+v", members)
	}
	for _, m := range members {
		if m.UserID == outsider.ID {
			t.Fatal("outsider must not appear in effective team members")
		}
		if m.UserID == alice.ID && (m.Source != "both" || m.Role != "maintainer") {
			t.Fatalf("unexpected alice effective entry: %+v", m)
		}
	}

	// Remove bob from project -> immediately excluded from effective team members even though still in group.
	if err := RemoveProjectMemberCheck(db, proj.ID, bob.ID); err != nil {
		t.Fatal(err)
	}
	members, err = EffectiveTeamMembers(db, proj.ID, team.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(members) != 1 || members[0].UserID != alice.ID {
		t.Fatalf("expected only alice after removing bob from project, got %+v", members)
	}
}

func TestResourcePolicyEvaluationUnionAndExplicitDeny(t *testing.T) {
	db := openAppTestDB(t)
	now := time.Now().UTC()

	mkUser := func(name, role string) domain.User {
		u := domain.User{
			ID: uuid.NewString(), Username: name, DisplayName: name,
			PasswordHash: PasswordHash("StrongPass_1234"), Role: role, Status: "active", CreatedAt: now,
		}
		if err := db.Create(&u).Error; err != nil {
			t.Fatal(err)
		}
		return u
	}

	admin := mkUser("sysadmin", "system_admin")
	owner := mkUser("owner", "user")
	dev := mkUser("dev", "user")

	proj := domain.Project{ID: uuid.NewString(), Name: "Shop", Slug: "shop", Revision: 1, CreatedAt: now}
	if err := db.Create(&proj).Error; err != nil {
		t.Fatal(err)
	}
	for _, pm := range []domain.ProjectMember{
		{ProjectID: proj.ID, UserID: owner.ID, Role: "project_owner"},
		{ProjectID: proj.ID, UserID: dev.ID, Role: "developer"},
	} {
		if err := db.Create(&pm).Error; err != nil {
			t.Fatal(err)
		}
	}
	team, err := CreateProjectTeam(db, proj.ID, "payments")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := AddTeamMember(db, team.ID, dev.ID, "developer"); err != nil {
		t.Fatal(err)
	}

	// Cannot grant system_admin via project policy.
	if _, err := CreateResourcePolicy(db, owner.ID, CreateResourcePolicyInput{
		ProjectID: proj.ID, SubjectType: "role", SubjectID: "system_admin",
		Effect: "allow", Action: "*", ResourceType: "*",
	}); err == nil {
		t.Fatal("must reject system_admin subject in project policies")
	}

	// Default deny before any rules exist.
	res, err := EvaluateResourcePolicy(db, domain.PolicyEvalInput{
		ProjectID: proj.ID, UserID: dev.ID, Action: "read", ResourceType: "pod", Namespace: "dev", Labels: map[string]string{"app": "api"},
	})
	if err != nil || res.Allowed || res.PolicyRevision != 0 {
		t.Fatalf("expected default deny at revision 0, got %+v err=%v", res, err)
	}

	// Rule A: allow app=web AND tier In [frontend] in namespace=dev
	pA, err := CreateResourcePolicy(db, owner.ID, CreateResourcePolicyInput{
		ProjectID: proj.ID, SubjectType: "team", SubjectID: team.ID, Effect: "allow",
		Action: "read", ResourceType: "pod", ClusterID: "cls-1", Namespace: "dev",
		MatchLabels:      map[string]string{"app": "web"},
		MatchExpressions: []domain.LabelExpression{{Key: "tier", Operator: "In", Values: []string{"frontend"}}},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Rule B: allow app=api AND env NotIn [prod] AND owner Exists in namespace=dev
	pB, err := CreateResourcePolicy(db, owner.ID, CreateResourcePolicyInput{
		ProjectID: proj.ID, SubjectType: "user", SubjectID: dev.ID, Effect: "allow",
		Action: "read", ResourceType: "pod", ClusterID: "cls-1", Namespace: "dev",
		MatchLabels: map[string]string{"app": "api"},
		MatchExpressions: []domain.LabelExpression{
			{Key: "env", Operator: "NotIn", Values: []string{"prod"}},
			{Key: "owner", Operator: "Exists"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// UNION check: app=api matches Rule B even though Rule A requires app=web.
	res, err = EvaluateResourcePolicy(db, domain.PolicyEvalInput{
		ProjectID: proj.ID, UserID: dev.ID, Action: "read", ResourceType: "pod", ClusterID: "cls-1", Namespace: "dev",
		Labels: map[string]string{"app": "api", "env": "staging", "owner": "payments"},
	})
	if err != nil || !res.Allowed || res.MatchedPolicyID != pB.ID || res.PolicyRevision != 2 {
		t.Fatalf("expected UNION allow by pB at rev 2, got %+v err=%v", res, err)
	}

	// AND within single rule check: app=web WITHOUT tier=frontend must be denied.
	res, err = EvaluateResourcePolicy(db, domain.PolicyEvalInput{
		ProjectID: proj.ID, UserID: dev.ID, Action: "read", ResourceType: "pod", ClusterID: "cls-1", Namespace: "dev",
		Labels: map[string]string{"app": "web"},
	})
	if err != nil || res.Allowed {
		t.Fatalf("expected AND failure when tier label missing, got %+v", res)
	}

	// AND within single rule check: app=web WITH tier=frontend in cls-1/dev is allowed.
	res, err = EvaluateResourcePolicy(db, domain.PolicyEvalInput{
		ProjectID: proj.ID, UserID: dev.ID, Action: "read", ResourceType: "pod", ClusterID: "cls-1", Namespace: "dev",
		Labels: map[string]string{"app": "web", "tier": "frontend"},
	})
	if err != nil || !res.Allowed || res.MatchedPolicyID != pA.ID {
		t.Fatalf("expected allow by pA, got %+v", res)
	}

	// Explicit deny overrides any allow!
	pDeny, err := CreateResourcePolicy(db, owner.ID, CreateResourcePolicyInput{
		ProjectID: proj.ID, SubjectType: "role", SubjectID: "developer", Effect: "deny",
		Action: "read", ResourceType: "pod", ClusterID: "cls-1", Namespace: "dev",
		MatchLabels: map[string]string{"restricted": "true"},
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err = EvaluateResourcePolicy(db, domain.PolicyEvalInput{
		ProjectID: proj.ID, UserID: dev.ID, Action: "read", ResourceType: "pod", ClusterID: "cls-1", Namespace: "dev",
		Labels: map[string]string{"app": "web", "tier": "frontend", "restricted": "true"},
	})
	if err != nil || res.Allowed || res.DeniedByPolicyID != pDeny.ID || res.PolicyRevision != 3 {
		t.Fatalf("expected explicit deny to override allow, got %+v", res)
	}

	// Revoking pB removes app=api access and bumps revision.
	if _, err := RevokeResourcePolicy(db, pB.ID); err != nil {
		t.Fatal(err)
	}
	res, err = EvaluateResourcePolicy(db, domain.PolicyEvalInput{
		ProjectID: proj.ID, UserID: dev.ID, Action: "read", ResourceType: "pod", ClusterID: "cls-1", Namespace: "dev",
		Labels: map[string]string{"app": "api", "env": "staging", "owner": "payments"},
	})
	if err != nil || res.Allowed || res.PolicyRevision != 4 {
		t.Fatalf("expected default deny after revoking pB at rev 4, got %+v", res)
	}

	// System admin still allowed via separate path.
	res, err = EvaluateResourcePolicy(db, domain.PolicyEvalInput{
		ProjectID: proj.ID, UserID: admin.ID, Action: "read", ResourceType: "pod", ClusterID: "cls-1", Namespace: "dev",
	})
	if err != nil || !res.Allowed || res.Reason != "system_admin" {
		t.Fatalf("expected system_admin path, got %+v", res)
	}
}

func TestResourcePolicyClusterScopedProtection(t *testing.T) {
	db := openAppTestDB(t)
	now := time.Now().UTC()

	admin := domain.User{ID: uuid.NewString(), Username: "admin", DisplayName: "Admin", PasswordHash: PasswordHash("StrongPass_1234"), Role: "system_admin", Status: "active", CreatedAt: now}
	dev := domain.User{ID: uuid.NewString(), Username: "dev", DisplayName: "Dev", PasswordHash: PasswordHash("StrongPass_1234"), Role: "user", Status: "active", CreatedAt: now}
	_ = db.Create(&admin).Error
	_ = db.Create(&dev).Error

	proj := domain.Project{ID: uuid.NewString(), Name: "Infra", Slug: "infra", Revision: 1, CreatedAt: now}
	_ = db.Create(&proj).Error
	_ = db.Create(&domain.ProjectMember{ProjectID: proj.ID, UserID: dev.ID, Role: "project_owner"}).Error

	// Namespace-scoped wildcard rule and label-scoped wildcard rule must NEVER allow cluster-scoped resources.
	if _, err := CreateResourcePolicy(db, admin.ID, CreateResourcePolicyInput{
		ProjectID: proj.ID, SubjectType: "user", SubjectID: dev.ID, Effect: "allow",
		Action: "*", ResourceType: "*", Namespace: "dev",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := CreateResourcePolicy(db, admin.ID, CreateResourcePolicyInput{
		ProjectID: proj.ID, SubjectType: "user", SubjectID: dev.ID, Effect: "allow",
		Action: "*", ResourceType: "cluster_node", Namespace: "*",
		MatchLabels: map[string]string{"node-role": "worker"},
	}); err != nil {
		t.Fatal(err)
	}
	// Wildcard resource_type with read action also must not grant cluster-scoped access.
	if _, err := CreateResourcePolicy(db, admin.ID, CreateResourcePolicyInput{
		ProjectID: proj.ID, SubjectType: "user", SubjectID: dev.ID, Effect: "allow",
		Action: "read", ResourceType: "*", Namespace: "*",
	}); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []domain.PolicyEvalInput{
		{ProjectID: proj.ID, UserID: dev.ID, Action: "read", ResourceType: "cluster_node", Namespace: "", Labels: map[string]string{"node-role": "worker"}},
		{ProjectID: proj.ID, UserID: dev.ID, Action: "read", ResourceType: "cluster_node", Namespace: "dev"},
		{ProjectID: proj.ID, UserID: dev.ID, Action: "read", ResourceType: "pv", Namespace: ""},
		{ProjectID: proj.ID, UserID: dev.ID, Action: "read", ResourceType: "clusterrole", Namespace: ""},
		{ProjectID: proj.ID, UserID: dev.ID, Action: "read", ResourceType: "*", Namespace: ""},
	} {
		res, err := EvaluateResourcePolicy(db, tc)
		if err != nil || res.Allowed {
			t.Fatalf("cluster-scoped request %+v must be denied, got %+v err=%v", tc, res, err)
		}
	}

	// Explicit cluster-level admin action with no namespace/label restrictions IS allowed.
	if _, err := CreateResourcePolicy(db, admin.ID, CreateResourcePolicyInput{
		ProjectID: proj.ID, SubjectType: "user", SubjectID: dev.ID, Effect: "allow",
		Action: "cluster:admin", ResourceType: "cluster_node", Namespace: "*",
	}); err != nil {
		t.Fatal(err)
	}
	res, err := EvaluateResourcePolicy(db, domain.PolicyEvalInput{
		ProjectID: proj.ID, UserID: dev.ID, Action: "cluster:admin", ResourceType: "cluster_node", Namespace: "",
	})
	if err != nil || !res.Allowed {
		t.Fatalf("expected explicit cluster:admin rule to allow, got %+v err=%v", res, err)
	}
}
