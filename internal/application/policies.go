package application

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"saillet/internal/domain"
)

var (
	ErrInvalidPolicyInput = errors.New("invalid policy or team/group input")
	ErrNotProjectMember   = errors.New("user must be a member of the project")
	ErrPolicyNotFound     = errors.New("resource policy not found")
	ErrSystemAdminBlocked = errors.New("cannot grant system_admin via project policies")
)

var teamRoleRank = map[string]int{
	"reporter":   1,
	"developer":  2,
	"maintainer": 3,
}

func validTeamRole(role string) bool {
	_, ok := teamRoleRank[role]
	return ok
}

// CreateProjectTeam creates a named team scoped to a project.
func CreateProjectTeam(tx *gorm.DB, projectID, name string) (domain.Team, error) {
	name = strings.TrimSpace(name)
	if projectID == "" || name == "" || len(name) > 100 {
		return domain.Team{}, fmt.Errorf("%w: invalid project_id or team name", ErrInvalidPolicyInput)
	}
	var count int64
	if err := tx.Model(&domain.Project{}).Where("id = ?", projectID).Count(&count).Error; err != nil {
		return domain.Team{}, err
	}
	if count != 1 {
		return domain.Team{}, fmt.Errorf("%w: project not found", ErrInvalidPolicyInput)
	}
	team := domain.Team{
		ID:        uuid.NewString(),
		ProjectID: projectID,
		Name:      name,
	}
	if err := tx.Create(&team).Error; err != nil {
		return domain.Team{}, err
	}
	return team, nil
}

// AddTeamMember adds an active ProjectMember to a project team.
func AddTeamMember(tx *gorm.DB, teamID, userID, role string) (domain.TeamMember, error) {
	if teamID == "" || userID == "" || !validTeamRole(role) {
		return domain.TeamMember{}, fmt.Errorf("%w: invalid team member parameters", ErrInvalidPolicyInput)
	}
	var team domain.Team
	if err := tx.First(&team, "id = ?", teamID).Error; err != nil {
		return domain.TeamMember{}, fmt.Errorf("%w: team not found", ErrInvalidPolicyInput)
	}
	var u domain.User
	if err := tx.First(&u, "id = ? AND status = ?", userID, "active").Error; err != nil {
		return domain.TeamMember{}, fmt.Errorf("%w: active user not found", ErrInvalidPolicyInput)
	}
	var pmCount int64
	if err := tx.Model(&domain.ProjectMember{}).Where("project_id = ? AND user_id = ?", team.ProjectID, userID).Count(&pmCount).Error; err != nil {
		return domain.TeamMember{}, err
	}
	if pmCount != 1 {
		return domain.TeamMember{}, ErrNotProjectMember
	}
	tm := domain.TeamMember{
		TeamID:    team.ID,
		UserID:    u.ID,
		Role:      role,
		CreatedAt: time.Now().UTC(),
	}
	if err := tx.Create(&tm).Error; err != nil {
		return domain.TeamMember{}, err
	}
	return tm, nil
}

// CreateGroup creates a global user group.
func CreateGroup(tx *gorm.DB, name, description string) (domain.Group, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 100 || len(description) > 500 {
		return domain.Group{}, fmt.Errorf("%w: invalid group name or description", ErrInvalidPolicyInput)
	}
	g := domain.Group{
		ID:          uuid.NewString(),
		Name:        name,
		Description: description,
		CreatedAt:   time.Now().UTC(),
	}
	if err := tx.Create(&g).Error; err != nil {
		return domain.Group{}, err
	}
	return g, nil
}

// AddGroupMember adds an active user to a global group.
func AddGroupMember(tx *gorm.DB, groupID, userID string) (domain.GroupMember, error) {
	if groupID == "" || userID == "" {
		return domain.GroupMember{}, fmt.Errorf("%w: invalid group member parameters", ErrInvalidPolicyInput)
	}
	var gCount int64
	if err := tx.Model(&domain.Group{}).Where("id = ?", groupID).Count(&gCount).Error; err != nil {
		return domain.GroupMember{}, err
	}
	if gCount != 1 {
		return domain.GroupMember{}, fmt.Errorf("%w: group not found", ErrInvalidPolicyInput)
	}
	var uCount int64
	if err := tx.Model(&domain.User{}).Where("id = ? AND status = ?", userID, "active").Count(&uCount).Error; err != nil {
		return domain.GroupMember{}, err
	}
	if uCount != 1 {
		return domain.GroupMember{}, fmt.Errorf("%w: active user not found", ErrInvalidPolicyInput)
	}
	gm := domain.GroupMember{
		GroupID:   groupID,
		UserID:    userID,
		CreatedAt: time.Now().UTC(),
	}
	if err := tx.Create(&gm).Error; err != nil {
		return domain.GroupMember{}, err
	}
	return gm, nil
}

// BindTeamGroup binds a global group to a project team with a role.
func BindTeamGroup(tx *gorm.DB, teamID, groupID, role string) (domain.TeamGroupBinding, error) {
	if teamID == "" || groupID == "" || !validTeamRole(role) {
		return domain.TeamGroupBinding{}, fmt.Errorf("%w: invalid team group binding", ErrInvalidPolicyInput)
	}
	var tCount int64
	if err := tx.Model(&domain.Team{}).Where("id = ?", teamID).Count(&tCount).Error; err != nil {
		return domain.TeamGroupBinding{}, err
	}
	if tCount != 1 {
		return domain.TeamGroupBinding{}, fmt.Errorf("%w: team not found", ErrInvalidPolicyInput)
	}
	var gCount int64
	if err := tx.Model(&domain.Group{}).Where("id = ?", groupID).Count(&gCount).Error; err != nil {
		return domain.TeamGroupBinding{}, err
	}
	if gCount != 1 {
		return domain.TeamGroupBinding{}, fmt.Errorf("%w: group not found", ErrInvalidPolicyInput)
	}
	b := domain.TeamGroupBinding{
		TeamID:    teamID,
		GroupID:   groupID,
		Role:      role,
		CreatedAt: time.Now().UTC(),
	}
	if err := tx.Create(&b).Error; err != nil {
		return domain.TeamGroupBinding{}, err
	}
	return b, nil
}

// RemoveProjectMemberCheck removes a user from a project and revokes direct team memberships in that project.
func RemoveProjectMemberCheck(tx *gorm.DB, projectID, userID string) error {
	if projectID == "" || userID == "" {
		return fmt.Errorf("%w: invalid project_id or user_id", ErrInvalidPolicyInput)
	}
	res := tx.Where("project_id = ? AND user_id = ?", projectID, userID).Delete(&domain.ProjectMember{})
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return ErrNotProjectMember
	}
	var teamIDs []string
	if err := tx.Model(&domain.Team{}).Where("project_id = ?", projectID).Pluck("id", &teamIDs).Error; err != nil {
		return err
	}
	if len(teamIDs) > 0 {
		if err := tx.Where("team_id IN ? AND user_id = ?", teamIDs, userID).Delete(&domain.TeamMember{}).Error; err != nil {
			return err
		}
	}
	return nil
}

// EffectiveTeamMember represents a resolved team member after intersecting with project membership.
type EffectiveTeamMember struct {
	TeamID string `json:"team_id"`
	UserID string `json:"user_id"`
	Role   string `json:"role"`
	Source string `json:"source"`
}

// EffectiveTeamMembers computes the union of direct team_members and bound group_members,
// intersected with active project_members and active users.
func EffectiveTeamMembers(db *gorm.DB, projectID, teamID string) ([]EffectiveTeamMember, error) {
	var team domain.Team
	if err := db.First(&team, "id = ? AND project_id = ?", teamID, projectID).Error; err != nil {
		return nil, fmt.Errorf("%w: team not found in project", ErrInvalidPolicyInput)
	}

	var projectMembers []domain.ProjectMember
	if err := db.Where("project_id = ?", projectID).Find(&projectMembers).Error; err != nil {
		return nil, err
	}
	if len(projectMembers) == 0 {
		return []EffectiveTeamMember{}, nil
	}
	memberIDs := make([]string, 0, len(projectMembers))
	for _, pm := range projectMembers {
		memberIDs = append(memberIDs, pm.UserID)
	}
	var activeIDs []string
	if err := db.Model(&domain.User{}).Where("id IN ? AND status = ?", memberIDs, "active").Pluck("id", &activeIDs).Error; err != nil {
		return nil, err
	}
	activeMemberSet := make(map[string]bool, len(activeIDs))
	for _, id := range activeIDs {
		activeMemberSet[id] = true
	}

	resolved := map[string]EffectiveTeamMember{}

	var direct []domain.TeamMember
	if err := db.Where("team_id = ?", teamID).Find(&direct).Error; err != nil {
		return nil, err
	}
	for _, dm := range direct {
		if !activeMemberSet[dm.UserID] {
			continue
		}
		resolved[dm.UserID] = EffectiveTeamMember{
			TeamID: teamID,
			UserID: dm.UserID,
			Role:   dm.Role,
			Source: "direct",
		}
	}

	var bindings []domain.TeamGroupBinding
	if err := db.Where("team_id = ?", teamID).Find(&bindings).Error; err != nil {
		return nil, err
	}
	if len(bindings) > 0 {
		groupIDs := make([]string, 0, len(bindings))
		groupRole := make(map[string]string, len(bindings))
		for _, b := range bindings {
			groupIDs = append(groupIDs, b.GroupID)
			groupRole[b.GroupID] = b.Role
		}
		var groupMembers []domain.GroupMember
		if err := db.Where("group_id IN ?", groupIDs).Find(&groupMembers).Error; err != nil {
			return nil, err
		}
		for _, gm := range groupMembers {
			if !activeMemberSet[gm.UserID] {
				continue
			}
			role := groupRole[gm.GroupID]
			existing, ok := resolved[gm.UserID]
			if !ok {
				resolved[gm.UserID] = EffectiveTeamMember{
					TeamID: teamID,
					UserID: gm.UserID,
					Role:   role,
					Source: "group",
				}
				continue
			}
			if teamRoleRank[role] > teamRoleRank[existing.Role] {
				existing.Role = role
			}
			if existing.Source == "direct" {
				existing.Source = "both"
			}
			resolved[gm.UserID] = existing
		}
	}

	out := make([]EffectiveTeamMember, 0, len(resolved))
	for _, item := range resolved {
		out = append(out, item)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].UserID < out[j].UserID })
	return out, nil
}

// CreateResourcePolicyInput defines fields for creating a 5D resource policy.
type CreateResourcePolicyInput struct {
	ProjectID        string                   `json:"project_id"`
	SubjectType      string                   `json:"subject_type"`
	SubjectID        string                   `json:"subject_id"`
	Effect           string                   `json:"effect"`
	Action           string                   `json:"action"`
	ResourceType     string                   `json:"resource_type"`
	ResourceID       string                   `json:"resource_id,omitempty"`
	ClusterID        string                   `json:"cluster_id,omitempty"`
	Namespace        string                   `json:"namespace,omitempty"`
	APIGroup         string                   `json:"api_group,omitempty"`
	Subresource      string                   `json:"subresource,omitempty"`
	MatchLabels      map[string]string        `json:"match_labels,omitempty"`
	MatchExpressions []domain.LabelExpression `json:"match_expressions,omitempty"`
}

func bumpPolicyRevision(tx *gorm.DB, projectID string) (int64, error) {
	now := time.Now().UTC()
	pr := domain.PolicyRevision{ProjectID: projectID, Revision: 1, UpdatedAt: now}
	res := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&pr)
	if res.Error != nil {
		return 0, res.Error
	}
	if res.RowsAffected == 1 {
		return 1, nil
	}
	upd := tx.Model(&domain.PolicyRevision{}).
		Where("project_id = ?", projectID).
		Updates(map[string]any{"revision": gorm.Expr("revision + 1"), "updated_at": now})
	if upd.Error != nil {
		return 0, upd.Error
	}
	var current domain.PolicyRevision
	if err := tx.First(&current, "project_id = ?", projectID).Error; err != nil {
		return 0, err
	}
	return current.Revision, nil
}

// CreateResourcePolicy validates and creates an active 5D resource policy and increments policy_revisions.
func CreateResourcePolicy(tx *gorm.DB, actorID string, in CreateResourcePolicyInput) (domain.ResourcePolicy, error) {
	if in.ProjectID == "" || actorID == "" {
		return domain.ResourcePolicy{}, fmt.Errorf("%w: project_id and actor_id required", ErrInvalidPolicyInput)
	}
	var projCount int64
	if err := tx.Model(&domain.Project{}).Where("id = ?", in.ProjectID).Count(&projCount).Error; err != nil {
		return domain.ResourcePolicy{}, err
	}
	if projCount != 1 {
		return domain.ResourcePolicy{}, fmt.Errorf("%w: project not found", ErrInvalidPolicyInput)
	}

	switch in.SubjectType {
	case "user", "team", "group", "role":
	default:
		return domain.ResourcePolicy{}, fmt.Errorf("%w: invalid subject_type", ErrInvalidPolicyInput)
	}
	in.SubjectID = strings.TrimSpace(in.SubjectID)
	if in.SubjectID == "" {
		return domain.ResourcePolicy{}, fmt.Errorf("%w: subject_id required", ErrInvalidPolicyInput)
	}
	if in.SubjectType == "role" && in.SubjectID == "system_admin" {
		return domain.ResourcePolicy{}, ErrSystemAdminBlocked
	}
	if in.SubjectType == "role" {
		switch in.SubjectID {
		case "project_owner", "maintainer", "developer", "reporter":
		default:
			return domain.ResourcePolicy{}, fmt.Errorf("%w: invalid project role", ErrInvalidPolicyInput)
		}
	}
	if in.SubjectType == "team" {
		var tCount int64
		if err := tx.Model(&domain.Team{}).Where("id = ? AND project_id = ?", in.SubjectID, in.ProjectID).Count(&tCount).Error; err != nil {
			return domain.ResourcePolicy{}, err
		}
		if tCount != 1 {
			return domain.ResourcePolicy{}, fmt.Errorf("%w: team not found in project", ErrInvalidPolicyInput)
		}
	}
	if in.SubjectType == "group" {
		var gCount int64
		if err := tx.Model(&domain.Group{}).Where("id = ?", in.SubjectID).Count(&gCount).Error; err != nil {
			return domain.ResourcePolicy{}, err
		}
		if gCount != 1 {
			return domain.ResourcePolicy{}, fmt.Errorf("%w: group not found", ErrInvalidPolicyInput)
		}
	}
	if in.SubjectType == "user" {
		var uCount int64
		if err := tx.Model(&domain.User{}).Where("id = ?", in.SubjectID).Count(&uCount).Error; err != nil {
			return domain.ResourcePolicy{}, err
		}
		if uCount != 1 {
			return domain.ResourcePolicy{}, fmt.Errorf("%w: user not found", ErrInvalidPolicyInput)
		}
	}

	if in.Effect != "allow" && in.Effect != "deny" {
		return domain.ResourcePolicy{}, fmt.Errorf("%w: effect must be allow or deny", ErrInvalidPolicyInput)
	}
	in.Action = strings.TrimSpace(in.Action)
	in.ResourceType = strings.TrimSpace(in.ResourceType)
	if in.Action == "" || in.ResourceType == "" {
		return domain.ResourcePolicy{}, fmt.Errorf("%w: action and resource_type required", ErrInvalidPolicyInput)
	}
	lowerAction := strings.ToLower(in.Action)
	lowerRT := strings.ToLower(in.ResourceType)
	if strings.Contains(lowerAction, "system_admin") || strings.Contains(lowerRT, "system_admin") || lowerAction == "system:*" {
		return domain.ResourcePolicy{}, ErrSystemAdminBlocked
	}

	defaultStar := func(s string) string {
		s = strings.TrimSpace(s)
		if s == "" {
			return "*"
		}
		return s
	}

	for k := range in.MatchLabels {
		if strings.TrimSpace(k) == "" {
			return domain.ResourcePolicy{}, fmt.Errorf("%w: empty match_labels key", ErrInvalidPolicyInput)
		}
	}
	for _, expr := range in.MatchExpressions {
		if strings.TrimSpace(expr.Key) == "" {
			return domain.ResourcePolicy{}, fmt.Errorf("%w: empty match_expressions key", ErrInvalidPolicyInput)
		}
		switch expr.Operator {
		case "In", "NotIn":
			if len(expr.Values) == 0 {
				return domain.ResourcePolicy{}, fmt.Errorf("%w: %s requires non-empty values", ErrInvalidPolicyInput, expr.Operator)
			}
		case "Exists", "DoesNotExist":
			if len(expr.Values) != 0 {
				return domain.ResourcePolicy{}, fmt.Errorf("%w: %s must not have values", ErrInvalidPolicyInput, expr.Operator)
			}
		default:
			return domain.ResourcePolicy{}, fmt.Errorf("%w: unsupported operator %q", ErrInvalidPolicyInput, expr.Operator)
		}
	}

	labelsJSON := "{}"
	if len(in.MatchLabels) > 0 {
		b, err := json.Marshal(in.MatchLabels)
		if err != nil {
			return domain.ResourcePolicy{}, err
		}
		labelsJSON = string(b)
	}
	exprJSON := "[]"
	if len(in.MatchExpressions) > 0 {
		b, err := json.Marshal(in.MatchExpressions)
		if err != nil {
			return domain.ResourcePolicy{}, err
		}
		exprJSON = string(b)
	}

	now := time.Now().UTC()
	p := domain.ResourcePolicy{
		ID:               uuid.NewString(),
		ProjectID:        in.ProjectID,
		SubjectType:      in.SubjectType,
		SubjectID:        in.SubjectID,
		Effect:           in.Effect,
		Action:           in.Action,
		ResourceType:     in.ResourceType,
		ResourceID:       defaultStar(in.ResourceID),
		ClusterID:        defaultStar(in.ClusterID),
		Namespace:        defaultStar(in.Namespace),
		APIGroup:         defaultStar(in.APIGroup),
		Subresource:      defaultStar(in.Subresource),
		MatchLabels:      labelsJSON,
		MatchExpressions: exprJSON,
		Status:           "active",
		CreatedBy:        actorID,
		CreatedAt:        now,
	}
	if err := tx.Create(&p).Error; err != nil {
		return domain.ResourcePolicy{}, err
	}
	if _, err := bumpPolicyRevision(tx, in.ProjectID); err != nil {
		return domain.ResourcePolicy{}, err
	}
	return p, nil
}

// RevokeResourcePolicy revokes an active resource policy and increments policy_revisions.
func RevokeResourcePolicy(tx *gorm.DB, policyID string) (domain.ResourcePolicy, error) {
	var p domain.ResourcePolicy
	if err := tx.First(&p, "id = ?", policyID).Error; err != nil {
		return domain.ResourcePolicy{}, ErrPolicyNotFound
	}
	if p.Status == "revoked" {
		return domain.ResourcePolicy{}, fmt.Errorf("%w: already revoked", ErrInvalidPolicyInput)
	}
	now := time.Now().UTC()
	res := tx.Model(&domain.ResourcePolicy{}).
		Where("id = ? AND status = ?", policyID, "active").
		Updates(map[string]any{"status": "revoked", "revoked_at": now})
	if res.Error != nil {
		return domain.ResourcePolicy{}, res.Error
	}
	if res.RowsAffected != 1 {
		return domain.ResourcePolicy{}, ErrPolicyNotFound
	}
	if _, err := bumpPolicyRevision(tx, p.ProjectID); err != nil {
		return domain.ResourcePolicy{}, err
	}
	p.Status = "revoked"
	p.RevokedAt = &now
	return p, nil
}

var clusterScopedResourceTypes = map[string]bool{
	"cluster":                  true,
	"cluster_node":             true,
	"node":                     true,
	"pv":                       true,
	"persistentvolume":         true,
	"clusterrole":              true,
	"clusterrolebinding":       true,
	"storageclass":             true,
	"customresourcedefinition": true,
	"crd":                      true,
	"namespace":                true,
}

func isClusterScopedRequest(resourceType, namespace string) bool {
	rt := strings.ToLower(strings.TrimSpace(resourceType))
	if clusterScopedResourceTypes[rt] {
		return true
	}
	// If resource_type is wildcarded and no namespace is provided, treat as cluster-scoped.
	if rt == "*" && strings.TrimSpace(namespace) == "" {
		return true
	}
	return false
}

func isExplicitClusterAdminAction(action string) bool {
	a := strings.ToLower(strings.TrimSpace(action))
	return a == "cluster:admin" || a == "cluster:manage" || a == "cluster:*"
}

func matchDim(pattern, actual string) bool {
	if pattern == "*" {
		return true
	}
	if actual == "" {
		return false
	}
	return pattern == actual
}

func matchPolicyLabels(p domain.ResourcePolicy, actual map[string]string) (matched bool, hasConstraints bool) {
	var wantLabels map[string]string
	if p.MatchLabels != "" && p.MatchLabels != "{}" {
		if err := json.Unmarshal([]byte(p.MatchLabels), &wantLabels); err != nil {
			return false, true
		}
	}
	var wantExprs []domain.LabelExpression
	if p.MatchExpressions != "" && p.MatchExpressions != "[]" {
		if err := json.Unmarshal([]byte(p.MatchExpressions), &wantExprs); err != nil {
			return false, true
		}
	}
	hasConstraints = len(wantLabels) > 0 || len(wantExprs) > 0
	for k, v := range wantLabels {
		if actual == nil || actual[k] != v {
			return false, hasConstraints
		}
	}
	for _, expr := range wantExprs {
		val, exists := "", false
		if actual != nil {
			val, exists = actual[expr.Key]
		}
		switch expr.Operator {
		case "In":
			if !exists || !containsStr(expr.Values, val) {
				return false, hasConstraints
			}
		case "NotIn":
			if exists && containsStr(expr.Values, val) {
				return false, hasConstraints
			}
		case "Exists":
			if !exists {
				return false, hasConstraints
			}
		case "DoesNotExist":
			if exists {
				return false, hasConstraints
			}
		default:
			return false, hasConstraints
		}
	}
	return true, hasConstraints
}

func containsStr(slice []string, target string) bool {
	for _, s := range slice {
		if s == target {
			return true
		}
	}
	return false
}

// EvaluateResourcePolicy evaluates 5D resource authorization for a user in a project.
// Rules: default-deny, explicit deny overrides any allow, multiple allow rules combine by UNION,
// dimensions within a single rule combine by AND, and namespace/label rules cannot grant cluster-scoped access.
func EvaluateResourcePolicy(db *gorm.DB, in domain.PolicyEvalInput) (domain.PolicyEvalResult, error) {
	var rev int64
	var pr domain.PolicyRevision
	if err := db.First(&pr, "project_id = ?", in.ProjectID).Error; err == nil {
		rev = pr.Revision
	}

	var u domain.User
	if err := db.First(&u, "id = ?", in.UserID).Error; err != nil || u.Status != "active" {
		return domain.PolicyEvalResult{Allowed: false, Reason: "user inactive or not found", PolicyRevision: rev}, nil
	}

	// System administrators use a separate audited path.
	if u.Role == "system_admin" {
		return domain.PolicyEvalResult{Allowed: true, Reason: "system_admin", PolicyRevision: rev}, nil
	}

	if strings.TrimSpace(in.ProjectID) == "" || strings.TrimSpace(in.Action) == "" || strings.TrimSpace(in.ResourceType) == "" {
		return domain.PolicyEvalResult{Allowed: false, Reason: "invalid evaluation input", PolicyRevision: rev}, nil
	}

	// Resolve user's subjects in this project.
	var pm domain.ProjectMember
	isProjectMember := db.First(&pm, "project_id = ? AND user_id = ?", in.ProjectID, u.ID).Error == nil

	groupIDs := []string{}
	if err := db.Model(&domain.GroupMember{}).Where("user_id = ?", u.ID).Pluck("group_id", &groupIDs).Error; err != nil {
		return domain.PolicyEvalResult{}, err
	}
	groupSet := make(map[string]bool, len(groupIDs))
	for _, gid := range groupIDs {
		groupSet[gid] = true
	}

	teamSet := map[string]bool{}
	if isProjectMember {
		var projectTeams []domain.Team
		if err := db.Where("project_id = ?", in.ProjectID).Find(&projectTeams).Error; err != nil {
			return domain.PolicyEvalResult{}, err
		}
		if len(projectTeams) > 0 {
			projectTeamIDs := make([]string, 0, len(projectTeams))
			for _, t := range projectTeams {
				projectTeamIDs = append(projectTeamIDs, t.ID)
			}
			var directTeamIDs []string
			if err := db.Model(&domain.TeamMember{}).Where("team_id IN ? AND user_id = ?", projectTeamIDs, u.ID).Pluck("team_id", &directTeamIDs).Error; err != nil {
				return domain.PolicyEvalResult{}, err
			}
			for _, tid := range directTeamIDs {
				teamSet[tid] = true
			}
			if len(groupIDs) > 0 {
				var boundTeamIDs []string
				if err := db.Model(&domain.TeamGroupBinding{}).Where("team_id IN ? AND group_id IN ?", projectTeamIDs, groupIDs).Pluck("team_id", &boundTeamIDs).Error; err != nil {
					return domain.PolicyEvalResult{}, err
				}
				for _, tid := range boundTeamIDs {
					teamSet[tid] = true
				}
			}
		}
	}

	var policies []domain.ResourcePolicy
	if err := db.Where("project_id = ? AND status = ?", in.ProjectID, "active").Order("created_at, id").Find(&policies).Error; err != nil {
		return domain.PolicyEvalResult{}, err
	}

	clusterScoped := isClusterScopedRequest(in.ResourceType, in.Namespace)
	var firstAllowID string

	for _, p := range policies {
		subjectMatched := false
		switch p.SubjectType {
		case "user":
			subjectMatched = p.SubjectID == u.ID
		case "team":
			subjectMatched = isProjectMember && teamSet[p.SubjectID]
		case "group":
			subjectMatched = groupSet[p.SubjectID]
		case "role":
			subjectMatched = isProjectMember && p.SubjectID != "system_admin" && pm.Role == p.SubjectID
		}
		if !subjectMatched {
			continue
		}

		// All dimensions within a single rule combine by AND.
		if !matchDim(p.Action, in.Action) ||
			!matchDim(p.ResourceType, in.ResourceType) ||
			!matchDim(p.ResourceID, in.ResourceID) ||
			!matchDim(p.ClusterID, in.ClusterID) ||
			!matchDim(p.Namespace, in.Namespace) ||
			!matchDim(p.APIGroup, in.APIGroup) ||
			!matchDim(p.Subresource, in.Subresource) {
			continue
		}
		labelsOK, hasLabelConstraints := matchPolicyLabels(p, in.Labels)
		if !labelsOK {
			continue
		}

		if p.Effect == "deny" {
			return domain.PolicyEvalResult{
				Allowed:          false,
				Reason:           "explicit deny",
				DeniedByPolicyID: p.ID,
				PolicyRevision:   rev,
			}, nil
		}

		if p.Effect == "allow" {
			if clusterScoped {
				// Namespace/label rules and wildcards cannot grant cluster-scoped access.
				if p.Namespace != "*" || hasLabelConstraints || p.ResourceType == "*" || !isExplicitClusterAdminAction(p.Action) {
					continue
				}
			}
			if firstAllowID == "" {
				firstAllowID = p.ID
			}
		}
	}

	if firstAllowID != "" {
		return domain.PolicyEvalResult{
			Allowed:         true,
			Reason:          "allowed",
			MatchedPolicyID: firstAllowID,
			PolicyRevision:  rev,
		}, nil
	}

	return domain.PolicyEvalResult{
		Allowed:        false,
		Reason:         "default deny",
		PolicyRevision: rev,
	}, nil
}
