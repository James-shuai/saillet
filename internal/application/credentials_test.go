package application

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"saillet/internal/domain"
	"saillet/internal/infrastructure"
	"saillet/migrations"
)

func TestPATScopeAndCurrentIdentity(t *testing.T) {
	db, err := infrastructure.Open("sqlite", filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	conn, _ := db.DB()
	defer conn.Close()
	if err := migrations.Apply(db, "sqlite"); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	u := domain.User{ID: uuid.NewString(), Username: "developer", DisplayName: "Developer", PasswordHash: "unused", Role: "user", Status: "active", CreatedAt: now}
	p := domain.Project{ID: uuid.NewString(), Name: "Project", Slug: "project", Revision: 1, CreatedAt: now}
	member := domain.ProjectMember{ProjectID: p.ID, UserID: u.ID, Role: "developer"}
	for _, row := range []any{&u, &p, &member} {
		if err := db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	raw := "slt_" + Token()
	pat := domain.PersonalAccessToken{ID: uuid.NewString(), UserID: u.ID, ProjectID: p.ID, Name: "Git client", TokenHash: Hash(raw), Scopes: []string{"git:read", "git:write"}, ExpiresAt: now.Add(time.Hour), CreatedAt: now}
	if err := db.Create(&pat).Error; err != nil {
		t.Fatal(err)
	}
	authenticate := func(project, scope string, allowed bool) {
		t.Helper()
		got, err := AuthenticatePAT(db, raw, project, scope)
		if (err == nil) != allowed || (allowed && got.ID != u.ID) {
			t.Fatalf("authentication(%s,%s)=%v %v, allowed=%v", project, scope, got.ID, err, allowed)
		}
	}
	authenticate(p.ID, "git:write", true)
	authenticate(p.ID, "git:read", true)
	authenticate(uuid.NewString(), "git:read", false)
	authenticate(p.ID, "admin:*", false)
	if _, err := AuthenticatePAT(db, "wrong", p.ID, "git:read"); err == nil {
		t.Fatal("malformed token accepted")
	}
	var stored domain.PersonalAccessToken
	if err := db.First(&stored, "id = ?", pat.ID).Error; err != nil {
		t.Fatal(err)
	}
	if stored.TokenHash == raw || stored.LastUsedAt == nil {
		t.Fatal("plaintext persisted or use not recorded")
	}
	metadata, _ := json.Marshal(stored)
	if strings.Contains(string(metadata), raw) || strings.Contains(string(metadata), stored.TokenHash) || strings.Contains(string(metadata), "token_hash") {
		t.Fatal("token data leaked from metadata")
	}
	db.Model(&domain.ProjectMember{}).Where("project_id = ? AND user_id = ?", p.ID, u.ID).Update("role", "reporter")
	authenticate(p.ID, "git:write", true)
	authenticate(p.ID, "git:read", true)
	db.Model(&domain.ProjectMember{}).Where("project_id = ? AND user_id = ?", p.ID, u.ID).Update("role", "developer")
	db.Model(&domain.PersonalAccessToken{}).Where("id = ?", pat.ID).Update("scopes", `["git:read"]`)
	authenticate(p.ID, "git:write", false)
	authenticate(p.ID, "git:read", true)
	db.Model(&domain.User{}).Where("id = ?", u.ID).Update("status", "disabled")
	authenticate(p.ID, "git:read", false)
	db.Model(&domain.User{}).Where("id = ?", u.ID).Updates(map[string]any{"status": "active", "must_change_password": true})
	authenticate(p.ID, "git:read", false)
	db.Model(&domain.User{}).Where("id = ?", u.ID).Update("must_change_password", false)
	db.Model(&domain.PersonalAccessToken{}).Where("id = ?", pat.ID).Update("expires_at", now.Add(-time.Second))
	authenticate(p.ID, "git:read", false)
	db.Model(&domain.PersonalAccessToken{}).Where("id = ?", pat.ID).Updates(map[string]any{"expires_at": now.Add(time.Hour), "revoked_at": now})
	authenticate(p.ID, "git:read", false)
	db.Model(&domain.PersonalAccessToken{}).Where("id = ?", pat.ID).Update("revoked_at", nil)
	db.Delete(&domain.ProjectMember{}, "project_id = ? AND user_id = ?", p.ID, u.ID)
	authenticate(p.ID, "git:read", false)
}

func TestNormalizePATScopes(t *testing.T) {
	scopes, err := NormalizePATScopes([]string{"git:write", "git:write"})
	if err != nil || len(scopes) != 2 || scopes[0] != "git:read" || scopes[1] != "git:write" {
		t.Fatal(scopes, err)
	}
	for _, invalid := range [][]string{nil, {"admin:*"}, {"git:read", "system:admin"}} {
		if _, err := NormalizePATScopes(invalid); err == nil {
			t.Fatalf("accepted %v", invalid)
		}
	}
}
