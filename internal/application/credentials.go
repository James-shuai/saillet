package application

import (
	"errors"
	"strings"
	"time"

	"gorm.io/gorm"
	"saillet/internal/domain"
)

var ErrInvalidPAT = errors.New("invalid personal access token")

// NormalizePATScopes accepts only the Git scopes, with write including read.
func NormalizePATScopes(scopes []string) ([]string, error) {
	read, write := false, false
	for _, scope := range scopes {
		switch scope {
		case "git:read":
			read = true
		case "git:write":
			read, write = true, true
		default:
			return nil, errors.New("unsupported token scope")
		}
	}
	if !read {
		return nil, errors.New("at least one token scope is required")
	}
	normalized := []string{"git:read"}
	if write {
		normalized = append(normalized, "git:write")
	}
	return normalized, nil
}

// AuthenticatePAT validates both credential scope and current platform authorization.
// Tokens are deliberately single-project; Basic authentication username is not an authority.
func AuthenticatePAT(db *gorm.DB, raw, projectID, requiredScope string) (domain.User, error) {
	var u domain.User
	if !strings.HasPrefix(raw, "slt_") || len(raw) != 47 || (requiredScope != "git:read" && requiredScope != "git:write") {
		return u, ErrInvalidPAT
	}
	now := time.Now().UTC()
	var credential domain.PersonalAccessToken
	if db.Where("token_hash = ? AND project_id = ? AND revoked_at IS NULL AND expires_at > ?", Hash(raw), projectID, now).First(&credential).Error != nil {
		return u, ErrInvalidPAT
	}
	granted := false
	for _, scope := range credential.Scopes {
		if scope == requiredScope || (scope == "git:write" && requiredScope == "git:read") {
			granted = true
		}
	}
	if !granted {
		return u, ErrInvalidPAT
	}
	if db.First(&u, "id = ? AND status = ? AND must_change_password = ?", credential.UserID, "active", false).Error != nil {
		return domain.User{}, ErrInvalidPAT
	}
	// Verify the project still exists even for a global administrator.
	var count int64
	if db.Model(&domain.Project{}).Where("id = ?", projectID).Count(&count).Error != nil || count != 1 {
		return domain.User{}, ErrInvalidPAT
	}
	enforcer, err := NewEnforcer()
	if err != nil {
		return domain.User{}, ErrInvalidPAT
	}
	action := "read"
	if requiredScope == "git:write" {
		action = "repo:write"
	}
	if !Allowed(db, enforcer, u, projectID, action) {
		return domain.User{}, ErrInvalidPAT
	}
	// A revoke racing with authentication must prevent starting a new request.
	result := db.Model(&domain.PersonalAccessToken{}).Where("id = ? AND revoked_at IS NULL AND expires_at > ?", credential.ID, now).Update("last_used_at", now)
	if result.Error != nil || result.RowsAffected != 1 {
		return domain.User{}, ErrInvalidPAT
	}
	return u, nil
}
