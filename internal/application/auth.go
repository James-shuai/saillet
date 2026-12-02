package application

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"github.com/casbin/casbin/v2"
	"github.com/casbin/casbin/v2/model"
	"golang.org/x/crypto/argon2"
	"gorm.io/gorm"
	"saillet/internal/domain"
	"strings"
)

func Token() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}
func Hash(s string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(s))) }
func PasswordHash(password string) string {
	salt := make([]byte, 16)
	if _, e := rand.Read(salt); e != nil {
		panic(e)
	}
	key := argon2.IDKey([]byte(password), salt, 3, 64*1024, 2, 32)
	return "$argon2id$v=19$m=65536,t=3,p=2$" + base64.RawStdEncoding.EncodeToString(salt) + "$" + base64.RawStdEncoding.EncodeToString(key)
}
func VerifyPassword(encoded, password string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" || parts[3] != "m=65536,t=3,p=2" {
		return false
	}
	salt, e := base64.RawStdEncoding.DecodeString(parts[4])
	if e != nil || len(salt) != 16 {
		return false
	}
	want, e := base64.RawStdEncoding.DecodeString(parts[5])
	if e != nil || len(want) != 32 {
		return false
	}
	got := argon2.IDKey([]byte(password), salt, 3, 64*1024, 2, 32)
	return subtle.ConstantTimeCompare(got, want) == 1
}
func NewEnforcer() (*casbin.Enforcer, error) {
	m, e := model.NewModelFromString(`[request_definition]
r = sub, act
[policy_definition]
p = sub, act, eft
[policy_effect]
e = some(where (p.eft == allow)) && !some(where (p.eft == deny))
[matchers]
m = r.sub == p.sub && (r.act == p.act || p.act == "*")
`)
	if e != nil {
		return nil, e
	}
	en, e := casbin.NewEnforcer(m)
	if e != nil {
		return nil, e
	}
	for _, p := range [][]string{
		{"system_admin", "*", "allow"},
		{"project_owner", "*", "allow"},
		{"maintainer", "*", "allow"},
		{"developer", "*", "allow"},
		{"reporter", "*", "allow"},
	} {
		_, _ = en.AddPolicy(p)
	}
	return en, nil
}
func Allowed(db *gorm.DB, en *casbin.Enforcer, u domain.User, project, action string) bool {
	if u.Status != "active" {
		return false
	}
	if u.Role == "system_admin" {
		ok, _ := en.Enforce(u.Role, action)
		return ok
	}
	var m domain.ProjectMember
	if db.Where("project_id = ? AND user_id = ?", project, u.ID).First(&m).Error != nil {
		return false
	}
	ok, _ := en.Enforce(m.Role, action)
	return ok
}
