package application

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
	"saillet/internal/domain"
	"saillet/internal/infrastructure"
	"saillet/migrations"
)

func openRegistryTestDB(t *testing.T) (*gorm.DB, string) {
	t.Helper()
	dir := t.TempDir()
	db, err := infrastructure.Open("sqlite", filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := migrations.Apply(db, "sqlite"); err != nil {
		t.Fatal(err)
	}
	conn, _ := db.DB()
	t.Cleanup(func() { _ = conn.Close() })
	return db, dir
}

func TestRegistrySigningKeyPersistenceAndPublicPEM(t *testing.T) {
	dir := t.TempDir()
	k1, err := LoadOrInitRegistrySigningKey(dir)
	if err != nil {
		t.Fatalf("init signing key: %v", err)
	}
	keyPath := filepath.Join(dir, "keys", "registry-token-signing.pem")
	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("stat key: %v", err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("expected 0600 key permissions, got %o", info.Mode().Perm())
	}

	k2, err := LoadOrInitRegistrySigningKey(dir)
	if err != nil {
		t.Fatalf("reload signing key: %v", err)
	}
	if k1.KeyID != k2.KeyID || !k1.PublicKey.Equal(k2.PublicKey) {
		t.Fatalf("reloaded key mismatch")
	}
	pubPEM, err := k2.MarshalPublicKeyPEM()
	if err != nil || !strings.Contains(string(pubPEM), "PUBLIC KEY") {
		t.Fatalf("invalid public key PEM: %v", err)
	}
}

func TestIssueAndVerifyRegistryTokenPermissions(t *testing.T) {
	db, dir := openRegistryTestDB(t)
	key, err := LoadOrInitRegistrySigningKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()

	admin := domain.User{ID: uuid.NewString(), Username: "admin", DisplayName: "Admin", PasswordHash: PasswordHash("Password_12345"), Role: "system_admin", Status: "active", CreatedAt: now}
	owner := domain.User{ID: uuid.NewString(), Username: "owner1", DisplayName: "Owner", PasswordHash: PasswordHash("Password_12345"), Role: "user", Status: "active", CreatedAt: now}
	dev := domain.User{ID: uuid.NewString(), Username: "dev1", DisplayName: "Dev", PasswordHash: PasswordHash("Password_12345"), Role: "user", Status: "active", CreatedAt: now}
	rep := domain.User{ID: uuid.NewString(), Username: "rep1", DisplayName: "Reporter", PasswordHash: PasswordHash("Password_12345"), Role: "user", Status: "active", CreatedAt: now}
	outsider := domain.User{ID: uuid.NewString(), Username: "out1", DisplayName: "Outsider", PasswordHash: PasswordHash("Password_12345"), Role: "user", Status: "active", CreatedAt: now}
	disabled := domain.User{ID: uuid.NewString(), Username: "dis1", DisplayName: "Disabled", PasswordHash: PasswordHash("Password_12345"), Role: "user", Status: "disabled", CreatedAt: now}
	for _, u := range []domain.User{admin, owner, dev, rep, outsider, disabled} {
		if err := db.Create(&u).Error; err != nil {
			t.Fatal(err)
		}
	}

	projA := domain.Project{ID: uuid.NewString(), Name: "Alpha", Slug: "alpha", Revision: 1, CreatedAt: now}
	projB := domain.Project{ID: uuid.NewString(), Name: "Beta", Slug: "beta", Revision: 1, CreatedAt: now}
	for _, p := range []domain.Project{projA, projB} {
		if err := db.Create(&p).Error; err != nil {
			t.Fatal(err)
		}
	}
	for _, m := range []domain.ProjectMember{
		{ProjectID: projA.ID, UserID: owner.ID, Role: "project_owner"},
		{ProjectID: projA.ID, UserID: dev.ID, Role: "developer"},
		{ProjectID: projA.ID, UserID: rep.ID, Role: "reporter"},
	} {
		if err := db.Create(&m).Error; err != nil {
			t.Fatal(err)
		}
	}

	repoPriv := domain.RegistryRepository{ID: uuid.NewString(), ProjectID: projA.ID, Name: "api", FullPath: "alpha/api", Visibility: "private", CreatedAt: now}
	repoInt := domain.RegistryRepository{ID: uuid.NewString(), ProjectID: projA.ID, Name: "base", FullPath: "alpha/base", Visibility: "internal", CreatedAt: now}
	repoPub := domain.RegistryRepository{ID: uuid.NewString(), ProjectID: projB.ID, Name: "public-tool", FullPath: "beta/public-tool", Visibility: "public", CreatedAt: now}
	repoBetaPriv := domain.RegistryRepository{ID: uuid.NewString(), ProjectID: projB.ID, Name: "secret", FullPath: "beta/secret", Visibility: "private", CreatedAt: now}
	for _, r := range []domain.RegistryRepository{repoPriv, repoInt, repoPub, repoBetaPriv} {
		if err := db.Create(&r).Error; err != nil {
			t.Fatal(err)
		}
	}

	aud := "registry.example.com"
	scopes := []string{
		"repository:alpha/api:pull,push,*",
		"repository:alpha/base:pull,push",
		"repository:beta/public-tool:pull,push",
		"repository:beta/secret:pull,push",
	}

	// Anonymous: only public repo gets pull.
	anonRes, err := IssueRegistryToken(db, key, aud, nil, scopes)
	if err != nil {
		t.Fatal(err)
	}
	anonClaims, err := VerifyRegistryToken(key.PublicKey, aud, anonRes.Token)
	if err != nil {
		t.Fatal(err)
	}
	if anonClaims.Allows("alpha/api", "pull") || anonClaims.Allows("alpha/base", "pull") || anonClaims.Allows("beta/secret", "pull") {
		t.Fatalf("anonymous should not access private/internal repos: %+v", anonClaims.Access)
	}
	if !anonClaims.Allows("beta/public-tool", "pull") || anonClaims.Allows("beta/public-tool", "push") {
		t.Fatalf("anonymous public-tool access mismatch: %+v", anonClaims.Access)
	}

	// Outsider: internal + public pull only.
	outRes, err := IssueRegistryToken(db, key, aud, &outsider, scopes)
	if err != nil {
		t.Fatal(err)
	}
	outClaims, err := VerifyRegistryToken(key.PublicKey, aud, outRes.Token)
	if err != nil {
		t.Fatal(err)
	}
	if !outClaims.Allows("alpha/base", "pull") || outClaims.Allows("alpha/base", "push") || outClaims.Allows("alpha/api", "pull") {
		t.Fatalf("outsider access mismatch: %+v", outClaims.Access)
	}

	// Any project member (rep, dev, owner): pull, push, * on alpha only, not beta/secret.
	repRes, err := IssueRegistryToken(db, key, aud, &rep, scopes)
	if err != nil {
		t.Fatal(err)
	}
	repClaims, err := VerifyRegistryToken(key.PublicKey, aud, repRes.Token)
	if err != nil {
		t.Fatal(err)
	}
	if !repClaims.Allows("alpha/api", "pull") || !repClaims.Allows("alpha/api", "push") || !repClaims.Allows("alpha/api", "*") || repClaims.Allows("beta/secret", "pull") {
		t.Fatalf("reporter access mismatch: %+v", repClaims.Access)
	}

	// Developer: *, pull, push on alpha only, not beta/secret.
	devRes, err := IssueRegistryToken(db, key, aud, &dev, scopes)
	if err != nil {
		t.Fatal(err)
	}
	devClaims, err := VerifyRegistryToken(key.PublicKey, aud, devRes.Token)
	if err != nil {
		t.Fatal(err)
	}
	if !devClaims.Allows("alpha/api", "pull") || !devClaims.Allows("alpha/api", "push") || !devClaims.Allows("alpha/api", "*") || devClaims.Allows("beta/secret", "pull") {
		t.Fatalf("developer access mismatch: %+v", devClaims.Access)
	}

	// Project owner: *, pull, push on alpha only, not beta/secret.
	ownerRes, err := IssueRegistryToken(db, key, aud, &owner, scopes)
	if err != nil {
		t.Fatal(err)
	}
	ownerClaims, err := VerifyRegistryToken(key.PublicKey, aud, ownerRes.Token)
	if err != nil {
		t.Fatal(err)
	}
	if !ownerClaims.Allows("alpha/api", "*") || ownerClaims.Allows("beta/secret", "pull") {
		t.Fatalf("owner access mismatch: %+v", ownerClaims.Access)
	}

	// System admin: all requested scopes.
	admRes, err := IssueRegistryToken(db, key, aud, &admin, scopes)
	if err != nil {
		t.Fatal(err)
	}
	admClaims, err := VerifyRegistryToken(key.PublicKey, aud, admRes.Token)
	if err != nil {
		t.Fatal(err)
	}
	if !admClaims.Allows("beta/secret", "push") || !admClaims.Allows("alpha/api", "*") {
		t.Fatalf("admin access mismatch: %+v", admClaims.Access)
	}

	// Disabled user rejected.
	if _, err := IssueRegistryToken(db, key, aud, &disabled, scopes); err == nil {
		t.Fatalf("expected disabled user to be rejected")
	}

	// Wrong audience rejected.
	if _, err := VerifyRegistryToken(key.PublicKey, "other.registry.local", devRes.Token); err == nil {
		t.Fatalf("expected wrong audience to fail")
	}

	// Tampered signature rejected.
	parts := strings.Split(devRes.Token, ".")
	tamperedClaims, _ := json.Marshal(RegistryTokenClaims{
		Issuer:    RegistryTokenIssuer,
		Subject:   "dev1",
		Audience:  aud,
		ExpiresAt: time.Now().UTC().Add(time.Hour).Unix(),
		NotBefore: time.Now().UTC().Unix(),
		IssuedAt:  time.Now().UTC().Unix(),
		JWTID:     "tampered",
		Access:    []RegistryAccessEntry{{Type: "repository", Name: "beta/secret", Actions: []string{"*"}}},
	})
	tampered := parts[0] + "." + base64.RawURLEncoding.EncodeToString(tamperedClaims) + "." + parts[2]
	if _, err := VerifyRegistryToken(key.PublicKey, aud, tampered); err == nil {
		t.Fatalf("expected tampered token to fail")
	}

	// Expired token rejected.
	expiredClaims, _ := json.Marshal(RegistryTokenClaims{
		Issuer:    RegistryTokenIssuer,
		Subject:   "dev1",
		Audience:  aud,
		ExpiresAt: time.Now().UTC().Add(-time.Minute).Unix(),
		NotBefore: time.Now().UTC().Add(-10 * time.Minute).Unix(),
		IssuedAt:  time.Now().UTC().Add(-10 * time.Minute).Unix(),
		JWTID:     "exp",
	})
	expInput := parts[0] + "." + base64.RawURLEncoding.EncodeToString(expiredClaims)
	expSig := ed25519.Sign(key.PrivateKey, []byte(expInput))
	if _, err := VerifyRegistryToken(key.PublicKey, aud, expInput+"."+base64.RawURLEncoding.EncodeToString(expSig)); err == nil {
		t.Fatalf("expected expired token to fail")
	}
}

func TestNormalizeOCIRepoPath(t *testing.T) {
	if p, r, err := NormalizeOCIRepoPath("alpha/team/web-api"); err != nil || p != "alpha" || r != "team/web-api" {
		t.Fatalf("unexpected parse: %s %s %v", p, r, err)
	}
	for _, bad := range []string{"", "alpha", "alpha/", "/alpha/api", "alpha//api", "alpha/../api", "Alpha/api", "alpha/api%2fsub"} {
		if _, _, err := NormalizeOCIRepoPath(bad); err == nil {
			t.Fatalf("expected %q to be rejected", bad)
		}
	}
}
