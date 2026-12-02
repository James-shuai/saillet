package application

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"saillet/internal/domain"
	"saillet/internal/infrastructure"
	"saillet/migrations"
)

func newSecretTestKeyring(t *testing.T) (*SecretKeyring, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "master-keyring.json")
	if err := InitSecretKeyring(path); err != nil {
		t.Fatal(err)
	}
	ring, err := LoadSecretKeyring(path)
	if err != nil {
		t.Fatal(err)
	}
	return ring, path
}
func TestSecretKeyringFileLifecycleAndFailClosed(t *testing.T) {
	_, path := newSecretTestKeyring(t)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := InitSecretKeyring(path); err == nil {
		t.Fatal("existing keyring overwritten")
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) {
		t.Fatal("initialization replaced key material")
	}
	missing := filepath.Join(t.TempDir(), "missing.json")
	if _, err := LoadSecretKeyring(missing); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("missing-file error is not classifiable", err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSecretKeyring(path); err == nil {
		t.Fatal("world-readable key file accepted")
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "symlink.json")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSecretKeyring(link); err == nil {
		t.Fatal("symlink key file accepted")
	}
	for _, invalid := range []string{`{"format_version":1,"active_version":"v1","keys":{"v1":"bad"}}`, string(before) + `{}`, `{"format_version":1,"active_version":"v2","keys":{"v1":"` + base64.StdEncoding.EncodeToString(make([]byte, 32)) + `"}}`} {
		if err := os.WriteFile(path, []byte(invalid), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadSecretKeyring(path); err == nil {
			t.Fatal("invalid keyring accepted")
		}
	}
}
func TestSecretVaultAuthenticatedBindingAndKeyVersions(t *testing.T) {
	ring, path := newSecretTestKeyring(t)
	project, id := uuid.NewString(), uuid.NewString()
	value := SecretValue{Username: "oauth2", Secret: "secret_HTTP_token_12345"}
	first, err := ring.Seal(project, id, "gitlab:http_token", 1, value)
	if err != nil {
		t.Fatal(err)
	}
	second, err := ring.Seal(project, id, "gitlab:http_token", 1, value)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(first.Nonce, second.Nonce) || bytes.Equal(first.Ciphertext, second.Ciphertext) || bytes.Contains(first.Ciphertext, []byte(value.Secret)) {
		t.Fatal("encryption not randomized or stored plaintext")
	}
	opened, err := ring.Open(project, id, "gitlab:http_token", 1, first)
	if err != nil || opened != value {
		t.Fatal("roundtrip failed", err)
	}
	for _, test := range []struct {
		project, id, purpose string
		version              int64
	}{{uuid.NewString(), id, "gitlab:http_token", 1}, {project, uuid.NewString(), "gitlab:http_token", 1}, {project, id, "github:http_token", 1}, {project, id, "gitlab:http_token", 2}} {
		if _, err := ring.Open(test.project, test.id, test.purpose, test.version, first); err == nil {
			t.Fatal("credential substitution accepted")
		}
	}
	corrupted := first
	corrupted.Ciphertext = append([]byte{}, first.Ciphertext...)
	corrupted.Ciphertext[0] ^= 1
	if _, err := ring.Open(project, id, "gitlab:http_token", 1, corrupted); err == nil {
		t.Fatal("tampered ciphertext accepted")
	}
	corrupted = first
	corrupted.Nonce = []byte{1}
	if _, err := ring.Open(project, id, "gitlab:http_token", 1, corrupted); err == nil {
		t.Fatal("invalid nonce accepted")
	}
	// JSON escaping can expand accepted input up to six times its UTF-8 size.
	largeValue := SecretValue{Username: strings.Repeat("&", 256), Secret: strings.Repeat("&", 16384)}
	large, err := ring.Seal(project, id, "gitlab:http_token", 1, largeValue)
	if err != nil {
		t.Fatal(err)
	}
	if opened, err := ring.Open(project, id, "gitlab:http_token", 1, large); err != nil || opened != largeValue {
		t.Fatal("accepted token cannot roundtrip after JSON expansion", err)
	}
	// A new active master-key version writes new ciphertext while retaining access
	// to old encrypted versions; removing the old key fails closed for those rows.
	oldKey := base64.StdEncoding.EncodeToString(ring.keys["v1"])
	newKey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32))
	doc := keyringDocument{FormatVersion: 1, ActiveVersion: "v2", Keys: map[string]string{"v1": oldKey, "v2": newKey}}
	b, _ := json.Marshal(doc)
	if err := os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
	rotated, err := LoadSecretKeyring(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rotated.Open(project, id, "gitlab:http_token", 1, first); err != nil {
		t.Fatal("retained master version cannot decrypt", err)
	}
	newest, err := rotated.Seal(project, id, "gitlab:http_token", 2, value)
	if err != nil || newest.KeyVersion != "v2" {
		t.Fatal("active key version ignored", err)
	}
	delete(rotated.keys, "v1")
	if _, err := rotated.Open(project, id, "gitlab:http_token", 1, first); err == nil {
		t.Fatal("removed key version accepted")
	}
}
func TestDecryptExternalCredentialChecksScopeActiveVersionAndRevocation(t *testing.T) {
	ring, _ := newSecretTestKeyring(t)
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
	project := domain.Project{ID: uuid.NewString(), Name: "Project", Slug: "vault-project", Revision: 1, CreatedAt: now}
	metadata := domain.ExternalCredential{ID: uuid.NewString(), ProjectID: project.ID, Name: "Connection", Provider: "github", Kind: "http_token", Username: "git-user", Revision: 1, CurrentVersion: 1, CreatedAt: now, UpdatedAt: now}
	firstValue := SecretValue{Username: metadata.Username, Secret: "first-secret-value"}
	sealed, err := ring.Seal(project.ID, metadata.ID, "github:http_token", 1, firstValue)
	if err != nil {
		t.Fatal(err)
	}
	version := domain.ExternalCredentialVersion{ID: uuid.NewString(), CredentialID: metadata.ID, Version: 1, KeyVersion: sealed.KeyVersion, Nonce: sealed.Nonce, Ciphertext: sealed.Ciphertext, CreatedAt: now}
	for _, row := range []any{&project, &metadata, &version} {
		if err := db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	plain, err := DecryptExternalCredential(db, ring, metadata.ID, project.ID, "github")
	if err != nil || plain != firstValue {
		t.Fatal("stored credential cannot decrypt", err)
	}
	for _, test := range []struct{ project, provider string }{{uuid.NewString(), "github"}, {project.ID, "gitlab"}} {
		if _, err := DecryptExternalCredential(db, ring, metadata.ID, test.project, test.provider); err == nil {
			t.Fatal("cross-project/provider decryption accepted")
		}
	}
	if _, err := DecryptExternalCredential(db, nil, metadata.ID, project.ID, "github"); err == nil {
		t.Fatal("missing keyring accepted")
	}
	secondValue := SecretValue{Username: metadata.Username, Secret: "rotated-secret-value"}
	second, err := ring.Seal(project.ID, metadata.ID, "github:http_token", 2, secondValue)
	if err != nil {
		t.Fatal(err)
	}
	version2 := domain.ExternalCredentialVersion{ID: uuid.NewString(), CredentialID: metadata.ID, Version: 2, KeyVersion: second.KeyVersion, Nonce: second.Nonce, Ciphertext: second.Ciphertext, CreatedAt: now}
	if err := db.Create(&version2).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Model(&metadata).Updates(map[string]any{"current_version": 2, "revision": 2}).Error; err != nil {
		t.Fatal(err)
	}
	plain, err = DecryptExternalCredential(db, ring, metadata.ID, project.ID, "github")
	if err != nil || plain != secondValue {
		t.Fatal("inactive version used", err)
	}
	if err := db.Model(&metadata).Update("expires_at", now.Add(-time.Second)).Error; err != nil {
		t.Fatal(err)
	}
	if _, err := DecryptExternalCredential(db, ring, metadata.ID, project.ID, "github"); err == nil {
		t.Fatal("expired credential decrypted")
	}
	if err := db.Model(&metadata).Updates(map[string]any{"expires_at": nil, "revoked_at": now}).Error; err != nil {
		t.Fatal(err)
	}
	if _, err := DecryptExternalCredential(db, ring, metadata.ID, project.ID, "github"); err == nil {
		t.Fatal("revoked credential decrypted")
	}
	serialized, _ := json.Marshal(version)
	if strings.Contains(string(serialized), "ciphertext") || strings.Contains(string(serialized), firstValue.Secret) {
		t.Fatal("version serialized secret payload")
	}
}
