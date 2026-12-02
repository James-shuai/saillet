package transport

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"saillet/internal/application"
	"saillet/internal/domain"
)

func setupExternalCredentialHarness(t *testing.T) (*harness, *application.SecretKeyring) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "master-keyring.json")
	if err := application.InitSecretKeyring(path); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SAILLET_MASTER_KEY_FILE", path)
	ring, err := application.LoadSecretKeyring(path)
	if err != nil {
		t.Fatal(err)
	}
	return setup(t), ring
}
func assertExternalMetadataOnly(t *testing.T, out map[string]any, secrets ...string) {
	t.Helper()
	encoded, _ := json.Marshal(out)
	for _, value := range append(secrets, "ciphertext", "nonce", "key_version", "token_hash") {
		if strings.Contains(string(encoded), value) {
			t.Fatalf("secret field leaked in API response: %s", value)
		}
	}
}
func TestExternalCredentialLifecycleEncryptedAndVersioned(t *testing.T) {
	h, ring := setupExternalCredentialHarness(t)
	project := h.createProject()
	initial := "Confidential_External_HTTP_Token_One"
	rotated := "Confidential_External_HTTP_Token_Two"
	expiry := time.Now().UTC().Add(24 * time.Hour).Truncate(time.Second)
	input := map[string]any{"name": "GitLab token", "provider": "gitlab", "kind": "http_token", "username": "oauth2", "secret": initial, "expires_at": expiry.Format(time.RFC3339)}
	status, out, _ := h.send("POST", "/api/v1/projects/"+project+"/external-credentials", input, "external-create-key", nil)
	if status != 201 {
		t.Fatal(status, out)
	}
	assertExternalMetadataOnly(t, out, initial)
	metadata := data(out)
	id := metadata["id"].(string)
	if metadata["revision"] != float64(1) || metadata["current_version"] != float64(1) {
		t.Fatal("initial versions invalid", metadata)
	}
	plain, err := application.DecryptExternalCredential(h.db, ring, id, project, "gitlab")
	if err != nil || plain.Secret != initial || plain.Username != "oauth2" {
		t.Fatal("stored secret not recoverable for internal provider", err)
	}
	var encrypted domain.ExternalCredentialVersion
	if err := h.db.First(&encrypted, "credential_id = ?", id).Error; err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encrypted.Ciphertext), initial) {
		t.Fatal("secret stored unencrypted")
	}
	status, out, headers := h.send("POST", "/api/v1/projects/"+project+"/external-credentials", input, "external-create-key", nil)
	if status != 201 || data(out)["id"] != id || headers.Get("X-Idempotent-Replayed") != "true" {
		t.Fatal("creation replay differs", status, out)
	}
	assertExternalMetadataOnly(t, out, initial)
	changed := map[string]any{"name": "GitLab token", "provider": "gitlab", "kind": "http_token", "username": "oauth2", "secret": rotated, "expires_at": expiry.Format(time.RFC3339)}
	status, _, _ = h.send("POST", "/api/v1/projects/"+project+"/external-credentials", changed, "external-create-key", nil)
	if status != 409 {
		t.Fatal("secret mutation reused idempotency key", status)
	}
	status, out, _ = h.send("POST", "/api/v1/external-credentials/"+id+"/rotate", map[string]any{"secret": rotated}, "external-rotate-key", map[string]string{"If-Match": "1"})
	if status != 200 || data(out)["revision"] != float64(2) || data(out)["current_version"] != float64(2) || data(out)["expires_at"] != expiry.Format(time.RFC3339) {
		t.Fatal("rotation did not preserve expiry or bump version", status, out)
	}
	assertExternalMetadataOnly(t, out, initial, rotated)
	plain, err = application.DecryptExternalCredential(h.db, ring, id, project, "gitlab")
	if err != nil || plain.Secret != rotated {
		t.Fatal("rotation did not activate new secret", err)
	}
	status, out, _ = h.send("POST", "/api/v1/external-credentials/"+id+"/rotate", map[string]any{"secret": initial}, "stale-external-rotation", map[string]string{"If-Match": "1"})
	if status != 409 {
		t.Fatal("stale rotation accepted", status, out)
	}
	status, out, _ = h.send("POST", "/api/v1/external-credentials/"+id+"/rotate", map[string]any{"secret": initial, "expires_at": nil}, "clear-expiry-rotation", map[string]string{"If-Match": "2"})
	if status != 200 || data(out)["expires_at"] != nil || data(out)["revision"] != float64(3) {
		t.Fatal("explicit expiry clearing failed", status, out)
	}
	status, out, _ = h.send("GET", "/api/v1/projects/"+project+"/external-credentials", nil, "", nil)
	if status != 200 || len(data(out)["items"].([]any)) != 1 {
		t.Fatal("credential list invalid", status, out)
	}
	assertExternalMetadataOnly(t, out, initial, rotated)
	status, out, _ = h.send("POST", "/api/v1/external-credentials/"+id+"/revoke", map[string]any{}, "external-revoke-key", nil)
	if status != 200 || data(out)["revoked_at"] == nil || data(out)["revision"] != float64(4) {
		t.Fatal("revoke failed", status, out)
	}
	if _, err := application.DecryptExternalCredential(h.db, ring, id, project, "gitlab"); err == nil {
		t.Fatal("revoked credential decrypted")
	}
	status, _, _ = h.send("POST", "/api/v1/external-credentials/"+id+"/rotate", map[string]any{"secret": rotated}, "revoked-rotate-key", map[string]string{"If-Match": "4"})
	if status != 409 {
		t.Fatal("rotation revived revoked credential", status)
	}
	var records []domain.IdempotencyRecord
	if err := h.db.Find(&records).Error; err != nil {
		t.Fatal(err)
	}
	for _, record := range records {
		if strings.Contains(record.Response, initial) || strings.Contains(record.Response, rotated) || strings.Contains(record.Response, "ciphertext") {
			t.Fatal("secret persisted in idempotency result")
		}
	}
	var events []domain.AuditEvent
	if err := h.db.Find(&events).Error; err != nil {
		t.Fatal(err)
	}
	auditJSON, _ := json.Marshal(events)
	if strings.Contains(string(auditJSON), initial) || strings.Contains(string(auditJSON), rotated) {
		t.Fatal("secret leaked into audit")
	}
}
func TestExternalCredentialPermissionMissingVaultAndValidation(t *testing.T) {
	h, _ := setupExternalCredentialHarness(t)
	project := h.createProject()
	body := map[string]any{"name": "Connection token", "provider": "github", "kind": "http_token", "secret": "External_Token_For_Tests"}
	status, out, _ := h.send("POST", "/api/v1/projects/"+project+"/external-credentials", body, "external-permission-token", nil)
	if status != 201 {
		t.Fatal(status, out)
	}
	id := data(out)["id"].(string)
	now := time.Now().UTC()
	outsider := domain.User{ID: uuid.NewString(), Username: "external-outsider", DisplayName: "Outsider", PasswordHash: application.PasswordHash("OutsiderPassword_123"), Role: "user", Status: "active", CreatedAt: now}
	if err := h.db.Create(&outsider).Error; err != nil {
		t.Fatal(err)
	}
	h.login(outsider.Username, "OutsiderPassword_123")
	for _, route := range []struct {
		method, path string
		body         any
	}{{"GET", "/api/v1/projects/" + project + "/external-credentials", nil}, {"POST", "/api/v1/projects/" + project + "/external-credentials", body}, {"POST", "/api/v1/external-credentials/" + id + "/revoke", map[string]any{}}} {
		status, _, _ = h.send(route.method, route.path, route.body, uuid.NewString(), nil)
		if status != 404 {
			t.Fatal("outsider accessed project credentials", route.path, status)
		}
	}
	member := domain.User{ID: uuid.NewString(), Username: "external-developer", DisplayName: "Developer", PasswordHash: application.PasswordHash("DeveloperPassword_123"), Role: "user", Status: "active", CreatedAt: now}
	if err := h.db.Create(&member).Error; err != nil {
		t.Fatal(err)
	}
	if err := h.db.Create(&domain.ProjectMember{ProjectID: project, UserID: member.ID, Role: "developer"}).Error; err != nil {
		t.Fatal(err)
	}
	h.login(member.Username, "DeveloperPassword_123")
	status, _, _ = h.send("GET", "/api/v1/projects/"+project+"/external-credentials", nil, "", nil)
	if status != 200 {
		t.Fatal("project member cannot access project credential metadata", status)
	}
	if err := h.db.Model(&domain.ProjectMember{}).Where("project_id = ? AND user_id = ?", project, member.ID).Update("role", "maintainer").Error; err != nil {
		t.Fatal(err)
	}
	status, _, _ = h.send("GET", "/api/v1/projects/"+project+"/external-credentials", nil, "", nil)
	if status != 200 {
		t.Fatal("maintainer cannot manage project credential metadata", status)
	}
	h.login("admin", "InitialPassword_123")
	for _, value := range []struct {
		field string
		value any
	}{{"secret", "header\ninjection"}, {"provider", "unknown"}, {"kind", "private_key"}, {"expires_at", now.Add(-time.Hour).Format(time.RFC3339)}} {
		invalid := map[string]any{}
		for k, v := range body {
			invalid[k] = v
		}
		invalid[value.field] = value.value
		status, _, _ = h.send("POST", "/api/v1/projects/"+project+"/external-credentials", invalid, uuid.NewString(), nil)
		if status != 422 {
			t.Fatal("invalid credential accepted", value.field, status)
		}
	}
	status, _, _ = h.send("POST", "/api/v1/external-credentials/"+id+"/rotate", map[string]any{"secret": "new-secret"}, "missing-rotation-revision", nil)
	if status != 422 {
		t.Fatal("rotation without revision accepted", status)
	}
	// A separately constructed server without key material retains metadata
	// management but cannot accept recoverable plaintext.
	t.Setenv("SAILLET_MASTER_KEY_FILE", "")
	without := setup(t)
	withoutProject := without.createProject()
	status, _, _ = without.send("POST", "/api/v1/projects/"+withoutProject+"/external-credentials", body, "unconfigured-vault", nil)
	if status != 503 {
		t.Fatal("unconfigured vault accepted secret", status)
	}
}
func TestExternalCredentialConcurrentIdempotentCreate(t *testing.T) {
	h, _ := setupExternalCredentialHarness(t)
	project := h.createProject()
	body := map[string]any{"name": "Concurrent token", "provider": "generic", "username": "git", "secret": "Concurrent_External_Secret"}
	var workers sync.WaitGroup
	type result struct {
		status int
		body   map[string]any
	}
	results := make(chan result, 8)
	for range 8 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			s, o, _ := h.send("POST", "/api/v1/projects/"+project+"/external-credentials", body, "concurrent-external-token", nil)
			results <- result{s, o}
		}()
	}
	workers.Wait()
	close(results)
	first := ""
	for result := range results {
		if result.status != 201 {
			t.Fatal("concurrent create failed", result.status, result.body)
		}
		assertExternalMetadataOnly(t, result.body, body["secret"].(string))
		id := data(result.body)["id"].(string)
		if first != "" && first != id {
			t.Fatal("duplicate credential created")
		}
		first = id
	}
	var count int64
	if err := h.db.Model(&domain.ExternalCredentialVersion{}).Count(&count).Error; err != nil || count != 1 {
		t.Fatal("duplicate encrypted versions", count, err)
	}
}
