package transport

import (
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"saillet/internal/application"
	"saillet/internal/domain"
)

func TestPATCreationReplayAndRevocation(t *testing.T) {
	h := setup(t)
	pid := h.createProject()
	body := map[string]any{"name": "Developer workstation", "project_id": pid, "scopes": []string{"git:write"}, "expires_at": time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339)}
	status, out, headers := h.send("POST", "/api/v1/auth/tokens", body, "create-token-key", nil)
	if status != 201 {
		t.Fatalf("PAT creation status=%d body=%v", status, out)
	}
	payload := data(out)
	raw, ok := payload["token"].(string)
	if !ok || len(raw) != 47 || !strings.HasPrefix(raw, "slt_") || payload["secret_available"] != true || headers.Get("Cache-Control") != "no-store" {
		t.Fatalf("invalid secret response %v", payload)
	}
	credential := payload["credential"].(map[string]any)
	id := credential["id"].(string)
	if len(credential["scopes"].([]any)) != 2 {
		t.Fatal("write didn't normalize to read+write")
	}
	if _, err := application.AuthenticatePAT(h.db, raw, pid, "git:write"); err != nil {
		t.Fatal(err)
	}
	var record domain.IdempotencyRecord
	if err := h.db.Where("key = ?", "create-token-key").First(&record).Error; err != nil {
		t.Fatal(err)
	}
	if strings.Contains(record.Response, raw) || strings.Contains(record.Response, application.Hash(raw)) {
		t.Fatal("secret persisted in idempotency response")
	}
	status, out, headers = h.send("POST", "/api/v1/auth/tokens", body, "create-token-key", nil)
	if status != 201 || data(out)["token"] != nil || data(out)["secret_available"] != false || headers.Get("X-Idempotent-Replayed") != "true" {
		t.Fatalf("unsafe replay %d %v", status, out)
	}
	if data(out)["credential"].(map[string]any)["id"] != id {
		t.Fatal("replay created a different credential")
	}
	var count int64
	h.db.Model(&domain.PersonalAccessToken{}).Count(&count)
	if count != 1 {
		t.Fatal("duplicate credential created")
	}
	status, out, _ = h.send("GET", "/api/v1/auth/tokens", nil, "", nil)
	encoded, _ := json.Marshal(out)
	if status != 200 || len(data(out)["items"].([]any)) != 1 || strings.Contains(string(encoded), raw) || strings.Contains(string(encoded), "token_hash") {
		t.Fatalf("unsafe token list %v", out)
	}
	changed := map[string]any{"name": "Another", "project_id": pid, "scopes": []string{"git:read"}, "expires_at": body["expires_at"]}
	status, _, _ = h.send("POST", "/api/v1/auth/tokens", changed, "create-token-key", nil)
	if status != 409 {
		t.Fatal("different request reused token creation key")
	}
	status, out, _ = h.send("POST", "/api/v1/auth/tokens/"+id+"/revoke", map[string]any{}, "revoke-token-key", nil)
	if status != 200 || data(out)["revoked_at"] == nil {
		t.Fatalf("revoke %d %v", status, out)
	}
	if _, err := application.AuthenticatePAT(h.db, raw, pid, "git:read"); err == nil {
		t.Fatal("revoked credential still works")
	}
	status, out, _ = h.send("POST", "/api/v1/auth/tokens", body, "create-token-key", nil)
	if status != 201 || data(out)["token"] != nil || data(out)["credential"].(map[string]any)["revoked_at"] == nil {
		t.Fatal("replay revived revoked credential")
	}
	h.db.Model(&domain.AuditEvent{}).Where("action IN ?", []string{"credential.pat.create", "credential.pat.revoke"}).Count(&count)
	if count != 2 {
		t.Fatalf("credential audit count=%d", count)
	}
}

func TestPATLimitedToOwnerProjectScopeAndExpiry(t *testing.T) {
	h := setup(t)
	pid := h.createProject()
	now := time.Now().UTC()
	reader := domain.User{ID: uuid.NewString(), Username: "pat-reader", DisplayName: "Reader", PasswordHash: application.PasswordHash("ReaderPassword_123"), Role: "user", Status: "active", CreatedAt: now}
	if err := h.db.Create(&reader).Error; err != nil {
		t.Fatal(err)
	}
	if err := h.db.Create(&domain.ProjectMember{ProjectID: pid, UserID: reader.ID, Role: "reporter"}).Error; err != nil {
		t.Fatal(err)
	}
	h.login(reader.Username, "ReaderPassword_123")
	base := map[string]any{"name": "Read only", "project_id": pid, "scopes": []string{"git:read"}, "expires_at": now.Add(time.Hour).Format(time.RFC3339)}
	status, out, _ := h.send("POST", "/api/v1/auth/tokens", base, "reader-create", nil)
	if status != 201 {
		t.Fatal(status, out)
	}
	id := data(out)["credential"].(map[string]any)["id"].(string)
	raw := data(out)["token"].(string)
	for _, test := range []struct {
		field string
		value any
		want  int
	}{{"scopes", []string{"git:write"}, 201}, {"scopes", []string{"admin:*"}, 422}, {"expires_at", now.Add(366 * 24 * time.Hour).Format(time.RFC3339), 422}, {"expires_at", now.Add(-time.Hour).Format(time.RFC3339), 422}, {"project_id", uuid.NewString(), 404}} {
		body := map[string]any{}
		for k, v := range base {
			body[k] = v
		}
		body[test.field] = test.value
		status, out, _ = h.send("POST", "/api/v1/auth/tokens", body, uuid.NewString(), nil)
		if status != test.want {
			t.Fatalf("%s=%v status=%d out=%v", test.field, test.value, status, out)
		}
	}
	h.login("admin", "InitialPassword_123")
	status, _, _ = h.send("POST", "/api/v1/auth/tokens/"+id+"/revoke", map[string]any{}, "other-owner-revoke", nil)
	if status != 404 {
		t.Fatal("administrator could revoke via another user's personal route")
	}
	status, out, _ = h.send("GET", "/api/v1/auth/tokens", nil, "", nil)
	if status != 200 || len(data(out)["items"].([]any)) != 0 {
		t.Fatal("another user's tokens leaked")
	}
	status, out, _ = h.send("PATCH", "/api/v1/users/"+reader.ID, map[string]string{"status": "disabled"}, "disable-pat-owner", nil)
	if status != 200 {
		t.Fatal(status, out)
	}
	var disabledToken domain.PersonalAccessToken
	if err := h.db.First(&disabledToken, "id = ?", id).Error; err != nil || disabledToken.RevokedAt == nil {
		t.Fatal("disable did not permanently revoke PAT", err)
	}
	status, out, _ = h.send("PATCH", "/api/v1/users/"+reader.ID, map[string]string{"status": "active"}, "enable-pat-owner", nil)
	if status != 200 {
		t.Fatal(status, out)
	}
	if _, err := application.AuthenticatePAT(h.db, raw, pid, "git:read"); err == nil {
		t.Fatal("re-enabling a user revived a revoked credential")
	}
	h.db.Delete(&domain.ProjectMember{}, "project_id = ? AND user_id = ?", pid, reader.ID)
	if _, err := application.AuthenticatePAT(h.db, raw, pid, "git:read"); err == nil {
		t.Fatal("membership revocation did not stop token")
	}
}

func TestPATConcurrentCreationReturnsSecretOnce(t *testing.T) {
	h := setup(t)
	pid := h.createProject()
	body := map[string]any{"name": "Concurrent credential", "project_id": pid, "scopes": []string{"git:read"}, "expires_at": time.Now().UTC().Add(time.Hour).Format(time.RFC3339)}
	type result struct {
		status  int
		payload map[string]any
	}
	results := make(chan result, 8)
	var workers sync.WaitGroup
	for range 8 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			status, out, _ := h.send("POST", "/api/v1/auth/tokens", body, "concurrent-token", nil)
			results <- result{status, out}
		}()
	}
	workers.Wait()
	close(results)
	firstID := ""
	secretCount := 0
	for result := range results {
		if result.status != 201 {
			t.Fatalf("concurrent creation %d %v", result.status, result.payload)
		}
		payload := data(result.payload)
		id := payload["credential"].(map[string]any)["id"].(string)
		if firstID != "" && firstID != id {
			t.Fatal("concurrent duplicate credentials")
		}
		firstID = id
		if payload["secret_available"] == true {
			secretCount++
			if raw, ok := payload["token"].(string); !ok || !strings.HasPrefix(raw, "slt_") {
				t.Fatal("first response omitted secret")
			}
		} else if payload["token"] != nil {
			t.Fatal("replay leaked secret")
		}
	}
	if secretCount != 1 {
		t.Fatalf("secret returned %d times", secretCount)
	}
	var count int64
	h.db.Model(&domain.PersonalAccessToken{}).Count(&count)
	if count != 1 {
		t.Fatalf("token count=%d", count)
	}
	h.db.Model(&domain.AuditEvent{}).Where("action = ?", "credential.pat.create").Count(&count)
	if count != 1 {
		t.Fatalf("audit count=%d", count)
	}
}
