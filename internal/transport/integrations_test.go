package transport

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"saillet/internal/application"
	"saillet/internal/domain"
	"saillet/internal/providers"
)

const integrationTestSecret = "Private_Git_Provider_Secret_Only"
const integrationTestSHA = "1234567890123456789012345678901234567890"

type integrationFakeProvider struct {
	validate func() error
	read     func()
	failure  error
}

func (*integrationFakeProvider) Capabilities() providers.CapabilitySet {
	return providers.CapabilitySet{RepositoryDiscovery: true, ReadRefs: true, ResolveCommit: true}
}
func (f *integrationFakeProvider) ValidateCredential(context.Context) error {
	if f.validate != nil {
		return f.validate()
	}
	return f.failure
}
func (f *integrationFakeProvider) ListRepositories(context.Context, string) (providers.RepositoryPage, error) {
	if f.read != nil {
		f.read()
	}
	return providers.RepositoryPage{Items: []providers.Repository{{ID: "org/app", Name: "app", FullName: "org/app", CloneURL: "https://github.com/org/app.git", DefaultBranch: "main"}}}, f.failure
}
func (f *integrationFakeProvider) ListRefs(context.Context, string, string) (providers.RefPage, error) {
	if f.read != nil {
		f.read()
	}
	return providers.RefPage{Items: []providers.Ref{{Name: "main", Commit: integrationTestSHA, Kind: "branch"}}}, f.failure
}
func (f *integrationFakeProvider) ResolveCommit(context.Context, string, string) (string, error) {
	if f.read != nil {
		f.read()
	}
	return integrationTestSHA, f.failure
}

func integrationFixture(t *testing.T, provider string) (*harness, string, string, string, string) {
	t.Helper()
	h, _ := setupExternalCredentialHarness(t)
	project := h.createProject()
	endpointInput := map[string]any{"project_id": project, "name": "Registered provider", "provider": provider, "base_url": "https://api.github.com", "allowed_cidrs": []string{}}
	status, out, _ := h.send("POST", "/api/v1/provider-endpoints", endpointInput, "endpoint-create-key", nil)
	if status != 201 {
		t.Fatal("endpoint", status, out)
	}
	endpoint := data(out)["id"].(string)
	status, out, _ = h.send("POST", "/api/v1/projects/"+project+"/external-credentials", map[string]any{"name": "Provider token", "provider": provider, "username": "oauth2", "secret": integrationTestSecret}, "credential-create-key", nil)
	if status != 201 {
		t.Fatal("credential", status, out)
	}
	credential := data(out)["id"].(string)
	status, out, _ = h.send("POST", "/api/v1/projects/"+project+"/integrations", map[string]any{"name": "Git provider", "endpoint_id": endpoint, "credential_id": credential}, "integration-create-key", nil)
	if status != 201 {
		t.Fatal("integration", status, out)
	}
	assertExternalMetadataOnly(t, out, integrationTestSecret)
	return h, project, endpoint, credential, data(out)["id"].(string)
}
func installIntegrationFake(t *testing.T, fake *integrationFakeProvider, secret *string) {
	t.Helper()
	previous := newIntegrationProvider
	newIntegrationProvider = func(config providers.Config, credential providers.Credential) (integrationProvider, error) {
		if config.Provider != "github" || config.Endpoint.BaseURL != "https://api.github.com" || credential.Username != "oauth2" {
			return nil, errors.New("invalid internal binding")
		}
		if secret != nil {
			*secret = credential.Secret
		}
		return fake, nil
	}
	t.Cleanup(func() { newIntegrationProvider = previous })
}
func TestIntegrationLifecycleLiveReadsAndRevoke(t *testing.T) {
	h, project, _, _, id := integrationFixture(t, "github")
	calls := 0
	secret := ""
	installIntegrationFake(t, &integrationFakeProvider{validate: func() error { calls++; return nil }}, &secret)
	path := "/api/v1/integrations/" + id
	status, out, _ := h.send("POST", path+"/test", map[string]any{}, "integration-check-key", nil)
	if status != 200 || data(out)["status"] != "succeeded" || data(out)["credential_version"] != float64(1) || data(out)["integration"].(map[string]any)["status"] != "ready" || secret != integrationTestSecret {
		t.Fatal("test result", status, out)
	}
	assertExternalMetadataOnly(t, out, integrationTestSecret)
	status, out, headers := h.send("POST", path+"/test", map[string]any{}, "integration-check-key", nil)
	if status != 200 || calls != 1 || headers.Get("X-Idempotent-Replayed") != "true" {
		t.Fatal("network test replay", status, out, calls)
	}
	for _, suffix := range []string{"/repositories", "/refs?repository=org/app", "/resolve?repository=org/app&ref=main"} {
		status, out, _ = h.send("GET", path+suffix, nil, "", nil)
		if status != 200 {
			t.Fatal("remote read", suffix, status, out)
		}
		assertExternalMetadataOnly(t, out, integrationTestSecret)
	}
	if data(out)["commit"] != integrationTestSHA {
		t.Fatal("resolved SHA", out)
	}
	status, out, _ = h.send("POST", path+"/revoke", map[string]any{}, "integration-stale-revoke", map[string]string{"If-Match": "1"})
	if status != 409 {
		t.Fatal("stale revision accepted", status, out)
	}
	status, out, _ = h.send("POST", path+"/revoke", map[string]any{}, "integration-revoke-key", map[string]string{"If-Match": "2"})
	if status != 200 || data(out)["status"] != "revoked" {
		t.Fatal("revoke", status, out)
	}
	status, out, _ = h.send("GET", path+"/repositories", nil, "", nil)
	if status != 409 {
		t.Fatal("revoked connection used", status, out)
	}
	status, out, _ = h.send("GET", "/api/v1/projects/"+project+"/integrations", nil, "", nil)
	if status != 200 || len(data(out)["items"].([]any)) != 1 {
		t.Fatal("integration list", status, out)
	}
	var audits int64
	h.db.Model(&domain.AuditEvent{}).Where("action = ? AND target_id = ?", "integration.test", id).Count(&audits)
	if audits != 1 {
		t.Fatal("duplicate test audit", audits)
	}
}
func TestIntegrationFailureCodesAndCodeupCapability(t *testing.T) {
	h, _, _, _, id := integrationFixture(t, "github")
	fake := &integrationFakeProvider{failure: &providers.Error{Code: "remote_secret_" + integrationTestSecret, Message: integrationTestSecret}}
	installIntegrationFake(t, fake, nil)
	path := "/api/v1/integrations/" + id
	status, out, _ := h.send("POST", path+"/test", map[string]any{}, "failed-integration-check", nil)
	if status != 200 || data(out)["status"] != "failed" || data(out)["error_code"] != "provider_unavailable" {
		t.Fatal("unsafe failure", status, out)
	}
	assertExternalMetadataOnly(t, out, integrationTestSecret)
	status, out, _ = h.send("GET", path+"/repositories", nil, "", nil)
	if status != 503 {
		t.Fatal("remote error", status, out)
	}
	assertExternalMetadataOnly(t, out, integrationTestSecret)
	var records []domain.IdempotencyRecord
	h.db.Find(&records)
	for _, record := range records {
		if strings.Contains(record.Response, integrationTestSecret) {
			t.Fatal("test result persisted remote secret")
		}
	}
	h2, _, _, _, id2 := integrationFixture(t, "codeup")
	status, out, _ = h2.send("GET", "/api/v1/integrations/"+id2+"/capabilities", nil, "", nil)
	if status != 200 {
		t.Fatal("capabilities", status, out)
	}
	for name, value := range data(out) {
		if value != false {
			t.Fatal("unsupported Codeup capability advertised", name, value)
		}
	}
}
func TestIntegrationProjectScopeAndAuthorization(t *testing.T) {
	h, project, endpoint, credential, id := integrationFixture(t, "github")
	status, out, _ := h.send("POST", "/api/v1/projects", map[string]any{"name": "Other", "slug": "other-project"}, "other-project-create", nil)
	if status != 201 {
		t.Fatal(status, out)
	}
	other := data(out)["id"].(string)
	status, out, _ = h.send("POST", "/api/v1/projects/"+other+"/integrations", map[string]any{"name": "Cross project", "endpoint_id": endpoint, "credential_id": credential}, "cross-project-link", nil)
	if status != 404 {
		t.Fatal("cross project integration accepted", status, out)
	}
	status, out, _ = h.send("GET", "/api/v1/provider-endpoints?project_id="+other, nil, "", nil)
	if status != 200 || len(data(out)["items"].([]any)) != 0 {
		t.Fatal("cross project endpoint list", status, out)
	}
	status, out, _ = h.send("POST", "/api/v1/provider-endpoints", map[string]any{"project_id": other, "name": "Other endpoint", "provider": "github", "base_url": "https://api.github.com"}, "other-endpoint-create", nil)
	if status != 201 {
		t.Fatal(status, out)
	}
	otherEndpoint := data(out)["id"].(string)
	status, out, _ = h.send("POST", "/api/v1/projects/"+other+"/integrations", map[string]any{"name": "Cross credential", "endpoint_id": otherEndpoint, "credential_id": credential}, "cross-project-credential", nil)
	if status != 404 {
		t.Fatal("cross project credential accepted", status, out)
	}
	status, out, _ = h.send("POST", "/api/v1/provider-endpoints", map[string]any{"project_id": project, "name": "Bad CIDR", "provider": "gitlab", "base_url": "https://gitlab.example.com", "allowed_cidrs": []string{"0.0.0.0/0"}}, "unsafe-cidr-endpoint", nil)
	if status != 422 {
		t.Fatal("unsafe CIDR accepted", status, out)
	}
	for i, base := range []string{"http://api.github.com", "https://localhost", "https://169.254.169.254"} {
		status, out, _ = h.send("POST", "/api/v1/provider-endpoints", map[string]any{"project_id": project, "name": "Invalid endpoint", "provider": "github", "base_url": base}, fmt.Sprintf("invalid-endpoint-%d", i), nil)
		if status != 422 {
			t.Fatal("unsafe endpoint accepted", base, status, out)
		}
	}
	outsider := domain.User{ID: uuid.NewString(), Username: "integration-outsider", DisplayName: "Outsider", PasswordHash: application.PasswordHash("OutsiderPassword_123"), Role: "user", Status: "active", CreatedAt: time.Now().UTC()}
	if err := h.db.Create(&outsider).Error; err != nil {
		t.Fatal(err)
	}
	h.login(outsider.Username, "OutsiderPassword_123")
	for _, route := range []string{"/api/v1/provider-endpoints", "/api/v1/provider-endpoints?project_id=" + project} {
		status, out, _ = h.send("GET", route, nil, "", nil)
		if status != 403 && status != 404 {
			t.Fatal("non-member saw endpoint topology", status, out)
		}
	}
	u := domain.User{ID: uuid.NewString(), Username: "integration-reader", DisplayName: "Reader", PasswordHash: application.PasswordHash("ReaderPassword_123"), Role: "user", Status: "active", CreatedAt: time.Now().UTC()}
	if err := h.db.Create(&u).Error; err != nil {
		t.Fatal(err)
	}
	if err := h.db.Create(&domain.ProjectMember{ProjectID: project, UserID: u.ID, Role: "reporter"}).Error; err != nil {
		t.Fatal(err)
	}
	h.login(u.Username, "ReaderPassword_123")
	status, out, _ = h.send("GET", "/api/v1/integrations/"+id+"/capabilities", nil, "", nil)
	if status != 200 {
		t.Fatal("member capability access", status, out)
	}
	status, out, _ = h.send("GET", "/api/v1/provider-endpoints?project_id="+project, nil, "", nil)
	if status != 200 || len(data(out)["items"].([]any)) != 1 {
		t.Fatal("member endpoint access", status, out)
	}
	if err := h.db.Model(&domain.ProjectMember{}).Where("project_id = ? AND user_id = ?", project, u.ID).Update("role", "maintainer").Error; err != nil {
		t.Fatal(err)
	}
	status, out, _ = h.send("GET", "/api/v1/provider-endpoints?project_id="+project, nil, "", nil)
	if status != 200 || len(data(out)["items"].([]any)) != 1 {
		t.Fatal("maintainer endpoint access", status, out)
	}
	status, out, _ = h.send("POST", "/api/v1/provider-endpoints", map[string]any{}, "nonadmin-endpoint-denied", nil)
	if status != 403 {
		t.Fatal("maintainer registered outbound endpoint", status, out)
	}
	installIntegrationFake(t, &integrationFakeProvider{read: func() {
		if err := h.db.Where("project_id = ? AND user_id = ?", project, u.ID).Delete(&domain.ProjectMember{}).Error; err != nil {
			t.Fatal(err)
		}
	}}, nil)
	status, out, _ = h.send("GET", "/api/v1/integrations/"+id+"/repositories", nil, "", nil)
	if status != 409 {
		t.Fatal("removed member received remote data", status, out)
	}
}
func TestIntegrationRotationDuringReadDiscardsResults(t *testing.T) {
	h, project, _, credential, id := integrationFixture(t, "github")
	secret := ""
	fake := &integrationFakeProvider{}
	installIntegrationFake(t, fake, &secret)
	path := "/api/v1/integrations/" + id
	status, out, _ := h.send("POST", path+"/test", map[string]any{}, "test-before-rotation", nil)
	if status != 200 {
		t.Fatal(status, out)
	}
	rotated := "Rotated_Provider_Secret"
	fake.read = func() {
		s, o, _ := h.send("POST", "/api/v1/external-credentials/"+credential+"/rotate", map[string]any{"secret": rotated}, "rotation-during-read", map[string]string{"If-Match": "1"})
		if s != 200 {
			t.Fatal("rotation", s, o)
		}
	}
	status, out, _ = h.send("GET", path+"/repositories", nil, "", nil)
	if status != 409 {
		t.Fatal("stale remote result returned", status, out)
	}
	encoded, _ := json.Marshal(out)
	if strings.Contains(string(encoded), "org/app") {
		t.Fatal("stale repository data leaked")
	}
	fake.read = nil
	status, out, _ = h.send("POST", path+"/test", map[string]any{}, "test-before-rotation", nil)
	if status != 409 {
		t.Fatal("old successful test replayed after rotation", status, out)
	}
	status, out, _ = h.send("GET", "/api/v1/projects/"+project+"/integrations", nil, "", nil)
	item := data(out)["items"].([]any)[0].(map[string]any)
	if status != 200 || item["status"] != "unverified" || item["last_error_code"] != "credential_changed" {
		t.Fatal("old test presented as current", status, out)
	}
	status, out, _ = h.send("GET", path+"/repositories", nil, "", nil)
	if status != 200 || secret != rotated {
		t.Fatal("did not read active secret", status, out)
	}
	fake.read = func() {
		s, o, _ := h.send("POST", "/api/v1/external-credentials/"+credential+"/revoke", map[string]any{}, "revoke-during-read", nil)
		if s != 200 {
			t.Fatal(s, o)
		}
	}
	status, out, _ = h.send("GET", path+"/resolve?repository=org/app&ref=main", nil, "", nil)
	if status != 409 {
		t.Fatal("revoked credential result returned", status, out)
	}
	assertExternalMetadataOnly(t, out, integrationTestSecret, rotated)
}
func TestIntegrationConcurrentTestIsIdempotent(t *testing.T) {
	h, _, _, _, id := integrationFixture(t, "github")
	var calls atomic.Int32
	entered := make(chan struct{})
	fake := &integrationFakeProvider{validate: func() error {
		if calls.Add(1) == 2 {
			close(entered)
		}
		select {
		case <-entered:
			return nil
		case <-time.After(10 * time.Second):
			return errors.New("test barrier timed out")
		}
	}}
	installIntegrationFake(t, fake, nil)
	var wg sync.WaitGroup
	statuses := make(chan int, 2)
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s, _, _ := h.send("POST", "/api/v1/integrations/"+id+"/test", map[string]any{}, "concurrent-integration-test", nil)
			statuses <- s
		}()
	}
	wg.Wait()
	close(statuses)
	for s := range statuses {
		if s != 200 {
			t.Fatal("concurrent replay", s)
		}
	}
	var integration domain.GitIntegration
	if err := h.db.First(&integration, "id = ?", id).Error; err != nil {
		t.Fatal(err)
	}
	if integration.Revision != 2 {
		t.Fatal("duplicate test wrote twice", integration.Revision)
	}
	var audits int64
	h.db.Model(&domain.AuditEvent{}).Where("action = ? AND target_id = ?", "integration.test", id).Count(&audits)
	if audits != 1 {
		t.Fatal("duplicate test audited twice", audits)
	}
}
