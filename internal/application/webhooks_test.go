package application

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
	"gorm.io/gorm"
	"saillet/internal/domain"
	"saillet/internal/infrastructure"
	"saillet/migrations"
)

func signWebhookBody(secret string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

type webhookTestFixture struct {
	db         *gorm.DB
	vault      *SecretKeyring
	dataDir    string
	actor      string
	project    string
	repository string
	pipeline   *domain.PipelineDefinition
}

func newWebhookTestFixture(t *testing.T) webhookTestFixture {
	t.Helper()
	dir := t.TempDir()
	db, err := infrastructure.Open("sqlite", filepath.Join(dir, "webhooks.db"))
	if err != nil {
		t.Fatal(err)
	}
	conn, _ := db.DB()
	t.Cleanup(func() { conn.Close() })
	if err := migrations.Apply(db, "sqlite"); err != nil {
		t.Fatal(err)
	}
	vault, _ := newSecretTestKeyring(t)
	actor := uuid.NewString()
	project := uuid.NewString()
	repo := uuid.NewString()
	for _, row := range []any{
		&domain.User{ID: actor, Username: "wh-owner", DisplayName: "WH Owner", PasswordHash: "unused", Role: "system_admin", Status: "active"},
		&domain.Project{ID: project, Name: "WH Project", Slug: "wh-project", Revision: 1},
		&domain.GitRepository{ID: repo, ProjectID: project, Name: "wh-repo", Provider: "internal", Status: "ready", DefaultBranch: "main", Visibility: "private"},
	} {
		if err := db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	var pipeline *domain.PipelineDefinition
	err = db.Transaction(func(tx *gorm.DB) error {
		var e error
		pipeline, _, e = CreatePipeline(tx, CreatePipelineInput{
			ProjectID:    project,
			Name:         "Webhook Build",
			RepositoryID: repo,
			ActorID:      actor,
			Definition:   pipelineFixtureSpec,
		})
		return e
	})
	if err != nil {
		t.Fatal(err)
	}
	return webhookTestFixture{
		db:         db,
		vault:      vault,
		dataDir:    dir,
		actor:      actor,
		project:    project,
		repository: repo,
		pipeline:   pipeline,
	}
}

func TestWebhookRegistrationVaultAADAndRevocation(t *testing.T) {
	f := newWebhookTestFixture(t)

	err := f.db.Transaction(func(tx *gorm.DB) error {
		_, e := CreateWebhookRegistration(tx, nil, CreateWebhookRegistrationInput{
			ProjectID: f.project, Provider: "github", ActorID: f.actor,
		})
		return e
	})
	if !errors.Is(err, ErrSecretUnavailable) {
		t.Fatalf("expected ErrSecretUnavailable when vault is nil, got %v", err)
	}

	otherProject := uuid.NewString()
	otherRepo := uuid.NewString()
	if err := f.db.Create(&domain.Project{ID: otherProject, Name: "Other", Slug: "other-proj", Revision: 1}).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.db.Create(&domain.GitRepository{ID: otherRepo, ProjectID: otherProject, Name: "other-repo", Provider: "internal", Status: "ready", DefaultBranch: "main", Visibility: "private"}).Error; err != nil {
		t.Fatal(err)
	}

	for _, bad := range []CreateWebhookRegistrationInput{
		{ProjectID: f.project, Provider: "bitbucket", ActorID: f.actor},
		{ProjectID: f.project, Provider: "github", Secret: "too-short", ActorID: f.actor},
		{ProjectID: f.project, Provider: "github", Secret: strings.Repeat("a", 257), ActorID: f.actor},
		{ProjectID: f.project, Provider: "github", RepositoryID: otherRepo, ActorID: f.actor},
		{ProjectID: otherProject, Provider: "github", PipelineID: f.pipeline.ID, ActorID: f.actor},
		{ProjectID: f.project, Provider: "github", TargetRef: "../bad", ActorID: f.actor},
	} {
		err := f.db.Transaction(func(tx *gorm.DB) error {
			_, e := CreateWebhookRegistration(tx, f.vault, bad)
			return e
		})
		if err == nil {
			t.Fatalf("expected error for invalid input %+v", bad)
		}
	}

	var res *CreateWebhookRegistrationResult
	err = f.db.Transaction(func(tx *gorm.DB) error {
		var e error
		res, e = CreateWebhookRegistration(tx, f.vault, CreateWebhookRegistrationInput{
			ProjectID:    f.project,
			Provider:     "github",
			RepositoryID: f.repository,
			PipelineID:   f.pipeline.ID,
			TargetRef:    "refs/heads/main",
			ActorID:      f.actor,
		})
		return e
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.WebhookSecret) != 64 || res.Registration.Status != "active" || res.Registration.SecretVersion != 1 {
		t.Fatalf("unexpected registration result: %+v", res)
	}

	encoded, _ := json.Marshal(res.Registration)
	for _, forbidden := range []string{res.WebhookSecret, "secret_nonce", "secret_ciphertext", "secret_key_version"} {
		if strings.Contains(string(encoded), forbidden) {
			t.Fatalf("registration JSON leaked %q: %s", forbidden, encoded)
		}
	}

	var stored domain.WebhookRegistration
	if err := f.db.First(&stored, "id = ?", res.Registration.ID).Error; err != nil {
		t.Fatal(err)
	}
	if len(stored.SecretNonce) == 0 || len(stored.SecretCiphertext) == 0 || strings.Contains(string(stored.SecretCiphertext), res.WebhookSecret) {
		t.Fatal("secret not properly encrypted in database")
	}

	// Verify AAD binds project_id and registration_id.
	if _, err := f.vault.Open(otherProject, stored.ID, "webhook.secret", stored.SecretVersion, SecretEnvelope{
		KeyVersion: stored.SecretKeyVersion,
		Nonce:      stored.SecretNonce,
		Ciphertext: stored.SecretCiphertext,
	}); err == nil {
		t.Fatal("cross-project AAD tampering succeeded")
	}

	var revoked *domain.WebhookRegistration
	err = f.db.Transaction(func(tx *gorm.DB) error {
		var e error
		revoked, e = RevokeWebhookRegistration(tx, f.project, stored.ID, f.actor)
		return e
	})
	if err != nil || revoked.Status != "revoked" || revoked.RevokedAt == nil {
		t.Fatalf("revoke failed: %v %+v", err, revoked)
	}
	var audits []domain.AuditEvent
	if err := f.db.Where("project_id = ? AND action = ? AND target_id = ?", f.project, "webhook.revoke", stored.ID).Find(&audits).Error; err != nil {
		t.Fatal(err)
	}
	if len(audits) != 1 || audits[0].Result != "succeeded" {
		t.Fatalf("expected 1 revoke audit event, got %+v", audits)
	}
}

func TestWebhookSignatureVerificationProviders(t *testing.T) {
	secret := "super_secret_webhook_token_123456"
	sha := strings.Repeat("ab", 20)
	githubBody := []byte(fmt.Sprintf(`{"ref":"refs/heads/main","after":"%s"}`, sha))
	sig := signWebhookBody(secret, githubBody)

	dk, ev, ref, commit, err := VerifyWebhookSignature("github", secret, map[string]string{
		"x-hub-signature-256": sig,
		"X-GitHub-Delivery":   "gh-deliv-1",
		"X-GitHub-Event":      "push",
	}, githubBody)
	if err != nil || dk != "gh-deliv-1" || ev != "push" || ref != "refs/heads/main" || commit != sha {
		t.Fatalf("github verify failed: dk=%q ev=%q ref=%q commit=%q err=%v", dk, ev, ref, commit, err)
	}

	// Missing delivery header falls back to payload sha256 fingerprint.
	dk2, _, _, _, err := VerifyWebhookSignature("github", secret, map[string]string{"X-Hub-Signature-256": sig}, githubBody)
	if err != nil || !strings.HasPrefix(dk2, "sha256:") {
		t.Fatalf("github fallback delivery key failed: %q %v", dk2, err)
	}

	// Tampered body / wrong secret / invalid signature must fail without leaking secret or HMAC.
	for _, badHeaders := range []map[string]string{
		{},
		{"X-Hub-Signature-256": "sha1=deadbeef"},
		{"X-Hub-Signature-256": "sha256=not-hex"},
		{"X-Hub-Signature-256": signWebhookBody("wrong_secret_123456", githubBody)},
	} {
		_, _, _, _, err := VerifyWebhookSignature("github", secret, badHeaders, githubBody)
		if err == nil {
			t.Fatalf("expected signature rejection for headers %+v", badHeaders)
		}
		if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), strings.TrimPrefix(sig, "sha256=")) {
			t.Fatalf("error leaked secret or expected HMAC: %v", err)
		}
	}

	// GitLab token verification.
	gitlabBody := []byte(fmt.Sprintf(`{"ref":"refs/heads/release","checkout_sha":"%s"}`, sha))
	dk, ev, ref, commit, err = VerifyWebhookSignature("gitlab", secret, map[string]string{
		"X-Gitlab-Token":      secret,
		"X-Gitlab-Event-UUID": "gl-uuid-9",
		"X-Gitlab-Event":      "Push Hook",
	}, gitlabBody)
	if err != nil || dk != "gl-uuid-9" || ev != "Push Hook" || ref != "refs/heads/release" || commit != sha {
		t.Fatalf("gitlab verify failed: %q %q %q %q %v", dk, ev, ref, commit, err)
	}
	if _, _, _, _, err := VerifyWebhookSignature("gitlab", secret, map[string]string{"X-Gitlab-Token": "wrong"}, gitlabBody); err == nil {
		t.Fatal("gitlab accepted wrong token")
	}

	// Generic / internal HMAC verification.
	genericBody := []byte(fmt.Sprintf(`{"ref":"main","commit_sha":"%s"}`, sha))
	gSig := signWebhookBody(secret, genericBody)
	for _, provider := range []string{"generic", "internal"} {
		dk, ev, ref, commit, err = VerifyWebhookSignature(provider, secret, map[string]string{
			"X-Saillet-Signature-256": gSig,
			"X-Saillet-Delivery":      "gen-1",
			"X-Saillet-Event":         "repo.push",
		}, genericBody)
		if err != nil || dk != "gen-1" || ev != "repo.push" || ref != "main" || commit != sha {
			t.Fatalf("%s verify failed: %v", provider, err)
		}
		if _, _, _, _, err := VerifyWebhookSignature(provider, secret, map[string]string{"X-Saillet-Signature-256": "sha256=" + strings.Repeat("00", 32)}, genericBody); err == nil {
			t.Fatalf("%s accepted forged signature", provider)
		}
	}
}

func TestWebhookReceiveDeduplicationDispatchAndReplay(t *testing.T) {
	f := newWebhookTestFixture(t)
	ctx := context.Background()

	var regRes *CreateWebhookRegistrationResult
	err := f.db.Transaction(func(tx *gorm.DB) error {
		var e error
		regRes, e = CreateWebhookRegistration(tx, f.vault, CreateWebhookRegistrationInput{
			ProjectID:    f.project,
			Provider:     "github",
			RepositoryID: f.repository,
			PipelineID:   f.pipeline.ID,
			TargetRef:    "refs/heads/main",
			ActorID:      f.actor,
		})
		return e
	})
	if err != nil {
		t.Fatal(err)
	}

	commit := strings.Repeat("cd", 20)
	payload := []byte(fmt.Sprintf(`{"ref":"refs/heads/main","after":"%s"}`, commit))
	headers := map[string]string{
		"X-Hub-Signature-256": signWebhookBody(regRes.WebhookSecret, payload),
		"X-GitHub-Delivery":   "delivery-concurrent-1",
		"X-GitHub-Event":      "push",
	}

	// Concurrent identical deliveries must result in exactly 1 PipelineRun and deduplicated=true for others.
	const workers = 4
	results := make(chan *ReceiveWebhookEventResult, workers)
	errs := make(chan error, workers)
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, e := ReceiveWebhookEvent(ctx, f.db, f.vault, f.dataDir, ReceiveWebhookEventInput{
				Provider:       "github",
				RegistrationID: regRes.Registration.ID,
				Headers:        headers,
				Body:           payload,
			})
			if e != nil {
				errs <- e
				return
			}
			results <- r
		}()
	}
	wg.Wait()
	close(results)
	close(errs)
	for e := range errs {
		t.Fatalf("unexpected concurrent receive error: %v", e)
	}
	freshCount := 0
	dupCount := 0
	var dispatchedEventID string
	for r := range results {
		dispatchedEventID = r.Event.ID
		if r.Deduplicated {
			dupCount++
		} else {
			freshCount++
			if r.Event.Status != "dispatched" || r.Event.RunID == "" {
				t.Fatalf("expected dispatched event with run_id, got %+v", r.Event)
			}
		}
	}
	if freshCount != 1 || dupCount != workers-1 {
		t.Fatalf("expected 1 fresh and %d deduplicated, got fresh=%d dup=%d", workers-1, freshCount, dupCount)
	}

	var runCount int64
	f.db.Model(&domain.PipelineRun{}).Where("pipeline_id = ?", f.pipeline.ID).Count(&runCount)
	if runCount != 1 {
		t.Fatalf("expected exactly 1 pipeline run, got %d", runCount)
	}

	// Replaying an already dispatched event must be refused.
	if _, err := ReplayEventInbox(ctx, f.db, f.dataDir, f.project, dispatchedEventID, f.actor); err == nil {
		t.Fatal("expected already-dispatched event replay to fail")
	}

	// Target ref mismatch is persisted as ignored and does not trigger a run.
	ignoredBody := []byte(fmt.Sprintf(`{"ref":"refs/heads/feature","after":"%s"}`, commit))
	ignoredRes, err := ReceiveWebhookEvent(ctx, f.db, f.vault, f.dataDir, ReceiveWebhookEventInput{
		Provider:       "github",
		RegistrationID: regRes.Registration.ID,
		Headers: map[string]string{
			"X-Hub-Signature-256": signWebhookBody(regRes.WebhookSecret, ignoredBody),
			"X-GitHub-Delivery":   "delivery-ignored-1",
			"X-GitHub-Event":      "push",
		},
		Body: ignoredBody,
	})
	if err != nil || ignoredRes.Event.Status != "ignored" || ignoredRes.Event.RunID != "" {
		t.Fatalf("expected ignored status for non-matching ref, got %+v err=%v", ignoredRes, err)
	}

	// When repository is not ready, event_inbox records failed with sanitized error and can be replayed later.
	if err := f.db.Model(&domain.GitRepository{}).Where("id = ?", f.repository).Update("status", "pending").Error; err != nil {
		t.Fatal(err)
	}
	failBody := []byte(fmt.Sprintf(`{"ref":"refs/heads/main","after":"%s"}`, strings.Repeat("ef", 20)))
	failRes, err := ReceiveWebhookEvent(ctx, f.db, f.vault, f.dataDir, ReceiveWebhookEventInput{
		Provider:       "github",
		RegistrationID: regRes.Registration.ID,
		Headers: map[string]string{
			"X-Hub-Signature-256": signWebhookBody(regRes.WebhookSecret, failBody),
			"X-GitHub-Delivery":   "delivery-fail-then-replay",
			"X-GitHub-Event":      "push",
		},
		Body: failBody,
	})
	if err != nil || failRes.Event.Status != "failed" || failRes.Event.Error == "" || failRes.Event.RunID != "" {
		t.Fatalf("expected failed inbox record when repo pending, got %+v err=%v", failRes, err)
	}

	if err := f.db.Model(&domain.GitRepository{}).Where("id = ?", f.repository).Update("status", "ready").Error; err != nil {
		t.Fatal(err)
	}
	replayed, err := ReplayEventInbox(ctx, f.db, f.dataDir, f.project, failRes.Event.ID, f.actor)
	if err != nil || replayed.Status != "dispatched" || replayed.RunID == "" || replayed.Error != "" {
		t.Fatalf("expected replay to dispatch run, got %+v err=%v", replayed, err)
	}

	// Revoked registration rejects subsequent webhook deliveries with NOT_FOUND.
	if err := f.db.Transaction(func(tx *gorm.DB) error {
		_, e := RevokeWebhookRegistration(tx, f.project, regRes.Registration.ID, f.actor)
		return e
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := ReceiveWebhookEvent(ctx, f.db, f.vault, f.dataDir, ReceiveWebhookEventInput{
		Provider:       "github",
		RegistrationID: regRes.Registration.ID,
		Headers: map[string]string{
			"X-Hub-Signature-256": signWebhookBody(regRes.WebhookSecret, failBody),
			"X-GitHub-Delivery":   "delivery-after-revoke",
			"X-GitHub-Event":      "push",
		},
		Body: failBody,
	}); err == nil {
		t.Fatal("expected revoked webhook delivery to be rejected")
	}
}
