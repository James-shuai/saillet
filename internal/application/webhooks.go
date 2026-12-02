package application

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"saillet/internal/domain"
)

const MaxWebhookBodyBytes = 256 * 1024

type WebhookError struct {
	Code    string
	Message string
}

func (e *WebhookError) Error() string { return e.Message }

func webhookError(code, message string) error {
	return &WebhookError{Code: code, Message: message}
}

func ValidWebhookProvider(provider string) bool {
	switch provider {
	case "github", "gitlab", "generic", "internal":
		return true
	}
	return false
}

func validWebhookSecretInput(secret string) bool {
	if len(secret) < 16 || len(secret) > 256 || !utf8.ValidString(secret) || strings.TrimSpace(secret) != secret {
		return false
	}
	for _, r := range secret {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func generateWebhookSecret() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

type CreateWebhookRegistrationInput struct {
	ProjectID     string
	Provider      string
	RepositoryID  string
	IntegrationID string
	PipelineID    string
	TargetRef     string
	Secret        string
	ActorID       string
}

type CreateWebhookRegistrationResult struct {
	Registration  domain.WebhookRegistration `json:"registration"`
	WebhookSecret string                     `json:"webhook_secret"`
}

// CreateWebhookRegistration creates an active webhook endpoint configuration
// with an AEAD-encrypted signing secret bound to the project and registration ID.
func CreateWebhookRegistration(tx *gorm.DB, vault *SecretKeyring, in CreateWebhookRegistrationInput) (*CreateWebhookRegistrationResult, error) {
	if vault == nil {
		return nil, ErrSecretUnavailable
	}
	if !ValidWebhookProvider(in.Provider) {
		return nil, webhookError("VALIDATION_FAILED", "unsupported webhook provider")
	}
	var project domain.Project
	if err := tx.First(&project, "id = ?", in.ProjectID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, webhookError("NOT_FOUND", "project not found")
		}
		return nil, err
	}
	if err := pipelineActor(tx, in.ActorID); err != nil {
		return nil, err
	}
	if in.RepositoryID != "" {
		var repo domain.GitRepository
		if err := tx.First(&repo, "id = ? AND project_id = ?", in.RepositoryID, in.ProjectID).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return nil, webhookError("NOT_FOUND", "repository not found in project")
			}
			return nil, err
		}
	}
	if in.IntegrationID != "" {
		var integration domain.GitIntegration
		if err := tx.First(&integration, "id = ? AND project_id = ? AND revoked_at IS NULL", in.IntegrationID, in.ProjectID).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return nil, webhookError("NOT_FOUND", "integration not found in project")
			}
			return nil, err
		}
	}
	if in.PipelineID != "" {
		var pipeline domain.PipelineDefinition
		if err := tx.First(&pipeline, "id = ? AND project_id = ?", in.PipelineID, in.ProjectID).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return nil, webhookError("NOT_FOUND", "pipeline not found in project")
			}
			return nil, err
		}
		if in.RepositoryID != "" && pipeline.RepositoryID != in.RepositoryID {
			return nil, webhookError("VALIDATION_FAILED", "pipeline does not belong to specified repository")
		}
	}
	if in.TargetRef != "" {
		if err := validateGitBrowseRef(in.TargetRef); err != nil {
			return nil, webhookError("VALIDATION_FAILED", "invalid target_ref")
		}
	}

	secret := in.Secret
	if secret == "" {
		generated, err := generateWebhookSecret()
		if err != nil {
			return nil, err
		}
		secret = generated
	} else if !validWebhookSecretInput(secret) {
		return nil, webhookError("VALIDATION_FAILED", "webhook secret must be 16 to 256 characters without control characters")
	}

	id := uuid.NewString()
	const secretVersion int64 = 1
	envelope, err := vault.Seal(in.ProjectID, id, "webhook.secret", secretVersion, SecretValue{Secret: secret})
	if err != nil {
		return nil, ErrSecretUnavailable
	}
	now, err := pipelineDBNow(tx)
	if err != nil {
		return nil, err
	}
	reg := domain.WebhookRegistration{
		ID:               id,
		ProjectID:        in.ProjectID,
		Provider:         in.Provider,
		RepositoryID:     in.RepositoryID,
		IntegrationID:    in.IntegrationID,
		PipelineID:       in.PipelineID,
		TargetRef:        in.TargetRef,
		SecretKeyVersion: envelope.KeyVersion,
		SecretNonce:      envelope.Nonce,
		SecretCiphertext: envelope.Ciphertext,
		SecretVersion:    secretVersion,
		Status:           "active",
		CreatedBy:        in.ActorID,
		CreatedAt:        now,
	}
	if err := tx.Create(&reg).Error; err != nil {
		return nil, err
	}
	return &CreateWebhookRegistrationResult{Registration: reg, WebhookSecret: secret}, nil
}

// RevokeWebhookRegistration marks an active webhook registration as revoked
// and records an audit event in the caller's transaction.
func RevokeWebhookRegistration(tx *gorm.DB, projectID, id, actorID string) (*domain.WebhookRegistration, error) {
	var reg domain.WebhookRegistration
	if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&reg, "id = ? AND project_id = ?", id, projectID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, webhookError("NOT_FOUND", "webhook registration not found")
		}
		return nil, err
	}
	if reg.Status == "revoked" {
		return &reg, nil
	}
	now, err := pipelineDBNow(tx)
	if err != nil {
		return nil, err
	}
	res := tx.Model(&domain.WebhookRegistration{}).
		Where("id = ? AND project_id = ? AND status = ?", reg.ID, projectID, "active").
		Updates(map[string]any{"status": "revoked", "revoked_at": now})
	if res.Error != nil {
		return nil, res.Error
	}
	if res.RowsAffected == 1 {
		if err := tx.Create(&domain.AuditEvent{
			ID:        uuid.NewString(),
			ActorID:   actorID,
			ProjectID: projectID,
			Action:    "webhook.revoke",
			TargetID:  reg.ID,
			Result:    "succeeded",
			CreatedAt: now,
		}).Error; err != nil {
			return nil, err
		}
		reg.Status = "revoked"
		reg.RevokedAt = &now
	}
	return &reg, nil
}

func webhookHeader(headers map[string]string, name string) string {
	if val, ok := headers[name]; ok {
		return strings.TrimSpace(val)
	}
	for k, val := range headers {
		if strings.EqualFold(k, name) {
			return strings.TrimSpace(val)
		}
	}
	return ""
}

func verifyHMACSHA256Header(secret, headerVal string, body []byte) bool {
	if secret == "" || !strings.HasPrefix(headerVal, "sha256=") {
		return false
	}
	sigBytes, err := hex.DecodeString(strings.TrimPrefix(headerVal, "sha256="))
	if err != nil || len(sigBytes) != sha256.Size {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	expected := mac.Sum(nil)
	return hmac.Equal(sigBytes, expected)
}

func safeHeaderValue(val string, maxLen int) bool {
	if len(val) > maxLen || !utf8.ValidString(val) {
		return false
	}
	for _, r := range val {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func jsonStringField(obj map[string]any, keys ...string) string {
	for _, k := range keys {
		if raw, ok := obj[k]; ok {
			if s, ok := raw.(string); ok {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

// VerifyWebhookSignature verifies provider authenticity headers in constant time
// and extracts delivery identity and git reference metadata from the payload.
func VerifyWebhookSignature(provider, secret string, headers map[string]string, body []byte) (deliveryKey, eventType, ref, commitSHA string, err error) {
	if !ValidWebhookProvider(provider) {
		return "", "", "", "", webhookError("VALIDATION_FAILED", "unsupported webhook provider")
	}
	if secret == "" {
		return "", "", "", "", webhookError("INVALID_SIGNATURE", "webhook signature verification failed")
	}

	payloadSum := sha256.Sum256(body)
	fallbackKey := "sha256:" + hex.EncodeToString(payloadSum[:])

	var payload map[string]any
	_ = json.Unmarshal(body, &payload)

	switch provider {
	case "github":
		if !verifyHMACSHA256Header(secret, webhookHeader(headers, "X-Hub-Signature-256"), body) {
			return "", "", "", "", webhookError("INVALID_SIGNATURE", "invalid webhook signature")
		}
		deliveryKey = webhookHeader(headers, "X-GitHub-Delivery")
		if deliveryKey == "" {
			deliveryKey = fallbackKey
		}
		eventType = webhookHeader(headers, "X-GitHub-Event")
		if eventType == "" {
			eventType = "unknown"
		}
		ref = jsonStringField(payload, "ref")
		commitSHA = jsonStringField(payload, "after")

	case "gitlab":
		token := webhookHeader(headers, "X-Gitlab-Token")
		if token == "" || subtle.ConstantTimeCompare([]byte(token), []byte(secret)) != 1 {
			return "", "", "", "", webhookError("INVALID_SIGNATURE", "invalid webhook token")
		}
		deliveryKey = webhookHeader(headers, "X-Gitlab-Event-UUID")
		if deliveryKey == "" {
			deliveryKey = webhookHeader(headers, "X-Request-Id")
		}
		if deliveryKey == "" {
			deliveryKey = fallbackKey
		}
		eventType = webhookHeader(headers, "X-Gitlab-Event")
		if eventType == "" {
			eventType = jsonStringField(payload, "object_kind", "event_name")
		}
		if eventType == "" {
			eventType = "unknown"
		}
		ref = jsonStringField(payload, "ref")
		commitSHA = jsonStringField(payload, "after", "checkout_sha")

	case "generic", "internal":
		if !verifyHMACSHA256Header(secret, webhookHeader(headers, "X-Saillet-Signature-256"), body) {
			return "", "", "", "", webhookError("INVALID_SIGNATURE", "invalid webhook signature")
		}
		deliveryKey = webhookHeader(headers, "X-Saillet-Delivery")
		if deliveryKey == "" {
			deliveryKey = fallbackKey
		}
		eventType = webhookHeader(headers, "X-Saillet-Event")
		if eventType == "" {
			eventType = jsonStringField(payload, "event_type", "event")
		}
		if eventType == "" {
			eventType = "unknown"
		}
		ref = jsonStringField(payload, "ref")
		commitSHA = jsonStringField(payload, "commit_sha", "after")
	}

	if !safeHeaderValue(deliveryKey, 256) || !safeHeaderValue(eventType, 128) {
		return "", "", "", "", webhookError("VALIDATION_FAILED", "invalid webhook delivery metadata")
	}
	return deliveryKey, eventType, ref, commitSHA, nil
}

func isZeroSHA(sha string) bool {
	return sha != "" && strings.Trim(sha, "0") == ""
}

func webhookRefMatches(targetRef, eventRef string) bool {
	if targetRef == "" {
		return true
	}
	if eventRef == "" {
		return false
	}
	if targetRef == eventRef {
		return true
	}
	if !strings.HasPrefix(targetRef, "refs/") && eventRef == "refs/heads/"+targetRef {
		return true
	}
	if !strings.HasPrefix(eventRef, "refs/") && targetRef == "refs/heads/"+eventRef {
		return true
	}
	return false
}

func sanitizeWebhookDispatchError(err error) string {
	if err == nil {
		return ""
	}
	var pe *PipelineError
	if errors.As(err, &pe) {
		return truncateError(pe.Message)
	}
	var we *WebhookError
	if errors.As(err, &we) {
		return truncateError(we.Message)
	}
	return "pipeline dispatch failed"
}

func truncateError(msg string) string {
	if len(msg) > 512 {
		return msg[:512]
	}
	return msg
}

type ReceiveWebhookEventInput struct {
	Provider       string
	RegistrationID string
	Headers        map[string]string
	Body           []byte
}

type ReceiveWebhookEventResult struct {
	Event        domain.EventInbox `json:"event"`
	Deduplicated bool              `json:"deduplicated"`
}

// ReceiveWebhookEvent verifies the inbound webhook signature against the active
// registration, atomically deduplicates by (registration_id, delivery_key), and
// dispatches a bound pipeline run when eligible.
func ReceiveWebhookEvent(ctx context.Context, db *gorm.DB, vault *SecretKeyring, dataDir string, in ReceiveWebhookEventInput) (*ReceiveWebhookEventResult, error) {
	if !ValidWebhookProvider(in.Provider) || strings.TrimSpace(in.RegistrationID) == "" {
		return nil, webhookError("NOT_FOUND", "webhook registration not found")
	}
	if len(in.Body) > MaxWebhookBodyBytes {
		return nil, webhookError("VALIDATION_FAILED", "webhook payload exceeds size limit")
	}
	var reg domain.WebhookRegistration
	if err := db.WithContext(ctx).First(&reg, "id = ? AND provider = ?", in.RegistrationID, in.Provider).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, webhookError("NOT_FOUND", "webhook registration not found")
		}
		return nil, err
	}
	if reg.Status != "active" || reg.RevokedAt != nil {
		return nil, webhookError("NOT_FOUND", "webhook registration not found or revoked")
	}
	if vault == nil {
		return nil, ErrSecretUnavailable
	}
	secretVal, err := vault.Open(reg.ProjectID, reg.ID, "webhook.secret", reg.SecretVersion, SecretEnvelope{
		KeyVersion: reg.SecretKeyVersion,
		Nonce:      reg.SecretNonce,
		Ciphertext: reg.SecretCiphertext,
	})
	if err != nil {
		return nil, ErrSecretUnavailable
	}
	secret := secretVal.Secret
	secretVal.Secret = ""

	deliveryKey, eventType, ref, commitSHA, verifyErr := VerifyWebhookSignature(reg.Provider, secret, in.Headers, in.Body)
	secret = ""
	if verifyErr != nil {
		return nil, verifyErr
	}
	trimmedBody := bytes.TrimSpace(in.Body)
	if len(trimmedBody) == 0 || !json.Valid(trimmedBody) || trimmedBody[0] != '{' {
		return nil, webhookError("VALIDATION_FAILED", "webhook payload must be a JSON object")
	}

	payloadSum := sha256.Sum256(in.Body)
	payloadSHA256 := hex.EncodeToString(payloadSum[:])
	now, err := pipelineDBNow(db.WithContext(ctx))
	if err != nil {
		return nil, err
	}

	event := domain.EventInbox{
		ID:             uuid.NewString(),
		RegistrationID: reg.ID,
		ProjectID:      reg.ProjectID,
		Provider:       reg.Provider,
		DeliveryKey:    deliveryKey,
		EventType:      eventType,
		Ref:            ref,
		CommitSHA:      commitSHA,
		PayloadSHA256:  payloadSHA256,
		PayloadJSON:    string(trimmedBody),
		Status:         "accepted",
		ReceivedAt:     now,
	}

	insertRes := db.WithContext(ctx).Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "registration_id"}, {Name: "delivery_key"}},
		DoNothing: true,
	}).Create(&event)
	if insertRes.Error != nil {
		return nil, insertRes.Error
	}
	if insertRes.RowsAffected == 0 {
		var existing domain.EventInbox
		if err := db.WithContext(ctx).First(&existing, "registration_id = ? AND delivery_key = ?", reg.ID, deliveryKey).Error; err != nil {
			return nil, err
		}
		return &ReceiveWebhookEventResult{Event: existing, Deduplicated: true}, nil
	}

	if reg.PipelineID == "" {
		_ = db.WithContext(ctx).Model(&domain.EventInbox{}).
			Where("id = ?", event.ID).
			Update("processed_at", now).Error
		event.ProcessedAt = &now
		return &ReceiveWebhookEventResult{Event: event, Deduplicated: false}, nil
	}

	if (reg.TargetRef != "" && !webhookRefMatches(reg.TargetRef, ref)) || commitSHA == "" || isZeroSHA(commitSHA) {
		_ = db.WithContext(ctx).Model(&domain.EventInbox{}).
			Where("id = ?", event.ID).
			Updates(map[string]any{"status": "ignored", "processed_at": now}).Error
		event.Status = "ignored"
		event.ProcessedAt = &now
		return &ReceiveWebhookEventResult{Event: event, Deduplicated: false}, nil
	}

	if !gitObjectID.MatchString(commitSHA) {
		errMsg := "invalid commit sha"
		_ = db.WithContext(ctx).Model(&domain.EventInbox{}).
			Where("id = ?", event.ID).
			Updates(map[string]any{"status": "failed", "error": errMsg, "processed_at": now}).Error
		event.Status = "failed"
		event.Error = errMsg
		event.ProcessedAt = &now
		return &ReceiveWebhookEventResult{Event: event, Deduplicated: false}, nil
	}

	dispatched, dispatchErr := dispatchEventInbox(ctx, db, reg, event.ID, reg.CreatedBy)
	if dispatchErr != nil {
		doneAt, timeErr := pipelineDBNow(db.WithContext(ctx))
		if timeErr != nil {
			doneAt = time.Now().UTC()
		}
		errMsg := sanitizeWebhookDispatchError(dispatchErr)
		_ = db.WithContext(ctx).Model(&domain.EventInbox{}).
			Where("id = ? AND status != ? AND run_id = ?", event.ID, "dispatched", "").
			Updates(map[string]any{"status": "failed", "error": errMsg, "processed_at": doneAt}).Error
		event.Status = "failed"
		event.Error = errMsg
		event.ProcessedAt = &doneAt
		return &ReceiveWebhookEventResult{Event: event, Deduplicated: false}, nil
	}

	return &ReceiveWebhookEventResult{Event: *dispatched, Deduplicated: false}, nil
}

func dispatchEventInbox(ctx context.Context, db *gorm.DB, reg domain.WebhookRegistration, eventID, actorID string) (*domain.EventInbox, error) {
	var updated domain.EventInbox
	err := db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&updated, "id = ? AND project_id = ?", eventID, reg.ProjectID).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return webhookError("NOT_FOUND", "event inbox record not found")
			}
			return err
		}
		if updated.Status == "dispatched" || updated.RunID != "" {
			return webhookError("ALREADY_DISPATCHED", "event already dispatched")
		}
		if reg.PipelineID == "" {
			return webhookError("INVALID_STATE", "webhook registration has no target pipeline")
		}
		if reg.TargetRef != "" && !webhookRefMatches(reg.TargetRef, updated.Ref) {
			return webhookError("INVALID_STATE", "event ref does not match target ref")
		}
		if !gitObjectID.MatchString(updated.CommitSHA) || isZeroSHA(updated.CommitSHA) {
			return webhookError("VALIDATION_FAILED", "event commit sha is invalid")
		}

		var pipeline domain.PipelineDefinition
		if err := tx.First(&pipeline, "id = ? AND project_id = ?", reg.PipelineID, reg.ProjectID).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return webhookError("NOT_FOUND", "target pipeline not found")
			}
			return err
		}
		if reg.RepositoryID != "" && pipeline.RepositoryID != reg.RepositoryID {
			return webhookError("INVALID_STATE", "pipeline repository mismatch")
		}
		var version domain.PipelineVersion
		if err := tx.First(&version, "pipeline_id = ? AND project_id = ? AND version = ?", pipeline.ID, pipeline.ProjectID, pipeline.LatestVersion).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return webhookError("NOT_FOUND", "pipeline version not found")
			}
			return err
		}
		sourceRef := updated.Ref
		if sourceRef == "" {
			sourceRef = reg.TargetRef
		}
		if sourceRef == "" {
			sourceRef = updated.CommitSHA
		}
		run, _, err := QueuePipelineRun(tx, QueuePipelineRunInput{
			ProjectID:         reg.ProjectID,
			PipelineID:        pipeline.ID,
			PipelineVersionID: version.ID,
			RepositoryID:      pipeline.RepositoryID,
			SourceRef:         sourceRef,
			CommitSHA:         updated.CommitSHA,
			ActorID:           actorID,
			RequestID:         "webhook:" + updated.ID,
		})
		if err != nil {
			return err
		}
		now, err := pipelineDBNow(tx)
		if err != nil {
			return err
		}
		res := tx.Model(&domain.EventInbox{}).
			Where("id = ? AND status != ? AND run_id = ?", updated.ID, "dispatched", "").
			Updates(map[string]any{
				"status":       "dispatched",
				"run_id":       run.ID,
				"error":        "",
				"processed_at": now,
			})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected != 1 {
			return webhookError("ALREADY_DISPATCHED", "event already dispatched")
		}
		updated.Status = "dispatched"
		updated.RunID = run.ID
		updated.Error = ""
		updated.ProcessedAt = &now
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &updated, nil
}

// ReplayEventInbox safely replays an undispatched event_inbox entry into
// QueuePipelineRun, refusing already-dispatched events and revoked registrations.
func ReplayEventInbox(ctx context.Context, db *gorm.DB, dataDir, projectID, eventID, actorID string) (*domain.EventInbox, error) {
	if projectID == "" || eventID == "" || actorID == "" {
		return nil, webhookError("VALIDATION_FAILED", "project, event and actor are required")
	}
	var result *domain.EventInbox
	err := db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var event domain.EventInbox
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&event, "id = ? AND project_id = ?", eventID, projectID).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return webhookError("NOT_FOUND", "event inbox record not found")
			}
			return err
		}
		if event.Status == "dispatched" || event.RunID != "" {
			return webhookError("ALREADY_DISPATCHED", "event already dispatched")
		}
		var reg domain.WebhookRegistration
		if err := tx.First(&reg, "id = ? AND project_id = ?", event.RegistrationID, projectID).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return webhookError("NOT_FOUND", "webhook registration not found")
			}
			return err
		}
		if reg.Status != "active" || reg.RevokedAt != nil {
			return webhookError("INVALID_STATE", "webhook registration is revoked")
		}
		dispatched, err := dispatchEventInbox(ctx, tx, reg, event.ID, actorID)
		if err != nil {
			return err
		}
		result = dispatched
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}
