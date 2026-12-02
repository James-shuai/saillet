package application

import (
	"errors"
	"gorm.io/gorm"
	"saillet/internal/domain"
	"time"
)

var ErrIntegrationUnavailable = errors.New("integration or credential unavailable")

// ReadIntegrationCredential validates the current linkage on every remote read.
// It accepts no caller-controlled project/provider override and never exposes
// ciphertext. User authorization is a separate transport-layer prerequisite.
func ReadIntegrationCredential(db *gorm.DB, vault *SecretKeyring, integrationID string) (domain.GitIntegration, domain.ProviderEndpoint, SecretValue, int64, error) {
	var integration domain.GitIntegration
	var endpoint domain.ProviderEndpoint
	if db.First(&integration, "id = ? AND revoked_at IS NULL", integrationID).Error != nil {
		return integration, endpoint, SecretValue{}, 0, ErrIntegrationUnavailable
	}
	if db.First(&endpoint, "id = ? AND project_id = ? AND provider = ?", integration.EndpointID, integration.ProjectID, integration.Provider).Error != nil {
		return integration, endpoint, SecretValue{}, 0, ErrIntegrationUnavailable
	}
	var credential domain.ExternalCredential
	if db.First(&credential, "id = ? AND project_id = ? AND provider = ? AND revoked_at IS NULL", integration.CredentialID, integration.ProjectID, integration.Provider).Error != nil {
		return integration, endpoint, SecretValue{}, 0, ErrIntegrationUnavailable
	}
	if credential.ExpiresAt != nil && !credential.ExpiresAt.After(time.Now().UTC()) {
		return integration, endpoint, SecretValue{}, 0, ErrIntegrationUnavailable
	}
	// Bracket decryption with the same metadata version. A rotation between the
	// reads must never label an old secret with a newly observed version.
	secret, err := DecryptExternalCredential(db, vault, integration.CredentialID, integration.ProjectID, integration.Provider)
	if err != nil {
		return integration, endpoint, SecretValue{}, 0, ErrIntegrationUnavailable
	}
	var count int64
	if db.Model(&domain.ExternalCredential{}).Where("id = ? AND current_version = ? AND revision = ? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)", credential.ID, credential.CurrentVersion, credential.Revision, time.Now().UTC()).Count(&count).Error != nil || count != 1 {
		return integration, endpoint, SecretValue{}, 0, ErrIntegrationUnavailable
	}
	return integration, endpoint, secret, credential.CurrentVersion, nil
}
