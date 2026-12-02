package application

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"syscall"
	"time"

	"gorm.io/gorm"
	"saillet/internal/domain"
)

var ErrSecretUnavailable = errors.New("external credential unavailable")
var secretKeyVersionPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,32}$`)

type SecretKeyring struct {
	activeVersion string
	keys          map[string][]byte
}

type keyringDocument struct {
	FormatVersion int               `json:"format_version"`
	ActiveVersion string            `json:"active_version"`
	Keys          map[string]string `json:"keys"`
}

type SecretEnvelope struct {
	KeyVersion string
	Nonce      []byte
	Ciphertext []byte
}

type SecretValue struct {
	Username string `json:"username"`
	Secret   string `json:"secret"`
}

// InitSecretKeyring explicitly creates a new external master-key file. It never
// overwrites or repairs existing key material, and never prints the key value.
func InitSecretKeyring(path string) error {
	if !filepath.IsAbs(path) {
		return fmt.Errorf("master key path must be absolute")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return fmt.Errorf("cannot create master key directory")
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return fmt.Errorf("cannot generate master key")
	}
	b, err := json.MarshalIndent(keyringDocument{FormatVersion: 1, ActiveVersion: "v1", Keys: map[string]string{"v1": base64.StdEncoding.EncodeToString(key)}}, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return fmt.Errorf("master key file already exists or cannot be created")
	}
	success := false
	defer func() {
		file.Close()
		if !success {
			_ = os.Remove(path)
		}
	}()
	if _, err := file.Write(b); err != nil {
		return fmt.Errorf("cannot write master key file")
	}
	if err := file.Sync(); err != nil {
		return fmt.Errorf("cannot sync master key file")
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("cannot close master key file")
	}
	success = true
	return nil
}

// LoadSecretKeyring reads a bounded, current-user-owned regular file without
// following its final symlink. Missing or unsafe key material fails closed.
func LoadSecretKeyring(path string) (*SecretKeyring, error) {
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("master key path must be absolute")
	}
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("master key file is unavailable: %w", err)
	}
	file := os.NewFile(uintptr(fd), path)
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() > 65536 {
		return nil, fmt.Errorf("master key file must be a regular 0600 file")
	}
	if stat, ok := info.Sys().(*syscall.Stat_t); !ok || stat.Uid != uint32(os.Getuid()) {
		return nil, fmt.Errorf("master key file must belong to the running user")
	}
	b, err := io.ReadAll(io.LimitReader(file, 65537))
	if err != nil || len(b) > 65536 {
		return nil, fmt.Errorf("master key file is invalid")
	}
	var doc keyringDocument
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if dec.Decode(&doc) != nil || dec.Decode(new(any)) != io.EOF || doc.FormatVersion != 1 || !secretKeyVersionPattern.MatchString(doc.ActiveVersion) || len(doc.Keys) == 0 || len(doc.Keys) > 32 {
		return nil, fmt.Errorf("master key file is invalid")
	}
	ring := &SecretKeyring{activeVersion: doc.ActiveVersion, keys: map[string][]byte{}}
	for version, encoded := range doc.Keys {
		key, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil || len(key) != 32 || !secretKeyVersionPattern.MatchString(version) {
			return nil, fmt.Errorf("master key file is invalid")
		}
		ring.keys[version] = key
	}
	if _, ok := ring.keys[ring.activeVersion]; !ok {
		return nil, fmt.Errorf("master key active version is missing")
	}
	return ring, nil
}

func secretAAD(projectID, credentialID, purpose, keyVersion string, version int64) []byte {
	b, _ := json.Marshal([]any{"saillet.external-credential.v1", projectID, credentialID, purpose, keyVersion, version})
	return b
}
func (k *SecretKeyring) Seal(projectID, credentialID, purpose string, version int64, value SecretValue) (SecretEnvelope, error) {
	if k == nil || version < 1 {
		return SecretEnvelope{}, ErrSecretUnavailable
	}
	key := k.keys[k.activeVersion]
	block, err := aes.NewCipher(key)
	if err != nil {
		return SecretEnvelope{}, ErrSecretUnavailable
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return SecretEnvelope{}, ErrSecretUnavailable
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return SecretEnvelope{}, ErrSecretUnavailable
	}
	plaintext, err := json.Marshal(value)
	if err != nil {
		return SecretEnvelope{}, ErrSecretUnavailable
	}
	ciphertext := aead.Seal(nil, nonce, plaintext, secretAAD(projectID, credentialID, purpose, k.activeVersion, version))
	return SecretEnvelope{KeyVersion: k.activeVersion, Nonce: nonce, Ciphertext: ciphertext}, nil
}
func (k *SecretKeyring) Open(projectID, credentialID, purpose string, version int64, envelope SecretEnvelope) (SecretValue, error) {
	var result SecretValue
	if k == nil || version < 1 || len(envelope.Ciphertext) > 128*1024 {
		return result, ErrSecretUnavailable
	}
	key, ok := k.keys[envelope.KeyVersion]
	if !ok {
		return result, ErrSecretUnavailable
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return result, ErrSecretUnavailable
	}
	aead, err := cipher.NewGCM(block)
	if err != nil || len(envelope.Nonce) != aead.NonceSize() {
		return result, ErrSecretUnavailable
	}
	plaintext, err := aead.Open(nil, envelope.Nonce, envelope.Ciphertext, secretAAD(projectID, credentialID, purpose, envelope.KeyVersion, version))
	if err != nil {
		return result, ErrSecretUnavailable
	}
	if json.Unmarshal(plaintext, &result) != nil || result.Secret == "" {
		return SecretValue{}, ErrSecretUnavailable
	}
	return result, nil
}

// DecryptExternalCredential is internal-only: callers must also authorize the
// requesting principal and bind its integration to this exact project/provider.
// Revocation, expiry and active version are re-read for every provider operation.
func DecryptExternalCredential(db *gorm.DB, keyring *SecretKeyring, id, projectID, provider string) (SecretValue, error) {
	var metadata domain.ExternalCredential
	now := time.Now().UTC()
	if keyring == nil || db.Where("id = ? AND project_id = ? AND provider = ? AND kind = ? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)", id, projectID, provider, "http_token", now).First(&metadata).Error != nil {
		return SecretValue{}, ErrSecretUnavailable
	}
	var version domain.ExternalCredentialVersion
	if db.Where("credential_id = ? AND version = ?", metadata.ID, metadata.CurrentVersion).First(&version).Error != nil {
		return SecretValue{}, ErrSecretUnavailable
	}
	result, err := keyring.Open(projectID, id, provider+":http_token", version.Version, SecretEnvelope{KeyVersion: version.KeyVersion, Nonce: version.Nonce, Ciphertext: version.Ciphertext})
	if err != nil {
		return SecretValue{}, ErrSecretUnavailable
	}
	// A concurrent revoke/rotate must not cause a new operation to receive an old secret.
	var count int64
	if db.Model(&domain.ExternalCredential{}).Where("id = ? AND project_id = ? AND provider = ? AND current_version = ? AND revision = ? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)", id, projectID, provider, metadata.CurrentVersion, metadata.Revision, time.Now().UTC()).Count(&count).Error != nil || count != 1 {
		return SecretValue{}, ErrSecretUnavailable
	}
	return result, nil
}
