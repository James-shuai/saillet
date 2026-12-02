package application

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/subtle"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/ssh"
	"gorm.io/gorm"
	"saillet/internal/domain"
)

const maxSSHPublicKeyBytes = 8192

var (
	// ErrInvalidSSHKey indicates malformed, unsupported, or weak SSH key material or title.
	ErrInvalidSSHKey = errors.New("invalid SSH public key")
	// ErrSSHKeyConflict indicates an SSH key with the same fingerprint is already registered.
	ErrSSHKeyConflict = errors.New("SSH public key already exists")
	// ErrSSHKeyNotFound indicates the SSH key does not exist for the requested user.
	ErrSSHKeyNotFound = errors.New("SSH public key not found")
)

func hasControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func validateSSHPublicKey(pubKey ssh.PublicKey) error {
	if pubKey == nil {
		return ErrInvalidSSHKey
	}
	switch pubKey.Type() {
	case ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521, ssh.KeyAlgoRSA:
	default:
		return ErrInvalidSSHKey
	}
	cpk, ok := pubKey.(ssh.CryptoPublicKey)
	if !ok {
		return ErrInvalidSSHKey
	}
	switch k := cpk.CryptoPublicKey().(type) {
	case ed25519.PublicKey:
		if len(k) != ed25519.PublicKeySize {
			return ErrInvalidSSHKey
		}
	case *ecdsa.PublicKey:
		if k == nil || k.X == nil || k.Y == nil || k.Curve == nil || !k.Curve.IsOnCurve(k.X, k.Y) {
			return ErrInvalidSSHKey
		}
	case *rsa.PublicKey:
		if k == nil || k.N == nil || k.N.Sign() <= 0 || k.N.BitLen() < 2048 || k.N.BitLen() > 16384 || k.E < 3 || k.E&1 == 0 {
			return ErrInvalidSSHKey
		}
	default:
		return ErrInvalidSSHKey
	}
	return nil
}

// ParseAndValidateSSHPublicKey parses an OpenSSH authorized_keys line, enforces
// allowed algorithms and key strengths, and returns the type, SHA-256 fingerprint,
// and canonical authorized_keys representation without comments or options.
func ParseAndValidateSSHPublicKey(raw string) (keyType, fingerprint, canonical string, err error) {
	if len(raw) > maxSSHPublicKeyBytes {
		return "", "", "", ErrInvalidSSHKey
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > maxSSHPublicKeyBytes || hasControlChars(trimmed) {
		return "", "", "", ErrInvalidSSHKey
	}
	pubKey, _, options, rest, err := ssh.ParseAuthorizedKey([]byte(trimmed))
	if err != nil || len(options) > 0 || len(bytes.TrimSpace(rest)) > 0 {
		return "", "", "", ErrInvalidSSHKey
	}
	if err := validateSSHPublicKey(pubKey); err != nil {
		return "", "", "", err
	}
	keyType = pubKey.Type()
	fingerprint = ssh.FingerprintSHA256(pubKey)
	canonical = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pubKey)))
	return keyType, fingerprint, canonical, nil
}

// CreateSSHKey validates and persists a user's SSH public key inside tx.
func CreateSSHKey(tx *gorm.DB, userID, title, publicKeyRaw string) (*domain.SSHKey, error) {
	if tx == nil || userID == "" {
		return nil, ErrInvalidSSHKey
	}
	title = strings.TrimSpace(title)
	if title == "" || len(title) > 100 || hasControlChars(title) {
		return nil, ErrInvalidSSHKey
	}
	keyType, fingerprint, canonical, err := ParseAndValidateSSHPublicKey(publicKeyRaw)
	if err != nil {
		return nil, err
	}
	var existing int64
	if err := tx.Model(&domain.SSHKey{}).Where("fingerprint_sha256 = ?", fingerprint).Count(&existing).Error; err != nil {
		return nil, err
	}
	if existing > 0 {
		return nil, ErrSSHKeyConflict
	}
	key := &domain.SSHKey{
		ID:                uuid.NewString(),
		UserID:            userID,
		Title:             title,
		KeyType:           keyType,
		FingerprintSHA256: fingerprint,
		PublicKey:         canonical,
		CreatedAt:         time.Now().UTC(),
	}
	if err := tx.Create(key).Error; err != nil {
		if isUniqueViolation(err) {
			return nil, ErrSSHKeyConflict
		}
		return nil, err
	}
	return key, nil
}

func isUniqueViolation(err error) bool {
	if errors.Is(err, gorm.ErrDuplicatedKey) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unique constraint failed") || strings.Contains(msg, "duplicate key")
}

// ListSSHKeys returns all SSH key records owned by userID.
func ListSSHKeys(db *gorm.DB, userID string) ([]domain.SSHKey, error) {
	items := []domain.SSHKey{}
	if err := db.Where("user_id = ?", userID).Order("created_at, id").Find(&items).Error; err != nil {
		return nil, err
	}
	return items, nil
}

// RevokeSSHKey marks a user-owned SSH key as revoked if not already revoked.
func RevokeSSHKey(tx *gorm.DB, userID, keyID string) (*domain.SSHKey, error) {
	var key domain.SSHKey
	if err := tx.Where("id = ? AND user_id = ?", keyID, userID).First(&key).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrSSHKeyNotFound
		}
		return nil, err
	}
	if key.RevokedAt == nil {
		now := time.Now().UTC()
		res := tx.Model(&domain.SSHKey{}).Where("id = ? AND user_id = ? AND revoked_at IS NULL", keyID, userID).Update("revoked_at", now)
		if res.Error != nil {
			return nil, res.Error
		}
		if err := tx.Where("id = ? AND user_id = ?", keyID, userID).First(&key).Error; err != nil {
			return nil, err
		}
	}
	return &key, nil
}

// AuthenticateSSHKey verifies that pubKey belongs to an unrevoked SSH key of an
// active user who does not have a pending forced password change, and updates last_used_at.
func AuthenticateSSHKey(db *gorm.DB, pubKey ssh.PublicKey) (*domain.User, *domain.SSHKey, error) {
	if db == nil {
		return nil, nil, ErrInvalidSSHKey
	}
	if err := validateSSHPublicKey(pubKey); err != nil {
		return nil, nil, err
	}
	fingerprint := ssh.FingerprintSHA256(pubKey)
	canonical := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pubKey)))
	var key domain.SSHKey
	if err := db.Where("fingerprint_sha256 = ? AND revoked_at IS NULL", fingerprint).First(&key).Error; err != nil {
		return nil, nil, ErrInvalidSSHKey
	}
	if subtle.ConstantTimeCompare([]byte(key.PublicKey), []byte(canonical)) != 1 {
		return nil, nil, ErrInvalidSSHKey
	}
	var user domain.User
	if err := db.Where("id = ? AND status = ? AND must_change_password = ?", key.UserID, "active", false).First(&user).Error; err != nil {
		return nil, nil, ErrInvalidSSHKey
	}
	now := time.Now().UTC()
	res := db.Model(&domain.SSHKey{}).Where("id = ? AND revoked_at IS NULL", key.ID).Update("last_used_at", now)
	if res.Error != nil || res.RowsAffected != 1 {
		return nil, nil, ErrInvalidSSHKey
	}
	key.LastUsedAt = &now
	return &user, &key, nil
}
