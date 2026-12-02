package application

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
)

// Request hashes use a separately stored HMAC key so password-bearing requests
// do not create a fast offline password verifier in idempotency_records.
func LoadRequestHashKey(dataDir string) ([]byte, error) {
	dir := filepath.Join(dataDir, "keys")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "idempotency.key")
	key, err := os.ReadFile(path)
	if err == nil {
		if len(key) != 32 {
			return nil, fmt.Errorf("invalid idempotency key file")
		}
		return key, nil
	}
	if !os.IsNotExist(err) {
		return nil, err
	}
	key = make([]byte, 32)
	if _, err = rand.Read(key); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if os.IsExist(err) {
		key, err = os.ReadFile(path)
		if err == nil && len(key) != 32 {
			return nil, fmt.Errorf("invalid idempotency key file")
		}
		return key, err
	}
	if err != nil {
		return nil, err
	}
	if _, err = f.Write(key); err != nil {
		f.Close()
		return nil, err
	}
	if err = f.Sync(); err != nil {
		f.Close()
		return nil, err
	}
	return key, f.Close()
}
func KeyedHash(key []byte, payload string) string {
	h := hmac.New(sha256.New, key)
	_, _ = h.Write([]byte(payload))
	return fmt.Sprintf("%x", h.Sum(nil))
}
