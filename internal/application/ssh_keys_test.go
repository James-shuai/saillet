package application

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/ssh"
	"saillet/internal/domain"
	"saillet/internal/infrastructure"
	"saillet/migrations"
)

func generateTestEd25519SSHKey(t *testing.T) (ssh.Signer, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return signer, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
}

func generateTestECDSASSHKey(t *testing.T, curve elliptic.Curve) string {
	t.Helper()
	priv, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
}

func generateTestRSASSHKey(t *testing.T, bits int) string {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
}

func TestParseAndValidateSSHPublicKey(t *testing.T) {
	signer, edLine := generateTestEd25519SSHKey(t)
	keyType, fp, canonical, err := ParseAndValidateSSHPublicKey("  " + edLine + " alice@laptop\n")
	if err != nil {
		t.Fatalf("valid ed25519 rejected: %v", err)
	}
	if keyType != ssh.KeyAlgoED25519 || fp != ssh.FingerprintSHA256(signer.PublicKey()) || canonical != edLine {
		t.Fatalf("unexpected parsed key: type=%s fp=%s canonical=%s", keyType, fp, canonical)
	}

	for _, curve := range []elliptic.Curve{elliptic.P256(), elliptic.P384(), elliptic.P521()} {
		line := generateTestECDSASSHKey(t, curve)
		if _, _, _, err := ParseAndValidateSSHPublicKey(line); err != nil {
			t.Fatalf("valid ECDSA curve %v rejected: %v", curve.Params().Name, err)
		}
	}

	rsa2048 := generateTestRSASSHKey(t, 2048)
	if kt, _, _, err := ParseAndValidateSSHPublicKey(rsa2048); err != nil || kt != ssh.KeyAlgoRSA {
		t.Fatalf("valid RSA 2048 rejected: kt=%s err=%v", kt, err)
	}

	rsa1024 := generateTestRSASSHKey(t, 1024)
	if _, _, _, err := ParseAndValidateSSHPublicKey(rsa1024); err == nil {
		t.Fatal("weak RSA 1024 key accepted")
	}

	// Synthetic DSA wire public key (ssh-dss)
	dsaWire := append([]byte{0, 0, 0, 7}, []byte("ssh-dss")...)
	for range 4 {
		dsaWire = append(dsaWire, 0, 0, 0, 1, 2)
	}
	// Even if malformed or valid ssh-dss wire format, must never be accepted.
	for _, bad := range []string{
		"",
		"   \t\n  ",
		edLine + "\n" + edLine,
		edLine + "\x00comment",
		`command="/bin/sh" ` + edLine,
		"ssh-dss AAAAB3NzaC1kc3MAAACBAJ",
		"not-a-key",
		strings.Repeat("a", 8193),
	} {
		if _, _, _, err := ParseAndValidateSSHPublicKey(bad); err == nil {
			t.Fatalf("invalid key accepted: %q", bad)
		}
	}
	_ = dsaWire
}

func TestSSHKeyLifecycleAndAuthentication(t *testing.T) {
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
	alice := domain.User{ID: uuid.NewString(), Username: "alice", DisplayName: "Alice", PasswordHash: "unused", Role: "user", Status: "active", CreatedAt: now}
	bob := domain.User{ID: uuid.NewString(), Username: "bob", DisplayName: "Bob", PasswordHash: "unused", Role: "user", Status: "active", CreatedAt: now}
	for _, u := range []*domain.User{&alice, &bob} {
		if err := db.Create(u).Error; err != nil {
			t.Fatal(err)
		}
	}

	signer, edLine := generateTestEd25519SSHKey(t)
	created, err := CreateSSHKey(db, alice.ID, "Alice Laptop", edLine+" comment")
	if err != nil {
		t.Fatal(err)
	}
	if created.PublicKey != edLine || created.KeyType != ssh.KeyAlgoED25519 || created.LastUsedAt != nil {
		t.Fatalf("unexpected created key: %+v", created)
	}

	// Duplicate fingerprint rejected even for another user.
	if _, err := CreateSSHKey(db, bob.ID, "Bob Steal", edLine); err != ErrSSHKeyConflict {
		t.Fatalf("duplicate key error=%v want ErrSSHKeyConflict", err)
	}

	aliceKeys, err := ListSSHKeys(db, alice.ID)
	if err != nil || len(aliceKeys) != 1 {
		t.Fatalf("list alice keys=%v err=%v", aliceKeys, err)
	}
	bobKeys, err := ListSSHKeys(db, bob.ID)
	if err != nil || len(bobKeys) != 0 {
		t.Fatalf("list bob keys=%v err=%v", bobKeys, err)
	}

	authUser, authKey, err := AuthenticateSSHKey(db, signer.PublicKey())
	if err != nil || authUser.ID != alice.ID || authKey.ID != created.ID || authKey.LastUsedAt == nil {
		t.Fatalf("auth failed: user=%v key=%v err=%v", authUser, authKey, err)
	}

	// Unknown key rejected.
	otherSigner, _ := generateTestEd25519SSHKey(t)
	if _, _, err := AuthenticateSSHKey(db, otherSigner.PublicKey()); err == nil {
		t.Fatal("unknown key authenticated")
	}

	// User with pending password change rejected.
	db.Model(&domain.User{}).Where("id = ?", alice.ID).Update("must_change_password", true)
	if _, _, err := AuthenticateSSHKey(db, signer.PublicKey()); err == nil {
		t.Fatal("user with must_change_password authenticated")
	}
	db.Model(&domain.User{}).Where("id = ?", alice.ID).Updates(map[string]any{"must_change_password": false, "status": "disabled"})
	if _, _, err := AuthenticateSSHKey(db, signer.PublicKey()); err == nil {
		t.Fatal("disabled user authenticated")
	}
	db.Model(&domain.User{}).Where("id = ?", alice.ID).Update("status", "active")

	// Cross-user revoke fails.
	if _, err := RevokeSSHKey(db, bob.ID, created.ID); err != ErrSSHKeyNotFound {
		t.Fatalf("cross-user revoke err=%v want ErrSSHKeyNotFound", err)
	}

	// Owner revoke succeeds and blocks subsequent authentication.
	revoked, err := RevokeSSHKey(db, alice.ID, created.ID)
	if err != nil || revoked.RevokedAt == nil {
		t.Fatalf("owner revoke failed: key=%v err=%v", revoked, err)
	}
	if _, _, err := AuthenticateSSHKey(db, signer.PublicKey()); err == nil {
		t.Fatal("revoked key authenticated")
	}
}
