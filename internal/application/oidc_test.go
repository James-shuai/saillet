package application

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
	"saillet/internal/domain"
	"saillet/internal/infrastructure"
	"saillet/migrations"
)

func openAppTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := infrastructure.Open("sqlite", filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := migrations.Apply(db, "sqlite"); err != nil {
		t.Fatal(err)
	}
	conn, _ := db.DB()
	t.Cleanup(func() { _ = conn.Close() })
	return db
}

func openTestKeyring(t *testing.T) *SecretKeyring {
	t.Helper()
	path := filepath.Join(t.TempDir(), "master-keyring.json")
	if err := InitSecretKeyring(path); err != nil {
		t.Fatal(err)
	}
	ring, err := LoadSecretKeyring(path)
	if err != nil {
		t.Fatal(err)
	}
	return ring
}

func signTestJWT(t *testing.T, alg, kid string, priv any, claims map[string]any) string {
	t.Helper()
	header := map[string]any{"alg": alg, "typ": "JWT"}
	if kid != "" {
		header["kid"] = kid
	}
	hb, _ := json.Marshal(header)
	pb, _ := json.Marshal(claims)
	input := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(pb)

	var sig []byte
	switch alg {
	case "RS256":
		sum := sha256.Sum256([]byte(input))
		s, err := rsa.SignPKCS1v15(rand.Reader, priv.(*rsa.PrivateKey), crypto.SHA256, sum[:])
		if err != nil {
			t.Fatal(err)
		}
		sig = s
	case "ES256":
		sum := sha256.Sum256([]byte(input))
		r, s, err := ecdsa.Sign(rand.Reader, priv.(*ecdsa.PrivateKey), sum[:])
		if err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 64)
		rBytes := r.Bytes()
		sBytes := s.Bytes()
		copy(buf[32-len(rBytes):32], rBytes)
		copy(buf[64-len(sBytes):64], sBytes)
		sig = buf
	case "EdDSA":
		sig = ed25519.Sign(priv.(ed25519.PrivateKey), []byte(input))
	case "none":
		sig = []byte("fake")
	default:
		t.Fatalf("unsupported test alg %s", alg)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestOIDCProductionURLRejectionAndSecretEncryption(t *testing.T) {
	badURLs := []string{
		"http://idp.example.com/auth",
		"http://127.0.0.1:8080/auth",
		"http://localhost:8080/auth",
		"https://127.0.0.1/auth",
		"https://169.254.169.254/latest/meta-data",
		"https://100.100.100.200/latest",
		"https://metadata.google.internal/computeMetadata",
		"https://[fe80::1]/auth",
		"https://[::1]/auth",
	}
	for _, u := range badURLs {
		if _, err := ValidateOIDCEndpointURL(u, false); err == nil {
			t.Fatalf("expected production validator to reject %s", u)
		}
	}
	if _, err := ValidateOIDCEndpointURL("https://idp.example.com/realms/main", false); err != nil {
		t.Fatalf("expected valid https url to pass: %v", err)
	}
	if _, err := ValidateOIDCEndpointURL("http://127.0.0.1:9000/token", false, AllowInsecureLoopbackOIDC()); err != nil {
		t.Fatalf("expected loopback helper to allow 127.0.0.1: %v", err)
	}
	if _, err := ValidateOIDCEndpointURL("http://169.254.169.254/token", false, AllowInsecureLoopbackOIDC()); err == nil {
		t.Fatal("metadata IP must still be rejected even with loopback helper")
	}

	db := openAppTestDB(t)
	ring := openTestKeyring(t)
	secret := "super-secret-oidc-client-secret"
	p, err := CreateOIDCProvider(db, ring, CreateOIDCProviderInput{
		Name:         "corp-idp",
		Issuer:       "https://idp.example.com/realms/main",
		AuthURL:      "https://idp.example.com/realms/main/auth",
		TokenURL:     "https://idp.example.com/realms/main/token",
		JWKSURL:      "https://idp.example.com/realms/main/jwks",
		ClientID:     "saillet-web",
		ClientSecret: secret,
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(p.SecretCiphertext), secret) || p.SecretKeyVersion == "" {
		t.Fatal("client secret was not encrypted properly")
	}
	opened, err := ring.Open("system", p.ID, "oidc.client_secret", p.Revision, SecretEnvelope{
		KeyVersion: p.SecretKeyVersion,
		Nonce:      p.SecretNonce,
		Ciphertext: p.SecretCiphertext,
	})
	if err != nil || opened.Secret != secret {
		t.Fatalf("failed to decrypt oidc client secret: %v", err)
	}
	if _, err := ring.Open("system", "wrong-provider", "oidc.client_secret", p.Revision, SecretEnvelope{
		KeyVersion: p.SecretKeyVersion,
		Nonce:      p.SecretNonce,
		Ciphertext: p.SecretCiphertext,
	}); err == nil {
		t.Fatal("AAD must bind to provider_id")
	}
}

func TestOIDCLoginAlgorithmsPKCEAndSecurityRejections(t *testing.T) {
	db := openAppTestDB(t)
	ring := openTestKeyring(t)

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	var nextToken string
	var wantSecret = "oidc-secret-xyz"
	var lastChallenge string
	var serverURL string

	mux := http.NewServeMux()
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		doc := map[string]any{
			"keys": []map[string]any{
				{
					"kty": "RSA",
					"use": "sig",
					"alg": "RS256",
					"kid": "rsa-1",
					"n":   base64.RawURLEncoding.EncodeToString(rsaKey.N.Bytes()),
					"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(rsaKey.E)).Bytes()),
				},
				{
					"kty": "EC",
					"use": "sig",
					"alg": "ES256",
					"kid": "ec-1",
					"crv": "P-256",
					"x":   base64.RawURLEncoding.EncodeToString(ecKey.X.Bytes()),
					"y":   base64.RawURLEncoding.EncodeToString(ecKey.Y.Bytes()),
				},
				{
					"kty": "OKP",
					"use": "sig",
					"alg": "EdDSA",
					"kid": "ed-1",
					"crv": "Ed25519",
					"x":   base64.RawURLEncoding.EncodeToString(edPub),
				},
			},
		}
		_ = json.NewEncoder(w).Encode(doc)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", 400)
			return
		}
		if r.Form.Get("client_secret") != wantSecret {
			http.Error(w, "bad secret", 401)
			return
		}
		if pkceS256Challenge(r.Form.Get("code_verifier")) != lastChallenge {
			http.Error(w, "pkce mismatch", 400)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"id_token": nextToken, "token_type": "Bearer"})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	serverURL = srv.URL

	provider, err := CreateOIDCProvider(db, ring, CreateOIDCProviderInput{
		Name:         "test-idp",
		Issuer:       serverURL,
		AuthURL:      serverURL + "/auth",
		TokenURL:     serverURL + "/token",
		JWKSURL:      serverURL + "/jwks",
		ClientID:     "saillet-client",
		ClientSecret: wantSecret,
	}, AllowInsecureLoopbackOIDC())
	if err != nil {
		t.Fatal(err)
	}

	activeUser := domain.User{
		ID:                 uuid.NewString(),
		Username:           "alice",
		DisplayName:        "Alice",
		PasswordHash:       PasswordHash("StrongPassword_123"),
		Role:               "user",
		Status:             "active",
		MustChangePassword: false,
		CreatedAt:          time.Now().UTC(),
	}
	disabledUser := domain.User{
		ID:                 uuid.NewString(),
		Username:           "bob",
		DisplayName:        "Bob",
		PasswordHash:       PasswordHash("StrongPassword_123"),
		Role:               "user",
		Status:             "disabled",
		MustChangePassword: false,
		CreatedAt:          time.Now().UTC(),
	}
	mustChangeUser := domain.User{
		ID:                 uuid.NewString(),
		Username:           "carol",
		DisplayName:        "Carol",
		PasswordHash:       PasswordHash("StrongPassword_123"),
		Role:               "user",
		Status:             "active",
		MustChangePassword: true,
		CreatedAt:          time.Now().UTC(),
	}
	for _, u := range []domain.User{activeUser, disabledUser, mustChangeUser} {
		if err := db.Create(&u).Error; err != nil {
			t.Fatal(err)
		}
	}
	if _, err := BindOIDCIdentity(db, provider.ID, "sub-alice", activeUser.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := BindOIDCIdentity(db, provider.ID, "sub-carol", mustChangeUser.ID); err != nil {
		t.Fatal(err)
	}
	// Insert binding for disabled user directly to test login denial.
	if err := db.Create(&domain.OIDCIdentity{
		ID: uuid.NewString(), ProviderID: provider.ID, Issuer: provider.Issuer, Subject: "sub-bob", UserID: disabledUser.ID, CreatedAt: time.Now().UTC(),
	}).Error; err != nil {
		t.Fatal(err)
	}

	startAndParse := func() (state, nonce string) {
		authURL, err := StartOIDCLogin(db, provider.ID, "http://localhost:8080/api/v1/auth/oidc/"+provider.ID+"/callback", AllowInsecureLoopbackOIDC())
		if err != nil {
			t.Fatal(err)
		}
		u, err := url.Parse(authURL)
		if err != nil {
			t.Fatal(err)
		}
		q := u.Query()
		lastChallenge = q.Get("code_challenge")
		if q.Get("code_challenge_method") != "S256" || lastChallenge == "" {
			t.Fatal("missing PKCE S256 challenge")
		}
		return q.Get("state"), q.Get("nonce")
	}

	now := time.Now().UTC()
	// 1. RS256 valid login
	state, nonce := startAndParse()
	nextToken = signTestJWT(t, "RS256", "rsa-1", rsaKey, map[string]any{
		"iss": serverURL, "sub": "sub-alice", "aud": "saillet-client",
		"exp": now.Add(5 * time.Minute).Unix(), "nbf": now.Add(-1 * time.Minute).Unix(), "nonce": nonce,
	})
	got, err := CompleteOIDCCallback(context.Background(), db, ring, provider.ID, state, "code-1", srv.Client(), AllowInsecureLoopbackOIDC())
	if err != nil || got.ID != activeUser.ID || got.Role != "user" {
		t.Fatalf("RS256 login failed: %v %+v", err, got)
	}

	// 2. Replay of same state must fail
	if _, err := CompleteOIDCCallback(context.Background(), db, ring, provider.ID, state, "code-1", srv.Client(), AllowInsecureLoopbackOIDC()); err == nil {
		t.Fatal("replayed state must fail")
	}

	// 3. ES256 valid login with array aud + azp
	state, nonce = startAndParse()
	nextToken = signTestJWT(t, "ES256", "ec-1", ecKey, map[string]any{
		"iss": serverURL, "sub": "sub-alice", "aud": []string{"saillet-client", "other"}, "azp": "saillet-client",
		"exp": now.Add(5 * time.Minute).Unix(), "nonce": nonce,
	})
	if got, err := CompleteOIDCCallback(context.Background(), db, ring, provider.ID, state, "code-2", srv.Client(), AllowInsecureLoopbackOIDC()); err != nil || got.ID != activeUser.ID {
		t.Fatalf("ES256 login failed: %v", err)
	}

	// 4. EdDSA valid login
	state, nonce = startAndParse()
	nextToken = signTestJWT(t, "EdDSA", "ed-1", edPriv, map[string]any{
		"iss": serverURL, "sub": "sub-alice", "aud": "saillet-client",
		"exp": now.Add(5 * time.Minute).Unix(), "nonce": nonce,
	})
	if got, err := CompleteOIDCCallback(context.Background(), db, ring, provider.ID, state, "code-3", srv.Client(), AllowInsecureLoopbackOIDC()); err != nil || got.ID != activeUser.ID {
		t.Fatalf("EdDSA login failed: %v", err)
	}

	// 5. Tampered signature must fail
	state, nonce = startAndParse()
	valid := signTestJWT(t, "RS256", "rsa-1", rsaKey, map[string]any{
		"iss": serverURL, "sub": "sub-alice", "aud": "saillet-client",
		"exp": now.Add(5 * time.Minute).Unix(), "nonce": nonce,
	})
	parts := strings.Split(valid, ".")
	parts[2] = parts[2][:len(parts[2])-2] + "AA"
	nextToken = strings.Join(parts, ".")
	if _, err := CompleteOIDCCallback(context.Background(), db, ring, provider.ID, state, "code-4", srv.Client(), AllowInsecureLoopbackOIDC()); err == nil {
		t.Fatal("tampered signature must fail")
	}

	// 6. alg=none must fail
	state, nonce = startAndParse()
	nextToken = signTestJWT(t, "none", "", nil, map[string]any{
		"iss": serverURL, "sub": "sub-alice", "aud": "saillet-client",
		"exp": now.Add(5 * time.Minute).Unix(), "nonce": nonce,
	})
	if _, err := CompleteOIDCCallback(context.Background(), db, ring, provider.ID, state, "code-5", srv.Client(), AllowInsecureLoopbackOIDC()); err == nil {
		t.Fatal("alg=none must fail")
	}

	// 7. Wrong nonce must fail
	state, _ = startAndParse()
	nextToken = signTestJWT(t, "RS256", "rsa-1", rsaKey, map[string]any{
		"iss": serverURL, "sub": "sub-alice", "aud": "saillet-client",
		"exp": now.Add(5 * time.Minute).Unix(), "nonce": "wrong-nonce",
	})
	if _, err := CompleteOIDCCallback(context.Background(), db, ring, provider.ID, state, "code-6", srv.Client(), AllowInsecureLoopbackOIDC()); err == nil {
		t.Fatal("wrong nonce must fail")
	}

	// 8. Expired token must fail
	state, nonce = startAndParse()
	nextToken = signTestJWT(t, "RS256", "rsa-1", rsaKey, map[string]any{
		"iss": serverURL, "sub": "sub-alice", "aud": "saillet-client",
		"exp": now.Add(-1 * time.Minute).Unix(), "nonce": nonce,
	})
	if _, err := CompleteOIDCCallback(context.Background(), db, ring, provider.ID, state, "code-7", srv.Client(), AllowInsecureLoopbackOIDC()); err == nil {
		t.Fatal("expired token must fail")
	}

	// 9. Disabled user & must_change_password user must fail
	state, nonce = startAndParse()
	nextToken = signTestJWT(t, "RS256", "rsa-1", rsaKey, map[string]any{
		"iss": serverURL, "sub": "sub-bob", "aud": "saillet-client",
		"exp": now.Add(5 * time.Minute).Unix(), "nonce": nonce,
	})
	if _, err := CompleteOIDCCallback(context.Background(), db, ring, provider.ID, state, "code-8", srv.Client(), AllowInsecureLoopbackOIDC()); err == nil {
		t.Fatal("disabled user must fail")
	}
	state, nonce = startAndParse()
	nextToken = signTestJWT(t, "RS256", "rsa-1", rsaKey, map[string]any{
		"iss": serverURL, "sub": "sub-carol", "aud": "saillet-client",
		"exp": now.Add(5 * time.Minute).Unix(), "nonce": nonce,
	})
	if _, err := CompleteOIDCCallback(context.Background(), db, ring, provider.ID, state, "code-9", srv.Client(), AllowInsecureLoopbackOIDC()); err == nil {
		t.Fatal("must_change_password user must fail")
	}

	// 10. Unbound subject must fail (no auto-creation)
	state, nonce = startAndParse()
	nextToken = signTestJWT(t, "RS256", "rsa-1", rsaKey, map[string]any{
		"iss": serverURL, "sub": "unknown-sub", "aud": "saillet-client",
		"exp": now.Add(5 * time.Minute).Unix(), "nonce": nonce,
	})
	if _, err := CompleteOIDCCallback(context.Background(), db, ring, provider.ID, state, "code-10", srv.Client(), AllowInsecureLoopbackOIDC()); err == nil {
		t.Fatal("unbound subject must fail")
	}

	// 11. Expired state row must fail
	state, nonce = startAndParse()
	db.Model(&domain.OIDCState{}).Where("state_hash = ?", Hash(state)).Update("expires_at", now.Add(-1*time.Minute))
	nextToken = signTestJWT(t, "RS256", "rsa-1", rsaKey, map[string]any{
		"iss": serverURL, "sub": "sub-alice", "aud": "saillet-client",
		"exp": now.Add(5 * time.Minute).Unix(), "nonce": nonce,
	})
	if _, err := CompleteOIDCCallback(context.Background(), db, ring, provider.ID, state, "code-11", srv.Client(), AllowInsecureLoopbackOIDC()); err == nil {
		t.Fatal("expired state must fail")
	}
}
