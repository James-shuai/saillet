package application

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
	"saillet/internal/domain"
)

const (
	RegistryTokenIssuer = "saillet-registry"
	RegistryTokenTTL    = 5 * time.Minute
)

var (
	ErrRegistryTokenInvalid = errors.New("invalid registry bearer token")
	ErrRegistryUnauthorized = errors.New("registry authentication unauthorized")
	ociRepoPathSegmentRe    = regexp.MustCompile(`^[a-z0-9]+(?:[._-][a-z0-9]+)*$`)
)

// RegistrySigningKey holds the Ed25519 keypair used to sign and verify registry Bearer JWTs.
type RegistrySigningKey struct {
	KeyID      string
	PrivateKey ed25519.PrivateKey
	PublicKey  ed25519.PublicKey
}

// RegistryAccessEntry matches Docker/Zot Bearer JWT access claim entries.
type RegistryAccessEntry struct {
	Type    string   `json:"type"`
	Name    string   `json:"name"`
	Actions []string `json:"actions"`
}

// RegistryTokenClaims represents the signed JWT claims issued by the platform token service.
type RegistryTokenClaims struct {
	Issuer    string                `json:"iss"`
	Subject   string                `json:"sub"`
	Audience  string                `json:"aud"`
	ExpiresAt int64                 `json:"exp"`
	NotBefore int64                 `json:"nbf"`
	IssuedAt  int64                 `json:"iat"`
	JWTID     string                `json:"jti"`
	Access    []RegistryAccessEntry `json:"access"`
}

// Allows reports whether the token claims grant action on repository fullPath.
func (c *RegistryTokenClaims) Allows(repoPath, action string) bool {
	if c == nil || repoPath == "" || action == "" {
		return false
	}
	for _, entry := range c.Access {
		if entry.Type != "repository" || entry.Name != repoPath {
			continue
		}
		for _, granted := range entry.Actions {
			if granted == action || granted == "*" {
				return true
			}
		}
	}
	return false
}

// RegistryTokenResult holds the serialized Bearer JWT response.
type RegistryTokenResult struct {
	Token       string                `json:"token"`
	AccessToken string                `json:"access_token"`
	ExpiresIn   int                   `json:"expires_in"`
	IssuedAt    time.Time             `json:"issued_at"`
	Claims      RegistryTokenClaims   `json:"-"`
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid"`
}

func computeEd25519KeyID(pub ed25519.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(der)
	return base64.RawURLEncoding.EncodeToString(sum[:16]), nil
}

// LoadOrInitRegistrySigningKey loads or atomically initializes the Ed25519 signing key
// at <dataDir>/keys/registry-token-signing.pem with strict 0600 permissions.
func LoadOrInitRegistrySigningKey(dataDir string) (*RegistrySigningKey, error) {
	if strings.TrimSpace(dataDir) == "" {
		return nil, fmt.Errorf("data directory is required")
	}
	keysDir := filepath.Join(dataDir, "keys")
	if err := os.MkdirAll(keysDir, 0700); err != nil {
		return nil, fmt.Errorf("cannot create registry keys directory: %w", err)
	}
	path := filepath.Join(keysDir, "registry-token-signing.pem")
	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}

	if key, err := loadRegistrySigningKeyFile(absPath); err == nil {
		return key, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("cannot generate Ed25519 key: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("cannot encode Ed25519 key: %w", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: der,
	})

	file, err := os.OpenFile(absPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if errors.Is(err, os.ErrExist) {
		return loadRegistrySigningKeyFile(absPath)
	}
	if err != nil {
		return nil, fmt.Errorf("cannot create registry signing key file: %w", err)
	}
	ok := false
	defer func() {
		_ = file.Close()
		if !ok {
			_ = os.Remove(absPath)
		}
	}()
	if _, err := file.Write(pemBytes); err != nil {
		return nil, err
	}
	if err := file.Sync(); err != nil {
		return nil, err
	}
	if err := file.Close(); err != nil {
		return nil, err
	}
	ok = true

	kid, err := computeEd25519KeyID(pub)
	if err != nil {
		return nil, err
	}
	return &RegistrySigningKey{
		KeyID:      kid,
		PrivateKey: priv,
		PublicKey:  pub,
	}, nil
}

func loadRegistrySigningKeyFile(absPath string) (*RegistrySigningKey, error) {
	fd, err := syscall.Open(absPath, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), absPath)
	defer file.Close()

	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() > 16384 {
		return nil, fmt.Errorf("registry signing key file must be a regular 0600 file")
	}
	if stat, ok := info.Sys().(*syscall.Stat_t); !ok || stat.Uid != uint32(os.Getuid()) {
		return nil, fmt.Errorf("registry signing key file must belong to running user")
	}
	raw, err := io.ReadAll(io.LimitReader(file, 16385))
	if err != nil || len(raw) > 16384 {
		return nil, fmt.Errorf("cannot read registry signing key file")
	}
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, fmt.Errorf("invalid registry signing key PEM")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("invalid registry signing key PKCS8: %w", err)
	}
	priv, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("registry signing key must be Ed25519")
	}
	pub := priv.Public().(ed25519.PublicKey)
	kid, err := computeEd25519KeyID(pub)
	if err != nil {
		return nil, err
	}
	return &RegistrySigningKey{
		KeyID:      kid,
		PrivateKey: priv,
		PublicKey:  pub,
	}, nil
}

// MarshalPublicKeyPEM serializes the Ed25519 public key in PKIX PEM format for Zot verification config.
func (k *RegistrySigningKey) MarshalPublicKeyPEM() ([]byte, error) {
	if k == nil || len(k.PublicKey) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid public key")
	}
	der, err := x509.MarshalPKIXPublicKey(k.PublicKey)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
}

// NormalizeOCIRepoPath validates an OCI repository path of the form <project_slug>/<repo_name...>.
func NormalizeOCIRepoPath(fullPath string) (projectSlug string, repoName string, err error) {
	if fullPath == "" || strings.TrimSpace(fullPath) != fullPath || strings.Contains(fullPath, "//") {
		return "", "", fmt.Errorf("invalid repository path")
	}
	segments := strings.Split(fullPath, "/")
	if len(segments) < 2 {
		return "", "", fmt.Errorf("repository path must include project and repository")
	}
	for _, seg := range segments {
		if !ociRepoPathSegmentRe.MatchString(seg) {
			return "", "", fmt.Errorf("invalid repository path segment")
		}
	}
	return segments[0], strings.Join(segments[1:], "/"), nil
}

// IssueRegistryToken mints an EdDSA Bearer JWT intersecting requestedScopes with the actor's
// effective project permissions (or anonymous public-only access when actor is nil).
func IssueRegistryToken(db *gorm.DB, signingKey *RegistrySigningKey, serviceAudience string, actor *domain.User, requestedScopes []string) (RegistryTokenResult, error) {
	if signingKey == nil || len(signingKey.PrivateKey) != ed25519.PrivateKeySize {
		return RegistryTokenResult{}, fmt.Errorf("registry signing key is not configured")
	}
	serviceAudience = strings.TrimSpace(serviceAudience)
	if serviceAudience == "" {
		return RegistryTokenResult{}, fmt.Errorf("service audience is required")
	}

	subject := "anonymous"
	if actor != nil {
		if actor.ID == "" || actor.Status != "active" {
			return RegistryTokenResult{}, ErrRegistryUnauthorized
		}
		if actor.Username != "" {
			subject = actor.Username
		} else {
			subject = actor.ID
		}
	}

	enforcer, err := NewEnforcer()
	if err != nil {
		return RegistryTokenResult{}, err
	}

	access := make([]RegistryAccessEntry, 0, len(requestedScopes))
	seenRepos := make(map[string]int)

	for _, rawScope := range requestedScopes {
		rawScope = strings.TrimSpace(rawScope)
		if rawScope == "" {
			continue
		}
		parts := strings.SplitN(rawScope, ":", 3)
		if len(parts) != 3 || parts[0] != "repository" {
			continue
		}
		repoPath := parts[1]
		projectSlug, repoName, err := NormalizeOCIRepoPath(repoPath)
		if err != nil {
			continue
		}
		reqActions := parseScopeActions(parts[2])
		if len(reqActions) == 0 {
			continue
		}

		var project domain.Project
		if db.First(&project, "slug = ?", projectSlug).Error != nil {
			continue
		}
		var repo domain.RegistryRepository
		if db.First(&repo, "project_id = ? AND name = ?", project.ID, repoName).Error != nil {
			continue
		}

		canPull := repo.Visibility == "public"
		canPush := false
		canWildcard := false

		if actor != nil {
			if repo.Visibility == "internal" {
				canPull = true
			}
			if Allowed(db, enforcer, *actor, project.ID, "read") {
				canPull = true
			}
			if Allowed(db, enforcer, *actor, project.ID, "repo:write") || Allowed(db, enforcer, *actor, project.ID, "pipeline:manage") {
				canPull = true
				canPush = true
			}
			if Allowed(db, enforcer, *actor, project.ID, "repo:protect") {
				canPull = true
				canPush = true
				canWildcard = true
			}
		}

		granted := intersectRegistryActions(reqActions, canPull, canPush, canWildcard)
		if len(granted) == 0 {
			continue
		}
		if idx, ok := seenRepos[repo.FullPath]; ok {
			access[idx].Actions = mergeRegistryActions(access[idx].Actions, granted)
		} else {
			seenRepos[repo.FullPath] = len(access)
			access = append(access, RegistryAccessEntry{
				Type:    "repository",
				Name:    repo.FullPath,
				Actions: granted,
			})
		}
	}

	now := time.Now().UTC()
	claims := RegistryTokenClaims{
		Issuer:    RegistryTokenIssuer,
		Subject:   subject,
		Audience:  serviceAudience,
		ExpiresAt: now.Add(RegistryTokenTTL).Unix(),
		NotBefore: now.Unix(),
		IssuedAt:  now.Unix(),
		JWTID:     uuid.NewString(),
		Access:    access,
	}

	hdrBytes, err := json.Marshal(jwtHeader{
		Alg: "EdDSA",
		Typ: "JWT",
		Kid: signingKey.KeyID,
	})
	if err != nil {
		return RegistryTokenResult{}, err
	}
	claimsBytes, err := json.Marshal(claims)
	if err != nil {
		return RegistryTokenResult{}, err
	}

	signingInput := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." + base64.RawURLEncoding.EncodeToString(claimsBytes)
	sig := ed25519.Sign(signingKey.PrivateKey, []byte(signingInput))
	token := signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)

	return RegistryTokenResult{
		Token:       token,
		AccessToken: token,
		ExpiresIn:   int(RegistryTokenTTL.Seconds()),
		IssuedAt:    now,
		Claims:      claims,
	}, nil
}

// VerifyRegistryToken verifies an EdDSA Bearer JWT signature, audience, and validity window.
func VerifyRegistryToken(pubKey ed25519.PublicKey, serviceAudience, tokenStr string) (*RegistryTokenClaims, error) {
	if len(pubKey) != ed25519.PublicKeySize || strings.TrimSpace(serviceAudience) == "" || tokenStr == "" {
		return nil, ErrRegistryTokenInvalid
	}
	parts := strings.Split(tokenStr, ".")
	if len(parts) != 3 {
		return nil, ErrRegistryTokenInvalid
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, ErrRegistryTokenInvalid
	}
	var hdr jwtHeader
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil || hdr.Alg != "EdDSA" || (hdr.Typ != "" && hdr.Typ != "JWT") {
		return nil, ErrRegistryTokenInvalid
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return nil, ErrRegistryTokenInvalid
	}
	signingInput := parts[0] + "." + parts[1]
	if !ed25519.Verify(pubKey, []byte(signingInput), sigBytes) {
		return nil, ErrRegistryTokenInvalid
	}
	claimsBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, ErrRegistryTokenInvalid
	}
	var claims RegistryTokenClaims
	if err := json.Unmarshal(claimsBytes, &claims); err != nil {
		return nil, ErrRegistryTokenInvalid
	}
	if claims.Issuer != RegistryTokenIssuer || claims.Audience != serviceAudience {
		return nil, ErrRegistryTokenInvalid
	}
	now := time.Now().UTC().Unix()
	if claims.ExpiresAt <= now || claims.NotBefore > now {
		return nil, ErrRegistryTokenInvalid
	}
	return &claims, nil
}

func parseScopeActions(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	seen := make(map[string]struct{}, len(parts))
	for _, p := range parts {
		act := strings.TrimSpace(p)
		switch act {
		case "pull", "push", "delete", "*":
			if _, ok := seen[act]; !ok {
				seen[act] = struct{}{}
				out = append(out, act)
			}
		}
	}
	return out
}

func intersectRegistryActions(requested []string, canPull, canPush, canWildcard bool) []string {
	out := make([]string, 0, len(requested))
	seen := make(map[string]struct{}, len(requested))
	add := func(a string) {
		if _, ok := seen[a]; !ok {
			seen[a] = struct{}{}
			out = append(out, a)
		}
	}
	for _, act := range requested {
		switch act {
		case "pull":
			if canPull {
				add("pull")
			}
		case "push":
			if canPush {
				add("push")
			}
		case "delete":
			if canWildcard {
				add("delete")
			}
		case "*":
			if canWildcard {
				add("*")
			}
		}
	}
	return out
}

func mergeRegistryActions(existing, added []string) []string {
	seen := make(map[string]struct{}, len(existing)+len(added))
	out := make([]string, 0, len(existing)+len(added))
	for _, a := range existing {
		if _, ok := seen[a]; !ok {
			seen[a] = struct{}{}
			out = append(out, a)
		}
	}
	for _, a := range added {
		if _, ok := seen[a]; !ok {
			seen[a] = struct{}{}
			out = append(out, a)
		}
	}
	return out
}
