package application

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
	"saillet/internal/domain"
)

var (
	ErrOIDCInvalidConfig    = errors.New("invalid oidc provider configuration")
	ErrOIDCProviderDisabled = errors.New("oidc provider not found or disabled")
	ErrOIDCInvalidState     = errors.New("oidc state is invalid, expired, or already used")
	ErrOIDCTokenExchange    = errors.New("oidc token exchange failed")
	ErrOIDCInvalidToken     = errors.New("oidc id_token verification failed")
	ErrOIDCIdentityUnbound  = errors.New("oidc identity is not bound to an active user")
)

type oidcConfig struct {
	allowInsecureLoopback bool
}

// OIDCOption configures optional OIDC validation behavior (such as test-only loopback HTTP).
type OIDCOption func(*oidcConfig)

// AllowInsecureLoopbackOIDC permits http://localhost and http://127.0.0.1 OIDC endpoints in unit tests.
func AllowInsecureLoopbackOIDC() OIDCOption {
	return func(c *oidcConfig) {
		c.allowInsecureLoopback = true
	}
}

func resolveOIDCOptions(opts ...OIDCOption) oidcConfig {
	var cfg oidcConfig
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return cfg
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

func isForbiddenMetadataOrLinkLocal(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" || h == "metadata" || h == "metadata.google.internal" || strings.HasSuffix(h, ".internal") {
		return true
	}
	ip := net.ParseIP(h)
	if ip == nil {
		return false
	}
	if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	// Alibaba Cloud metadata IP (100.100.100.200) and AWS IPv6 metadata (fd00:ec2::254).
	if ip.Equal(net.ParseIP("100.100.100.200")) || ip.Equal(net.ParseIP("fd00:ec2::254")) {
		return true
	}
	return false
}

// ValidateOIDCEndpointURL enforces HTTPS and blocks link-local/metadata addresses.
func ValidateOIDCEndpointURL(rawURL string, allowQuery bool, opts ...OIDCOption) (*url.URL, error) {
	if rawURL == "" || strings.TrimSpace(rawURL) != rawURL {
		return nil, fmt.Errorf("%w: empty or whitespace url", ErrOIDCInvalidConfig)
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme == "" || u.Host == "" || u.User != nil || u.Fragment != "" {
		return nil, fmt.Errorf("%w: malformed url", ErrOIDCInvalidConfig)
	}
	if !allowQuery && u.RawQuery != "" {
		return nil, fmt.Errorf("%w: query parameters not allowed", ErrOIDCInvalidConfig)
	}
	host := u.Hostname()
	if host == "" || isForbiddenMetadataOrLinkLocal(host) {
		return nil, fmt.Errorf("%w: forbidden endpoint host", ErrOIDCInvalidConfig)
	}
	cfg := resolveOIDCOptions(opts...)
	scheme := strings.ToLower(u.Scheme)
	if cfg.allowInsecureLoopback {
		if scheme != "https" && (scheme != "http" || !isLoopbackHost(host)) {
			return nil, fmt.Errorf("%w: requires https or loopback http", ErrOIDCInvalidConfig)
		}
		return u, nil
	}
	if scheme != "https" {
		return nil, fmt.Errorf("%w: https required", ErrOIDCInvalidConfig)
	}
	if isLoopbackHost(host) {
		return nil, fmt.Errorf("%w: loopback host not allowed in production", ErrOIDCInvalidConfig)
	}
	return u, nil
}

func validateOIDCRedirectURI(rawURI string) (*url.URL, error) {
	if rawURI == "" || strings.TrimSpace(rawURI) != rawURI {
		return nil, fmt.Errorf("%w: invalid redirect_uri", ErrOIDCInvalidConfig)
	}
	u, err := url.Parse(rawURI)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		return nil, fmt.Errorf("%w: invalid redirect_uri", ErrOIDCInvalidConfig)
	}
	host := u.Hostname()
	if isForbiddenMetadataOrLinkLocal(host) {
		return nil, fmt.Errorf("%w: forbidden redirect host", ErrOIDCInvalidConfig)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme == "https" {
		return u, nil
	}
	if scheme == "http" && isLoopbackHost(host) {
		return u, nil
	}
	return nil, fmt.Errorf("%w: redirect_uri must use https or loopback http", ErrOIDCInvalidConfig)
}

// CreateOIDCProviderInput holds parameters for registering an OIDC provider.
type CreateOIDCProviderInput struct {
	Name         string `json:"name"`
	Issuer       string `json:"issuer"`
	AuthURL      string `json:"auth_url"`
	TokenURL     string `json:"token_url"`
	JWKSURL      string `json:"jwks_url"`
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret,omitempty"`
	Scopes       string `json:"scopes,omitempty"`
	Status       string `json:"status,omitempty"`
}

// CreateOIDCProvider validates and persists an OIDC provider, encrypting any client_secret.
func CreateOIDCProvider(tx *gorm.DB, keyring *SecretKeyring, in CreateOIDCProviderInput, opts ...OIDCOption) (domain.OIDCProvider, error) {
	name := strings.TrimSpace(in.Name)
	clientID := strings.TrimSpace(in.ClientID)
	if name == "" || len(name) > 100 || clientID == "" || len(clientID) > 256 {
		return domain.OIDCProvider{}, fmt.Errorf("%w: invalid name or client_id", ErrOIDCInvalidConfig)
	}
	if _, err := ValidateOIDCEndpointURL(in.Issuer, false, opts...); err != nil {
		return domain.OIDCProvider{}, err
	}
	if _, err := ValidateOIDCEndpointURL(in.AuthURL, true, opts...); err != nil {
		return domain.OIDCProvider{}, err
	}
	if _, err := ValidateOIDCEndpointURL(in.TokenURL, false, opts...); err != nil {
		return domain.OIDCProvider{}, err
	}
	if _, err := ValidateOIDCEndpointURL(in.JWKSURL, true, opts...); err != nil {
		return domain.OIDCProvider{}, err
	}
	scopes := strings.TrimSpace(in.Scopes)
	if scopes == "" {
		scopes = "openid profile email"
	}
	status := strings.TrimSpace(in.Status)
	if status == "" {
		status = "active"
	}
	if status != "active" && status != "disabled" {
		return domain.OIDCProvider{}, fmt.Errorf("%w: invalid status", ErrOIDCInvalidConfig)
	}

	now := time.Now().UTC()
	provider := domain.OIDCProvider{
		ID:        uuid.NewString(),
		Name:      name,
		Issuer:    in.Issuer,
		AuthURL:   in.AuthURL,
		TokenURL:  in.TokenURL,
		JWKSURL:   in.JWKSURL,
		ClientID:  clientID,
		Scopes:    scopes,
		Status:    status,
		Revision:  1,
		CreatedAt: now,
		UpdatedAt: now,
	}

	if in.ClientSecret != "" {
		if keyring == nil {
			return domain.OIDCProvider{}, ErrSecretUnavailable
		}
		env, err := keyring.Seal("system", provider.ID, "oidc.client_secret", provider.Revision, SecretValue{
			Username: provider.ClientID,
			Secret:   in.ClientSecret,
		})
		if err != nil {
			return domain.OIDCProvider{}, err
		}
		provider.SecretKeyVersion = env.KeyVersion
		provider.SecretNonce = env.Nonce
		provider.SecretCiphertext = env.Ciphertext
	}

	if err := tx.Create(&provider).Error; err != nil {
		return domain.OIDCProvider{}, err
	}
	return provider, nil
}

// BindOIDCIdentity explicitly binds an external OIDC (provider, subject) to an existing local active user.
func BindOIDCIdentity(tx *gorm.DB, providerID, subject, userID string) (domain.OIDCIdentity, error) {
	subject = strings.TrimSpace(subject)
	if providerID == "" || subject == "" || len(subject) > 256 || userID == "" {
		return domain.OIDCIdentity{}, fmt.Errorf("%w: invalid binding parameters", ErrOIDCInvalidConfig)
	}
	var provider domain.OIDCProvider
	if err := tx.First(&provider, "id = ? AND status = ?", providerID, "active").Error; err != nil {
		return domain.OIDCIdentity{}, ErrOIDCProviderDisabled
	}
	var u domain.User
	if err := tx.First(&u, "id = ? AND status = ?", userID, "active").Error; err != nil {
		return domain.OIDCIdentity{}, fmt.Errorf("%w: active user not found", ErrOIDCIdentityUnbound)
	}
	id := domain.OIDCIdentity{
		ID:         uuid.NewString(),
		ProviderID: provider.ID,
		Issuer:     provider.Issuer,
		Subject:    subject,
		UserID:     u.ID,
		CreatedAt:  time.Now().UTC(),
	}
	if err := tx.Create(&id).Error; err != nil {
		return domain.OIDCIdentity{}, err
	}
	return id, nil
}

func pkceS256Challenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// StartOIDCLogin generates state, nonce, and PKCE S256 verifier, persists hashed state, and returns the authorization URL.
func StartOIDCLogin(tx *gorm.DB, providerID, redirectURI string, opts ...OIDCOption) (string, error) {
	var provider domain.OIDCProvider
	if err := tx.First(&provider, "id = ? AND status = ?", providerID, "active").Error; err != nil {
		return "", ErrOIDCProviderDisabled
	}
	authURL, err := ValidateOIDCEndpointURL(provider.AuthURL, true, opts...)
	if err != nil {
		return "", err
	}
	if _, err := validateOIDCRedirectURI(redirectURI); err != nil {
		return "", err
	}

	state := Token()
	nonce := Token()
	verifier := Token()
	now := time.Now().UTC()

	st := domain.OIDCState{
		ID:           uuid.NewString(),
		ProviderID:   provider.ID,
		StateHash:    Hash(state),
		NonceHash:    Hash(nonce),
		CodeVerifier: verifier,
		RedirectURI:  redirectURI,
		ExpiresAt:    now.Add(10 * time.Minute),
		CreatedAt:    now,
	}
	if err := tx.Create(&st).Error; err != nil {
		return "", err
	}

	q := authURL.Query()
	q.Set("response_type", "code")
	q.Set("client_id", provider.ClientID)
	q.Set("redirect_uri", redirectURI)
	q.Set("scope", provider.Scopes)
	q.Set("state", state)
	q.Set("nonce", nonce)
	q.Set("code_challenge", pkceS256Challenge(verifier))
	q.Set("code_challenge_method", "S256")
	authURL.RawQuery = q.Encode()
	return authURL.String(), nil
}

func safeOIDCHTTPClient(base *http.Client, opts ...OIDCOption) *http.Client {
	if base != nil {
		return base
	}
	return &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return errors.New("too many redirects")
			}
			_, err := ValidateOIDCEndpointURL(req.URL.String(), true, opts...)
			return err
		},
	}
}

// CompleteOIDCCallback atomically consumes state, exchanges the authorization code, verifies the ID token via JWKS,
// and resolves the bound active local User without auto-creating or escalating roles.
func CompleteOIDCCallback(ctx context.Context, db *gorm.DB, keyring *SecretKeyring, providerID, state, code string, httpClient *http.Client, opts ...OIDCOption) (domain.User, error) {
	if providerID == "" || state == "" || code == "" {
		return domain.User{}, ErrOIDCInvalidState
	}
	var provider domain.OIDCProvider
	if err := db.First(&provider, "id = ? AND status = ?", providerID, "active").Error; err != nil {
		return domain.User{}, ErrOIDCProviderDisabled
	}
	if _, err := ValidateOIDCEndpointURL(provider.Issuer, false, opts...); err != nil {
		return domain.User{}, err
	}
	if _, err := ValidateOIDCEndpointURL(provider.TokenURL, false, opts...); err != nil {
		return domain.User{}, err
	}
	if _, err := ValidateOIDCEndpointURL(provider.JWKSURL, true, opts...); err != nil {
		return domain.User{}, err
	}

	now := time.Now().UTC()
	stateHash := Hash(state)
	res := db.Model(&domain.OIDCState{}).
		Where("provider_id = ? AND state_hash = ? AND used_at IS NULL AND expires_at > ?", provider.ID, stateHash, now).
		Update("used_at", now)
	if res.Error != nil || res.RowsAffected != 1 {
		return domain.User{}, ErrOIDCInvalidState
	}

	var st domain.OIDCState
	if err := db.First(&st, "provider_id = ? AND state_hash = ?", provider.ID, stateHash).Error; err != nil {
		return domain.User{}, ErrOIDCInvalidState
	}

	var clientSecret string
	if provider.SecretKeyVersion != "" {
		if keyring == nil {
			return domain.User{}, ErrSecretUnavailable
		}
		val, err := keyring.Open("system", provider.ID, "oidc.client_secret", provider.Revision, SecretEnvelope{
			KeyVersion: provider.SecretKeyVersion,
			Nonce:      provider.SecretNonce,
			Ciphertext: provider.SecretCiphertext,
		})
		if err != nil {
			return domain.User{}, err
		}
		clientSecret = val.Secret
	}

	client := safeOIDCHTTPClient(httpClient, opts...)
	idToken, err := exchangeOIDCCode(ctx, client, provider, st, code, clientSecret)
	if err != nil {
		return domain.User{}, err
	}

	jwks, err := fetchOIDCJWKS(ctx, client, provider.JWKSURL)
	if err != nil {
		return domain.User{}, err
	}

	claims, err := verifyOIDCIDToken(idToken, provider, st.NonceHash, jwks, time.Now().UTC())
	if err != nil {
		return domain.User{}, err
	}

	var identity domain.OIDCIdentity
	if err := db.First(&identity, "provider_id = ? AND issuer = ? AND subject = ?", provider.ID, provider.Issuer, claims.Subject).Error; err != nil {
		return domain.User{}, ErrOIDCIdentityUnbound
	}

	var u domain.User
	if err := db.First(&u, "id = ?", identity.UserID).Error; err != nil {
		return domain.User{}, ErrOIDCIdentityUnbound
	}
	if u.Status != "active" || u.MustChangePassword {
		return domain.User{}, ErrOIDCIdentityUnbound
	}
	return u, nil
}

func exchangeOIDCCode(ctx context.Context, client *http.Client, provider domain.OIDCProvider, st domain.OIDCState, code, clientSecret string) (string, error) {
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", st.RedirectURI)
	form.Set("client_id", provider.ClientID)
	form.Set("code_verifier", st.CodeVerifier)
	if clientSecret != "" {
		form.Set("client_secret", clientSecret)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, provider.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrOIDCTokenExchange, err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrOIDCTokenExchange, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil || resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%w: status %d", ErrOIDCTokenExchange, resp.StatusCode)
	}
	var tokenResp struct {
		IDToken string `json:"id_token"`
	}
	if err := json.Unmarshal(body, &tokenResp); err != nil || tokenResp.IDToken == "" {
		return "", fmt.Errorf("%w: missing id_token", ErrOIDCTokenExchange)
	}
	return tokenResp.IDToken, nil
}

type jwkKey struct {
	Kty string `json:"kty"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Crv string `json:"crv"`
	N   string `json:"n"`
	E   string `json:"e"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

type jwksDoc struct {
	Keys []jwkKey `json:"keys"`
}

func fetchOIDCJWKS(ctx context.Context, client *http.Client, jwksURL string) (jwksDoc, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURL, nil)
	if err != nil {
		return jwksDoc{}, fmt.Errorf("%w: jwks request failed", ErrOIDCInvalidToken)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return jwksDoc{}, fmt.Errorf("%w: jwks fetch failed", ErrOIDCInvalidToken)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil || resp.StatusCode != http.StatusOK {
		return jwksDoc{}, fmt.Errorf("%w: jwks status %d", ErrOIDCInvalidToken, resp.StatusCode)
	}
	var doc jwksDoc
	if err := json.Unmarshal(body, &doc); err != nil || len(doc.Keys) == 0 {
		return jwksDoc{}, fmt.Errorf("%w: invalid jwks", ErrOIDCInvalidToken)
	}
	return doc, nil
}

type oidcIDTokenClaims struct {
	Issuer    string
	Subject   string
	Audiences []string
	Azp       string
	Exp       int64
	HasExp    bool
	Nbf       int64
	HasNbf    bool
	Nonce     string
}

func parseAudience(raw json.RawMessage) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	var single string
	if err := json.Unmarshal(raw, &single); err == nil {
		return []string{single}, nil
	}
	var multi []string
	if err := json.Unmarshal(raw, &multi); err == nil {
		return multi, nil
	}
	return nil, errors.New("invalid aud claim")
}

func verifyOIDCIDToken(token string, provider domain.OIDCProvider, expectedNonceHash string, jwks jwksDoc, now time.Time) (oidcIDTokenClaims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return oidcIDTokenClaims{}, fmt.Errorf("%w: malformed jwt", ErrOIDCInvalidToken)
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return oidcIDTokenClaims{}, fmt.Errorf("%w: invalid header", ErrOIDCInvalidToken)
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
		Typ string `json:"typ"`
	}
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return oidcIDTokenClaims{}, fmt.Errorf("%w: invalid header json", ErrOIDCInvalidToken)
	}
	if header.Alg != "RS256" && header.Alg != "ES256" && header.Alg != "EdDSA" {
		return oidcIDTokenClaims{}, fmt.Errorf("%w: unsupported alg %q", ErrOIDCInvalidToken, header.Alg)
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sigBytes) == 0 {
		return oidcIDTokenClaims{}, fmt.Errorf("%w: invalid signature encoding", ErrOIDCInvalidToken)
	}

	signingInput := []byte(parts[0] + "." + parts[1])
	verified := false
	for _, k := range jwks.Keys {
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		if header.Kid != "" && k.Kid != header.Kid {
			continue
		}
		if k.Alg != "" && k.Alg != header.Alg {
			continue
		}
		if verifyJWKSignature(header.Alg, k, signingInput, sigBytes) {
			verified = true
			break
		}
	}
	if !verified {
		return oidcIDTokenClaims{}, fmt.Errorf("%w: signature verification failed", ErrOIDCInvalidToken)
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return oidcIDTokenClaims{}, fmt.Errorf("%w: invalid payload", ErrOIDCInvalidToken)
	}
	var rawClaims struct {
		Iss   string          `json:"iss"`
		Sub   string          `json:"sub"`
		Aud   json.RawMessage `json:"aud"`
		Azp   string          `json:"azp"`
		Exp   *float64        `json:"exp"`
		Nbf   *float64        `json:"nbf"`
		Nonce string          `json:"nonce"`
	}
	if err := json.Unmarshal(payloadBytes, &rawClaims); err != nil {
		return oidcIDTokenClaims{}, fmt.Errorf("%w: invalid claims json", ErrOIDCInvalidToken)
	}
	audiences, err := parseAudience(rawClaims.Aud)
	if err != nil {
		return oidcIDTokenClaims{}, fmt.Errorf("%w: invalid aud", ErrOIDCInvalidToken)
	}

	claims := oidcIDTokenClaims{
		Issuer:    rawClaims.Iss,
		Subject:   rawClaims.Sub,
		Audiences: audiences,
		Azp:       rawClaims.Azp,
		Nonce:     rawClaims.Nonce,
	}
	if rawClaims.Exp != nil {
		claims.HasExp = true
		claims.Exp = int64(*rawClaims.Exp)
	}
	if rawClaims.Nbf != nil {
		claims.HasNbf = true
		claims.Nbf = int64(*rawClaims.Nbf)
	}

	if claims.Issuer != provider.Issuer || claims.Subject == "" {
		return oidcIDTokenClaims{}, fmt.Errorf("%w: issuer or subject mismatch", ErrOIDCInvalidToken)
	}
	audMatched := false
	for _, a := range claims.Audiences {
		if a == provider.ClientID {
			audMatched = true
			break
		}
	}
	if !audMatched {
		return oidcIDTokenClaims{}, fmt.Errorf("%w: audience mismatch", ErrOIDCInvalidToken)
	}
	if len(claims.Audiences) > 1 && claims.Azp != "" && claims.Azp != provider.ClientID {
		return oidcIDTokenClaims{}, fmt.Errorf("%w: azp mismatch", ErrOIDCInvalidToken)
	}
	nowUnix := now.Unix()
	if !claims.HasExp || claims.Exp <= nowUnix {
		return oidcIDTokenClaims{}, fmt.Errorf("%w: token expired", ErrOIDCInvalidToken)
	}
	if claims.HasNbf && claims.Nbf > nowUnix {
		return oidcIDTokenClaims{}, fmt.Errorf("%w: token not yet valid", ErrOIDCInvalidToken)
	}
	if claims.Nonce == "" || subtle.ConstantTimeCompare([]byte(Hash(claims.Nonce)), []byte(expectedNonceHash)) != 1 {
		return oidcIDTokenClaims{}, fmt.Errorf("%w: nonce mismatch", ErrOIDCInvalidToken)
	}
	return claims, nil
}

func verifyJWKSignature(alg string, k jwkKey, signingInput, sig []byte) bool {
	switch alg {
	case "RS256":
		if k.Kty != "RSA" || k.N == "" || k.E == "" {
			return false
		}
		nBytes, err1 := base64.RawURLEncoding.DecodeString(k.N)
		eBytes, err2 := base64.RawURLEncoding.DecodeString(k.E)
		if err1 != nil || err2 != nil || len(nBytes) == 0 || len(eBytes) == 0 || len(eBytes) > 8 {
			return false
		}
		n := new(big.Int).SetBytes(nBytes)
		if n.BitLen() < 2048 {
			return false
		}
		eVal := 0
		for _, b := range eBytes {
			eVal = (eVal << 8) | int(b)
		}
		if eVal < 3 {
			return false
		}
		pub := &rsa.PublicKey{N: n, E: eVal}
		sum := sha256.Sum256(signingInput)
		return rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig) == nil

	case "ES256":
		if k.Kty != "EC" || k.Crv != "P-256" || k.X == "" || k.Y == "" || len(sig) != 64 {
			return false
		}
		xBytes, err1 := base64.RawURLEncoding.DecodeString(k.X)
		yBytes, err2 := base64.RawURLEncoding.DecodeString(k.Y)
		if err1 != nil || err2 != nil || len(xBytes) == 0 || len(yBytes) == 0 {
			return false
		}
		x := new(big.Int).SetBytes(xBytes)
		y := new(big.Int).SetBytes(yBytes)
		curve := elliptic.P256()
		if !curve.IsOnCurve(x, y) {
			return false
		}
		pub := &ecdsa.PublicKey{Curve: curve, X: x, Y: y}
		r := new(big.Int).SetBytes(sig[:32])
		s := new(big.Int).SetBytes(sig[32:])
		sum := sha256.Sum256(signingInput)
		return ecdsa.Verify(pub, sum[:], r, s)

	case "EdDSA":
		if k.Kty != "OKP" || k.Crv != "Ed25519" || k.X == "" {
			return false
		}
		xBytes, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil || len(xBytes) != ed25519.PublicKeySize {
			return false
		}
		return ed25519.Verify(ed25519.PublicKey(xBytes), signingInput, sig)
	}
	return false
}
