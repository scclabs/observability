/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

// Package gateway implements the stateless, namespace-isolated VictoriaMetrics
// tenant query gateway. It remains pure Go standard library so it can be tested
// without Kubernetes clients; K8s MetricsTenant watch and TokenReview adapters
// live in subpackage k8sstore.
package gateway

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	UserTokenPrefix    = "obs_u_"
	GrafanaTokenPrefix = "obs_g_"
	sha256Prefix       = "sha256:"

	defaultJWKSRefreshInterval = 5 * time.Minute
	minJWKSRefreshGap          = 10 * time.Second
	maxAuthCacheEntries        = 4096
	negativeCacheTTL           = 5 * time.Second
	jwtClockSkewSeconds        = 30

	msgInvalidOrExpiredCred = "invalid or expired credential"
)

// HashEntry represents one SHA-256 credential digest with optional rotation expiry.
type HashEntry struct {
	Hash      string
	ExpiresAt time.Time
}

// TenantRecord holds the non-sensitive credential digests projected from a MetricsTenant CR.
type TenantRecord struct {
	Suspended             bool
	UserCredentialHashes  []HashEntry
	GrafanaCredentialHash string
}

// TenantStore looks up MetricsTenant credential digests in memory.
type TenantStore interface {
	LookupTenant(namespace string) (TenantRecord, bool)
	HasSynced() bool
}

// TokenReviewer validates a Kubernetes ServiceAccount token via TokenReview.
type TokenReviewer interface {
	ReviewServiceAccount(ctx context.Context, token string) (namespace, serviceAccount string, err error)
}

// HashToken returns the canonical "sha256:<64hex>" digest stored in MetricsTenant.status.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return sha256Prefix + hex.EncodeToString(sum[:])
}

// AuthConfig configures multi-source authentication for observability-gateway.
type AuthConfig struct {
	// Store provides in-memory MetricsTenant credential hash lookups (CRD-native mode).
	Store TenantStore
	// Reviewer optionally validates in-cluster Kubernetes ServiceAccount tokens.
	Reviewer TokenReviewer
	// KubeportURL optionally enables kp-apiserver /v1/auth/verify and Ed25519 STS JWKS.
	KubeportURL string
	// ExpectedAudience is the required aud claim for KubePort STS JWTs (default "metrics").
	ExpectedAudience string
	// RequiredScope is the required scope for KubePort STS JWTs and kp_* API keys (default "metrics:read").
	RequiredScope string
	// CacheTTL bounds positive cache lifetime for /v1/auth/verify and TokenReview (default 30s).
	CacheTTL time.Duration
	// HTTPClient optionally overrides the HTTP client used to call kp-apiserver.
	HTTPClient *http.Client
	// Now optionally overrides the clock for tests.
	Now func() time.Time
}

// Identity is the verified caller identity returned by Authenticator.
type Identity struct {
	User      string
	Namespace string
	Kind      string // "crd-user", "crd-grafana", "k8s-sa", "sts-jwt", or "credential"
}

// AuthError distinguishes 401 Unauthenticated, 403 Forbidden, and 404 NotFound.
type AuthError struct {
	Status  int
	Message string
}

func (e *AuthError) Error() string { return e.Message }

// ExtractedCredential holds credentials parsed from HTTP request headers.
type ExtractedCredential struct {
	BasicUser string
	Token     string
	IsBasic   bool
}

// Authenticator verifies CRD-native tokens, K8s ServiceAccount tokens, and optional KubePort tokens.
type Authenticator struct {
	store         TenantStore
	reviewer      TokenReviewer
	kubeportURL   string
	expectedAud   string
	requiredScope string
	cacheTTL      time.Duration
	client        *http.Client
	now           func() time.Time

	jwksMu          sync.RWMutex
	jwksKeys        map[string]ed25519.PublicKey
	jwksFetchedAt   time.Time
	jwksLastRefresh time.Time

	cacheMu sync.Mutex
	cache   map[string]cachedAuth
}

type cachedAuth struct {
	id        Identity
	err       *AuthError
	expiresAt time.Time
}

// NewAuthenticator builds a multi-source Authenticator; at least one auth backend must be enabled.
func NewAuthenticator(cfg AuthConfig) (*Authenticator, error) {
	kpBase := strings.TrimRight(strings.TrimSpace(cfg.KubeportURL), "/")
	if cfg.Store == nil && cfg.Reviewer == nil && kpBase == "" {
		return nil, errors.New("gateway: at least one auth source (Store, Reviewer, or KubeportURL) must be configured")
	}
	aud := strings.TrimSpace(cfg.ExpectedAudience)
	if aud == "" {
		aud = "metrics"
	}
	scope := strings.TrimSpace(cfg.RequiredScope)
	if scope == "" {
		scope = "metrics:read"
	}
	ttl := cfg.CacheTTL
	if ttl <= 0 {
		ttl = 30 * time.Second
	}
	cl := cfg.HTTPClient
	if cl == nil {
		cl = &http.Client{Timeout: 5 * time.Second}
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &Authenticator{
		store:         cfg.Store,
		reviewer:      cfg.Reviewer,
		kubeportURL:   kpBase,
		expectedAud:   aud,
		requiredScope: scope,
		cacheTTL:      ttl,
		client:        cl,
		now:           nowFn,
		jwksKeys:      map[string]ed25519.PublicKey{},
		cache:         map[string]cachedAuth{},
	}, nil
}

// Ready reports whether backing Informer caches have completed initial sync.
func (a *Authenticator) Ready() bool {
	if a.store != nil && !a.store.HasSynced() {
		return false
	}
	return true
}

// Authenticate validates cred for the requested namespace pathNS.
func (a *Authenticator) Authenticate(ctx context.Context, cred ExtractedCredential, pathNS string) (Identity, error) {
	token := strings.TrimSpace(cred.Token)
	if token == "" {
		return Identity{}, &AuthError{Status: http.StatusUnauthorized, Message: "missing Basic auth, Bearer token, or X-Api-Key"}
	}
	if pathNS == "" {
		return Identity{}, &AuthError{Status: http.StatusBadRequest, Message: "namespace path segment is required"}
	}
	if cred.IsBasic && cred.BasicUser != "" &&
		cred.BasicUser != pathNS && cred.BasicUser != "metrics" && cred.BasicUser != "prometheus" {
		return Identity{}, &AuthError{Status: http.StatusForbidden, Message: "Basic auth username does not match requested namespace"}
	}

	switch {
	case strings.HasPrefix(token, UserTokenPrefix), strings.HasPrefix(token, GrafanaTokenPrefix):
		return a.verifyCRDToken(token, pathNS)
	case strings.HasPrefix(token, "kp_"):
		if a.kubeportURL == "" {
			return Identity{}, &AuthError{Status: http.StatusUnauthorized, Message: "KubePort API key authentication is not enabled"}
		}
		return a.verifyKubeportCredential(ctx, token, pathNS)
	case strings.Count(token, ".") == 2:
		return a.verifyJWT(ctx, token, pathNS)
	default:
		if a.kubeportURL != "" {
			return a.verifyKubeportCredential(ctx, token, pathNS)
		}
		return Identity{}, &AuthError{Status: http.StatusUnauthorized, Message: "unrecognized credential format"}
	}
}

func (a *Authenticator) verifyCRDToken(token, pathNS string) (Identity, error) {
	if a.store == nil {
		return Identity{}, &AuthError{Status: http.StatusUnauthorized, Message: "CRD credential authentication is not enabled"}
	}
	rec, exists := a.store.LookupTenant(pathNS)
	if !exists {
		return Identity{}, &AuthError{Status: http.StatusUnauthorized, Message: msgInvalidOrExpiredCred}
	}
	if rec.Suspended {
		return Identity{}, &AuthError{Status: http.StatusForbidden, Message: fmt.Sprintf("metrics access for namespace %q is suspended", pathNS)}
	}

	gotHash := []byte(HashToken(token))
	now := a.now()

	if strings.HasPrefix(token, GrafanaTokenPrefix) {
		want := []byte(rec.GrafanaCredentialHash)
		if len(want) > 0 && subtle.ConstantTimeCompare(gotHash, want) == 1 {
			return Identity{User: "grafana@" + pathNS, Namespace: pathNS, Kind: "crd-grafana"}, nil
		}
		return Identity{}, &AuthError{Status: http.StatusUnauthorized, Message: "invalid managed Grafana credential"}
	}

	matched := false
	for _, entry := range rec.UserCredentialHashes {
		if !entry.ExpiresAt.IsZero() && !now.Before(entry.ExpiresAt) {
			continue
		}
		want := []byte(entry.Hash)
		if len(want) > 0 && subtle.ConstantTimeCompare(gotHash, want) == 1 {
			matched = true
		}
	}
	if !matched {
		return Identity{}, &AuthError{Status: http.StatusUnauthorized, Message: msgInvalidOrExpiredCred}
	}
	return Identity{User: "tenant@" + pathNS, Namespace: pathNS, Kind: "crd-user"}, nil
}

func (a *Authenticator) verifyJWT(ctx context.Context, token, pathNS string) (Identity, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return Identity{}, &AuthError{Status: http.StatusUnauthorized, Message: "malformed JWT"}
	}
	hdrRaw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return Identity{}, &AuthError{Status: http.StatusUnauthorized, Message: "invalid JWT header"}
	}
	var hdr struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(hdrRaw, &hdr); err != nil {
		return Identity{}, &AuthError{Status: http.StatusUnauthorized, Message: "invalid JWT header JSON"}
	}

	if hdr.Alg == "EdDSA" && a.kubeportURL != "" {
		return a.verifyKubeportSTS(ctx, parts, hdr.Kid, pathNS)
	}
	if a.reviewer != nil {
		return a.verifyServiceAccountJWT(ctx, token, pathNS)
	}
	return Identity{}, &AuthError{Status: http.StatusUnauthorized, Message: fmt.Sprintf("unsupported JWT alg %q", hdr.Alg)}
}

func (a *Authenticator) verifyServiceAccountJWT(ctx context.Context, token, pathNS string) (Identity, error) {
	cacheKey := "tr:" + HashToken(token) + ":" + pathNS
	now := a.now()

	if entry, ok := a.loadCache(cacheKey, now); ok {
		if entry.err != nil {
			return Identity{}, entry.err
		}
		return entry.id, nil
	}

	saNS, saName, err := a.reviewer.ReviewServiceAccount(ctx, token)
	if err != nil {
		if ae, ok := errors.AsType[*AuthError](err); ok {
			a.storeCache(cacheKey, &cachedAuth{err: ae, expiresAt: now.Add(min(negativeCacheTTL, a.cacheTTL))}, now)
			return Identity{}, ae
		}
		return Identity{}, fmt.Errorf("gateway: TokenReview failed: %w", err)
	}
	if saNS == "" {
		denied := &AuthError{Status: http.StatusUnauthorized, Message: "invalid or expired ServiceAccount token"}
		a.storeCache(cacheKey, &cachedAuth{err: denied, expiresAt: now.Add(min(negativeCacheTTL, a.cacheTTL))}, now)
		return Identity{}, denied
	}
	if saNS != pathNS {
		denied := &AuthError{Status: http.StatusForbidden, Message: fmt.Sprintf("ServiceAccount namespace %q does not match %q", saNS, pathNS)}
		a.storeCache(cacheKey, &cachedAuth{err: denied, expiresAt: now.Add(min(negativeCacheTTL, a.cacheTTL))}, now)
		return Identity{}, denied
	}
	id := Identity{
		User:      "system:serviceaccount:" + saNS + ":" + saName,
		Namespace: saNS,
		Kind:      "k8s-sa",
	}
	a.storeCache(cacheKey, &cachedAuth{id: id, expiresAt: now.Add(a.cacheTTL)}, now)
	return id, nil
}

func (a *Authenticator) verifyKubeportSTS(ctx context.Context, parts []string, kid, pathNS string) (Identity, error) {
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return Identity{}, &AuthError{Status: http.StatusUnauthorized, Message: "invalid STS JWT signature encoding"}
	}
	pub, err := a.lookupEd25519Key(ctx, kid)
	if err != nil {
		return Identity{}, &AuthError{Status: http.StatusUnauthorized, Message: err.Error()}
	}
	if !ed25519.Verify(pub, []byte(parts[0]+"."+parts[1]), sig) {
		return Identity{}, &AuthError{Status: http.StatusUnauthorized, Message: "invalid STS JWT signature"}
	}

	payRaw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return Identity{}, &AuthError{Status: http.StatusUnauthorized, Message: "invalid STS JWT payload"}
	}
	var claims struct {
		Subject   string `json:"sub"`
		Audience  string `json:"aud"`
		ExpiresAt int64  `json:"exp"`
		Namespace string `json:"namespace"`
		Workspace string `json:"workspace"`
		Scope     string `json:"scope"`
	}
	if err := json.Unmarshal(payRaw, &claims); err != nil {
		return Identity{}, &AuthError{Status: http.StatusUnauthorized, Message: "invalid STS JWT claims JSON"}
	}
	if claims.ExpiresAt == 0 || a.now().UTC().Unix() >= claims.ExpiresAt+jwtClockSkewSeconds {
		return Identity{}, &AuthError{Status: http.StatusUnauthorized, Message: "STS JWT expired"}
	}
	if a.expectedAud != "" && claims.Audience != a.expectedAud {
		return Identity{}, &AuthError{Status: http.StatusForbidden, Message: fmt.Sprintf("STS JWT audience %q does not match %q", claims.Audience, a.expectedAud)}
	}
	if a.requiredScope != "" && !scopeAllows(claims.Scope, a.requiredScope) {
		return Identity{}, &AuthError{Status: http.StatusForbidden, Message: fmt.Sprintf("STS JWT scope %q does not allow %q", claims.Scope, a.requiredScope)}
	}
	ns := strings.TrimSpace(claims.Namespace)
	if ns == "" {
		ns = strings.TrimSpace(claims.Workspace)
	}
	if ns == "" {
		return Identity{}, &AuthError{Status: http.StatusForbidden, Message: "STS JWT has no namespace claim"}
	}
	if ns != pathNS {
		return Identity{}, &AuthError{Status: http.StatusForbidden, Message: fmt.Sprintf("STS JWT namespace %q does not match %q", ns, pathNS)}
	}
	return Identity{User: claims.Subject, Namespace: ns, Kind: "sts-jwt"}, nil
}

func (a *Authenticator) verifyKubeportCredential(ctx context.Context, token, pathNS string) (Identity, error) {
	cacheKey := "kp:" + HashToken(token) + ":" + pathNS
	now := a.now()

	if entry, ok := a.loadCache(cacheKey, now); ok {
		if entry.err != nil {
			return Identity{}, entry.err
		}
		return entry.id, nil
	}

	q := url.Values{}
	q.Set("namespace", pathNS)
	q.Set("scope", a.requiredScope)
	q.Set("require_namespace", "true")
	verifyURL := a.kubeportURL + "/v1/auth/verify?" + q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, verifyURL, http.NoBody)
	if err != nil {
		return Identity{}, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := a.client.Do(req)
	if err != nil {
		return Identity{}, fmt.Errorf("gateway: auth verify request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 16<<10))

	var denied *AuthError
	switch resp.StatusCode {
	case http.StatusUnauthorized:
		denied = &AuthError{Status: http.StatusUnauthorized, Message: msgInvalidOrExpiredCred}
	case http.StatusForbidden:
		denied = &AuthError{Status: http.StatusForbidden, Message: "credential forbidden for namespace or scope"}
	case http.StatusNotFound:
		denied = &AuthError{Status: http.StatusNotFound, Message: fmt.Sprintf("namespace %q not found", pathNS)}
	}
	if denied != nil {
		a.storeCache(cacheKey, &cachedAuth{err: denied, expiresAt: now.Add(min(negativeCacheTTL, a.cacheTTL))}, now)
		return Identity{}, denied
	}
	if resp.StatusCode != http.StatusOK {
		return Identity{}, fmt.Errorf("gateway: auth verify returned HTTP %d", resp.StatusCode)
	}

	verifiedNS := strings.TrimSpace(resp.Header.Get("X-Kubeport-Namespace"))
	if verifiedNS == "" || verifiedNS != pathNS {
		return Identity{}, &AuthError{Status: http.StatusForbidden, Message: "verified namespace mismatch"}
	}
	id := Identity{
		User:      strings.TrimSpace(resp.Header.Get("X-Kubeport-User")),
		Namespace: verifiedNS,
		Kind:      "credential",
	}

	a.storeCache(cacheKey, &cachedAuth{id: id, expiresAt: now.Add(a.cacheTTL)}, now)
	return id, nil
}

func (a *Authenticator) loadCache(key string, now time.Time) (cachedAuth, bool) {
	a.cacheMu.Lock()
	defer a.cacheMu.Unlock()
	entry, ok := a.cache[key]
	if !ok || !now.Before(entry.expiresAt) {
		return cachedAuth{}, false
	}
	return entry, true
}

func (a *Authenticator) storeCache(key string, entry *cachedAuth, now time.Time) {
	a.cacheMu.Lock()
	defer a.cacheMu.Unlock()
	if len(a.cache) >= maxAuthCacheEntries {
		for k, v := range a.cache {
			if !now.Before(v.expiresAt) {
				delete(a.cache, k)
			}
		}
		if len(a.cache) >= maxAuthCacheEntries {
			a.cache = map[string]cachedAuth{}
		}
	}
	a.cache[key] = *entry
}

func (a *Authenticator) lookupEd25519Key(ctx context.Context, kid string) (ed25519.PublicKey, error) {
	now := a.now()
	a.jwksMu.RLock()
	pub, ok := a.jwksKeys[kid]
	fresh := !a.jwksFetchedAt.IsZero() && now.Sub(a.jwksFetchedAt) < defaultJWKSRefreshInterval
	if !ok && kid == "" && fresh {
		for _, k := range a.jwksKeys {
			pub, ok = k, true
			break
		}
	}
	a.jwksMu.RUnlock()
	if ok && fresh {
		return pub, nil
	}

	if err := a.refreshJWKS(ctx, ok); err != nil {
		if ok {
			return pub, nil
		}
		return nil, err
	}

	a.jwksMu.RLock()
	defer a.jwksMu.RUnlock()
	if k, found := a.jwksKeys[kid]; found {
		return k, nil
	}
	if kid == "" {
		for _, k := range a.jwksKeys {
			return k, nil
		}
	}
	return nil, fmt.Errorf("unknown JWKS kid %q", kid)
}

func (a *Authenticator) refreshJWKS(ctx context.Context, haveKey bool) error {
	now := a.now()
	a.jwksMu.Lock()
	if !haveKey && !a.jwksLastRefresh.IsZero() && now.Sub(a.jwksLastRefresh) < minJWKSRefreshGap {
		a.jwksMu.Unlock()
		return errors.New("JWKS refresh throttled")
	}
	a.jwksLastRefresh = now
	a.jwksMu.Unlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.kubeportURL+"/.well-known/jwks.json", http.NoBody)
	if err != nil {
		return err
	}
	resp, err := a.client.Do(req)
	if err != nil {
		return fmt.Errorf("fetch JWKS: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("fetch JWKS: HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	if err != nil {
		return fmt.Errorf("read JWKS: %w", err)
	}
	var doc struct {
		Keys []struct {
			Kty string `json:"kty"`
			Crv string `json:"crv"`
			Kid string `json:"kid"`
			X   string `json:"x"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return fmt.Errorf("parse JWKS: %w", err)
	}
	parsed := make(map[string]ed25519.PublicKey, len(doc.Keys))
	for _, k := range doc.Keys {
		if k.Kty != "OKP" || k.Crv != "Ed25519" || k.X == "" {
			continue
		}
		raw, decErr := base64.RawURLEncoding.DecodeString(k.X)
		if decErr != nil || len(raw) != ed25519.PublicKeySize {
			continue
		}
		parsed[k.Kid] = ed25519.PublicKey(raw)
	}
	if len(parsed) == 0 {
		return errors.New("JWKS contains no valid Ed25519 keys")
	}
	a.jwksMu.Lock()
	a.jwksKeys = parsed
	a.jwksFetchedAt = a.now()
	a.jwksMu.Unlock()
	return nil
}

func scopeAllows(granted, required string) bool {
	required = strings.TrimSpace(required)
	if required == "" {
		return true
	}
	for _, field := range strings.FieldsFunc(granted, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t'
	}) {
		pat := strings.TrimSpace(field)
		switch {
		case pat == "":
			continue
		case pat == "*", pat == required:
			return true
		case strings.HasSuffix(pat, "*") && strings.HasPrefix(required, strings.TrimSuffix(pat, "*")):
			return true
		}
	}
	return false
}
