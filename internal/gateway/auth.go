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
	"container/list"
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
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	UserTokenPrefix    = "obs_u_"
	GrafanaTokenPrefix = "obs_g_"
	ViewTokenPrefix    = "obs_v_"
	sha256Prefix       = "sha256:"
	defaultAudience    = "metrics"

	defaultJWKSRefreshInterval = 5 * time.Minute
	minJWKSRefreshGap          = 10 * time.Second
	maxAuthCacheEntries        = 4096
	negativeCacheTTL           = 5 * time.Second
	authRPCTimeout             = 5 * time.Second
	jwtClockSkewSeconds        = 30

	msgInvalidOrExpiredCred = "invalid or expired credential"
)

const (
	cacheKindTR uint8 = iota + 1
	cacheKindKP
)

// HashEntry represents one SHA-256 credential digest with optional rotation expiry.
type HashEntry struct {
	Hash      string
	ExpiresAt time.Time
	// Digest optionally caches the pre-decoded 32-byte SHA-256 digest to avoid per-request hex work.
	Digest    [32]byte
	HasDigest bool
}

// ParseHashDigest decodes a canonical "sha256:<64hex>" string into a 32-byte digest.
func ParseHashDigest(hash string) ([32]byte, bool) {
	var out [32]byte
	if !strings.HasPrefix(hash, sha256Prefix) {
		return out, false
	}
	rawHex := hash[len(sha256Prefix):]
	if len(rawHex) != 64 {
		return out, false
	}
	if _, err := hex.Decode(out[:], []byte(rawHex)); err != nil {
		return out, false
	}
	return out, true
}

// TenantLimits holds optional per-tenant or per-view gateway quota overrides.
type TenantLimits struct {
	QPS           int
	Burst         int
	MaxConcurrent int
	MaxRange      time.Duration
	MaxPoints     int
}

// TenantRecord holds the non-sensitive credential digests projected from a MetricsTenant CR.
type TenantRecord struct {
	Suspended               bool
	UserCredentialHashes    []HashEntry
	GrafanaCredentialHash   string
	GrafanaCredentialDigest [32]byte
	HasGrafanaDigest        bool
	Limits                  TenantLimits
}

// TenantStore looks up MetricsTenant credential digests in memory.
type TenantStore interface {
	LookupTenant(namespace string) (TenantRecord, bool)
	HasSynced() bool
}

// ViewRecord holds the non-sensitive credential digests and namespace allowlist projected from a MetricsView CR.
type ViewRecord struct {
	Suspended               bool
	Namespaces              []string
	UserCredentialHashes    []HashEntry
	GrafanaCredentialHash   string
	GrafanaCredentialDigest [32]byte
	HasGrafanaDigest        bool
	Limits                  TenantLimits
}

// ViewStore looks up MetricsView records in memory.
type ViewStore interface {
	LookupView(name string) (ViewRecord, bool)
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
	// ViewStore optionally provides in-memory MetricsView lookups for /view/{name}/prometheus.
	ViewStore ViewStore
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
	// Metrics optionally records auth cache hit/miss counters.
	Metrics *Metrics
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

type authCacheKey struct {
	kind   uint8
	digest [32]byte
	ns     string
}

type cachedAuth struct {
	key       authCacheKey
	id        Identity
	err       *AuthError
	expiresAt time.Time
}

// Authenticator verifies CRD-native tokens, K8s ServiceAccount tokens, and optional KubePort tokens.
type Authenticator struct {
	store         TenantStore
	viewStore     ViewStore
	reviewer      TokenReviewer
	kubeportURL   string
	expectedAud   string
	requiredScope string
	cacheTTL      time.Duration
	client        *http.Client
	metrics       *Metrics
	now           func() time.Time

	jwksMu          sync.RWMutex
	jwksKeys        map[string]ed25519.PublicKey
	jwksFetchedAt   time.Time
	jwksLastRefresh time.Time
	jwksSF          singleflight[struct{}, map[string]ed25519.PublicKey]

	authSF singleflight[authCacheKey, Identity]

	cacheMu  sync.Mutex
	cacheMap map[authCacheKey]*list.Element
	cacheLRU *list.List
}

// NewAuthenticator builds a multi-source Authenticator; at least one auth backend must be enabled.
func NewAuthenticator(cfg AuthConfig) (*Authenticator, error) {
	kpBase := strings.TrimRight(strings.TrimSpace(cfg.KubeportURL), "/")
	if kpBase != "" {
		u, err := url.Parse(kpBase)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return nil, fmt.Errorf("gateway: invalid KubeportURL %q", kpBase)
		}
	}
	if cfg.Store == nil && cfg.Reviewer == nil && kpBase == "" {
		return nil, errors.New("gateway: at least one auth source (Store, Reviewer, or KubeportURL) must be configured")
	}
	aud := strings.TrimSpace(cfg.ExpectedAudience)
	if aud == "" {
		aud = defaultAudience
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
		cl = &http.Client{
			Timeout: 5 * time.Second,
			Transport: &http.Transport{
				MaxIdleConns:        64,
				MaxIdleConnsPerHost: 32,
				IdleConnTimeout:     90 * time.Second,
			},
		}
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &Authenticator{
		store:         cfg.Store,
		viewStore:     cfg.ViewStore,
		reviewer:      cfg.Reviewer,
		kubeportURL:   kpBase,
		expectedAud:   aud,
		requiredScope: scope,
		cacheTTL:      ttl,
		client:        cl,
		metrics:       cfg.Metrics,
		now:           nowFn,
		jwksKeys:      map[string]ed25519.PublicKey{},
		cacheMap:      make(map[authCacheKey]*list.Element, 128),
		cacheLRU:      list.New(),
	}, nil
}

// Ready reports whether backing Informer caches have completed initial sync.
func (a *Authenticator) Ready() bool {
	if a.store != nil && !a.store.HasSynced() {
		return false
	}
	if a.viewStore != nil && !a.viewStore.HasSynced() {
		return false
	}
	return true
}

// LookupTenantLimits returns per-tenant limit overrides if configured in the CRD cache.
func (a *Authenticator) LookupTenantLimits(ns string) TenantLimits {
	if a.store == nil {
		return TenantLimits{}
	}
	rec, ok := a.store.LookupTenant(ns)
	if !ok {
		return TenantLimits{}
	}
	return rec.Limits
}

// AuthenticateView validates view-scoped credentials (obs_v_* or obs_g_*) for /view/{viewName}/prometheus.
func (a *Authenticator) AuthenticateView(_ context.Context, cred ExtractedCredential, viewName string) (Identity, ViewRecord, error) {
	token := strings.TrimSpace(cred.Token)
	if token == "" {
		return Identity{}, ViewRecord{}, &AuthError{Status: http.StatusUnauthorized, Message: "missing Basic auth, Bearer token, or X-Api-Key"}
	}
	if a.viewStore == nil {
		return Identity{}, ViewRecord{}, &AuthError{Status: http.StatusNotFound, Message: "metrics views are not enabled"}
	}
	if cred.IsBasic && cred.BasicUser != "" &&
		cred.BasicUser != viewName && cred.BasicUser != defaultAudience && cred.BasicUser != "prometheus" {
		return Identity{}, ViewRecord{}, &AuthError{Status: http.StatusForbidden, Message: "Basic auth username does not match requested view"}
	}
	rec, exists := a.viewStore.LookupView(viewName)
	if !exists {
		return Identity{}, ViewRecord{}, &AuthError{Status: http.StatusUnauthorized, Message: msgInvalidOrExpiredCred}
	}
	if rec.Suspended {
		return Identity{}, ViewRecord{}, &AuthError{Status: http.StatusForbidden, Message: fmt.Sprintf("metrics access for view %q is suspended", viewName)}
	}
	if len(rec.Namespaces) == 0 {
		return Identity{}, ViewRecord{}, &AuthError{Status: http.StatusForbidden, Message: fmt.Sprintf("view %q has no resolved namespaces", viewName)}
	}

	sum := sha256.Sum256([]byte(token))
	now := a.now()

	if strings.HasPrefix(token, GrafanaTokenPrefix) {
		if matchDigestOrHash(sum, rec.GrafanaCredentialDigest, rec.HasGrafanaDigest, rec.GrafanaCredentialHash) {
			return Identity{User: "grafana@view:" + viewName, Namespace: viewName, Kind: "view-grafana"}, rec, nil
		}
		return Identity{}, ViewRecord{}, &AuthError{Status: http.StatusUnauthorized, Message: "invalid managed Grafana view credential"}
	}
	if !strings.HasPrefix(token, ViewTokenPrefix) {
		return Identity{}, ViewRecord{}, &AuthError{Status: http.StatusUnauthorized, Message: msgInvalidOrExpiredCred}
	}
	matched := false
	for i := range rec.UserCredentialHashes {
		entry := &rec.UserCredentialHashes[i]
		if !entry.ExpiresAt.IsZero() && !now.Before(entry.ExpiresAt) {
			continue
		}
		if matchDigestOrHash(sum, entry.Digest, entry.HasDigest, entry.Hash) {
			matched = true
		}
	}
	if !matched {
		return Identity{}, ViewRecord{}, &AuthError{Status: http.StatusUnauthorized, Message: msgInvalidOrExpiredCred}
	}
	return Identity{User: "view:" + viewName, Namespace: viewName, Kind: "view-user"}, rec, nil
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
		cred.BasicUser != pathNS && cred.BasicUser != defaultAudience && cred.BasicUser != "prometheus" {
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

	sum := sha256.Sum256([]byte(token))
	now := a.now()

	if strings.HasPrefix(token, GrafanaTokenPrefix) {
		if matchDigestOrHash(sum, rec.GrafanaCredentialDigest, rec.HasGrafanaDigest, rec.GrafanaCredentialHash) {
			return Identity{User: "grafana@" + pathNS, Namespace: pathNS, Kind: "crd-grafana"}, nil
		}
		return Identity{}, &AuthError{Status: http.StatusUnauthorized, Message: "invalid managed Grafana credential"}
	}

	matched := false
	for i := range rec.UserCredentialHashes {
		entry := &rec.UserCredentialHashes[i]
		if !entry.ExpiresAt.IsZero() && !now.Before(entry.ExpiresAt) {
			continue
		}
		if matchDigestOrHash(sum, entry.Digest, entry.HasDigest, entry.Hash) {
			matched = true
		}
	}
	if !matched {
		return Identity{}, &AuthError{Status: http.StatusUnauthorized, Message: msgInvalidOrExpiredCred}
	}
	return Identity{User: "tenant@" + pathNS, Namespace: pathNS, Kind: "crd-user"}, nil
}

func matchDigestOrHash(got [32]byte, wantDigest [32]byte, hasDigest bool, wantHash string) bool {
	if hasDigest {
		return subtle.ConstantTimeCompare(got[:], wantDigest[:]) == 1
	}
	if wantHash == "" {
		return false
	}
	parsed, ok := ParseHashDigest(wantHash)
	if ok {
		return subtle.ConstantTimeCompare(got[:], parsed[:]) == 1
	}
	return false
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
	if hdr.Alg == "" || strings.EqualFold(hdr.Alg, "none") {
		return Identity{}, &AuthError{Status: http.StatusUnauthorized, Message: "unsigned JWT alg is forbidden"}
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
	cacheKey := authCacheKey{kind: cacheKindTR, digest: sha256.Sum256([]byte(token))}
	now := a.now()

	if entry, ok := a.loadCache(cacheKey, now); ok {
		if entry.err != nil {
			return Identity{}, entry.err
		}
		if entry.id.Namespace != pathNS {
			return Identity{}, &AuthError{
				Status:  http.StatusForbidden,
				Message: fmt.Sprintf("ServiceAccount namespace %q does not match %q", entry.id.Namespace, pathNS),
			}
		}
		return entry.id, nil
	}

	id, err := a.authSF.Do(cacheKey, func() (Identity, error) {
		nowInner := a.now()
		if entry, ok := a.loadCache(cacheKey, nowInner); ok {
			if entry.err != nil {
				return Identity{}, entry.err
			}
			return entry.id, nil
		}

		rpcCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), authRPCTimeout)
		defer cancel()
		saNS, saName, revErr := a.reviewer.ReviewServiceAccount(rpcCtx, token)
		if revErr != nil {
			if ae, ok := errors.AsType[*AuthError](revErr); ok {
				a.storeCache(cacheKey, &cachedAuth{err: ae, expiresAt: nowInner.Add(min(negativeCacheTTL, a.cacheTTL))})
				return Identity{}, ae
			}
			return Identity{}, fmt.Errorf("gateway: TokenReview failed: %w", revErr)
		}
		if saNS == "" {
			denied := &AuthError{Status: http.StatusUnauthorized, Message: "invalid or expired ServiceAccount token"}
			a.storeCache(cacheKey, &cachedAuth{err: denied, expiresAt: nowInner.Add(min(negativeCacheTTL, a.cacheTTL))})
			return Identity{}, denied
		}
		resolved := Identity{
			User:      "system:serviceaccount:" + saNS + ":" + saName,
			Namespace: saNS,
			Kind:      "k8s-sa",
		}
		a.storeCache(cacheKey, &cachedAuth{id: resolved, expiresAt: nowInner.Add(a.cacheTTL)})
		return resolved, nil
	})
	if err != nil {
		return Identity{}, err
	}
	if id.Namespace != pathNS {
		return Identity{}, &AuthError{
			Status:  http.StatusForbidden,
			Message: fmt.Sprintf("ServiceAccount namespace %q does not match %q", id.Namespace, pathNS),
		}
	}
	return id, nil
}

type jwtAudience []string

func (a *jwtAudience) UnmarshalJSON(data []byte) error {
	var single string
	if err := json.Unmarshal(data, &single); err == nil {
		if single != "" {
			*a = []string{single}
		}
		return nil
	}
	var audList []string
	if err := json.Unmarshal(data, &audList); err != nil {
		return err
	}
	*a = audList
	return nil
}

func (a *Authenticator) verifyKubeportSTS(ctx context.Context, parts []string, kid, pathNS string) (Identity, error) {
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return Identity{}, &AuthError{Status: http.StatusUnauthorized, Message: "invalid STS JWT signature encoding"}
	}
	pub, err := a.lookupEd25519Key(ctx, kid)
	if err != nil {
		if ae, ok := errors.AsType[*AuthError](err); ok {
			return Identity{}, ae
		}
		return Identity{}, &AuthError{Status: http.StatusUnauthorized, Message: "STS signing key unavailable"}
	}
	if !ed25519.Verify(pub, []byte(parts[0]+"."+parts[1]), sig) {
		return Identity{}, &AuthError{Status: http.StatusUnauthorized, Message: "invalid STS JWT signature"}
	}

	payRaw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return Identity{}, &AuthError{Status: http.StatusUnauthorized, Message: "invalid STS JWT payload"}
	}
	var claims struct {
		Subject   string      `json:"sub"`
		Audience  jwtAudience `json:"aud"`
		ExpiresAt int64       `json:"exp"`
		NotBefore int64       `json:"nbf"`
		Namespace string      `json:"namespace"`
		Workspace string      `json:"workspace"`
		Scope     string      `json:"scope"`
	}
	if err := json.Unmarshal(payRaw, &claims); err != nil {
		return Identity{}, &AuthError{Status: http.StatusUnauthorized, Message: "invalid STS JWT claims JSON"}
	}
	nowUnix := a.now().UTC().Unix()
	if claims.ExpiresAt == 0 || nowUnix >= claims.ExpiresAt+jwtClockSkewSeconds {
		return Identity{}, &AuthError{Status: http.StatusUnauthorized, Message: "STS JWT expired"}
	}
	if claims.NotBefore > 0 && nowUnix+jwtClockSkewSeconds < claims.NotBefore {
		return Identity{}, &AuthError{Status: http.StatusUnauthorized, Message: "STS JWT not yet valid"}
	}
	if a.expectedAud != "" && !slices.Contains(claims.Audience, a.expectedAud) {
		return Identity{}, &AuthError{Status: http.StatusForbidden, Message: fmt.Sprintf("STS JWT audience does not match %q", a.expectedAud)}
	}
	if a.requiredScope != "" && !scopeAllows(claims.Scope, a.requiredScope) {
		return Identity{}, &AuthError{Status: http.StatusForbidden, Message: fmt.Sprintf("STS JWT scope %q does not allow %q", claims.Scope, a.requiredScope)}
	}
	ns := strings.TrimSpace(claims.Namespace)
	ws := strings.TrimSpace(claims.Workspace)
	if ns != "" && ws != "" && ns != ws {
		return Identity{}, &AuthError{Status: http.StatusForbidden, Message: "STS JWT has conflicting namespace and workspace claims"}
	}
	if ns == "" {
		ns = ws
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
	cacheKey := authCacheKey{kind: cacheKindKP, digest: sha256.Sum256([]byte(token)), ns: pathNS}
	now := a.now()

	if entry, ok := a.loadCache(cacheKey, now); ok {
		if entry.err != nil {
			return Identity{}, entry.err
		}
		return entry.id, nil
	}

	return a.authSF.Do(cacheKey, func() (Identity, error) {
		nowInner := a.now()
		if entry, ok := a.loadCache(cacheKey, nowInner); ok {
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

		rpcCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), authRPCTimeout)
		defer cancel()
		req, err := http.NewRequestWithContext(rpcCtx, http.MethodGet, verifyURL, http.NoBody)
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
			a.storeCache(cacheKey, &cachedAuth{err: denied, expiresAt: nowInner.Add(min(negativeCacheTTL, a.cacheTTL))})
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

		a.storeCache(cacheKey, &cachedAuth{id: id, expiresAt: nowInner.Add(a.cacheTTL)})
		return id, nil
	})
}

func (a *Authenticator) loadCache(key authCacheKey, now time.Time) (cachedAuth, bool) {
	a.cacheMu.Lock()
	defer a.cacheMu.Unlock()
	elem, ok := a.cacheMap[key]
	if !ok {
		a.metrics.IncAuthCache("miss")
		return cachedAuth{}, false
	}
	entry := elem.Value.(*cachedAuth)
	if !now.Before(entry.expiresAt) {
		a.cacheLRU.Remove(elem)
		delete(a.cacheMap, key)
		a.metrics.IncAuthCache("miss")
		return cachedAuth{}, false
	}
	a.cacheLRU.MoveToFront(elem)
	a.metrics.IncAuthCache("hit")
	return *entry, true
}

func (a *Authenticator) storeCache(key authCacheKey, entry *cachedAuth) {
	entry.key = key
	a.cacheMu.Lock()
	defer a.cacheMu.Unlock()
	if elem, ok := a.cacheMap[key]; ok {
		elem.Value = entry
		a.cacheLRU.MoveToFront(elem)
		return
	}
	if a.cacheLRU.Len() >= maxAuthCacheEntries {
		if tail := a.cacheLRU.Back(); tail != nil {
			old := tail.Value.(*cachedAuth)
			a.cacheLRU.Remove(tail)
			delete(a.cacheMap, old.key)
		}
	}
	a.cacheMap[key] = a.cacheLRU.PushFront(entry)
}

func (a *Authenticator) lookupEd25519Key(ctx context.Context, kid string) (ed25519.PublicKey, error) {
	now := a.now()
	a.jwksMu.RLock()
	pub, ok, ambiguous := selectJWKSKey(a.jwksKeys, kid)
	fresh := !a.jwksFetchedAt.IsZero() && now.Sub(a.jwksFetchedAt) < defaultJWKSRefreshInterval
	a.jwksMu.RUnlock()
	if ambiguous {
		return nil, &AuthError{Status: http.StatusUnauthorized, Message: "STS JWT missing kid"}
	}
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
	pub, ok, ambiguous = selectJWKSKey(a.jwksKeys, kid)
	if ambiguous {
		return nil, &AuthError{Status: http.StatusUnauthorized, Message: "STS JWT missing kid"}
	}
	if ok {
		return pub, nil
	}
	return nil, &AuthError{Status: http.StatusUnauthorized, Message: "unknown JWKS kid"}
}

func selectJWKSKey(keys map[string]ed25519.PublicKey, kid string) (ed25519.PublicKey, bool, bool) {
	if kid != "" {
		k, ok := keys[kid]
		return k, ok, false
	}
	if len(keys) == 0 {
		return nil, false, false
	}
	if len(keys) > 1 {
		return nil, false, true
	}
	for _, k := range keys {
		return k, true, false
	}
	return nil, false, false
}

func (a *Authenticator) refreshJWKS(ctx context.Context, haveKey bool) error {
	_, err := a.jwksSF.Do(struct{}{}, func() (map[string]ed25519.PublicKey, error) {
		now := a.now()
		a.jwksMu.Lock()
		if !a.jwksFetchedAt.IsZero() && now.Sub(a.jwksFetchedAt) < defaultJWKSRefreshInterval && haveKey {
			keys := a.jwksKeys
			a.jwksMu.Unlock()
			return keys, nil
		}
		if !haveKey && !a.jwksLastRefresh.IsZero() && now.Sub(a.jwksLastRefresh) < minJWKSRefreshGap {
			a.jwksMu.Unlock()
			return nil, errors.New("JWKS refresh throttled")
		}
		a.jwksLastRefresh = now
		a.jwksMu.Unlock()

		rpcCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), authRPCTimeout)
		defer cancel()
		req, err := http.NewRequestWithContext(rpcCtx, http.MethodGet, a.kubeportURL+"/.well-known/jwks.json", http.NoBody)
		if err != nil {
			return nil, err
		}
		resp, err := a.client.Do(req)
		if err != nil {
			return nil, fmt.Errorf("fetch JWKS: %w", err)
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("fetch JWKS: HTTP %d", resp.StatusCode)
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
		if err != nil {
			return nil, fmt.Errorf("read JWKS: %w", err)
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
			return nil, fmt.Errorf("parse JWKS: %w", err)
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
			return nil, errors.New("JWKS contains no valid Ed25519 keys")
		}
		a.jwksMu.Lock()
		a.jwksKeys = parsed
		a.jwksFetchedAt = a.now()
		a.jwksMu.Unlock()
		return parsed, nil
	})
	return err
}

func scopeAllows(granted, required string) bool {
	required = strings.TrimSpace(required)
	if required == "" {
		return true
	}
	for field := range strings.FieldsFuncSeq(granted, func(r rune) bool {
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
