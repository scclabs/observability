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

package gateway

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type memoryStore struct {
	mu      sync.RWMutex
	synced  bool
	records map[string]TenantRecord
}

func (m *memoryStore) LookupTenant(ns string) (TenantRecord, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	r, ok := m.records[ns]
	return r, ok
}

func (m *memoryStore) HasSynced() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.synced
}

type testSAReviewer struct {
	calls atomic.Int32
	valid map[string][2]string
}

func (t *testSAReviewer) ReviewServiceAccount(_ context.Context, token string) (string, string, error) {
	t.calls.Add(1)
	if pair, ok := t.valid[token]; ok {
		return pair[0], pair[1], nil
	}
	return "", "", nil
}

func signTestEd25519JWT(t *testing.T, priv ed25519.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	hdrRaw, _ := json.Marshal(map[string]string{"alg": "EdDSA", "kid": kid, "typ": "JWT"})
	payRaw, _ := json.Marshal(claims)
	signing := base64.RawURLEncoding.EncodeToString(hdrRaw) + "." + base64.RawURLEncoding.EncodeToString(payRaw)
	sig := ed25519.Sign(priv, []byte(signing))
	return signing + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestGatewayMultiAuthReadyGateRotationAndGuardrails(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var kpVerifyCalls atomic.Int32
	kpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/jwks.json":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]string{{
					"kty": "OKP",
					"crv": "Ed25519",
					"kid": "k1",
					"x":   base64.RawURLEncoding.EncodeToString(pub),
				}},
			})
		case "/v1/auth/verify":
			kpVerifyCalls.Add(1)
			ns := r.URL.Query().Get("namespace")
			if r.Header.Get("Authorization") == "Bearer kp_sk_team_a" && ns == "team-a" {
				w.Header().Set("X-Kubeport-User", "kp-user@team-a")
				w.Header().Set("X-Kubeport-Namespace", "team-a")
				w.WriteHeader(http.StatusOK)
				return
			}
			http.Error(w, "forbidden", http.StatusForbidden)
		default:
			http.NotFound(w, r)
		}
	}))
	defer kpSrv.Close()

	var lastPath, lastExtraLabel, lastFormExtraLabel, lastAuthHeader string
	vmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastPath = r.URL.Path
		lastExtraLabel = r.URL.Query().Get("extra_label")
		lastAuthHeader = r.Header.Get("Authorization")
		if r.Method == http.MethodPost {
			raw, _ := io.ReadAll(r.Body)
			vals, _ := url.ParseQuery(string(raw))
			lastFormExtraLabel = vals.Get("extra_label")
		} else {
			lastFormExtraLabel = ""
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[]}}`))
	}))
	defer vmSrv.Close()

	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	nowMu := sync.Mutex{}
	nowFn := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}

	userTok := "obs_u_111122223333"
	rotatedOldTok := "obs_u_old_grace_key"
	grafTok := "obs_g_internal_ds_key"
	store := &memoryStore{
		synced: false,
		records: map[string]TenantRecord{
			"team-a": {
				UserCredentialHashes: []HashEntry{
					{Hash: HashToken(userTok)},
					{Hash: HashToken(rotatedOldTok), ExpiresAt: now.Add(5 * time.Minute)},
				},
				GrafanaCredentialHash: HashToken(grafTok),
			},
			"suspended-ns": {
				Suspended:            true,
				UserCredentialHashes: []HashEntry{{Hash: HashToken(userTok)}},
			},
		},
	}

	saTok := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256"}`)) + ".e30.sig"
	saRev := &testSAReviewer{valid: map[string][2]string{saTok: {"team-a", "default"}}}

	auth, err := NewAuthenticator(AuthConfig{
		Store:            store,
		Reviewer:         saRev,
		KubeportURL:      kpSrv.URL,
		ExpectedAudience: "metrics",
		RequiredScope:    "metrics:read",
		CacheTTL:         30 * time.Second,
		Now:              nowFn,
	})
	if err != nil {
		t.Fatal(err)
	}
	gw, err := New(&Config{
		UpstreamURL:               vmSrv.URL + "/select/0/prometheus",
		Auth:                      auth,
		MaxRange:                  24 * time.Hour,
		MaxPoints:                 100,
		MaxConcurrentPerNamespace: 2,
		UpstreamTimeout:           5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	gw.now = nowFn
	srv := httptest.NewServer(gw)
	defer srv.Close()

	// 1. /readyz gates traffic with 503 until Store.HasSynced() turns true.
	rResp, err := http.Get(srv.URL + "/readyz")
	if err != nil || rResp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("/readyz before sync = %v %v, want 503", rResp, err)
	}
	_ = rResp.Body.Close()

	store.mu.Lock()
	store.synced = true
	store.mu.Unlock()

	rResp2, err := http.Get(srv.URL + "/readyz")
	if err != nil || rResp2.StatusCode != http.StatusOK {
		t.Fatalf("/readyz after sync = %v %v, want 200", rResp2, err)
	}
	_ = rResp2.Body.Close()

	// 2. CRD Basic Auth (self-hosted Grafana) works, strips spoofed extra_*, injects namespace=team-a.
	reqBasic, _ := http.NewRequestWithContext(t.Context(), http.MethodGet,
		srv.URL+"/ns/team-a/prometheus/api/v1/query?query=up&extra_label=namespace=team-b", http.NoBody)
	reqBasic.SetBasicAuth("team-a", userTok)
	respBasic, err := http.DefaultClient.Do(reqBasic)
	if err != nil || respBasic.StatusCode != http.StatusOK {
		t.Fatalf("Basic auth = %v %v", respBasic, err)
	}
	_ = respBasic.Body.Close()
	if lastPath != "/select/0/prometheus/api/v1/query" || lastExtraLabel != "namespace=team-a" || lastAuthHeader != "" {
		t.Fatalf("upstream mismatch: path=%q extra=%q auth=%q", lastPath, lastExtraLabel, lastAuthHeader)
	}

	// Wrong Basic Auth username (mismatched namespace) fails closed with 403.
	reqWrongBasicUser, _ := http.NewRequestWithContext(t.Context(), http.MethodGet,
		srv.URL+"/ns/team-a/prometheus/api/v1/query?query=up", http.NoBody)
	reqWrongBasicUser.SetBasicAuth("team-b", userTok)
	respWrongUser, _ := http.DefaultClient.Do(reqWrongBasicUser)
	_ = respWrongUser.Body.Close()
	if respWrongUser.StatusCode != http.StatusForbidden {
		t.Fatalf("mismatched Basic username = %d, want 403", respWrongUser.StatusCode)
	}

	// 3. Managed Grafana internal Bearer token + POST form rewriting works.
	postReq, _ := http.NewRequestWithContext(t.Context(), http.MethodPost,
		srv.URL+"/ns/team-a/prometheus/api/v1/query",
		strings.NewReader("query=up&extra_filters[]=%7Bnamespace%3D%22evil%22%7D"))
	postReq.Header.Set("Authorization", "Bearer "+grafTok)
	postReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postResp, err := http.DefaultClient.Do(postReq)
	if err != nil || postResp.StatusCode != http.StatusOK || lastFormExtraLabel != "namespace=team-a" {
		t.Fatalf("POST grafana token = %v %v form=%q", postResp, err, lastFormExtraLabel)
	}
	_ = postResp.Body.Close()

	// 4. Grace-period rotated key works before expiry, and fails with 401 after expiry.
	reqGrace, _ := http.NewRequestWithContext(t.Context(), http.MethodGet,
		srv.URL+"/ns/team-a/prometheus/api/v1/query?query=up", http.NoBody)
	reqGrace.Header.Set("Authorization", "Bearer "+rotatedOldTok)
	respGrace, _ := http.DefaultClient.Do(reqGrace)
	_ = respGrace.Body.Close()
	if respGrace.StatusCode != http.StatusOK {
		t.Fatalf("grace token before expiry = %d, want 200", respGrace.StatusCode)
	}

	nowMu.Lock()
	now = now.Add(6 * time.Minute)
	nowMu.Unlock()

	reqExpired, _ := http.NewRequestWithContext(t.Context(), http.MethodGet,
		srv.URL+"/ns/team-a/prometheus/api/v1/query?query=up", http.NoBody)
	reqExpired.Header.Set("Authorization", "Bearer "+rotatedOldTok)
	respExpired, _ := http.DefaultClient.Do(reqExpired)
	_ = respExpired.Body.Close()
	if respExpired.StatusCode != http.StatusUnauthorized {
		t.Fatalf("grace token after expiry = %d, want 401", respExpired.StatusCode)
	}

	// 5. Suspended namespace returns 403.
	reqSusp, _ := http.NewRequestWithContext(t.Context(), http.MethodGet,
		srv.URL+"/ns/suspended-ns/prometheus/api/v1/query?query=up", http.NoBody)
	reqSusp.Header.Set("Authorization", "Bearer "+userTok)
	respSusp, _ := http.DefaultClient.Do(reqSusp)
	_ = respSusp.Body.Close()
	if respSusp.StatusCode != http.StatusForbidden {
		t.Fatalf("suspended namespace = %d, want 403", respSusp.StatusCode)
	}

	// 6. K8s ServiceAccount TokenReview works for matching namespace and rejects cross-namespace.
	reqSA, _ := http.NewRequestWithContext(t.Context(), http.MethodGet,
		srv.URL+"/ns/team-a/prometheus/api/v1/query?query=up", http.NoBody)
	reqSA.Header.Set("Authorization", "Bearer "+saTok)
	respSA, _ := http.DefaultClient.Do(reqSA)
	_ = respSA.Body.Close()
	if respSA.StatusCode != http.StatusOK || saRev.calls.Load() != 1 {
		t.Fatalf("SA TokenReview = %d calls=%d", respSA.StatusCode, saRev.calls.Load())
	}
	reqSAWrongNS, _ := http.NewRequestWithContext(t.Context(), http.MethodGet,
		srv.URL+"/ns/team-b/prometheus/api/v1/query?query=up", http.NoBody)
	reqSAWrongNS.Header.Set("Authorization", "Bearer "+saTok)
	respSAWrongNS, _ := http.DefaultClient.Do(reqSAWrongNS)
	_ = respSAWrongNS.Body.Close()
	if respSAWrongNS.StatusCode != http.StatusForbidden {
		t.Fatalf("SA wrong namespace = %d, want 403", respSAWrongNS.StatusCode)
	}

	// 7. KubePort kp_* key and Ed25519 STS JWT interop both work.
	reqKP, _ := http.NewRequestWithContext(t.Context(), http.MethodGet,
		srv.URL+"/ns/team-a/prometheus/api/v1/query?query=up", http.NoBody)
	reqKP.Header.Set("Authorization", "Bearer kp_sk_team_a")
	respKP, _ := http.DefaultClient.Do(reqKP)
	_ = respKP.Body.Close()
	if respKP.StatusCode != http.StatusOK || kpVerifyCalls.Load() != 1 {
		t.Fatalf("kp_* key = %d verifyCalls=%d", respKP.StatusCode, kpVerifyCalls.Load())
	}

	stsJWT := signTestEd25519JWT(t, priv, "k1", map[string]any{
		"sub":       "alice@team-a",
		"aud":       "metrics",
		"namespace": "team-a",
		"scope":     "metrics:read",
		"exp":       nowFn().Add(10 * time.Minute).Unix(),
	})
	reqSTS, _ := http.NewRequestWithContext(t.Context(), http.MethodGet,
		srv.URL+"/ns/team-a/prometheus/api/v1/label/pod/values", http.NoBody)
	reqSTS.Header.Set("Authorization", "Bearer "+stsJWT)
	respSTS, _ := http.DefaultClient.Do(reqSTS)
	_ = respSTS.Body.Close()
	if respSTS.StatusCode != http.StatusOK {
		t.Fatalf("Ed25519 STS JWT = %d, want 200", respSTS.StatusCode)
	}

	// 8. Guardrail hardening: /api/v1/metadata blocked (403) and /api/v1/series with excessive start span blocked (400).
	reqMeta, _ := http.NewRequestWithContext(t.Context(), http.MethodGet,
		srv.URL+"/ns/team-a/prometheus/api/v1/metadata", http.NoBody)
	reqMeta.Header.Set("Authorization", "Bearer "+userTok)
	respMeta, _ := http.DefaultClient.Do(reqMeta)
	_ = respMeta.Body.Close()
	if respMeta.StatusCode != http.StatusForbidden {
		t.Fatalf("/api/v1/metadata = %d, want 403", respMeta.StatusCode)
	}

	reqSeriesSpan, _ := http.NewRequestWithContext(t.Context(), http.MethodGet,
		srv.URL+"/ns/team-a/prometheus/api/v1/series?match[]=up&start=0", http.NoBody)
	reqSeriesSpan.Header.Set("Authorization", "Bearer "+userTok)
	respSeriesSpan, _ := http.DefaultClient.Do(reqSeriesSpan)
	_ = respSeriesSpan.Body.Close()
	if respSeriesSpan.StatusCode != http.StatusBadRequest {
		t.Fatalf("/api/v1/series?start=0 = %d, want 400", respSeriesSpan.StatusCode)
	}
}
