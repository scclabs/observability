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
	"errors"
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

func TestEnforcePromQLTenant_RewriteAndAdversarialBypasses(t *testing.T) {
	t.Parallel()

	rewrites := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "bare metric",
			in:   `up`,
			want: `up{namespace="team-a"}`,
		},
		{
			name: "metric with labels",
			in:   `up{pod="web-1",container!=""}`,
			want: `up{pod="web-1",container!="",namespace="team-a"}`,
		},
		{
			name: "metric with trailing comma",
			in:   `up{pod="web-1",}`,
			want: `up{pod="web-1",namespace="team-a"}`,
		},
		{
			name: "empty braces",
			in:   `up{}`,
			want: `up{namespace="team-a"}`,
		},
		{
			name: "bare braces selector",
			in:   `{__name__=~"http_.*"}`,
			want: `{__name__=~"http_.*",namespace="team-a"}`,
		},
		{
			name: "quoted UTF-8 metric name",
			in:   `{"http.requests", pod="web-1"}`,
			want: `{"http.requests", pod="web-1",namespace="team-a"}`,
		},
		{
			name: "already has exact namespace matcher",
			in:   `sum(rate(http_requests_total{namespace="team-a"}[5m]))`,
			want: `sum(rate(http_requests_total{namespace="team-a"}[5m]))`,
		},
		{
			name: "already has exact single-quoted namespace matcher",
			in:   `up{namespace='team-a'}`,
			want: `up{namespace='team-a'}`,
		},
		{
			name: "subquery",
			in:   `rate(http_requests_total[5m])[1h:1m]`,
			want: `rate(http_requests_total{namespace="team-a"}[5m])[1h:1m]`,
		},
		{
			name: "parenthesized subquery",
			in:   `(sum by (pod) (up))[30m:1m]`,
			want: `(sum by (pod) (up{namespace="team-a"}))[30m:1m]`,
		},
		{
			name: "binary or vector(0)",
			in:   `up or vector(0)`,
			want: `up{namespace="team-a"} or vector(0)`,
		},
		{
			name: "and unless with vector matching",
			in:   `up and on(pod) group_left(node) kube_pod_info unless bad_pods`,
			want: `up{namespace="team-a"} and on(pod) group_left(node) kube_pod_info{namespace="team-a"} unless bad_pods{namespace="team-a"}`,
		},
		{
			name: "absent and scalar",
			in:   `absent(up) + scalar(down)`,
			want: `absent(up{namespace="team-a"}) + scalar(down{namespace="team-a"})`,
		},
		{
			name: "absent_over_time",
			in:   `absent_over_time(up[10m])`,
			want: `absent_over_time(up{namespace="team-a"}[10m])`,
		},
		{
			name: "pure vector constant",
			in:   `vector(1) + time()`,
			want: `vector(1) + time()`,
		},
		{
			name: "offset and @ modifier",
			in:   `up offset 5m + down @ start()`,
			want: `up{namespace="team-a"} offset 5m + down{namespace="team-a"} @ start()`,
		},
		{
			name: "comment with spoofed matcher ignored",
			in:   "up # {namespace=\"team-b\"}\n+ down",
			want: "up{namespace=\"team-a\"} # {namespace=\"team-b\"}\n+ down{namespace=\"team-a\"}",
		},
		{
			name: "MetricsQL with bindings",
			in:   `with (x = rate(http_requests_total[5m])) sum(x) by (pod)`,
			want: `with (x = rate(http_requests_total{namespace="team-a"}[5m])) sum(x) by (pod)`,
		},
		{
			name: "MetricsQL with followed by bare metric",
			in:   `with (x = 1) up`,
			want: `with (x = 1) up{namespace="team-a"}`,
		},
		{
			name: "MetricsQL with formal param does not leak to outer metric",
			in:   `with (f(up) = 1) (up)`,
			want: `with (f(up) = 1) (up{namespace="team-a"})`,
		},
		{
			name: "MetricsQL with multi-arg template",
			in:   `with (f(a, b) = a + b) f(up, down)`,
			want: `with (f(a, b) = a + b) f(up{namespace="team-a"}, down{namespace="team-a"})`,
		},
		{
			name: "MetricsQL with multi-arg template and subsequent binding",
			in:   `with (f(a, b) = rate(a[5m]) + b, x = up) f(x, down)`,
			want: `with (f(a, b) = rate(a[5m]) + b, x = up{namespace="team-a"}) f(x, down{namespace="team-a"})`,
		},
		{
			name: "MetricsQL default and keep_metric_names",
			in:   `(up default 0) keep_metric_names`,
			want: `(up{namespace="team-a"} default 0) keep_metric_names`,
		},
		{
			name: "atan2 and limit keywords",
			in:   `(a atan2 b) limit 10`,
			want: `(a{namespace="team-a"} atan2 b{namespace="team-a"}) limit 10`,
		},
	}

	for _, tc := range rewrites {
		t.Run(tc.name, func(t *testing.T) {
			got, err := EnforcePromQLTenant(tc.in, "team-a")
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}

	rejected := []struct {
		name   string
		expr   string
		status int
	}{
		{name: "cross-ns exact", expr: `up{namespace="team-b"}`, status: http.StatusForbidden},
		{name: "negative eq", expr: `up{namespace!="team-a"}`, status: http.StatusForbidden},
		{name: "negative other", expr: `up{namespace!="team-b"}`, status: http.StatusForbidden},
		{name: "wildcard regex", expr: `up{namespace=~".*"}`, status: http.StatusForbidden},
		{name: "union regex", expr: `up{namespace=~"team-a|team-b"}`, status: http.StatusForbidden},
		{name: "negative regex", expr: `up{namespace!~"team-b"}`, status: http.StatusForbidden},
		{name: "empty namespace", expr: `up{namespace=""}`, status: http.StatusForbidden},
		{name: "hex escape bypass", expr: `up{namespace="team\x2db"}`, status: http.StatusForbidden},
		{name: "single-quote bypass", expr: `up{namespace='team-b'}`, status: http.StatusForbidden},
		{name: "backtick bypass", expr: "up{namespace=`team-b`}", status: http.StatusForbidden},
		{name: "quoted label name bypass", expr: `up{"namespace"="team-b"}`, status: http.StatusForbidden},
		{name: "subquery bypass", expr: `(rate(up{namespace="team-b"}[5m]))[1h:1m]`, status: http.StatusForbidden},
		{name: "or branch bypass", expr: `up{namespace="team-a"} or up{namespace="team-b"}`, status: http.StatusForbidden},
		{name: "and branch bypass", expr: `up and down{namespace!="team-a"}`, status: http.StatusForbidden},
		{name: "unless branch bypass", expr: `up unless down{namespace=~".+"}`, status: http.StatusForbidden},
		{name: "absent bypass", expr: `absent(up{namespace="team-b"})`, status: http.StatusForbidden},
		{name: "scalar bypass", expr: `scalar(up{namespace="team-b"})`, status: http.StatusForbidden},
		{name: "UTF-8 metric with cross-ns", expr: `{"http.requests", namespace="team-b"}`, status: http.StatusForbidden},
		{name: "empty expression", expr: `   `, status: http.StatusBadRequest},
		{name: "unclosed brace", expr: `up{pod="a"`, status: http.StatusBadRequest},
		{name: "unclosed paren", expr: `sum(up`, status: http.StatusBadRequest},
		{name: "unclosed string", expr: `up{pod="a}`, status: http.StatusBadRequest},
	}

	for _, tc := range rejected {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			_, err := EnforcePromQLTenant(tc.expr, "team-a")
			if err == nil {
				t.Fatalf("expected error status %d, got nil", tc.status)
			}
			qe, ok := errors.AsType[*QueryError](err)
			if !ok || qe.Status != tc.status {
				t.Fatalf("got %v, want QueryError status %d", err, tc.status)
			}
		})
	}
}

func TestGatewayAdversarialSmugglingTraversalAndHeaderStripping(t *testing.T) {
	t.Parallel()

	var (
		mu             sync.Mutex
		lastPath       string
		lastQuery      url.Values
		lastForm       url.Values
		lastHeaders    http.Header
		upstreamCalled atomic.Int32
	)
	vmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalled.Add(1)
		rawBody, _ := io.ReadAll(r.Body)
		parsedForm, _ := url.ParseQuery(string(rawBody))
		mu.Lock()
		lastPath = r.URL.Path
		lastQuery = r.URL.Query()
		lastForm = parsedForm
		lastHeaders = r.Header.Clone()
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"success"}`))
	}))
	defer vmSrv.Close()

	tok := "obs_u_security_test_token_123456"
	store := &memoryStore{
		synced: true,
		records: map[string]TenantRecord{
			"team-a": {UserCredentialHashes: []HashEntry{{Hash: HashToken(tok)}}},
		},
	}
	auth, err := NewAuthenticator(AuthConfig{Store: store})
	if err != nil {
		t.Fatal(err)
	}
	gw, err := New(&Config{
		UpstreamURL: vmSrv.URL + "/select/0/prometheus",
		Auth:        auth,
		MaxRange:    24 * time.Hour,
		MaxPoints:   100,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(gw)
	defer srv.Close()

	doReq := func(method, pathAndQuery, body, contentType string, extraHeaders map[string]string) int {
		var bodyReader io.Reader = http.NoBody
		if body != "" {
			bodyReader = strings.NewReader(body)
		}
		req, reqErr := http.NewRequestWithContext(t.Context(), method, srv.URL+pathAndQuery, bodyReader)
		if reqErr != nil {
			t.Fatal(reqErr)
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		for k, v := range extraHeaders {
			req.Header.Set(k, v)
		}
		resp, doErr := http.DefaultClient.Do(req)
		if doErr != nil {
			t.Fatal(doErr)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	// 1. Path traversal & missing /prometheus/ prefix & forbidden VM endpoints.
	blockedPaths := []struct {
		method string
		path   string
		want   int
	}{
		{http.MethodGet, "/ns/team-a/api/v1/query?query=up", http.StatusNotFound},
		{http.MethodGet, "/ns/team-a/prometheus/api/v1/query%2f..%2f..%2fadmin%2ftenants?query=up", http.StatusNotFound},
		{http.MethodGet, "/ns/team-a/prometheus/api/v1/..%2fadmin?query=up", http.StatusNotFound},
		{http.MethodGet, "/ns/team-a/prometheus//api/v1/query?query=up", http.StatusNotFound},
		{http.MethodGet, "/ns/team-a/prometheus/api/v1/metadata", http.StatusForbidden},
		{http.MethodGet, "/ns/team-a/prometheus/federate", http.StatusForbidden},
		{http.MethodGet, "/ns/team-a/prometheus/api/v1/export", http.StatusForbidden},
		{http.MethodPost, "/ns/team-a/prometheus/api/v1/write", http.StatusForbidden},
		{http.MethodPost, "/ns/team-a/prometheus/api/v1/admin/tsdb/delete_series", http.StatusForbidden},
		{http.MethodDelete, "/ns/team-a/prometheus/api/v1/query?query=up", http.StatusForbidden},
	}
	for _, tc := range blockedPaths {
		if got := doReq(tc.method, tc.path, "", "", nil); got != tc.want {
			t.Fatalf("%s %s = %d, want %d", tc.method, tc.path, got, tc.want)
		}
	}

	// 2. Query / form smuggling & timestamp overflow attacks must never reach upstream.
	smuggling := []struct {
		method string
		path   string
		body   string
		ct     string
		want   int
	}{
		{http.MethodGet, "/ns/team-a/prometheus/api/v1/query?query=up;extra_label=namespace=evil", "", "", http.StatusBadRequest},
		{http.MethodGet, "/ns/team-a/prometheus/api/v1/query?query=up&query=down{namespace=%22team-b%22}", "", "", http.StatusForbidden},
		{http.MethodGet, "/ns/team-a/prometheus/api/v1/series?match[]=up&match[]={namespace!=%22team-a%22}", "", "", http.StatusForbidden},
		{http.MethodPost, "/ns/team-a/prometheus/api/v1/query?query=up{namespace=%22team-b%22}", "query=up", "application/x-www-form-urlencoded", http.StatusForbidden},
		{http.MethodPost, "/ns/team-a/prometheus/api/v1/query_range?start=0&end=100", "query=up&start=90&end=100&step=1s", "application/x-www-form-urlencoded", http.StatusBadRequest},
		{http.MethodPost, "/ns/team-a/prometheus/api/v1/query", `{"query":"up"}`, "application/json", http.StatusBadRequest},
		{http.MethodPost, "/ns/team-a/prometheus/api/v1/query", "query=up", "application/x-www-form-urlencoded-evil", http.StatusBadRequest},
		{http.MethodGet, "/ns/team-a/prometheus/api/v1/query_range?query=up&start=0&end=1e25&step=1s", "", "", http.StatusBadRequest},
		{http.MethodGet, "/ns/team-a/prometheus/api/v1/query_range?query=up&start=1000&end=2000&step=1e20", "", "", http.StatusBadRequest},
	}
	for _, tc := range smuggling {
		if got := doReq(tc.method, tc.path, tc.body, tc.ct, nil); got != tc.want {
			t.Fatalf("smuggling %s %s body=%q = %d, want %d", tc.method, tc.path, tc.body, got, tc.want)
		}
	}
	if upstreamCalled.Load() != 0 {
		t.Fatalf("upstream called %d times on blocked requests, want 0", upstreamCalled.Load())
	}

	// 3. Valid POST form rewrites query, strips extra_* and sensitive headers.
	code := doReq(http.MethodPost,
		"/ns/team-a/prometheus/api/v1/query?EXTRA_LABEL=namespace=evil&extra_filters[]={pod=~'.*'}",
		"query=up+or+vector(0)&extra_label=namespace=team-b",
		"application/x-www-form-urlencoded; charset=utf-8",
		map[string]string{
			"X-Scope-Orgid":   "team-b",
			"X-Forwarded-For": "1.2.3.4",
			"X-Kubeport-User": "admin",
			"X-Auth-User":     "admin",
			"Cookie":          "session=secret",
		},
	)
	if code != http.StatusOK {
		t.Fatalf("valid POST status = %d, want 200", code)
	}
	mu.Lock()
	defer mu.Unlock()
	if lastPath != "/select/0/prometheus/api/v1/query" {
		t.Fatalf("unexpected upstream path %q", lastPath)
	}
	if lastQuery.Get("extra_label") != "namespace=team-a" || lastQuery.Get("extra_filters[]") != "" {
		t.Fatalf("unexpected upstream query %v", lastQuery)
	}
	if lastForm.Get("query") != `up{namespace="team-a"} or vector(0)` || lastForm.Get("extra_label") != "namespace=team-a" {
		t.Fatalf("unexpected upstream form %v", lastForm)
	}
	for _, stripped := range []string{"Authorization", "X-Scope-Orgid", "X-Forwarded-For", "X-Kubeport-User", "X-Auth-User", "Cookie"} {
		if v := lastHeaders.Get(stripped); v != "" {
			t.Fatalf("sensitive header %s leaked to upstream: %q", stripped, v)
		}
	}
}

func TestAuthenticatorJWTHardeningAndSingleflight(t *testing.T) {
	t.Parallel()

	pub1, priv1, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub2, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	var jwksCalls, verifyCalls atomic.Int32
	kpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/jwks.json":
			jwksCalls.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]string{
					{"kty": "OKP", "crv": "Ed25519", "kid": "k1", "x": base64.RawURLEncoding.EncodeToString(pub1)},
					{"kty": "OKP", "crv": "Ed25519", "kid": "k2", "x": base64.RawURLEncoding.EncodeToString(pub2)},
				},
			})
		case "/v1/auth/verify":
			verifyCalls.Add(1)
			time.Sleep(15 * time.Millisecond)
			w.Header().Set("X-Kubeport-User", "u1")
			w.Header().Set("X-Kubeport-Namespace", "team-a")
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	defer kpSrv.Close()

	rev := &testSAReviewer{valid: map[string][2]string{"rs256.payload.sig": {"team-a", "default"}}}
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	auth, err := NewAuthenticator(AuthConfig{
		Reviewer:         rev,
		KubeportURL:      kpSrv.URL,
		ExpectedAudience: "metrics",
		RequiredScope:    "metrics:read",
		CacheTTL:         30 * time.Second,
		Now:              func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. alg=none is rejected without calling TokenReview.
	noneJWT := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`)) + ".e30."
	if _, authErr := auth.Authenticate(t.Context(), ExtractedCredential{Token: noneJWT}, "team-a"); authErr == nil {
		t.Fatal("expected alg=none rejection")
	}
	if rev.calls.Load() != 0 {
		t.Fatalf("TokenReview called %d times for alg=none", rev.calls.Load())
	}

	// 2. Concurrent burst of kp_* verify collapses via singleflight into 1 HTTP call.
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			_, e := auth.Authenticate(context.Background(), ExtractedCredential{Token: "kp_burst_token"}, "team-a")
			if e != nil {
				t.Errorf("concurrent verify failed: %v", e)
			}
		})
	}
	wg.Wait()
	if verifyCalls.Load() != 1 {
		t.Fatalf("expected 1 singleflight /v1/auth/verify call, got %d", verifyCalls.Load())
	}

	// 3. STS JWT with aud array succeeds; nbf in future fails; empty kid with 2 JWKS keys fails; conflicting workspace fails.
	validArrayAud := signTestEd25519JWT(t, priv1, "k1", map[string]any{
		"sub": "alice", "aud": []string{"other", "metrics"}, "namespace": "team-a", "scope": "metrics:read",
		"exp": now.Add(5 * time.Minute).Unix(),
	})
	if _, e := auth.Authenticate(t.Context(), ExtractedCredential{Token: validArrayAud}, "team-a"); e != nil {
		t.Fatalf("aud array STS JWT failed: %v", e)
	}

	futureNBF := signTestEd25519JWT(t, priv1, "k1", map[string]any{
		"sub": "alice", "aud": "metrics", "namespace": "team-a", "scope": "metrics:read",
		"nbf": now.Add(5 * time.Minute).Unix(),
		"exp": now.Add(10 * time.Minute).Unix(),
	})
	if _, e := auth.Authenticate(t.Context(), ExtractedCredential{Token: futureNBF}, "team-a"); e == nil {
		t.Fatal("expected future nbf JWT to be rejected")
	}

	emptyKid := signTestEd25519JWT(t, priv1, "", map[string]any{
		"sub": "alice", "aud": "metrics", "namespace": "team-a", "scope": "metrics:read",
		"exp": now.Add(5 * time.Minute).Unix(),
	})
	if _, e := auth.Authenticate(t.Context(), ExtractedCredential{Token: emptyKid}, "team-a"); e == nil {
		t.Fatal("expected empty kid with multiple JWKS keys to be rejected")
	}

	conflictingWS := signTestEd25519JWT(t, priv1, "k1", map[string]any{
		"sub": "alice", "aud": "metrics", "namespace": "team-a", "workspace": "team-b", "scope": "metrics:read",
		"exp": now.Add(5 * time.Minute).Unix(),
	})
	if _, e := auth.Authenticate(t.Context(), ExtractedCredential{Token: conflictingWS}, "team-a"); e == nil {
		t.Fatal("expected conflicting namespace/workspace claims to be rejected")
	}
	if jwksCalls.Load() != 1 {
		t.Fatalf("expected 1 JWKS fetch, got %d", jwksCalls.Load())
	}

	// 4. Singleflight detaches caller ctx cancellation so a cancelled waiter does not abort coalesced callers.
	cancelCtx, cancel := context.WithCancel(t.Context())
	var wgDetached sync.WaitGroup
	errCh := make(chan error, 2)
	wgDetached.Go(func() {
		_, e := auth.Authenticate(cancelCtx, ExtractedCredential{Token: "kp_detach_token"}, "team-a")
		errCh <- e
	})
	wgDetached.Go(func() {
		time.Sleep(2 * time.Millisecond)
		_, e := auth.Authenticate(context.Background(), ExtractedCredential{Token: "kp_detach_token"}, "team-a")
		errCh <- e
	})
	time.Sleep(4 * time.Millisecond)
	cancel()
	wgDetached.Wait()
	close(errCh)
	for e := range errCh {
		if e != nil {
			t.Fatalf("coalesced caller failed after peer ctx cancel: %v", e)
		}
	}
}
