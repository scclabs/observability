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
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type testTenantStore struct {
	synced  bool
	tenants map[string]TenantRecord
}

func (f *testTenantStore) LookupTenant(ns string) (TenantRecord, bool) {
	rec, ok := f.tenants[ns]
	return rec, ok
}

func (f *testTenantStore) HasSynced() bool { return f.synced }

type fakeViewStore struct {
	synced bool
	views  map[string]ViewRecord
}

func (f *fakeViewStore) LookupView(name string) (ViewRecord, bool) {
	v, ok := f.views[name]
	return v, ok
}

func (f *fakeViewStore) HasSynced() bool { return f.synced }

func TestGatewayMetricsRateLimitAuditAndMultiSignal(t *testing.T) {
	var (
		lastMetricQuery  string
		lastMetricFilter string
		lastLogsFilter   string
		lastTracesQ      string
		lastUpstreamAuth string
	)
	vmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastMetricQuery = r.URL.Query().Get("query")
		lastMetricFilter = r.URL.Query().Get("extra_filters[]")
		lastUpstreamAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"status":"success","data":{"resultType":"vector","result":[]}}`)
	}))
	defer vmSrv.Close()

	logsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastLogsFilter = r.URL.Query().Get("extra_stream_filters")
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"_msg":"hello"}`)
	}))
	defer logsSrv.Close()

	tracesSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastTracesQ = r.URL.Query().Get("q")
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"traces":[]}`)
	}))
	defer tracesSrv.Close()

	// File-mounted upstream bearer token (zero K8s Secret RBAC).
	tmpDir := t.TempDir()
	tokFile := filepath.Join(tmpDir, "upstream.tok")
	if err := os.WriteFile(tokFile, []byte("upstream-secret-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rt, err := NewUpstreamTransport(UpstreamTLSAuthConfig{BearerTokenFile: tokFile})
	if err != nil {
		t.Fatalf("NewUpstreamTransport failed: %v", err)
	}

	userTok := UserTokenPrefix + "team_a_secret_token"
	viewTok := ViewTokenPrefix + "view_secret_token"

	tStore := &testTenantStore{
		synced: true,
		tenants: map[string]TenantRecord{
			"team-a": {
				UserCredentialHashes: []HashEntry{{Hash: HashToken(userTok)}},
				Limits:               TenantLimits{QPS: 1, Burst: 2},
			},
		},
	}
	vStore := &fakeViewStore{
		synced: true,
		views: map[string]ViewRecord{
			"team-all": {
				Namespaces:           []string{"team-a", "team-b"},
				UserCredentialHashes: []HashEntry{{Hash: HashToken(viewTok)}},
			},
		},
	}

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	metrics := NewMetrics(func() int { return 1 }, func() int { return 1 })

	auth, err := NewAuthenticator(AuthConfig{
		Store:     tStore,
		ViewStore: vStore,
		Metrics:   metrics,
	})
	if err != nil {
		t.Fatalf("NewAuthenticator failed: %v", err)
	}

	gw, err := New(&Config{
		UpstreamURL:        vmSrv.URL,
		LogsUpstreamURL:    logsSrv.URL,
		TracesUpstreamURL:  tracesSrv.URL,
		Auth:               auth,
		Metrics:            metrics,
		Transport:          rt,
		SlowQueryThreshold: 1 * time.Nanosecond,
		AuditLog:           true,
		Log:                logger,
	})
	if err != nil {
		t.Fatalf("New gateway failed: %v", err)
	}
	gwSrv := httptest.NewServer(gw)
	defer gwSrv.Close()

	// 1. Multi-namespace MetricsView query rewrites PromQL and injects extra_filters[].
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet,
		gwSrv.URL+"/view/team-all/prometheus/api/v1/query?query=up", http.NoBody)
	req.Header.Set("Authorization", "Bearer "+viewTok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("view query status = %d, want 200", resp.StatusCode)
	}
	if lastMetricQuery != `up{namespace=~"^(team-a|team-b)$"}` {
		t.Fatalf("rewritten view query = %q", lastMetricQuery)
	}
	if lastMetricFilter != `{namespace=~"^(team-a|team-b)$"}` {
		t.Fatalf("extra_filters[] = %q", lastMetricFilter)
	}
	if lastUpstreamAuth != "Bearer upstream-secret-token" {
		t.Fatalf("upstream auth = %q, want Bearer upstream-secret-token", lastUpstreamAuth)
	}

	// 2. View query rejects disallowed namespace.
	reqBadView, _ := http.NewRequestWithContext(t.Context(), http.MethodGet,
		gwSrv.URL+"/view/team-all/prometheus/api/v1/query?query=up{namespace=%22kube-system%22}", http.NoBody)
	reqBadView.Header.Set("Authorization", "Bearer "+viewTok)
	respBad, _ := http.DefaultClient.Do(reqBadView)
	_ = respBad.Body.Close()
	if respBad.StatusCode != http.StatusForbidden {
		t.Fatalf("disallowed view namespace status = %d, want 403", respBad.StatusCode)
	}

	// 3. Multi-signal Logs query strips client extra_stream_filters and injects namespace.
	reqLogs, _ := http.NewRequestWithContext(t.Context(), http.MethodGet,
		gwSrv.URL+"/ns/team-a/logs/select/logsql/query?query=error&extra_stream_filters={namespace=%22kube-system%22}", http.NoBody)
	reqLogs.Header.Set("Authorization", "Bearer "+userTok)
	respLogs, _ := http.DefaultClient.Do(reqLogs)
	_ = respLogs.Body.Close()
	if respLogs.StatusCode != http.StatusOK {
		t.Fatalf("logs query status = %d, want 200", respLogs.StatusCode)
	}
	if lastLogsFilter != `{namespace="team-a"}` {
		t.Fatalf("logs extra_stream_filters = %q", lastLogsFilter)
	}

	// 4. Multi-signal Traces query enforces namespace scope.
	reqTraces, _ := http.NewRequestWithContext(t.Context(), http.MethodGet,
		gwSrv.URL+"/ns/team-a/traces/api/search", http.NoBody)
	reqTraces.Header.Set("Authorization", "Bearer "+userTok)
	respTraces, _ := http.DefaultClient.Do(reqTraces)
	_ = respTraces.Body.Close()
	if respTraces.StatusCode != http.StatusOK {
		t.Fatalf("traces query status = %d, want 200", respTraces.StatusCode)
	}
	if lastTracesQ != `{ resource.k8s.namespace.name = "team-a" }` {
		t.Fatalf("traces q = %q", lastTracesQ)
	}

	// 5. Per-tenant QPS rate limit triggers 429 on 3rd burst request for team-a (burst=2 already consumed by logs+traces).
	reqRL, _ := http.NewRequestWithContext(t.Context(), http.MethodGet,
		gwSrv.URL+"/ns/team-a/prometheus/api/v1/query?query=up", http.NoBody)
	reqRL.Header.Set("Authorization", "Bearer "+userTok)
	respRL, _ := http.DefaultClient.Do(reqRL)
	_ = respRL.Body.Close()
	if respRL.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("rate-limited request status = %d, want 429", respRL.StatusCode)
	}
	if respRL.Header.Get("Retry-After") != "1" {
		t.Fatalf("expected Retry-After: 1, got %q", respRL.Header.Get("Retry-After"))
	}

	// 6. Metrics endpoint exposes Prometheus text format and business port does NOT expose /metrics.
	respBizMetrics, _ := http.Get(gwSrv.URL + "/metrics")
	_ = respBizMetrics.Body.Close()
	if respBizMetrics.StatusCode != http.StatusNotFound {
		t.Fatalf("business port /metrics status = %d, want 404", respBizMetrics.StatusCode)
	}

	mRec := httptest.NewRecorder()
	metrics.Handler().ServeHTTP(mRec, httptest.NewRequest(http.MethodGet, "/metrics", http.NoBody))
	if mRec.Code != http.StatusOK {
		t.Fatalf("metrics handler status = %d, want 200", mRec.Code)
	}
	mBody := mRec.Body.String()
	for _, want := range []string{
		"obs_gateway_requests_total",
		"obs_gateway_request_duration_seconds_bucket",
		"obs_gateway_query_guard_rejections_total{reason=\"rate_limited\"} 1",
		"obs_gateway_synced_tenants 1",
		"obs_gateway_synced_views 1",
	} {
		if !strings.Contains(mBody, want) {
			t.Fatalf("metrics output missing %q:\n%s", want, mBody)
		}
	}

	// 7. Audit & slow query logs must NEVER leak credential tokens.
	logged := logBuf.String()
	if strings.Contains(logged, userTok) || strings.Contains(logged, viewTok) || strings.Contains(logged, "upstream-secret-token") {
		t.Fatalf("logs leaked secret token:\n%s", logged)
	}
	if !strings.Contains(logged, "gateway: security audit") || !strings.Contains(logged, "gateway: slow query") {
		t.Fatalf("expected audit and slow query logs, got:\n%s", logged)
	}
}
