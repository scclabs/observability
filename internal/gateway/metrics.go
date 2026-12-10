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
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var durationBuckets = []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30}

type reqMetricKey struct {
	endpoint    string
	statusClass string
	authSource  string
}

type histData struct {
	buckets [12]uint64
	count   uint64
	sum     float64
}

// Metrics collects low-cardinality Prometheus metrics using Go stdlib only
// to preserve the internal/gateway zero-dependency boundary.
type Metrics struct {
	inflight      atomic.Int64
	syncedTenants func() int
	syncedViews   func() int

	mu           sync.RWMutex
	requests     map[reqMetricKey]uint64
	durations    map[string]*histData
	authFailures map[string]uint64
	guardRejects map[string]uint64
	authCache    map[string]uint64
}

// NewMetrics creates a stdlib-only gateway metrics collector.
func NewMetrics(syncedTenants, syncedViews func() int) *Metrics {
	return &Metrics{
		syncedTenants: syncedTenants,
		syncedViews:   syncedViews,
		requests:      make(map[reqMetricKey]uint64, 32),
		durations:     make(map[string]*histData, 16),
		authFailures:  make(map[string]uint64, 8),
		guardRejects:  make(map[string]uint64, 8),
		authCache:     make(map[string]uint64, 4),
	}
}

func (m *Metrics) IncInflight() {
	if m != nil {
		m.inflight.Add(1)
	}
}

func (m *Metrics) DecInflight() {
	if m != nil {
		m.inflight.Add(-1)
	}
}

func (m *Metrics) ObserveRequest(endpoint string, status int, authSource string, dur time.Duration) {
	if m == nil {
		return
	}
	ep := normalizeMetricEndpoint(endpoint)
	sc := statusClass(status)
	if authSource == "" {
		authSource = "none"
	}
	sec := dur.Seconds()

	m.mu.Lock()
	m.requests[reqMetricKey{endpoint: ep, statusClass: sc, authSource: authSource}]++
	h, ok := m.durations[ep]
	if !ok {
		h = &histData{}
		m.durations[ep] = h
	}
	for i, b := range durationBuckets {
		if sec <= b {
			h.buckets[i]++
		}
	}
	h.count++
	h.sum += sec
	m.mu.Unlock()
}

func (m *Metrics) IncAuthFailure(reason string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.authFailures[reason]++
	m.mu.Unlock()
}

func (m *Metrics) IncGuardRejection(reason string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.guardRejects[reason]++
	m.mu.Unlock()
}

func (m *Metrics) IncAuthCache(result string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.authCache[result]++
	m.mu.Unlock()
}

// Handler returns an http.Handler serving Prometheus exposition format on /metrics.
// Mount this only on the dedicated internal metrics listener, never on the public query port.
func (m *Metrics) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/metrics", m.serveMetrics)
	return mux
}

func (m *Metrics) serveMetrics(w http.ResponseWriter, _ *http.Request) {
	var b strings.Builder
	b.Grow(4096)

	m.mu.RLock()
	reqs := make([]reqMetricKey, 0, len(m.requests))
	for k := range m.requests {
		reqs = append(reqs, k)
	}
	slices.SortFunc(reqs, func(a, c reqMetricKey) int {
		if a.endpoint != c.endpoint {
			return strings.Compare(a.endpoint, c.endpoint)
		}
		if a.statusClass != c.statusClass {
			return strings.Compare(a.statusClass, c.statusClass)
		}
		return strings.Compare(a.authSource, c.authSource)
	})
	b.WriteString("# HELP obs_gateway_requests_total Total HTTP requests handled by observability-gateway.\n")
	b.WriteString("# TYPE obs_gateway_requests_total counter\n")
	for _, k := range reqs {
		fmt.Fprintf(&b, "obs_gateway_requests_total{endpoint=%q,status_class=%q,auth_source=%q} %d\n",
			k.endpoint, k.statusClass, k.authSource, m.requests[k])
	}

	eps := make([]string, 0, len(m.durations))
	for ep := range m.durations {
		eps = append(eps, ep)
	}
	slices.Sort(eps)
	b.WriteString("# HELP obs_gateway_request_duration_seconds Request latency distribution in seconds.\n")
	b.WriteString("# TYPE obs_gateway_request_duration_seconds histogram\n")
	for _, ep := range eps {
		h := m.durations[ep]
		for i, bound := range durationBuckets {
			fmt.Fprintf(&b, "obs_gateway_request_duration_seconds_bucket{endpoint=%q,le=%q} %d\n",
				ep, strconv.FormatFloat(bound, 'f', -1, 64), h.buckets[i])
		}
		fmt.Fprintf(&b, "obs_gateway_request_duration_seconds_bucket{endpoint=%q,le=\"+Inf\"} %d\n", ep, h.count)
		fmt.Fprintf(&b, "obs_gateway_request_duration_seconds_sum{endpoint=%q} %.6f\n", ep, h.sum)
		fmt.Fprintf(&b, "obs_gateway_request_duration_seconds_count{endpoint=%q} %d\n", ep, h.count)
	}

	writeCounterMap(&b, "obs_gateway_auth_failures_total", "Total authentication/authorization rejections.", "reason", m.authFailures)
	writeCounterMap(&b, "obs_gateway_query_guard_rejections_total", "Total query guardrail and rate-limit rejections.", "reason", m.guardRejects)
	writeCounterMap(&b, "obs_gateway_auth_cache_total", "Total auth cache lookups.", "result", m.authCache)
	m.mu.RUnlock()

	b.WriteString("# HELP obs_gateway_inflight_queries Current number of in-flight upstream queries.\n")
	b.WriteString("# TYPE obs_gateway_inflight_queries gauge\n")
	fmt.Fprintf(&b, "obs_gateway_inflight_queries %d\n", m.inflight.Load())

	tenants := 0
	if m.syncedTenants != nil {
		tenants = m.syncedTenants()
	}
	b.WriteString("# HELP obs_gateway_synced_tenants Number of MetricsTenant objects cached by gateway.\n")
	b.WriteString("# TYPE obs_gateway_synced_tenants gauge\n")
	fmt.Fprintf(&b, "obs_gateway_synced_tenants %d\n", tenants)

	views := 0
	if m.syncedViews != nil {
		views = m.syncedViews()
	}
	b.WriteString("# HELP obs_gateway_synced_views Number of MetricsView objects cached by gateway.\n")
	b.WriteString("# TYPE obs_gateway_synced_views gauge\n")
	fmt.Fprintf(&b, "obs_gateway_synced_views %d\n", views)

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(b.String()))
}

func writeCounterMap(b *strings.Builder, name, help, label string, data map[string]uint64) {
	keys := make([]string, 0, len(data))
	for k := range data {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	fmt.Fprintf(b, "# HELP %s %s\n", name, help)
	fmt.Fprintf(b, "# TYPE %s counter\n", name)
	for _, k := range keys {
		fmt.Fprintf(b, "%s{%s=%q} %d\n", name, label, k, data[k])
	}
}

func statusClass(status int) string {
	switch {
	case status >= 200 && status < 300:
		return "2xx"
	case status >= 300 && status < 400:
		return "3xx"
	case status >= 400 && status < 500:
		return "4xx"
	case status >= 500:
		return "5xx"
	default:
		return "other"
	}
}

func normalizeMetricEndpoint(apiPath string) string {
	if strings.HasPrefix(apiPath, "/api/v1/label/") && strings.HasSuffix(apiPath, "/values") {
		return "/api/v1/label/:name/values"
	}
	if strings.HasPrefix(apiPath, "/api/search/tag/") && strings.HasSuffix(apiPath, "/values") {
		return "/api/search/tag/:name/values"
	}
	if apiPath == "" {
		return "other"
	}
	return apiPath
}
