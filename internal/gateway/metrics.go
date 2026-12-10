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
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

var durationBuckets = [...]float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30}

const (
	epQuery = iota
	epQueryRange
	epSeries
	epLabels
	epLabelValues
	epExemplars
	epBuildInfo
	epLogs
	epTraces
	epInvalid
	epOther
	epCount
)

const (
	pathAPIQuery        = "/api/v1/query"
	pathAPIQueryRange   = "/api/v1/query_range"
	pathAPISeries       = "/api/v1/series"
	pathAPILabels       = "/api/v1/labels"
	pathAPIExemplars    = "/api/v1/query_exemplars"
	pathAPIBuildInfo    = "/api/v1/status/buildinfo"
	pathAPITracesSearch = "/api/search"

	authKindCRDUser     = "crd-user"
	authKindCRDGrafana  = "crd-grafana"
	authKindViewUser    = "view-user"
	authKindViewGrafana = "view-grafana"
	authKindK8sSA       = "k8s-sa"
	authKindJWT         = "jwt"

	reasonInvalidToken      = "invalid_token"
	reasonSuspended         = "suspended"
	reasonNamespaceMismatch = "namespace_mismatch"
	reasonForbidden         = "forbidden"

	reasonEndpointForbidden  = "endpoint_forbidden"
	reasonPromQLForbidden    = "promql_forbidden"
	reasonRangeExceeded      = "range_exceeded"
	reasonPointsExceeded     = "points_exceeded"
	reasonConcurrencyLimited = "concurrency_limited"
	reasonRateLimited        = "rate_limited"
	reasonQueryInvalid       = "query_invalid"
)

var endpointNames = [epCount]string{
	epQuery:       pathAPIQuery,
	epQueryRange:  pathAPIQueryRange,
	epSeries:      pathAPISeries,
	epLabels:      pathAPILabels,
	epLabelValues: "/api/v1/label/:name/values",
	epExemplars:   pathAPIExemplars,
	epBuildInfo:   pathAPIBuildInfo,
	epLogs:        "/select/logsql",
	epTraces:      pathAPITracesSearch,
	epInvalid:     "invalid",
	epOther:       "other",
}

const (
	sc2xx = iota
	sc3xx
	sc4xx
	sc5xx
	scOther
	scCount
)

var statusClassNames = [scCount]string{"2xx", "3xx", "4xx", "5xx", "other"}

const (
	srcNone = iota
	srcCRDUser
	srcCRDGrafana
	srcViewUser
	srcViewGrafana
	srcK8sSA
	srcJWT
	srcCount
)

var authSourceNames = [srcCount]string{
	srcNone:        "none",
	srcCRDUser:     authKindCRDUser,
	srcCRDGrafana:  authKindCRDGrafana,
	srcViewUser:    authKindViewUser,
	srcViewGrafana: authKindViewGrafana,
	srcK8sSA:       authKindK8sSA,
	srcJWT:         authKindJWT,
}

const (
	afInvalidToken = iota
	afSuspended
	afNamespaceMismatch
	afForbidden
	afCount
)

var authFailureNames = [afCount]string{
	afInvalidToken:      reasonInvalidToken,
	afSuspended:         reasonSuspended,
	afNamespaceMismatch: reasonNamespaceMismatch,
	afForbidden:         reasonForbidden,
}

const (
	grEndpointForbidden = iota
	grPromQLForbidden
	grRangeExceeded
	grPointsExceeded
	grConcurrencyLimited
	grRateLimited
	grQueryInvalid
	grCount
)

var guardRejectionNames = [grCount]string{
	grEndpointForbidden:  reasonEndpointForbidden,
	grPromQLForbidden:    reasonPromQLForbidden,
	grRangeExceeded:      reasonRangeExceeded,
	grPointsExceeded:     reasonPointsExceeded,
	grConcurrencyLimited: reasonConcurrencyLimited,
	grRateLimited:        reasonRateLimited,
	grQueryInvalid:       reasonQueryInvalid,
}

type atomicHist struct {
	buckets [len(durationBuckets)]atomic.Uint64
	count   atomic.Uint64
	sumNs   atomic.Uint64
}

// Metrics collects low-cardinality Prometheus metrics using Go stdlib only and
// 100% lock-free preallocated atomic slots on the hot path.
type Metrics struct {
	inflight      atomic.Int64
	syncedTenants func() int
	syncedViews   func() int

	requests     [epCount][scCount][srcCount]atomic.Uint64
	durations    [epCount]atomicHist
	authFailures [afCount]atomic.Uint64
	guardRejects [grCount]atomic.Uint64
	cacheHits    atomic.Uint64
	cacheMisses  atomic.Uint64
}

// NewMetrics creates a lock-free stdlib-only gateway metrics collector.
func NewMetrics(syncedTenants, syncedViews func() int) *Metrics {
	return &Metrics{
		syncedTenants: syncedTenants,
		syncedViews:   syncedViews,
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
	ep := endpointIndex(endpoint)
	sc := statusClassIndex(status)
	src := authSourceIndex(authSource)

	m.requests[ep][sc][src].Add(1)

	h := &m.durations[ep]
	sec := dur.Seconds()
	for i, bound := range durationBuckets {
		if sec <= bound {
			h.buckets[i].Add(1)
		}
	}
	h.count.Add(1)
	if dur > 0 {
		h.sumNs.Add(uint64(dur.Nanoseconds()))
	}
}

func (m *Metrics) IncAuthFailure(reason string) {
	if m == nil {
		return
	}
	switch reason {
	case reasonSuspended:
		m.authFailures[afSuspended].Add(1)
	case reasonNamespaceMismatch:
		m.authFailures[afNamespaceMismatch].Add(1)
	case reasonForbidden:
		m.authFailures[afForbidden].Add(1)
	default:
		m.authFailures[afInvalidToken].Add(1)
	}
}

func (m *Metrics) IncGuardRejection(reason string) {
	if m == nil {
		return
	}
	switch reason {
	case reasonEndpointForbidden:
		m.guardRejects[grEndpointForbidden].Add(1)
	case reasonPromQLForbidden:
		m.guardRejects[grPromQLForbidden].Add(1)
	case reasonRangeExceeded:
		m.guardRejects[grRangeExceeded].Add(1)
	case reasonPointsExceeded:
		m.guardRejects[grPointsExceeded].Add(1)
	case reasonConcurrencyLimited:
		m.guardRejects[grConcurrencyLimited].Add(1)
	case reasonRateLimited:
		m.guardRejects[grRateLimited].Add(1)
	default:
		m.guardRejects[grQueryInvalid].Add(1)
	}
}

func (m *Metrics) IncAuthCache(result string) {
	if m == nil {
		return
	}
	if result == "hit" {
		m.cacheHits.Add(1)
	} else {
		m.cacheMisses.Add(1)
	}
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

	b.WriteString("# HELP obs_gateway_requests_total Total HTTP requests handled by observability-gateway.\n")
	b.WriteString("# TYPE obs_gateway_requests_total counter\n")
	for ep := range epCount {
		for sc := range scCount {
			for src := range srcCount {
				if v := m.requests[ep][sc][src].Load(); v > 0 {
					fmt.Fprintf(&b, "obs_gateway_requests_total{endpoint=%q,status_class=%q,auth_source=%q} %d\n",
						endpointNames[ep], statusClassNames[sc], authSourceNames[src], v)
				}
			}
		}
	}

	b.WriteString("# HELP obs_gateway_request_duration_seconds Request latency distribution in seconds.\n")
	b.WriteString("# TYPE obs_gateway_request_duration_seconds histogram\n")
	for ep := range epCount {
		h := &m.durations[ep]
		cnt := h.count.Load()
		if cnt == 0 {
			continue
		}
		for i, bound := range durationBuckets {
			fmt.Fprintf(&b, "obs_gateway_request_duration_seconds_bucket{endpoint=%q,le=%q} %d\n",
				endpointNames[ep], strconv.FormatFloat(bound, 'f', -1, 64), h.buckets[i].Load())
		}
		fmt.Fprintf(&b, "obs_gateway_request_duration_seconds_bucket{endpoint=%q,le=\"+Inf\"} %d\n", endpointNames[ep], cnt)
		fmt.Fprintf(&b, "obs_gateway_request_duration_seconds_sum{endpoint=%q} %.6f\n", endpointNames[ep], float64(h.sumNs.Load())/1e9)
		fmt.Fprintf(&b, "obs_gateway_request_duration_seconds_count{endpoint=%q} %d\n", endpointNames[ep], cnt)
	}

	b.WriteString("# HELP obs_gateway_auth_failures_total Total authentication/authorization rejections.\n")
	b.WriteString("# TYPE obs_gateway_auth_failures_total counter\n")
	for i := range afCount {
		if v := m.authFailures[i].Load(); v > 0 {
			fmt.Fprintf(&b, "obs_gateway_auth_failures_total{reason=%q} %d\n", authFailureNames[i], v)
		}
	}

	b.WriteString("# HELP obs_gateway_query_guard_rejections_total Total query guardrail and rate-limit rejections.\n")
	b.WriteString("# TYPE obs_gateway_query_guard_rejections_total counter\n")
	for i := range grCount {
		if v := m.guardRejects[i].Load(); v > 0 {
			fmt.Fprintf(&b, "obs_gateway_query_guard_rejections_total{reason=%q} %d\n", guardRejectionNames[i], v)
		}
	}

	b.WriteString("# HELP obs_gateway_auth_cache_total Total auth cache lookups.\n")
	b.WriteString("# TYPE obs_gateway_auth_cache_total counter\n")
	if v := m.cacheHits.Load(); v > 0 {
		fmt.Fprintf(&b, "obs_gateway_auth_cache_total{result=\"hit\"} %d\n", v)
	}
	if v := m.cacheMisses.Load(); v > 0 {
		fmt.Fprintf(&b, "obs_gateway_auth_cache_total{result=\"miss\"} %d\n", v)
	}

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

func endpointIndex(apiPath string) int {
	switch apiPath {
	case pathAPIQuery:
		return epQuery
	case pathAPIQueryRange:
		return epQueryRange
	case pathAPISeries:
		return epSeries
	case pathAPILabels:
		return epLabels
	case pathAPIExemplars:
		return epExemplars
	case pathAPIBuildInfo:
		return epBuildInfo
	case "invalid":
		return epInvalid
	}
	if strings.HasPrefix(apiPath, "/api/v1/label/") && strings.HasSuffix(apiPath, "/values") {
		return epLabelValues
	}
	if strings.HasPrefix(apiPath, "/select/logsql/") {
		return epLogs
	}
	if strings.HasPrefix(apiPath, pathAPITracesSearch) || apiPath == "/api/echo" {
		return epTraces
	}
	return epOther
}

func statusClassIndex(status int) int {
	switch {
	case status >= 200 && status < 300:
		return sc2xx
	case status >= 300 && status < 400:
		return sc3xx
	case status >= 400 && status < 500:
		return sc4xx
	case status >= 500:
		return sc5xx
	default:
		return scOther
	}
}

func authSourceIndex(src string) int {
	switch src {
	case authKindCRDUser:
		return srcCRDUser
	case authKindCRDGrafana:
		return srcCRDGrafana
	case authKindViewUser:
		return srcViewUser
	case authKindViewGrafana:
		return srcViewGrafana
	case authKindK8sSA:
		return srcK8sSA
	case authKindJWT:
		return srcJWT
	default:
		return srcNone
	}
}

func normalizeMetricEndpoint(apiPath string) string {
	return endpointNames[endpointIndex(apiPath)]
}
