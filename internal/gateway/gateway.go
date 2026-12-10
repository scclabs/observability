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
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"mime"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/scclabs/observability/internal/promqlguard"
	"github.com/scclabs/observability/pkg/version"
)

const (
	defaultMaxRange           = 14 * 24 * time.Hour
	defaultMaxPoints          = 11000
	defaultMaxConcurrentNS    = 8
	defaultUpstreamTimeout    = 30 * time.Second
	defaultSlowQueryThreshold = 2 * time.Second
	maxFormBodyBytes          = 1 << 20 // 1 MiB
	maxTrackedNamespaces      = 4096
	maxMatchSelectors         = 64
	maxAuditExprLen           = 512
	proxyCopyBufferBytes      = 32 << 10 // 32 KiB
	namespaceLabelName        = "namespace"
	keyStatus                 = "status"

	minUnixTimeSec = -62135596800 // 0001-01-01T00:00:00Z
	maxUnixTimeSec = 253402300799 // 9999-12-31T23:59:59Z
	maxStepSeconds = 100 * 365 * 86400

	msgPostMustBeForm  = "POST requests must use application/x-www-form-urlencoded"
	msgInvalidURLQuery = "invalid URL query parameters"
)

type preparedReqKey struct{}

type preparedUpstream struct {
	apiPath  string
	rawQuery string
	formBody string
	hasForm  bool
	exprHint string
}

type routeKind uint8

const (
	routeMetrics routeKind = iota + 1
	routeViewMetrics
	routeLogs
	routeTraces
)

type parsedRoute struct {
	kind    routeKind
	target  string // namespace or view name
	apiPath string
}

type proxyBufferPool struct {
	pool sync.Pool
}

func newProxyBufferPool() *proxyBufferPool {
	return &proxyBufferPool{
		pool: sync.Pool{
			New: func() any {
				buf := make([]byte, proxyCopyBufferBytes)
				return &buf
			},
		},
	}
}

func (p *proxyBufferPool) Get() []byte {
	return *p.pool.Get().(*[]byte)
}

func (p *proxyBufferPool) Put(b []byte) {
	if cap(b) >= proxyCopyBufferBytes {
		buf := b[:proxyCopyBufferBytes]
		p.pool.Put(&buf)
	}
}

type statusCaptureWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusCaptureWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusCaptureWriter) Flush() {
	if fl, ok := w.ResponseWriter.(http.Flusher); ok {
		fl.Flush()
	}
}

// Config configures the stateless VictoriaMetrics/multi-signal tenant query gateway.
type Config struct {
	UpstreamURL               string
	LogsUpstreamURL           string
	TracesUpstreamURL         string
	Auth                      *Authenticator
	Metrics                   *Metrics
	MaxRange                  time.Duration
	MaxPoints                 int
	MaxConcurrentPerNamespace int
	DefaultQPS                int
	DefaultBurst              int
	UpstreamTimeout           time.Duration
	SlowQueryThreshold        time.Duration
	AuditLog                  bool
	Transport                 http.RoundTripper
	Log                       *slog.Logger
}

// Gateway is the HTTP handler for observability-gateway.
type Gateway struct {
	upstream           *url.URL
	upstreamPrefix     string
	auth               *Authenticator
	metrics            *Metrics
	rateLimiter        *rateLimiter
	concLimiter        *concurrencyLimiter
	maxRange           time.Duration
	maxPoints          int
	maxConcurrentNS    int
	defaultQPS         int
	defaultBurst       int
	upstreamTimeout    time.Duration
	slowQueryThreshold time.Duration
	auditLog           bool
	proxy              *httputil.ReverseProxy
	logsProxy          *httputil.ReverseProxy
	tracesProxy        *httputil.ReverseProxy
	log                *slog.Logger
	now                func() time.Time
}

// New constructs a VictoriaMetrics (and optional Logs/Traces) tenant query gateway.
func New(cfg *Config) (*Gateway, error) {
	if cfg == nil {
		return nil, errors.New("gateway: Config is required")
	}
	target, prefix, err := parseUpstreamURL("UpstreamURL", cfg.UpstreamURL)
	if err != nil {
		return nil, err
	}
	if cfg.Auth == nil {
		return nil, errors.New("gateway: Auth is required")
	}
	maxRange := cfg.MaxRange
	if maxRange <= 0 {
		maxRange = defaultMaxRange
	}
	maxPoints := cfg.MaxPoints
	if maxPoints <= 0 {
		maxPoints = defaultMaxPoints
	}
	maxConc := cfg.MaxConcurrentPerNamespace
	if maxConc <= 0 {
		maxConc = defaultMaxConcurrentNS
	}
	timeout := cfg.UpstreamTimeout
	if timeout <= 0 {
		timeout = defaultUpstreamTimeout
	}
	slowThreshold := cfg.SlowQueryThreshold
	if slowThreshold <= 0 {
		slowThreshold = defaultSlowQueryThreshold
	}
	log := cfg.Log
	if log == nil {
		log = slog.Default()
	}

	transport := cfg.Transport
	if transport == nil {
		transport = &http.Transport{
			Proxy: http.ProxyFromEnvironment,
			DialContext: (&net.Dialer{
				Timeout:   5 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          256,
			MaxIdleConnsPerHost:   256,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   5 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
		}
	}

	gw := &Gateway{
		upstream:           target,
		upstreamPrefix:     prefix,
		auth:               cfg.Auth,
		metrics:            cfg.Metrics,
		rateLimiter:        newRateLimiter(maxTrackedNamespaces),
		concLimiter:        newConcurrencyLimiter(),
		maxRange:           maxRange,
		maxPoints:          maxPoints,
		maxConcurrentNS:    maxConc,
		defaultQPS:         cfg.DefaultQPS,
		defaultBurst:       cfg.DefaultBurst,
		upstreamTimeout:    timeout,
		slowQueryThreshold: slowThreshold,
		auditLog:           cfg.AuditLog,
		log:                log,
		now:                time.Now,
	}

	gw.proxy = newReverseProxy(target, prefix, transport, log, "VictoriaMetrics")

	if rawLogs := strings.TrimSpace(cfg.LogsUpstreamURL); rawLogs != "" {
		lt, lp, lerr := parseUpstreamURL("LogsUpstreamURL", rawLogs)
		if lerr != nil {
			return nil, lerr
		}
		gw.logsProxy = newReverseProxy(lt, lp, transport, log, "VictoriaLogs")
	}
	if rawTraces := strings.TrimSpace(cfg.TracesUpstreamURL); rawTraces != "" {
		tt, tp, terr := parseUpstreamURL("TracesUpstreamURL", rawTraces)
		if terr != nil {
			return nil, terr
		}
		gw.tracesProxy = newReverseProxy(tt, tp, transport, log, "Traces")
	}
	return gw, nil
}

func parseUpstreamURL(name, raw string) (*url.URL, string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, "", fmt.Errorf("gateway: %s is required", name)
	}
	u, err := url.Parse(trimmed)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, "", fmt.Errorf("gateway: invalid %s %q", name, trimmed)
	}
	return &url.URL{Scheme: u.Scheme, Host: u.Host}, strings.TrimRight(u.Path, "/"), nil
}

func newReverseProxy(target *url.URL, prefix string, transport http.RoundTripper, log *slog.Logger, backendName string) *httputil.ReverseProxy {
	return &httputil.ReverseProxy{
		Transport:  transport,
		BufferPool: newProxyBufferPool(),
		Rewrite: func(pr *httputil.ProxyRequest) {
			prep, _ := pr.In.Context().Value(preparedReqKey{}).(preparedUpstream)
			pr.Out.URL = &url.URL{
				Scheme:   target.Scheme,
				Host:     target.Host,
				Path:     prefix + prep.apiPath,
				RawQuery: prep.rawQuery,
			}
			pr.Out.Host = target.Host
			pr.Out.RequestURI = ""
			stripSensitiveHeaders(pr.Out.Header)
			if prep.hasForm {
				pr.Out.Body = io.NopCloser(strings.NewReader(prep.formBody))
				pr.Out.ContentLength = int64(len(prep.formBody))
				pr.Out.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				pr.Out.Header.Del("Transfer-Encoding")
			} else if pr.Out.Method == http.MethodPost {
				pr.Out.Body = http.NoBody
				pr.Out.ContentLength = 0
			}
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, proxyErr error) {
			if errors.Is(proxyErr, context.DeadlineExceeded) {
				writeJSONError(w, http.StatusGatewayTimeout, "upstream "+backendName+" query timed out")
				return
			}
			if errors.Is(proxyErr, context.Canceled) {
				return
			}
			log.Warn("gateway: upstream proxy error", "backend", backendName, "path", r.URL.Path, "err", proxyErr.Error())
			writeJSONError(w, http.StatusBadGateway, "upstream "+backendName+" unavailable")
		},
	}
}

var (
	respHealthOK = []byte("{\"status\":\"ok\"}\n")
	respReadyOK  = []byte("{\"status\":\"ready\"}\n")
	respSyncing  = []byte("{\"status\":\"syncing\"}\n")
)

// ServeHTTP handles health probes and tenant-isolated VictoriaMetrics/Logs/Traces queries.
func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")

	switch r.URL.Path {
	case "/healthz":
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(respHealthOK)
		return
	case "/readyz":
		w.Header().Set("Content-Type", "application/json")
		if !g.auth.Ready() {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write(respSyncing)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(respReadyOK)
		return
	case "/version":
		writeJSON(w, http.StatusOK, map[string]any{
			"version":   version.Version,
			"commit":    version.Commit,
			"buildDate": version.BuildDate,
		})
		return
	}

	start := g.now()
	route, err := parseRoute(r.URL.Path, r.URL.RawPath)
	if err != nil {
		g.metrics.ObserveRequest("invalid", http.StatusNotFound, "none", g.now().Sub(start))
		writeJSONError(w, http.StatusNotFound, err.Error())
		return
	}

	if !g.isAllowedRoute(r.Method, route) {
		g.metrics.IncGuardRejection(reasonEndpointForbidden)
		g.metrics.ObserveRequest(route.apiPath, http.StatusForbidden, "none", g.now().Sub(start))
		g.emitAudit(r, route.target, "", "none", route.apiPath, http.StatusForbidden, reasonEndpointForbidden)
		writeJSONError(w, http.StatusForbidden, "endpoint "+r.Method+" "+route.apiPath+" is not exposed by observability-gateway")
		return
	}

	cred := extractCredential(r)
	id, allowedNamespaces, limits, authErr := g.authenticateRoute(r.Context(), cred, route)
	if authErr != nil {
		if ae, ok := errors.AsType[*AuthError](authErr); ok {
			reason := classifyAuthReason(ae)
			g.metrics.IncAuthFailure(reason)
			g.metrics.ObserveRequest(route.apiPath, ae.Status, "none", g.now().Sub(start))
			g.emitAudit(r, route.target, "", "none", route.apiPath, ae.Status, reason)
			writeJSONError(w, ae.Status, ae.Message)
			return
		}
		g.log.Warn("gateway: auth backend error", "target", route.target, "err", authErr.Error())
		g.metrics.ObserveRequest(route.apiPath, http.StatusBadGateway, "none", g.now().Sub(start))
		writeJSONError(w, http.StatusBadGateway, "authentication service unavailable")
		return
	}

	slotKey := routeSlotKey(route)
	effQPS, effBurst, effConc, effMaxRange, effMaxPoints := g.effectiveLimits(limits)

	if !g.rateLimiter.Allow(slotKey, effQPS, effBurst, g.now()) {
		g.metrics.IncGuardRejection(reasonRateLimited)
		g.metrics.ObserveRequest(route.apiPath, http.StatusTooManyRequests, id.Kind, g.now().Sub(start))
		g.emitAudit(r, route.target, id.User, id.Kind, route.apiPath, http.StatusTooManyRequests, reasonRateLimited)
		w.Header().Set("Retry-After", "1")
		writeJSONError(w, http.StatusTooManyRequests, fmt.Sprintf("tenant %s exceeded rate limit (%d req/s)", route.target, effQPS))
		return
	}

	if !g.concLimiter.Acquire(slotKey, effConc) {
		g.metrics.IncGuardRejection(reasonConcurrencyLimited)
		g.metrics.ObserveRequest(route.apiPath, http.StatusTooManyRequests, id.Kind, g.now().Sub(start))
		g.emitAudit(r, route.target, id.User, id.Kind, route.apiPath, http.StatusTooManyRequests, reasonConcurrencyLimited)
		w.Header().Set("Retry-After", "1")
		writeJSONError(w, http.StatusTooManyRequests, fmt.Sprintf("namespace %s exceeded %d concurrent metric queries", route.target, effConc))
		return
	}
	g.metrics.IncInflight()
	defer func() {
		g.metrics.DecInflight()
		g.concLimiter.Release(slotKey)
	}()

	prep, proxy, prepErr := g.prepareRouteUpstream(r, route, allowedNamespaces, effMaxRange, effMaxPoints)
	if prepErr != nil {
		if qe, ok := errors.AsType[*QueryError](prepErr); ok {
			reason := reasonQueryInvalid
			if qe.Status == http.StatusForbidden {
				reason = reasonPromQLForbidden
			}
			g.metrics.IncGuardRejection(reason)
			g.metrics.ObserveRequest(route.apiPath, qe.Status, id.Kind, g.now().Sub(start))
			g.emitAudit(r, route.target, id.User, id.Kind, route.apiPath, qe.Status, reason)
			writeJSONError(w, qe.Status, qe.Message)
			return
		}
		g.metrics.IncGuardRejection(classifyGuardReason(prepErr))
		g.metrics.ObserveRequest(route.apiPath, http.StatusBadRequest, id.Kind, g.now().Sub(start))
		writeJSONError(w, http.StatusBadRequest, prepErr.Error())
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), g.upstreamTimeout)
	defer cancel()
	ctx = context.WithValue(ctx, preparedReqKey{}, prep)
	cw := &statusCaptureWriter{ResponseWriter: w, status: http.StatusOK}
	proxy.ServeHTTP(cw, r.WithContext(ctx))

	dur := g.now().Sub(start)
	g.metrics.ObserveRequest(route.apiPath, cw.status, id.Kind, dur)
	if dur >= g.slowQueryThreshold {
		g.emitSlowQuery(route.target, id, route.apiPath, cw.status, dur, prep.exprHint)
	}
}

func (g *Gateway) authenticateRoute(ctx context.Context, cred ExtractedCredential, route parsedRoute) (Identity, []string, TenantLimits, error) {
	if route.kind == routeViewMetrics {
		id, rec, err := g.auth.AuthenticateView(ctx, cred, route.target)
		if err != nil {
			return Identity{}, nil, TenantLimits{}, err
		}
		return id, rec.Namespaces, rec.Limits, nil
	}
	id, err := g.auth.Authenticate(ctx, cred, route.target)
	if err != nil {
		return Identity{}, nil, TenantLimits{}, err
	}
	if id.Namespace == "" || id.Namespace != route.target {
		return Identity{}, nil, TenantLimits{}, &AuthError{Status: http.StatusForbidden, Message: "verified namespace mismatch"}
	}
	return id, []string{id.Namespace}, g.auth.LookupTenantLimits(id.Namespace), nil
}

func (g *Gateway) isAllowedRoute(method string, route parsedRoute) bool {
	switch route.kind {
	case routeMetrics, routeViewMetrics:
		return isAllowedMetricsRoute(method, route.apiPath)
	case routeLogs:
		return g.logsProxy != nil && isAllowedLogsRoute(method, route.apiPath)
	case routeTraces:
		return g.tracesProxy != nil && isAllowedTracesRoute(method, route.apiPath)
	default:
		return false
	}
}

func (g *Gateway) prepareRouteUpstream(
	r *http.Request, route parsedRoute, allowedNamespaces []string, maxRange time.Duration, maxPoints int,
) (preparedUpstream, *httputil.ReverseProxy, error) {
	switch route.kind {
	case routeMetrics:
		prep, err := g.prepareUpstreamParams(r, route.apiPath, allowedNamespaces, maxRange, maxPoints)
		return prep, g.proxy, err
	case routeViewMetrics:
		prep, err := g.prepareUpstreamParams(r, route.apiPath, allowedNamespaces, maxRange, maxPoints)
		return prep, g.proxy, err
	case routeLogs:
		if g.logsProxy == nil {
			return preparedUpstream{}, nil, &QueryError{Status: http.StatusNotFound, Message: "logs upstream is not configured"}
		}
		prep, err := g.prepareLogsUpstreamParams(r, route.apiPath, allowedNamespaces[0])
		return prep, g.logsProxy, err
	case routeTraces:
		if g.tracesProxy == nil {
			return preparedUpstream{}, nil, &QueryError{Status: http.StatusNotFound, Message: "traces upstream is not configured"}
		}
		prep, err := g.prepareTracesUpstreamParams(r, route.apiPath, allowedNamespaces[0])
		return prep, g.tracesProxy, err
	default:
		return preparedUpstream{}, nil, &QueryError{Status: http.StatusNotFound, Message: "unsupported route"}
	}
}

func (g *Gateway) effectiveLimits(lim TenantLimits) (qps, burst, maxConc int, maxRange time.Duration, maxPoints int) {
	qps = g.defaultQPS
	if lim.QPS > 0 {
		qps = lim.QPS
	}
	burst = g.defaultBurst
	if lim.Burst > 0 {
		burst = lim.Burst
	}
	maxConc = g.maxConcurrentNS
	if lim.MaxConcurrent > 0 {
		maxConc = lim.MaxConcurrent
	}
	maxRange = g.maxRange
	if lim.MaxRange > 0 {
		maxRange = lim.MaxRange
	}
	maxPoints = g.maxPoints
	if lim.MaxPoints > 0 {
		maxPoints = lim.MaxPoints
	}
	return qps, burst, maxConc, maxRange, maxPoints
}

func routeSlotKey(route parsedRoute) string {
	if route.kind == routeViewMetrics {
		return "view:" + route.target
	}
	return "ns:" + route.target
}

func (g *Gateway) emitAudit(r *http.Request, target, principal, authKind, apiPath string, status int, reason string) {
	if !g.auditLog {
		return
	}
	g.log.Warn("gateway: security audit",
		"target", target,
		"principal", principal,
		"authKind", authKind,
		"method", r.Method,
		"endpoint", normalizeMetricEndpoint(apiPath),
		"status", status,
		"reason", reason,
		"remoteAddr", r.RemoteAddr,
	)
}

func (g *Gateway) emitSlowQuery(target string, id Identity, apiPath string, status int, dur time.Duration, exprHint string) {
	expr := exprHint
	if len(expr) > maxAuditExprLen {
		expr = expr[:maxAuditExprLen] + "..."
	}
	sum := sha256.Sum256([]byte(exprHint))
	g.log.Info("gateway: slow query",
		"target", target,
		"principal", id.User,
		"authKind", id.Kind,
		"endpoint", normalizeMetricEndpoint(apiPath),
		"status", status,
		"durationMs", dur.Milliseconds(),
		"queryHash", hex.EncodeToString(sum[:8]),
		"expr", expr,
	)
}

func classifyAuthReason(ae *AuthError) string {
	msg := strings.ToLower(ae.Message)
	switch {
	case strings.Contains(msg, reasonSuspended):
		return reasonSuspended
	case strings.Contains(msg, "mismatch") || strings.Contains(msg, "not match"):
		return reasonNamespaceMismatch
	case ae.Status == http.StatusForbidden:
		return reasonForbidden
	default:
		return reasonInvalidToken
	}
}

func classifyGuardReason(err error) string {
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "query span"):
		return reasonRangeExceeded
	case strings.Contains(msg, "points"):
		return reasonPointsExceeded
	default:
		return reasonQueryInvalid
	}
}

func parseRoute(rawPath, rawEscaped string) (parsedRoute, error) {
	if rawEscaped != "" && hasUnsafeRawPath(rawEscaped) {
		return parsedRoute{}, errors.New("invalid escaped path segment")
	}
	if hasControlOrSlashBypass(rawPath) {
		return parsedRoute{}, errors.New("invalid path segment")
	}
	trimmed := strings.TrimPrefix(rawPath, "/")
	if rest, isView := strings.CutPrefix(trimmed, "view/"); isView {
		viewName, tail, ok := strings.Cut(rest, "/")
		if !ok || !isValidNamespaceName(viewName) {
			return parsedRoute{}, errors.New("invalid view name in path")
		}
		const promPrefix = "prometheus/"
		if !strings.HasPrefix(tail, promPrefix) {
			return parsedRoute{}, errors.New("expected path /view/{name}/prometheus/api/v1/<endpoint>")
		}
		tail = strings.TrimPrefix(tail, promPrefix)
		if tail == "" {
			return parsedRoute{}, errors.New("missing Prometheus API path")
		}
		api := "/" + tail
		if path.Clean(api) != api {
			return parsedRoute{}, errors.New("invalid path segment")
		}
		return parsedRoute{kind: routeViewMetrics, target: viewName, apiPath: api}, nil
	}

	if !strings.HasPrefix(trimmed, "ns/") {
		return parsedRoute{}, errors.New("expected path /ns/{namespace}/prometheus/api/v1/<endpoint>")
	}
	rest := strings.TrimPrefix(trimmed, "ns/")
	ns, tail, ok := strings.Cut(rest, "/")
	if !ok || !isValidNamespaceName(ns) {
		return parsedRoute{}, errors.New("invalid namespace in path")
	}
	var kind routeKind
	switch {
	case strings.HasPrefix(tail, "prometheus/"):
		kind = routeMetrics
		tail = strings.TrimPrefix(tail, "prometheus/")
	case strings.HasPrefix(tail, "logs/"):
		kind = routeLogs
		tail = strings.TrimPrefix(tail, "logs/")
	case strings.HasPrefix(tail, "traces/"):
		kind = routeTraces
		tail = strings.TrimPrefix(tail, "traces/")
	default:
		return parsedRoute{}, errors.New("expected path /ns/{namespace}/prometheus/api/v1/<endpoint>")
	}
	if tail == "" {
		return parsedRoute{}, errors.New("missing API path")
	}
	api := "/" + tail
	if path.Clean(api) != api {
		return parsedRoute{}, errors.New("invalid path segment")
	}
	return parsedRoute{kind: kind, target: ns, apiPath: api}, nil
}

func hasUnsafeRawPath(raw string) bool {
	if strings.Contains(raw, "//") || strings.Contains(raw, "..") || strings.ContainsAny(raw, "\\;") {
		return true
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < 0x20 || raw[i] == 0x7f {
			return true
		}
		if raw[i] == '%' && i+2 < len(raw) {
			a, b := raw[i+1], raw[i+2]
			// Reject %2f (/), %2e (.), %5c (\), %3b (;), %00 (NUL) in path segments.
			if (a == '2' && (b == 'f' || b == 'F' || b == 'e' || b == 'E')) ||
				(a == '5' && (b == 'c' || b == 'C')) ||
				(a == '3' && (b == 'b' || b == 'B')) ||
				(a == '0' && b == '0') {
				return true
			}
		}
	}
	return false
}

func hasControlOrSlashBypass(p string) bool {
	if strings.Contains(p, "//") || strings.Contains(p, "..") || strings.ContainsAny(p, "\\;") {
		return true
	}
	for i := range len(p) {
		if p[i] < 0x20 || p[i] == 0x7f {
			return true
		}
	}
	return false
}

func isValidNamespaceName(ns string) bool {
	return promqlguard.IsValidNamespaceName(ns)
}

func isAllowedMetricsRoute(method, apiPath string) bool {
	if method != http.MethodGet && method != http.MethodPost && method != http.MethodHead {
		return false
	}
	switch apiPath {
	case pathAPIQuery,
		pathAPIQueryRange,
		pathAPISeries,
		pathAPILabels,
		pathAPIExemplars:
		return true
	case pathAPIBuildInfo:
		return method == http.MethodGet || method == http.MethodHead
	}
	if (method == http.MethodGet || method == http.MethodHead) &&
		strings.HasPrefix(apiPath, "/api/v1/label/") &&
		strings.HasSuffix(apiPath, "/values") {
		mid := strings.TrimSuffix(strings.TrimPrefix(apiPath, "/api/v1/label/"), "/values")
		return isValidLabelName(mid)
	}
	return false
}

func isValidLabelName(name string) bool {
	if name == "" || len(name) > 128 {
		return false
	}
	for i := range len(name) {
		c := name[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || (i > 0 && c >= '0' && c <= '9')
		if !ok {
			return false
		}
	}
	return true
}

func parseQueryAndForm(r *http.Request) (url.Values, url.Values, bool, error) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return nil, nil, false, &QueryError{Status: http.StatusBadRequest, Message: msgInvalidURLQuery}
	}

	var form url.Values
	isFormPOST := false
	if r.Method == http.MethodPost {
		ct := strings.TrimSpace(r.Header.Get("Content-Type"))
		if ct != "" {
			mediaType, _, mimeErr := mime.ParseMediaType(ct)
			if mimeErr != nil || mediaType != "application/x-www-form-urlencoded" {
				return nil, nil, false, &QueryError{Status: http.StatusBadRequest, Message: msgPostMustBeForm}
			}
			isFormPOST = true
		}
		if isFormPOST && r.Body != nil {
			rawBody, readErr := io.ReadAll(io.LimitReader(r.Body, maxFormBodyBytes+1))
			if readErr != nil {
				return nil, nil, false, fmt.Errorf("read request body: %w", readErr)
			}
			if len(rawBody) > maxFormBodyBytes {
				return nil, nil, false, &QueryError{Status: http.StatusBadRequest, Message: "request body exceeds 1 MiB limit"}
			}
			parsed, parseErr := url.ParseQuery(string(rawBody))
			if parseErr != nil {
				return nil, nil, false, &QueryError{Status: http.StatusBadRequest, Message: "invalid form body parameters"}
			}
			form = parsed
		} else if !isFormPOST {
			if r.ContentLength > 0 {
				return nil, nil, false, &QueryError{Status: http.StatusBadRequest, Message: msgPostMustBeForm}
			}
			if r.Body != nil && r.ContentLength < 0 {
				var peek [1]byte
				n, _ := r.Body.Read(peek[:])
				if n > 0 {
					return nil, nil, false, &QueryError{Status: http.StatusBadRequest, Message: msgPostMustBeForm}
				}
			}
		}
	}
	return q, form, isFormPOST, nil
}

func (g *Gateway) prepareUpstreamParams(
	r *http.Request, apiPath string, allowedNamespaces []string, maxRange time.Duration, maxPoints int,
) (preparedUpstream, error) {
	q, form, isFormPOST, err := parseQueryAndForm(r)
	if err != nil {
		return preparedUpstream{}, err
	}

	checkPoints := apiPath == pathAPIQueryRange
	if err := g.validateRangeGuardrails(q, form, checkPoints, maxRange, maxPoints); err != nil {
		return preparedUpstream{}, err
	}

	exprHint, err := enforceValuesPromQL(q, allowedNamespaces)
	if err != nil {
		return preparedUpstream{}, err
	}
	if form != nil {
		formHint, formErr := enforceValuesPromQL(form, allowedNamespaces)
		if formErr != nil {
			return preparedUpstream{}, formErr
		}
		if exprHint == "" {
			exprHint = formHint
		}
	}
	if len(q["match[]"])+len(form["match[]"]) > maxMatchSelectors {
		return preparedUpstream{}, &QueryError{Status: http.StatusBadRequest, Message: "too many match[] selectors"}
	}

	stripExtraLabelParams(q)
	injectNamespaceGuardParam(q, allowedNamespaces)

	prep := preparedUpstream{
		apiPath:  apiPath,
		rawQuery: q.Encode(),
		exprHint: exprHint,
	}
	if isFormPOST {
		if form == nil {
			form = url.Values{}
		}
		stripExtraLabelParams(form)
		injectNamespaceGuardParam(form, allowedNamespaces)
		prep.formBody = form.Encode()
		prep.hasForm = true
	}
	return prep, nil
}

func injectNamespaceGuardParam(vals url.Values, allowedNamespaces []string) {
	if len(allowedNamespaces) == 1 {
		vals.Set("extra_label", namespaceLabelName+"="+allowedNamespaces[0])
		return
	}
	rx := promqlguard.BuildNamespacesRegex(allowedNamespaces)
	vals.Set("extra_filters[]", fmt.Sprintf(`{%s=~%q}`, namespaceLabelName, rx))
}

func enforceValuesPromQL(vals url.Values, allowedNamespaces []string) (string, error) {
	var firstExpr string
	for _, key := range []string{"query", "match[]"} {
		items, ok := vals[key]
		if !ok {
			continue
		}
		for idx, rawExpr := range items {
			var (
				rewritten string
				err       error
			)
			if len(allowedNamespaces) == 1 {
				rewritten, err = EnforcePromQLTenant(rawExpr, allowedNamespaces[0])
			} else {
				rewritten, err = EnforcePromQLNamespaces(rawExpr, allowedNamespaces)
			}
			if err != nil {
				return "", err
			}
			items[idx] = rewritten
			if firstExpr == "" {
				firstExpr = rewritten
			}
		}
	}
	return firstExpr, nil
}

func stripExtraLabelParams(vals url.Values) {
	for k := range vals {
		if hasPrefixFold(k, "extra_") {
			vals.Del(k)
		}
	}
}

func stripSensitiveHeaders(h http.Header) {
	h.Del("Authorization")
	h.Del("Proxy-Authorization")
	h.Del("X-Api-Key")
	h.Del("Cookie")
	h.Del("Forwarded")
	h.Del("X-Real-Ip")
	h.Del("X-Scope-Orgid")
	h.Del("X-Org-Id")
	h.Del("X-Grafana-Org-Id")
	h.Del("Accountid")
	h.Del("Projectid")
	for k := range h {
		if hasPrefixFold(k, "x-auth-") || hasPrefixFold(k, "x-forwarded-") ||
			hasPrefixFold(k, "vl-") || hasPrefixFold(k, "vm-") ||
			hasPrefixFold(k, "x-tenant-") || hasPrefixFold(k, "x-user-") {
			h.Del(k)
		}
	}
}

func hasPrefixFold(s, prefix string) bool {
	return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}

func (g *Gateway) validateRangeGuardrails(q, form url.Values, checkPoints bool, maxRange time.Duration, maxPoints int) error {
	startStr, err := singleUniqueParam(q, form, "start")
	if err != nil {
		return err
	}
	endStr, err := singleUniqueParam(q, form, "end")
	if err != nil {
		return err
	}
	stepStr, err := singleUniqueParam(q, form, "step")
	if err != nil {
		return err
	}

	var endT time.Time
	if endStr != "" {
		if endT, err = parsePromTime(endStr); err != nil {
			return fmt.Errorf("invalid end timestamp: %w", err)
		}
	}
	var step time.Duration
	if checkPoints && stepStr != "" {
		step, err = parsePromDuration(stepStr)
		if err != nil || step <= 0 {
			return fmt.Errorf("invalid step duration %q", stepStr)
		}
	}

	if startStr == "" {
		return nil
	}
	startT, err := parsePromTime(startStr)
	if err != nil {
		return fmt.Errorf("invalid start timestamp: %w", err)
	}
	if endStr == "" {
		endT = g.now().UTC()
	}
	if endT.Before(startT) {
		return errors.New("end timestamp must not be before start timestamp")
	}
	span := endT.Sub(startT)
	if span > maxRange {
		return fmt.Errorf("query span %s exceeds maximum allowed %s", span.Truncate(time.Second), maxRange)
	}
	if checkPoints && step > 0 {
		pointsFloat := math.Ceil(float64(span) / float64(step))
		if pointsFloat > float64(maxPoints) {
			return fmt.Errorf("query_range resolution exceeds maximum allowed %d points", maxPoints)
		}
	}
	return nil
}

func singleUniqueParam(q, form url.Values, key string) (string, error) {
	var val string
	for _, src := range []url.Values{q, form} {
		if src == nil {
			continue
		}
		for _, raw := range src[key] {
			trimmed := strings.TrimSpace(raw)
			if trimmed == "" {
				continue
			}
			if val != "" && trimmed != val {
				return "", fmt.Errorf("conflicting %s parameters", key)
			}
			val = trimmed
		}
	}
	return val, nil
}

func parsePromTime(v string) (time.Time, error) {
	if f, err := strconv.ParseFloat(v, 64); err == nil {
		if math.IsNaN(f) || math.IsInf(f, 0) || f < minUnixTimeSec || f > maxUnixTimeSec {
			return time.Time{}, errors.New("timestamp out of range")
		}
		sec, frac := math.Modf(f)
		return time.Unix(int64(sec), int64(frac*1e9)).UTC(), nil
	}
	if t, err := time.Parse(time.RFC3339Nano, v); err == nil {
		return t.UTC(), nil
	}
	return time.Time{}, fmt.Errorf("unsupported time format %q", v)
}

func parsePromDuration(v string) (time.Duration, error) {
	if f, err := strconv.ParseFloat(v, 64); err == nil {
		if math.IsNaN(f) || math.IsInf(f, 0) || f <= 0 || f > maxStepSeconds {
			return 0, errors.New("duration out of range")
		}
		return time.Duration(f * float64(time.Second)), nil
	}
	if d, err := time.ParseDuration(v); err == nil && d > 0 {
		return d, nil
	}
	if len(v) > 1 {
		unit := v[len(v)-1]
		num, err := strconv.ParseFloat(v[:len(v)-1], 64)
		if err == nil && !math.IsNaN(num) && !math.IsInf(num, 0) && num > 0 {
			switch unit {
			case 'd':
				if num <= 36500 {
					return time.Duration(num * float64(24*time.Hour)), nil
				}
			case 'w':
				if num <= 5200 {
					return time.Duration(num * float64(7*24*time.Hour)), nil
				}
			case 'y':
				if num <= 100 {
					return time.Duration(num * float64(365*24*time.Hour)), nil
				}
			}
		}
	}
	return 0, fmt.Errorf("unsupported duration %q", v)
}

func extractCredential(r *http.Request) ExtractedCredential {
	if user, pass, ok := r.BasicAuth(); ok {
		return ExtractedCredential{
			BasicUser: strings.TrimSpace(user),
			Token:     strings.TrimSpace(pass),
			IsBasic:   true,
		}
	}
	const prefix = "Bearer "
	if auth := r.Header.Get("Authorization"); len(auth) > len(prefix) && strings.EqualFold(auth[:len(prefix)], prefix) {
		return ExtractedCredential{Token: strings.TrimSpace(auth[len(prefix):])}
	}
	return ExtractedCredential{Token: strings.TrimSpace(r.Header.Get("X-Api-Key"))}
}

var jsonErrPool = sync.Pool{
	New: func() any {
		return bytes.NewBuffer(make([]byte, 0, 256))
	},
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	buf := jsonErrPool.Get().(*bytes.Buffer)
	buf.Reset()
	defer jsonErrPool.Put(buf)
	_ = json.NewEncoder(buf).Encode(v)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{
		keyStatus:   "error",
		"errorType": http.StatusText(status),
		"error":     msg,
	})
}
