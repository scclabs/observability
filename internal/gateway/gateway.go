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

	"github.com/scclabs/observability/pkg/version"
)

const (
	defaultMaxRange        = 14 * 24 * time.Hour
	defaultMaxPoints       = 11000
	defaultMaxConcurrentNS = 8
	defaultUpstreamTimeout = 30 * time.Second
	maxFormBodyBytes       = 1 << 20 // 1 MiB
	maxTrackedNamespaces   = 4096
	maxMatchSelectors      = 64
	proxyCopyBufferBytes   = 32 << 10 // 32 KiB
	namespaceLabelName     = "namespace"
	keyStatus              = "status"

	minUnixTimeSec = -62135596800 // 0001-01-01T00:00:00Z
	maxUnixTimeSec = 253402300799 // 9999-12-31T23:59:59Z
	maxStepSeconds = 100 * 365 * 86400

	msgPostMustBeForm = "POST requests must use application/x-www-form-urlencoded"
)

type preparedReqKey struct{}

type preparedUpstream struct {
	apiPath  string
	rawQuery string
	formBody string
	hasForm  bool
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

// Config configures the stateless VictoriaMetrics tenant query gateway.
type Config struct {
	UpstreamURL               string
	Auth                      *Authenticator
	MaxRange                  time.Duration
	MaxPoints                 int
	MaxConcurrentPerNamespace int
	UpstreamTimeout           time.Duration
	Transport                 http.RoundTripper
	Log                       *slog.Logger
}

// Gateway is the HTTP handler for observability-gateway.
type Gateway struct {
	upstream        *url.URL
	upstreamPrefix  string
	auth            *Authenticator
	maxRange        time.Duration
	maxPoints       int
	maxConcurrentNS int
	upstreamTimeout time.Duration
	proxy           *httputil.ReverseProxy
	log             *slog.Logger
	now             func() time.Time

	mu     sync.Mutex
	inFlgt map[string]int
}

// New constructs a VictoriaMetrics tenant query gateway.
func New(cfg *Config) (*Gateway, error) {
	if cfg == nil {
		return nil, errors.New("gateway: Config is required")
	}
	rawUp := strings.TrimSpace(cfg.UpstreamURL)
	if rawUp == "" {
		return nil, errors.New("gateway: UpstreamURL is required")
	}
	u, err := url.Parse(rawUp)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("gateway: invalid UpstreamURL %q", rawUp)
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
	log := cfg.Log
	if log == nil {
		log = slog.Default()
	}

	prefix := strings.TrimRight(u.Path, "/")
	target := &url.URL{Scheme: u.Scheme, Host: u.Host}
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
		upstream:        target,
		upstreamPrefix:  prefix,
		auth:            cfg.Auth,
		maxRange:        maxRange,
		maxPoints:       maxPoints,
		maxConcurrentNS: maxConc,
		upstreamTimeout: timeout,
		log:             log,
		now:             time.Now,
		inFlgt:          map[string]int{},
	}

	rp := &httputil.ReverseProxy{
		Transport:  transport,
		BufferPool: newProxyBufferPool(),
		Rewrite: func(pr *httputil.ProxyRequest) {
			prep, _ := pr.In.Context().Value(preparedReqKey{}).(preparedUpstream)
			pr.Out.URL = &url.URL{
				Scheme:   gw.upstream.Scheme,
				Host:     gw.upstream.Host,
				Path:     gw.upstreamPrefix + prep.apiPath,
				RawQuery: prep.rawQuery,
			}
			pr.Out.Host = gw.upstream.Host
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
				writeJSONError(w, http.StatusGatewayTimeout, "upstream VictoriaMetrics query timed out")
				return
			}
			if errors.Is(proxyErr, context.Canceled) {
				return
			}
			log.Warn("gateway: upstream proxy error", "path", r.URL.Path, "err", proxyErr.Error())
			writeJSONError(w, http.StatusBadGateway, "upstream VictoriaMetrics unavailable")
		},
	}
	gw.proxy = rp
	return gw, nil
}

// ServeHTTP handles health probes and tenant-isolated VictoriaMetrics queries.
func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")

	switch r.URL.Path {
	case "/healthz":
		writeJSON(w, http.StatusOK, map[string]any{keyStatus: "ok"})
		return
	case "/readyz":
		if !g.auth.Ready() {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{keyStatus: "syncing"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{keyStatus: "ready"})
		return
	case "/version":
		writeJSON(w, http.StatusOK, map[string]any{
			"version":   version.Version,
			"commit":    version.Commit,
			"buildDate": version.BuildDate,
		})
		return
	}

	pathNS, apiPath, err := parseTenantMetricsPath(r.URL.Path, r.URL.RawPath)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, err.Error())
		return
	}
	if !isAllowedMetricsRoute(r.Method, apiPath) {
		writeJSONError(w, http.StatusForbidden, "endpoint "+r.Method+" "+apiPath+" is not exposed by observability-gateway")
		return
	}

	cred := extractCredential(r)
	id, authErr := g.auth.Authenticate(r.Context(), cred, pathNS)
	if authErr != nil {
		if ae, ok := errors.AsType[*AuthError](authErr); ok {
			writeJSONError(w, ae.Status, ae.Message)
			return
		}
		g.log.Warn("gateway: auth backend error", "namespace", pathNS, "err", authErr.Error())
		writeJSONError(w, http.StatusBadGateway, "authentication service unavailable")
		return
	}
	ns := id.Namespace
	if ns == "" || ns != pathNS {
		writeJSONError(w, http.StatusForbidden, "verified namespace mismatch")
		return
	}

	if !g.acquireNamespaceSlot(ns) {
		writeJSONError(w, http.StatusTooManyRequests, fmt.Sprintf("namespace %s exceeded %d concurrent metric queries", ns, g.maxConcurrentNS))
		return
	}
	defer g.releaseNamespaceSlot(ns)

	prep, prepErr := g.prepareUpstreamParams(r, apiPath, ns)
	if prepErr != nil {
		if qe, ok := errors.AsType[*QueryError](prepErr); ok {
			writeJSONError(w, qe.Status, qe.Message)
			return
		}
		writeJSONError(w, http.StatusBadRequest, prepErr.Error())
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), g.upstreamTimeout)
	defer cancel()
	ctx = context.WithValue(ctx, preparedReqKey{}, prep)
	g.proxy.ServeHTTP(w, r.WithContext(ctx))
}

func parseTenantMetricsPath(rawPath, rawEscaped string) (namespace, apiPath string, err error) {
	if rawEscaped != "" && hasUnsafeRawPath(rawEscaped) {
		return "", "", errors.New("invalid escaped path segment")
	}
	if hasControlOrSlashBypass(rawPath) {
		return "", "", errors.New("invalid path segment")
	}
	trimmed := strings.TrimPrefix(rawPath, "/")
	if !strings.HasPrefix(trimmed, "ns/") {
		return "", "", errors.New("expected path /ns/{namespace}/prometheus/api/v1/<endpoint>")
	}
	rest := strings.TrimPrefix(trimmed, "ns/")
	ns, tail, ok := strings.Cut(rest, "/")
	if !ok || !isValidNamespaceName(ns) {
		return "", "", errors.New("invalid namespace in path")
	}
	const promPrefix = "prometheus/"
	if !strings.HasPrefix(tail, promPrefix) {
		return "", "", errors.New("expected path /ns/{namespace}/prometheus/api/v1/<endpoint>")
	}
	tail = strings.TrimPrefix(tail, promPrefix)
	if tail == "" {
		return "", "", errors.New("missing Prometheus API path")
	}
	api := "/" + tail
	if path.Clean(api) != api {
		return "", "", errors.New("invalid path segment")
	}
	return ns, api, nil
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
	if ns == "" || len(ns) > 63 {
		return false
	}
	for i := range len(ns) {
		c := ns[i]
		isLower := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		if !isLower && !isDigit && c != '-' {
			return false
		}
		if (i == 0 || i == len(ns)-1) && c == '-' {
			return false
		}
	}
	return true
}

func isAllowedMetricsRoute(method, apiPath string) bool {
	if method != http.MethodGet && method != http.MethodPost && method != http.MethodHead {
		return false
	}
	switch apiPath {
	case "/api/v1/query",
		"/api/v1/query_range",
		"/api/v1/series",
		"/api/v1/labels",
		"/api/v1/query_exemplars":
		return true
	case "/api/v1/status/buildinfo":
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

func (g *Gateway) prepareUpstreamParams(r *http.Request, apiPath, ns string) (preparedUpstream, error) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return preparedUpstream{}, &QueryError{Status: http.StatusBadRequest, Message: "invalid URL query parameters"}
	}

	var form url.Values
	isFormPOST := false
	if r.Method == http.MethodPost {
		ct := strings.TrimSpace(r.Header.Get("Content-Type"))
		if ct != "" {
			mediaType, _, mimeErr := mime.ParseMediaType(ct)
			if mimeErr != nil || mediaType != "application/x-www-form-urlencoded" {
				return preparedUpstream{}, &QueryError{Status: http.StatusBadRequest, Message: msgPostMustBeForm}
			}
			isFormPOST = true
		}
		if isFormPOST && r.Body != nil {
			rawBody, readErr := io.ReadAll(io.LimitReader(r.Body, maxFormBodyBytes+1))
			if readErr != nil {
				return preparedUpstream{}, fmt.Errorf("read request body: %w", readErr)
			}
			if len(rawBody) > maxFormBodyBytes {
				return preparedUpstream{}, &QueryError{Status: http.StatusBadRequest, Message: "request body exceeds 1 MiB limit"}
			}
			parsed, parseErr := url.ParseQuery(string(rawBody))
			if parseErr != nil {
				return preparedUpstream{}, &QueryError{Status: http.StatusBadRequest, Message: "invalid form body parameters"}
			}
			form = parsed
		} else if !isFormPOST {
			if r.ContentLength > 0 {
				return preparedUpstream{}, &QueryError{Status: http.StatusBadRequest, Message: msgPostMustBeForm}
			}
			if r.Body != nil && r.ContentLength < 0 {
				var peek [1]byte
				n, _ := r.Body.Read(peek[:])
				if n > 0 {
					return preparedUpstream{}, &QueryError{Status: http.StatusBadRequest, Message: msgPostMustBeForm}
				}
			}
		}
	}

	checkPoints := apiPath == "/api/v1/query_range"
	if err := g.validateRangeGuardrails(q, form, checkPoints); err != nil {
		return preparedUpstream{}, err
	}

	if err := enforceValuesPromQL(q, ns); err != nil {
		return preparedUpstream{}, err
	}
	if form != nil {
		if err := enforceValuesPromQL(form, ns); err != nil {
			return preparedUpstream{}, err
		}
	}
	if len(q["match[]"])+len(form["match[]"]) > maxMatchSelectors {
		return preparedUpstream{}, &QueryError{Status: http.StatusBadRequest, Message: "too many match[] selectors"}
	}

	stripExtraLabelParams(q)
	extraVal := namespaceLabelName + "=" + ns
	q.Set("extra_label", extraVal)

	prep := preparedUpstream{
		apiPath:  apiPath,
		rawQuery: q.Encode(),
	}
	if isFormPOST {
		if form == nil {
			form = url.Values{}
		}
		stripExtraLabelParams(form)
		form.Set("extra_label", extraVal)
		prep.formBody = form.Encode()
		prep.hasForm = true
	}
	return prep, nil
}

func enforceValuesPromQL(vals url.Values, ns string) error {
	for _, key := range []string{"query", "match[]"} {
		items, ok := vals[key]
		if !ok {
			continue
		}
		for idx, rawExpr := range items {
			rewritten, err := EnforcePromQLTenant(rawExpr, ns)
			if err != nil {
				return err
			}
			items[idx] = rewritten
		}
	}
	return nil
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
	for k := range h {
		if hasPrefixFold(k, "x-kubeport-") || hasPrefixFold(k, "x-auth-") || hasPrefixFold(k, "x-forwarded-") {
			h.Del(k)
		}
	}
}

func hasPrefixFold(s, prefix string) bool {
	return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}

func (g *Gateway) validateRangeGuardrails(q, form url.Values, checkPoints bool) error {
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
	if span > g.maxRange {
		return fmt.Errorf("query span %s exceeds maximum allowed %s", span.Truncate(time.Second), g.maxRange)
	}
	if checkPoints && step > 0 {
		pointsFloat := math.Ceil(float64(span) / float64(step))
		if pointsFloat > float64(g.maxPoints) {
			return fmt.Errorf("query_range resolution exceeds maximum allowed %d points", g.maxPoints)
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

func (g *Gateway) acquireNamespaceSlot(ns string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.inFlgt) >= maxTrackedNamespaces {
		for k, v := range g.inFlgt {
			if v <= 0 {
				delete(g.inFlgt, k)
			}
		}
	}
	if g.inFlgt[ns] >= g.maxConcurrentNS {
		return false
	}
	g.inFlgt[ns]++
	return true
}

func (g *Gateway) releaseNamespaceSlot(ns string) {
	g.mu.Lock()
	g.inFlgt[ns]--
	if g.inFlgt[ns] <= 0 {
		delete(g.inFlgt, ns)
	}
	g.mu.Unlock()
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
