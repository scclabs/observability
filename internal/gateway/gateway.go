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
	"net/http"
	"net/http/httputil"
	"net/url"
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
	namespaceLabelName     = "namespace"
	keyStatus              = "status"
)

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
	if err != nil || u.Scheme == "" || u.Host == "" {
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
	rp := httputil.NewSingleHostReverseProxy(target)
	if cfg.Transport != nil {
		rp.Transport = cfg.Transport
	}
	rp.ErrorHandler = func(w http.ResponseWriter, r *http.Request, proxyErr error) {
		if errors.Is(proxyErr, context.DeadlineExceeded) {
			writeJSONError(w, http.StatusGatewayTimeout, "upstream VictoriaMetrics query timed out")
			return
		}
		if errors.Is(proxyErr, context.Canceled) {
			return
		}
		log.Warn("gateway: upstream proxy error", "path", r.URL.Path, "err", proxyErr.Error())
		writeJSONError(w, http.StatusBadGateway, "upstream VictoriaMetrics unavailable")
	}

	return &Gateway{
		upstream:        target,
		upstreamPrefix:  prefix,
		auth:            cfg.Auth,
		maxRange:        maxRange,
		maxPoints:       maxPoints,
		maxConcurrentNS: maxConc,
		upstreamTimeout: timeout,
		proxy:           rp,
		log:             log,
		now:             time.Now,
		inFlgt:          map[string]int{},
	}, nil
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

	pathNS, apiPath, err := parseTenantMetricsPath(r.URL.Path)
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

	release, admitted := g.acquireNamespaceSlot(ns)
	if !admitted {
		writeJSONError(w, http.StatusTooManyRequests, fmt.Sprintf("namespace %s exceeded %d concurrent metric queries", ns, g.maxConcurrentNS))
		return
	}
	defer release()

	outReq, prepErr := g.prepareUpstreamRequest(r, apiPath, ns)
	if prepErr != nil {
		writeJSONError(w, http.StatusBadRequest, prepErr.Error())
		return
	}

	ctx, cancel := context.WithTimeout(outReq.Context(), g.upstreamTimeout)
	defer cancel()
	g.proxy.ServeHTTP(w, outReq.WithContext(ctx))
}

func parseTenantMetricsPath(rawPath string) (namespace, apiPath string, err error) {
	trimmed := strings.TrimPrefix(rawPath, "/")
	if !strings.HasPrefix(trimmed, "ns/") {
		return "", "", errors.New("expected path /ns/{namespace}/prometheus/api/v1/<endpoint>")
	}
	rest := strings.TrimPrefix(trimmed, "ns/")
	ns, tail, ok := strings.Cut(rest, "/")
	if !ok || !isValidNamespaceName(ns) {
		return "", "", errors.New("invalid namespace in path")
	}
	tail = strings.TrimPrefix(tail, "prometheus/")
	if tail == "" || tail == "prometheus" {
		return "", "", errors.New("missing Prometheus API path")
	}
	if strings.Contains(tail, "..") {
		return "", "", errors.New("invalid path segment")
	}
	return ns, "/" + tail, nil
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

func (g *Gateway) prepareUpstreamRequest(r *http.Request, apiPath, ns string) (*http.Request, error) {
	q := r.URL.Query()
	var form url.Values
	isFormPOST := r.Method == http.MethodPost &&
		strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "application/x-www-form-urlencoded")

	if isFormPOST && r.Body != nil {
		rawBody, err := io.ReadAll(io.LimitReader(r.Body, maxFormBodyBytes+1))
		if err != nil {
			return nil, fmt.Errorf("read request body: %w", err)
		}
		if len(rawBody) > maxFormBodyBytes {
			return nil, errors.New("request body exceeds 1 MiB limit")
		}
		parsed, err := url.ParseQuery(string(rawBody))
		if err != nil {
			return nil, fmt.Errorf("parse form body: %w", err)
		}
		form = parsed
	} else if r.Method == http.MethodPost && r.ContentLength != 0 {
		return nil, errors.New("POST requests must use application/x-www-form-urlencoded")
	}

	checkPoints := apiPath == "/api/v1/query_range"
	if err := g.validateRangeGuardrails(q, form, checkPoints); err != nil {
		return nil, err
	}

	stripExtraLabelParams(q)
	q.Set("extra_label", namespaceLabelName+"="+ns)

	out := r.Clone(r.Context())
	out.URL = &url.URL{
		Scheme:   g.upstream.Scheme,
		Host:     g.upstream.Host,
		Path:     g.upstreamPrefix + apiPath,
		RawQuery: q.Encode(),
	}
	out.Host = g.upstream.Host
	out.RequestURI = ""
	stripSensitiveHeaders(out.Header)

	if isFormPOST {
		stripExtraLabelParams(form)
		form.Set("extra_label", namespaceLabelName+"="+ns)
		encoded := form.Encode()
		out.Body = io.NopCloser(bytes.NewBufferString(encoded))
		out.ContentLength = int64(len(encoded))
		out.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	return out, nil
}

func stripExtraLabelParams(vals url.Values) {
	for k := range vals {
		if strings.HasPrefix(strings.ToLower(k), "extra_") {
			vals.Del(k)
		}
	}
}

func stripSensitiveHeaders(h http.Header) {
	h.Del("Authorization")
	h.Del("X-Api-Key")
	h.Del("Cookie")
	for k := range h {
		lk := strings.ToLower(k)
		if strings.HasPrefix(lk, "x-kubeport-") || strings.HasPrefix(lk, "x-auth-") || strings.HasPrefix(lk, "x-forwarded-") {
			h.Del(k)
		}
	}
}

func (g *Gateway) validateRangeGuardrails(q, form url.Values, checkPoints bool) error {
	getParam := func(k string) string {
		if form != nil {
			if v := strings.TrimSpace(form.Get(k)); v != "" {
				return v
			}
		}
		return strings.TrimSpace(q.Get(k))
	}
	startStr := getParam("start")
	endStr := getParam("end")
	if startStr == "" {
		return nil
	}
	startT, err := parsePromTime(startStr)
	if err != nil {
		return fmt.Errorf("invalid start timestamp: %w", err)
	}
	endT := g.now().UTC()
	if endStr != "" {
		if endT, err = parsePromTime(endStr); err != nil {
			return fmt.Errorf("invalid end timestamp: %w", err)
		}
	}
	if endT.Before(startT) {
		return errors.New("end timestamp must not be before start timestamp")
	}
	span := endT.Sub(startT)
	if span > g.maxRange {
		return fmt.Errorf("query span %s exceeds maximum allowed %s", span.Truncate(time.Second), g.maxRange)
	}
	if checkPoints {
		if stepStr := getParam("step"); stepStr != "" {
			step, err := parsePromDuration(stepStr)
			if err != nil || step <= 0 {
				return fmt.Errorf("invalid step duration %q", stepStr)
			}
			points := int(math.Ceil(float64(span) / float64(step)))
			if points > g.maxPoints {
				return fmt.Errorf("query_range resolution (%d points) exceeds maximum allowed %d", points, g.maxPoints)
			}
		}
	}
	return nil
}

func parsePromTime(v string) (time.Time, error) {
	if f, err := strconv.ParseFloat(v, 64); err == nil {
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return time.Time{}, errors.New("non-finite timestamp")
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
		if math.IsNaN(f) || math.IsInf(f, 0) || f <= 0 {
			return 0, errors.New("non-positive step")
		}
		return time.Duration(f * float64(time.Second)), nil
	}
	if d, err := time.ParseDuration(v); err == nil && d > 0 {
		return d, nil
	}
	if len(v) > 1 {
		unit := v[len(v)-1]
		num, err := strconv.ParseFloat(v[:len(v)-1], 64)
		if err == nil && num > 0 {
			switch unit {
			case 'd':
				return time.Duration(num * float64(24*time.Hour)), nil
			case 'w':
				return time.Duration(num * float64(7*24*time.Hour)), nil
			}
		}
	}
	return 0, fmt.Errorf("unsupported duration %q", v)
}

func (g *Gateway) acquireNamespaceSlot(ns string) (func(), bool) {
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
		return nil, false
	}
	g.inFlgt[ns]++
	var once sync.Once
	return func() {
		once.Do(func() {
			g.mu.Lock()
			g.inFlgt[ns]--
			if g.inFlgt[ns] <= 0 {
				delete(g.inFlgt, ns)
			}
			g.mu.Unlock()
		})
	}, true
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

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{
		keyStatus:   "error",
		"errorType": http.StatusText(status),
		"error":     msg,
	})
}
