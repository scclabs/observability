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

// Command gateway runs the stateless, namespace-isolated VictoriaMetrics/multi-signal query gateway.
package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/scclabs/observability/internal/gateway"
	"github.com/scclabs/observability/internal/gateway/k8sstore"
	"github.com/scclabs/observability/pkg/version"
)

func main() {
	var (
		listenAddr = flag.String(
			"listen-addr", envStr("OBS_GATEWAY_LISTEN_ADDR", ":8081"),
			"HTTP listen address for tenant queries",
		)
		metricsListenAddr = flag.String(
			"metrics-listen-addr", envStr("OBS_GATEWAY_METRICS_LISTEN_ADDR", ":9090"),
			"Internal HTTP listen address for Prometheus /metrics (empty to disable)",
		)
		configNamespace = flag.String(
			"config-namespace", envStr("OBS_GATEWAY_CONFIG_NAMESPACE", "observability-system"),
			"Platform namespace containing MetricsView resources",
		)
		upstreamURL = flag.String(
			"upstream-url", envStr("OBS_GATEWAY_UPSTREAM_URL", ""),
			"VictoriaMetrics query base URL",
		)
		logsUpstreamURL = flag.String(
			"logs-upstream-url", envStr("OBS_GATEWAY_LOGS_UPSTREAM_URL", ""),
			"Optional VictoriaLogs query base URL",
		)
		tracesUpstreamURL = flag.String(
			"traces-upstream-url", envStr("OBS_GATEWAY_TRACES_UPSTREAM_URL", ""),
			"Optional Tempo/VictoriaTraces query base URL",
		)
		upstreamBearerFile = flag.String(
			"upstream-bearer-token-file", envStr("OBS_GATEWAY_UPSTREAM_BEARER_TOKEN_FILE", ""),
			"Optional mounted file path containing upstream Bearer token",
		)
		upstreamBasicFile = flag.String(
			"upstream-basic-auth-file", envStr("OBS_GATEWAY_UPSTREAM_BASIC_AUTH_FILE", ""),
			"Optional mounted file path containing upstream username:password",
		)
		upstreamCAFile = flag.String(
			"upstream-ca-file", envStr("OBS_GATEWAY_UPSTREAM_CA_FILE", ""),
			"Optional PEM CA bundle for upstream TLS",
		)
		upstreamClientCert = flag.String(
			"upstream-client-cert-file", envStr("OBS_GATEWAY_UPSTREAM_CLIENT_CERT_FILE", ""),
			"Optional client TLS certificate for upstream mTLS",
		)
		upstreamClientKey = flag.String(
			"upstream-client-key-file", envStr("OBS_GATEWAY_UPSTREAM_CLIENT_KEY_FILE", ""),
			"Optional client TLS key for upstream mTLS",
		)
		crdCredentials = flag.Bool(
			"crd-credentials", envBool("OBS_GATEWAY_CRD_CREDENTIALS", true),
			"Enable MetricsTenant and MetricsView CRD credential authentication",
		)
		k8sTokenReview = flag.Bool(
			"k8s-tokenreview", envBool("OBS_GATEWAY_K8S_TOKENREVIEW", false),
			"Enable Kubernetes ServiceAccount TokenReview authentication",
		)
		kubeconfigPath = flag.String(
			"kubeconfig", envStr("KUBECONFIG", ""),
			"Optional kubeconfig path (defaults to in-cluster config)",
		)
		jwtJWKSURL = flag.String(
			"jwt-jwks-url", envStr("OBS_GATEWAY_JWT_JWKS_URL", ""),
			"Optional standard Ed25519 (EdDSA) JWKS URL for JWT authentication",
		)
		expectedAudience = flag.String(
			"jwt-audience", envStr("OBS_GATEWAY_JWT_AUDIENCE", "metrics"),
			"Expected aud claim on EdDSA JWTs",
		)
		requiredScope = flag.String(
			"jwt-scope", envStr("OBS_GATEWAY_JWT_SCOPE", "metrics:read"),
			"Required scope on EdDSA JWTs",
		)
		namespaceClaim = flag.String(
			"jwt-namespace-claim", envStr("OBS_GATEWAY_JWT_NAMESPACE_CLAIM", "namespace"),
			"JWT claim name carrying the authorized namespace",
		)
		authCacheTTL = flag.Duration(
			"auth-cache-ttl", envDur("OBS_GATEWAY_AUTH_CACHE_TTL", 30*time.Second),
			"Cache TTL for TokenReview responses",
		)
		maxRange = flag.Duration(
			"max-range", envDur("OBS_GATEWAY_MAX_RANGE", 14*24*time.Hour),
			"Maximum allowed (end - start) span",
		)
		maxPoints = flag.Int(
			"max-points", envInt("OBS_GATEWAY_MAX_POINTS", 11000),
			"Maximum allowed (end - start)/step points on /api/v1/query_range",
		)
		maxConcurrentNS = flag.Int(
			"max-concurrent-per-ns", envInt("OBS_GATEWAY_MAX_CONCURRENT_PER_NS", 8),
			"Maximum concurrent in-flight queries per namespace",
		)
		defaultQPS = flag.Int(
			"default-qps", envInt("OBS_GATEWAY_DEFAULT_QPS", 0),
			"Default per-namespace QPS rate limit (0 disables global QPS limit)",
		)
		defaultBurst = flag.Int(
			"default-burst", envInt("OBS_GATEWAY_DEFAULT_BURST", 0),
			"Default per-namespace token bucket burst",
		)
		upstreamTimeout = flag.Duration(
			"upstream-timeout", envDur("OBS_GATEWAY_UPSTREAM_TIMEOUT", 30*time.Second),
			"Upstream query timeout",
		)
		slowQueryThreshold = flag.Duration(
			"slow-query-threshold", envDur("OBS_GATEWAY_SLOW_QUERY_THRESHOLD", 2*time.Second),
			"Threshold above which queries are logged as slow queries",
		)
		auditLog = flag.Bool(
			"audit-log", envBool("OBS_GATEWAY_AUDIT_LOG", true),
			"Enable redacted security audit logging for 401/403/429 and PromQL rejections",
		)
	)
	flag.Parse()

	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(log)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	var (
		store     gateway.TenantStore
		viewStore gateway.ViewStore
		reviewer  gateway.TokenReviewer
		countNS   func() int
		countView func() int
	)
	if *crdCredentials || *k8sTokenReview {
		restCfg, err := loadKubeConfig(*kubeconfigPath)
		if err != nil {
			log.Error("gateway: failed to load Kubernetes client config", "err", err.Error())
			os.Exit(1)
		}
		if *crdCredentials {
			dyn, dynErr := dynamic.NewForConfig(restCfg)
			if dynErr != nil {
				log.Error("gateway: failed to create dynamic client", "err", dynErr.Error())
				os.Exit(1)
			}
			ks := k8sstore.New(dyn, 10*time.Minute)
			go ks.Start(ctx)
			store = ks
			countNS = ks.TenantCount

			vs := k8sstore.NewViewStore(dyn, *configNamespace, 10*time.Minute)
			go vs.Start(ctx)
			viewStore = vs
			countView = vs.ViewCount
		}
		if *k8sTokenReview {
			cs, csErr := kubernetes.NewForConfig(restCfg)
			if csErr != nil {
				log.Error("gateway: failed to create Kubernetes client", "err", csErr.Error())
				os.Exit(1)
			}
			reviewer = &k8sstore.ServiceAccountReviewer{Client: cs}
		}
	}

	metrics := gateway.NewMetrics(countNS, countView)

	transport, err := gateway.NewUpstreamTransport(gateway.UpstreamTLSAuthConfig{
		BearerTokenFile: *upstreamBearerFile,
		BasicAuthFile:   *upstreamBasicFile,
		CAFile:          *upstreamCAFile,
		ClientCertFile:  *upstreamClientCert,
		ClientKeyFile:   *upstreamClientKey,
	})
	if err != nil {
		log.Error("gateway: invalid upstream TLS/auth configuration", "err", err.Error())
		os.Exit(1)
	}

	auth, err := gateway.NewAuthenticator(gateway.AuthConfig{
		Store:            store,
		ViewStore:        viewStore,
		Reviewer:         reviewer,
		JWKSURL:          *jwtJWKSURL,
		ExpectedAudience: *expectedAudience,
		RequiredScope:    *requiredScope,
		NamespaceClaim:   *namespaceClaim,
		CacheTTL:         *authCacheTTL,
		Metrics:          metrics,
	})
	if err != nil {
		log.Error("gateway: invalid auth configuration", "err", err.Error())
		os.Exit(1)
	}

	gw, err := gateway.New(&gateway.Config{
		UpstreamURL:               *upstreamURL,
		LogsUpstreamURL:           *logsUpstreamURL,
		TracesUpstreamURL:         *tracesUpstreamURL,
		Auth:                      auth,
		Metrics:                   metrics,
		MaxRange:                  *maxRange,
		MaxPoints:                 *maxPoints,
		MaxConcurrentPerNamespace: *maxConcurrentNS,
		DefaultQPS:                *defaultQPS,
		DefaultBurst:              *defaultBurst,
		UpstreamTimeout:           *upstreamTimeout,
		SlowQueryThreshold:        *slowQueryThreshold,
		AuditLog:                  *auditLog,
		Transport:                 transport,
		Log:                       log,
	})
	if err != nil {
		log.Error("gateway: invalid gateway configuration", "err", err.Error())
		os.Exit(1)
	}

	if addr := strings.TrimSpace(*metricsListenAddr); addr != "" {
		metricsSrv := &http.Server{
			Addr:              addr,
			Handler:           metrics.Handler(),
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      10 * time.Second,
		}
		go func() {
			log.Info("observability-gateway: metrics listening", "addr", addr)
			if mErr := metricsSrv.ListenAndServe(); mErr != nil && !errors.Is(mErr, http.ErrServerClosed) {
				log.Error("observability-gateway: metrics server failed", "err", mErr.Error())
			}
		}()
		go func() {
			<-ctx.Done()
			shCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = metricsSrv.Shutdown(shCtx)
		}()
	}

	srv := &http.Server{
		Addr:              *listenAddr,
		Handler:           gw,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      *upstreamTimeout + 10*time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	go func() {
		<-ctx.Done()
		shCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(shCtx)
	}()

	log.Info("observability-gateway: listening",
		"addr", *listenAddr,
		"metricsAddr", *metricsListenAddr,
		"upstream", *upstreamURL,
		"logsUpstream", *logsUpstreamURL,
		"tracesUpstream", *tracesUpstreamURL,
		"crdCredentials", *crdCredentials,
		"k8sTokenReview", *k8sTokenReview,
		"jwtJWKS", *jwtJWKSURL,
		"defaultQPS", *defaultQPS,
		"version", version.Version,
		"commit", version.Commit,
	)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Error("observability-gateway: server failed", "err", err.Error())
		os.Exit(1)
	}
}

func loadKubeConfig(kubeconfig string) (*rest.Config, error) {
	if strings.TrimSpace(kubeconfig) != "" {
		return clientcmd.BuildConfigFromFlags("", kubeconfig)
	}
	return rest.InClusterConfig()
}

func envStr(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func envBool(key string, def bool) bool {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			return b
		}
	}
	return def
}

func envDur(key string, def time.Duration) time.Duration {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			return d
		}
	}
	return def
}

func envInt(key string, def int) int {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}
