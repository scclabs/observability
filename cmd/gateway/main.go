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

// Command gateway runs the stateless, namespace-isolated VictoriaMetrics query gateway.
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
			"HTTP listen address",
		)
		upstreamURL = flag.String(
			"upstream-url", envStr("OBS_GATEWAY_UPSTREAM_URL", ""),
			"VictoriaMetrics query base URL",
		)
		crdCredentials = flag.Bool(
			"crd-credentials", envBool("OBS_GATEWAY_CRD_CREDENTIALS", true),
			"Enable MetricsTenant CRD credential authentication",
		)
		k8sTokenReview = flag.Bool(
			"k8s-tokenreview", envBool("OBS_GATEWAY_K8S_TOKENREVIEW", false),
			"Enable Kubernetes ServiceAccount TokenReview authentication",
		)
		kubeconfigPath = flag.String(
			"kubeconfig", envStr("KUBECONFIG", ""),
			"Optional kubeconfig path (defaults to in-cluster config)",
		)
		kubeportURL = flag.String(
			"kubeport-url", envStr("OBS_GATEWAY_KUBEPORT_URL", ""),
			"Optional kp-apiserver base URL for /v1/auth/verify and JWKS",
		)
		expectedAudience = flag.String(
			"expected-audience", envStr("OBS_GATEWAY_EXPECTED_AUDIENCE", "metrics"),
			"Expected aud claim on KubePort STS JWTs",
		)
		requiredScope = flag.String(
			"required-scope", envStr("OBS_GATEWAY_REQUIRED_SCOPE", "metrics:read"),
			"Required scope on KubePort STS JWTs and kp_* API keys",
		)
		authCacheTTL = flag.Duration(
			"auth-cache-ttl", envDur("OBS_GATEWAY_AUTH_CACHE_TTL", 30*time.Second),
			"Cache TTL for /v1/auth/verify and TokenReview responses",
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
		upstreamTimeout = flag.Duration(
			"upstream-timeout", envDur("OBS_GATEWAY_UPSTREAM_TIMEOUT", 30*time.Second),
			"Upstream VictoriaMetrics query timeout",
		)
	)
	flag.Parse()

	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(log)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	var (
		store    gateway.TenantStore
		reviewer gateway.TokenReviewer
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

	auth, err := gateway.NewAuthenticator(gateway.AuthConfig{
		Store:            store,
		Reviewer:         reviewer,
		KubeportURL:      *kubeportURL,
		ExpectedAudience: *expectedAudience,
		RequiredScope:    *requiredScope,
		CacheTTL:         *authCacheTTL,
	})
	if err != nil {
		log.Error("gateway: invalid auth configuration", "err", err.Error())
		os.Exit(1)
	}

	gw, err := gateway.New(&gateway.Config{
		UpstreamURL:               *upstreamURL,
		Auth:                      auth,
		MaxRange:                  *maxRange,
		MaxPoints:                 *maxPoints,
		MaxConcurrentPerNamespace: *maxConcurrentNS,
		UpstreamTimeout:           *upstreamTimeout,
		Log:                       log,
	})
	if err != nil {
		log.Error("gateway: invalid gateway configuration", "err", err.Error())
		os.Exit(1)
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
		"upstream", *upstreamURL,
		"crdCredentials", *crdCredentials,
		"k8sTokenReview", *k8sTokenReview,
		"kubeport", *kubeportURL,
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
