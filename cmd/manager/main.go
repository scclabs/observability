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

// Command manager runs the observability control-plane operator.
package main

import (
	"crypto/tls"
	"flag"
	"net/http"
	"os"
	"strings"
	"time"

	_ "k8s.io/client-go/plugin/pkg/client/auth"

	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	"sigs.k8s.io/controller-runtime/pkg/metrics/filters"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	obs "github.com/scclabs/observability/api/v1alpha1"
	"github.com/scclabs/observability/internal/controller"
	"github.com/scclabs/observability/pkg/version"
)

var (
	scheme   = runtime.NewScheme()
	setupLog = ctrl.Log.WithName("setup")
)

func init() {
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))
	utilruntime.Must(obs.AddToScheme(scheme))
}

func main() {
	var (
		metricsAddr          string
		probeAddr            string
		enableLeaderElection bool
		secureMetrics        bool
		enableHTTP2          bool
		configNamespace      string
		configName           string
		autoEnableSelector   string
		tlsOpts              []func(*tls.Config)
	)
	flag.StringVar(&metricsAddr, "metrics-bind-address", "0",
		"Address the metrics endpoint binds to (:8443, :8080, or 0 to disable).")
	flag.StringVar(&probeAddr, "health-probe-bind-address", ":8081", "Address the probe endpoint binds to.")
	flag.BoolVar(&enableLeaderElection, "leader-elect", false, "Enable leader election for controller manager.")
	flag.BoolVar(&secureMetrics, "metrics-secure", true, "Serve the metrics endpoint securely via HTTPS.")
	flag.BoolVar(&enableHTTP2, "enable-http2", false, "Enable HTTP/2 on metrics servers.")
	flag.StringVar(&configNamespace, "config-namespace", "observability-system",
		"Namespace containing observability-config ConfigMap and secrets.")
	flag.StringVar(&configName, "config-name", "observability-config", "Name of the operator configuration ConfigMap.")
	flag.StringVar(&autoEnableSelector, "auto-enable-selector", "",
		"Optional label selector for Namespaces to auto-enable MetricsTenant/default.")

	opts := zap.Options{Development: false}
	opts.BindFlags(flag.CommandLine)
	flag.Parse()

	ctrl.SetLogger(zap.New(zap.UseFlagOptions(&opts)))

	if !enableHTTP2 {
		tlsOpts = append(tlsOpts, func(c *tls.Config) {
			c.NextProtos = []string{"http/1.1"}
		})
	}

	metricsServerOptions := metricsserver.Options{
		BindAddress:   metricsAddr,
		SecureServing: secureMetrics,
		TLSOpts:       tlsOpts,
	}
	if secureMetrics {
		metricsServerOptions.FilterProvider = filters.WithAuthenticationAndAuthorization
	}

	restCfg := ctrl.GetConfigOrDie()
	if restCfg.QPS == 0 {
		restCfg.QPS = 50
		restCfg.Burst = 100
	}

	mgr, err := ctrl.NewManager(restCfg, ctrl.Options{
		Scheme:                 scheme,
		Cache:                  controller.ManagerCacheOptions(configNamespace),
		Metrics:                metricsServerOptions,
		HealthProbeBindAddress: probeAddr,
		LeaderElection:         enableLeaderElection,
		LeaderElectionID:       "observability.obs.scclabs.dev",
	})
	if err != nil {
		setupLog.Error(err, "unable to start manager")
		os.Exit(1)
	}

	var parsedAutoEnableSelector labels.Selector
	if trimmed := strings.TrimSpace(autoEnableSelector); trimmed != "" {
		var parseErr error
		parsedAutoEnableSelector, parseErr = labels.Parse(trimmed)
		if parseErr != nil {
			setupLog.Error(parseErr, "invalid --auto-enable-selector", "selector", trimmed)
			os.Exit(1)
		}
	}

	if err := (&controller.NamespaceReconciler{
		Client:             mgr.GetClient(),
		SystemNamespace:    configNamespace,
		AutoEnableSelector: parsedAutoEnableSelector,
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", "Namespace")
		os.Exit(1)
	}

	grafanaHTTPClient := &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			MaxIdleConns:        64,
			MaxIdleConnsPerHost: 32,
			IdleConnTimeout:     90 * time.Second,
		},
	}

	recorder := mgr.GetEventRecorder("observability-manager")

	if err := (&controller.MetricsTenantReconciler{
		Client:          mgr.GetClient(),
		APIReader:       mgr.GetAPIReader(),
		Scheme:          mgr.GetScheme(),
		Recorder:        recorder,
		ConfigNamespace: configNamespace,
		ConfigName:      configName,
		HTTPClient:      grafanaHTTPClient,
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", "MetricsTenant")
		os.Exit(1)
	}

	if err := (&controller.TenantAlertRuleReconciler{
		Client:          mgr.GetClient(),
		Scheme:          mgr.GetScheme(),
		Recorder:        recorder,
		ConfigNamespace: configNamespace,
		ConfigName:      configName,
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", "TenantAlertRule")
		os.Exit(1)
	}

	if err := (&controller.MetricsViewReconciler{
		Client:          mgr.GetClient(),
		APIReader:       mgr.GetAPIReader(),
		Scheme:          mgr.GetScheme(),
		Recorder:        recorder,
		ConfigNamespace: configNamespace,
		ConfigName:      configName,
		HTTPClient:      grafanaHTTPClient,
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", "MetricsView")
		os.Exit(1)
	}

	if err := mgr.Add(&controller.CardinalityMonitor{
		Client:          mgr.GetClient(),
		Recorder:        recorder,
		ConfigNamespace: configNamespace,
		ConfigName:      configName,
		HTTPClient:      grafanaHTTPClient,
	}); err != nil {
		setupLog.Error(err, "unable to add cardinality monitor")
		os.Exit(1)
	}

	if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
		setupLog.Error(err, "unable to set up health check")
		os.Exit(1)
	}
	if err := mgr.AddReadyzCheck("readyz", healthz.Ping); err != nil {
		setupLog.Error(err, "unable to set up ready check")
		os.Exit(1)
	}

	setupLog.Info("starting observability manager",
		"version", version.Version,
		"commit", version.Commit,
		"configNamespace", configNamespace,
		"configName", configName,
		"autoEnableSelector", strings.TrimSpace(autoEnableSelector),
	)
	if err := mgr.Start(ctrl.SetupSignalHandler()); err != nil {
		setupLog.Error(err, "problem running manager")
		os.Exit(1)
	}
}
