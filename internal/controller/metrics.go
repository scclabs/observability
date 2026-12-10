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

package controller

import (
	"github.com/prometheus/client_golang/prometheus"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"
)

var (
	metricTenantsByPhase = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "obs_manager_tenants_total",
			Help: "Current number of MetricsTenant resources by phase.",
		},
		[]string{"phase"},
	)

	metricGrafanaSyncDuration = prometheus.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "obs_manager_grafana_sync_duration_seconds",
			Help:    "Duration of Managed Grafana Org reconciliation calls.",
			Buckets: prometheus.DefBuckets,
		},
		[]string{"result"},
	)

	metricCredentialRotations = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "obs_manager_credential_rotations_total",
			Help: "Total number of tenant/view credential rotations performed.",
		},
		[]string{"trigger"},
	)

	metricAlertRulesCompiled = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "obs_manager_alert_rules_total",
			Help: "Number of compiled tenant alerting rules per namespace.",
		},
		[]string{"namespace"},
	)

	metricTenantActiveSeries = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "obs_tenant_active_series",
			Help: "Latest observed active time series count per tenant namespace from VictoriaMetrics TSDB status.",
		},
		[]string{"namespace"},
	)
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		metricTenantsByPhase,
		metricGrafanaSyncDuration,
		metricCredentialRotations,
		metricAlertRulesCompiled,
		metricTenantActiveSeries,
	)
}
