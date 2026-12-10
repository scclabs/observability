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

// Package config loads and validates the observability operator configuration.
package config

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/yaml"

	obs "github.com/scclabs/observability/api/v1alpha1"
)

const (
	DefaultConfigMapKey            = "config.yaml"
	DefaultOrgPrefix               = "ns:"
	DefaultViewOrgPrefix           = "view:"
	DefaultRotationGracePeriod     = 5 * time.Minute
	DefaultGrafanaSyncInterval     = 30 * time.Minute
	DefaultAlertMinInterval        = 15 * time.Second
	DefaultMaxAlertRulesPerNS      = 50
	DefaultTenantDashboardsMaxPerN = 20
	DefaultTenantDashboardMaxBytes = 512 << 10 // 512 KiB
	DefaultCardinalityInterval     = 5 * time.Minute
	DefaultMaxActiveSeries         = int64(100000)

	AlertBackendNone           = "none"
	AlertBackendVMRule         = "vmrule"
	AlertBackendPrometheusRule = "prometheusrule"
)

// GatewayConfig configures URLs, limits, and credential rotation behavior for observability-gateway.
type GatewayConfig struct {
	// InternalURL is the in-cluster base URL of observability-gateway used by Managed Grafana datasources.
	InternalURL string `json:"internalURL,omitempty"`
	// ExternalURL is the user-facing base URL published into MetricsTenant.status.metricsURL.
	ExternalURL string `json:"externalURL,omitempty"`
	// LogsEnabled toggles multi-signal VictoriaLogs URLs and optional Grafana Logs datasource.
	LogsEnabled bool `json:"logsEnabled,omitempty"`
	// TracesEnabled toggles multi-signal Traces URLs and optional Grafana Traces datasource.
	TracesEnabled bool `json:"tracesEnabled,omitempty"`
	// RotationGracePeriod is how long a rotated-out user credential hash stays valid (default "5m").
	RotationGracePeriod string `json:"rotationGracePeriod,omitempty"`
	// MaxAllowedLimits clamps per-tenant/view spec.limits to protect the cluster.
	MaxAllowedLimits *obs.MetricsTenantLimitsSpec `json:"maxAllowedLimits,omitempty"`
}

// GrafanaLocalUser configures per-namespace local Grafana user provisioning.
type GrafanaLocalUser struct {
	Enabled bool `json:"enabled,omitempty"`
}

// GrafanaTenantDashboards configures GitOps dashboard sync from tenant Namespace ConfigMaps.
type GrafanaTenantDashboards struct {
	Enabled         bool `json:"enabled,omitempty"`
	MaxPerNamespace int  `json:"maxPerNamespace,omitempty"`
	MaxBytes        int  `json:"maxBytes,omitempty"`
}

// GrafanaDashboards configures built-in and tenant dashboard synchronization into tenant Organizations.
type GrafanaDashboards struct {
	Builtin          bool                    `json:"builtin,omitempty"`
	TenantConfigMaps GrafanaTenantDashboards `json:"tenantConfigMaps,omitzero"`
}

// GrafanaConfig configures Managed Grafana Organization and DataSource reconciliation.
type GrafanaConfig struct {
	Enabled         bool              `json:"enabled,omitempty"`
	AdminURL        string            `json:"adminURL,omitempty"`
	ExternalURL     string            `json:"externalURL,omitempty"`
	AdminSecretName string            `json:"adminSecretName,omitempty"`
	OrgPrefix       string            `json:"orgPrefix,omitempty"`
	ViewOrgPrefix   string            `json:"viewOrgPrefix,omitempty"`
	DefaultRole     string            `json:"defaultRole,omitempty"`
	SyncInterval    string            `json:"syncInterval,omitempty"`
	LocalUser       GrafanaLocalUser  `json:"localUser,omitzero"`
	Dashboards      GrafanaDashboards `json:"dashboards,omitzero"`
}

// AlertingConfig configures TenantAlertRule compilation to VMRule or PrometheusRule.
type AlertingConfig struct {
	Backend              string            `json:"backend,omitempty"`
	MaxRulesPerNamespace int               `json:"maxRulesPerNamespace,omitempty"`
	MinInterval          string            `json:"minInterval,omitempty"`
	RuleLabels           map[string]string `json:"ruleLabels,omitempty"`
}

// CardinalityMonitorConfig configures periodic VictoriaMetrics TSDB active series checks.
type CardinalityMonitorConfig struct {
	Enabled                bool   `json:"enabled,omitempty"`
	UpstreamURL            string `json:"upstreamURL,omitempty"`
	Interval               string `json:"interval,omitempty"`
	DefaultMaxActiveSeries int64  `json:"defaultMaxActiveSeries,omitempty"`
}

// NamespaceControllerConfig configures automatic MetricsTenant provisioning on labeled Namespaces.
type NamespaceControllerConfig struct {
	// ExcludedNamespaces lists additional namespaces skipped by NamespaceReconciler.
	ExcludedNamespaces []string `json:"excludedNamespaces,omitempty"`
}

// Config is the root operator configuration stored in observability-config ConfigMap.
type Config struct {
	Gateway             GatewayConfig             `json:"gateway,omitzero"`
	Grafana             GrafanaConfig             `json:"grafana,omitzero"`
	Alerting            AlertingConfig            `json:"alerting,omitzero"`
	CardinalityMonitor  CardinalityMonitorConfig  `json:"cardinalityMonitor,omitzero"`
	NamespaceController NamespaceControllerConfig `json:"namespaceController,omitzero"`

	graceDuration       time.Duration
	graceSet            bool
	grafanaSyncInterval time.Duration
	grafanaSyncSet      bool
	alertMinInterval    time.Duration
	cardinalityInterval time.Duration
}

// GracePeriod returns the parsed credential rotation grace period.
func (c *Config) GracePeriod() time.Duration {
	if c == nil || (!c.graceSet && c.graceDuration <= 0) {
		return DefaultRotationGracePeriod
	}
	return c.graceDuration
}

// GrafanaSyncInterval returns the periodic drift-reconciliation interval (0 disables periodic requeue).
func (c *Config) GrafanaSyncInterval() time.Duration {
	if c == nil || (!c.grafanaSyncSet && c.grafanaSyncInterval <= 0) {
		return DefaultGrafanaSyncInterval
	}
	return c.grafanaSyncInterval
}

// AlertMinInterval returns the minimum allowed evaluation interval for TenantAlertRule.
func (c *Config) AlertMinInterval() time.Duration {
	if c == nil || c.alertMinInterval <= 0 {
		return DefaultAlertMinInterval
	}
	return c.alertMinInterval
}

// CardinalityInterval returns the polling interval for VictoriaMetrics cardinality monitoring.
func (c *Config) CardinalityInterval() time.Duration {
	if c == nil || c.cardinalityInterval <= 0 {
		return DefaultCardinalityInterval
	}
	return c.cardinalityInterval
}

// Parse parses raw YAML into a validated Config with defaults applied.
func Parse(raw []byte) (*Config, error) {
	cfg := &Config{
		Grafana: GrafanaConfig{
			OrgPrefix:     DefaultOrgPrefix,
			ViewOrgPrefix: DefaultViewOrgPrefix,
			DefaultRole:   string(obs.GrafanaRoleViewer),
			Dashboards: GrafanaDashboards{
				Builtin: true,
				TenantConfigMaps: GrafanaTenantDashboards{
					MaxPerNamespace: DefaultTenantDashboardsMaxPerN,
					MaxBytes:        DefaultTenantDashboardMaxBytes,
				},
			},
		},
		Alerting: AlertingConfig{
			Backend:              AlertBackendNone,
			MaxRulesPerNamespace: DefaultMaxAlertRulesPerNS,
		},
		CardinalityMonitor: CardinalityMonitorConfig{
			DefaultMaxActiveSeries: DefaultMaxActiveSeries,
		},
		graceDuration:       DefaultRotationGracePeriod,
		grafanaSyncInterval: DefaultGrafanaSyncInterval,
		alertMinInterval:    DefaultAlertMinInterval,
		cardinalityInterval: DefaultCardinalityInterval,
	}
	if len(strings.TrimSpace(string(raw))) > 0 {
		if err := yaml.Unmarshal(raw, cfg); err != nil {
			return nil, fmt.Errorf("parse observability config YAML: %w", err)
		}
	}

	if err := validateGatewayConfig(cfg); err != nil {
		return nil, err
	}
	if err := validateGrafanaConfig(cfg); err != nil {
		return nil, err
	}
	if err := validateAlertingConfig(cfg); err != nil {
		return nil, err
	}
	if err := validateCardinalityConfig(cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

func validateGatewayConfig(cfg *Config) error {
	cfg.Gateway.InternalURL = strings.TrimRight(strings.TrimSpace(cfg.Gateway.InternalURL), "/")
	cfg.Gateway.ExternalURL = strings.TrimRight(strings.TrimSpace(cfg.Gateway.ExternalURL), "/")
	if err := validateOptionalHTTPURL("gateway.internalURL", cfg.Gateway.InternalURL); err != nil {
		return err
	}
	if err := validateOptionalHTTPURL("gateway.externalURL", cfg.Gateway.ExternalURL); err != nil {
		return err
	}
	if s := strings.TrimSpace(cfg.Gateway.RotationGracePeriod); s != "" {
		d, err := time.ParseDuration(s)
		if err != nil || d < 0 {
			return fmt.Errorf("invalid gateway.rotationGracePeriod %q", s)
		}
		cfg.graceDuration = d
		cfg.graceSet = true
	}
	if lim := cfg.Gateway.MaxAllowedLimits; lim != nil {
		if lim.MaxRange != "" {
			d, err := time.ParseDuration(lim.MaxRange)
			if err != nil || d <= 0 {
				return fmt.Errorf("invalid gateway.maxAllowedLimits.maxRange %q", lim.MaxRange)
			}
		}
	}
	return nil
}

func validateGrafanaConfig(cfg *Config) error {
	cfg.Grafana.AdminURL = strings.TrimRight(strings.TrimSpace(cfg.Grafana.AdminURL), "/")
	cfg.Grafana.ExternalURL = strings.TrimRight(strings.TrimSpace(cfg.Grafana.ExternalURL), "/")
	if err := validateOptionalHTTPURL("grafana.adminURL", cfg.Grafana.AdminURL); err != nil {
		return err
	}
	if err := validateOptionalHTTPURL("grafana.externalURL", cfg.Grafana.ExternalURL); err != nil {
		return err
	}
	cfg.Grafana.AdminSecretName = strings.TrimSpace(cfg.Grafana.AdminSecretName)
	if strings.TrimSpace(cfg.Grafana.OrgPrefix) == "" {
		cfg.Grafana.OrgPrefix = DefaultOrgPrefix
	}
	if strings.TrimSpace(cfg.Grafana.ViewOrgPrefix) == "" {
		cfg.Grafana.ViewOrgPrefix = DefaultViewOrgPrefix
	}
	role := strings.TrimSpace(cfg.Grafana.DefaultRole)
	switch role {
	case "", string(obs.GrafanaRoleViewer):
		cfg.Grafana.DefaultRole = string(obs.GrafanaRoleViewer)
	case string(obs.GrafanaRoleEditor):
		cfg.Grafana.DefaultRole = string(obs.GrafanaRoleEditor)
	default:
		return fmt.Errorf("invalid grafana.defaultRole %q: only Viewer or Editor is permitted (Admin is forbidden)", role)
	}
	if s := strings.TrimSpace(cfg.Grafana.SyncInterval); s != "" {
		if s == "0" {
			cfg.grafanaSyncInterval = 0
			cfg.grafanaSyncSet = true
		} else {
			d, err := time.ParseDuration(s)
			if err != nil || d < 0 {
				return fmt.Errorf("invalid grafana.syncInterval %q", s)
			}
			cfg.grafanaSyncInterval = d
			cfg.grafanaSyncSet = true
		}
	}
	if cfg.Grafana.Dashboards.TenantConfigMaps.MaxPerNamespace <= 0 {
		cfg.Grafana.Dashboards.TenantConfigMaps.MaxPerNamespace = DefaultTenantDashboardsMaxPerN
	}
	if cfg.Grafana.Dashboards.TenantConfigMaps.MaxBytes <= 0 {
		cfg.Grafana.Dashboards.TenantConfigMaps.MaxBytes = DefaultTenantDashboardMaxBytes
	}

	if cfg.Grafana.Enabled {
		if cfg.Grafana.AdminURL == "" {
			return fmt.Errorf("grafana.adminURL is required when grafana.enabled=true")
		}
		if cfg.Grafana.AdminSecretName == "" {
			return fmt.Errorf("grafana.adminSecretName is required when grafana.enabled=true")
		}
		if cfg.Gateway.InternalURL == "" && cfg.Gateway.ExternalURL == "" {
			return fmt.Errorf("gateway.internalURL or gateway.externalURL is required when grafana.enabled=true")
		}
	}
	return nil
}

func validateAlertingConfig(cfg *Config) error {
	backend := strings.ToLower(strings.TrimSpace(cfg.Alerting.Backend))
	if backend == "" {
		backend = AlertBackendNone
	}
	switch backend {
	case AlertBackendNone, AlertBackendVMRule, AlertBackendPrometheusRule:
		cfg.Alerting.Backend = backend
	default:
		return fmt.Errorf("invalid alerting.backend %q: must be none, vmrule, or prometheusrule", cfg.Alerting.Backend)
	}
	if cfg.Alerting.MaxRulesPerNamespace <= 0 {
		cfg.Alerting.MaxRulesPerNamespace = DefaultMaxAlertRulesPerNS
	}
	if s := strings.TrimSpace(cfg.Alerting.MinInterval); s != "" {
		d, err := time.ParseDuration(s)
		if err != nil || d <= 0 {
			return fmt.Errorf("invalid alerting.minInterval %q", s)
		}
		cfg.alertMinInterval = d
	}
	return nil
}

func validateCardinalityConfig(cfg *Config) error {
	cfg.CardinalityMonitor.UpstreamURL = strings.TrimRight(strings.TrimSpace(cfg.CardinalityMonitor.UpstreamURL), "/")
	if err := validateOptionalHTTPURL("cardinalityMonitor.upstreamURL", cfg.CardinalityMonitor.UpstreamURL); err != nil {
		return err
	}
	if s := strings.TrimSpace(cfg.CardinalityMonitor.Interval); s != "" {
		d, err := time.ParseDuration(s)
		if err != nil || d <= 0 {
			return fmt.Errorf("invalid cardinalityMonitor.interval %q", s)
		}
		cfg.cardinalityInterval = d
	}
	if cfg.CardinalityMonitor.DefaultMaxActiveSeries <= 0 {
		cfg.CardinalityMonitor.DefaultMaxActiveSeries = DefaultMaxActiveSeries
	}
	if cfg.CardinalityMonitor.Enabled && cfg.CardinalityMonitor.UpstreamURL == "" {
		return fmt.Errorf("cardinalityMonitor.upstreamURL is required when cardinalityMonitor.enabled=true")
	}
	return nil
}

type cachedConfigEntry struct {
	key             string
	resourceVersion string
	cfg             *Config
}

var globalConfigCache atomic.Pointer[cachedConfigEntry]

// Load fetches and parses the operator ConfigMap using a lock-free ResourceVersion cache;
// a missing ConfigMap returns defaults.
func Load(ctx context.Context, c client.Client, namespace, name string) (*Config, error) {
	if name == "" {
		return Parse(nil)
	}
	cm := &corev1.ConfigMap{}
	err := c.Get(ctx, types.NamespacedName{Namespace: namespace, Name: name}, cm)
	if apierrors.IsNotFound(err) {
		return Parse(nil)
	}
	if err != nil {
		return nil, fmt.Errorf("get ConfigMap %s/%s: %w", namespace, name, err)
	}
	cacheKey := namespace + "/" + name
	if rv := cm.ResourceVersion; rv != "" {
		if entry := globalConfigCache.Load(); entry != nil && entry.key == cacheKey && entry.resourceVersion == rv {
			return entry.cfg, nil
		}
	}
	cfg, parseErr := Parse([]byte(cm.Data[DefaultConfigMapKey]))
	if parseErr != nil {
		return nil, parseErr
	}
	if cm.ResourceVersion != "" {
		globalConfigCache.Store(&cachedConfigEntry{
			key:             cacheKey,
			resourceVersion: cm.ResourceVersion,
			cfg:             cfg,
		})
	}
	return cfg, nil
}

func validateOptionalHTTPURL(field, raw string) error {
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("invalid %s %q: must be an http or https URL with host", field, raw)
	}
	return nil
}
