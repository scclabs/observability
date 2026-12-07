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
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/yaml"

	obs "github.com/scclabs/observability/api/v1alpha1"
)

const (
	DefaultConfigMapKey        = "config.yaml"
	DefaultOrgPrefix           = "ns:"
	DefaultRotationGracePeriod = 5 * time.Minute
)

// GatewayConfig configures URLs and credential rotation behavior for observability-gateway.
type GatewayConfig struct {
	// InternalURL is the in-cluster base URL of observability-gateway used by Managed Grafana datasources.
	InternalURL string `json:"internalURL,omitempty"`
	// ExternalURL is the user-facing base URL published into MetricsTenant.status.metricsURL.
	ExternalURL string `json:"externalURL,omitempty"`
	// RotationGracePeriod is how long a rotated-out user credential hash stays valid (default "5m").
	RotationGracePeriod string `json:"rotationGracePeriod,omitempty"`
}

// GrafanaLocalUser configures per-namespace local Grafana user provisioning.
type GrafanaLocalUser struct {
	Enabled bool `json:"enabled,omitempty"`
}

// GrafanaDashboards configures built-in dashboard synchronization into tenant Organizations.
type GrafanaDashboards struct {
	Builtin bool `json:"builtin,omitempty"`
}

// GrafanaConfig configures Managed Grafana Organization and DataSource reconciliation.
type GrafanaConfig struct {
	Enabled         bool              `json:"enabled,omitempty"`
	AdminURL        string            `json:"adminURL,omitempty"`
	ExternalURL     string            `json:"externalURL,omitempty"`
	AdminSecretName string            `json:"adminSecretName,omitempty"`
	OrgPrefix       string            `json:"orgPrefix,omitempty"`
	DefaultRole     string            `json:"defaultRole,omitempty"`
	LocalUser       GrafanaLocalUser  `json:"localUser,omitzero"`
	Dashboards      GrafanaDashboards `json:"dashboards,omitzero"`
}

// Config is the root operator configuration stored in observability-config ConfigMap.
type Config struct {
	Gateway GatewayConfig `json:"gateway,omitzero"`
	Grafana GrafanaConfig `json:"grafana,omitzero"`

	graceDuration time.Duration
	graceSet      bool
}

// GracePeriod returns the parsed credential rotation grace period.
func (c *Config) GracePeriod() time.Duration {
	if c == nil || (!c.graceSet && c.graceDuration <= 0) {
		return DefaultRotationGracePeriod
	}
	return c.graceDuration
}

// Parse parses raw YAML into a validated Config with defaults applied.
func Parse(raw []byte) (*Config, error) {
	cfg := &Config{
		Grafana: GrafanaConfig{
			OrgPrefix:   DefaultOrgPrefix,
			DefaultRole: string(obs.GrafanaRoleViewer),
			Dashboards:  GrafanaDashboards{Builtin: true},
		},
		graceDuration: DefaultRotationGracePeriod,
	}
	if len(strings.TrimSpace(string(raw))) > 0 {
		if err := yaml.Unmarshal(raw, cfg); err != nil {
			return nil, fmt.Errorf("parse observability config YAML: %w", err)
		}
	}

	cfg.Gateway.InternalURL = strings.TrimRight(strings.TrimSpace(cfg.Gateway.InternalURL), "/")
	cfg.Gateway.ExternalURL = strings.TrimRight(strings.TrimSpace(cfg.Gateway.ExternalURL), "/")
	if err := validateOptionalHTTPURL("gateway.internalURL", cfg.Gateway.InternalURL); err != nil {
		return nil, err
	}
	if err := validateOptionalHTTPURL("gateway.externalURL", cfg.Gateway.ExternalURL); err != nil {
		return nil, err
	}
	if s := strings.TrimSpace(cfg.Gateway.RotationGracePeriod); s != "" {
		d, err := time.ParseDuration(s)
		if err != nil || d < 0 {
			return nil, fmt.Errorf("invalid gateway.rotationGracePeriod %q", s)
		}
		cfg.graceDuration = d
		cfg.graceSet = true
	}

	cfg.Grafana.AdminURL = strings.TrimRight(strings.TrimSpace(cfg.Grafana.AdminURL), "/")
	cfg.Grafana.ExternalURL = strings.TrimRight(strings.TrimSpace(cfg.Grafana.ExternalURL), "/")
	if err := validateOptionalHTTPURL("grafana.adminURL", cfg.Grafana.AdminURL); err != nil {
		return nil, err
	}
	if err := validateOptionalHTTPURL("grafana.externalURL", cfg.Grafana.ExternalURL); err != nil {
		return nil, err
	}
	cfg.Grafana.AdminSecretName = strings.TrimSpace(cfg.Grafana.AdminSecretName)
	if strings.TrimSpace(cfg.Grafana.OrgPrefix) == "" {
		cfg.Grafana.OrgPrefix = DefaultOrgPrefix
	}
	role := strings.TrimSpace(cfg.Grafana.DefaultRole)
	switch role {
	case "", string(obs.GrafanaRoleViewer):
		cfg.Grafana.DefaultRole = string(obs.GrafanaRoleViewer)
	case string(obs.GrafanaRoleEditor):
		cfg.Grafana.DefaultRole = string(obs.GrafanaRoleEditor)
	default:
		return nil, fmt.Errorf("invalid grafana.defaultRole %q: only Viewer or Editor is permitted (Admin is forbidden)", role)
	}

	if cfg.Grafana.Enabled {
		if cfg.Grafana.AdminURL == "" {
			return nil, fmt.Errorf("grafana.adminURL is required when grafana.enabled=true")
		}
		if cfg.Grafana.AdminSecretName == "" {
			return nil, fmt.Errorf("grafana.adminSecretName is required when grafana.enabled=true")
		}
		if cfg.Gateway.InternalURL == "" && cfg.Gateway.ExternalURL == "" {
			return nil, fmt.Errorf("gateway.internalURL or gateway.externalURL is required when grafana.enabled=true")
		}
	}
	return cfg, nil
}

// Load fetches and parses the operator ConfigMap; a missing ConfigMap returns defaults.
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
	return Parse([]byte(cm.Data[DefaultConfigMapKey]))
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
