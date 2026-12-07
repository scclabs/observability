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

package config

import (
	"testing"
	"time"
)

func TestParseConfigValidation(t *testing.T) {
	t.Parallel()

	// Empty YAML returns sane defaults.
	def, err := Parse(nil)
	if err != nil {
		t.Fatalf("Parse(nil) failed: %v", err)
	}
	if def.GracePeriod() != DefaultRotationGracePeriod {
		t.Fatalf("default GracePeriod = %s, want %s", def.GracePeriod(), DefaultRotationGracePeriod)
	}
	if def.Grafana.DefaultRole != "Viewer" || def.Grafana.OrgPrefix != DefaultOrgPrefix {
		t.Fatalf("unexpected defaults: %+v", def.Grafana)
	}

	// Admin role is strictly forbidden.
	if _, err := Parse([]byte("grafana:\n  defaultRole: Admin\n")); err == nil {
		t.Fatal("expected Admin defaultRole to be rejected")
	}

	// Non-http/https URLs are rejected.
	for _, yamlStr := range []string{
		"gateway:\n  externalURL: file:///etc/passwd\n",
		"gateway:\n  internalURL: ftp://gw:80\n",
		"grafana:\n  adminURL: javascript:alert(1)\n",
	} {
		if _, err := Parse([]byte(yamlStr)); err == nil {
			t.Fatalf("expected invalid URL rejection for:\n%s", yamlStr)
		}
	}

	// Valid full config parses cleanly.
	cfg, err := Parse([]byte(`
gateway:
  internalURL: http://obs-gateway.observability-system.svc:80/
  externalURL: https://metrics.example.com/
  rotationGracePeriod: 2m
grafana:
  enabled: true
  adminURL: http://grafana.mon.svc:3000/
  externalURL: https://grafana.example.com/
  adminSecretName: grafana-admin
  defaultRole: Editor
`))
	if err != nil {
		t.Fatalf("unexpected parse error: %v", err)
	}
	if cfg.GracePeriod() != 2*time.Minute {
		t.Fatalf("GracePeriod = %s, want 2m", cfg.GracePeriod())
	}
	if cfg.Gateway.InternalURL != "http://obs-gateway.observability-system.svc:80" {
		t.Fatalf("InternalURL trailing slash not trimmed: %q", cfg.Gateway.InternalURL)
	}

	// Explicit 0s grace period disables the rotation grace window instead of falling back to 5m.
	zeroGrace, err := Parse([]byte("gateway:\n  rotationGracePeriod: 0s\n"))
	if err != nil {
		t.Fatalf("Parse(rotationGracePeriod: 0s) failed: %v", err)
	}
	if zeroGrace.GracePeriod() != 0 {
		t.Fatalf("GracePeriod = %s, want 0s", zeroGrace.GracePeriod())
	}
}
