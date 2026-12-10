#!/usr/bin/env bash
set -euo pipefail

echo "[verify] Checking gateway RBAC has ZERO secrets permissions..."
if grep -E '"secrets"|secrets' charts/observability/templates/gateway-rbac.yaml >/dev/null 2>&1; then
  echo "ERROR: gateway-rbac.yaml must NEVER grant secrets permissions" >&2
  exit 1
fi

echo "[verify] Checking tenant member-roles.yaml NEVER grants metricsviews..."
if grep -E '"metricsviews"' charts/observability/templates/member-roles.yaml >/dev/null 2>&1; then
  echo "ERROR: member-roles.yaml must NEVER grant metricsviews permissions to tenant members" >&2
  exit 1
fi

echo "[verify] Checking zero external project coupling (kubeport / kp_) in production Go code & Helm templates..."
if grep -rnEi 'kubeport|kp_' api/ cmd/ internal/ charts/observability/templates/ charts/observability/values.yaml >/dev/null 2>&1; then
  echo "ERROR: found external project coupling (kubeport/kp_) in production code or Helm templates:" >&2
  grep -rnEi 'kubeport|kp_' api/ cmd/ internal/ charts/observability/templates/ charts/observability/values.yaml >&2
  exit 1
fi

echo "[verify] Checking Grafana client never uses stateful /api/user/using..."
if grep -rn '/api/user/using' internal/grafana/client.go >/dev/null 2>&1; then
  echo "ERROR: internal/grafana/client.go must NEVER call stateful /api/user/using" >&2
  exit 1
fi

echo "[verify] All security, decoupling, and consistency checks passed."
