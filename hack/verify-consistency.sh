#!/usr/bin/env bash
set -euo pipefail

echo "[verify] Checking gateway RBAC has ZERO secrets permissions..."
if grep -E '"secrets"|secrets' charts/observability/templates/gateway-rbac.yaml >/dev/null 2>&1; then
  echo "ERROR: gateway-rbac.yaml must NEVER grant secrets permissions" >&2
  exit 1
fi

echo "[verify] Checking rendered Helm manifests contain NO tenant member ClusterRoles, workspace aggregation labels, or metricsviews tenant rules..."
if [ -e charts/observability/templates/member-roles.yaml ]; then
  echo "ERROR: charts/observability/templates/member-roles.yaml must not exist (tenant RBAC is managed externally)" >&2
  exit 1
fi

HELM="${HELM:-helm}"
if ! command -v "${HELM}" >/dev/null 2>&1; then
  echo "ERROR: helm binary not found in PATH" >&2
  exit 1
fi

rendered_manifests="$("${HELM}" template observability charts/observability --namespace observability-system)"
rendered_manifests+=$'\n---\n'
rendered_manifests+="$("${HELM}" template observability charts/observability --namespace observability-system \
  --set gateway.upstreamURL=http://vmsingle.mon.svc:8428 \
  --set gateway.externalURL=https://metrics.example.com \
  --set grafana.enabled=true \
  --set grafana.adminURL=http://grafana.mon.svc:3000 \
  --set grafana.externalURL=https://grafana.example.com \
  --set grafana.adminSecretName=grafana-admin)"

if printf '%s\n' "${rendered_manifests}" | grep -E 'observability-member-' >/dev/null 2>&1; then
  echo "ERROR: rendered Helm output must NOT contain observability-member-* ClusterRoles" >&2
  exit 1
fi

if printf '%s\n' "${rendered_manifests}" | grep -E 'workspace\.scclabs\.dev/aggregate-to-|rbac\.authorization\.k8s\.io/aggregate-to-' >/dev/null 2>&1; then
  echo "ERROR: rendered Helm output must NOT contain workspace.scclabs.dev/aggregate-to-* or rbac.authorization.k8s.io/aggregate-to-* labels" >&2
  exit 1
fi

printf '%s\n' "${rendered_manifests}" | awk '
BEGIN { failed = 0 }
function check_doc() {
  if (kind == "ClusterRole" || kind == "Role") {
    if (name ~ /^observability-member-/) {
      printf "ERROR: rendered %s/%s is a forbidden tenant member role\n", kind, name > "/dev/stderr"
      failed = 1
    }
    if (has_metricsviews && name != "observability-manager" && name != "observability-gateway") {
      printf "ERROR: rendered %s/%s must NEVER grant metricsviews rules\n", kind, name > "/dev/stderr"
      failed = 1
    }
  }
}
/^---[[:space:]]*$/ {
  check_doc()
  kind = ""; name = ""; in_meta = 0; has_metricsviews = 0
  next
}
/^kind:[[:space:]]*/ {
  kind = $2
  gsub(/["'\''\r]/, "", kind)
  next
}
/^metadata:[[:space:]]*(#.*)?$/ {
  in_meta = 1
  next
}
/^[^[:space:]#]/ {
  in_meta = 0
}
in_meta && /^  name:[[:space:]]*/ {
  if (name == "") {
    name = $2
    gsub(/["'\''\r]/, "", name)
  }
  next
}
/metricsviews/ {
  has_metricsviews = 1
}
END {
  check_doc()
  exit failed
}
'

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
