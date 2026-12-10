# 开发与排障

## 常用命令

```bash
make manifests generate   # 生成 CRD、RBAC 与 DeepCopy 并同步至 charts/observability/templates/crd.yaml
make fmt vet lint         # 代码格式化、静态检查与 golangci-lint（含 depguard 边界校验）
make test                 # 运行单测与 envtest 端到端集成测试（启用 -race）
make build                # 编译 bin/manager 与 bin/gateway
make helm-lint helm-template
```

## 常见状态排查

- **`MetricsTenant` `status.grafana.phase == Failed`（`OrgSyncFailed` / `GrafanaOrgUIDConflict`）**：
  - 同名 Namespace 曾以 `Retain` 策略删除，Grafana 中仍保留着绑定旧 `Namespace.UID` 的 Org。若需清理旧 Org 可在 Grafana 删除 `ns:<namespace>`，若确认接管旧面板可执行：
    `kubectl -n <ns> annotate metricstenant default obs.scclabs.dev/adopt-retained-grafana-org=true`
- **请求网关返回 `503`（`{"status":"syncing"}`）**：
  - `observability-gateway` 刚启动尚未完成 `MetricsTenant` 首轮缓存同步，检查网关 `ClusterRole` 是否具备 `obs.scclabs.dev` `metricstenants` 的 `get/list/watch` 权限。
- **请求网关返回 `403`（`metrics access for namespace ... is suspended`）**：
  - 对应 `MetricsTenant.spec.suspend` 或 `MetricsView.spec.suspend` 处于 `true`。
