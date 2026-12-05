# AGENTS.md — observability 开发红线

架构、CRD、部署与多租户 Grafana 说明以 [README.md](./README.md) 及 [docs/](./docs/) 为唯一来源。本文件只列不可协商的硬性规则。

1. **生成物不可手改**：`config/crd/bases/*`、`config/rbac/role.yaml`、`api/v1alpha1/zz_generated.*`、`charts/observability/templates/crd.yaml`。改 `*_types.go` 或 RBAC 标记后必须运行 `make manifests generate`。
2. **数据面网关零 Secret 权限**：`observability-gateway` 的 `ClusterRole` 仅允许只读访问 `obs.scclabs.dev` `metricstenants`（以及按需开启的 `tokenreviews` `create`），严禁授予任何 `secrets` 权限；核心包 `internal/gateway` 只依赖 Go 标准库，由 `depguard` 强制守护。
3. **强制命名空间查询边界**：`observability-gateway` 必须剥离客户端一切 `extra_*` 参数（含 POST 表单），仅暴露只读白名单端点（禁 `/api/v1/metadata`、`/federate`、`/api/v1/export*`、`/api/v1/write`、`/api/v1/admin/*`），无条件注入 `extra_label=namespace=<已验证命名空间>`。
4. **托管 Grafana 防越权红线**：
   - 严禁调用有状态的 `POST /api/user/using/{orgId}`，所有租户 Org 调谐必须通过无状态请求头 `X-Grafana-Org-Id` 执行；
   - 严禁触碰 `orgId <= 1`（Main Org），严禁向租户授予 Org `Admin` 角色（仅允许 `Viewer`/`Editor`），受管数据源必须固定 `editable: false` 并回源 `observability-gateway`；
   - 默认 `deletionPolicy: Retain` 下，检测到残留 Org 的历史 `Namespace.UID` 不匹配且未标注 `obs.scclabs.dev/adopt-retained-grafana-org=true` 时，必须拒绝静默绑定。

提交前：

```bash
make manifests generate fmt vet lint test helm-lint helm-template
```
