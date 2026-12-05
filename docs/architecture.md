# 架构与安全边界

## 1. 控制面与数据面分离

`observability` 将低频凭据/视图编排与高频指标查询彻底解耦为两个二进制组件：

- **`observability-manager`（`./cmd/manager`）**：
  - 监听带 `obs.scclabs.dev/enabled=true` 标签的 `Namespace` 自动维护单例 `MetricsTenant/default`；
  - 在租户 Namespace 生成 `Secret/observability-credentials`（Basic Auth + Bearer Token），仅将单向 `sha256` 摘要写入 `MetricsTenant.status.userCredentialHashes`；
  - 当开启 `grafana.enabled=true` 时，通过无状态 `X-Grafana-Org-Id` 请求头为租户创建独立 Grafana Organization、锁定版只读 Prometheus 数据源与内置监控大盘。
- **`observability-gateway`（`./cmd/gateway`）**：
  - **零 `Secret` RBAC 权限**：只读 Watch `MetricsTenant` CRD 的哈希字段，即便网关暴露在公网侧，内存中也不存在任何明文密钥；
  - `/readyz` 在 `MetricsTenant` Informer 完成首轮缓存同步前返回 `503`，避免滚动升级期间误报 `401`。

## 2. 多源可插拔鉴权链

`observability-gateway` 按请求凭据特征匹配鉴权源（Fail-Closed）：

1. **`obs_u_*` / `obs_g_*`（原生 CRD 哈希鉴权，默认开启）**：支持 HTTP Basic Auth 与 `Authorization: Bearer`，内存常量时间比对 `MetricsTenant.status` 中的 `sha256` 摘要，零外部网络调用。
2. **Kubernetes ServiceAccount JWT（`gateway.auth.k8sTokenReview=true` 时开启）**：通过 `TokenReview` 校验 Pod 令牌，仅允许 `system:serviceaccount:<ns>:*` 查询 `/ns/<ns>/prometheus`。
3. **KubePort `kp_*` Key 与 Ed25519 STS JWT（配置 `gateway.auth.kubeport.url` 或伞状 Chart `global.kubeport.apiserverURL` 时开启）**：分别通过 TTL 缓存的 `/v1/auth/verify` 与本地 JWKS 验签。

## 3. 强制查询隔离与护栏

- **只读白名单**：仅放行 `/api/v1/query`、`query_range`、`series`、`labels`、`label/<name>/values`、`query_exemplars`、`status/buildinfo`；拦截 `/api/v1/metadata`（VictoriaMetrics 对该端点不应用 `extra_label`）、`/federate`、`/api/v1/export*`、`/api/v1/write`、`/api/v1/admin/*`。
- **防伪造注入**：剥离 URL Query 与 POST Form 中所有 `extra_*` 参数（含 `extra_label`、`extra_filters[]`），强制覆写 `extra_label=namespace=<已验证命名空间>`。
- **过载保护**：限制单次查询时间跨度（`maxRange`，默认 `336h`）、`query_range` 最大点数（`maxPoints`，默认 `11000`）与单命名空间最大并发（`maxConcurrentPerNamespace`，默认 `8`）。
