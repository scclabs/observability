# 安装与配置

## 1. 上游采集前置条件

`observability-gateway` 的租户隔离建立在指标时间序列具有准确的 `namespace` 标签之上。采集侧（`vmagent` / Prometheus）必须确保目标 Pod 指标不得覆盖平台注入的 `namespace` 标签（配置 `honor_labels: false` 或通过 relabel 强制以 Kubernetes 元数据为准）。

## 2. Helm Chart 核心参数

| 参数 | 默认 | 说明 |
| --- | --- | --- |
| `manager.replicas` / `leaderElection` | `1` / `false` | 控制面副本数与选主开关（多副本时设为 `true`） |
| `gateway.enabled` | `true` | 是否启用数据面网关（需同时配置非空 `gateway.upstreamURL` 才会渲染 Deployment） |
| `gateway.upstreamURL` | `""` | 上游 VictoriaMetrics 查询基址（如 `http://vmsingle-vmc-vmstack.mon.svc:8428`） |
| `gateway.externalURL` | `""` | 对外暴露基址（如 `https://metrics.example.com`），用于生成 `status.metricsURL` |
| `gateway.rotationGracePeriod` | `"5m"` | 凭据轮换时旧密钥保留窗口 |
| `gateway.auth.crdCredentials` | `true` | 启用原生 `MetricsTenant` 哈希鉴权 |
| `gateway.auth.k8sTokenReview` | `false` | 启用集群内 ServiceAccount `TokenReview` 鉴权 |
| `gateway.auth.kubeport.url` | `""` | 可选 `kp-apiserver` 地址（未设时自动回退读取 `global.kubeport.apiserverURL`） |
| `gateway.auth.kubeport.cacheTTL` | `"30s"` | `/v1/auth/verify` 与 `TokenReview` 缓存 TTL（`--auth-cache-ttl`） |
| `gateway.httpRoute.*` | `enabled=false` | 通过 Gateway API `HTTPRoute` 暴露网关 |
| `gateway.ingress.*` | `enabled=false` | 通过 Kubernetes `Ingress` 暴露网关 |
| `grafana.*` | `enabled=false` | 托管多租户 Grafana 自动编排配置，详见 [grafana.md](./grafana.md) |
