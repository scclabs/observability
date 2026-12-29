# 安装与配置

## 1. 上游采集前置条件

`observability-gateway` 的租户隔离建立在指标时间序列具有准确的 `namespace` 标签之上。采集侧（`vmagent` / Prometheus）必须确保目标 Pod 指标不得覆盖平台注入的 `namespace` 标签（配置 `honor_labels: false` 或通过 relabel 强制以 Kubernetes 元数据为准）。

## 2. Helm Chart 核心参数

| 参数 | 默认 | 说明 |
| --- | --- | --- |
| `manager.replicas` / `leaderElection` | `1` / `false` | 控制面副本数与选主开关（多副本时设为 `true`） |
| `manager.autoEnableSelector` | `""` | 可选 Namespace 标签选择器（如 `workspace.scclabs.dev/name`），匹配的命名空间自动创建 `MetricsTenant/default`（显式 `obs.scclabs.dev/enabled=false` 可退出；`*-build` 命名空间始终跳过） |
| `gateway.enabled` | `true` | 是否启用数据面网关（需同时配置非空 `gateway.upstreamURL` 才会渲染 Deployment） |
| `gateway.upstreamURL` | `""` | 上游 VictoriaMetrics 查询基址（如 `http://vmsingle-vmc-vmstack.mon.svc:8428`） |
| `gateway.externalURL` | `""` | 对外暴露基址（如 `https://metrics.example.com`），用于生成 `status.metricsURL` |
| `gateway.rotationGracePeriod` | `"5m"` | 凭据轮换时旧密钥保留窗口 |
| `gateway.auth.crdCredentials` | `true` | 启用原生 `MetricsTenant` / `MetricsView` 哈希鉴权 |
| `gateway.auth.k8sTokenReview` | `false` | 启用集群内 ServiceAccount `TokenReview` 鉴权 |
| `gateway.auth.cacheTTL` | `"30s"` | `TokenReview` 响应缓存 TTL（`--auth-cache-ttl`） |
| `gateway.auth.jwt.jwksURL` | `""` | 可选标准 Ed25519 (EdDSA) JWKS 地址（`--jwt-jwks-url`） |
| `gateway.metricsListenAddr` | `":9090"` | 独立内网 Prometheus `/metrics` 监听地址（绝不暴露在业务端口） |
| `gateway.logsUpstreamURL` | `""` | 可选 VictoriaLogs 查询基址（开启 `/ns/<ns>/logs/...` 隔离查询） |
| `gateway.tracesUpstreamURL` | `""` | 可选 Tempo/VictoriaTraces 查询基址（开启 `/ns/<ns>/traces/...` 隔离查询） |
| `gateway.defaultQPS` / `defaultBurst` | `0` / `0` | 全局默认每租户 QPS 令牌桶限流（可由 `MetricsTenant.spec.limits` 覆写并受 `maxAllowedLimits` 约束） |
| `alerting.backend` | `"none"` | 租户告警编译后端：`none` \| `vmrule` \| `prometheusrule` |
| `cardinalityMonitor.enabled` | `false` | 开启 VictoriaMetrics TSDB 活跃时间序列基数周期巡检 |
| `gateway.httpRoute.*` | `enabled=false` | 通过 Gateway API `HTTPRoute` 暴露网关 |
| `gateway.ingress.*` | `enabled=false` | 通过 Kubernetes `Ingress` 暴露网关 |
| `grafana.*` | `enabled=false` | 托管多租户 Grafana 自动编排配置，详见 [grafana.md](./grafana.md) |

## 3. 租户 RBAC 授权

`observability` Helm Chart 遵循薄算子（thin-operator）原则，仅创建自身控制面与数据面所需的最小 RBAC，**不内置**租户成员 `ClusterRole` 或外部平台角色聚合标签。

租户命名空间内对 `obs.scclabs.dev` 资源（`metricstenants`、`tenantalertrules`）与凭据 `Secret`（`observability-credentials`、`observability-grafana-login`）的访问授权应由外部平台统一配置——例如在 `workspace` Chart 中通过 `rbac.extraAggregatedRoles` 聚合到租户 `admin`/`edit`/`view` 角色，或由集群管理员独立维护标准 `ClusterRole`。配置时请勿将平台管理员专用的 `metricsviews` 授予普通租户角色。
