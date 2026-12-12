# observability

`observability`（API Group `obs.scclabs.dev/v1alpha1`）是面向 Kubernetes 多租户环境的可观测性控制面算子与无状态指标隔离查询网关。完全基于标准 Kubernetes CRD 与开放协议，按 Namespace 自动签发 VictoriaMetrics 只读凭据（对接用户自建 Grafana），支持租户自服务告警（`TenantAlertRule`）、平台受控跨命名空间聚合视图（`MetricsView`）、多信号（Logs/Traces）隔离查询，并自动编排独立隔离的平台托管 Grafana Organization、锁定数据源与监控大盘。

## 核心组件与资源

| 组件 / CRD | 说明 |
| --- | --- |
| `observability-manager` | 控制面算子：监听 `obs.scclabs.dev/enabled=true` 标签（或 `--auto-enable-selector` 选择器）、`MetricsTenant`、`TenantAlertRule` 与 `MetricsView` CRD，签发/自动轮换凭据、编译隔离告警规则、监控租户基数并无状态调谐托管 Grafana |
| `observability-gateway` | 无状态数据面查询网关（零 `Secret` 权限）：校验 CRD/View 哈希、K8s `TokenReview` 与标准 Ed25519 JWKS JWT，提供分片 QPS 限流、审计与独立无锁 `/metrics`，剥离 `extra_*` 并强制注入租户隔离边界（Metrics/Logs/Traces） |
| `MetricsTenant`（简称 `mt`） | 每 Namespace 单例（`metadata.name == "default"`），暴露监控端点、主/附加凭据、限流配额、基数状态与托管 Grafana 状态 |
| `TenantAlertRule`（简称 `tar`） | 租户自服务告警规则，经 AST 校验与 `namespace` 强制注入后编译为 `VMRule` 或 `PrometheusRule` |
| `MetricsView`（简称 `mv`） | 平台命名空间受控的跨命名空间只读聚合视图，签发 `obs_v_*` 凭据并可选编排独立视图 Grafana Org |

## 快速开始

```bash
helm upgrade --install observability oci://ghcr.io/scclabs/charts/observability \
  --namespace observability-system --create-namespace \
  --set gateway.upstreamURL=http://vmsingle-vmc-vmstack.mon.svc:8428 \
  --set gateway.externalURL=https://metrics.example.com

# 为任意租户 Namespace 开通指标凭据（若启用了 grafana.enabled=true，同步开通专属 Grafana Org）
kubectl label namespace my-project obs.scclabs.dev/enabled=true
kubectl -n my-project get mt default
```

## 文档索引

| 文档 | 内容 |
| --- | --- |
| [架构与安全边界](./docs/architecture.md) | 控制面/数据面分工、零 Secret 哈希验签、四层鉴权链与查询护栏 |
| [CRD 与凭据管理](./docs/crd.md) | `MetricsTenant` 规格、标签注解约定、生成的 Secret 格式与平滑轮换 |
| [安装与配置](./docs/deployment.md) | Helm Chart 参数、Gateway API `HTTPRoute` / `Ingress` 暴露与上游采集要求 |
| [多租户 Grafana 接入](./docs/grafana.md) | 用户自建 Grafana 对接、平台托管 Grafana 防越权隔离、OIDC 与本地账号 |
| [开发与排障](./docs/development.md) | 本地构建、envtest 测试、代码生成与常见状态排查 |
| [常见功能扩展实施方案](./docs/feature-implementation-plan.md) | 自身可观测性、限流审计、租户告警、自动轮换、GitOps 大盘、跨命名空间视图与多信号演进方案 |
| [架构解耦、简化与性能优化实施方案](./docs/architecture-hardening-and-optimization-plan.md) | 去耦合、代码简化、安全与 Bug 修复、控制面/数据面极致性能与一致性门禁方案 |
