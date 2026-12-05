# observability

`observability`（API Group `obs.scclabs.dev/v1alpha1`）是面向 Kubernetes 多租户环境的可观测性控制面算子与无状态指标隔离查询网关。支持在**纯原生 Kubernetes CRD 模式（无需部署 `kubeport`）**与 **KubePort 全栈模式**下，按 Namespace 自动签发 VictoriaMetrics 只读凭据（对接用户自建 Grafana），并自动编排独立隔离的平台托管 Grafana Organization、锁定数据源与预置监控大盘。

## 核心组件与资源

| 组件 / CRD | 说明 |
| --- | --- |
| `observability-manager` | 控制面算子：监听 `obs.scclabs.dev/enabled=true` 标签与 `MetricsTenant` CRD，签发/轮换凭据 `Secret` 并无状态调谐托管 Grafana |
| `observability-gateway` | 无状态数据面查询网关（零 `Secret` 权限）：校验 CRD 哈希 / K8s `TokenReview` / KubePort 凭据，剥离 `extra_*` 并强制注入 `extra_label=namespace=<ns>` |
| `MetricsTenant`（简称 `mt`） | 每 Namespace 单例（`metadata.name == "default"`），暴露监控端点、凭据 `Secret` 名称与托管 Grafana 状态 |

## 快速开始

```bash
helm upgrade --install observability oci://ghcr.io/scclabs/charts/observability \
  --version 0.1.0 \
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
