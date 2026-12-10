# CRD 与凭据管理

## `MetricsTenant` 资源

`MetricsTenant`（`obs.scclabs.dev/v1alpha1`，简称 `mt`）是每 Namespace 单例资源，CEL 规则强制 `metadata.name == "default"`：

```yaml
apiVersion: obs.scclabs.dev/v1alpha1
kind: MetricsTenant
metadata:
  name: default
  namespace: team-a
spec:
  suspend: false
  rotateID: ""
  grafana:
    defaultRole: Viewer       # Viewer | Editor（禁止 Admin）
    deletionPolicy: Retain    # Retain（默认） | Delete
```

### `spec` 字段

| 字段 | 默认 | 说明 |
| --- | --- | --- |
| `suspend` | `false` | 设为 `true` 时立即清空网关鉴权哈希（查询返回 `403`），保留 Secret 与 Grafana 面板 |
| `rotateID` | `""` | 修改任意非同值字符串即触发 `observability-credentials` 无损轮换，旧密钥在 `rotationGracePeriod`（默认 `5m`）内继续有效 |
| `credentialRotation.autoRotateInterval` | `""` | 自动周期轮换间隔（如 `"2160h"`），配合 `status.lastRotatedAt` / `nextRotationAt` |
| `extraCredentials` | `[]` | 最多 5 个独立可吊销的附加只读凭据（生成 `observability-credentials-<name>` Secret，支持独立 `rotateID` 与 `expiresAt`） |
| `limits` | 继承全局 | 按租户覆写 `qps`、`burst`、`maxConcurrent`、`maxRange`、`maxPoints`、`maxActiveSeries`（受平台 `maxAllowedLimits` 上限约束） |
| `grafana.enabled` | 继承平台配置 | 按命名空间覆写是否编排托管 Grafana Org |
| `grafana.defaultRole` | `Viewer` | 本地账号角色提示（`Viewer` 或 `Editor`） |
| `grafana.localUser` | 继承平台配置 | 是否生成 `<ns>/observability-grafana-login` 本地登录凭据 Secret |
| `grafana.deletionPolicy` | `Retain` | `Retain`：删除时吊销数据源与本地账号但保留自定义大盘；`Delete`：彻底删除对应 Grafana Org |
| `grafana.homeDashboardUID` / `timezone` | `""` | 可选设置该租户 Org 默认首页大盘 UID 与时区 |

### `status` 字段

| 字段 | 说明 |
| --- | --- |
| `phase` | `Provisioning` / `Ready` / `Suspended` / `Failed` |
| `metricsURL` | `<externalURL>/ns/<namespace>/prometheus` |
| `credentialsSecret` | 命名空间内生成的凭据 Secret 名（固定 `observability-credentials`） |
| `grafana.phase` / `orgID` / `url` | 托管 Grafana 状态、独立 Org ID 与带 `?orgId=` 的直达链接 |
| `grafana.loginSecret` | 开启 `localUser` 时生成的登录凭据 Secret 名（`observability-grafana-login`） |

## 标签与注解约定

| 键 | 对象 | 说明 |
| --- | --- | --- |
| `obs.scclabs.dev/enabled=true` | `Namespace` 标签 | 自动创建并维护 `MetricsTenant/default`；移除标签后自动回收自动创建的实例 |
| `obs.scclabs.dev/grafana-role` | `Namespace` 注解 | 自动创建 `MetricsTenant` 时设置初始 `grafana.defaultRole`（`Viewer`/`Editor`） |
| `obs.scclabs.dev/adopt-retained-grafana-org=true` | `MetricsTenant` / `MetricsView` 注解 | 显式允许重建后的同名新 Namespace/View 接管前任 `Retain` 策略遗留的 Grafana Org |
| `obs.scclabs.dev/namespace-selector` | 平台大盘 `ConfigMap` 注解 | 按租户 Namespace 标签条件分发平台内置大盘（如 `gpu=true`） |

## `TenantAlertRule`（简称 `tar`）

租户在自身 Namespace 内声明隔离告警规则，算子复用 PromQL AST 重写引擎强制注入 `namespace="<ns>"` 并覆写 `namespace`/`obs_tenant` 标签，编译生成带 `obs.scclabs.dev/managed-alert=true` 标签的 `VMRule` 或 `PrometheusRule`；当 `MetricsTenant.spec.suspend=true` 时自动暂停下发。

## `MetricsView`（简称 `mv`）

仅允许在平台配置命名空间（默认 `observability-system`）创建的跨命名空间只读聚合视图，支持 `spec.namespaces` 与 `spec.namespaceSelector`（默认自动排除 `kube-system`/`kube-public`/`kube-node-lease`），签发 `obs_v_*` 凭据并通过 `/view/<name>/prometheus` 暴露受控聚合查询。
