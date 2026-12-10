# 常见功能扩展实施方案

## 1. 背景与现状盘点

当前 `observability` 已完成多租户指标查询与托管 Grafana 的核心闭环：

- **控制面（`observability-manager`）**：监听 `obs.scclabs.dev/enabled=true` 标签与单例 `MetricsTenant/default`，签发 `observability-credentials` Secret、支持 `spec.rotateID` 手动无损轮换与 `spec.suspend` 立即阻断，并可无状态编排托管 Grafana Organization（`ns:<namespace>`）、锁定只读数据源、内置大盘、本地账号与 `Retain` 模式下的 `Namespace.UID` 冲突保护。
- **数据面（`observability-gateway`）**：零 `Secret` RBAC 权限，支持原生 CRD 哈希、K8s `TokenReview`、KubePort Key/STS JWT 鉴权，具备只读端点白名单、PromQL/MetricsQL AST 级租户重写 + `extra_label=namespace=<ns>` 双重护栏，以及时间跨度、点数和单命名空间并发限制。

面向生产大规模运行与真实多租户业务诉求，项目在**自身可观测性与高可用运维、精细化限流与审计、多租户自服务告警、凭据生命周期自动化、托管 Grafana GitOps 扩展、跨命名空间聚合视图与多信号演进**等方面仍有常见高价值功能待补齐。

### 不可协商的架构红线

本文档所有扩展方案均严格遵守 [AGENTS.md](../AGENTS.md) 中的四条硬性红线：

1. **生成物不可手改**：凡涉及 `api/v1alpha1/*_types.go` 或 RBAC 标记变更，必须通过 `make manifests generate` 同步 CRD、RBAC、DeepCopy 与 Helm CRD 模板。
2. **数据面网关零 `Secret` 权限与纯标准库边界**：`observability-gateway` 的 `ClusterRole` 严禁增加任何 `secrets` 权限；`internal/gateway` 核心包继续保持纯 Go 标准库零第三方依赖（受 `.golangci.yml` 中 `depguard` 规则强制守护）。
3. **强制命名空间查询边界**：保持只读白名单、`extra_*` 全量剥离、AST 级租户选择器重写与 `extra_label` 双重护栏。
4. **托管 Grafana 防越权红线**：所有租户 Org 操作一律通过无状态请求头 `X-Grafana-Org-Id` 执行，严禁触碰 `orgId <= 1`、严禁授予 `Admin` 角色、受管数据源固定 `editable: false` 并回源 `observability-gateway`，保留 `Retain` 模式下的 `Namespace.UID` 防误绑机制。

---

## 2. 推荐功能全景与优先级

| 优先级 | 功能模块 | 解决的核心痛点 | 主要涉及组件 | 建议阶段 |
| --- | --- | --- | --- | --- |
| **P0** | 模块一：组件自身可观测性与生产级运维加固 | 网关无 `/metrics`、manager 默认关闭指标且无 K8s Event、Chart 缺 PDB/HPA/NetworkPolicy/ServiceMonitor | `gateway`, `manager`, `charts/` | Phase 1 |
| **P1** | 模块二：网关精细化限流、慢查询与安全审计 | 仅有并发数限制，缺少 QPS 限流、按租户分级配额、慢查询定位与越权审计日志、上游鉴权适配 | `gateway`, `api/v1alpha1`, `charts/` | Phase 1 |
| **P1** | 模块三：多租户自服务告警（Tenant Alerting） | 只有查询与大盘，缺少可观测性闭环中的租户级告警规则与隔离通知 | `api/v1alpha1`, `manager`, `internal/gateway/promql.go` | Phase 2 |
| **P1** | 模块四：凭据自动轮换与多凭据管理 | 仅支持手工改 `rotateID`，缺少定时轮换合规能力；多客户端共用单密钥导致轮换影响面大 | `api/v1alpha1`, `manager`, `gateway` | Phase 2 |
| **P2** | 模块五：托管 Grafana 增强与防漂移自愈 | 缺少按标签条件分发大盘（如仅 GPU 租户下发 DCGM）、租户 GitOps 大盘同步与周期防漂移巡检 | `manager`, `internal/grafana`, `internal/config` | Phase 3 |
| **P2** | 模块六：跨命名空间只读聚合视图 | 团队跨 dev/staging/prod 多 Namespace 统一看板场景无法在单 Namespace 隔离下满足 | `api/v1alpha1`, `manager`, `gateway` | Phase 3 |
| **P2** | 模块七：租户基数治理与多信号（Logs/Traces）预留 | 缺少高基数（Active Series）监控预警；中长期需复用现有体系扩展日志与链路隔离 | `manager`, `gateway`, `internal/grafana` | Phase 3 |

---

## 3. 分模块详细实施方案

### 模块一（P0）：组件自身可观测性与生产级运维加固

#### 1.1 现状与痛点
- `observability-gateway` 仅提供 `/healthz` 与 `/readyz`，无 Prometheus 指标，无法监控各租户查询 QPS、延迟分位、401/403/429 拦截量、PromQL 拒绝原因及鉴权缓存命中率。
- `observability-manager` 在 `charts/observability/templates/manager-deployment.yaml` 中默认未开启 `--metrics-bind-address`，无自定义业务指标，也未接入 `record.EventRecorder` 发送 Kubernetes Event。
- Helm Chart 缺少生产环境标配的 `PodDisruptionBudget`、`HorizontalPodAutoscaler`、`ServiceMonitor` / `VMServiceScrape`、`NetworkPolicy` 与 `topologySpreadConstraints`。

#### 1.2 方案设计

1. **网关独立指标监听端口（纯标准库，守护 `depguard` 红线）**：
   - 在 `cmd/gateway/main.go` 新增 `--metrics-listen-addr`（默认 `:9090`，可设为 `""` 关闭），**严格与对外业务端口 `:8081` 物理分离**，避免 `/metrics` 经由 `HTTPRoute`/`Ingress` 暴露到公网。
   - 在 `internal/gateway/metrics.go` 中用纯 Go 标准库（`sync/atomic` + 固定桶直方图 + Prometheus exposition text format）实现零外部依赖指标采集器，不引入 `prometheus/client_golang` 到 `internal/gateway`。
   - 核心指标清单（注意控制标签基数，避免将原始 `user` 或完整表达式作为标签）：
     - `obs_gateway_requests_total{endpoint, status_class, auth_source}`（Counter）
     - `obs_gateway_request_duration_seconds{endpoint}`（Histogram）
     - `obs_gateway_auth_failures_total{reason}`（Counter：`invalid_token`/`suspended`/`namespace_mismatch`/`not_synced`）
     - `obs_gateway_query_guard_rejections_total{reason}`（Counter：`promql_forbidden`/`range_exceeded`/`points_exceeded`/`concurrency_limited`/`rate_limited`）
     - `obs_gateway_inflight_queries`（Gauge）
     - `obs_gateway_auth_cache_total{result}`（Counter：`hit`/`miss`）
     - `obs_gateway_synced_tenants`（Gauge）

2. **控制面自定义指标与 Kubernetes Event**：
   - 在 `internal/controller/metrics.go` 中向 `sigs.k8s.io/controller-runtime/pkg/metrics.Registry` 注册业务指标：
     - `obs_manager_tenants_total{phase}`（Gauge：`Ready`/`Provisioning`/`Suspended`/`Failed`）
     - `obs_manager_grafana_sync_duration_seconds{result}`（Histogram）
     - `obs_manager_credential_rotations_total`（Counter）
   - 在 `MetricsTenantReconciler` 注入 `record.EventRecorder`（在 `cmd/manager/main.go` 通过 `mgr.GetEventRecorderFor("observability-manager")` 初始化，并补充 `events` `create;patch` RBAC 标记），在关键状态迁移时发送事件：
     - `Normal/CredentialIssued`、`Normal/CredentialRotated`、`Normal/GrafanaOrgSynced`、`Normal/TenantSuspended`
     - `Warning/GrafanaOrgUIDConflict`、`Warning/InvalidPlatformConfig`、`Warning/GrafanaSyncFailed`

3. **Helm Chart 生产运维模板**：
   - 新增 `charts/observability/templates/pdb.yaml`（支持 `gateway.pdb.enabled`、`manager.pdb.enabled`）。
   - 新增 `charts/observability/templates/hpa.yaml`（支持 `gateway.autoscaling.enabled`，基于 CPU/内存或自定义并发指标水平伸缩）。
   - 新增 `charts/observability/templates/monitoring.yaml`（支持按需渲染 `monitoring.coreos.com/v1` `ServiceMonitor` 或 `operator.victoriametrics.com/v1beta1` `VMServiceScrape`，同时采集 `gateway` `:9090` 与 `manager` metrics 端口）。
   - 新增 `charts/observability/templates/networkpolicy.yaml`（可选开关 `networkPolicy.enabled`，限制网关业务端口仅允许指定 Ingress/Gateway Namespace 与 Grafana Pod 访问，指标端口仅允许监控命名空间抓取）。
   - 在 `gateway-deployment.yaml` 与 `manager-deployment.yaml` 补充 `topologySpreadConstraints` 与 `podAnnotations` 支持。

#### 1.3 验证要点
- 运行 `make lint` 验证 `internal/gateway` 仍满足 `depguard` 零外部依赖规则。
- 单元测试验证网关 `/metrics` 输出符合 Prometheus 文本格式且 `:8081` 业务端口不暴露 `/metrics`。
- `envtest` 验证 `MetricsTenant` 轮换、UID 冲突等场景正确产生对应 Event。
- `make helm-lint helm-template` 覆盖所有新增开关（默认关闭与全部开启两组矩阵）。

---

### 模块二（P1）：数据面网关精细化限流、慢查询与安全审计

#### 2.1 现状与痛点
- 当前网关仅通过 `maxConcurrentPerNamespace`（默认 8）做并发信号量控制，无法抵御单租户高频短查询（如 1s 刷新的低效脚本）打爆上游 VictoriaMetrics。
- 所有租户共享全局静态限制（`maxRange`、`maxPoints`、`maxConcurrentPerNamespace`），无法对核心业务或高配额租户做差异化放宽，也无法对异常租户收紧配额。
- 缺少慢查询日志与结构化安全审计日志，出现慢查询或越权探测时难以快速溯源。
- 当上游 VictoriaMetrics 开启了 Basic Auth / Bearer Token / mTLS 认证时，网关目前不支持向下游透明附加出站认证。

#### 2.2 方案设计

1. **按租户 QPS 令牌桶限流与分级配额**：
   - 在 `MetricsTenantSpec` 中新增可选 `limits` 字段（仅平台管理员或具备写权限主体配置，默认继承网关全局参数）：
     ```yaml
     spec:
       limits:
         qps: 20              # 每秒查询数上限（0 表示继承全局默认）
         burst: 40            # 突发令牌桶容量
         maxConcurrent: 8     # 覆写单命名空间最大并发
         maxRange: "336h"     # 覆写最大查询时间跨度
         maxPoints: 11000     # 覆写 query_range 最大点数
     ```
   - 控制面校验上限不得超过平台配置 `gateway.maxAllowedLimits`（防止普通用户自行调大打爆集群），并将生效的 `effectiveLimits` 同步至 `MetricsTenant.status.effectiveLimits` 供网关无状态读取。
   - `internal/gateway` 使用纯标准库实现每命名空间有界 LRU 令牌桶（与现有 `maxTrackedNamespaces` 语义一致），超限时返回 `429 Too Many Requests` 并附带 `Retry-After` 头。

2. **慢查询日志与结构化安全审计日志**：
   - 在 `cmd/gateway/main.go` 新增 `--slow-query-threshold`（默认 `2s`）与 `--audit-log`（默认 `true`）。
   - 在 `internal/gateway/gateway.go` 的 `ServeHTTP` 尾声记录结构化 `slog` JSON 日志：
     - **慢查询日志**（耗时 `>= slowQueryThreshold`）：记录 `namespace`、`principal`、`authKind`、`endpoint`、`status`、`durationMs`、`queryHash` 及截断后的重写查询表达式（最多 512 字符）。
     - **安全审计日志**（所有 `401`/`403`/`429` 及 PromQL 注入拦截）：记录 `namespace`、`clientIP`（尊重受控 `X-Forwarded-For` 或 `RemoteAddr`）、`authKind`、`endpoint`、`reason`；**严禁记录 `Authorization` 头、密码、Token 明文或完整表单敏感字段**。

3. **上游 VictoriaMetrics 认证与 TLS 适配（坚守零 Secret 权限红线）**：
   - 在 `cmd/gateway/main.go` 支持通过文件挂载传入上游认证与 TLS 配置（由 Helm `Deployment` 挂载已有 Secret 卷，**绝不给网关 ServiceAccount 增加 K8s `secrets` RBAC 权限**）：
     - `--upstream-bearer-token-file` / `--upstream-basic-auth-file`（支持周期重载以适配令牌轮换）
     - `--upstream-ca-file`、`--upstream-client-cert-file`、`--upstream-client-key-file`（用于 mTLS 访问上游 `vmselect`/`vmsingle`）。

#### 2.3 验证要点
- 单元与基准测试验证令牌桶在高并发下的锁竞争与内存上界，确认不影响现有热路径零分配目标。
- 安全测试验证审计日志与慢查询日志绝不泄漏 `obs_u_*`、`obs_g_*`、`kp_*` 或 JWT 原文。
- 校验 `gateway-rbac.yaml` 与 `config/rbac/role.yaml` 仍零 `secrets` 权限。

---

### 模块三（P1）：多租户自服务告警（Tenant Alerting）

#### 3.1 现状与痛点
- 租户目前只能通过网关查询指标或查看 Grafana 大盘，无法自助声明告警规则与接收告警通知。
- 若直接允许租户创建原生 `VMRule` 或 `PrometheusRule`，租户可在 `expr` 中写 `up{namespace="other-ns"}` 窃取他租户告警状态，或通过不带 `namespace` 标签的规则触发全集群噪音。

#### 3.2 方案设计

1. **新增 `TenantAlertRule` CRD（`obs.scclabs.dev/v1alpha1`，Namespaced）**：
   - 租户在自己 Namespace 内创建 `TenantAlertRule`，结构贴近熟悉的 Prometheus Rule 语法：
     ```yaml
     apiVersion: obs.scclabs.dev/v1alpha1
     kind: TenantAlertRule
     metadata:
       name: app-alerts
       namespace: team-a
     spec:
       interval: 30s
       groups:
         - name: api-slo
           rules:
             - alert: HighErrorRate
               expr: sum(rate(http_requests_total{status=~"5.."}[5m])) / sum(rate(http_requests_total[5m])) > 0.05
               for: 5m
               labels:
                 severity: warning
               annotations:
                 summary: "API 5xx 错误率过高"
       notification:
         receiverRef: team-a-webhook   # 可选：引用受控通知渠道
     ```
   - **安全复用 AST 重写引擎**：将 `internal/gateway/promql.go` 中的 PromQL/MetricsQL 租户重写逻辑抽离为无 K8s 依赖的独立内部包（如 `internal/promqlguard`，`internal/gateway` 与 `internal/controller` 均可安全引用，且 `depguard` 仅需放行 `internal/promqlguard` 为纯标准库包）。
   - 控制面 `TenantAlertRuleReconciler` 对每条规则的 `expr` 执行与数据面**完全一致**的 AST 校验与重写：
     - 拒绝任何显式指向其他命名空间、负向匹配（`namespace!="..."`）或正则通配符匹配器的表达式；
     - 无条件注入 `namespace="<ns>"`；
     - 在生成的告警规则 `labels` 中强制覆写 `namespace: "<ns>"` 与 `obs_tenant: "<ns>"`，防止租户伪造路由标签触发他人通知渠道。
   - **编译下发目标（可插拔后端）**：
     - 在 `observability-config` 中配置 `alerting.backend: vmrule | prometheusrule | none`；
     - 算子将校验重写后的规则渲染为目标 `VMRule`（`operator.victoriametrics.com/v1beta1`）或 `PrometheusRule`（`monitoring.coreos.com/v1`），写入受管命名空间或带受控标签的同命名空间（由 `vmalert`/Prometheus 仅抓取带 `obs.scclabs.dev/managed-alert: "true"` 的规则，彻底禁止未经过算子校验的原生规则生效）。
   - **配额与防滥用**：
     - 限制每命名空间最大 `TenantAlertRule` 数量、总规则条数（默认 50 条）与最小评估间隔（默认 `>= 15s`），防止租户创建海量高频告警打垮 `vmalert`。

2. **隔离的通知路由**：
   - 推荐结合 Alertmanager 的 `AlertmanagerConfig`（天然支持按 `namespace` 自动匹配路由），或在 `TenantAlertRule` 配套新增 `TenantAlertReceiver`（白名单限制目标域名/协议，防内网 SSRF），由算子生成带 `namespace="<ns>"` 匹配条件的路由配置。

#### 3.3 验证要点
- 针对告警 `expr` 编写完整的跨租户绕过安全测试集（子查询、`with`、`absent()`、`or`/`unless` 等），与网关安全测试对齐。
- `envtest` 验证规则创建、更新、非法表达式标记 `Ready=False`、删除级联清理以及租户 `MetricsTenant.spec.suspend=true` 时是否同步暂停规则下发。

---

### 模块四（P1）：凭据生命周期自动化与多凭据管理

#### 4.1 现状与痛点
- 目前仅支持手动修改 `spec.rotateID` 触发轮换，无法满足企业安全合规（如每 90 天自动轮换密钥）的要求，且 `status` 中未记录 `lastRotatedAt` / `nextRotationAt`。
- 每个 Namespace 仅签发单一用户凭据 Secret（`observability-credentials`），当租户同时对接自建 Grafana、自动化巡检脚本、第三方平台时，一旦轮换或泄漏吊销会影响全部接入方。

#### 4.2 方案设计

1. **周期自动轮换（Scheduled Rotation）**：
   - 在 `MetricsTenantSpec` 新增可选字段：
     ```yaml
     spec:
       credentialRotation:
         autoRotateInterval: "2160h"   # 如 90 天；为空表示不自动轮换
     ```
   - 在 `MetricsTenantStatus` 新增 `lastRotatedAt`（`*metav1.Time`）与 `nextRotationAt`（`*metav1.Time`）。
   - `MetricsTenantReconciler` 在调谐时判断 `now >= nextRotationAt`，自动生成内部轮换版本并复用现有 `rotationGracePeriod` 双哈希平滑过渡机制，旧密钥在宽限期内持续有效，并触发 `Normal/CredentialAutoRotated` Event 与指标计数。

2. **单命名空间多用途只读凭据（Scoped Multiple Tokens）**：
   - 在 `MetricsTenantSpec` 新增可选 `extraCredentials` 列表（上限如 5 个，避免 CRD Status 膨胀）：
     ```yaml
     spec:
       extraCredentials:
         - name: ci-runner
           rotateID: "v1"
           expiresAt: "2026-12-31T00:00:00Z"   # 可选：临时凭据自动过期
     ```
   - 控制面为每个条目生成独立 Secret（命名 `observability-credentials-<name>`，带 `OwnerReference` 指向 `MetricsTenant`），仅将其 `sha256` 摘要与可选 `expiresAt` 写入 `status.userCredentialHashes`（复用网关现有哈希校验逻辑，网关侧几乎零改动）。
   - 从列表中移除条目时，控制面立即回收对应 Secret 并从 `status.userCredentialHashes` 剔除，实现单客户端精准吊销而不影响主凭据。

#### 4.3 验证要点
- 测试自动轮换到达周期后准确触发、宽限期内新旧凭据均有效、宽限期后旧哈希自动清理。
- 测试 `extraCredentials` 增删改、过期自动失效及 `spec.suspend=true` 时所有凭据（含主凭据与附加凭据）同时返回 `403`。

---

### 模块五（P2）：托管 Grafana 能力增强与防漂移自愈

#### 5.1 现状与痛点
- 当前所有开启托管 Grafana 的租户都会收到完全相同的内置大盘（如无 GPU 的业务 Namespace 也会看到空数据的 NVIDIA DCGM GPU Overview）。
- 租户无法以 GitOps 方式在自己 Namespace 下通过 `ConfigMap` 声明自定义大盘，只能登录 Grafana UI 手工编辑。
- 当前仅靠 K8s 事件触发调谐，若 Grafana 侧数据源、Org 配置或内置大盘被人工误改，缺乏定期自愈机制。

#### 5.2 方案设计

1. **按租户标签条件分发平台内置大盘**：
   - 平台内置大盘 `ConfigMap`（位于 `observability-system`）支持可选注解 `obs.scclabs.dev/namespace-selector`（标准 LabelSelector 字符串，如 `gpu.scclabs.dev/enabled=true`）。
   - 控制面在 `loadBuiltinDashboards` 阶段按当前租户 `Namespace` 标签过滤匹配的大盘模板，仅分发命中的大盘；对不再匹配的受管内置大盘可按策略保留或清理。

2. **租户级 GitOps 大盘同步（受控校验）**：
   - 在平台配置新增 `grafana.dashboards.tenantConfigMaps.enabled`（默认 `false`）。
   - 开启后，控制面监听租户 Namespace 下带 `obs.scclabs.dev/grafana-dashboard: "true"` 标签的 `ConfigMap`（受限于 `cache.go` 标签过滤缓存，避免缓存全集群普通 ConfigMap 导致内存膨胀）。
   - **安全校验红线**：
     - 解析大盘 JSON，强制校验所有 Panel/Templating 引用的数据源仅允许 `uid == "prometheus"`（或默认数据源），拒绝引用外部/未知 UID 或内联 URL；
     - 强制同步至租户独立 Org 下的专用 Folder（如 `Tenant GitOps`），严禁写入 `Platform Overview` 系统目录，且单个 Namespace 限制最大大盘数量与单 JSON 体积上限（如 512 KiB）。

3. **周期性防漂移巡检与 Org 偏好设置**：
   - 在 `internal/config` 新增 `grafana.syncInterval`（默认 `30m`，`0` 为关闭），`MetricsTenantReconciler` 在稳态返回 `ctrl.Result{RequeueAfter: cfg.Grafana.SyncInterval}`（加随机抖动避免惊群），定期核验锁定数据源的 `editable: false`、URL 与内部令牌未被篡改。
   - 在 `MetricsTenantGrafanaSpec` 支持可选 `homeDashboardUID` 与 `timezone`，同步至该 Org 偏好（`PUT /api/org/preferences` + `X-Grafana-Org-Id`）。

#### 5.3 验证要点
- `client_security_test.go` 补充测试：所有新增 Grafana API 调用均携带 `X-Grafana-Org-Id` 且拒绝 `orgID <= 1`。
- 验证租户 GitOps 大盘包含非法 datasource UID 时被拒绝，且不会破坏主租户的 `Ready` 状态（在 `Conditions` 中给出清晰诊断信息）。

---

### 模块六（P2）：跨命名空间只读聚合视图（Multi-Namespace View）

#### 6.1 现状与痛点
- 当前严格 1:1 绑定单个 Namespace，适合绝大多数单项目租户；但真实企业中常见“一个研发团队拥有 `app-dev`/`app-staging`/`app-prod` 三个 Namespace”或“业务线 SRE 需要在一个 Grafana Org 中汇总查看 5 个授权 Namespace”。

#### 6.2 方案设计

- **严格权限隔离设计**：**绝不放宽 `MetricsTenant` 的单 Namespace 边界**，而是引入独立的平台管理员受控资源 `MetricsView`（`obs.scclabs.dev/v1alpha1`，仅允许在平台系统命名空间 `observability-system` 创建，或采用 `Cluster` 作用域，普通租户无权创建/修改）：
  ```yaml
  apiVersion: obs.scclabs.dev/v1alpha1
  kind: MetricsView
  metadata:
    name: team-a-all-envs
    namespace: observability-system
  spec:
    namespaces:
      - team-a-dev
      - team-a-staging
      - team-a-prod
    # 可选：namespaceSelector 按标签动态聚合（需显式排除 kube-system 等受保护命名空间）
    grafana:
      enabled: true
      defaultRole: Viewer
  ```
- **数据面网关扩展**：
  - 新增路径前缀 `/view/{viewName}/prometheus/api/v1/<endpoint>`（与 `/ns/{namespace}/prometheus/...` 严格隔离）。
  - 凭证前缀使用独立标识 `obs_v_*`（视图凭据），网关校验 `MetricsView.status.credentialHashes` 及其生效的 `resolvedNamespaces` 白名单列表。
  - AST 级重写将选择器约束为 `namespace=~"^(team-a-dev|team-a-staging|team-a-prod)$"`（若表达式已指定单个在白名单内的 `namespace="team-a-dev"` 则保留精确匹配；若指定白名单外命名空间或负向匹配器则直接返回 `403`）；同时向上游注入等价的 `extra_filters[]={namespace=~"^(...)$"}` 作为第二道防线。
- **托管 Grafana 集成**：为每个 `MetricsView` 创建独立 Org（前缀如 `view:<name>`），锁定只读数据源指向 `/view/<name>/prometheus`。

#### 6.3 验证要点
- 安全测试覆盖：正则元字符转义（Namespace 虽符合 RFC 1123，但仍需严格转义与锚定 `^...$`）、白名单外 Namespace 查询拒绝、负向/通配符匹配器拒绝、空 `resolvedNamespaces` 时 Fail-Closed 返回 `403`。

---

### 模块七（P2）：采集侧基数治理与多信号（Logs / Traces）演进预留

#### 7.1 租户时间序列基数监控与预警
- **痛点**：单个租户错误暴露高基数标签（如 `user_id`、`request_id`）会迅速耗尽 VictoriaMetrics 内存与索引空间，影响全集群租户。
- **方案**：
  - 在 `observability-manager` 中增加可选的定时采集任务（`cardinalityMonitor.enabled`，默认关闭，周期如 `5m`），调用上游 VictoriaMetrics `/api/v1/status/tsdb`（按 `namespace` 标签统计 TopK 活跃时间序列数）。
  - 将各租户活跃时间序列数暴露为平台指标 `obs_tenant_active_series{namespace}`，并在超过阈值（全局默认或 `MetricsTenant.spec.limits.maxActiveSeries`）时写入 `MetricsTenant.status.conditions`（`Type: CardinalityWarning`）及发送 `Warning/HighCardinality` K8s Event，便于平台触发告警或自动限流。

#### 7.2 多信号（Logs / Traces）架构演进预留
- **演进思路**：不把所有后端硬编码进当前 `MetricsTenant` 破坏其简洁性，而是保持“**统一租户身份与 Grafana Org 编排 + 按信号插件化代理路由**”的架构：
  - **控制面**：将当前 `MetricsTenant` 凭证与托管 Grafana Org 编排抽象出可复用的租户身份层；后续引入日志（如 VictoriaLogs / Loki）或链路（Tempo / VictoriaTraces）时，在同一租户 Org 下追加对应的只读锁定数据源（`uid: "logs"` / `uid: "traces"`），统一回源网关。
  - **数据面**：`observability-gateway` 复用现有 `Authenticator`、限流器、审计日志与指标框架，按路由前缀分派：
    - `/ns/{namespace}/prometheus/...` -> Metrics 代理（已实现）
    - `/ns/{namespace}/logs/...` -> Logs 代理（如 VictoriaLogs 强制注入 `_stream_filter` / `extra_filters` 锁定 `namespace`；Loki 强制重写 LogQL 流选择器）
    - `/ns/{namespace}/traces/...` -> Traces 代理（如 TraceQL 强制注入 `resource.k8s.namespace.name="<ns>"`）

---

## 4. 分阶段实施计划与验收标准

### 阶段划分

| 阶段 | 包含模块 | 核心交付物 | 预计工作量 |
| --- | --- | --- | --- |
| **Phase 1：生产就绪与可观测治理** | 模块一 + 模块二 | 网关独立 `/metrics` 端口、manager 业务指标与 Event、Helm PDB/HPA/ServiceMonitor/NetworkPolicy、租户 QPS 令牌桶与分级配额、慢查询与脱敏审计日志、上游 TLS/Auth 文件挂载 | 2 ~ 3 周 |
| **Phase 2：告警闭环与凭据合规** | 模块三 + 模块四 | `internal/promqlguard` 公共库、`TenantAlertRule` CRD 与控制器、自动周期轮换与多凭据管理 | 3 ~ 4 周 |
| **Phase 3：体验进阶与多维扩展** | 模块五 + 模块六 + 模块七 | 条件/GitOps 大盘同步、周期防漂移巡检、`MetricsView` 跨命名空间只读视图、租户基数预警、Logs/Traces 网关抽象 | 4 ~ 6 周 |

### 统一开发与验收门禁

每个功能模块 PR 合并前必须满足以下验收标准：

1. **红线自动化校验**：
   - `internal/gateway` 核心包不引入任何非标准库依赖（`depguard` 通过）；
   - `charts/observability/templates/gateway-rbac.yaml` 零 `secrets` 权限；
   - 新增安全边界均配套 `*_security_test.go` 负向测试用例（防越权、防泄漏、防绕过）。
2. **代码生成与全套质量检查**：
   ```bash
   make manifests generate fmt vet lint test helm-lint helm-template
   ```
3. **文档同步**：同步更新 `docs/crd.md`、`docs/deployment.md`、`docs/architecture.md`、`docs/grafana.md` 与 `charts/observability/values.yaml` 注释。
