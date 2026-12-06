# 多租户 Grafana 接入指南

## 1. 对接用户自建 Grafana

租户无需安装任何插件即可在自建 Grafana 中添加本 Namespace 专属 Prometheus 数据源：

1. 读取租户 Namespace 下的 `observability-credentials` Secret：
   ```bash
   kubectl -n <ns> get secret observability-credentials -o jsonpath='{.data.metricsURL}{"\n"}{.data.username}{"\n"}{.data.password}{"\n"}'
   ```
2. 在自建 Grafana 新建 **Prometheus** 数据源：
   - **Connection URL**：填入解码后的 `metricsURL`（`https://<metrics-host>/ns/<ns>/prometheus`）；
   - **Authentication**：开启 **Basic auth**，填入 `username`（`<ns>`）与 `password`（`obs_u_...`），或添加 Header `Authorization: Bearer <token>`。

## 2. 平台托管多租户 Grafana

开启 `grafana.enabled=true` 并提供 `grafana.adminURL` 与 `grafana.adminSecretName`（包含 `admin-user`/`admin-password` 或 `username`/`password`）后，算子自动为每个租户执行：

1. **独立 Organization（`ns:<namespace>`）**：严禁使用单 Org + Folder 做多租户隔离；每个 Namespace 拥有独立 Org（绝不操作 `orgId=1`）。
2. **锁定版回源数据源（`uid: "prometheus"`）**：`editable: false`，经集群内网回源 `observability-gateway`，使用由 `HMAC-SHA256` 绑定 `Namespace.UID` 派生的内部令牌（与外置 `observability-credentials` 隔离，外置密钥轮换不影响托管大盘）。
3. **内置核心大盘**：`grafana.dashboards.builtin=true` 时自动向 `Platform Overview` 目录同步 **Namespace Resource Overview**（CPU/内存/网络/PVC）与 **NVIDIA DCGM GPU Overview** 两张大盘。
4. **登录方式**：
   - **企业 OIDC（推荐）**：Grafana 开启 Generic OAuth，通过 `org_mapping` 将组声明映射至 `ns:<namespace>` 的 `Viewer` 或 `Editor`；
   - **本地账号（无外部 IdP 场景）**：设 `grafana.localUser.enabled=true`，算子自动创建仅隶属于该 Org 的账号并将登录信息写入 `<ns>/observability-grafana-login`。
5. **默认 `Retain` 删除保护**：删除 `MetricsTenant` 时立即移除数据源与本地账号（阻断查询），保留自定义面板；若后续新建同名新 Namespace（新 `UID`），算子默认拒绝绑定旧 Org 防止历史面板泄露，管理员确认后可标注 `obs.scclabs.dev/adopt-retained-grafana-org=true` 显式接管。
