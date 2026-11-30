# 全局架构视角（Architecture · 平台底座与业务域接入模板）

本目录定义 **Memoh Cloud 2.0 云平台底座（Platform Core）** 的顶层架构与**业务领域融入规范（Domain Integration Template）**。

> **职责边界**：我们专注把通用 SaaS 平台底座、基础设施能力和接入模板做好；Memoh 具体业务域（Bot、对话、记忆、渠道等）由业务负责团队按本目录定义的接入契约与脚手架直接融入平台，无需关心认证、多团队隔离、商业化、网关、可观测性与部署细节。

## 规划议题（A0–A7）

| 编号 | 文档 | 核心目标 | 状态 |
| --- | --- | --- | --- |
| **A0** | [00-overview-repo-and-tech-stack.md](00-overview-repo-and-tech-stack.md) | **整体运行期全景架构、前后端同仓完整目录树、全栈技术选型总表、显式装配与 Protobuf / Connect-Web SDK 工程规范** | `Proposed Baseline` |
| **A1** | [01-platform-kernel-and-domain-template.md](01-platform-kernel-and-domain-template.md) | 平台底座组成、5 核心二进制部署拓扑、Open-Core 嵌套 `/ee/go.mod` 与无跨域外键边界，以及**给业务团队的新域标准目录模板与 7 项接入约定（Golden Path Template）** | `Proposed Baseline`（`A1-D1~D4` 已锁定） |
| **A2** | [02-api-gateway-and-edge.md](02-api-gateway-and-edge.md) | Envoy Gateway 直连 API（`:8080` 公网 / `:8081` 管理 / `:9090` 内网）、ConnectRPC + `kernel/httpkit` 四类受控边缘原语与安全管线、专职 `sandbox-gateway` 独立根域与流控 | `Proposed Baseline`（`A2-D1/D2` 已锁定，2 项待评审） |
| **A3** | [03-team-isolation-and-data-layer.md](03-team-isolation-and-data-layer.md) | 单一 PostgreSQL 18 主 OLTP 库（`Main DB`）+ Go `Store` 软隔离 + 严禁跨领域 `JOIN`/外键、全量 `FORCE RLS`、非泛型 `db.Tx` 令牌、PgBouncer 弹性兼容、`Pattern A` 统一迁移（`db/migrations/*.sql`）、主键/ID 策略（`A3-D5`）与写幂等契约 | `Proposed Baseline`（`A3-D1~D4` 已锁定，1 项待评审） |
| **A4** | [04-rpc-events-and-async.md](04-rpc-events-and-async.md) | 三类通信原语边界、内外统一 ConnectRPC v2（`common.v1.method_auth` + `ErrorDetail` + K8s 均衡）、River `InsertTx` vs 内核 `PublishTx`、CloudEvents/Inbox/DLQ 与单活选主防脑裂 | `Proposed Baseline`（4 项待评审） |
| **A5** | [05-observability-errors-and-guardrails.md](05-observability-errors-and-guardrails.md) | OTel + `slog` 宽事件 + Alloy + Victoria 生态、一等 `kernel/apperr` 错误契约（`ErrorDetail` / `AIP-193` & 边缘 `RFC 9457`）、Error Tracking / Session Replay 市面方案客观参考、6 道 CI 机器护栏（`golangci-lint` v2 + `policy/` + Buf/Schema 零漂移） | `Proposed Baseline`（5 项待评审） |
| **A6** | [06-runtime-ha-security-and-devex.md](06-runtime-ha-security-and-devex.md) | 应用级高可用/弹性就绪契约、最小暴露面访问矩阵、统一配置契约（`kernel/config`）、3+1 环境与 DevEx、GitHub 4 层 CI 报价，以及 **1.0 `platform` 拆解（附远期上海区 Cell 扩展预留）** | `Proposed Baseline`（7 项首发待评审 + 2 项远期备忘） |
| **A7** | [07-persistent-device-connections.md](07-persistent-device-connections.md) | 业务无关常驻反向长连接底座（`kernel/tunnel` + `tunnel-gateway`）、Redis Presence 路由直连、零 K8s 耦合寻址、分批排空与 Make-Before-Break（面向 `Machine` 等） | `Proposed Baseline`（3 项待评审） |
| **词典** | [glossary.md](glossary.md) | 平台底座与全局大架构公共工程术语词典（一句话人话 + 正反例） | 随 A0–A7 增量维护 |
