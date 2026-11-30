# AgentRuntime 2.0 领域边界与设计模板（待团队填充）

- **定位**：Memoh Cloud 2.0 平台底座的云沙箱计算编排核心域（`domains/agentruntime/`，装配于统一 `api` / `worker` + 独立根域 `sandbox-gateway`）。
- **状态**：`Template · 待团队填充与评审`（**本文仅锁定平台跨领域硬边界与安全不变量，已清空所有内部技术选型与预设倾向**，请由熟悉 Kibotos 及沙箱运行时的团队成员填写第二节与第三节并提交评审）。
- **术语约定**：项目内统一使用 **团队（`Team` / `team_id`）** 作为沙箱、持久盘、配额与暴露归属的根隔离单元。全局工程术语见 [架构术语词典](../../architecture/glossary.md)，相邻域契约见 [IAM 2.0 基线](../iam/baseline.md)、[Billing 2.0 基线](../billing/baseline.md) 与 [LLM 2.0 基线](../llm/baseline.md)。
- **关联标准与基线**：[ConnectRPC 与 Protobuf 契约](../../standards/connectrpc-and-protobuf-contracts/README.md) · [CloudEvents 与租约 Fencing Token](../../standards/cloudevents-and-transactional-outbox/README.md) · [HTTP 代理与流式传输](../../standards/http-proxy-and-streaming/README.md) · [A1 插件内核模板](../../architecture/01-platform-kernel-and-domain-template.md) · [A2 边缘接入层](../../architecture/02-api-gateway-and-edge.md) · [A4 异步与重型外部依赖幂等](../../architecture/04-rpc-events-and-async.md)。

---

## 一、平台既定非选型边界（必须遵守的跨领域硬契约）

以下 4 条约束由全局平台架构（`A0–A6`）与相邻域（`IAM` / `Billing` / `LLM`）共同确定，**不随 AgentRuntime 内部实现选型变化**：

### 1. 插件内核与数据隔离边界（遵循 A1 / A3）
* **标准域结构**：遵守 `domains/agentruntime/` 四层结构（`module.go` / `config.go` / `public/` / `internal/{service,store,transport,consumer,jobs,seed}`）；`internal/service/` 仅持非泛型不透明 `db.Tx` / `db.ReadTx` 令牌，零 `pgx`/`sqlcgen`/`river`/`connect` 导入。
* **多团队隔离、表前缀软隔离与无跨领域外键**：本域表统一使用 **`agt_*`** 前缀并位于共享主库 `Main DB`（DDL 归口根 `db/migrations/*.sql`）；所有团队资源表必须带 `team_id UUID NOT NULL` 并开启 PostgreSQL `ENABLE / FORCE ROW LEVEL SECURITY`；主键统一使用 Go 1.27 标准库 `uuid.NewV7()`；严禁跨领域 SQL `JOIN`、严禁跨领域 SQL `FOREIGN KEY`（`REFERENCES <other_domain>_*`，仅允许同域内 `agt_*` 父子外键）。

### 2. 进程物理隔离与公网域名安全边界（遵循 A2 / A6）
* **高权算力凭据与模块隔离**：底层算力控制面凭据（如集群 Operator mTLS 证书）严格收口在 `domains/agentruntime` 私有配置内（`config.Secret` 保护，其他业务域零可见性）；云沙箱数据面预览网关（`sandbox-gateway`）保持零数据库凭据与最小出网 `NetworkPolicy` 物理隔离。
* **公网预览独立根域红线**：任何面向用户的沙箱网页预览、端口暴露或桌面通道必须部署在**与主站根域完全独立的根域名**（如 `*.<sandbox-root>`），彻底隔离主站 Cookie 与 Passkey `rpID`，并遵守 [A2 边缘接入层](../../architecture/02-api-gateway-and-edge.md) 的流式全双工、连接四维预算、统一 `404` 防枚举与零 URL Query Token（[POST Handoff](../../architecture/glossary.md#preview-handoff)）红线。

### 3. 跨领域端口与异步事件契约（IAM / Billing / LLM / Memoh）
* **消费 `iam` 契约**：所有控制面 ConnectRPC 接口统一消费三面强类型 `AuthContext`，在 `public/permissions.go` 声明本域细粒度权限并通过 `.proto` `option (common.v1.method_auth)` 由 `kernel/rpckit` 强制执行默认 Fail-Closed 鉴权。
* **消费 `billing` 契约**：
  * 配额与准入通过窄端口 **`billing.EntitlementGuard`** 校验套餐额度；
  * 算力按量计费（若启用）通过 **`billing.SpendMeter`** 入账；按 [Billing 2.0 基线](../billing/baseline.md) 展示口径，**云沙箱算力费用以明确法币金额呈现，严禁与 LLM 专属 Credits 混用**；
  * 订阅 **`billing.subscription.soft_locked.v1`** 与 **`billing.dispute.opened.v1`**，在团队欠费软锁或支付争议冻结时联动阻断新启动并按策略处置存量沙箱。
* **对接 `llm` 零密钥沙箱代理契约**：遵循 [LLM 2.0 基线](../llm/baseline.md)，**严禁向云沙箱环境变量或文件系统注入平台模型主密钥或用户 BYOK 原始密钥**；沙箱内调用模型统一使用绑定沙箱网络身份的短命 `run_token` 访问内网 `llm-relay-managed` / `llm-relay-byok`。
* **向 Memoh 业务域暴露能力**：仅通过 `domains/agentruntime/public/` 窄接口暴露沙箱生命周期与数据面会话能力，供 `bot` / `conversation` 等业务域接入。

### 4. 重型外部资源双写幂等通用原则（遵循 A4）
* 严禁在 PostgreSQL 事务内直接调用外部算力控制面网络 RPC；
* 涉及创建、变更与物理销毁的跨系统写路径遵循 [A4 · 三.4](../../architecture/04-rpc-events-and-async.md) 的 Intent-First、幂等键与收敛回收原则（具体状态机与底层协议调用方式由本域团队设计）。

---

## 二、AgentRuntime 内部架构设计（模板 · 待团队填充）

> 以下各小节均未锁定方案，请 AgentRuntime 负责人与熟悉底层算力引擎（如生产 `kibotos-ctrl`）的同事结合最新协议能力共同填写，并将本域专有术语同步沉淀至 [glossary.md](glossary.md)。

### 1. 底层算力控制面集成方案
* `[待团队补充]` 目标底层算力引擎与协议版本（如生产 `kibotos-ctrl` v0.4+ 原生 `sdk/go` 能力边界、多租户 `Kibotos-Tenant` / `Kibotos-Actor` 映射、Operator mTLS 自动签发与集群凭据管理、是否彻底弃用遗留 E2B 适配层）。
* `[待团队补充]` 区域路由策略（含数据驻留 Fail-Closed 规则）与集群健康检查机制。

### 2. 核心领域数据模型与持久化表结构
* `[待团队补充]` 核心表清单与不变量（集群配置、规格目录、沙箱实例、`/data` 持久盘生命周期与丢盘保护策略、模板/Packs/数据卷克隆或迁移机制）。
* `[待团队补充]` 监控指标（直通底层历史指标 API vs 落库采样）与不可变算力用量账本（`usage_intervals`）的设计边界。

### 3. 生命周期编排、电平对账与扩缩容模型
* `[待团队补充]` 控制面 Intent 落盘、`worker` 异步执行与对账架构（单活租约 vs 分片租约、Forward Reconcile / Reverse Orphan GC、活跃会话超时续期策略）。
* `[待团队补充]` 配额占用口径（运行态 / 停机态 / 删除清理积压上限）与并发锁策略。

### 4. 数据面通道、预览网关与实战边界
* `[待团队补充]` Exec / PTY / Files / Desktop（VNC / 原生桌面控制）与端口转发通道实现方式。
* `[待团队补充]` 公网公开分享预览与团队私密鉴权预览的网关边界（原生暴露网关与自研薄鉴权代理如何分工）。
* `[待团队补充]` 已知实战边界防护（如 Exec 断流僵尸进程清理、块设备 `lost+found` 过滤、慢 MCP 沙箱回调长超时链路、幂等操作重试边界）。

---

## 三、待团队评审拍板的决策清单（模板 · 无预设倾向）

> 以下仅列出跨模块强相关的待拍板议题占位（**已清空所有倾向性建议**），团队可在补充完第二节设计后自由增删条目并填入备选方案与最终结论：

| 编号 | 待拍板议题 | 备选方案与权衡（待补充） | 团队评审结论 |
| --- | --- | --- | --- |
| **R1** | **云沙箱算力商业化口径**：首发走套餐规格/数量配额（同时落不可变用量账本），还是首发即按量扣法币？ | `[待 PM / 财务 / AgentRuntime 团队补充]` | `[待评审]` |
| **R2** | **异步编排与对账扩展策略**：单活租约起步 vs 分片对账，以及与底层控制面的同步/轮询机制？ | `[待 AgentRuntime 团队补充]` | `[待评审]` |
| **R3** | **底层算力控制面集成范围**：仅对接生产原生 `kibotos-ctrl`（v0.4+）还是保留多 Provider / 历史兼容层，以及哪些能力直接下沉复用原生 API？ | `[待 AgentRuntime / Kibotos 团队补充]` | `[待评审]` |
| **R4** | **预览网关与数据面分工**：公开暴露、团队私密鉴权预览（含自动唤醒）、桌面中继与沙箱回调的网关边界如何划分？ | `[待 AgentRuntime / 网关安全团队补充]` | `[待评审]` |
