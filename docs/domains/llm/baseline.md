# LLM 2.0 架构基线（全局多协议目录、双池透传网关与统一计量）

- **定位**：Memoh Cloud 2.0 平台底座的大模型目录、路由、统一计量与安全出网核心域——由控制面域 **`domains/llm/`**（全局内置多协议目录、版本化定价、渠道密钥管理与健康诊断）与**单二进制双池隔离网关 `cmd/llm-relay`**（`--mode=managed` 平台托管池 + `--mode=byok-untrusted` 用户 BYOK 隔离池；开源版 Memoh OSS 单进程 `--mode=all` 跑完全同一份代码）共同构成。
- **状态**：`Proposed Baseline`（全局单一多协议目录、单二进制双池隔离、统一 `UsageEvent` 旁路计量、零密钥沙箱代理与计费错误防火墙已定为主推荐基线；协议路线 `L0` 及 `L1–L4` 留待团队评审会拍板）。
- **术语约定**：项目内统一使用 **团队（`Team` / `team_id`）** 作为配额、限流与计量归属根单元。本域术语见 [LLM 术语词典](glossary.md)，全局术语见 [架构术语词典](../../architecture/glossary.md)，预留与积分术语见 [Billing 术语词典](../billing/glossary.md)。
- **关联标准与基线**：[HTTP 代理与流式传输](../../standards/http-proxy-and-streaming/README.md) · [HTTP 限流与边缘安全](../../standards/http-rate-limiting-and-cors/README.md) · [Billing 2.0 架构基线](../billing/baseline.md) · [AgentRuntime 2.0 架构基线](../agentruntime/baseline.md) · [A5 可观测性与错误契约](../../architecture/05-observability-errors-and-guardrails.md)。

---

## 一、核心架构：单二进制双池物理隔离 × 多协议原生透传 × 统一计量

从第一性原理出发，将「协议编码（归客户端/Agent 4 原生驱动）」、「主密钥渠道路由与权威计费（归 `llm-relay-managed`）」、「不可信用户 BYOK URL 出网与 SSRF 隔离（归 `llm-relay-byok`）」与「统一 Token 计量（1 套旁路探针 → 1 份 `UsageEvent`）」彻底解耦，实现 **OSS 与 Cloud 零代码分叉、零主密钥 SSRF 风险、零密钥云沙箱、零全表拷贝目录**：

```mermaid
flowchart TB
    CP["api（domains/llm + domains/billing）\n全局唯一内置多协议目录 + 团队 BYOK 密文索引\n签发短命 Capability Token / RelayAttribution"]

    subgraph Callers["调用方（只认唯一 1 套 ResolvedModel + 4 原生协议驱动）"]
        PA["api / worker（Memoh 业务域）\n（零公网 LLM 出网权限）"]
        SB["Kibotos 云沙箱（不可信环境）\n零平台 Key · 零用户 BYOK Key\n只配 *_BASE_URL -> 网关 VIP + run_token"]
    end

    Router["内网 L7 分流（严格按签名 Token 的 billing_source，Fail-Closed 绝不静默互切）"]

    subgraph PoolA["Pool A: llm-relay-managed（--mode=managed）"]
        M["• 持有平台加密渠道密钥 (AES-GCM) & Bedrock/Vertex 凭据\n• Egress 白名单硬锁官方模型商域名（物理禁自定义 URL）\n• 权威 billing.SpendMeter + 计费错误防火墙 + Fail-Open 熔断"]
    end

    subgraph PoolB["Pool B: llm-relay-byok（--mode=byok-untrusted · 同一份二进制）"]
        B["• 零平台密钥 · 零 Cloud IAM · 零 DB 直连\n• 凭据按单次请求经极窄 mTLS 代理/信封注入，用完清零\n• Dialer.Control IP 钉死(封死 RFC1918/IMDS/100.64.0.0/10)\n• 禁 302 重定向 + 独立 DMZ Egress NetworkPolicy\n• 跳过扣费与平台错误防火墙（原样透传用户自家 Key 报错）"]
    end

    Tap["同一套 4 协议只读 Stream Usage Tap\n归一化 5 个互斥 Token 桶 -> 统一 UsageEvent"]
    Dash["用量看板 / Bot 分析\n（消费全量 Built-in + BYOK）"]
    Bill["billing.SpendMeter 账本\n（仅消费 BUILTIN，BYOK 恒 0 扣费）"]

    CP -.->|"签名上下文 / 短命 run_token"| Callers
    PA --> Router
    SB --> Router
    Router -->|"TEAM_BILLING / PLATFORM_AUXILIARY"| PoolA
    Router -->|"BYOK"| PoolB
    PoolA --> Tap
    PoolB --> Tap
    Tap --> Dash
    Tap --> Bill
```

### 三条架构收益闭环
1. **[单二进制双池隔离](glossary.md#dual-pool-llm-relay) + OSS 零分叉**：Cloud 端将同一份 `cmd/llm-relay` 二进制拆为 `llm-relay-managed` 与 `llm-relay-byok` 两个物理隔离的 K8s Deployment；开源自托管版 Memoh OSS 直接单进程运行 `llm-relay --mode=all --allow-private-upstreams=true`（原生兼容本机 Ollama / vLLM / 企业内网网关），Cloud 与 OSS 走 100% 同一条透传、计量与沙箱通道。
2. **彻底告别全表拷贝与静态克隆 Key**：以 **[全局单一内置目录 + 团队差异覆盖](glossary.md#global-catalog-overlay)** 替代 1.0 为每个团队克隆一份内置 Provider 与静态 `sk-` 虚拟 Key 的做法；以 **[签名归因与短命能力令牌](glossary.md#capability-token-attribution)** 承接计量主键（`team_id`、`bot_id`、`run_id`、`step`、`billing_source`）。
3. **内置与 BYOK 零模型分叉**：读层将 `llm_global_models`（过滤 `llm_team_model_overrides`）与 `llm_team_byok_models` 合并为唯一 1 套 **`ResolvedModel`**（共享完全相同的 `ModelCaps` 与 `WireProtocol`）；数据面两端共用同一套只读探针产出同一份 **`UsageEvent`**。

---

## 二、协议形态、原生透传与非标治本护栏

### 1. [多协议原生透传](glossary.md#native-multiprotocol-passthrough)（主推荐路线，开放评审见 `L0`）
* **4 条一等原生协议通道**（请求体上限 **16 MiB**，先验签再读 Body）：
  * `POST /v1/openai/responses`（OpenAI Responses 原生，透传 `rs...` `encrypted_content`）；
  * `POST /v1/anthropic/messages`（Anthropic Messages 原生，无损保留 `thinking.signature`、`redacted_thinking` 与 `cache_control` 断点）；
  * `POST /v1/gemini/v1beta/...`（Google Gemini 原生，无损保留 `thoughtSignature` 与 `usageMetadata`）；
  * `POST /v1/chat/completions`（OpenAI Chat 生态原生，适配 DeepSeek `reasoning_content`、通义、Kimi、MiniMax、vLLM/Ollama）；
  * `GET /v1/models`（返回统一合并的团队可见模型能力视图）。
* **告别脆弱跨家族翻译**：不再把 Anthropic / Gemini / DeepSeek 强塞进单一 OpenAI Responses 格式，彻底淘汰不透明签名偷渡信封；仅在**同协议家族内部**做极薄的云托管传输/鉴权壳（如 Anthropic Direct ↔ AWS Bedrock SigV4 + EventStream / Vertex；OpenAI ↔ Azure `api-version`；DeepSeek ↔ 火山方舟/百炼）；跨模型切换历史消息由持有结构化对话 DB 的 Memoh Agent 侧渲染。
* **未来平滑兼容外部本机 Agent（如 Claude Code / Codex CLI）**：因为天然暴露原生 `/v1/anthropic/messages` 与 `/v1/openai/responses`，若 `L1` 未来开放外部 API 售卖，只需按需为申请的团队签发 `sk-` API Key 并经边缘网关换发 `RelayAttribution`，零协议改造成本。

### 2. [显式 `ProviderProfile` 与 20 条黄金 Conformance / VCR 探针](glossary.md#provider-profile-conformance)
* **拒绝“通用兼容”黑盒**：每个渠道/厂商必须显式声明 `ProviderProfile` 特征画像（`SupportsStreamUsageOption`、`CacheTokenAccountingMode`、`ToolSchemaLowering`、`ErrorMatcher`），严禁散落 `if strings.Contains(baseURL, ...)`；
* **用实测矩阵治非标漂移**：维护 20 条黄金对抗用例（多轮/并行/零参/非法参数工具调用、思考签名跨轮重放、Prompt Cache 命中、客户端中途断连、上游欠费/限流/400 错误体）：PR CI 跑 0 费用录制回放（VCR Cassette），新渠道上线与每周定时拿小额真实 Key 巡检真上游，提前捕获上游静默变更。

### 3. 流式超时与防“截断假 200”
* **首字节前提交超时（5m）**：覆盖同家族故障转移与响应头等待，超时回 `504 request_timeout`；**流提交（发出首字节）后严禁再重试**；
* **首字节后流治理**：无总墙钟硬限，设 **5m 空闲超时（`stream_idle_timeout`）**；透传层严格执行 [A2](../../architecture/02-api-gateway-and-edge.md) 流式桥接铁律——`EnableFullDuplex()` + 删 `Content-Length` 立即 `Flush()` + 中途异常断流直接 `panic(http.ErrAbortHandler)` 防伪造完整 200。

---

## 三、全局目录同步、路由熔断与双池安全边界

### 1. 全局单一目录、[`models.dev` 同步](glossary.md#models-dev-sync)与 `nano-USD` 版本化定价
* **存储分层（位于 `Main DB` · `llm_*` 表前缀 · 零每团队拷贝）**：
  * `llm_global_models`（全平台唯一 1 份，每模型声明原生 `wire_protocol`、`capabilities` 与 `nano-USD / 1M tokens` 客户单价版本 `pricing_version`）+ 只增上游采购成本表 `llm_channel_model_cost(channel_id, upstream_name, effective_from)`；
  * `llm_team_model_overrides`（按需仅写禁用/覆写行，99% 团队 0 行）+ `llm_team_byok_providers` / `llm_team_byok_models`（按 `team_id` `FORCE RLS` 隔离，用户 BYOK 密钥强制 `kernel/crypto` AES-256-GCM 密文落库）；
* **`models.dev` 事实同步**：仅同步客观 1:1 能力事实，坚持 **Effort 档位与思考方言正交**（不互推、`toggle`/`budget_tokens` 不混入 `efforts`），保留带厂商出处的 `heldModels` 覆盖表，映射供应商缺失时 Fail-Closed 中止同步；
* **定价不可变快照**：`ReserveHold`/`SettleHold` 冻结 `pricing_version` 与单价，后台调价绝不回溯修改已结算或进行中的记录；缺失 `max_output_tokens` 或未定价的模型在预留期返回 `404`（绝不返回易被误判为鉴权失败的 `403`）。

### 2. [双趟 Fail-Open 熔断选路](glossary.md#fail-open-circuit-breaker)、加密渠道与 [`RPM`/`TPM`/`CCU` 限流](glossary.md#rpm-tpm-ccu)
* **同家族路由与熔断**：在 `llm-relay-managed` 内，候选渠道按 `priority` 降序分桶、桶内按 `weight > 0` 加权随机，双趟熔断（全熔断时第二趟 Fail-Open 放行兜底）；治理支持全局默认 + 单渠道覆盖（默认 2 次重试、`30s` 窗口 / 失败率 50% 或连续 10 次熔断 / `30s→5m` 冷却）；
* **健康观测与管理启停分离**：只读探针（`ListModels` / Bedrock SigV4）与有界异步采样仅写 `llm_channel_health`，绝不自动修改 `llm_channels.status`；上游渠道 Key（支持多 Key 数组轮换）与云厂商凭据全量 AES-256-GCM 落库（`secret_config_encrypted`）；
* **三维限流**：按 `(team_id, model_id)`（及可选 `run_id` / 外部 `sk-` Key）通过 Redis 原子 Lua 执行 `RPM`、`TPM`（预留只读检查、结算累加实耗）、`CCU`（10m 防崩 TTL）；`RPM`/`TPM` 超限回 `429` + `Retry-After`（1–600s），`CCU` 超限不带 `Retry-After`。

### 3. Pool B（`llm-relay-byok`）与零信任沙箱安全铁律
1. **严格锁死 `billing_source`（`fail_closed`）**：BYOK 请求失败时**绝不静默回退到平台余额扣费**（规避意外账单与数据驻留违规）；
2. **三道 SSRF 纵深防线**：① Go `net.Dialer.Control` 在 DNS 解析后、`SYN` 前校验真实 IP，封死 `127.0.0.0/8`、RFC1918、`169.254.0.0/16`、**CGNAT `100.64.0.0/10`（覆盖阿里云元数据 `100.100.100.200`）**、`0.0.0.0/8`、`::1`、`fc00::/7`、`fe80::/10`、`64:ff9b::/96` 及 IPv4-mapped IPv6（彻底防 DNS Rebinding）；② **彻底禁用 HTTP 重定向**（`CheckRedirect` 恒返错）且绝不跨 Host 转发认证头；③ 独立 DMZ Egress `NetworkPolicy` 兜底；
3. **沙箱短命 `run_token` 强绑定**：云沙箱注入的 `run_token` 绑定**来源网络身份（沙箱 IP / vsock / peer cert）**、`team_id`、`sandbox_id`、`billing_source`、`allowed_models`、单次运行预算上限与短 TTL（15–60m），沙箱停机或拒付经 Redis 广播秒级吊销，窃出沙箱即刻失效。

---

## 四、统一只读探针、实时计量与计费错误防火墙

### 1. [只读流式旁路探针](glossary.md#stream-usage-tap)与 4 条生产防漏计量铁律
Pool A 与 Pool B 运行完全相同的 4 协议只读旁路探针，将流式用量归一化为 **5 个严格互斥桶**（`uncached_input`、`cache_read_input`、`cache_write_input`、`output_text`、`reasoning_output`），发射统一 **`UsageEvent`**（含 `team_id`、`bot_id`、`run_id`、`step`、`model_ref`、`billing_source: BUILTIN | AUXILIARY | BYOK`、`token_source: upstream_exact | estimated_partial`、`ttft_ms`、`latency_ms`）：
1. **解决加法型 vs 包含型缓存算术差异**：Anthropic `input_tokens` 不含缓存（加法型）、OpenAI `prompt_tokens` 包含 `cached_tokens`（包含型）——必须在探针归一化为 5 个互斥桶后再算价，杜绝 2 倍超收或 90% 漏收；
2. **剥离压缩防静默零计量**：出站强制剥离 `Accept-Encoding`（强制 `identity`）或先解压再嗅探，杜绝 `gzip/br` 压缩 SSE 导致 JSON 探针解析失败静默记 `0 tokens`；
3. **[客户端中途断连防白嫖](glossary.md#client-abort-settlement)**：增量追踪已下发输出块；若调用方在 `[DONE]` 前主动断连，记 `status="client_aborted"` 并按已获输入（或预估算）+ 已下发输出估算（`estimated_partial`）照常结算；
4. **审慎处理 `stream_options.include_usage`**：仅对显式声明支持的 `ProviderProfile` 自动补注入；对未知自定义 BYOK URL 绝不改写请求体（防旧 vLLM/Azure 报 `400 unknown field`），若上游未返回 `usage` 则用本地估算回填。

### 2. 对接 `billing.SpendMeter`、[心跳续租](glossary.md#staged-usage-heartbeat)与 [托管辅助调用](glossary.md#managed-auxiliary-calls)
* **仅 `billing_source == TEAM_BILLING` 扣减客户账本**（`BYOK` 恒 0 扣费，仅进用量分析）：
  1. `ReserveHold`：按入口估算输入 + `min(effective_max_output, catalog.reservation_output_tokens)`（默认 `8192`）在 `billing` 短事务预留 `credit_holds(PENDING)`（`nano-USD`）；
  2. `RenewHold`：每隔 **`TTL/3`** 上报最新 **`staged_usage`**；若返回 `HOLD_CLOSED`，立刻掐断上游流；
  3. `SettleHold` / `VoidHold`：流结束按互斥五桶原子结算（前端仅对 LLM 额度按 `B1` 映射展示为 **积分 Credits**），首字节前失败 `VoidHold`；
* **托管辅助调用（`billing_source == PLATFORM_AUXILIARY`）**：会话标题/首页推荐等平台调用绑定 `(team_id, purpose, body_hash, 短 TTL, 单次 DB 原子 Nonce)`，强置 `billed_nano = 0`（永不回退扣客户钱），出站前剥离内部签名头，保留按团队限流与内部毛利记账。

### 3. [LLM 计费错误防火墙](glossary.md#llm-billing-error-firewall)（仅生效于 `llm-relay-managed`）
`llm-relay-managed` 全路径（非流式、首字节前及已提交 SSE 的错误帧）经单一 `clientErrorOf` 映射，统一输出 `{"error":{"type","code","message","request_id","trace_id"[,"resets_at"]}}`（`llm-relay-byok` 跳过此防火墙，原样透传用户自家 Key 的上游报错）：

| 错误类别 | HTTP | `error.type` | `error.code` | 行为与识别规则 |
| --- | --- | --- | --- | --- |
| **套餐附带额度耗尽**（未开超额） | `402` | `insufficient_quota` | `included_quota_exhausted` | 仅 Reserve 阶段；带 `resets_at`（RFC3339 UTC）；客户端不重试 |
| **月度超额上限已达** | `402` | `insufficient_quota` | `overage_cap_reached` | 仅 Reserve 阶段；带 `resets_at`；客户端不重试 |
| **钱包余额不足** | `402` | `insufficient_quota` | `wallet_balance_insufficient` | 仅 Reserve 阶段；客户端不重试 |
| **计费账号冻结 / 拒付挂起** | `402` | `insufficient_quota` | `billing_account_suspended` | 仅 Reserve 阶段；引导联系支持而非充值 |
| **团队限流（RPM/TPM/CCU）** | `429` | `rate_limit_error` | `rate_limit_exceeded` | 仅 Reserve 阶段；RPM/TPM 附 `Retry-After`（1–600s） |
| **计费服务不可达 / 超时** | `503` | `server_error` | `billing_unavailable` | `SpendMeter` RPC `Unavailable`/`DeadlineExceeded`（30s 超时） |
| **上游欠费（`upstream_billing`）** | `503` | `server_error` | `upstream_unavailable` | 切换 + 熔断：命中上游 `402`、OpenAI `insufficient_quota`、Anthropic `billing_error` / `"credit balance is too low"`、智谱 `1113`、Kimi `exceeded_current_quota_error`、DashScope `Arrearage`、火山方舟 `AccountOverdueError` |
| **上游鉴权失败（`upstream_auth`）** | `503` | `server_error` | `upstream_unavailable` | 切换 + 熔断：上游 `401`/`403`（非欠费）或上游未开通模型 |
| **上游过载（`upstream_capacity`）** | `503` | `server_error` | `upstream_overloaded` | 切换 + 熔断：上游 `429`/`503`/`529` / `overloaded_error`；透传合法 `Retry-After` ≤600s |
| **上游 5xx / 网络 / 截断** | `502` | `server_error` | `upstream_error` | 切换 + 熔断：其余 `5xx`、`408`、传输错误、流截断、全渠道耗尽 |
| **调用方自身参数错误（其余 `4xx`）** | 原状态码 | 上游 `type` | 上游 `code` | **不切换渠道、不记熔断**；清洗后文案 ≤512B |

---

## 五、留给产品与技术联合评审拍板的 LLM 决策清单（L0–L4）

> **重要前提说明（决定服务边界的两个产品边界）**：
> 1. **已定产品硬需求**：**必须支持云沙箱（Sandbox）内的 External Agent（如沙箱内运行的 Claude Code / Codex / 用户脚本）零配置接入 Memoh LLM Provider**——因此物理上**不能**将 LLM 退化为仅供内部 Go 代码调用的纯 SDK 计量函数，必须暴露标准原生多协议 HTTP/SSE 模型端点（同时彻底铲除 1.0 跨协议强行互译与每团队克隆表的历史包袱）；
> 2. **待定产品核心问题（见 `L1`）**：**是否允许用户侧本机 External Agent（用户电脑上的 Claude Code / Codex / Cursor / LocalAgent）经公网接入使用 Memoh LLM Provider**。在产品拍板前，暂保留独立服务基线，不草率裁剪。

| 编号 | 待拍板议题 | 备选方案与核心权衡 | 倾向与讨论要点 |
| --- | --- | --- | --- |
| **L1** *(产品前置)* | **是否允许用户侧本机 External Agent（公网客户端）接入并使用 Memoh LLM Provider？** | **A. 允许用户侧公网接入**（开放独立域名如 `llm.<root>` + 团队按需签发受限 `sk-` Key，供用户本机 Claude Code / Codex / LocalAgent 消费团队积分）<br>**B. 仅限内部 `AgentCore Worker` 与云沙箱内 External Agent（内网 + `run_token`）接入**，不向公网开放通用模型 API | **待产品拍板（无预设倾向）**——直接决定公网反滥用/风控投入及下方 `L0` 独立服务必要性 |
| **L0** *(核心架构)* | **Memoh LLM Provider 独立服务去留、协议形态与内部 `AgentCore Worker` 接入方式（强联动 `L1`）？** | **A. 保留独立无状态 `llm-relay` 服务（双池隔离 `managed` + `byok`）+ 4 原生协议透传 + 全调用方统一收敛**：<br>• 沙箱 External Agent、用户侧公网 Agent（若 `L1` 选 A）与内部 `AgentCore Worker` 全部走同一套原生透传与计量入口，选路/熔断/5 桶计量/错误防火墙**全站仅维护唯一 1 份代码**；且将不可信沙箱入站、BYOK SSRF 出网及公网长流洪峰与主站 `api` 物理隔离（零 DB 凭据）<br>**B. 保留轻量独立 `llm-relay` 专供沙箱（及可选用户侧）External Agent；内部 `AgentCore Worker` 直连上游并通过共享 Go 核心包 + RPC 上报纯计量**：`AgentCore` 省一跳内网 HTTP 转发，但需确保直连 SDK 与 HTTP 透传层 100% 复用同一套底层选路/计量包防逻辑分叉<br>**C. 不保留独立服务，将沙箱模型透传入口合入主进程**：少 1 个服务，但打破不可信沙箱与持库主进程的网络物理隔离，且若 `L1` 开放公网外部 Agent 将直接冲击主站 `api` | **待 `L1` 明确后与 AgentCore 团队联合锁定**（若 `L1` 开放用户侧 Agent 或沙箱支持 BYOK，**A / B 保留独立零 DB 凭据服务**优势显著；无论选哪条，均 100% 铲除 1.0 跨家族协议互译，采用 4 原生协议 + `ProviderProfile` + 20 条黄金 VCR 探针） |
| **L2** | **`llm-relay-managed` 熔断器保持单副本内存还是共享 Redis？** | **A. 单副本内存滑动窗口 + 双趟 Fail-Open 兜底**：零 Redis 延迟与单点耦合，毫秒级止损<br>**B. Redis 共享集群熔断状态**：全集群统一视角，但增加 Redis 抖动放大与并发同步复杂度 | 强烈偏向 **A（单副本内存快速止损 + 后台只读健康探针全局观测）** |
| **L3** | **`llm-relay-byok` 获取用户 BYOK 密钥的方式？** | **A. 极窄 mTLS `GrantBroker` RPC 按次取密（或类似 `tokenizer` 加密信封）**：`llm-relay-byok` 零数据库凭据、零静态多租户 Key 驻留，用完清零<br>**B. `llm-relay-byok` 直连只读库 + KMS 解密** | 强烈偏向 **A（彻底零 DB/KMS 爆炸半径）** |
| **L4** | **云沙箱内调用 BYOK 模型的首发支持节奏？** | **A. 从第一天即通过短命 `run_token` + `llm-relay-byok` 统一支持沙箱内 Built-in 与 BYOK（沙箱零明文密钥）**<br>**B. 首发沙箱仅支持 Built-in，二期再放开沙箱内 BYOK** | 偏向 **A（同套 `*_BASE_URL` + `run_token` 契约，几乎零额外代码即可同时保护用户 BYOK Key 不进沙箱）** |
