# LLM 领域术语词典（LLM Glossary）

> **归属范围**：仅收录 **模型目录、路由与模型中转领域（`domains/llm` 与 `cmd/llm-relay`）** 专属术语；全局工程术语见 [全局架构术语词典](../../architecture/glossary.md)，计费预留术语见 [Billing 术语词典](../billing/glossary.md)，跨处引用直接走锚点链接，绝不重复拷贝。  
> 每条固定三段：**一句话人话** / **例子或反例** / **延伸阅读**。

---

## 一、多协议透传、全局目录与统一归因

<a id="native-multiprotocol-passthrough"></a>
### 多协议原生透传（Native Multi-Protocol Passthrough）
- **一句话人话**：`llm-relay` 不再做脆弱的跨家族万能协议翻译，而是原样暴露 4 条主流原生协议通道（OpenAI `/v1/openai/responses`、Anthropic `/v1/anthropic/messages`、Google `/v1/gemini/...`、OpenAI Chat `/v1/chat/completions`），字节级原样透传请求体与 SSE 流，只做同家族内极薄云托管适配（如 Anthropic↔Bedrock/Vertex、DeepSeek↔方舟/百炼）。
- **反例**：1.0 强行把 Anthropic、Gemini、DeepSeek 全部翻成 OpenAI Responses 并用 `rly1:` 加密信封偷渡思考签名，结果上游每发一个新特性（`thinking.signature`、`cache_control`、`thoughtSignature`、`reasoning_content`）中转层就得反复打补丁；改为原生透传后新特性零延迟原生可用，且天然兼容未来开放给本机 Claude Code / Codex CLI。
- **延伸阅读**：[LLM 2.0 架构基线](baseline.md)

<a id="global-catalog-overlay"></a>
### 全局单一内置目录 + 团队差异覆盖（`ResolvedModel`）
- **一句话人话**：平台内置的多协议模型目录全库**只存 1 份只读主表**（更新模型秒级生效，彻底消灭 1.0 扫全表拷贝给每个团队的噩梦）；团队层仅存极薄的 `llm_team_model_overrides`（默认 0 行）与私有 `llm_team_byok_models`，读层内存合并成**唯一 1 套 `ResolvedModel`** 供 Agent 引擎与前端统一消费。
- **延伸阅读**：[LLM 2.0 架构基线](baseline.md)

<a id="dual-pool-llm-relay"></a>
### 单二进制双池出网隔离（`llm-relay-managed` vs `llm-relay-byok`）
- **一句话人话**：云端用**同一份 `cmd/llm-relay` 二进制**按信任边界部署成两个独立 K8s Deployment——`--mode=managed` 池只持有平台主密钥且出网白名单锁死官方模型商域名（物理绝不拨用户自定义 URL）；`--mode=byok-untrusted` 池零平台密钥、零 Cloud IAM、零 DB 直连，专拨不可信用户 BYOK URL 并叠满三道 SSRF 防线；开源版 Memoh OSS 单进程 `--mode=all` 跑完全同一份二进制，实现 **OSS 与 Cloud 零代码分叉、统一计量且零主密钥 SSRF 风险**。
- **延伸阅读**：[LLM 2.0 架构基线](baseline.md) · [A6 高可用与安全边界](../../architecture/06-runtime-ha-security-and-devex.md)

<a id="capability-token-attribution"></a>
### 短命能力令牌与签名归因（Capability Token & `RelayAttribution`）
- **一句话人话**：不再为每个团队预建克隆的静态虚拟 `sk-` API Key——`api` 经平台工作负载身份签发不可伪造的 `RelayAttribution`（含 `team_id`、`actor_id`、`bot_id`、`run_id`、`billing_source`）；不可信云沙箱则在启动时按需签发绑定源网络身份的短命 `run_token`（15–60 分钟有效、停机/拒付秒级吊销），**沙箱内永远不出现任何明文平台 Key 或用户 BYOK Key**。
- **延伸阅读**：[LLM 2.0 架构基线](baseline.md) · [AgentRuntime 2.0 基线](../agentruntime/baseline.md)

---

## 二、流式旁路计量、目录同步与治理

<a id="stream-usage-tap"></a>
### 只读流式旁路探针（Read-Only Stream Usage Tap）与五互斥 Token 桶
- **一句话人话**：在把上游 SSE 字节原样 Flush 给调用方的同时，用 ~100 行极薄只读探针顺手提取各协议原生的 Token 用量与错误帧，并把不同厂商的“加法型 vs 包含型”缓存计数统一归一化为 **5 个严格互斥桶**（`uncached_input`、`cache_read_input`、`cache_write_input`、`output_text`、`reasoning_output`），吐出全站唯一的 `UsageEvent`。
- **反例**：Anthropic 的 `input_tokens` 不含缓存（加法型），OpenAI 的 `prompt_tokens` 包含缓存（包含型）；如果不做正交归一化直接套单价，会直接引发 2 倍超收或 90% 漏收；此外透传 `Accept-Encoding: gzip` 会让探针读到乱码静默记 `0 tokens`，必须剥离或先解压。
- **延伸阅读**：[LLM 2.0 架构基线](baseline.md)

<a id="client-abort-settlement"></a>
### 客户端断连防白嫖估算（`estimated_partial`）
- **一句话人话**：流式生成时上游往往只在最后一个 SSE 帧里吐 `usage`；若恶意脚本在 `[DONE]` 前 1 毫秒主动掐断连接，探针根据增量记录的已下发输出块与入口输入计数，按 `status="client_aborted"` + `token_source="estimated_partial"` 照常向账本结算，堵死免费白嫖漏洞。
- **延伸阅读**：[LLM 2.0 架构基线](baseline.md)

<a id="models-dev-sync"></a>
### `models.dev` 事实同步与人工覆盖表（`heldModels`）
- **一句话人话**：从 `models.dev` 同步客观的 1:1 模型能力事实（推理档位、PDF 输入等），遵循**推理档位（Effort）与思考方言（Thinking Mode）正交**不互相倒推，对不准确模型由带厂商出处的 `heldModels` 人工兜底，映射供应商缺失时 Fail-Closed 中止同步防止冲空目录。
- **延伸阅读**：[LLM 2.0 架构基线](baseline.md)

<a id="provider-profile-conformance"></a>
### 显式 `ProviderProfile` 与黄金 Conformance / VCR 探针
- **一句话人话**：绝不假设“OpenAI 兼容”在各家表现一致，而是把每家渠道的怪癖（是否支持 `stream_options.include_usage`、工具 Schema 限制、错误体特征）显式声明为 `ProviderProfile`，并用 20 条真实对抗场景用例在 PR 跑 0 费用录制回放（VCR）、每周拿小额真实 Key 巡检真上游，比用户先发现上游悄悄改行为。
- **延伸阅读**：[LLM 2.0 架构基线](baseline.md)

<a id="fail-open-circuit-breaker"></a>
### 双趟 Fail-Open 熔断选路与健康/启停分离
- **一句话人话**：同协议家族内按优先级分桶加权选路并跳过已熔断渠道，若全部候选都熔断则第二趟 Fail-Open 放行兜底防误杀；后台只读探针与请求采样只写诊断表 `llm_channel_health`，**永远不自动改写管理员配置的 `llm_channels.status`**。
- **延伸阅读**：[LLM 2.0 架构基线](baseline.md)

<a id="rpm-tpm-ccu"></a>
### `RPM` / `TPM` / `CCU` 三维限流
- **一句话人话**：针对 AI 模型调用的三种护栏——**`RPM`**（每分钟请求数）、**`TPM`**（每分钟 Token 数，预留期只读预检、结算期累加真实 Token）、**`CCU`**（在途并发流数，带防崩 TTL）；前两者超限返 `429` + `Retry-After`，`CCU` 超限不带盲目退避秒数。
- **延伸阅读**：[HTTP 限流与边缘安全标准](../../standards/http-rate-limiting-and-cors/README.md) · [LLM 2.0 架构基线](baseline.md)

---

## 三、计量心跳、托管辅助与错误防火墙

<a id="staged-usage-heartbeat"></a>
### 阶段用量心跳续租（`RenewHold` + `staged_usage`）
- **一句话人话**：流式生成期间，`llm-relay-managed` 每隔 `TTL/3` 向 `billing.SpendMeter` 续租并上报**已实际吐出的 Token（`staged_usage`）**；若网关半路崩溃，后台收割器按已交付量实收而非归零；若续租返 `HOLD_CLOSED`，立刻掐断上游流止损。
- **延伸阅读**：[Billing 术语词典 · 两阶段预留](../billing/glossary.md#two-phase-credit-hold) · [LLM 2.0 架构基线](baseline.md)

<a id="managed-auxiliary-calls"></a>
### 平台托管辅助调用出资隔离（`PLATFORM_AUXILIARY`）
- **一句话人话**：会话标题、首页推荐问题等平台自带轻辅助调用，走签名上下文的 `billing_source = PLATFORM_AUXILIARY`（绑定 `purpose`、`body_hash` 与单次 Nonce），强制 `billed_nano = 0`（永不回退扣客户余额），仅记内部毛利成本与按团队防刷限流。
- **延伸阅读**：[LLM 2.0 架构基线](baseline.md)

<a id="llm-billing-error-firewall"></a>
### LLM 计费错误防火墙
- **一句话人话**：仅针对平台托管池（`llm-relay-managed`），无论同步、首字节前还是已提交 SSE 的错误帧，上游模型商自身欠费、限流或鉴权失败**绝不允许以 `401/402/403/429` 或 `insufficient_quota` 透传给客户**，必须统一改写为 `502/503 upstream_unavailable/overloaded/error`；而 `llm-relay-byok` 则原样透传用户自家 Key 的报错以便客户自查。
- **延伸阅读**：[LLM 2.0 架构基线](baseline.md) · [Billing 2.0 架构基线](../billing/baseline.md)
