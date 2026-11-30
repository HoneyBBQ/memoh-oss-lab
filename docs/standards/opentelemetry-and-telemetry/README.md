# OpenTelemetry 可观测性、W3C 链路传播与结构化遥测规范速查导读

> **标准/参考全称**：W3C Trace Context（Recommendation：`traceparent` / `tracestate`）、OpenTelemetry Protocol（OTLP）Specification、OpenTelemetry Tracing API / Metrics API / Logs Data Model Specification、OpenTelemetry Semantic Conventions for HTTP Spans  
> **发布机构**：W3C Distributed Tracing Working Group / CNCF OpenTelemetry  
> **当前版本**：W3C Trace Context Level 1（W3C Recommendation，2021-11-23，含 Level 2 `random` 标志演进）；OTLP Specification（Traces / Metrics / Logs Stable）；OpenTelemetry Trace API / Metrics API / Logs Data Model（Stable）；OpenTelemetry HTTP Semantic Conventions（Stable）  
> **一句话定位**：定义云原生分布式系统中**厂商中立的三信号统一采集（OTLP + Collector）、跨同步与异步边界的链路关联（W3C Trace Context + Span Links）、单请求一行的 Canonical Wide Event 结构化日志、高基数与隐私防泄漏治理，以及不污染 SLO 的采样与错误归因**工程规范。

---

## 1. 核心定位与适用边界

### 解决什么问题
- **消除监控厂商锁定与采集协议碎片化**：以统一的数据模型（Traces / Metrics / Logs）、标准语义约定（Semantic Conventions）与 OTLP 传输协议解耦应用插桩与后端存储，业务代码仅面向 OpenTelemetry API 编程，由独立的 OpenTelemetry Collector 完成缓冲、脱敏、采样与多后端路由。
- **贯通跨进程、跨语言与异步边界的故障定位**：通过 W3C Trace Context（`traceparent` / `tracestate`）打通同步 HTTP/RPC 链路，通过 Span Links 关联异步消息队列、批处理与跨重试作业，并通过 `TraceId`/`SpanId` 将结构化日志与指标 exemplar 精确锚定到具体调用链路。
- **降低排障噪声并守住成本与隐私底线**：通过 Canonical Wide Event 消除分层重复日志风暴，通过低基数约束与导出期属性白名单防止 TSDB 高基数崩盘和敏感凭据/PII 泄漏，并通过准确的 Span 状态与错误归因规则防止 4xx 与客户端取消污染服务 SLO 告警。

### 不解决什么问题
- **不替代业务/合规不可篡改审计（Security & Compliance Audit）**：技术可观测性（Telemetry）与安全合规审计（Audit）在设计目标、容错语义、防篡改要求与权限隔离上存在根本差异，**严禁将 OTel 日志/链路当作唯一的合规审计底座**：

| 对比维度 | 技术可观测性（Telemetry：Metrics / Logs / Traces） | 安全与合规审计（Audit：NIST SP 800-53 `AU` 族） |
| --- | --- | --- |
| **核心目标与受众** | 排障定位、性能剖析、SLO 告警与容量规划；面向研发与 SRE | 不可抵赖问责、安全取证与外部合规审查（SOC 2 / ISO 27001）；面向安全团队与审计师 |
| **丢弃、采样与重复语义** | **允许**采样丢弃（Head/Tail Sampling）、队列满时主动丢包背压，以及重连场景下的少量重复数据（OTLP `Known Limitations`） | **零采样、零静默丢弃**：所有纳入 `AU-2` 范围的关键事件必须确定性完整落盘 |
| **完整性与防篡改** | 面向低延迟检索与冷热滚动过期（典型 7–30 天），不要求密码学哈希链或硬件 WORM | 强制要求独立隔离存储、WORM / 加密签名完整性校验与篡改告警（`AU-9`），长周期留存（1–7 年，`AU-11`） |
| **访问控制与职责分离** | 研发与运维人员通常共享只读排查权限，便于快速止血 | 强制职责分离（`AC-5` + `AU-9(4)`）：业务/IAM 管理员不得修改或删除审计日志 |
| **传输与写入路径** | 走非阻塞异步内存队列 + OTLP Collector，绝不阻塞业务主事务 | 业务关键写操作应通过本地 ACID 事务（或 Transactional Outbox）可靠持久化后异步归档至独立审计库 |

- **不替代精准计费与财务对账账本**：遥测管道以“不拖垮业务主路径”为第一优先级，在 OTLP 队列溢出、采样或重复上报场景下不保证全局 Exactly-Once，凡涉及用量计费、扣款结算或配额扣减必须依托业务事务表或可靠事件总线。
- **不替代安全入侵检测（SIEM/WAF）实时拦截**：OTel 链路与日志是事后分析与告警输入，本身不执行认证鉴权或在线请求阻断。

---

## 2. 核心标准与工程实践

### 2.1 三大信号与统一 OTLP 协议

OpenTelemetry 将运行时观测抽象为共享同一 `Resource`（服务名、版本、实例、集群环境）与 `InstrumentationScope` 的三大稳定信号（`Profiles` 处于 Development 阶段），并全部收敛至 **OTLP（OpenTelemetry Protocol）** 与 **Vendor-Neutral Collector** 流水线，彻底实现“应用插桩与观测后端解耦”：

```mermaid
flowchart LR
    subgraph App["业务服务进程 (仅依赖 OTel API/SDK)"]
        M["Metrics API (Counter / Histogram / UpDownCounter / Gauge)"]
        T["Tracing API (Spans / Links / Status)"]
        L["Logs / Wide Event (Structured JSON + TraceId/SpanId)"]
        SDK["OTel SDK (Batch Processor / Attribute Filter / Redaction)"]
        M --> SDK
        T --> SDK
        L --> SDK
    end

    subgraph Agent["OTel Collector - Agent / Edge Layer"]
        R1["OTLP Receiver (gRPC :4317 / HTTP :4318)"]
        P1["Processors (memory_limiter / batch / redaction / k8sattributes)"]
        E1["Load-Balancing Exporter (按 TraceId 一致性哈希)"]
        R1 --> P1 --> E1
    end

    subgraph Gateway["OTel Collector - Gateway Layer"]
        R2["OTLP Receiver"]
        P2["Processors (tail_sampling / spanmetrics / allowlist filter)"]
        E2["Vendor-Neutral Exporters (OTLP / Prometheus / ClickHouse / S3)"]
        R2 --> P2 --> E2
    end

    subgraph Backends["可插拔观测后端"]
        TSDB["Metrics TSDB (SLO / 告警)"]
        TRACE["Trace Store (分布式调用链)"]
        LOGS["Log Store (Wide Event 检索)"]
    end

    SDK -- "OTLP/gRPC (:4317) 或 OTLP/HTTP (:4318) + gzip" --> R1
    E1 -- "同一 TraceId 汇至同一 Gateway 节点" --> R2
    E2 --> TSDB
    E2 --> TRACE
    E2 --> LOGS
```

#### 三大核心信号职责分工与选型

| 信号 | 标准模型与原语 | 适用问题与典型数据 | 采样与基数特性 |
| --- | --- | --- | --- |
| **Metrics（指标）** | 依据 `otel-metrics-api.md`：<br/>• **Counter / Async Counter**：单调非负累加（请求数、5xx 计数、字节数）<br/>• **Histogram**：数值分布与分位数（请求耗时、载荷大小，可配 `ExplicitBucketBoundaries`）<br/>• **UpDownCounter / Async UpDownCounter**：可增可减的可加总集合量（在途请求数、队列深度、进程堆内存）<br/>• **Gauge / Async Gauge**：不可跨实例求和的瞬时值（温度、CPU 使用率、水位占比） | 宏观健康度、SLI/SLO 燃烧率计算、趋势告警、自动扩缩容 | **100% 全量精准聚合**（不抽样）；**严格低基数**，严禁携带无界 ID |
| **Traces（链路）** | 依据 `otel-trace-api.md`：`Span`、`SpanContext`、`SpanKind`（`CLIENT`/`SERVER`/`PRODUCER`/`CONSUMER`/`INTERNAL`）、`Link`、`Event`、`Status` | 跨服务调用拓扑、关键路径耗时拆解、扇出并发与重试定位、下游依赖故障隔离 | **按策略采样**（Head + Tail）；Span Name 必须低基数，Span Attributes 适度受控 |
| **Logs（结构化日志 / Events）** | 依据 `otel-logs-data-model.md`：`Timestamp`、`ObservedTimestamp`、`TraceId`/`SpanId`/`TraceFlags`、`SeverityNumber`（1–24）、`EventName`、`Body`、`Attributes` | 单次请求/作业的完整高维上下文快照（Canonical Wide Event）、复杂业务状态排查与异常现场还原 | **承载高基数字段的主阵地**（`tenant_id`/`user_id`/`request_id`）；按需冷热分层留存 |

#### OTLP 协议关键传输与可靠性约定（`otel-otlp-spec.md`）

| 协议维度 | OTLP/gRPC | OTLP/HTTP |
| --- | --- | --- |
| **默认端口与路径** | TCP **`4317`**；Unary RPC：`ExportTraceServiceRequest` / `ExportMetricsServiceRequest` / `ExportLogsServiceRequest` | TCP **`4318`**；HTTP `POST`：`/v1/traces`、`/v1/metrics`、`/v1/logs`（支持 HTTP/2 及降级 HTTP/1.1） |
| **编码与压缩** | 二进制 Protobuf；服务端 **MUST** 支持 `none` 与 `gzip` 压缩 | 二进制 Protobuf（`Content-Type: application/x-protobuf`）或 JSON Protobuf（`Content-Type: application/json`）+ 可选 `Content-Encoding: gzip`。**JSON 编码四大特例**：`traceId`/`spanId` 用 Hex 字符串（非 Base64）、枚举 **MUST** 用整数（禁枚举名字符串）、字段名用 `lowerCamelCase`、64 位整数字段/纳秒时间戳以十进制字符串编码 |
| **载荷大小防护** | 服务端解压后与客户端压缩前均推荐上限 **`64 MiB`**（响应上限 **`4 MiB`**）；超限返回非重试 `RESOURCE_EXHAUSTED` | 请求推荐上限 **`64 MiB`**，超限服务端 **MUST** 返回 **`HTTP 413 Content Too Large`**（非重试）；响应上限 **`4 MiB`** |
| **部分成功（Partial Success）** | 返回正常响应并填充 `partial_success`（`rejected_spans` / `rejected_data_points` / `rejected_log_records` + 诊断文案）；客户端 **MUST NOT** 重试 | 返回 `HTTP 200 OK` 并填充 `partial_success`；客户端 **MUST NOT** 重试 |
| **可重试失败与背压节流** | 服务端以 `UNAVAILABLE` + `google.rpc.RetryInfo`（`retry_delay`）通知背压；`RESOURCE_EXHAUSTED` **仅当携带 `RetryInfo` 时**视为可重试；`INVALID_ARGUMENT`（附 `BadRequest`）为永久错误 **MUST** 丢弃并计数 | **仅 `429`、`502`、`503`、`504`**（及断连无响应）**SHOULD** 指数退避 + 随机 Jitter 重试（优先尊重 `Retry-After` 头）；**所有其他 `4xx`/`5xx`（如 `400 Bad Request`、`413`）MUST NOT 重试** |
| **多目标导出与空信封** | 多后端导出时客户端 **SHOULD** 为每个目标维护独立发送队列与重试状态（共享不可变载荷），防慢后端阻塞快后端；发送方 **SHOULD NOT** 构造零数据的空信封；单跳确认机制允许网络重连时产生少量重复数据（`Known Limitations`） | 同左；响应 `Content-Type` 必须与请求一致，接收方须忽略 JSON 中未知字段以保证跨版本前后向兼容 |

---

### 2.2 W3C Trace Context（`traceparent` / `tracestate`）与异步 Span Links

#### W3C Trace Context 线上传播格式（`w3c-trace-context.html`）

```text
traceparent:  00  -  4bf92f3577b34da6a3ce929d0e0e4736  -  00f067aa0ba902b7  -  01
             └──┘   └──────────────────────────────┘    └──────────────┘    └──┘
           version            trace-id                     parent-id     trace-flags
         (1B, 00;           (16B / 32 lowercase hex;     (8B / 16 hex;   (1B bitmask;
          ff forbidden)      all-zero invalid)           all-zero invalid) bit0=sampled)

tracestate:  vendor_a=t61rcWkgMzE,tenant1@vendor_b=00f067aa0ba902b7
             └─ 最多 32 个 key=value，逗号分隔；修改/新增键前移至最左，未知键原样保序透传
```

依据 W3C Trace Context Recommendation，必须严格落实以下 5 条协议细则：
1. **严格小写 Hex 与非零合法性校验（§3.2.2）**：`trace-id` 为 32 位小写十六进制（16 字节）、`parent-id` 为 16 位小写十六进制（8 字节），全零值一律无效；任何字段非法时接收方 **MUST** 忽略该 `traceparent`，且**解析 `traceparent` 失败时 MUST NOT 尝试解析 `tracestate`**（反之 `tracestate` 异常不得影响 `traceparent` 解析，§3.3）。
2. **`trace-flags` 必须按位掩码解析（§3.2.2.5）**：`trace-flags` 是 8-bit 位域而非整数枚举（如 `01` 与 `09` 的最低位 `sampled` 均为 `1`），禁止用等值比较 `flags == 0x01`，必须使用位与运算 `(flags & 0x01) != 0`；同时该标志只是上游的“建议”而非强制指令。
3. **`tracestate` 列表治理与保序规则（§3.3.1 / §3.5）**：单条列表最多 **32** 个 `list-member`，键格式为 `simple-key` 或 `tenant-id@system-id`（最长 256 字符），值为最长 256 字符的可打印 ASCII（不含 `,` 与 `=`）；新增或更新自身键时 **SHOULD** 移至列表最左侧，**SHOULD NOT** 删除非自身生成的未知厂商键；若未修改 `traceparent`（如透明代理透传），**MUST NOT** 修改 `tracestate`（§3.4）。
4. **隐私隔离与随机数种子约束（§6 / §7.1）**：`traceparent` 与 `tracestate` **MUST NOT** 携带任何 PII 或敏感业务信息；`trace-id` 随机数生成器 **MUST NOT** 使用客户端 IP、用户标识等可识别信息作为种子；向外部不可信系统发起出站调用时，应清理内部 `tracestate` 避免暴露监控厂商与内部拓扑信息。
5. **公网边界信任隔离与防 DoS（§3.4 `Restart trace` / §7.2）**：面向公网的入口网关**严禁盲目信任外部调用方传入的 `sampled=1` 标志**，否则恶意调用方可通过全量置位打垮追踪采集链路、制造 `trace-id` 碰撞或刷爆观测存储账单。公网入口应对未认证或不可信来源强制忽略外部采样位或执行 **Restart Trace**（重新生成内部 `trace-id`，如需关联外部调用号则以 Span Link 或普通属性保留）。

#### 同步父子 Span vs. 异步 Span Links（`otel-trace-api.md`）

在分布式系统中，同步 RPC 与异步消息/批处理/延迟重试的因果结构截然不同，**严禁将两者都粗暴地串进同一棵父子 Span 树**：

```mermaid
flowchart TB
    subgraph Sync["模式 A：同步请求/响应 (Parent-Child，共享同一 TraceId = T1)"]
        S1["API Gateway SERVER (T1, Span A)"] --> C1["Order Client CLIENT (T1, Span B)"]
        C1 -- "HTTP traceparent (T1, B)" --> S2["Order Service SERVER (T1, Span C)"]
        S2 --> C2["DB Query CLIENT (T1, Span D)"]
    end

    subgraph Async["模式 B：异步队列 / 批处理 / 跨重试作业 (Span Links，独立 Root Trace)"]
        P1["Producer 1 PRODUCER (T1, Span E)"]
        P2["Producer 2 PRODUCER (T2, Span F)"]
        Q["Queue / Outbox / Broker (持久化携带各消息原始 traceparent)"]
        W1["Batch Worker CONSUMER (新 Root TraceId = T3, Span G)"]
        R1["DLQ Retry Worker CONSUMER (新 Root TraceId = T4, Span H)"]

        P1 --> Q
        P2 --> Q
        Q -. "Span Link -> (T1, E)" .-> W1
        Q -. "Span Link -> (T2, F)" .-> W1
        W1 -. "Span Link -> (T1, E) + (T3, G)" .-> R1
    end
```

| 场景类型 | 推荐 Span 关系与 `SpanKind` | 核心工程理由（依据 `otel-trace-api.md`） |
| --- | --- | --- |
| **同步 HTTP / RPC / DB 调用** | **Parent-Child（父子关系）**：出站 `CLIENT` → 入站 `SERVER`，共享同一 `TraceId` | 调用方阻塞等待响应，子 Span 严格嵌套于父 Span 生命周期内，端到端耗时瀑布图准确直观 |
| **1 对 1 异步队列 / 定时任务 / Webhook 投递** | **Span Link + 新 Root Trace**：发信侧 `PRODUCER` 结束后，消费侧 `CONSUMER` 开启**新 `TraceId`**，并在 **Span 创建时**通过 Link 关联发起方 `SpanContext` | `PRODUCER` 往往在 `CONSUMER` 启动前数秒乃至数小时即已结束；拆分为独立 Trace 可防止单条 Trace 跨度长达数小时被 Tail Sampler 超时截断或导致 UI 瀑布图失真 |
| **N 对 1 批处理消费（Batch Consumer）** | **多条 Span Links + 单一 Batch Root Trace**：单个消费 Span 挂载 N 个指向各消息 `PRODUCER` 的 Links | OpenTelemetry `Span` 仅允许 **0 或 1 个 Parent**（§Span Creation），只有 Span Links 才能无损表达多源汇聚（Fan-In）的因果关联 |
| **跨重试 / 死信队列（DLQ）重放** | **新 Root Trace + Span Link 指向原始发起 Span（及上次失败 Span）** | 避免把延迟 15 分钟后的第 5 次重试或次日人工 DLQ 重放挂回原在线请求树导致单 Trace 节点数与时间跨度爆炸 |

> **关键 API 细节（`otel-trace-api.md` §Specifying links & §Link）**：如果待关联的 `SpanContext` 在创建 Span 时已经可用，**必须在 `StartSpan`（Span 创建阶段）直接传入 `Links`**，而不是先建 Span 再调用 `AddLink`——因为 Head Sampler 仅能依据 Span 创建瞬间已有的 Attributes 与 Links 做出采样决策。

---

### 2.3 Canonical Wide Event 结构化日志

传统分层日志习惯在 Controller、Service、Repository、Client 每一层各自打印 `log.Info` 或 `log.Error`，导致单次失败请求产生 5–10 条割裂碎片：既造成存储成本与 I/O 暴增、引发错误率指标被重复计数，又迫使工程师在故障现场靠 `grep` 跨几十行手工拼接上下文。

**Canonical Wide Event（又称 Canonical Log Line）** 范式彻底扭转这一模式：**每一个入站请求或后台作业，在边界出口仅统一输出一条高维结构化 JSON 事件**。整个处理过程中各业务层仅向当前 Request-Scoped Context 累加结构化字段（如鉴权主体摘要、业务实体 ID、DB 查询次数与耗时、下游依赖状态、错误归因），在请求/作业结束的单一 `defer`/中间件出口一次性落盘。

#### 对齐 OpenTelemetry Logs Data Model（`otel-logs-data-model.md`）

| 模型字段类别 | 核心字段 | 规范要求与 Wide Event 落地要点 |
| --- | --- | --- |
| **时间字段** | `Timestamp`、`ObservedTimestamp` | `uint64` UNIX 纳秒时间戳；应用内生成时 `ObservedTimestamp` 等于 `Timestamp`；Collector 采集外部日志时记录观察时间，单时间系统优先取 `Timestamp` |
| **链路联动字段** | `TraceId`、`SpanId`、`TraceFlags` | 顶级一等字段；若设置 `SpanId` 则 `TraceId` **SHOULD** 同时存在，实现从任意一条 Wide Event 一键跳转完整分布式 Trace |
| **标准化严重级别** | `SeverityNumber`（1–24）、`SeverityText` | `TRACE`（1–4）、`DEBUG`（5–8）、`INFO`（9–12）、`WARN`（13–16）、`ERROR`（17–20）、`FATAL`（21–24）；**`SeverityNumber >= 17` 明确表示错误语义**（§Error Semantics），日志过滤与比较必须基于数值 `SeverityNumber` 而非易碎的字符串 `SeverityText` |
| **事件标识与主体** | `EventName`、`Body`、`Resource`、`InstrumentationScope` | 非空 `EventName` 标识事件 Schema 类型（如 `http.request.completed`、`job.execution.completed`）；固定环境元信息归入 `Resource`（按批次复用降开销），本次请求独有的高维业务上下文放 `Attributes` |
| **异常与错误属性** | `error.type`、`exception.type`、`exception.message` | 遵循 OTel Exception 与 HTTP 语义约定；堆栈摘要仅在自身 5xx/未预期异常时受控截断记录，严禁对常规 4xx 打印全栈 |

#### 生产级 Canonical Wide Event JSON 示例（脱敏后）

```json
{
  "timestamp": "2026-11-27T10:15:30.482910Z",
  "event.name": "http.request.completed",
  "severity_number": 17,
  "severity_text": "ERROR",
  "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736",
  "span_id": "00f067aa0ba902b7",
  "trace_flags": 1,
  "service.name": "order-api",
  "service.version": "2.14.0",
  "deployment.environment.name": "production",
  "http.request.method": "POST",
  "http.route": "/v1/orders/{order_id}/capture",
  "http.response.status_code": 502,
  "url.scheme": "https",
  "duration_ms": 1842.6,
  "tenant_id": "tnt_0193a000",
  "actor_id": "usr_0193a112",
  "request_id": "0193a8b4-7c2e-7b10-9f41-8a2c3d4e5f60",
  "idempotency_key_hash": "sha256:9f86d081884c",
  "order_id": "ord_0193a8b4",
  "db_query_count": 3,
  "db_duration_ms": 18.4,
  "downstream_service": "payment-gateway",
  "downstream_duration_ms": 1805.1,
  "downstream_status_code": 504,
  "downstream_retry_count": 2,
  "error.origin": "downstream",
  "error.type": "504",
  "error.code": "PAYMENT_GATEWAY_TIMEOUT",
  "error.retryable": true
}
```

> **中间层日志收敛守则**：业务函数与数据访问层捕获错误时，应通过结构化错误包装（保留错误码、归因层、依赖目标）向上返回给入口边界统一写入 Wide Event，**禁止在捕获点打一条 `log.Error` 后再向上 `return err`**（否则同一故障在调用栈中被重复记录 N 次）。仅允许在异步后台脱离请求生命周期的致命故障、或极少数状态机关键里程碑点额外输出独立事件日志。

---

### 2.4 高基数爆炸（Cardinality Explosion）防护与导出期属性白名单

#### 高基数爆炸机理与三信号分层承载策略

时序数据库（TSDB）为每一组唯一的 `(metric_name, label_1=v1, label_2=v2, ...)` 分配独立的活跃时间序列（Active Time Series）内存与倒排索引。如果某个 HTTP 延迟直方图（15 个桶）带有 `route`（50）× `status_code`（10）× `tenant_id`（10,000）× `user_id`（1,000,000），组合规模会瞬间突破 $10^{12}$，直接打爆应用进程 SDK 内存、Collector 缓冲与后端 TSDB。

| 维度类型 | 示例字段 | Metrics Label | Trace Span Name | Trace Span Attributes | Canonical Wide Event（Logs） |
| --- | --- | --- | --- | --- | --- |
| **有限枚举 / 基础设施** | `service.name`、`http.request.method`（未知折算 `_OTHER`）、`http.route`、`http.response.status_code`、`error.origin` | **允许（首选）** | **允许**（格式 `{method} {http.route}`） | **允许** | **允许** |
| **中基数 / 受控业务维度** | 套餐层级 `plan_tier`、区域 `cloud.region`、有限错误码 `error.type` | **有条件允许**（需评估乘积上限） | **禁止** | **允许** | **允许** |
| **无界高基数实体标识** | `user_id`、`tenant_id`、`request_id`、`order_id`、`trace_id`、`client.address`（IP）、原始 `url.path`（`/users/99812`） | **绝对禁止** | **绝对禁止**（`otel-semconv-http.md` §Name；`otel-trace-api.md` §Span） | **按需白名单允许**（受属性数/长度上限约束，供精准定位） | **推荐使用（主阵地）** |
| **敏感凭据与未脱敏 PII** | `Authorization`、`Cookie`、API Key、口令、身份证号、银行卡、带签名的完整 Query、明文请求体 | **绝对禁止** | **绝对禁止** | **绝对禁止**（导出前必须脱敏或丢弃） | **绝对禁止**（递归脱敏，仅留不可逆哈希或脱敏掩码） |

在 Metrics 侧还必须叠加三道架构保险：
1. **HTTP 路由与方法归一化（`otel-semconv-http.md`）**：服务端指标与 Span 名称必须使用框架匹配的模板路由 `http.route`（如 `/orders/{id}`）；若框架无法提供路由模板，**MUST NOT** 用原始 `url.path` 替代（§HTTP server span `[6]`）。HTTP 方法必须匹配已知集合，**未知方法 MUST 归一化为 `_OTHER`**（防止恶意扫描器发送海量随机 HTTP Method 触发高基数攻击）。
2. **Instrument `advisory.Attributes` 默认白名单（`otel-metrics-api.md`）**：创建指标时通过 `advisory.Attributes` 声明允许保留的最小属性键集合，使 SDK 在聚合期自动丢弃计划外的多余标签。
3. **SDK View 与 Cardinality Limit 硬上限**：在 OTel SDK 与 Collector 层为每个 Metric Stream 配置硬性基数上限（例如单指标单周期最多 2,000 组属性组合），超限时归并至 `otel.metric.overflow=true` 溢出桶并触发高优告警，确保业务进程与 TSDB 永不因单点误用标签而 OOM。

#### 导出期属性白名单与递归脱敏防线

“在每个业务打印点靠人工小心翼翼不打敏感字段”在多人协作中必然失效。生产系统必须在 **SDK 导出期（Export-Time Processor/Exporter）** 与 **Collector 网关层** 构建双层确定性防线：

1. **Trace 导出期属性白名单（Allowlist-First）**：对 Span Attributes 采用“语义约定稳定键 + 经评审注册的业务键前缀”白名单放行策略，未登记属性在导出至第三方或共享观测后端前自动剥离；同时严格执行 `otel-semconv-http.md` 的三项默认安全要求：
   - **默认禁采 Body**：`http.request.body.content` 与 `http.response.body.content` **MUST NOT** 默认开启采集，若调试期显式启用必须叠加 SDK Attribute Value Length Limit 并按合法 UTF-8 字符边界截断；
   - **Header 显式白名单**：`http.request.header.<key>` 与 `http.response.header.<key>` 仅允许采集显式白名单头部（如 `content-type`、`x-request-id`），严禁全量抓取（杜绝泄露 `authorization`、`cookie`、`set-cookie`、`proxy-authorization`、`x-api-key`）；
   - **URL 凭据与云签名强制脱敏**：`url.full` **MUST NOT** 包含 `username:password@host`（替换为 `REDACTED:REDACTED@host`）；`url.full` 与 `url.query` 中涉及签名/临时凭据的参数值（如 `X-Amz-Signature`、`X-Amz-Credential`、`X-Amz-Security-Token`、`AWSAccessKeyId`、`Signature`、`sig`、`X-Goog-Signature` 以及自定义 `token`/`api_key`/`code`）须强制替换为 `REDACTED` 并保留键名。
2. **结构化日志递归脱敏（Recursive Redaction）**：在日志序列化出口与 Collector `redaction`/`transform` Processor 中，对任意嵌套的 JSON Map/Slice 执行两级扫描：
   - **键名匹配（Case-Insensitive）**：匹配 `password`/`passwd`/`secret`/`token`/`authorization`/`cookie`/`private_key`/`ssn`/`card_number` 等敏感键时，整值替换为 `[REDACTED]`；
   - **值模式扫描（Value Pattern Guard）**：对非敏感键名下的字符串值扫描高危特征（Bearer/JWT 三段式结构、PEM 私钥头、带已知前缀的结构化 API Key、邮箱/手机号按合规策略掩码），兜底拦截误塞入 `error.message` 或通用 `detail` 字段的泄露风险。
3. **单条属性大小与数量硬截断**：在 OTel SDK 层统一设置 `AttributeValueLengthLimit`、`AttributeCountLimit` 与 `EventCountLimit`，防止单次异常携带数 MB 响应体导致 OTLP 超过 64 MiB 上限被拒绝或撑爆 Collector 内存。

---

### 2.5 采样策略（Head Sampling vs. Tail Sampling）与错误归因维度

#### Head Sampling vs. Tail Sampling 对比与推荐混合架构

| 对比维度 | Head Sampling（头部采样） | Tail Sampling（尾部采样） |
| --- | --- | --- |
| **决策时机与位置** | 入口 Span **创建瞬间**，在应用进程 SDK 内基于 `ParentBased` + 固定比例、创建期属性与创建期 Links 决策（`otel-trace-api.md` §Span Creation） | 整条 Trace 结束后（或在可配置等待窗口期满后），在 **Gateway Collector** 聚合完整 Trace 后决策 |
| **优点** | 无状态、零缓冲内存开销、实现简单、传输带宽占用最低 | **精准保留 100% 故障链路（`Status=Error`）、高延迟长尾（如 P99 / >2s）与关键业务路由**，同时大幅削减正常成功流量成本 |
| **核心局限** | 入口无法预知该请求随后是否抛出 5xx 或变慢，低采样率（如 1%）会丢弃 99% 的珍贵偶发故障现场 | 必须部署两层 Collector（前端按 `TraceId` 一致性哈希转发至固定 Gateway）；需要显著内存缓存等待窗口内的在途 Span；**超长异步链路跨度超过等待窗口会被截断拆分** |
| **与 Metrics 的关系** | **严禁从采样后的 Trace 推算全局 QPS/错误率/SLO**；`otel-trace-api.md` §IsRecording 明确允许 `IsRecording=true` 且 `Sampled=false` 以支持本地精准统计，但标准做法仍是由 Metrics API 直接全量聚合 | 同左：Gateway 侧可在 `tail_sampling` **之前**挂接 `spanmetrics` 辅助生成调用拓扑指标，但核心业务 SLI/SLO 仍以应用直出 Metrics 为单一权威源 |

**生产级分层采样最佳实践**：
1. **Metrics 永远 100% 全量采集**，保障 SLO 错误预算与告警绝对精确；
2. **边缘 Head Sampling 负责降噪与防攻击**：入口强制丢弃 `/healthz`、`/readyz`、`/metrics` 等高频探针链路，并在公网网关忽略不可信外部 `sampled=1` 标记；
3. **Gateway Tail Sampling 负责“全留异常 + 压低常态”**：
   - 策略 1：`Status == Error` 或存在 `http.response.status_code >= 500` → **100% 保留**；
   - 策略 2：端到端延迟超过 SLO 阈值（如 `latency > 1500ms`）→ **100% 保留**；
   - 策略 3：特定高价值关键路由或显式灰度调试标签 → 按需高比例保留（配合速率上限防打爆）；
   - 策略 4：其余正常 2xx/3xx/预期 4xx 流量 → 低比例概率采样（如 **1%–5%**）。

#### 错误归因维度与防 SLO 告警污染（`otel-trace-api.md` & `otel-semconv-http.md`）

大量生产误告警（Alert Fatigue）源于把“客户端传错参数（4xx）”或“用户切走页面主动断连（Cancel）”一律标记为服务错误并烧毁 SLO Error Budget。依据 OpenTelemetry Tracing API（§Set Status）与 HTTP Semantic Conventions（§Status），必须严格区分以下 **4 类故障归因**：

| 结局分类 | 典型触发场景 | `SERVER` Span Status | `CLIENT` Span Status | Wide Event `Severity` 与 `error.origin` | 是否计入本服务 SLO 错误率 |
| --- | --- | --- | --- | --- | --- |
| **1. 自身服务端故障** | 未捕获异常/Panic、内部逻辑失败、返回 `500`/`501`、服务端自身处理超时 | **`Error`** + 低基数 `error.type`（如 `"500"` 或异常类名） | **`Error`**（调用方视角） | `ERROR`（`SeverityNumber >= 17`），`error.origin = "self"` | **是（立即计入并触发值班告警）** |
| **2. 客户端输入/权限错误（4xx）** | `400` 校验失败、`401` 令牌过期、`403` 越权、`404` 资源不存在、`409`/`422` 冲突、`429` 触发限流 | **必须保持 `Unset`**（`otel-semconv-http.md` §Status：`MUST be left unset`） | **`Error`**（`SHOULD be set to Error`，除非调用方预期 404 等并显式置 `Ok`） | `INFO` 或 `WARN`（`SeverityNumber` 9–16），`error.origin = "client"` | **否**（独立接入安全爆破、限流与 API 易用性看板，不烧毁服务可用性 SLO） |
| **3. 下游依赖故障** | 下游微服务返回 5xx、第三方 API 返回 `502`/`503`/`504`、数据库/缓存连接超时或 DNS 解析失败 | 导致对外返回 `502`/`503`/`504` 时为 **`Error`**，须明确归因下游 | **`Error`** + `error.type`（如 `"504"` / `UnknownHostException`）+ `server.address` | `ERROR`（`SeverityNumber >= 17`），`error.origin = "downstream"` + `downstream_service` | **区分统计**：计入端到端用户体验 SLI，但在根因告警路由中**优先归因至下游依赖故障**，避免误报本服务代码回滚 |
| **4. 客户端主动取消** | 调用方 Context Cancel、AbortSignal、浏览器关闭标签页/提前断开连接（如 Nginx `499`） | **保持 `Unset`**，不设置 `error.type`（或记为独立 `outcome = "canceled"`） | **保持 `Unset`**，不设置 `error.type`（`otel-semconv-http.md` §Status：`SHOULD NOT be treated as an error`） | `INFO`（`SeverityNumber = 9`），`error.origin = "client_cancel"` | **否**（单独监控“取消率突增”以间接发现慢查询，绝不计入 5xx SLO 误告警） |

> **Span `Status` 全序与防覆盖规则（`otel-trace-api.md` §Set Status）**：OpenTelemetry 定义了严格全序 **`Ok > Error > Unset`**。自动插桩库默认仅在发生约定错误时置为 `Error`，正常时保留 `Unset`（**不应**由插桩库擅自置 `Ok`）；只有应用开发者/运维人员明确判定某次异常属于业务预期（例如探测接口预期的 `404`）时，才可显式设置 `Status = Ok` 以永久压制后续 `Error` 覆盖与分析工具误报。同时，`Status.Description` 仅对 `Error` 生效，且当原因可直接由 `http.response.status_code` 推断时**不应冗余填充**（`otel-semconv-http.md` §Status）。

---

## 3. 工程落地红线与常见误区

1. **红线：严禁将可观测性遥测管道（OTLP / 采样日志 / 链路）替代不可篡改的安全合规审计系统**  
   OTLP 规范（`otel-otlp-spec.md` §Known Limitations — Request Acknowledgements / Duplicate Data）明确表明单跳遥测以不阻塞业务为先、允许重连重复及队列背压丢弃，且追踪链路天然经过采样；合规审计事件必须遵循 NIST SP 800-53 `AU-2`/`AU-3`/`AU-9` 走零采样、独立隔离、WORM 防篡改与职责分离的专用审计通道，二者可通过 `trace_id` 互相引用但绝不可合并替代。
2. **红线：严禁在 Metrics Label 或 Trace Span Name 中写入无界高基数字段与原始未参数化 URL 路径**  
   依据 `otel-semconv-http.md` §Name、§HTTP server span（`[1]`、`[6]`）与 `otel-trace-api.md` §Span：Span Name 与 Metrics 必须使用低基数路由模板 `http.route`（框架不支持时禁止回退为原始 `url.path`），未知 HTTP 方法必须折算为 `_OTHER`；严禁把 `user_id`、`tenant_id`、`request_id`、`order_id` 或动态异常文本写入 Metrics Label，须通过 `otel-metrics-api.md` 的 `advisory.Attributes` 白名单与 SDK Cardinality Limit 强制兜底，高基数排查维度统一收敛至 Canonical Wide Event 日志。
3. **红线：严禁在异步队列、批处理消费与跨重试长任务中强行续接父子 Span 树，或在 Span 创建后才补挂本已可用的 Links**  
   依据 `otel-trace-api.md` §SpanKind（`PRODUCER`/`CONSUMER`）、§Specifying links 与 §Link：异步消费者与批处理作业必须开启新的 Root Trace 并使用 **Span Links** 关联一个或多个上游 `PRODUCER` 的 `SpanContext`（杜绝跨小时超长树撑爆存储与击穿 Tail Sampling 窗口）；凡在创建 Span 时已持有的上游上下文，必须在 Span 创建参数中直接传入 Links 以确保 Head Sampler 可见。
4. **红线：严禁在公网入口盲信外部 `traceparent` 的 `sampled=1` 标志，或将内部 `tracestate` / PII 透传至外部不可信系统**  
   依据 `w3c-trace-context.html` §3.2.2.5、§3.4（`Restart trace`）、§6（Privacy Considerations）与 §7.1–§7.2（Information Exposure / Denial of Service）：`trace-flags` 必须按位掩码解析且仅作参考；面向公网的服务必须对未认证/不可信来源强制忽略外部采样位或重启 Trace，防止追踪账单放大与 DoS 攻击；`trace-id` 严禁使用用户可识别信息作随机种子，出站至外部第三方系统前须剥离内部 `tracestate`。
5. **红线：严禁在应用各分层中重复打印 `log.Error` 制造日志风暴，或输出缺少 `TraceId`/`SpanId` 与规范化 `SeverityNumber` 的非结构化文本**  
   依据 `otel-logs-data-model.md` §Trace Context Fields、§Severity Fields（Error Semantics）与 §Field: `EventName`：应贯彻单请求/单作业一行的 **Canonical Wide Event** 模式，中间层将结构化错误上下文向上透传并在入口边界一次性汇总落盘，确保每条事件携带 `TraceId`/`SpanId`、`EventName` 与准确的数值 `SeverityNumber`（`>= 17` 仅用于真正错误场景），彻底消除一次故障触发多层重复告警与正则日志解析脆弱性。
6. **红线：严禁默认采集 HTTP 请求/响应体与全量 Header，或在导出至后端前缺失属性白名单与递归脱敏防线**  
   依据 `otel-semconv-http.md` §HTTP client/server span（`url.full`、`url.query`、`http.request.header.<key>`、`http.request.body.content`、`http.response.body.content`）：默认 **MUST NOT** 捕获 HTTP Body；Header 必须显式白名单采集；URL 中的 `username:password` 凭据及云签名查询参数（`X-Amz-Signature`、`sig`、`X-Goog-Signature` 等）必须脱敏为 `REDACTED`；必须在 SDK 导出期与 Collector 网关同时部署属性白名单、日志递归脱敏与 Attribute Limits 截断。
7. **红线：严禁将服务端 `4xx` 或客户端主动取消标为 `SpanStatus=Error` 并计入 SLO 错误率，或对 OTLP `Partial Success` / `400` 做无休止重试**  
   依据 `otel-semconv-http.md` §Status 与 `otel-trace-api.md` §Set Status：HTTP `4xx` 在 `SpanKind.SERVER` 上 **MUST** 保持 `Unset`，可识别的客户端主动取消（Context Cancel / Abort）**SHOULD NOT** 视为错误或设置 `error.type`，严禁将二者混入本服务 5xx SLO 燃烧告警；依据 `otel-otlp-spec.md` §Partial Success、§Retryable Response Codes 与 §Bad Data：OTLP 客户端收到 `partial_success`、`HTTP 400`/`413` 或非重试 gRPC 状态码（如 `INVALID_ARGUMENT`）时 **MUST NOT** 重试，必须丢弃并累加丢弃指标，仅对 `429`/`502`/`503`/`504` 与带 `RetryInfo` 的 `UNAVAILABLE`/`RESOURCE_EXHAUSTED` 执行带随机抖动的指数退避。

---

## 4. 与相关标准的配合关系

| 相关标准 | 协作方式与分工边界 |
| --- | --- |
| [NIST SP 800-53 访问控制与安全审计](../nist-sp-800-53-iam-audit/README.md) | 严格划清 **Telemetry（技术可观测性）** 与 **Audit（不可篡改合规审计）** 边界：OTel 管道允许采样与背压丢弃，服务排障与性能分析；安全敏感与特权操作按 `AU-2`/`AU-3`/`AU-9` 独立落入 WORM 防篡改审计库，仅通过 `trace_id` 双向关联取证，且审计与可观测日志均须遵守 `AU-3(3)` 最小化 PII 原则 |
| [OWASP Web 认证、会话管理与防劫持规范](../owasp-auth-session/README.md) | 约束遥测脱敏与防凭据泄露红线：Cookie 会话（`__Host-sid`）、CSRF Token、重置令牌与密码明文严禁进入 Trace Attributes、`url.query` 或 Wide Event 日志；对高频 `401`/`403`/暴力破解等安全事件，在不把普通 4xx 污染可用性 SLO 的前提下，向独立安全告警通道输出聚合指标与脱敏审计线索 |
| [CloudEvents 事件信封、Transactional Outbox 与可靠异步调度](../cloudevents-and-transactional-outbox/README.md) | 承接异步跨服务追踪传播闭环：CloudEvents Distributed Tracing Extension 的 `traceparent`/`tracestate` 在多跳中继中锁定保留初始发起上下文，下游 Worker/Consumer 提取后应以 **OpenTelemetry Span Links** 关联至新 Root Trace，避免把异步 Outbox 延迟投递、批量消费与 DLQ 重放拼成畸形超长父子树；同时高频遥测流严禁混入业务主库 Outbox |
| [HTTP 写幂等、UUIDv7 标识符与统一错误契约](../http-idempotency-and-identifiers/README.md) | 实现错误契约与可观测性全链路对齐：RFC 9457 `application/problem+json` 的 `type` 与 `instance` 映射到 Wide Event 与 Span 的低基数 `error.type` / 事件追踪引用；UUIDv7 `request_id` 与脱敏后的 `Idempotency-Key` 摘要归属 Wide Event 高基数排查字段（严禁写入 Metrics Label）；`409`/`422` 幂等协议响应按服务端 4xx 规范保持 `SERVER` Span `Unset` 不误烧可用性 SLO |

---

## 5. 本地官方原文索引

完整归档元信息（文件大小、SHA-256 校验和、官方来源 URL）见 `./sources/SOURCES.md`。

| 本地文件 | 官方文档名称 | 核心查阅章节与主题 |
| --- | --- | --- |
| `w3c-trace-context.html` | W3C Trace Context (W3C Recommendation) | §3.2 `traceparent` ABNF（`version`/`trace-id`/`parent-id`/`trace-flags` 位掩码）、§3.3 `tracestate`（32 成员与键值约束）、§3.4–§3.5 修改与 `Restart trace`、§6 Privacy、§7 Security（信息暴露与 `sampled=1` DoS 防护）、§8 `trace-id` 生成建议 |
| `otel-otlp-spec.md` | OpenTelemetry Protocol (OTLP) Specification | OTLP/gRPC（`:4317`、64 MiB/4 MiB 限制、gRPC 重试表与 `RetryInfo` 节流）、OTLP/HTTP（`:4318`、`/v1/{traces,metrics,logs}`、Binary vs JSON Protobuf 编码偏差、`429`/`502`/`503`/`504` 可重试码）、`Partial Success` 禁重试语义、多目标导出与 `Known Limitations` |
| `otel-logs-data-model.md` | OpenTelemetry Logs Data Model | 顶级命名字段 vs `Attributes`、`Timestamp`/`ObservedTimestamp`、`TraceId`/`SpanId`/`TraceFlags` 联动、`SeverityNumber`（1–24 映射与 `>=17` 错误语义）、`EventName`、`Resource` 与异常属性约定 |
| `otel-trace-api.md` | OpenTelemetry Tracing API Specification | `SpanContext`（`TraceId`/`SpanId`/`IsRemote`/`TraceState`）、`Span` 低基数命名规范、Span 创建期 Attributes/Links 与采样器可见性、`IsRecording`、`SetStatus` 全序（`Ok > Error > Unset`）、`SpanKind`（`CLIENT`/`SERVER`/`PRODUCER`/`CONSUMER`/`INTERNAL`）与 `Link` API |
| `otel-metrics-api.md` | OpenTelemetry Metrics API Specification | `MeterProvider`/`Meter`/`Instrument` 命名与单位语法、Instrument Advisory Parameters（`ExplicitBucketBoundaries`/`Attributes` 白名单/`OptIn`）、同步与异步六大指标原语（`Counter`/`Histogram`/`Gauge`/`UpDownCounter` 及异步变体）与 `Measurement` 模型 |
| `otel-semconv-http.md` | OpenTelemetry Semantic Conventions for HTTP Spans | §Name（`{method} {http.route}` 低基数与禁用原始路径）、§Status（`SERVER` 4xx `Unset`、5xx `Error`、客户端主动取消不视作错误）、`error.type`、`http.request.method`（`_OTHER` 归一化）、`url.full`/`url.query` 凭据与云签名脱敏、Header 显式白名单与默认禁采 Body |
