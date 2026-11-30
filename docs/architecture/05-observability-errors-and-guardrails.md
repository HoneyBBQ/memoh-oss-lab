# A5 · 可观测性、统一错误契约与机器护栏

- **定位**：定义 Memoh Cloud 2.0 的可观测性技术栈（OTel + `slog` + Alloy + Victoria 三件套）、内外统一的 Go 错误归因与传输契约（95% `ConnectRPC v2` + `common.v1.ErrorDetail` / `AIP-193`，5% 边缘 HTTP `RFC 9110` + `RFC 9457`）、前后端错误追踪与操作回放（Error Tracking / Session Replay）市面方案客观参考，以及防止架构中后期腐化的 CI 机器护栏体系。
- **状态**：`Proposed Baseline`（OTel/OTLP 采集标准、宽事件日志、四归因错误模型与 6 道 CI 机器护栏已定为基线；剩余 **5 项工程选型（A5-D1 ~ A5-D5，其中 A5-D5 错误追踪不做预设选型）** 留给团队评审拍板）。
- **术语约定**：项目内统一使用 **团队（`Team` / `team_id`）** 作为关联追踪维度（严禁作为高基数指标 Label）。本模块工程术语见 [架构术语词典](glossary.md)，审计术语见 [IAM 术语词典](../domains/iam/glossary.md)。
- **关联纯技术标准**：[OpenTelemetry、宽事件日志与防泄漏规范](../standards/opentelemetry-and-telemetry/README.md) · [HTTP 写幂等、UUIDv7 与 RFC 9457 错误格式](../standards/http-idempotency-and-identifiers/README.md) · [ConnectRPC 与 Protobuf 契约演进（AIP-193）](../standards/connectrpc-and-protobuf-contracts/README.md) · [NIST SP 800-53 访问控制与审计](../standards/nist-sp-800-53-iam-audit/README.md)。

---

## 一、可观测性架构：标准 OTel SDK + `slog` + Grafana Alloy + Victoria 生态

### 1. 总体采集与存储拓扑（协议与存储彻底解耦）
业务代码只依赖厂商中立的 **OpenTelemetry Go SDK** 与 Go 标准库 **`log/slog`**，统一输出标准 **OTLP**（与结构化 JSON 日志），由 **Grafana Alloy** 作为集群统一采集与路由节点转发至后端存储：

```mermaid
flowchart LR
    subgraph App["Go 1.27 业务与网关进程"]
        SDK["OTel SDK (otelhttp / otelconnect)\n导出期 Attribute 白名单过滤"]
        Log["log/slog 结构化宽事件\n每请求/每作业 1 行 JSON\n自动注入 trace_id / span_id"]
    end

    subgraph Agent["统一采集与路由层"]
        Alloy["Grafana Alloy (DaemonSet / Gateway)\n统一收 OTLP + stdout JSON\n脱敏校验 · 尾部采样 · 批量缓冲"]
    end

    subgraph Store["可观测存储与查询（Grafana 统一展现）"]
        VM["VictoriaMetrics\n(Metrics · 成熟生产)"]
        VL["VictoriaLogs\n(Logs · GA / LTS · LogsQL)"]
        VT["VictoriaTraces / Tempo\n(Traces · OTLP 原生 · 见 A5-D1)"]
    end

    SDK -->|"OTLP (Metrics / Traces)"| Alloy
    Log -->|"stdout JSON 或 OTLP Logs"| Alloy
    Alloy -->|"OTLP"| VM
    Alloy -->|"OTLP / JSON"| VL
    Alloy -->|"OTLP"| VT
```

* **应用仓与独立基建仓的清晰解耦（仅靠标准端点对接）**：
  * `Alloy`、`VictoriaMetrics / VictoriaLogs / Traces`、`Grafana` 及可选的错误追踪后端**全部在独立的基建/GitOps 仓库中部署与演进，不在业务应用仓内定义**；
  * 业务应用仓（`memoh-cloud-v2`）对可观测后端**零组件耦合**——日志直接输出结构化 JSON 到容器 `stdout`，指标与链路仅通过配置注入一个标准 **`OTEL_EXPORTER_OTLP_ENDPOINT`**（本地未配时自动走 `noop` 导出器），未来基建侧更换或升级任何可观测后端，业务代码与镜像 **100% 零改动**（应用仓内仅随代码维护配套的告警规则/看板 JSON 模板与本地 `make dev PROFILES=obs` 调试替身）。
* **关于 Victoria 三件套 + Alloy 的基建侧选型参考**：
  * **VictoriaMetrics（指标）** 与 **VictoriaLogs（日志，已达 GA / LTS）** 均为成熟生产级方案，资源占用与运维复杂度显著低于传统 Prometheus+Thanos / Loki / Elasticsearch 组合；
  * **VictoriaTraces（追踪）** 原生支持 OTLP 且兼容 Grafana Tempo/Jaeger 查询 API、无外部存储依赖，但相比前两者仍处于相对早期的生产演进期；得益于全链路锁定 **标准 OTLP + Alloy**，Traces 存储后端可在 VictoriaTraces 与 Grafana Tempo 之间实现**应用零改动一键切换**（详见 `A5-D1`）。
* **严格区分可观测性（Telemetry）与合规审计（Audit）**：
  * 可观测性（Logs/Metrics/Traces）允许采样、允许按 14–30 天滚动淘汰、允许极端过载时丢弃；
  * 合规审计日志（Auth / Staff / Team 三类审计流，见 [IAM 基线](../domains/iam/baseline.md)）属于强一致业务资产，走独立 Append-Only 表 + WORM 归档，**严禁拿 VictoriaLogs 替代安全审计库**。

### 2. 四条可观测性硬规范
1. **[宽事件日志（Canonical Wide Event）](glossary.md#wide-event-logging)**：
   * 一次 HTTP 请求、一次内部 RPC 或一次 River 作业结束时，在统一边界拦截器里**只输出 1 条高维结构化 JSON 结果行**（包含 `trace_id`、`span_id`、`request_id`、`team_id`、`actor_type`、`route`、`status`、`duration_ms`、`fault`、`error_reason`、`error_source` 及业务上下文属性）；
   * 禁止在 Store / Service / Transport 每一层各自 `slog.Error` 重复刷屏（同一错误只在最外层边界记一次）；对高频下游故障（如上游超时风暴）加日志频控限流器（借鉴 Kibotos `logging.Limiter`）。
2. **跨异步链路追踪（W3C `traceparent` + Span Links）**：
   * 同步 HTTP / ConnectRPC 靠 `otelhttp` / `otelconnect` 自动传播父子 Span；
   * 异步 River 作业与 CloudEvents 消费者不强行拼成畸形超长树，而是通过事件信封里的 `traceparent` 使用 **OTel Span Links** 关联回发起请求的 TraceID，跨多次重试也能一键串起完整旅程。
3. **[防高基数爆炸与防敏感数据泄漏](glossary.md#telemetry-cardinality-allowlist)**：
   * **Metrics Label 严禁出现无界高基数字段**：绝对禁止把 `team_id`、`user_id`、`bot_id`、`request_id` 或原始未归一化 URL 路径放进 Prometheus/VM 指标标签（高基数诊断全部放进 Wide Event 日志与 Trace）；
   * **Trace 导出期强制 Attribute 白名单**（借鉴 Kibotos `internal/tracing`）：在 OTel `SpanProcessor / Exporter` 层仅放行已登记的安全属性白名单，剥离未登记属性与自由文本异常堆栈；日志管线统一递归脱敏 `authorization`、`cookie`、`token`、`secret`、`password`、`api_key` 等敏感键。
4. **核心黄金指标（RED）、弹性指标与灰度特征归因（`feature_flag.*`）**：
   * 所有 HTTP 与 RPC 入口默认暴露按路由模板和 `fault` 归因维度的 **Rate / Errors / Duration** 指标；
   * 长连接进程（`api`、`sandbox-gateway`、`tunnel-gateway`）额外暴露**当前活跃 SSE/WS/隧道连接数**，`worker` 暴露 **River 各队列积压数与最老待处理年龄**，直接喂给 KEDA 做弹性扩容（衔接高可用要求）；
   * **灰度开关与实验变体自动织入观测（对齐 OpenTelemetry Feature Flag 语义约定）**：`kernel/flags` 内置标准 OpenFeature Telemetry Hook，每次请求求值命中的开关键值自动记录为 Span Event `feature_flag.evaluation`（`feature_flag.key`、`feature_flag.result.variant`）并汇总进单行请求宽事件日志 JSON，确保任何灰度放量引发的报错或慢响应可在 1 秒内按变体精准归因。
5. **所有出站请求与基础设施客户端强制走 `kernel/*` 标准埋点工厂（严禁裸构造）**：
   任何跨网络或存储的出站调用绝不允许业务域自行 `new` 裸客户端，统一由 `kernel/*` 工厂一次性织入 **OTel Client Span、低基数指标、分级超时与敏感信息剥离**，并由 `golangci-lint`（`forbidigo` + `depguard`）在 CI 硬性封死裸构造：

   | 依赖边界 | 唯一合法工厂 | 自动织入的可观测与韧性护栏 | CI 封禁的裸调用 |
   | --- | --- | --- | --- |
   | **出网 HTTP** | `kernel/httpclient.NewTrusted(peer)` / `NewUntrusted(peer)` | `otelhttp` Client Span + 按固定 `peer.service` 统计耗时/状态码（**禁将动态完整 URL 放入指标 Label**）+ 分级 `Dial/TLS/Header` 超时 + 剥离 `Authorization` 头；**`NewUntrusted` 额外禁向外透传内部 `traceparent`/`tracestate`** 并强制 `Dialer.Control` SSRF 防护 | `&http.Client{}`、`http.DefaultClient`、`http.DefaultTransport`、`http.Get/Post/Head` |
   | **ConnectRPC 服务与客户端** | `kernel/rpckit` `ServiceRegistrar` / 客户端包装器 | `otelconnect` Trace 传播与 RPC RED 指标 + `common.v1.method_auth` 平面/权限拦截 + 强制默认 Deadline 检查 + 内网身份签名注入 + `apperr` ↔ `common.v1.ErrorDetail` / `AIP-193` 互转 | 未经 `rpckit` 包装裸挂 Handler 或裸调生成 Client |
   | **PostgreSQL 18** | `kernel/db` 连接池工厂 | `otelpgx`（仅记操作/SQL 骨架，**禁将 SQL 实参字面值写入 Span Attribute 防泄 PII**）+ 连接池等待/饱和度指标 + 慢查询采样 + 事务锁/语句超时 | 业务域直调 `pgxpool.New` / `pgx.Connect` |
   | **Redis / Valkey** | `kernel/redis` 客户端工厂 | `redisotel.InstrumentTracing(WithDBStatement(false))`（**仅记 `GET`/`EVALSHA` 命令名，绝不记录 Session/OTP 键值**）+ `InstrumentMetrics` + 池/读写超时 | 业务域直调 `redis.NewClient` / `NewUniversalClient` |
   | **对象存储（S3/OSS）** | `kernel/storage` 客户端工厂 | 底层复用 `httpclient.NewTrusted("object-storage")` + 操作级 Span/耗时指标 + 桶/团队键前缀白名单校验 | 业务域直调 `s3.NewFromConfig` |
   | **异步作业（River）** | `kernel/jobs` 入队与消费包装器 | 入队自动携带 `traceparent`，消费自动建 Span 并以 **Span Link** 关联上游、输出单行作业级 Wide Event 与队列延迟/失败率指标 | 业务 `service/` 直引 `river` |

### 3. 前后端错误追踪与操作回放（Error Tracking / Session Replay · 仅列市面方案参考，不做预设选型）
OTel + Victoria 三件套主要承担后端请求链路、日志与指标，通常不包含 **前端 JS/TS SourceMap 反混淆**、**异常指纹聚合（Issue Grouping）与回归流转**、**浏览器 Breadcrumbs** 以及 **前端操作回放（Session Replay，底层多基于开源 `rrweb`）**。本节不做任何产品或协议选型，仅梳理**共通隐私边界**与**市面主流方案客观对照**，供团队在 `A5-D5` 讨论拍板：

* **无论最终选用哪家方案，共通的 3 条安全与架构边界**：
  1. **SourceMap 严禁公网暴露**：CI 构建时将前端 `.map` 上传至选定后端（或私有符号存储），禁止随静态产物发布到公网 CDN；
  2. **与 OTel 清晰分工并打通 `trace_id`**：关闭错误追踪工具自带的重复 Tracing/Metrics 采集（避免与 OTel 冲突），后端仅在最外层边界上报 `panic` 与未预期 5xx，并在上报上下文附带 `trace_id` 以便与日志/追踪互跳；
  3. **AI SaaS 隐私脱敏与回放红线**：严禁上报 `Authorization`、Cookie、API Key、模型 Prompt 与账务明细；若团队决定启用前端操作回放（Session Replay），须默认开启全文本/全输入框/全媒体遮罩（`maskAllText` + `maskAllInputs` + `blockAllMedia`）、优先采用仅报错触发上传（On-Error Replay），并对云沙箱预览画布、BYOK 密钥页与支付/认证表单做物理禁录。

* **市面主流方案客观参考（2025–2026）**：

| 方案 | 协议 / 许可 | SourceMap 反混淆 | 前端操作回放（Session Replay） | 部署形态、资源占用与公开价格参考 | 主要特征与权衡 |
| --- | --- | --- | --- | --- | --- |
| **GlitchTip** | **MIT**（开源） | 支持（兼容 Sentry Artifact Bundles / Debug ID） | **不支持** | 自部署极轻（~512MB–1GB RAM；GlitchTip 6 为 Django Ninja + Granian + PG UUIDv7 分区 + Valkey/Redis，冷数据可归档 S3 Parquet） | 兼容标准 Sentry SDK（`@sentry/react` / `sentry-go`），复用现有 PG/Valkey 栈；聚合算法较原版 Sentry 简略 |
| **Bugsink** | **PolyForm Shield 1.0**（自用免费，禁作竞品托管） | 支持（`sentry-cli`） | **不支持** | 自部署极轻（~512MB RAM；单容器 Python + SQLite/PG） | 兼容标准 Sentry SDK；专注纯错误追踪与堆栈体验，零 APM 膨胀；非 OSI 开源协议，社区生态小于 GlitchTip |
| **OpenReplay** | **AGPLv3 / 混合开源**（企业特性另行授权） | 支持基础错误与 Console/Network 检查 | **原生支持**（含实时协助 Co-browsing） | 官方支持 K8s Helm 生产自部署（微服务 + PG + Redis + S3/MinIO，**生产需 8–16GB RAM**） | 专精自部署会话回放，可把回放链接挂接到 Sentry/GlitchTip Issue，常与轻量错误追踪组合使用；本身运维体量中等偏重 |
| **Sentry SaaS（托管）** | 商业 SaaS | 行业金标准 | **原生支持**（`rrweb` + 报错前 60s 缓冲 On-Error Replay） | 零运维托管；Developer 免费小额起步，Team 约 **`$26–$29/月`** 起（按事件/回放量计费） | 功能、聚合精度与生态最完整；需评估合规是否允许脱敏堆栈/遮罩回放出境及长期按量费用 |
| **官方 Self-Hosted Sentry** | **FSL-1.1-Apache-2.0**（自用免费，2 年转 Apache 2.0） | 行业金标准 | **原生支持** | 官方脚本硬门槛 **16GB RAM + 16GB Swap**，生产稳定通常需 **32GB+ RAM**、50–70 容器（ClickHouse + Kafka + ZooKeeper + Snuba + Symbolicator + PG + Redis + Relay；单机云主机约 **`$80–$200/月`**） | 功能最全且数据不出境；跨版本升级与组件运维复杂度高，TCO 常高于中小档位托管版 |
| **PostHog** | **MIT 核心**（企业特性商业授权） | 支持（走 PostHog 自有 SDK，非 Sentry DSN 直插） | **原生支持**（`rrweb`） | **PostHog Cloud**（免费档含 5,000 回放 + 100 万事件 + 10 万错误/月，可选 EU/US 区）；**自部署**已官方弃用 K8s/Helm，仅提供单机 Docker Compose Hobby 版（需 **16GB+ RAM** 含 ClickHouse/Kafka，官方声明不保生产支持） | 一站式覆盖 Error Tracking + Session Replay + 产品分析 + Feature Flags；更适合托管使用，自部署生产受限 |
| **Grafana Faro + Alloy → VictoriaLogs** | **Apache 2.0**（纯 OTel 生态） | **自建无现成反混淆与 Issue 聚合** | **不支持** | 复用现有 Alloy + Victoria 栈，零新增后端组件 | 适合补充前端 Web Vitals / RUM 并与后端 Trace 联动，但无法单独覆盖 SourceMap 反混淆、Issue 指纹聚合与操作回放 |

---

## 二、内外统一的 Go 错误契约体系（全新绿地设计 `kernel/apperr`）

全站 95% 客户面（`:8080`）、职员管理面（`:8081`）与内网跨进程接口（`:9090`）统一采用 **`ConnectRPC v2`（标准 Connect 错误码 + 强类型 `common.v1.ErrorDetail` / `AIP-193` 错误详情）**，5% 固定协议边缘 HTTP 端点采用 **`RFC 9110` 状态码 + `RFC 9457` Problem Details JSON**；而在服务端内部，2.0 不沿用 1.0 寄生在 Kratos/gRPC 错误链上靠 500+ 行启发式遍历解析的 `errs` 包，而是全新设计**零传输框架依赖的一等领域错误契约（`kernel/apperr`）**——对齐 Go 社区现代最佳实践（`errors.Is`/`errors.As`、`common.v1.ErrorDetail` / Google `AIP-193` 与边缘 `RFC 9457` 一一对应）：

```mermaid
flowchart LR
    Store["Store / 外部客户端\n包装底层错误为标准 apperr.Error\n(纯领域语义，零 HTTP/RPC 依赖)"] --> Svc["Domain Service\n返回 *apperr.Error\n含 Kind / Code / Retryable / Fields / Cause"]
    Svc --> Edge["传输边界适配器 (1:1 确定性映射，零启发式猜链)"]

    Edge -->|"内部观测 (仅记 1 次)"| WideLog["Wide Event 日志 + Metrics\n按 Kind 精确分流 SLO 告警\nCause / Attrs 仅进内部日志"]
    Edge -->|"95% ConnectRPC (App / Admin / Internal)"| RPC["Connect Code + common.v1.ErrorDetail\n(对齐 AIP-193 ErrorInfo / BadRequest / RetryInfo\n含 ServerStream 流尾 EndStream 错误帧)"]
    Edge -->|"5% 边缘 HTTP (httpkit 原语)"| HTTP["RFC 9110 状态码 +\nRFC 9457 application/problem+json\n(Cause / Attrs 物理 json:\"-\" 隔离)"]
```

### 1. 为什么放弃 1.0 `errs` 模式，改为全新一等 `apperr.Error`？
* **解耦传输层**：1.0 的业务代码被迫构造携带 HTTP 码的 Kratos 错、手工数调用帧传 `WithDepth(1)`、在边界靠遍历链与字符串 `metadata["fault"]` 猜归因；2.0 业务代码**只依赖极薄的纯领域结构 `*apperr.Error`**，零框架寄生、零帧数心智负担。
* **补齐现代契约刚需**：原生支持**多字段参数校验明细（`Fields`）**、**显式可重试与退避建议（`Retryable` / `RetryAfter`）**，以及**编译期物理防泄漏（`Cause` 与内部 `Attrs` 标 `json:"-"`，绝不可能意外序列化出网）**。

### 2. 核心领域错误结构与 4 条设计铁律

```go
type Kind uint8 // 仅 8 个抽象语义大类，不耦合 HTTP/gRPC 数字码
const (
    KindInvalidArgument Kind = iota + 1 // 参数/校验不合法 -> HTTP 400/422 · Connect InvalidArgument
    KindUnauthenticated                 // 未认证/凭据失效 -> HTTP 401     · Connect Unauthenticated
    KindPermissionDenied                // 无权访问        -> HTTP 403     · Connect PermissionDenied
    KindNotFound                        // 资源不存在      -> HTTP 404     · Connect NotFound
    KindConflict                        // 状态冲突/幂等重入 -> HTTP 409    · Connect AlreadyExists/Aborted
    KindRateLimited                     // 触发限流/配额   -> HTTP 429     · Connect ResourceExhausted
    KindDependency                      // 外部/下游依赖故障 -> HTTP 502/503/504 · Connect Unavailable
    KindInternal                        // 本服务未预期 Bug -> HTTP 500     · Connect Internal
)

type Error struct {
    Kind       Kind              // 决定传输码与 SLO 归因
    Code       string            // 稳定机器错误码，如 "IAM_FREE_TEAM_LIMIT_REACHED"
    Message    string            // 安全可读文案（严禁拼接底层 err.Error()）
    Retryable  bool              // 调用方可否安全重试
    RetryAfter time.Duration     // 可选退避时长（映射 Retry-After / AIP-193 RetryInfo）
    Fields     []FieldError      // 多字段校验错误（映射 RFC 9457 errors / AIP-193 BadRequest）
    Meta       map[string]string // 白名单安全对外元数据（如 {"limit": "1"}）
    Cause      error             `json:"-"` // 内部根因链（支持 Unwrap，仅进日志）
    Attrs      []slog.Attr       `json:"-"` // 内部诊断属性（仅进 Wide Event 日志）
}
```

1. **按 `Kind` 天然完成[四归因 SLO 分流](glossary.md#fault-attribution)**：
   * 前 6 类业务/客户端拒绝归 `client`（不计服务端 5xx SLO）；`KindDependency` 归 `dependency`（单独依赖面板告警）；`KindInternal`、未包装的普通 Go `error` 与 `Panic` 归 `server`（触发本服务 SLO 告警）；调用方主动断开 `ctx.Err() == context.Canceled` 归 `canceled`（不告警）。
2. **默认不裸透下游客户端错误（防内部 Bug 甩锅给用户）**：
   * ConnectRPC 客户端拦截器自动把下游返回反序列化为带远程来源标记的 `*apperr.Error`；
   * 若服务 A 拿自己的内部参数调服务 B 收到 `KindInvalidArgument`，穿过服务 A 边界时**默认降级为服务 A 的 `KindInternal`**（对外只回 500）；只有服务 A 显式调用 `apperr.Passthrough(err)`（确系透传终端用户输入）时才保留 `KindInvalidArgument`。
3. **栈追踪克制原则**：普通业务/客户端拒绝错误（`KindNotFound` / `KindInvalidArgument` 等）**绝不采栈**（省 CPU、日志清爽）；仅未预期 `KindInternal` 与 `Panic` 捕获最小化调用栈，结合 OTel Trace 与 Wide Event 定位。
4. **双边界 1:1 确定性映射**：
   * **95% 统一 ConnectRPC（`:8080` / `:8081` / `:9090` → Connect Code + `common.v1.ErrorDetail` / `AIP-193`）**：映射标准 Connect 错误码，并在错误 Details（含 Server Streaming 流尾 EndStream 帧）中附带强类型 `common.v1.ErrorDetail`（含 `code`、`retryable`、`retry_after`、多字段校验 `fields`、白名单安全 `meta` 与 `request_id`，同步对齐 `google.rpc.ErrorInfo` / `BadRequest` / `RetryInfo`），前端 `@connectrpc/connect-web` 与内网 Go 客户端直接按生成类型解包；`Cause` 与内部 `Attrs` 物理隔离绝不出网。
   * **5% 固定协议边缘 HTTP（`kernel/httpkit` → `RFC 9110` + `RFC 9457`）**：
     ```json
     {
       "type": "https://docs.memoh.ai/errors/iam-free-team-limit-reached",
       "title": "Free team quota reached",
       "status": 409,
       "detail": "Each user can own at most 1 active free team.",
       "code": "IAM_FREE_TEAM_LIMIT_REACHED",
       "retryable": false,
       "request_id": "019a1b2c-3d4e-7f5a-8b6c-7d8e9f0a1b2c"
     }
     ```

---

## 三、[机器护栏（Machine-Enforceable Guardrails）](glossary.md#machine-guardrails) 体系

**什么是机器护栏？** 靠 Confluence/Markdown 文档写“请不要跨模块导入、请不要忘加锁超时、请不要漏更新 SDK”，在多团队并行开发 3 个月后必然失效。**机器护栏就是把架构铁律写成 CI 自动执行的编译器/AST/脚本检查，违规 PR 直接红灯拦截，把架构腐化消灭在合入之前。**

2.0 平台底座提供 **6 道标准 CI 护栏**（全面复用 Go 编译器原生 `internal/` 保护与 `golangci-lint` v2 内置规则，彻底免除定制版 linter 插件编译与重型 AST 二进制；平台域与 Memoh 业务域一视同仁，本地 `make check` 与 CI 执行**完全同一份命令**，通过 `go.mod` 原生 `tool` 指令锁死工具版本）：

| 护栏工具 | 检查对象 | 机器拦截的典型违规行为 |
| --- | --- | --- |
| **1. `golangci-lint` v2（格式化、排序、现代化、导入与日志门禁）** | 全仓 Go 源码 + `.golangci.yml` | ① **统一格式化（`golangci-lint fmt`）**：`goimports` + `gci`（`standard → default → prefix(<module>)`）+ `gofumpt`（`extra-rules: true`）；② **文件结构排序**：`decorder`（强制 `type → const → var → func` 且 `init` 置顶，`disable-dec-num-check: true`）+ `funcorder`（`constructor` 紧跟结构体、导出方法先于私有方法）；③ **Go 1.27 现代化**：`modernize`、`exptostd`、`usetesting`、`usestdlibvars`、`intrange`、`copyloopvar`、`perfsprint`；④ **边界与禁令（替代重型自研 AST/插件）**：`depguard`（按 `files` glob 锁死 `service/` 禁导 `pgx`/`pgconn`/`pgtype`/`sqlcgen`/`river`/`connect`/`store`/`kernel/db/raw`、`kernel/db/raw` 导入白名单、核心域禁导第三方 PSP SDK 及裸 `pgxpool`/`redis`/`s3` 构造）+ `gomodguard_v2`（禁引已被 Go 1.27 或统一协议栈替代的三方库，见下节清单）+ `forbidigo`（`analyze-types: true` 拦截非边界层 `slog.Error`、裸调 `mux.HandleFunc`、以及业务代码直调 `os.Getenv`、`&http.Client{}`、`http.DefaultClient`/`DefaultTransport`、`http.Get/Post/Head`、`uuid.New`、`fmt.Print*`）+ `sloglint`（`attr-only`/`static-msg`/`snake_case`/禁全局）；⑤ **正确性与安全**：`govet`、`staticcheck`、`errcheck`、`errorlint`、`nilerr`/`nilnesserr`/`nilnil`、`bodyclose`/`sqlclosecheck`/`rowserrcheck`、`noctx`/`contextcheck`/`containedctx`、`durationcheck`、`exhaustive`、`tparallel`、`gosec`、`gocritic`、`revive`（配合 Go 编译器原生 `internal/` 规则 100% 锁死跨域/跨层私有导入） |
| **2. `policy/` 轻量规则单测（`go/analysis` AST 门禁）** | 全仓 Go 源码（根开源模块与 `ee/` 模块） | 覆盖编译器原生 `internal/` 之外的关键架构红线：① `kernel/` 包及标识符严禁混入具体业务名词（如 `machine`/`bot`）；② **严禁在 `domains/*/internal/store/`（及 `ee/domains/*/internal/store/`、`kernel/db*`）之外直接访问数据库**；③ **Open-Core 方向锁死**：严禁 `ee/` 之外任何 Go 代码导入 `github.com/felinics/memoh/v2/ee/**`；④ 严禁在 `context.WithValue` 中存放事务句柄；⑤ 严禁把底层 `err.Error()` 拼入 `apperr.Error.Message` |
| **3. `bootstrap_test.go`（离线方法鉴权、边缘路由、队列与错误码单测）** | `internal/bootstrap/` 服务、边缘路由与队列注册表 | 依赖图完整性与 `httpkit` 四类边缘原语必填 `Permission` / `SignatureVerifier` 已由 **Go 编译器在 `go build` 期 100% 静态锁死**；此离线单测不连任何数据库，在 50ms 内补齐纯数据校验：① 扫描全量已注册 ConnectRPC 服务描述符，强制 100% 方法声明合法 `common.v1.method_auth`（平面匹配、非空权限或显式公开策略、管理面写方法必带审计动作）且边缘 HTTP 路由零冲突；② **孤儿队列校验**：每个 `PeriodicJob` / `InsertTx` 声明的队列名在 `worker` 中均有注册消费者；③ 各域 `public/errors.go` 错误码全局唯一；④ 临时灰度开关未超 `ExpiresAt` 清理期限 |
| **4. 契约零漂移门禁** | `proto/` · `gen/proto/` · `web/packages/api-sdk/` · `deploy/dev/configs/**.schema.json` | ① `buf lint` + `buf breaking` 拦截不规范或破坏性 Protobuf 变更；② `buf generate` 零漂移校验：离线重生成 Go `gen/proto/` 与前端 `web/packages/api-sdk/`，出现任何 `git diff` 直接拦截；③ `config-schema-export` 零漂移校验：纯 Go 重导全进程配置 JSON Schema 并比对零 diff；④ 校验多语言通知模板对核心失败原因枚举全覆盖 |
| **5. SQL 与迁移安全 Lint（开源 `Squawk` + 极薄 `tools/migrationlint`）** | `db/migrations/*.sql` · `ee/db/migrations/analytics/*.sql` · 各域 `internal/store/queries/` | **开源 `Squawk`（PG AST 检查器）**原生拦截：① 缺 `lock_timeout` / `statement_timeout`；② 建索引未带 `CONCURRENTLY`；③ 锁表加约束或危险原地删改列。<br>**极薄 `tools/migrationlint`** 守死 4 条领域软隔离红线：④ 团队业务表（`team_id UUID NOT NULL`）必开 `ENABLE / FORCE ROW LEVEL SECURITY`；⑤ 域内 `queries/*.sql` 严格排他访问本域前缀表（`iam_*`、`audit_*`、`bill_*`、`wh_*`、`notif_*`、`llm_*`、`agt_*` 等），**严禁跨领域 SQL `JOIN`**；⑥ **严禁跨领域 SQL `FOREIGN KEY`（`REFERENCES <other_domain>_*`）**（仅允许同域内父子外键如 `iam_team_members -> iam_teams`）；⑦ 拦截 `to_jsonb(OLD.*)` / `row_to_json(NEW)` 等整行通配导出，强制 PG 18 `RETURNING OLD.col, NEW.col` 走显式列白名单 |
| **6. 隐私、隔离与真库零假绿门禁** | Trace Exporter / 日志脱敏 / RLS / 审计不可变 / PG 测试 | ① 验证未登记 Attribute 被 OTel 导出白名单彻底剥离；② 验证常见凭据字段及 PSP SDK 错误（如 Stripe `client_secret`）进日志与错误上报钩子自动掩码；③ 使用受限非超级用户角色跑跨团队隔离断言，验证零 `rolbypassrls`/`rolsuper` 且所有应用角色在不可变 `audit_*_events` 表上的 `UPDATE/DELETE/TRUNCATE` 授权计数恒为 `0`；④ **零 `t.Skip` 真库测试门禁**：CI 解析 `go test -json`，资金安全与 PG 集成包中出现任何 `t.Skip` 或 0 测试匹配直接红灯，每组测试独占 Testcontainers 临时库；⑤ 跑 `migrate → seed → 二次 seed 幂等验活`（`cmd/seed` 强制走真实域 Service 入口）并校验生产构建不含 `devseed` 代码 |

### Go 1.27 现代化编码、依赖瘦身红线与错误防火墙
1. **标准库优先（由 `modernize` + `exptostd` + `forbidigo` + `depguard` 机器强制）**：
   * 主键与事件 ID 底层直调 Go 1.27 标准库 **`uuid.NewV7()`** / `uuid.NewV4()`（配合 ~80 行零依赖 `kernel/typeid` 的 `ID[P] [16]byte` 在边界输出 `tm_`/`usr_` 类型前缀并零适配直通 `pgx/v5`，禁调隐式随机 `uuid.New()`，禁引 `google/uuid`/`gofrs/uuid` 等第三方库）；
   * JSON 与规范化哈希启用 Go 1.27 默认标准库 **`encoding/json/v2`** + **`encoding/json/jsontext`**（`kernel/idempotency` 请求体指纹直用 `jsontext.Value.Canonicalize(jsontext.CanonicalizeRawInts(false))` 保 `int64` 精度；注意 `time.Duration` 须显式指定编解码格式）；
   * HTTP 路由与 H2C 全站统一 **`net/http.ServeMux`**（共载 ConnectRPC 与 `httpkit` 边缘原语）、**`net/http.Protocols`（`SetUnencryptedHTTP2(true)`）**、**`net/http.HTTP2Config`**、`http.MaxBytesHandler`、`http.Server.MaxHeaderValueCount` 与 `net/http.CrossOriginProtection`（注意对 `GET + Upgrade: websocket` 单独补 CSWSH 校验，见 [A2](02-api-gateway-and-edge.md)）；
   * 密码学与文件安全直调 **`crypto/rand.Text()`**、**`crypto/subtle.WithDataIndependentTiming`**、**`crypto/cipher.NewGCMWithRandomNonce`**、**`crypto/hkdf` / `crypto/pbkdf2` / `crypto/sha3` / `crypto/hpke`** 与 **`os.OpenRoot`**（安全读取 `*_FILE` 防越界）；
   * 通用语法与并发直用 `cmp`/`slices`/`maps`/`iter`、内建 `min`/`max`/`clear`/Go 1.26 **`new(expr)`**、**`errors.AsType[T]`**、**`sync.WaitGroup.Go`**、`context.WithoutCancel` / `AfterFunc`、`slog.DiscardHandler` / `NewMultiHandler`、`omitzero` 以及 Go 1.25+ 内置 cgroup 感知 `GOMAXPROCS`。
2. **第三方依赖瘦身禁引清单（`depguard` / `gomodguard_v2` 强制执行）**：
   * **禁止引入**：`google/uuid`、`gofrs/uuid`、`oklog/ulid`、`go-chi/chi`、`gorilla/mux`/`csrf`/`handlers`/`websocket`、`rs/cors`、`httpsnoop`、直接导入 `x/net/http2`/`h2c`、`x/crypto/{hkdf,pbkdf2,sha3}`、`x/exp`、`go.uber.org/automaxprocs`、`validator/v10`、`invopop/jsonschema`、`json-iterator`/`sonic`、`samber/lo`/`slog-multi`、`zap`/`zerolog`/`logrus`、`pkg/errors`/`multierr`、`cenkalti/backoff`/`resty`、`viper`/`wire`/`fx`/`robfig/cron`、域内直引 `prometheus/client_golang`（统一走 OTel）、`testify/{mock,suite}`、`client-go`；
   * **明确保留的 3 个标准库未覆盖三方件**：`golang.org/x/sync`（`singleflight`/`errgroup.SetLimit`/`semaphore`）、`golang.org/x/time/rate`、`hashicorp/yamux`（按 A7-D3）。
3. **现代测试工具优先与零全局 `clock` 接口（由 `usetesting` + `tparallel` 机器强制）**：生产代码直调标准库 `time.Now()` / `time.NewTicker()` / `context.WithTimeout()`，不再维护全局 `kernel/clock` 抽象或大一统 `kernel/testkit`（仅各包就近留 ~30 行 `dbtest`/`eventstest`/`jobstest` 端口假体）；并发、超时、心跳、退避重试与内存租约过期单测强制使用 **`testing/synctest`**（含 Go 1.27 `synctest.Sleep`，0ms 确定性执行）；Testcontainers PostgreSQL 等真实网络 I/O 集成测试则通过扫表/账期方法的**显式 `now time.Time` 入参**或 fixture 预设过期时间戳验证。单测全面使用 **`testing/cryptotest.SetGlobalRandom`**、Go 1.27 **`httptest.NewTestServer(t, h)`**、**`t.Context()`**、**`t.TempDir()`**、**`t.Chdir()`**、**`t.ArtifactDir()`** 与 **`b.Loop()`**。
4. **上游依赖错误防火墙**：`llm-relay-managed` 严禁把上游模型商账户欠费/限流/鉴权错误（含 SSE `response.failed`/`error` 帧）以 `401/402/403/429` 或 `insufficient_quota` 裸透给终端客户，必须统一改写为 `KindDependency`（`502/503`）。
5. **主动排除高噪低收益 Linter 与垂直切片交付**：明确**不启用** `fieldalignment`、`exhaustruct`、`ireturn`、`wrapcheck`、`varnamelen`、`nlreturn`/`wsl`；复杂功能一律按**垂直切片 + Feature Flag** 交付（单 PR 手写代码控制 `< 2,000` 行，每一步在 `main` 均可编译通过），拒绝巨型水平堆叠 PR。

---

## 四、留给团队评审拍板的 A5 决策清单（A5-D1 ~ A5-D5）

以下 5 项观测、错误追踪与治理选型留待团队会议拍板并沉淀为 [ADR](../adr/README.md)：

| 编号 | 待拍板议题 | 备选方案与核心权衡 | 倾向与讨论要点 |
| --- | --- | --- | --- |
| **A5-D1** | **Traces 后端选型：VictoriaTraces vs Grafana Tempo？** | **A. 全家桶 Victoria 三件套（VM + VL + VictoriaTraces）**：一套运维心智、零对象存储强依赖、内存极省，但 VictoriaTraces 较年轻<br>**B. VictoriaMetrics + VictoriaLogs + Grafana Tempo（接对象存储）**：三组件均为成熟 GA 生产方案，但需多管一套 Tempo + S3 配置 | 因为采集层锁定标准 **OTLP + Alloy**，两端可零代码成本切换；中小规模起步可直接评估 **A**，看重 Traces 长期久经考验稳定性可选 **B** |
| **A5-D2** | **业务应用 `slog` 日志如何进入 Alloy？** | **A. 应用只打 JSON 到 `stdout`，由 K8s 节点级 Grafana Alloy DaemonSet 统一采集落盘并送 VictoriaLogs**：应用零日志网络阻塞、进程崩溃前最后一行日志也能保住（12-Factor 推荐）<br>**B. 应用内嵌 `otelslog` 直接经 OTLP HTTP/gRPC 推给 Alloy**：省去宿主机日志文件轮转，但应用进程 OOM/骤停时内存缓冲日志易丢失 | 强烈倾向 **A（`stdout` 结构化 JSON + Alloy DaemonSet 采集）**，Trace 与 Metrics 走 OTel SDK OTLP 推 Alloy |
| **A5-D3** | **Trace 采样策略（头采样 vs 尾采样）？** | **A. 初期头采样（如正常流量 10% + 错误/慢请求在应用或 Alloy 提权保留）**：极低内存开销、架构简单<br>**B. Alloy / OTel Collector 网关层尾部采样（Tail Sampling：100% 保留所有 `server`/`dependency` 错误与 >P95 慢 Trace，正常流量采样 5%）**：排障体验极佳，但需要 TraceID 一致性路由的独立 Gateway Collector 集群 | 初期起步选 **A** 零额外网关运维；进入规模化多团队付费阶段再按需开启 **B（Alloy 尾部采样）** |
| **A5-D4** | **统一错误码注册表维护方式？** | **A. 每个领域在 `domains/<domain>/public/errors.go` 声明以域为前缀的常量（如 `IAM_*`、`BILL_*`、`BOT_*`），经 `bootstrap_test.go` 离线单测校验全仓唯一并自动生成错误码文档**<br>**B. 集中在顶层 `proto/common/errors` 或单一全局枚举维护**：集中一目了然，但多团队并发改单文件易产生 PR 冲突 | 偏向 **A（各域 `public/errors.go` 自治 + 单测全局唯一性校验）**，更契合平台域与 Memoh 业务域并行开发 |
| **A5-D5** | **是否引入 Error Tracking / Session Replay，以及采用哪套市面方案？** | 市面主流方案客观对照见上文「一.3」表格（涵盖 **GlitchTip**、**Bugsink**、**OpenReplay**、**Sentry SaaS**、**自建官方 Sentry**、**PostHog**、**Grafana Faro**，以及「初期暂不引入独立错误追踪」） | **无预设选型与倾向**——交由团队结合是否需要前端操作回放、数据出境合规边界、运维人力与预算共同讨论拍板 |
