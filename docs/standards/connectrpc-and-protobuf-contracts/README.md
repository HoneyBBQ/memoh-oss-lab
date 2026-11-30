# ConnectRPC、gRPC 与 Protobuf 契约演进规范速查导读

> **标准/参考全称**：Connect Protocol Reference（v1）、gRPC over HTTP/2 Protocol Specification、gRPC Canonical Status Codes、Google AIP-180（Backwards compatibility）、Google AIP-193（Errors）  
> **发布机构**：ConnectRPC（Buf）/ CNCF gRPC / Google AIP  
> **当前版本**：Connect Protocol v1（稳定版）；gRPC over HTTP/2（CNCF 规范）；Google AIP-180（Approved，持续更新至 2025-10）；Google AIP-193（Approved，持续更新至 2024-10）  
> **一句话定位**：定义面向东西向微服务与跨边界 RPC 的**多协议线级传输（Connect / gRPC）、标准化错误模型与可重试语义（`google.rpc.Status` / `AIP-193`）以及 Protobuf 零破坏向后兼容演进（`AIP-180`）**的权威协议规范与工程红线。

---

## 1. 核心定位与适用边界

### 解决什么问题
- **强类型 RPC 契约与多协议线级兼容**：以同一份 Protobuf IDL 作为跨语言接口的单一真相源，同时覆盖对浏览器、标准 HTTP 工具与传统 HTTP/1.1 代理友好的 **Connect 协议**以及高性能东西向通信的 **gRPC over HTTP/2**，消除手写 JSON 胶水代码与各服务私定封装协议的碎片化。
- **跨服务机器可读的错误模型与安全重试边界**：以 16 个规范错误码（`google.rpc.Code`）为基础，叠加 `AIP-193` 强制的 `ErrorInfo` 与标准结构化错误详情，让调用方与 SDK 能够精准区分可自动退避重试的瞬态故障、需高层重试的并发冲突以及不可重试的参数/权限/前置条件错误。
- **零停机滚动升级与长期契约稳定**：通过 `AIP-180` 的源码/线级/语义三维兼容性规则、Protobuf 字段编号永不复用（`reserved`）与枚举前向保守处理，保障新旧版本客户端与服务端在滚动升级混合运行窗口期内无缝互通。

### 不解决什么问题
- **不替代非幂等写操作的去重持久化机制**：gRPC 协议与 Connect 协议均明确规定 RPC **默认不假定幂等**（除非 IDL 显式声明如 `option idempotency_level = NO_SIDE_EFFECTS`）；写操作在遭遇超时或断连后的安全重试仍须依赖显式幂等键与服务端去重存储。
- **不替代异步事件驱动解耦与最终一致性保障**：Connect/gRPC 聚焦同步请求-响应与在线流式通道；跨限界上下文的异步广播、削峰填谷与事务后可靠投递应采用标准事件信封与 Transactional Outbox。
- **不替代工作负载身份、凭证格式与细粒度授权模型**：虽然 HTTP/2 要求 TLS 1.2+ 且协议支持透传 `Authorization` 等自定义 Metadata，但服务间双向认证、令牌签发轮换及权限策略应遵循专门的安全与身份标准。
- **不替代底层 L7 代理基础治理**：边缘反向代理的 Hop-by-Hop 头剥离、真实源 IP 清洗、CORS 策略与并发限流应配合专门的 HTTP 代理与限流标准落地。

---

## 2. 核心协议与契约演进规范

### 2.1 Connect 协议 vs 标准 gRPC over HTTP/2

Connect 与 gRPC 共享同一套 Protobuf 服务路由范式（`/<proto.package>.<ServiceName>/<MethodName>`，大小写敏感）与完全一致的 16 个规范错误码语义，但在 **HTTP 版本依赖、Trailers 机制、消息封装与调试友好度**上存在本质区别：

```mermaid
flowchart LR
    subgraph ClientSide["调用方形态"]
        Browser["浏览器 / HTTP 1.1 客户端 / cURL"]
        SvcClient["内部微服务客户端"]
    end

    subgraph ProtoChoice["线协议选择"]
        ConnectUnary["Connect Unary: application/proto 或 json, 无 Trailers, 语义 HTTP 状态码"]
        ConnectStream["Connect Streaming: application/connect+proto 或 json, 5B信封 + flags=0x02 尾帧"]
        GRPC["gRPC over HTTP/2: application/grpc+proto, 强制 TE: trailers, 5B信封 + H2 Trailers"]
    end

    subgraph K8sLB["集群流量分发与防 HTTP/2 粘滞"]
        L7LB["L7 代理 / Service Mesh / 客户端 xDS 与 Headless LB"]
        PodA["上游 Pod v1 (GOAWAY + MAX_CONNECTION_AGE)"]
        PodB["上游 Pod v2 (新扩容实例)"]
    end

    Browser --> ConnectUnary
    Browser --> ConnectStream
    SvcClient --> ConnectUnary
    SvcClient --> GRPC
    ConnectUnary --> L7LB
    ConnectStream --> L7LB
    GRPC --> L7LB
    L7LB -->|"按 Per-RPC Stream 分发"| PodA
    L7LB -->|"按 Per-RPC Stream 分发"| PodB
```

#### 核心线协议对比（`Connect Protocol Reference` vs `gRPC over HTTP2`）

| 对比维度 | 标准 gRPC over HTTP/2 | Connect 协议 — Unary RPC | Connect 协议 — Streaming RPC |
| --- | --- | --- | --- |
| **HTTP 版本依赖** | **强制 HTTP/2**（依赖多路复用帧与 HTTP/2 Trailers） | **HTTP/1.1 与 HTTP/2 通用**（支持标准 `POST` 及无副作用 `GET`） | Server / Client Streaming 支持 **HTTP/1.1 与 HTTP/2**；双向流（Bidi）需 **HTTP/2** |
| **Content-Type** | `application/grpc`、`application/grpc+proto`、`application/grpc+json`（不匹配返回 `415`） | `application/proto` 或 `application/json`（`json` 指定 `charset` 须为 `utf-8`，否则返回 `415`） | `application/connect+proto` 或 `application/connect+json`（前缀不匹配返回 `415`） |
| **必需协议探测头** | 请求强制携带 `te: trailers`（用于探测不兼容代理） | 推荐携带 `Connect-Protocol-Version: 1`（GET 使用查询参数 `connect=v1`） | 推荐携带 `Connect-Protocol-Version: 1` |
| **消息分帧与信封** | 5 字节 `Length-Prefixed-Message`：`1B Compressed-Flag (0/1)` + `4B 大端长度` + 消息字节；与 H2 `DATA` 帧边界无关 | **无二进制信封（Bare-Message）**，HTTP Body 即原始 Protobuf 或 JSON，可直接用 `curl` 调试 | 5 字节 `Enveloped-Message`：`1B Envelope-Flags` + `4B 大端长度` + 消息字节；**Bit 0 (`0x01`) = 压缩**，**Bit 1 (`0x02`) = `EndStreamResponse`**（高 6 位保留；注意 gRPC-Web 用 MSB `0x80`） |
| **压缩头与上下文** | `grpc-encoding` / `grpc-accept-encoding`；每条消息独立压缩上下文 | 标准 HTTP `Content-Encoding` / `Accept-Encoding`（`identity`/`gzip`/`br`/`zstd`） | `Connect-Content-Encoding` / `Connect-Accept-Encoding`；每条消息独立压缩上下文 |
| **HTTP 状态码与 Trailers** | HTTP 状态恒为 **`200 OK`**；RPC 状态与错误强制放 **HTTP/2 Trailers**（`grpc-status`、`grpc-message`、`grpc-status-details-bin`）或 `Trailers-Only` | **完全不用 HTTP Trailers**；成功 `200 OK`，错误直接返回语义化 **非 200 HTTP 状态码** + JSON 错误体；Trailing Metadata 编码为 `Trailer-<name>` 响应头 | **完全不用 HTTP Trailers**；HTTP 状态恒为 `200 OK`，服务端必须在流末尾发送 `flags=0x02` 的 JSON `EndStreamResponse`（含 `error` 与 `metadata`） |
| **超时传播头** | `grpc-timeout`（≤8 位正整数 + 单位 `H`/`M`/`S`/`m`/`u`/`n`）；省略视为无限超时 | `Connect-Timeout-Ms`（≤10 位无符号毫秒整数，不含正负号/小数点；传 `0` 直接返回 `deadline_exceeded` / HTTP `504`） | 同 Unary，使用 `Connect-Timeout-Ms`（传 `0` 不执行处理器直接返回 `deadline_exceeded`） |
| **二进制 Metadata** | 键名以 `-bin` 结尾，RFC 4648 Base64 编码（接收兼容 padded/unpadded，发送推荐 unpadded） | 同 gRPC 规则（`-bin` 后缀 + Base64；`connect-` 与 `trailer-connect-` 为保留前缀） | 同 gRPC 规则（`EndStreamResponse.metadata` 为 `key -> string[]` JSON 映射） |
| **无副作用 GET 缓存** | 不支持（强制 `:method POST`） | 支持：对声明 `option idempotency_level = NO_SIDE_EFFECTS` 的 Unary RPC 可用 `GET ?encoding=...&message=...&connect=v1`，天然兼容 CDN 与 HTTP 缓存 | 不支持（强制 `POST`） |

#### HTTP/2 传输层控制帧与错误语义映射（`gRPC over HTTP2 §HTTP2 Transport Mapping`）
- **`RST_STREAM` 映射**：服务端拒绝受理的 `REFUSED_STREAM` 映射为 **`UNAVAILABLE`**（未执行任何业务，可安全重试至其他实例）；`ENHANCE_YOUR_CALM` 映射为 **`RESOURCE_EXHAUSTED`**；`INADEQUATE_SECURITY` 映射为 **`PERMISSION_DENIED`**；`CANCEL` 映射为 **`CANCELLED`**；`PROTOCOL_ERROR`/`INTERNAL_ERROR`/`FLOW_CONTROL_ERROR`/`FRAME_SIZE_ERROR`/`COMPRESSION_ERROR` 及异常 `NO_ERROR` 均映射为 **`INTERNAL`**。
- **`GOAWAY` 优雅摘流**：服务端关闭连接前发送 `GOAWAY` 并携带 `Last-Stream-ID`；客户端必须将大于 `Last-Stream-ID` 的未受理流按 **`UNAVAILABLE`** 重试到其他后端，同时允许已受理的在途流平滑完成。
- **`PING` 保活探测**：客户端发起的 `PING` 超时导致在途调用统一以 `UNAVAILABLE` 关闭；服务端发起的 `PING` 超时则以 `CANCELLED` 终止服务端处理中的调用。

#### Kubernetes L4 ClusterIP 的 HTTP/2 连接粘滞问题与标准应对

Kubernetes 默认 `Service`（`ClusterIP`，基于 `kube-proxy` iptables/IPVS）工作在 **L4 传输层（TCP 连接粒度）**。对于 HTTP/2（无论是 gRPC 还是跑在 H2 上的 Connect），客户端通常在单条长 TCP 连接上多路复用数百条并发 Stream：
- **故障现象**：一旦客户端经 `ClusterIP` 与某台 Pod 建立长连接，后续所有 RPC 均被永久钉死在该 Pod 上；即使 HPA 扩容出新 Pod，旧连接不会重新经历 L4 DNAT，导致新 Pod 零流量、旧 Pod 持续过载雪崩。
- **标准应对方案**（按推荐优先级组合落地）：
  1. **L7 代理 / Service Mesh 逐流均衡（首选）**：在调用链路中部署具备 HTTP/2 感知能力的 L7 代理（Envoy、Gateway API / Ingress 代理或 Service Mesh Sidecar/Waypoint），终止入口 H2 连接并按 **Per-RPC Stream** 粒度分发到全部健康 Endpoint。
  2. **客户端 L7 负载均衡（Headless Service / xDS）**：在无 Mesh 场景下，将 K8s `Service` 设为 Headless（`clusterIP: None`），由 gRPC 客户端通过 `dns:///` 解析全部 Pod IP 并启用 `round_robin` / `weighted_round_robin` 策略，或接入 xDS 控制面动态感知 Endpoint 增删。
  3. **服务端 `MAX_CONNECTION_AGE` + Jitter + `GOAWAY` 强制轮换（必选兜底）**：无论上游采用何种均衡方式，服务端均应配置连接最大存活时间（如数分钟至数十分钟并叠加 ±10%–20% 随机抖动防止雪崩重连），到期后发送 **`GOAWAY`** 优雅排干在途流并触发客户端重建连接，从而周期性重新均衡到新扩容 Pod。
  4. **非双向流边缘路径降级 Connect HTTP/1.1**：当流量必须穿越无法升级 L7 H2 拆流的传统 L4 负载均衡器且仅涉及 Unary / Server Streaming 时，Connect 可工作在 HTTP/1.1 多连接池之上避免单 TCP 粘滞（但内部高频微服务通信仍以 L7 + HTTP/2 为标准架构）。

---

### 2.2 标准错误码、结构化错误详情（`AIP-193`）与可重试语义矩阵

#### 1. 结构化错误模型（`AIP-193` + `Connect Error`）

依据 `Google AIP-193`，所有服务端错误必须返回包含标准状态码、人类可读摘要与强类型 `details` 的结构化错误（gRPC 经 `grpc-status-details-bin` 传输 `google.rpc.Status`；Connect 在 Unary 非 200 响应体或 Streaming `EndStreamResponse.error` 中以 JSON 传输）：

- **`Status.code`**：严格限定在 `google.rpc.Code` 的 16 个规范错误码内，严禁私造自定义状态码。
- **`Status.message`**：面向开发者的简明可执行英文调试描述，**严禁**假设调用方了解内部实现或暴露堆栈/SQL 细节。对于历史上曾返回无 `ErrorInfo` 错误的存量 API，为避免破坏依赖文本匹配的旧客户端，`Status.message` **不得随意修改**，改进文案应通过 `LocalizedMessage` 承载。
- **`Status.details` 唯一性与强制 `ErrorInfo`**：每种标准详情消息类型在单次错误响应的 `details` 数组中**最多出现一次**（例如不能有两个 `BadRequest`，但可同时包含 `ErrorInfo`、`BadRequest` 和 `Help`），且 **`AIP-193` 强制所有错误响应都必须携带 `google.rpc.ErrorInfo`**：
  - `reason`：≤63 字符，必须匹配 `[A-Z][A-Z0-9_]+[A-Z0-9]`（`UPPER_SNAKE_CASE`，如 `QUOTA_EXCEEDED`、`TOKEN_EXPIRED`），简洁清晰且在 `domain` 内唯一。
  - `domain`：全局唯一逻辑错误域，通常为服务域名（如 `billing.example.com`）。**`(reason, domain)` 二元组**是客户端分支判断的机器可读主键——同一类需相同客户端处置动作的错误必须稳定复用同一二元组，不同语义错误严禁共用。
  - `metadata`：键值映射（键 ≤64 字符，匹配 `[a-z][a-zA-Z0-9-_]+`）。**凡出现在 `Status.message` 或 `LocalizedMessage.message` 中的动态请求上下文（如资源名、区域、限额值）必须全部同步写入 `metadata`**，彻底杜绝客户端解析错误文本；已对某个 `(reason, domain)` 发布的 `metadata` 键在后续演进中**只增不删**（允许为空值）。
- **常用标准 `google.rpc.*` 详情载荷分工**：
  - `BadRequest`（`field_violations`）：随 `INVALID_ARGUMENT` 返回字段级校验错误定位。
  - `PreconditionFailure`：随 `FAILED_PRECONDITION` 返回未满足的系统状态清单。
  - `QuotaFailure` / `RetryInfo`（`retry_delay`）：随 `RESOURCE_EXHAUSTED` / `UNAVAILABLE` 返回配额维度或精确建议退避时长。
  - `LocalizedMessage`（BCP 47 `locale` + 本地化可读文案）：提供面向终端用户的多语言错误提示。
  - `Help`（纯文本 `description` + 绝对 `url`）：当单条消息不足以指导排障时附带文档链接（公开服务文档须免登录可读，多错误合页须用 `ErrorInfo.reason` 索引）。

**Connect 线级错误 JSON 规范示例**（注意：客户端反序列化**必须解码 `value` 中的无填充 Base64 Protobuf 字节**，**严禁**依赖仅供抓包调试阅读的 `debug` 字段）：

```json
{
  "code": "resource_exhausted",
  "message": "Write quota exceeded for tenant 'org-42' in region 'us-east-1'. Retry after 30s.",
  "details": [
    {
      "type": "google.rpc.ErrorInfo",
      "value": "<unpadded-base64-protobuf>",
      "debug": {
        "reason": "WRITE_QUOTA_EXCEEDED",
        "domain": "storage.example.com",
        "metadata": {
          "tenantId": "org-42",
          "region": "us-east-1",
          "limitPerMinute": "1000"
        }
      }
    },
    {
      "type": "google.rpc.RetryInfo",
      "value": "CgIIPA",
      "debug": { "retryDelay": "30s" }
    }
  ]
}
```

#### 2. 规范错误码全集与可重试语义矩阵（`gRPC Status Codes` + `Connect Protocol` + `AIP-193`）

> 注：`OK`（编号 `0`）表示成功，不构成错误。以下列出全部 16 个规范错误码的协议映射与重试治理规则：

| gRPC 错误码（编号） | Connect Code / HTTP 映射 | 协议语义与典型触发源（含框架自动生成） | 可重试语义判定 | 客户端与服务端工程处置要求 |
| --- | --- | --- | --- | --- |
| **`UNAVAILABLE`** (14) | `unavailable` / `503` | 服务瞬态不可用（节点关闭 `GOAWAY`、`REFUSED_STREAM`、连接中途断开、Keepalive 超时、过载摘流） | **可自动退避重试（需确认幂等性）** | 首选可重试错误码；指数退避 + 随机 Jitter（优先遵从 `RetryInfo.retry_delay`）；非幂等写必须携带幂等键，否则禁止盲目重发 |
| **`DEADLINE_EXCEEDED`** (4) | `deadline_exceeded` / `504` | 调用在截止时间前未完成（两端均可由框架超时触发） | **有条件可重试（严防写副作用重复）** | **关键警示**：写操作即使已在服务端执行成功，若响应回传超时仍会返回此码！仅对 `NO_SIDE_EFFECTS` 只读调用或带幂等键的写操作重试 |
| **`RESOURCE_EXHAUSTED`** (8) | `resource_exhausted` / `429` | 配额/限流耗尽、流控资源触顶、消息体超限或内存不足（客户端/服务端框架均可生成） | **按原因条件重试** | 属于速率/并发限流且带 `RetryInfo` 时退避重试；若因消息超过最大字节限制或磁盘满，原样重试必然持续失败并放大负载 |
| **`ABORTED`** (10) | `aborted` / `409` | 并发冲突（数据库事务中止、乐观锁/序列号校验失败）；仅应用层返回 | **仅限业务高层重试（禁传输层原样重放）** | 不应由 RPC 传输层机械重发旧请求，而应由调用方重新执行完整的 Read-Modify-Write 周期 |
| **`UNAUTHENTICATED`** (16) | `unauthenticated` / `401` | 缺少、过期或无效认证凭据（框架在认证元数据错误或 `:authority` 非法时也可生成） | **刷新凭据后单次重试** | 禁止携带原过期令牌重试；仅在成功刷新短期令牌/证书后最多重试一次 |
| **`INVALID_ARGUMENT`** (3) | `invalid_argument` / `400` | 与系统状态无关的参数非法（格式错误、越界类型、非法字段值）；仅应用层返回 | **严禁自动重试** | 随错误返回 `ErrorInfo` + `BadRequest` 字段违规明细，调用方修正入参 |
| **`FAILED_PRECONDITION`** (9) | `failed_precondition` / `400` | 系统当前状态不满足执行前置条件（如删除非空目录、状态机未就绪）；仅应用层返回 | **严禁自动重试** | 除非先显式改变系统状态，否则重试必然失败；随错误返回 `PreconditionFailure` |
| **`OUT_OF_RANGE`** (11) | `out_of_range` / `400` | 越过当前有效数据边界（如偏移量超过文件尾），属 `FAILED_PRECONDITION` 的迭代特化；仅应用层返回 | **严禁自动重试** | 用于让迭代/分页读取方明确感知边界结束，待系统状态增长后再读取 |
| **`NOT_FOUND`** (5) | `not_found` / `404` | 目标资源不存在（或针对整类用户隐藏灰度/未公开能力）；仅应用层返回 | **严禁自动重试** | 依据 `AIP-193`，仅在通过鉴权确认调用方有权访问后才返回 `NOT_FOUND` |
| **`ALREADY_EXISTS`** (6) | `already_exists` / `409` | 待创建的实体已存在；仅应用层返回 | **严禁自动重试** | 区分“合法幂等重放”与“冲突创建”，后者须由业务层处理冲突 |
| **`PERMISSION_DENIED`** (7) | `permission_denied` / `403` | 调用方已认证但无权操作目标资源（H2 `INADEQUATE_SECURITY` 亦映射此码） | **严禁自动重试** | **必须先鉴权再查存在性**，防止未授权方探测任意 ID 是否存在；配额不足禁止滥用此码 |
| **`UNIMPLEMENTED`** (12) | `unimplemented` / `501` | 方法未实现/未启用、压缩算法不支持或请求/响应流基数违规（框架自动生成） | **严禁通用自动重试** | **滚动升级关键语义**：新客户端调新方法打到尚未升级的旧 Pod 时返回此码（详见下方专节），绝不可作为通用重试码掩盖发布序错误 |
| **`INTERNAL`** (13) | `internal` / `500` | 底层严重不变量破坏、Proto 解析失败、解压失败或 H2 帧协议错误 | **默认禁止自动重试** | 立即触发高优告警与根因排查；若上游确认纯只读且为偶发协议故障需严格限次 |
| **`DATA_LOSS`** (15) | `data_loss` / `500` | 不可恢复的数据丢失或损坏；仅应用层返回 | **严禁自动重试** | 立即中止并触发数据完整性告警 |
| **`UNKNOWN`** (2) | `unknown` / `500` | 未知错误域、服务端未捕获异常或状态解析失败 | **默认禁止自动重试** | 服务端必须显式捕获异常并映射为明确规范状态码，避免将 `UNKNOWN` 泄漏至上游 |
| **`CANCELLED`** (1) | `canceled` / `499` | 操作已被调用方取消或服务端感知连接异常中止 | **不自动重试** | 立即向上下游传播取消上下文（Context Cancellation），释放计算与锁资源 |

#### 3. 易混错误码三组精准判别准则（源自 `gRPC Status Codes` & `Connect Protocol`）
1. **`UNAVAILABLE` vs `ABORTED` vs `FAILED_PRECONDITION`**：调用方直接退避重试同一请求即可恢复用 **`UNAVAILABLE`**；需要调用方在更高层次重启 Read-Modify-Write 事务用 **`ABORTED`**；必须先人工或业务操作修复系统状态后才能重试用 **`FAILED_PRECONDITION`**。
2. **`INVALID_ARGUMENT` vs `FAILED_PRECONDITION` vs `OUT_OF_RANGE`**：无论系统处于何种状态参数都非法（如 32 位系统传负偏移量）用 **`INVALID_ARGUMENT`**；参数本身合法但与当前系统状态冲突用 **`FAILED_PRECONDITION`**；属于迭代越界（如超过当前文件长度）优先使用更具体的 **`OUT_OF_RANGE`**。
3. **`UNAUTHENTICATED` vs `PERMISSION_DENIED` vs `RESOURCE_EXHAUSTED` vs `NOT_FOUND`**：无法识别身份或凭据无效用 **`UNAUTHENTICATED`**；资源/配额耗尽用 **`RESOURCE_EXHAUSTED`**；对整类用户隐藏未公开特性可用 **`NOT_FOUND`**；其他授权拒绝一律先验权并返回 **`PERMISSION_DENIED`**。

#### 4. `UNIMPLEMENTED` 在滚动升级期间的精确含义与 Connect 代理降级推断
- **滚动升级期间的 `UNIMPLEMENTED` 语义**：当集群处于 `v1` 与 `v2` 混合运行阶段，如果新版客户端提前发起新增 RPC 方法调用，负载均衡器将其路由至旧版 `v1` 实例时，旧版框架的路由表找不到该 Procedure，会返回 **`UNIMPLEMENTED`**（Connect Unary 为 HTTP `501`；若经反向代理路由未命中且未携带 Connect 错误体返回 HTTP `404 Not Found`，Connect 客户端也会按 HTTP-to-Error 映射将其推断为 **`unimplemented`**）。
- **正确处置纪律**：绝不可将 `UNIMPLEMENTED` 加入通用重试列表（否则一旦方法被永久移除或路径配置错误，重试流量会在客户端侧成倍放大）；正确做法是严格执行 **Server-First 服务端先全量上线、客户端后开启调用**；若确有灰度渐进探测需求，仅允许针对特定受控功能通过显式降级路径处理。
- **Connect 非 200 无错误体降级推断表**（中间代理拦截导致丢失 JSON 错误体时客户端的标准兜底映射）：`400 -> internal`、`401 -> unauthenticated`、`403 -> permission_denied`、`404 -> unimplemented`、`429 / 502 / 503 / 504 -> unavailable`、其余非 200 状态码一律映射为 `unknown`。

---

### 2.3 Protobuf 线级兼容性与零破坏演进规范（`AIP-180`）

`Google AIP-180` 将 API 向后兼容性拆解为缺一不可的三个维度：
1. **源码兼容（Source Compatibility）**：基于旧版契约编写的业务代码升级到新版生成 SDK 后必须能无错编译并正常运行。
2. **线级兼容（Wire Compatibility）**：旧客户端与新服务端（及滚动升级中的新客户端与旧服务端）之间的 Protobuf 二进制与 ProtoJSON 编解码预期必须完全一致。
3. **语义兼容（Semantic Compatibility）**：静态默认值、字段值格式/构造算法、字符串长度上限、资源命名规范以及默认值在序列化中的显隐规则不得在同大版本内静默改变。

#### 1. 字段编号永不复用与 `reserved` 强制纪律
Protobuf 二进制编码在线路上只传输 **字段编号（Tag Number）+ Wire Type**，不携带字段名；而 ProtoJSON 则依赖 **字段名（`json_name`）** 进行映射。
- **同大版本内禁止删除已有组件（`AIP-180`）**：已有接口、方法、消息、字段、枚举及枚举值在同大版本内均不得直接移除；废弃字段应先标注 `[deprecated = true]` 并继续按兼容语义填充。
- **删除/退役时必须永久 `reserved` 编号与名称**：若因主版本清理或内部受控演进移除字段定义，**必须同时使用 `reserved` 声明永久保留其字段编号与字段名**，杜绝后续开发者复用旧编号造成历史持久化字节或存量客户端流量被按新类型静默错解（静默数据损坏）：

```protobuf
message Order {
  reserved 4, 9 to 11;
  reserved "legacy_discount_code", "deprecated_tax_cents";

  string order_id = 1;
  OrderState state = 2;
}
```

#### 2. 安全演进 vs 破坏性变更对照表（依据 `AIP-180`）

| 变更操作 | 兼容性结论 | 协议依据与深层风险说明 |
| --- | --- | --- |
| **新增 RPC 方法 / 新消息 / 新可选字段** | **安全（需守默认值约定）** | 旧客户端未传新字段时服务端必须保持引入前的行为；**严禁**对存量请求或资源新增必填字段（Required）；例如事后补加分页若默认 `page_size` 小于原本全量返回，会导致旧客户端误以为拿到了全量数据 |
| **响应中新增冗余新字段同时继续填充旧字段** | **安全** | 服务端**必须**持续填充旧字段直至所有旧消费方迁移完成（即便造成响应字段冗余） |
| **在仅用于请求的枚举中新增枚举值** | **安全** | 旧客户端不会发送新值，新服务端按新语义处理，完全兼容 |
| **在响应或资源的枚举中新增枚举值** | **受控谨慎安全** | 须提前在文档中声明枚举值集合可扩展；老客户端可能因穷举 `switch` 崩溃，须强制实施未知枚举保守处理 |
| **删除或重命名字段 / 方法 / 消息 / 枚举值** | **破坏性（禁止）** | `AIP-180` 明确重命名等价于“删除 + 新增”；若确需更名，必须**新增新字段与旧字段并存**，并在文档明确二者同时传参时的冲突仲裁规则 |
| **将已有字段移入或移出 `oneof`** | **破坏性（禁止）** | 虽部分情形线级兼容，但会直接破坏 Go 等语言 Protobuf 生成桩代码的字段访问结构（源码不兼容） |
| **修改已有字段类型（含同 Wire Type 互转）** | **破坏性（禁止）** | 即使某些标量在线级同属 Varint，类型变更会破坏多语言生成代码签名与 JSON 编码格式 |
| **跨 `.proto` 文件移动消息或枚举** | **破坏性（禁止）** | 即使留在同一 `package` 且线级完全兼容，也会破坏 C++ `#include` 与 Python `import` 路径 |
| **修改静态默认值或改变默认值的序列化显隐** | **破坏性（禁止）** | 例如将缺省 `Genre` 从 `FICTION` 改为 `NONFICTION`，或在 JSON 响应中突然开始/停止输出等于默认值的字段，都会击穿依赖缺省态或字段存在性的客户端 |
| **修改已有字段值格式 / 扩大字符串上限 / 更改资源名** | **破坏性（禁止）** | 即便对 `OUTPUT_ONLY` 字段，将 IPv4 格式改为 IPv6 或拉长 ID 长度也会击穿下游固定列宽数据库与解析器；资源名甚至**跨大版本亦不得变更**（确保 `v1` 与 `v2` 可互访同一资源） |

#### 3. 枚举 `*_UNSPECIFIED = 0` 与未知枚举值保守处理
- **零值哨兵强制规范**：Proto3 中未设置的枚举字段默认取数值 `0`。因此每个枚举的 `0` 值**必须**命名为带枚举前缀的未指定哨兵（如 `PAYMENT_STATUS_UNSPECIFIED = 0`），严禁将 `0` 绑定到具有业务副作用的有效状态（如 `ACTIVE = 0`、`ALLOW = 0`），防止旧客户端漏传字段或空消息触发意外授权/放行。
- **未知枚举值保守处理（Forward Compatibility）**：
  - Proto3 二进制解码遇到未知枚举数值时会原样保留其整数值（Open Enum），而 ProtoJSON 解析器默认可能因不认识新枚举字符串报错（需评估客户端容错策略）。
  - 消费方代码处理来自服务端或持久化的枚举字段时，**严禁**写死穷举假设或将 `default` 分支静默归类到宽松业务态；必须执行**保守策略（Fail-Closed / 拒绝高危动作 / UI 展示兜底态 / 记录未知枚举指标并告警）**。

#### 4. 滚动升级期间的新旧版本混合运行纪律（Expand-Contract / Server-First）

在零停机发布中，集群必然经历 `Server v1 + Server v2` 与 `Client v1 + Client v2` 共存的混合窗口期，必须严格按四阶段单向推进：

```mermaid
flowchart LR
    P1["Phase 1: Expand 服务端先上线"] --> P2["Phase 2: Mixed Fleet 混合运行校验"]
    P2 --> P3["Phase 3: Migrate 客户端切换启用"]
    P3 --> P4["Phase 4: Contract 观测归零与 reserved 收敛"]

    P1 -.-> N1["新增方法与可选字段, 缺省维持旧行为, 响应双写旧字段"]
    P2 -.-> N2["v1/v2 Pod 共存, 禁止提前放量调用新 RPC 防 UNIMPLEMENTED"]
    P3 -.-> N3["确认服务端全量 v2 就绪后, 再开启客户端调用新方法与读取新字段"]
    P4 -.-> N4["旧流量归零超兼容窗口 -> 标 deprecated -> 下个大版本移除并永久 reserved"]
```

- **发版硬约束**：**新增 RPC 方法 / 新请求枚举值 / 新请求字段** 必须“**服务端先全量就绪，客户端后上线**”；**新增响应字段 / 响应枚举值** 必须“**消费方先具备未知值保守兜底能力，服务端再开始输出新枚举值**”。
- **双写过渡与原子切换**：字段替换期间，服务端读取需同时兼容“仅传旧字段”与“仅传新字段”（并定义冲突仲裁规则），写入响应需同时填充新旧字段，直到所有调用方版本越过最低兼容线。

---

## 3. 工程落地红线与常见误区

1. **红线：在 Kubernetes L4 `ClusterIP` 之上直连 HTTP/2 RPC 却无 L7 均衡且不配置 `MAX_CONNECTION_AGE` + `GOAWAY`**  
   依据 `gRPC over HTTP2 §Connection Management`，单条 HTTP/2 连接承载全部并发 Stream，L4 负载均衡只分发建连瞬间，导致扩容 Pod 无法分担既有流量。生产环境必须采用 L7 代理/Mesh 或客户端 Headless/xDS 均衡，并在服务端强制配置带随机抖动的连接最大生命周期与 `GOAWAY` 优雅驱逐。
2. **红线：将 gRPC 经由不支持 HTTP/2 Trailers 的代理转发，或服务端未校验 `Content-Type` 酿成“HTTP 200 假成功”**  
   依据 `gRPC over HTTP2 §Requests / §Responses` 与 `Connect Protocol §Unary-Request / §Streaming-Request`，传统中间件剥离 HTTP/2 Trailers 会直接摧毁 gRPC 状态回传；同时服务端收到不匹配前缀或非法 `charset` 的请求**必须**返回 `415 Unsupported Media Type`，防止不支持协议的客户端把流式 RPC 的 `200 OK` 错误响应误判为业务成功。面对浏览器或不可控中间网络时优先采用无 Trailers 依赖的 Connect 协议。
3. **红线：对非幂等写 RPC 或不可重试状态码（`INVALID_ARGUMENT`、`FAILED_PRECONDITION`、`ABORTED`、`UNIMPLEMENTED`）开启全局自动重试**  
   依据 `gRPC over HTTP2 §Idempotency and Retries`、`gRPC Status Codes` 与 `Connect Protocol §Error Codes`，RPC 默认非幂等，且 `DEADLINE_EXCEEDED` 可能在服务端已成功落库后发生。自动退避重试（指数退避 + Jitter）仅限 `UNAVAILABLE`（以及带 `RetryInfo` 的限流 `RESOURCE_EXHAUSTED`），且写请求必须叠加密等键保障；对 `ABORTED` 须由业务层重启完整事务周期，对 `UNIMPLEMENTED` 等确定性错误严禁重试。
4. **红线：错误响应缺少 `AIP-193 ErrorInfo`，或客户端正则解析 `Status.message` / 反序列化依赖 Connect `details[].debug`**  
   依据 `Google AIP-193 §Status.details / §ErrorInfo / §Changing error messages` 与 `Connect Protocol §Error and EndStreamResponse`，所有错误响应必须携带稳定唯一的 `ErrorInfo (reason, domain)` 并把消息中的全部动态变量同步进 `metadata`（且已发布键只增不删）；客户端严禁正则匹配人类可读文案，也不得依赖 Connect 错误体中仅供排障阅读的 `debug` 字段。
5. **红线：复用已删除字段编号/名称未加 `reserved`，或在同大版本内改字段类型、移入 `oneof`、跨文件移动或新增必填请求字段**  
   依据 `Google AIP-180`，字段编号复用会引发灾难性静默反序列化损坏；跨文件移动、改字段类型及移入/移出 `oneof` 即使线级兼容也会破坏源码兼容；修改静态默认值、改变默认值 JSON 序列化显隐或擅自变更字段值格式/拉长字符串上限均属破坏性变更。必须在 CI 中接入 Protobuf Breaking Change 静态检查门禁（阻断一切未审批的破坏性变更）。
6. **红线：枚举 `0` 号值绑定有效业务态，或客户端未对新增未知枚举值实施保守处理（Fail-Closed）**  
   依据 `Google AIP-180 §Adding components / §Default values must not change`，Proto3 缺省零值机制决定了 `0` 号值必须为 `*_UNSPECIFIED` 哨兵；消费方代码面对未知枚举值时严禁静默落入放行或默认业务分支，必须以保守降级方式显式拦截或安全展示。
7. **误区：颠倒滚动升级顺序引发旧节点 `UNIMPLEMENTED` 故障，或先查资源存在性再鉴权、或在 `200 OK` 里私塞 Partial Errors**  
   依据 `gRPC Status Codes` 与 `Google AIP-193 §Permission Denied / §Partial errors`：上线新增 RPC 必须坚持 **Server-First** 顺序，严禁靠重试 `UNIMPLEMENTED` 遮掩发布顺序错误；接口必须**先校验权限再检查资源是否存在**，无权访问一律返回 `PERMISSION_DENIED` 而非 `NOT_FOUND` 泄露资源存在性；除非采用显式 Long-Running Operations 并在元数据中使用 `google.rpc.Status`，否则禁止在成功响应体中私自返回局部错误列表架空标准状态码体系。

---

## 4. 与相关标准的配合关系

| 相关标准 | 协作方式与分工边界 |
| --- | --- |
| [HTTP 反向代理与流式传输规范](../http-proxy-and-streaming/README.md) | 指导承载 Connect / gRPC 的 L7 反向代理配置：H1->H2 剥离连接专属头（保留 `TE: trailers`）、禁用流式响应缓冲、防范 HTTP/2 连接级流控饿死与发版 `GOAWAY` 优雅摘流 |
| [HTTP 写幂等、UUIDv7 标识符与统一错误契约规范](../http-idempotency-and-identifiers/README.md) | 补齐非幂等写 RPC 在遭遇 `UNAVAILABLE` / `DEADLINE_EXCEEDED` 时的重试安全闭环（幂等键 + 指纹校验 + 去重持久化）；规范公网 REST 边界（RFC 9457 `application/problem+json`）与内部 RPC 边界（`AIP-193` `google.rpc.Status`）的错误语义对齐 |
| [SPIFFE & mTLS 工作负载身份标准](../spiffe-mtls/README.md) | 为内部东西向 Connect/gRPC 通信提供符合 HTTP/2 TLS 1.2+ 要求的双向认证传输层与短生命周期自动轮换身份（X.509-SVID），配合 `UNAUTHENTICATED` / `PERMISSION_DENIED` 构建零信任调用链 |
| [CloudEvents 与 Transactional Outbox 规范](../cloudevents-and-transactional-outbox/README.md) | 划清同步 RPC 与异步事件边界：同步强类型查询与命令执行采用本规范（Connect/gRPC + Protobuf）；写操作落库后的跨服务异步通知与最终一致性流转则交由 CloudEvents + Transactional Outbox，且事件载荷同样遵守本规范的 Protobuf `AIP-180` 零破坏演进纪律 |

---

## 5. 本地官方原文索引

完整归档元信息（文件大小、SHA-256 校验和、官方源 URL）见 `./sources/SOURCES.md`。

| 本地文件 | 官方文档名称 | 核心查阅章节与主题 |
| --- | --- | --- |
| `connect-protocol.html` | Connect Protocol Reference | Design Goals & Summary、Unary Request/Response（含 `GET` 与 `Trailer-` 前缀）、Streaming `Enveloped-Message`（`flags` Bit 0/1 语义与 `EndStreamResponse`）、Error Codes 与 HTTP-to-Error 降级映射、Error Details JSON（`value` vs `debug`） |
| `grpc-protocol-http2.md` | gRPC over HTTP2 | Requests/Responses ABNF（`te: trailers`、`grpc-timeout`、`415`、`-bin` Base64）、5 字节 `Length-Prefixed-Message`、`Trailers-Only`、`Idempotency and Retries`、HTTP/2 `RST_STREAM` 映射表、`GOAWAY`/`PING`/断连处理、Appendix A Protobuf 映射 |
| `grpc-status-codes.md` | Status codes and their use in gRPC | 17 个规范状态码完整定义（`OK` + 16 个错误码）、`FAILED_PRECONDITION`/`ABORTED`/`UNAVAILABLE` 区分准则、gRPC 框架自动生成错误码清单与“永不由库生成”错误码清单、客户端重试审慎原则 |
| `google-aip-180-backwards-compatibility.md` | AIP-180: Backwards compatibility | Source/Wire/Semantic 三维兼容定义、安全增组件规则（禁止新增必填、默认值保持、响应枚举谨慎扩展）、禁止删除/重命名/跨文件移动/移入 `oneof`/改类型、字符串长度上限与值格式/资源名/默认值序列化不变约束 |
| `google-aip-193-errors.md` | AIP-193: Errors | `google.rpc.Status` 字段约束、`Status.details` 类型唯一性、强制 `ErrorInfo`（`reason`/`domain`/`metadata` 正则与只增不删演进）、`LocalizedMessage` 与 `Help` 规范、`Status.message` 变更限制、Partial Errors 禁令、先鉴权后判存在（`PERMISSION_DENIED` vs `NOT_FOUND`） |
