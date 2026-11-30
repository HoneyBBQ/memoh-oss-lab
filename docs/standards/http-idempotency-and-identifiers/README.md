# HTTP 写幂等、UUIDv7 标识符与统一错误契约规范速查导读

> **标准/参考全称**：IETF `draft-ietf-httpapi-idempotency-key-header-09`（The Idempotency-Key HTTP Header Field）、IETF RFC 9562（Universally Unique IDentifiers (UUIDs)）、IETF RFC 9457（Problem Details for HTTP APIs）、Stripe 工程实践（Designing robust and predictable APIs with idempotency）  
> **发布机构**：IETF（HTTPAPI WG / Standards Track） / Stripe Engineering  
> **当前版本**：`draft-ietf-httpapi-idempotency-key-header-09`（Internet-Draft，2026-11）；RFC 9562（Standards Track，2024-05，取代 RFC 4122）；RFC 9457（Standards Track，2023-07，取代 RFC 7807）；Stripe Idempotency 工程指南  
> **一句话定位**：定义面向公网与分布式 HTTP API 的**非幂等写操作容错重试（`Idempotency-Key`）、时间有序无中心主键标识（UUIDv7）以及机器可读统一错误响应契约（`application/problem+json`）**的权威协议语义与工程红线。

---

## 1. 核心定位与适用边界

### 解决什么问题
- **非幂等写操作的容错重试与防重放副作用**：HTTP 语义规定 `OPTIONS`/`HEAD`/`GET`/`PUT`/`DELETE` 天然幂等，而 `POST` 与 `PATCH` 非幂等（RFC 9110、`draft-09 §1`）。当写请求遭遇连接中断、中途超时或响应丢失时，通过 `Idempotency-Key` + 请求指纹 + 状态机确保客户端安全重试且服务端副作用严格只生效一次（Exactly-Once）。
- **无中心协调且数据库友好的分布式主键**：通过 RFC 9562 §5.7 标准化的 **UUIDv7**，在不依赖集中式发号器的前提下兼顾全局唯一性、毫秒级时间局部性与字节序自然排序，根治随机 UUIDv4 在关系型数据库 B-Tree 索引中引发的页分裂与缓存失效率飙升问题。
- **跨端点、机器可判定的统一错误契约**：通过 RFC 9457 `application/problem+json` 建立可演进的结构化错误载荷，消除各业务接口私有错误体碎片化，让客户端与 SDK 能够依据稳定 `type` URI 与扩展字段准确区分参数错误、幂等冲突与可自动退避重试的瞬态故障。

### 不解决什么问题
- **不替代跨服务分布式事务与补偿编排**：`Idempotency-Key` 保护单次 HTTP 写入口的去重与结果回放；若单次写请求需调用多个外部异构系统，仍需在服务端内部配合 ACID 本地事务、Transactional Outbox 或显式状态恢复点（Recovery Point）保证部分失败后的状态收敛。
- **不构成身份认证、授权或安全能力令牌（Security Capability）**：RFC 9562 §8 明确规定 UUID **严禁**用作“持有即授权”的安全凭证；`Idempotency-Key` 亦仅作请求去重键，其隔离边界必须建立在服务端已认证的主体与租户上下文之上。
- **不替代入口限流、并发槽位治理与传输层重传**：幂等协议解决“重试不产生重复副作用”，但无法阻止恶意高频洪泛消耗计算资源，须与速率限流（`429`/`503`）、并发舱壁与反向代理超时治理配合落地。

---

## 2. 核心协议与工程规范

### 2.1 `Idempotency-Key` 写幂等协议

依据 `draft-ietf-httpapi-idempotency-key-header-09` 与 Stripe 幂等工程实践，客户端在非幂等写请求（`POST`/`PATCH` 及关键状态变更端点）中携带唯一 `Idempotency-Key` 请求头；服务端通过“**前置校验 -> 复合作用域查重 -> 指纹核验 -> 原子占位/状态流转 -> 响应持久化或 Key 回收**”状态机保证并发安全与可重放性：

```mermaid
flowchart TD
    Req["写请求到达 (含 Idempotency-Key)"] --> Pre["1. 前置鉴权、限流、Key 语法长度校验与请求体基础验证"]
    Pre -- "401 / 403 / 429 / 400 非法输入" --> RejectPre["直接返回错误 (不写入幂等存储)"]
    Pre -- "缺失必填 Key" --> MissingKey["400 Bad Request (RFC 9457)"]
    Pre -- "通过前置检查" --> Lookup["2. 计算复合键 (scope, actor/tenant, method, route, key) 与 Request Fingerprint"]
    Lookup --> TryAcquire["3. 原子抢占幂等记录 (UNIQUE 约束写入 IN_PROGRESS + 租约过期时间)"]
    TryAcquire -- "首次抢占成功" --> Exec["4. 执行核心业务逻辑 (ACID 事务 / Outbox)"]
    TryAcquire -- "已存在记录" --> CheckFP{"5. 核验 Request Fingerprint 是否一致"}
    CheckFP -- "指纹不一致" --> Mismatch["422 Unprocessable Content (RFC 9457, 禁止回放与重试)"]
    CheckFP -- "指纹一致" --> CheckState{"6. 检查已有记录状态"}
    CheckState -- "IN_PROGRESS 且租约未超时" --> InFlight["409 Conflict + Retry-After (RFC 9457, 客户端保持原 Key 退避重试)"]
    CheckState -- "IN_PROGRESS 但租约已超时" --> Reclaim["接管或回滚恢复状态后继续执行"]
    CheckState -- "COMPLETED 已结算" --> Replay["原样回放缓存的 HTTP 状态码、安全响应头与响应体"]
    Exec -- "2xx 成功 或 确定性业务拒绝 4xx" --> Commit["7a. 原子更新记录为 COMPLETED 并持久化响应 + TTL"]
    Commit --> RespOK["返回业务响应"]
    Exec -- "瞬态 5xx 且事务已完整回滚" --> Recycle["7b. 删除/回收 IN_PROGRESS 占位 (不缓存失败结果)"]
    Recycle --> RespErr["返回 5xx (客户端可用原 Key + 指数退避加 Jitter 安全重试)"]
```

#### 协议核心要素与约束

| 维度 | 协议规范与工程设计要点 | 对应章节 / 依据 |
| --- | --- | --- |
| **Header 语法与格式** | `Idempotency-Key` 为 RFC 9651 Structured Field 的 **String Item**，标准线上传输需带双引号，例如：`Idempotency-Key: "8e03978e-40d5-43e8-bc93-6894a57f9324"`；推荐使用 **UUIDv4（RFC 9562）** 或等价高熵随机串，服务端应发布固定格式与长度上限并在查库前严格校验，防注入与超长 Key 攻击 | `draft-09 §2.1, §2.2, §5, §6` |
| **复合作用域隔离键** | **严禁**以客户端传入的原始 `Idempotency-Key` 作为全局唯一主键。服务端必须构造复合查找键：**`(scope, actor/tenant, http_method, canonical_route, idempotency_key)`**（其中 `actor/tenant` 必须来自已验证的认证上下文而非请求体自报），杜绝跨租户/跨用户碰撞与低熵 Key 猜解导致的跨账户响应泄露 | `draft-09 §2.2, §5` |
| **规范化请求指纹（Request Fingerprint）** | 服务端应对影响业务语义的请求输入计算确定性摘要（如 `SHA-256` 覆盖规范化方法、路径、语义查询参数与规范化请求体，排除 `User-Agent`/`X-Request-Id`/`Date` 等易变噪声头）并与幂等记录一并存储：<br/>• 同 Key + 同指纹 -> 判定为合法重试；<br/>• 同 Key + 不同指纹 -> **立即拒绝并返回 `422 Unprocessable Content`**，严禁回放原响应或覆盖执行；<br/>• 不同 Key + 同指纹 -> 属于独立业务意图，须各自正常执行 | `draft-09 §2.4, §2.7` |
| **在途并发冲突（Concurrent Request）** | 原请求仍在执行中（`IN_PROGRESS`）而相同 Key 的重试提前到达时，服务端必须返回 **`409 Conflict`**（RFC 9457 错误体），推荐携带带随机抖动的 **`Retry-After`** 提示退避窗口；`draft-09 §2.7` 明确 `409` 是唯一**无需客户端修改请求参数或更换 Key** 即可原样重试的幂等错误码。`IN_PROGRESS` 占位必须绑定**租约超时（Lease Timeout）**，防止处理节点进程崩溃导致 Key 永久锁死 | `draft-09 §2.6, §2.7` |
| **已结算响应缓存与 TTL** | 请求结算后持久化最终状态码、必要的业务响应头（过滤逐跳头与敏感认证头）与响应体快照；后续同 Key 同指纹重试直接回放该快照。服务端必须明确发布 **TTL 过期策略**（典型 24h–7d，按业务重试窗口设定）并异步/分区清理过期记录；客户端自动重试周期必须严格小于服务端 TTL | `draft-09 §2.3, §2.5.2, §2.6` |

#### 响应状态码分层决策：缓存回放 vs. 回收 Key 允许原 Key 重试

| 响应阶段与状态码类别 | 是否持久化缓存到幂等存储 | Key 处置策略与客户端重试要求 |
| --- | --- | --- |
| **前置拦截错误**（`401` 未认证、`403` 无权限、`429` 限流、`400` 缺少/非法 Key 或 JSON 语法错误） | **不写入 / 不缓存** | 在抢占幂等锁之前直接拦截，不污染幂等表；客户端补齐凭据、等待 `Retry-After` 或修正语法后重新发起 |
| **幂等协议错误**（`409 Conflict` 在途冲突、`422` 指纹不匹配） | **不覆盖原记录** | `409`：原样保持 Key 退避重试；<br/>`422`（指纹漂移）：客户端存在参数变更复用 Bug，**严禁自动重试**，须人工或逻辑修正并生成新 Key（`draft-09 §2.7`） |
| **业务成功响应（`2xx`）** | **必须缓存（至 TTL 过期）** | 锁定为终态 `COMPLETED`，TTL 内所有合法重试均原样回放缓存响应，确保副作用仅执行一次 |
| **确定性业务领域拒绝（`4xx`，如余额不足、库存售罄、状态机前置条件不满足）** | **推荐缓存（至 TTL 过期）** | 业务已确定性结算，缓存回放可防止客户端死循环重复击穿核心事务；客户端需解决业务前置条件后**使用新 Key** 发起新请求 |
| **瞬态服务端失败（`500`/`502`/`503`/`504`）与在途崩溃** | **不缓存失败响应** | 若本地数据库 ACID 事务已完整回滚（无残留外部副作用），应**删除/回收 `IN_PROGRESS` 占位**，允许客户端携带**原 `Idempotency-Key`** 配合 **Exponential Backoff + Random Jitter** 重试（Stripe Idempotency）；若已产生不可回滚外部调用，须在幂等表中记录阶段恢复点（Recovery Point）以便重试时断点续传而非重复扣减 |

---

### 2.2 UUIDv7 时间有序主键规范

依据 **RFC 9562（2024-05，正式取代 RFC 4122）**，UUIDv7 专为现代分布式系统与数据库主键设计，取代带 MAC 地址隐私泄露风险且采用非标准格里高利纪元的 UUIDv1/UUIDv6（RFC 9562 §2.1, §5.7）。

#### 128-bit 字段与位布局（RFC 9562 §5.7 Figure 11）

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                        unix_ts_ms (32b)                       |  Octets 0–3
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|    unix_ts_ms (16b)           |ver(4b)|     rand_a (12b)      |  Octets 4–7
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|var|                      rand_b (30b)                         |  Octets 8–11
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                          rand_b (32b)                         |  Octets 12–15
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
  ▲ 48-bit Big-Endian Unix ms     ▲ 0b0111(7)  ▲ 74-bit 非时间戳载荷
    (有效至公元 10889 年)          ▲ var=0b10   (可选亚毫秒/单调计数器 + CSPRNG 随机位)
```

- **`unix_ts_ms`（48 bits，bits 0–47）**：Big-Endian 无符号 Unix Epoch 毫秒时间戳（自 1970-01-01T00:00:00Z 起，不含闰秒），容量可覆盖至 **公元 10889 年**（§5.7, §6.1）。
- **`ver`（4 bits，bits 48–51）**：固定 `0b0111`（十六进制 `7`）；**`var`（2 bits，bits 64–65）**：固定 `0b10`（十六进制 `8`/`9`/`a`/`b`）。
- **`rand_a`（12 bits）+ `rand_b`（62 bits）= 74 bits**：基础实现全部填充 CSPRNG 随机数以保障碰撞抗性与不可预测性；高吞吐同毫秒批量写入场景可按 RFC 9562 §5.7 & §6.2 组合以下单调性机制（高位至低位顺序）：
  1. **Method 1 — 固定位宽专用计数器（推荐）**：将 `rand_a`（必要时连同 `rand_b` 最高若干位，RFC 建议总宽 **12–42 bits**）作为同毫秒递增计数器，新毫秒切换时重新随机初始化（最高位可保留 0 作为 Rollover Guard），每次递增仍为尾部 `rand_b` 重新填充 CSPRNG 随机位，兼顾严格单调与防猜测；
  2. **Method 2 — 单调随机计数器（Monotonic Random）**：将 `rand_b` 视作随机初值计数器，同毫秒在最低位叠加正随机步长（§6.2 警示：重视防猜测时 **`SHOULD NOT` 仅加 1**）；
  3. **Method 3 — 亚毫秒时钟精度扩展**：利用系统纳秒/微秒级时钟将毫秒小数部分编码进 `rand_a`（最多 12 bits，`floor(sub_ms_fraction * 4096)`）。
- **时钟回拨与计数器溢出防护（§6.1, §6.2）**：生成器应校验新值严格大于上一次生成的 UUID；遭遇 NTP 时钟回拨或闰秒时沿用上次时间戳并推进计数器；同毫秒计数器耗尽时必须阻塞等待下一毫秒或超前推进时间戳并重置计数器，**严禁（`MUST NOT`）静默回卷生成重复 ID**。

#### UUIDv7 vs. UUIDv4 vs. 自增序列：关系型数据库 B-Tree 与安全权衡

| 对比维度 | UUIDv7（RFC 9562 §5.7） | UUIDv4（RFC 9562 §5.4） | 数据库自增 `BIGINT` / Sequence |
| --- | --- | --- | --- |
| **生成协调与多活支持** | 无中心本地生成，天然支持离线/多区域/分库分表写入 | 无中心本地生成，天然支持分布式写入 | 强依赖单库序列或中心发号器，跨区域/合表易冲突 |
| **B-Tree 写入局部性与页分裂** | **极佳**：按网络字节序单调追加至 B-Tree 最右侧热叶页，页分裂极少、填充率高，真实负载下索引局部性较随机插入可领先**一个数量级以上**（§6.11） | **极差**：122-bit 纯随机写入散落全树，导致高频随机页分裂（页填充率跌至 ~50%–70%）、索引体积膨胀、Buffer Pool 缓存命中率雪崩与 WAL 全页写放大（§2.1） | **极佳**：严格顺序追加，但高并发单点自增存在索引右端页锁竞争（热点争用） |
| **排序与存储形态** | 原生 16 字节二进制与 36 字符文本均可直接按字节/字典序近似按创建时间排序（§6.11）；RFC §6.13 要求数据库 **`SHOULD` 使用 128-bit 原生二进制 `UUID` 列**而非 288-bit 文本 | 无时间顺序，无法通过主键按时间范围扫描或做高效游标分页 | 8 字节最紧凑，严格单调有序 |
| **隐私、元数据泄露与防枚举** | **暴露毫秒级创建时间**（若用固定 `+1` 计数还可能泄露同毫秒写入速率）；74-bit（或尾部 `rand_b`）CSPRNG 熵可防暴力枚举，但**不可作安全凭证**（§8） | **122-bit 纯随机**，不泄露任何时间或节点元数据；需要隐藏创建时序的安全上下文应优先选用 UUIDv4（§8） | **严重暴露业务总量与增长速率**，极易被遍历抓取与 IDOR 枚举 |
| **典型适用场景** | 业务主表代理主键、订单/事件/账单/日志表主键、游标分页键、幂等记录主键 | 对外需隐匿创建时序的标识符、需高随机熵的 `Idempotency-Key`（配合认证隔离） | 严格封闭内部小表或单机局部序号（不直接暴露公网） |

> **关键设计边界（RFC 9562 §6.12, §6.13, §8）**：
> 1. **禁止用 Name-Based UUID（UUIDv3/v5）作为关系型表主键**：业务自然属性（邮编、证件号、邮箱等）一旦变更将破坏全库外键引用完整性，应使用时间有序代理主键（§6.13）。
> 2. **遵守 Opacity（不透明原则）**：业务代码不应把解析 UUIDv7 内嵌时间戳当作权威业务时间字段，审计、账期与排序契约仍应使用显式 `created_at` 列（§6.12）。
> 3. **绝不作安全能力令牌**：任何 UUID（含 v4/v7）均 `MUST NOT` 用作“仅凭字符串即可放行”的密码重置链接、会话令牌或下载密钥（§8）。

---

### 2.3 `RFC 9457` Problem Details 统一结构化错误格式

RFC 9457（2023-07，正式取代 RFC 7807）定义了标准 HTTP 错误载荷格式 **`application/problem+json`**（及等价 XML 格式 `application/problem+xml`），使通用 HTTP 组件依靠状态码路由，同时让业务客户端依据稳定结构化语义做精准错误恢复。

#### 核心标准成员规范（RFC 9457 §3.1）

| 成员名 | JSON 类型 | 协议语义与强制约束 |
| --- | --- | --- |
| **`type`** | `string` (URI Reference) | **错误类型的机器识别主键**（客户端 `MUST` 以解析后的 `type` URI 而非 `title`/`detail` 做分支判断，§3.1.1）。缺失时默认等价于 `about:blank`（表示无超出 HTTP 状态码本身的附加语义，§4.2.1）。强烈推荐使用**稳定、可解析为排查文档的绝对 HTTPS URI**，或直接复用 IANA `HTTP Problem Types` 注册表 URI（`https://iana.org/assignments/http-problem-types#...`，§4.2），避免相对 URI 在不同 API 路径下解析出不同标识。 |
| **`status`** | `integer` (100–599) | 源服务器生成的原始 HTTP 状态码。生成器 **`MUST` 保证其与实际 HTTP 响应行状态码完全一致**（§3.1.2），便于日志离线分析或识别代理改写；通用 HTTP 中间件仍以 HTTP 状态码为准。 |
| **`title`** | `string` | 针对该 `type` 的简短人类可读摘要。除按 `Accept-Language` 本地化外，同一 `type` 的 `title` **不应随具体请求实例变化**（§3.1.3）。 |
| **`detail`** | `string` | 针对**本次错误发生**的人类可读纠正建议，聚焦“如何修复本次请求”而非内部调试信息；消费者 **`SHOULD NOT` 解析 `detail` 提取结构化字段**（§3.1.4）。 |
| **`instance`** | `string` (URI Reference) | 标识**本次具体错误事件**的唯一 URI（如 `/errors/01936a8b-...` 或 `urn:uuid:...`），用于工单追踪、审计日志关联；推荐使用绝对 URI 或全路径（§3.1.5）。 |
| **扩展成员（Extension Members）** | 任意合法 JSON 值 | 按特定 `type` 定义的领域结构化字段（如 `errors[]`、`retryable`、`conflict_resource`）。命名应以字母开头、仅含 `[A-Za-z0-9_]` 且长度 ≥ 3 字符（§4）；客户端 **`MUST` 忽略不认识的扩展字段**，遇到标准成员类型不匹配时亦 **`MUST` 忽略该成员**（§3.1, §3.2），确保协议向后兼容演进。 |

#### 典型场景契约示例

**场景 A：幂等并发冲突（`409 Conflict` + `Retry-After`）**（`draft-09 §2.7` + `RFC 9457 §3, §4`）

```http
HTTP/1.1 409 Conflict
Content-Type: application/problem+json
Content-Language: en
Retry-After: 2

{
  "type": "https://api.example.com/problems/idempotency-in-progress",
  "title": "A request is outstanding for this Idempotency-Key",
  "status": 409,
  "detail": "Another request with the same Idempotency-Key is currently being processed. Retry after the suggested delay without changing the key or payload.",
  "instance": "/errors/01936a8b-7c4d-7e20-8a1f-3c9b4d5e6f70",
  "retryable": true
}
```

**场景 B：多字段参数校验失败（`422 Unprocessable Content` + RFC 6901 JSON Pointer）**（`RFC 9457 §3`）

```http
HTTP/1.1 422 Unprocessable Content
Content-Type: application/problem+json
Content-Language: en

{
  "type": "https://api.example.com/problems/validation-error",
  "title": "Your request is not valid",
  "status": 422,
  "detail": "Two fields in the request body failed validation.",
  "instance": "/errors/01936a8b-8012-7b41-9c2a-51de7f8a9012",
  "retryable": false,
  "errors": [
    {
      "pointer": "#/items/0/quantity",
      "detail": "must be a positive integer"
    },
    {
      "pointer": "#/currency",
      "detail": "must be a supported ISO 4217 currency code"
    }
  ]
}
```

> **多错误聚合原则（RFC 9457 §3）**：同属一种 `type` 的多个子错误（如多字段校验失败）推荐通过 `errors` 数组 + RFC 6901 JSON Pointer 一次返回；若单次请求触发多种不同 `type` 的异构错误，推荐返回**最核心/最紧急的一个问题**，避免设计破坏 HTTP 状态码语义的泛化批处理错误容器。即使客户端 `Accept` 头未显式列出 `application/problem+json`，服务端在出错时仍可直接返回该媒体类型（§3）。

#### 客户端自动重试判定矩阵（结合 HTTP 状态码、RFC 9457 与 `Idempotency-Key`）

| HTTP 状态码 / `type` 类别 | 是否可自动重试 | `Idempotency-Key` 策略 | 推荐客户端行为 |
| --- | --- | --- | --- |
| **网络超时 / 连接重置 / 响应截断** | **是** | **必须复用原 Key** | 写操作仅在已携带 `Idempotency-Key` 时自动重试；采用指数退避 + 随机 Jitter |
| **`409 Conflict`（在途幂等冲突）** | **是** | **必须复用原 Key 与原载荷** | 优先遵循 `Retry-After` 等待（叠加 Jitter），等待原请求结算后读取一致回放结果 |
| **`429 Too Many Requests` / `503 Service Unavailable`** | **是** | **复用原 Key** | 严格尊重 `Retry-After`（高于一切自定义退避）+ 随机 Jitter，严禁固定周期齐射 |
| **`500` / `502` / `504`（瞬态服务端故障）** | **有条件是** | **复用原 Key** | 限制最大重试次数与总截止时间（Deadline），采用指数退避 + Jitter；服务端须保证原子回滚或状态恢复 |
| **`422`（同 Key 指纹失配）** | **绝对禁止** | **立即中止** | 属于客户端调用逻辑错误（复用旧 Key 发送新载荷），记录高优告警，修正后用新 Key 发起 |
| **`400` / `401` / `403` / `404` / 校验失败 `422`** | **否（`401` 刷新令牌除外）** | 修正参数后生成新 Key（若前置拦截未落盘则原 Key 亦未占用） | 不做盲目重试；依据 `type` 与 `errors[].pointer` 提示用户或修正输入 |

---

## 3. 工程落地红线与常见误区

1. **红线：将客户端原始 `Idempotency-Key` 作为全局唯一主键，或不校格式直接查库**  
   `draft-ietf-httpapi-idempotency-key-header-09 §5` 明确警示：缺失格式/长度前置校验会引入注入攻击与存储膨胀，而允许低熵 Key 在全局命名空间查重会导致恶意调用方猜中他人 Key 并直接读取其他租户的缓存响应（Data Leaks）。服务端必须强制以 `(scope, actor/tenant, method, route, key)` 作为复合查找键，并在访问存储前完成长度、字符集与 Structured Field 语法校验。
2. **红线：命中已有 `Idempotency-Key` 却不校验 `Request Fingerprint`，静默回放旧结果**  
   `draft-09 §2.4` 与 `§2.7` 指出：未校验指纹的服务端会把“同 Key 换参数”误当作重试并返回旧成功响应，使调用方误以为新参数（例如新金额或新目标对象）已生效，酿成严重资损或状态错乱。写端点必须对规范化请求载荷计算摘要并落盘比对，失配一律返回 **`422 Unprocessable Content`**。
3. **红线：缓存前置拦截错误（`400`/`401`/`403`/`429`）或已回滚的 `5xx` 瞬态失败，锁死合法重试**  
   依据 `draft-09 §2.7` 与 Stripe Idempotency 实践，认证失败、限流或参数语法错误应在进入幂等状态机前拒绝；若业务执行因瞬态 `5xx` 失败且数据库事务已完整回滚，缓存该 `5xx` 会导致客户端在整段 TTL 内携带原 Key 反复拿到报错而无法自愈。瞬态可回滚失败必须及时释放/删除 `IN_PROGRESS` 占位。
4. **红线：`IN_PROGRESS` 在途记录无租约超时，或并发到达时不拦截而是放行双写**  
   `draft-09 §2.6, §2.7` 要求对同一 Key 尚未完成的并发重试返回 **`409 Conflict`**。若服务端仅先 `SELECT` 再执行业务而不依靠数据库 `UNIQUE` 约束/分布式原子锁抢占占位，并发双包会同时穿透导致重复创建；反之，若 `IN_PROGRESS` 锁没有租约超时与孤儿回收机制，处理进程 OOM 崩溃后该 Key 将在 TTL 内永久返回 `409`。
5. **红线：在关系型数据库高频写入大表使用随机 UUIDv4 主键，或以 36 字节文本列存储 UUID**  
   RFC 9562 §2.1、§6.11 与 §6.13 指出：随机 UUIDv4 插入会摧毁 B-Tree 页局部性，引起剧烈页分裂、索引膨胀与 Buffer Pool 失效；以文本存储 UUID 会将 128-bit 值膨胀为 288-bit（2.25× 空间开销并拖慢索引比较）。新建关系型大表代理主键应统一采用 **UUIDv7 + 数据库原生 128-bit `UUID` 类型**，且严禁将 Name-Based UUID（v3/v5）用作自然主键。
6. **红线：将 UUIDv7 当作安全能力令牌，或在需要隐藏创建时序的敏感场景直接暴露 UUIDv7**  
   RFC 9562 §8 明确规定 UUID **`MUST NOT` 用作安全能力（Security Capabilities）**——拥有 ID 绝不等于拥有访问权限，对象访问必须叠加严格鉴权与租户校验。此外，UUIDv7 显式携带毫秒级时间戳（叠加顺序计数器还会泄露吞吐速率），凡需隐匿创建时间的安全标识或高熵随机密钥，必须改用 **UUIDv4（§8）** 或专用 ≥160-bit CSPRNG 令牌。
7. **红线：各端点拼凑私有错误格式、客户端正则解析 `detail` 文本、或 `status` 与 HTTP 状态码不一致及泄露堆栈**  
   RFC 9457 §3.1.1、§3.1.2、§3.1.4 与 §5 要求：客户端必须仅以 `type` URI 与结构化扩展字段做程序逻辑分支（严禁解析易变或本地化的 `detail`）；响应体中的 `status` 必须与 HTTP 响应行状态码严格一致；严禁在 `detail`/`instance`/扩展字段中暴露堆栈追踪、SQL 报错、内部路径或未授权资源存在性信息。

---

## 4. 与相关标准的配合关系

| 相关标准 | 协作方式与分工边界 |
| --- | --- |
| [PostgreSQL 多租户隔离与数据库迁移规范](../postgres-multi-tenancy-and-migrations/README.md) | 幂等表必须与业务表处于同一 ACID 事务与租户隔离模型下（联合唯一索引含 `tenant_id` 并受 RLS 保护），配合原生 `uuid` 类型存储 UUIDv7 主键及按时间分区表高效回收过期幂等记录 |
| [HTTP 反向代理与流式传输规范](../http-proxy-and-streaming/README.md) | 反向代理层不得私自对非幂等 `POST`/`PATCH` 执行隐式重试，不得篡改或剥离 `Idempotency-Key` 与 `Retry-After` 头；断连/上游 `502`/`504` 超时场景需交由携带 `Idempotency-Key` 的客户端安全重试 |
| [HTTP 限流、并发治理、防放大与 CORS/边缘安全头规范](../http-rate-limiting-and-cors/README.md) | 入口廉价校验与限流/并发槽位治理须前置在幂等查库之前；`429`/`503` 与 `409` 均统一采用 `RFC 9457` `application/problem+json` + `Retry-After`（带随机 Jitter），且跨源浏览器写请求须在 `Access-Control-Allow-Headers` 中显式允许 `Idempotency-Key` |
| [API Key 与结构化令牌设计规范](../api-key-design/README.md) | 明确区分标识符与安全凭证：UUIDv7 用于资源与记录标识，高熵带校验和的 API Key 用于调用方身份认证；幂等复合作用域中的 `actor/tenant` 必须从认证中间件解析后的不可伪造主体上下文提取，严禁直接拼接明文密钥 |

---

## 5. 本地官方原文索引

完整归档元信息（文件大小、SHA-256 校验和、官方源 URL）见 `./sources/SOURCES.md`。

| 本地文件 | 官方文档名称 | 核心查阅章节与主题 |
| --- | --- | --- |
| `draft-ietf-httpapi-idempotency-key-header.txt` | draft-ietf-httpapi-idempotency-key-header-09: The Idempotency-Key HTTP Header Field | §2.1 RFC 9651 语法、§2.2 唯一性与 UUID 推荐、§2.3 过期策略、§2.4 请求指纹、§2.6 并发与重试执行规则、§2.7 错误码（`400`/`409`/`422`）与 RFC 9457 示例、§5 安全考量（防注入、防低熵数据泄露与复合查找键） |
| `rfc9562-uuid.txt` | RFC 9562: Universally Unique IDentifiers (UUIDs) | §2.1 演进动机（UUIDv4 B-Tree 局部性缺陷与 MAC 隐私风险）、§5.4 UUIDv4、§5.7 UUIDv7 位布局、§6.1–§6.2 时间戳与同毫秒单调计数器（Method 1/2/3 与溢出/回拨处理）、§6.9 CSPRNG 防猜测、§6.11–§6.13 排序/不透明性/DBMS 二进制存储与禁用自然主键、§8 安全考量 |
| `rfc9457-problem-details.txt` | RFC 9457: Problem Details for HTTP APIs | §3 `application/problem+json` 与多错误聚合示例（JSON Pointer）、§3.1 五大标准成员（`type`/`status`/`title`/`detail`/`instance`）约束、§3.2 扩展成员与未知字段忽略规则、§4 自定义 Problem Type 与命名规则、§4.2 IANA 注册表与 `about:blank`、§5 安全考量 |
| `stripe-idempotency-blog.html` | Designing robust and predictable APIs with idempotency | 分布式调用三类故障模型（连接失败/中途中断/响应丢失）、ACID 事务回滚与状态恢复、客户端指数退避与随机 Jitter 防惊群（Thundering Herd）实践 |
