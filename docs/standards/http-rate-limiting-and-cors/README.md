# HTTP 限流、并发治理、防放大与 CORS/边缘安全头规范速查导读

> **标准/参考全称**：IETF RFC 6585（Additional HTTP Status Codes）、IETF `draft-ietf-httpapi-ratelimit-headers-12`（RateLimit header fields for HTTP）、W3C Fetch Metadata Request Headers、OWASP API Security Top 10:2023（API4 / API8）、OWASP HTTP Security Response Headers & Denial of Service Cheat Sheets  
> **发布机构**：IETF / W3C / OWASP  
> **当前版本**：RFC 6585（Standards Track，2012-04）；`draft-ietf-httpapi-ratelimit-headers-12`（Internet-Draft，2026-11）；W3C Fetch Metadata（Working Draft，2026-09）；OWASP API Security Top 10（2023）& Cheat Sheet Series（持续更新）  
> **一句话定位**：定义公网 HTTP 入口与 API 网关在**分层速率与并发配额、防缓存穿透与抗放大、严格 CORS 与 Fetch Metadata 跨站隔离、以及现代浏览器边缘安全响应头**上的权威协议与工程红线。

---

## 1. 核心定位与适用边界

### 解决什么问题
- **入口容量治理与公平配额**：在 API 网关与服务端建立速率限流、并发槽位预算与标准化客户端退避反馈（`429` / `503`、`Retry-After`、`RateLimit` / `RateLimit-Policy`），防止单调用方或单租户耗尽计算资源与第三方计费额度（OWASP API4:2023）。
- **应用层抗放大与防穿透**：通过低开销前置校验、报文与头大小上限、Slow HTTP 超时控制、独立负缓存、Singleflight 回源合并与冷读舱壁隔离，阻断畸形流量、缓存击穿与批处理放大冲击底层存储（OWASP DoS Cheat Sheet）。
- **浏览器跨站访问与响应隔离**：以精确白名单 CORS 与不可伪造的 `Sec-Fetch-*` Fetch Metadata 信号拦截跨站滥用，并在边缘统一注入 HSTS、CSP、CORP/COOP、防嗅探与不可信预览域隔离响应头，根治配置失误导致的跨域窃取、XSS、点击劫持与缓存泄露（OWASP API8:2023）。

### 不解决什么问题
- **不替代 L3/L4 网络层大流量 DDoS 清洗**：带宽洪泛、SYN Flood、UDP/DNS 放大等体积型攻击必须由 ISP 边界路由、BGP Anycast 与云端清洗中心拦截；RFC 6585 §7.2 明确指出，面对极端洪水攻击时逐条返回 `429` 本身也会耗尽服务端资源，此时应直接丢弃连接。
- **不替代身份认证、细粒度授权与业务会话安全**：`draft-ietf-httpapi-ratelimit-headers-12` §1 明确声明限流头不用于访问控制；CORS 仅约束浏览器脚本的跨源读取行为，对 CLI、脚本与服务端客户端完全无效，不可当作服务端鉴权边界。
- **不替代反向代理转发语义与长连接流式传输**：HTTP/1.1 与 HTTP/2 连接复用、Hop-by-Hop 头剥离、SSE/WebSocket 协议升级及流式背压细节归属 HTTP 代理与流式传输规范。

---

## 2. 核心协议与边缘防护规范

公网请求在到达业务逻辑前，应按“**成本由低到高、隔离由外到内**”的原则逐层过关，避免昂贵操作先于廉价拦截执行：

```mermaid
flowchart TD
    Req["公网 HTTP 请求"] --> L1["L1 入口边界与廉价预检 (Header/Body 上限、Slow HTTP 超时、格式/校验和)"]
    L1 -- "超限或畸形" --> R1["413 / 431 / 408 / 400 (禁止缓存或直接断连)"]
    L1 -- "通过" --> L2["L2 跨站隔离与 CORS (Sec-Fetch-Site/Mode/Dest、精确 Origin 白名单)"]
    L2 -- "跨站策略拒绝" --> R2["403 Forbidden (携带 Vary: Sec-Fetch-Site, Origin)"]
    L2 -- "CORS 预检 OPTIONS" --> R2P["204 No Content (精确 ACAO + Max-Age + Vary: Origin)"]
    L2 -- "通过" --> L3["L3 分层限流与并发治理 (Token Bucket/GCRA + Concurrency Slots)"]
    L3 -- "客户端配额耗尽" --> R3A["429 Too Many Requests (Retry-After + RateLimit + 禁止缓存)"]
    L3 -- "服务端容量饱和/并发满载" --> R3B["503 Service Unavailable (Retry-After + temporary-reduced-capacity)"]
    L3 -- "放行" --> L4["L4 防穿透与抗放大层 (正缓存 -> 独立负缓存 -> Singleflight + 冷读信号量)"]
    L4 --> App["上游业务处理"]
    App --> L5["L5 边缘安全响应头统一注入 (HSTS / CSP / nosniff / COOP / CORP / Cache-Control)"]
    L5 --> Resp["返回客户端 (含 Vary 与限流提示头)"]
```

### 2.1 分层限流与并发配额模型

#### 速率限流 vs 并发槽位预算

| 治理维度 | 核心算法 / 机制 | 保护目标 | 典型适用场景与选型要点 |
| --- | --- | --- | --- |
| **速率限流（Rate Limit）** | **Token Bucket** / **GCRA**（Generic Cell Rate Algorithm） / 滑动窗口 | 单位时间内的请求频次、带宽字节数或加权操作成本 | • **GCRA** 数学等价于带突发容限的漏桶，仅需为每个 Key 维护单个理论到达时间（TAT）时间戳，内存极省且无固定窗口边界“双倍突发”毛刺；<br/>• **Token Bucket** 语义直观，适合显式控制瞬时 Burst 与长期平滑速率；<br/>• 必须**长短窗口组合**（如秒/分钟级突发策略 + 小时/天级总量策略），防止长窗口下瞬时打满配额（draft-12 §9.5）。 |
| **并发槽位预算（Concurrency Slots）** | 分布式/本地在途请求信号量（In-Flight Counter / Bulkhead） | 同时占用后端 Worker、数据库连接池、上游句柄与内存的并发度 | • 速率看似正常但上游响应变慢（RT 飙升）时，速率限流无法阻止请求排队雪崩，必须靠并发槽位快速卸荷；<br/>• 对齐 OWASP DoS Cheat Sheet 的 **Load Limit** 与 `draft-ietf-httpapi-ratelimit-headers-12` §2.1.2 的 `qu="concurrent-requests"` 配额单位；<br/>• 按租户、API 级别与慢路径分别隔离槽位，防止单个慢接口挤干全局连接池。 |

#### `429 Too Many Requests` vs `503 Service Unavailable`

| 对比维度 | `429 Too Many Requests`（RFC 6585 §4） | `503 Service Unavailable`（RFC 9110 / draft-12 §8.2 & FAQ #6） |
| --- | --- | --- |
| **触发归因** | **调用方责任**：单个用户/租户/IP/API Key 触发配额上限或异常高频模式 | **服务端责任**：集群临时容量收缩、并发槽位饱和、下游队列过长或 SLO 受损时的主动卸荷（Load Shedding） |
| **RFC 9457 Problem Type** | `https://iana.org/assignments/http-problem-types#quota-exceeded` 或 `#abnormal-usage-detected`（draft-12 §8.1 / §8.3） | `https://iana.org/assignments/http-problem-types#temporary-reduced-capacity`（draft-12 §8.2） |
| **缓存规则** | RFC 6585 §4 强制 **`MUST NOT` 被缓存** | 默认不可缓存，应配合明确无缓存语义 |
| **退避与多路复用** | 可携带 `Retry-After` 与 `RateLimit`；客户端应降低调用频率 | 推荐携带 `Retry-After`；draft-12 FAQ #6 强调相比在 HTTP/2 多路复用连接上粗暴断连（误杀同连接其余请求），语义化返回 `503 + Retry-After` 更安全 |

#### 标准响应头契约（RFC 6585 & `draft-ietf-httpapi-ratelimit-headers-12`）

基于 RFC 9651 Structured Fields，现代 HTTP API 应优先采用 IETF 标准化限流头，取代命名与时间格式混乱的非标 `X-RateLimit-*` 变体：

| 响应头 | 角色定位与核心参数 | 示例与协议硬性约束 |
| --- | --- | --- |
| **`Retry-After`** | 强制退避等待时长（相对秒数 `delay-seconds` 或 HTTP-date，优先相对秒数规避时钟偏差） | `Retry-After: 20`<br/>• 与 `RateLimit` 并存时 **`Retry-After` 优先级最高**（draft-12 §7），且不应早于有效窗口结束时间（§5）；<br/>• 必须叠加随机 **Jitter**，避免海量客户端在同一秒回流引发惊群效应（§9.5）。 |
| **`RateLimit-Policy`** | 声明稳定配额策略（Structured Field List）：`q`（必填，配额量）、`qu`（可选，单位 `"requests"` / `"content-bytes"` / `"concurrent-requests"`，默认请求数）、`w`（可选，窗口秒数）、`pk`（可选，分区键 Byte Sequence） | `RateLimit-Policy: "burst";q=100;w=60, "conc";q=20;qu="concurrent-requests"`<br/>• 连续响应中应保持稳定，动态收紧时应通过 `RateLimit` 反馈（§2）。 |
| **`RateLimit`** | 通告当前有效服务限额：`a`（必填，剩余可用配额 Available Quota）、`w`（可选，有效窗口秒数 Effective Window，非绝对时间戳）、`pk`（可选，分区键）、`c`（可选，本次请求消耗成本 Cost） | `RateLimit: "burst";a=42;w=17;c=1`<br/>• `a > 0` 仅为整形提示，**不构成 SLA 承诺**（§3.1.1 / §9.3）；<br/>• 服务端可按复杂操作（如批量查询、大载荷）通过 `c` 披露加权成本（§3.1.4）。 |
| **`RateLimit-Partition`** | 声明配额分区维度（如 `user_id`、`client_id`、`method`），按字典序 UTF-8 编码并以 `0x1F`（US）拼接为确定性 `pk` | `RateLimit-Partition: "api";user_id;method`<br/>• 使通用 HTTP 客户端可在发包前预测分区并主动整形（§4 & §6）；<br/>• 禁止在 `pk` 中暴露敏感凭证或隐私信息（§6 & §9.2）。 |

> **关键协议约束**：`RateLimit`、`RateLimit-Policy`、`RateLimit-Partition` **严禁**出现在 HTTP Trailer 中（收到必须忽略，§2–§4）；**应避免**在 `3xx` 重定向响应中携带（以免阻止客户端跟随 `Location`，§5）；客户端收到来自缓存（`current_age > 0`）的响应时**应忽略**其中过期的 `RateLimit` 头（§8.4）；不向未信任调用方暴露可用于推算集群容量的内部配额细节，亦须避免未认证错误（`401`/`403`）扣减他人配额导致侧信道探测（§9.2）。

---

### 2.2 防缓存穿透与抗放大防线

遵循 OWASP Denial of Service Cheat Sheet 的 **“Cheap Validation First（廉价校验前置）”** 与 **“Bulkheading（舱壁隔离）”** 原则，以及 OWASP API4:2023 对计算/带宽/计费放大的约束，构建五道抗放大防线：

| 防线层次 | 核心机制 | 工程约束与防御对象 |
| --- | --- | --- |
| **1. 廉价前置预检** | 在进入缓存查询、数据库 I/O、密码学重运算或第三方 API 前，先完成路径白名单、ID 格式/长度、Token 结构与离线校验和（Checksum）、必要请求头与轻量签名验证 | 用常数级 CPU 开销过滤绝大多数随机扫描与畸形包，避免攻击者以极低发包成本触发高开销后端路径（OWASP DoS Cheat Sheet）。 |
| **2. 独立负缓存（Negative Cache）** | 对已确认不存在的资源键（如查无此对象/无效标识）缓存短时否定标记 | • 必须与热数据正缓存**隔离独立命名空间与内存上限**（防随机不存在键把热数据挤出 LRU）；<br/>• 采用**显著短于正缓存的 TTL 并附加随机抖动**；资源新建时触发失效或写穿覆盖，防误拒合法新资源。 |
| **3. Singleflight 合并回源** | 节点内按规范化缓存键（Key）将同时到达的多次相同未命中请求合并为**单次回源查询**，共享结果返回 | • 根治热点过期瞬间的惊群击穿（Cache Stampede / Dog-Pile Effect）；<br/>• 仅限幂等只读且不含用户私有隔离数据的共享查询；每个等待方须保留独立 Context 超时控制，防止单次挂起拖死整批请求。 |
| **4. 冷读并发信号量** | 为“缓存未命中回源”单独配置有界并发信号量（Semaphore），与缓存命中热路径完全解耦 | 即使出现全量随机 Key 穿透或缓存层抖动，回源并发仍被死锁在数据库/上游可承受水位内，超限请求快速退化返回 `503 + Retry-After`，保住系统整体可用性。 |
| **5. 载荷、复杂度与超时预算** | 全面封顶请求头、请求体、批处理数量、分页大小、正则耗时与连接读速 | • **请求头上限**：超单头或总头大小返回 **`431 Request Header Fields Too Large`**（RFC 6585 §5，禁止缓存）；<br/>• **请求体与分页/批处理上限**：强制校验文件上传大小、数组元素数、单次 GraphQL/Batch 操作数与每页最大记录数，超体量返回 `413 Content Too Large`（OWASP API4:2023）；<br/>• **Slow HTTP 防护**：配置 Header 读取超时、**最小入站速率（Minimum Ingress Data Rate）**、Body 超时与绝对连接超时（OWASP DoS Cheat Sheet）；<br/>• **防 ReDoS 与计费放大**：正则匹配优先线性时间引擎（RE2 / Go `regexp` / `.NET NonBacktracking`）或设长度与匹配超时；涉及按次计费外部调用（短信、邮件、推理、媒体转码）必须叠加独立频次限额与预算熔断（OWASP API4）。 |

---

### 2.3 严格 CORS 与 Fetch Metadata

#### Fetch Metadata（`Sec-Fetch-*`）跨站资源隔离策略

W3C Fetch Metadata 定义了四个以 `Sec-` 为前缀的**浏览器禁改请求头**（Forbidden Request Headers，前端 JavaScript 无法伪造或篡改，仅在 HTTPS / `localhost` 等安全上下文下发送，§4.2）：

| 请求头 | 核心取值（RFC 9651 Structured Field Token / Boolean） | 安全语义与关键细节 |
| --- | --- | --- |
| **`Sec-Fetch-Site`** | `same-origin`、`same-site`、`cross-site`、`none` | 描述发起方与目标源的关系；`none` 表示用户直接在地址栏输入或点击书签触发（§4.3）；**重定向链中只要经过任意跨站 URL，最终请求即强制降级为 `cross-site`**（§4.1），有效防开放重定向绕过。 |
| **`Sec-Fetch-Mode`** | `cors`、`navigate`、`no-cors`、`same-origin`、`websocket` | 标识请求模式；跨站表单提交或 `<img>`/`<script>` 加载通常为 `no-cors` 或 `navigate`，显式 CORS `fetch()` 为 `cors`。 |
| **`Sec-Fetch-Dest`** | `document`、`iframe`、`empty`（`fetch`/`XHR`）、`image`、`script`、`worker` 等 | 标识响应的消费目的地，可精准阻止将 JSON/HTML 敏感接口作为 `<script>`、`<img>` 或 `<iframe>` 跨站探测（防 XS-Leaks 与 XSSI）。 |
| **`Sec-Fetch-User`** | `?1`（仅导航且由用户显式激活时发送，否则省略） | 辅助区分用户主动点击导航与恶意脚本自动触发的跨站跳转（§2.4）。 |

**推荐服务端资源隔离决策逻辑（Resource Isolation Policy）**：
1. **无头兼容**：若请求不含 `Sec-Fetch-Site`（非浏览器客户端或极旧浏览器），交由既有鉴权、CSRF Token 与 `Origin` 校验兜底；遇到未知取值时遵循规范 §2.1–§2.3 忽略以保持向前兼容。
2. **默认放行可信上下文**：`Sec-Fetch-Site` 为 `same-origin` 或 `none` 时放行（若存在不可信兄弟子域，**不要默认信任 `same-site`**）。
3. **跨站顶级只读导航例外**：对允许外部链接进入的常规网页，仅当 `Sec-Fetch-Mode: navigate`、`HTTP Method = GET` 且 `Sec-Fetch-Dest` 不属于嵌入式对象（排除 `object`/`embed`/`iframe`）时放行。
4. **跨站写操作与敏感数据默认拒止**：`Sec-Fetch-Site: cross-site` 的状态变更请求（`POST`/`PUT`/`PATCH`/`DELETE`）或私密 API，除非显式属于合法 CORS 白名单端点（`Sec-Fetch-Mode: cors` 且通过精确 `Origin` 校验），一律直接返回 **`403 Forbidden`**。
5. **强制声明缓存变体**：凡依据 Fetch Metadata 做差异响应的端点，**必须返回 `Vary: Sec-Fetch-Site`**（有需要时叠加 `Sec-Fetch-Mode, Sec-Fetch-Dest, Origin`），防止代理/CDN 缓存污染（W3C Fetch Metadata §5.1）。

#### 严格 CORS 配置规范（OWASP HTTP Headers Cheat Sheet & API8:2023）

| 场景类别 | `Access-Control-Allow-Origin` | `Access-Control-Allow-Credentials` | 必填配套头与强制约束 |
| --- | --- | --- | --- |
| **同源 Web 应用 / 后端内部 API** | **不返回** | **不返回** | 默认享受浏览器同源策略（SOP）保护，禁止“为了省事全局开启 CORS”。 |
| **带凭据跨源前端（Cookie / HTTP Auth）** | 仅从服务端**精确白名单（Scheme + Host + Port）**匹配后返回单个受信任源 | `true` | • **严禁**返回 `*`；<br/>• **严禁**盲目反射请求 `Origin` 或使用宽泛后缀/子串正则；<br/>• **严禁**放行 `Origin: null`；<br/>• **必须**返回 **`Vary: Origin`**，防止 CDN/中间缓存把 A 源授权头错发给 B 源。 |
| **纯公开无凭据只读 API** | `*`（或指定源） | **必须省略**（严禁为 `true`） | 仅适用于无身份态、不含内网敏感数据的公开只读资源；禁止向公开端点混入 Cookie 鉴权逻辑。 |
| **预检与响应头最小化** | 与实际请求规则完全一致 | 与实际请求一致 | 精确收敛 `Access-Control-Allow-Methods`（禁用未用 HTTP 动词，OWASP API8）与 `Access-Control-Allow-Headers`；通过 `Access-Control-Expose-Headers` 仅按需暴露 `RateLimit`、`RateLimit-Policy`、`Retry-After`；合理配置 `Access-Control-Max-Age` 缓存预检结果以降低 `OPTIONS` 放大。 |

---

### 2.4 现代边缘安全响应头基线

依据 OWASP HTTP Security Response Headers Cheat Sheet 与 OWASP API8:2023，不同承载面的响应头基线如下：

| 响应头 | Web HTML 页面基线 | JSON / REST API 基线 | 不可信内容 / 沙箱预览域基线 | 核心安全作用与注意事项 |
| --- | --- | --- | --- | --- |
| **`Strict-Transport-Security`** | `max-age=63072000; includeSubDomains; preload` | 同左（全站 HTTPS） | 独立沙箱域单独配置 `max-age`（确认子域 TLS 完备后再加 `includeSubDomains`） | 强制 HTTPS 防降级；证书异常时过长 `max-age` 会锁死访问，灰度上线应逐步递增。 |
| **`Content-Security-Policy`** | 严格 `default-src` / `script-src`（Nonce/Hash，禁 `unsafe-inline`）+ `frame-ancestors 'none'` | `default-src 'none'; frame-ancestors 'none'` | 强约束 `sandbox` 指令（按场景剥离不必要权限）+ 独立受限 `default-src` | 防 XSS、数据注入与点击劫持；`frame-ancestors` 已在现代浏览器取代 `X-Frame-Options`（兼容旧客户端可叠加 `X-Frame-Options: DENY`）。 |
| **`X-Content-Type-Options`** | `nosniff` | `nosniff` | `nosniff` | 强制浏览器严格遵循声明的 `Content-Type`（HTML 须带 `charset=UTF-8`），根治 MIME 嗅探 XSS。 |
| **`Referrer-Policy`** | `strict-origin-when-cross-origin`（高敏页用 `no-referrer`） | `no-referrer` | `no-referrer` | 显式收敛 `Referer` 泄露路径与查询串，不依赖浏览器隐式默认。 |
| **`Cross-Origin-Opener-Policy` (COOP)** | `same-origin` | 按需省略（非文档渲染） | `same-origin` | 隔离顶级文档浏览上下文组，防跨源 `window.opener` 交互与 Spectre 侧信道。 |
| **`Cross-Origin-Embedder-Policy` (COEP)** | `require-corp`（需跨域隔离能力时启用） | 省略 | `require-corp`（按需） | 阻止页面加载未显式通过 CORP/CORS 授权的跨源子资源。 |
| **`Cross-Origin-Resource-Policy` (CORP)** | `same-origin` 或 `same-site` | `same-origin`（公网跨源 API 可用 `cross-origin`） | `same-origin`（仅显式允许跨站嵌入时放宽） | 在响应进入攻击者渲染进程前阻断加载，防 Spectre 等跨进程泄露。 |
| **`Permissions-Policy`** | `geolocation=(), camera=(), microphone=()` | 省略或默认全禁 | 全部高危能力置空禁用 | 即使发生脚本注入，亦阻止调用摄像头、麦克风、地理位置等浏览器敏感 API。 |
| **`Cache-Control`** | 含用户态页面 `no-store`；静态哈希资源长缓存 | 敏感/私密接口强制 **`no-store`** | 按公开/私密分级；私密预览必须 `no-store` | `no-cache` 仍允许落盘缓存（仅要求回源再校验），敏感数据必须用 `no-store`（OWASP API8 Scenario #2）。 |
| **不可信文件下载 / 爬虫 / 指纹** | 移除 `Server`、`X-Powered-By`；禁设 `X-XSS-Protection`（或设 `0`）、移除 `Expect-CT` / `Public-Key-Pins` | 同左；统一结构化错误响应体，禁泄露堆栈 | 纯文件下载强制 `Content-Disposition: attachment` + `Content-Type: application/octet-stream` + `nosniff`；防收录加 `X-Robots-Tag: noindex, nofollow` | **不可信用户内容或交互式预览必须部署于独立跨站域名（不同 eTLD+1）**，彻底隔离主站 Cookie、同源存储与 `Sec-Fetch-Site: same-site` 信任边界。 |

---

## 3. 工程落地红线与常见误区

1. **红线：在带凭据 CORS 响应中反射请求 `Origin`、放行 `null` 源，或遗漏 `Vary: Origin`**  
   OWASP HTTP Headers Cheat Sheet 与 API8:2023（`CWE-942`）明确要求 `Access-Control-Allow-Credentials: true` 必须搭配服务端精确白名单选出的单一 Origin，严禁使用 `*` 或宽泛子域后缀匹配；凡响应头依赖请求 `Origin` 动态生成时，未设置 `Vary: Origin` 将导致共享代理/CDN 发生跨源缓存投毒。
2. **红线：仅配置速率限流（QPS）而缺少并发槽位控制，或混淆 `429` 与 `503` 及缓存限流响应**  
   慢查询、长连接与上游抖动会在未触发 QPS 上限时耗尽连接池与工作线程，必须并行实施并发槽位预算（OWASP DoS Cheat Sheet Load Limit、`draft-ietf-httpapi-ratelimit-headers-12` §2.1.2 `concurrent-requests`）；客户端超配额返回 `429`（RFC 6585 §4 强制禁止缓存），服务端容量饱和卸荷返回 `503 + Retry-After`（draft-12 §8.2 / FAQ #6）。
3. **红线：返回同步固定重置时间点（无 Jitter），或仅设大窗口配额不配短窗口突发限制**  
   `draft-ietf-httpapi-ratelimit-headers-12` §5 与 §9.5 指出：让所有被限流客户端在同一时间戳回流将直接引发惊群效应（Thundering Herd），必须在 `Retry-After` / 有效窗口上注入随机抖动；单一长窗口（如每日配额）会诱导客户端在短时间内打光全部配额，必须叠加短窗口突发策略。同时严禁在 HTTP Trailer 中发送 `RateLimit*` 头（§2–§4），并应避免在 `3xx` 重定向中返回限流头（§5）。
4. **红线：缺少前置廉价校验、请求体/头/批处理上限及 Slow HTTP 速率超时控制**  
   OWASP API4:2023 与 DoS Cheat Sheet 警示：未限制请求头总大小（应返回 `431`，RFC 6585 §5）、上传文件大小、单次 GraphQL/批量操作数、分页 `limit` 与慢速连接最低入站速率的端点，极易被单台主机以低带宽触发内存耗尽、ReDoS 或第三方计费天价账单；任何高成本操作前必须完成格式、配额与体量拦截。
5. **红线：启用 `Sec-Fetch-Site` 拦截却遗漏 `Vary: Sec-Fetch-Site`，或把 CORS 当作服务端访问控制**  
   W3C Fetch Metadata §5.1 明确要求按 `Sec-Fetch-*` 差异化响应时必须声明 `Vary` 头，否则中间缓存会把拒绝响应或敏感放行响应错发给其他上下文；同时 CORS 仅对浏览器生效，无法阻止非浏览器客户端直接发包，服务端鉴权与授权绝不可依赖 `Origin` 或 CORS 头。
6. **红线：将用户可控内容/沙箱预览托管在主站同源或兄弟子域，或误用 `Cache-Control: no-cache` 替代 `no-store`**  
   OWASP API8:2023 Scenario #2 与 HTTP Headers Cheat Sheet 强调：`no-cache` 仍允许浏览器将私密响应写入磁盘缓存，敏感 API 必须显式下发 `Cache-Control: no-store`；用户上传文件与交互式预览必须结合独立跨站沙箱域（不同 eTLD+1）与 `Content-Disposition: attachment` + `X-Content-Type-Options: nosniff`，杜绝同站 Cookie 窃取与存储型 XSS 横向穿透。
7. **误区：忽略反向代理局部块覆盖与错误响应漏加安全头，或沿用已废弃的 `X-XSS-Protection: 1` / `Expect-CT` / `HPKP`**  
   OWASP HTTP Headers Cheat Sheet 特别指出：在 Nginx 中未加 `always` 会导致 `4xx`/`5xx` 响应缺失安全头，且在子 `location` 块定义任意 `add_header` 会静默清空父块继承的全部安全头；同时上游与应用层混设会产生冲突重复头。此外，`X-XSS-Protection` 须删除或设为 `0`（避免旧版浏览器引入 XSS），`Expect-CT` 与 `Public-Key-Pins` 已废弃，应彻底移除。

---

## 4. 与相关标准的配合关系

| 相关标准 | 协作方式与分工边界 |
| --- | --- |
| [HTTP 代理与流式传输规范](../http-proxy-and-streaming/README.md) | 代理转发链路中的真实客户端 IP 提取（防伪造 `X-Forwarded-For` 绕过 IP 限流）、HTTP/2 多路复用流控、SSE/WebSocket 长连接并发槽位与超时预算需与本规范协同设计 |
| [OWASP Web 认证与会话安全](../owasp-auth-session/README.md) | 浏览器会话态的 `__Host-` Cookie、`SameSite` 与 CSRF Token 防护需与本规范的 `Sec-Fetch-Site` 资源隔离、严格带凭据 CORS 及 `Referrer-Policy` / CSP 构成纵深防御 |
| [API Key 与结构化令牌设计规范](../api-key-design/README.md) | API Key 的可识别前缀与离线 CRC32 Checksum 是入口“廉价前置预检”防缓存穿透的典型实践；限流分区键（`pk`）应绑定脱敏后的 Key ID/主体标识而非原始明文密钥 |
| [AWS 多租户 SaaS 架构](../aws-saas-architecture/README.md) | 多租户 Pool 模式下防止“吵闹邻居（Noisy Neighbor）”的核心手段即按 `tenant_id` 分层实施速率限流、并发槽位隔离与冷读舱壁控制，并将租户级配额策略映射到 `RateLimit-Policy` |

---

## 5. 本地官方原文索引

完整归档元信息（文件大小、SHA-256 校验和、官方源 URL）见 `./sources/SOURCES.md`。

| 本地文件 | 官方文档名称 | 核心查阅章节与主题 |
| --- | --- | --- |
| `rfc6585-additional-http-status.txt` | RFC 6585: Additional HTTP Status Codes | §4 `429 Too Many Requests`（`Retry-After`、禁止缓存）、§5 `431 Request Header Fields Too Large`、§7.2/§7.3 攻击下直接断连安全考量 |
| `draft-ietf-httpapi-ratelimit-headers.txt` | draft-ietf-httpapi-ratelimit-headers-12: RateLimit header fields for HTTP | §2 `RateLimit-Policy`（`q`/`qu`/`w`/`pk`）、§3 `RateLimit`（`a`/`w`/`pk`/`c`）、§4 `RateLimit-Partition`、§5/§7 服务端与客户端行为及 `Retry-After` 优先级、§8 Problem Types（`429`/`503`）、§9 惊群/Jitter/信息泄露安全考量、FAQ #6 并发限流 |
| `w3c-fetch-metadata.html` | W3C Fetch Metadata Request Headers (Working Draft) | §2.1–§2.4 `Sec-Fetch-Dest`/`Mode`/`Site`/`User` 定义、§4.1 重定向链降级规则、§4.2 `Sec-` 禁改前缀、§5.1 `Vary` 缓存要求 |
| `owasp-api4-resource-consumption.md` | OWASP API Security Top 10:2023 — API4 Unrestricted Resource Consumption | 无界资源清单、SMS 第三方计费放大（Scenario #1）、GraphQL 批处理绕过传统限流（Scenario #2）、大文件缓存穿透引发带宽账单暴涨（Scenario #3）与防护清单 |
| `owasp-api8-security-misconfiguration.md` | OWASP API Security Top 10:2023 — API8 Security Misconfiguration | CORS 误配（`CWE-942`）、缺少 `Cache-Control` 导致私密数据落盘缓存（Scenario #2）、HTTP 动词收敛、代理链解析一致防走私与统一错误响应体 |
| `owasp-http-headers-cheat-sheet.md` | OWASP HTTP Security Response Headers Cheat Sheet | HSTS、CSP、`X-Content-Type-Options: nosniff`、`Referrer-Policy`、`Cache-Control: no-store`、严格 CORS 与 `Allow-Credentials` + `Vary: Origin`、COOP/COEP/CORP、`Permissions-Policy`、不可信文件下载头、废弃头清理与 Nginx/Apache 代理继承陷阱 |
| `owasp-denial-of-service-cheat-sheet.md` | OWASP Denial of Service Cheat Sheet | 应用/会话/网络三层 DoS 分类、Cheap Validation First、舱壁隔离与优雅降级、Slow HTTP 最小入站速率与绝对超时、Load Limit、线性时间正则防 ReDoS |
