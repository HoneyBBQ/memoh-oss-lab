# HTTP 反向代理与流式传输（SSE / WebSocket / HTTP/2）规范速查导读

> **标准/参考全称**：IETF RFC 9110（HTTP Semantics）、RFC 9112（HTTP/1.1）、RFC 9113（HTTP/2）、RFC 6455（The WebSocket Protocol）、RFC 8441（Bootstrapping WebSockets with HTTP/2）、RFC 7239（Forwarded HTTP Extension）、WHATWG HTML Living Standard（§9.2 Server-Sent Events）  
> **发布机构**：IETF / WHATWG  
> **当前版本**：RFC 9110/9112/9113（Standards Track / STD 97 & STD 99，2022-06）；RFC 6455（2011-12）；RFC 8441（2018-09）；RFC 7239（2014-06）；WHATWG HTML Living Standard（持续演进）  
> **一句话定位**：定义现代 HTTP 反向代理、边界头治理、单向实时事件流（SSE）、全双工长连接（WebSocket）以及 HTTP/1.1 与 HTTP/2 跨版本代理转换的权威协议语义与工程红线。

---

## 1. 核心定位与适用边界

### 解决什么问题
- **边界反向代理语义正确性**：明确中介（Intermediary）对 Hop-by-Hop 头与 End-to-End 头的剥离边界、客户端真实源信息（`Forwarded` / `X-Forwarded-*`）的防伪造传递，以及防请求走私（Request Smuggling）的报文定界要求。
- **低延迟单向流式推送（SSE）**：规范基于标准 HTTP 响应的 `text/event-stream` 流式透传、零缓冲即时 Flush、断线续传（`Last-Event-ID`）与中途失败时的防“截断假 200”处理。
- **双向实时长连接代理（WebSocket）**：覆盖 HTTP/1.1 `101 Upgrade` 与 HTTP/2 Extended `CONNECT`（RFC 8441）双路径握手、跨站劫持（CSWSH）防护、心跳探测、背压与连接生命周期治理。
- **跨 HTTP 版本协议转换**：规避 HTTP/1.1 与 HTTP/2 在连接复用、多路复用流控、全双工流以及优雅下线（`GOAWAY`）中的语义错配与死锁陷阱。

### 不解决什么问题
- **不替代认证、授权与会话机制**：代理层负责透传与边界清洗，但具体的令牌格式、Cookie 会话安全、工作负载身份及 CORS/限流策略应分别遵循专门的认证、会话、mTLS 与限流/CORS 标准。
- **不替代通用消息队列或持久可靠传输**：SSE 与 WebSocket 属于在线传输通道，不自带持久化存储、消费者组回放或 Exactly-Once 投递保证；需要可靠重放时须在应用层结合事件序号与持久化游标（配合 `Last-Event-ID` 或应用层 ACK）。
- **不覆盖四层（L4）纯 TCP/UDP 负载均衡与 QUIC/HTTP/3 传输层拥塞控制**：本文聚焦 L7 HTTP 语义及运行于其上的流式协议。

---

## 2. 核心协议机制与代理规范

### 2.1 反向代理与 Hop-by-Hop / Forwarded 头治理

反向代理作为 HTTP 消息链中的**中介（Intermediary，RFC 9110 §3.7）**，必须严格区分仅作用于当前单跳连接的 **Hop-by-Hop 头**与面向整条链路的 **End-to-End 头**，并在信任边界处重写转发元信息：

```mermaid
flowchart LR
    Client["公网客户端（不可信输入）"] -->|"可能伪造 X-Forwarded-* / 恶意 Connection 头"| Edge["边缘反向代理（信任边界）"]
    Edge -->|"1. 解析并剥离 Hop-by-Hop 头<br/>2. 丢弃外部伪造 Forwarded / X-Forwarded-*<br/>3. 注入真实 TCP RemoteAddr 与 Proto"| Internal["内部网关 / 代理（可信跳）"]
    Internal -->|"追加本跳信息 / 剥离 H1 专属头转 H2"| Origin["上游业务服务"]
    Origin -->|"响应流（严禁回显 Forwarded 头）"| Internal
    Internal -->|"保留端到端头 / 实时 Flush"| Edge
    Edge --> Client
```

#### 1. Hop-by-Hop 头清洗规则（RFC 9110 §7.6.1）
- **声明式剥离（MUST）**：代理在转发报文前，**必须**解析收到的 `Connection` 头中列出的每一个 `connection-option`（大小写不敏感），删除报文中同名的所有 Header 与 Trailer 字段，然后再删除 `Connection` 头本身（或替换为本跳发往上游的新控制选项）。
- **固定 Hop-by-Hop 集合（SHOULD）**：无论是否出现在 `Connection` 列表中，代理在执行完对应连接控制语义后都应移除或替换：`Proxy-Connection`、`Keep-Alive`、`TE`（HTTP/2 仅允许 `TE: trailers`）、`Transfer-Encoding`、`Upgrade`，以及逐跳代理认证头 `Proxy-Authenticate` / `Proxy-Authorization`（RFC 9110 §11.7）。
- **防范 `Connection` 头剥离攻击（Hop-by-Hop Header Abuse）**：恶意客户端可能发送 `Connection: X-Forwarded-For` 或 `Connection: Authorization` 诱导遵循 RFC 9110 §7.6.1 的代理在鉴权/审计之前把端到端安全头误删。**正确处理顺序**：代理必须先执行外部请求的 Hop-by-Hop 剥离，**再**由代理自身注入受信任的 `Forwarded` / `X-Forwarded-*` 或内部身份头，同时禁止允许客户端通过 `Connection` 删除代理侧生成的保护性头。

#### 2. `Forwarded`（RFC 7239）与 `X-Forwarded-*` 边界防伪造

| 维度 | 标准 `Forwarded`（RFC 7239） | 传统 `X-Forwarded-*`（事实惯例） | 工程治理规范 |
| --- | --- | --- | --- |
| **核心字段** | 单一头结构化参数：`for=`、`by=`、`host=`、`proto=`（§5.1–§5.4） | 分散三头：`X-Forwarded-For`、`X-Forwarded-Proto`、`X-Forwarded-Host` | 内部优先支持 RFC 7239；对外兼容时确保两套头一致且均由边缘统一生成 |
| **IPv6 与端口格式** | IPv6 与带端口值**必须加双引号**，如 `for="[2001:db8:cafe::17]:4711"`（§4 & §6.1） | 逗号分隔纯字符串，IPv6 极易与端口冒号混淆 | 解析器须兼容带引号/括号的 IPv6，禁止简单按 `:` 切分 |
| **多跳拼接顺序** | 每经过一跳代理向右侧追加新元素（逗号分隔，等价于多行同名头，§7.1） | 每经过一跳向右侧追加上游连接对端 IP | **严禁取最左端 IP**（最左端完全由客户端伪造）；必须按可信代理 CIDR 或固定跳数**从右向左**剥离可信代理，取第一个不可信 IP |
| **信任边界清洗** | RFC 7239 §8.1 明确指出该头**本身不可信**，任何沿途节点或客户端均可篡改 | 同样可被客户端任意伪造 | **公网边缘入口必须覆盖/剥离**客户端发来的 `Forwarded` 与 `X-Forwarded-*`，仅基于真实 TCP/TLS 对端地址重新写入 |
| **防拓扑信息泄露** | RFC 7239 §8.2 要求防止暴露内网结构，必要时使用混淆标识（如 `for=_hidden`，§6.3） | 同理不应暴露内网代理 IP | **严禁**将 `Forwarded` / `X-Forwarded-*` 复制回 HTTP 响应头；出站出口代理应剥离内部节点记录 |

---

### 2.2 SSE（Server-Sent Events）流式透传规范

SSE 基于 WHATWG HTML Living Standard §9.2，是运行在标准 HTTP 响应体之上的**服务端到客户端单向文本事件流**，天然兼容 HTTP/2 多路复用、标准中间件鉴权与内建断线重连。

#### 1. 协议核心要素（WHATWG SSE §9.2.3–§9.2.6）
- **媒体类型**：必须返回 `Content-Type: text/event-stream`（固定 UTF-8 编码，不可附加导致缓冲的非流式转换）。
- **帧与字段语法**：以 `LF`（`\n`）、`CR`（`\r`）或 `CRLF`（`\r\n`）分行，**连续空行（`\n\n`）作为单条事件的分发边界**：
  - `event: <type>`：自定义事件名（缺省为 `message`）。
  - `data: <payload>`：事件载荷，允许连续多行 `data:`（客户端自动以 `\n` 拼接）。
  - `id: <string>`：更新客户端的 `last event ID`（不能包含 U+0000 NULL）；重连时浏览器自动在请求头携带 `Last-Event-ID: <string>`（§9.2.4）。
  - `retry: <ms>`：十进制非负整数，动态调整客户端断线后的重连等待毫秒数（§9.2.6）。
  - `:` 开头行：注释行，客户端解析器直接忽略，是**穿透代理与 NAT 空闲超时的标准保活心跳**（如每 15–30 秒发送 `: keep-alive\n\n`）。
- **显式终止重连**：客户端在连接意外或正常关闭后默认自动重连；服务端返回 HTTP `204 No Content`（或非 `text/event-stream` 的错误响应）可通知 `EventSource` **永久停止重连**（§9.2.3 & §9.2.7）。

#### 2. 反向代理零缓冲透传要求

| 治理项 | 代理 / 服务端要求 | 失效后果 |
| --- | --- | --- |
| **禁用缓存与内容改写** | 响应头强制设置 `Cache-Control: no-cache, no-transform` | CDN/中间代理可能缓存流、合并分块或尝试改写编码，导致实时事件卡死 |
| **关闭代理缓冲** | 下游为 Nginx 等代理时上游可附带 `X-Accel-Buffering: no`（或代理配置 `proxy_buffering off`）；严禁对 SSE 开启全量/大块缓冲压缩（gzip/brotli 若未逐块 flush 会导致事件成批滞留） | 客户端收不到实时 Token/事件，直到缓冲区满（如 4 KiB–64 KiB）或流结束才一次性吐出 |
| **去除 `Content-Length` 并即时 Flush** | 禁止为流式响应设置 `Content-Length`；HTTP/1.1 使用 `Transfer-Encoding: chunked`（RFC 9112 §7.1），HTTP/2 使用增量 `DATA` 帧；每次写入完整事件后必须立即 `Flush` | 带错 `Content-Length` 会导致截断或挂起；不及时 Flush 会破坏流式实时性 |
| **HTTP/2 优先承载** | WHATWG §9.2.10 明确指出 HTTP/1.1 下浏览器对同源并发连接数有严格上限（通常为 6 条） | 多标签页同时打开 SSE 会耗尽 HTTP/1.1 浏览器连接池，阻塞普通 API 请求；升级 HTTP/2 后单连接多路复用可彻底消除此瓶颈 |

#### 3. 中途断流语义与防范“截断假 200”（Truncated Fake-200）
SSE 在第一条事件发出前就已发送 `HTTP 200 OK` 响应头，一旦响应头落网便**无法回滚修改 HTTP 状态码**。若上游在流输出一半时崩溃、超时或被取消，代理若错误地正常关闭响应体（发送 HTTP/1.1 零长度终止块 `0\r\n\r\n` 或 HTTP/2 `DATA` 帧带 `END_STREAM`），下游客户端会将其判定为**完整成功的 200 响应**（“截断假 200”），造成静默丢数据！
- **传输层明确标记不完整（MUST）**：
  - **HTTP/1.1（RFC 9112 §8）**：分块传输在未收到终止零块 `0\r\n\r\n` 前连接中断，客户端必须判定为**不完整响应（Incomplete Message）**。代理在感知上游异常中止时，**严禁**补发终止零块，而应直接异常中止响应连接（例如在 Go `net/http` 中触发 `panic(http.ErrAbortHandler)`）。
  - **HTTP/2（RFC 9113 §5.4.2 & §6.4）**：代理必须向客户端发送 `RST_STREAM` 帧（如 `INTERNAL_ERROR` / `CANCEL`），**严禁**发送带 `END_STREAM` 标志的正常结束帧。
- **解析器边界与应用层双保险**：WHATWG SSE §9.2.6 规定若流在事件末尾空行前 EOF，未完成的半截事件会被直接丢弃不派发；对于需要区分“上游正常完结”与“网络意外中断”的业务流（如 AI 流式生成），还应在应用层约定显式终结帧（如 `event: done` 或带错误载荷的 `event: error`），未收到显式终结帧即视为未完结并按需携带 `Last-Event-ID` 续传或告警。

---

### 2.3 WebSocket 代理与生命周期

WebSocket（RFC 6455）提供低开销、帧级全双工双向通道；RFC 8441 则进一步定义了如何在单条 HTTP/2 Stream 上启动 WebSocket，使多条 WebSocket 可与普通 HTTP 请求复用同一条 TCP/TLS 连接。

```mermaid
sequenceDiagram
    participant C as 客户端
    participant P as 反向代理 / 网关
    participant U as 上游 WebSocket 服务

    rect rgb(240, 248, 255)
        Note over C,U: 路径 A：HTTP/1.1 Upgrade（RFC 6455 §4）
        C->>P: GET /ws HTTP/1.1<br/>Upgrade: websocket / Connection: Upgrade<br/>Sec-WebSocket-Key / Origin
        Note over P: 校验 Origin 白名单（防 CSWSH）与鉴权
        P->>U: 透传/重建 HTTP/1.1 Upgrade 握手
        U-->>P: 101 Switching Protocols + Sec-WebSocket-Accept
        P-->>C: 101 Switching Protocols（双向劫持 TCP 隧道）
    end

    rect rgb(245, 250, 240)
        Note over C,U: 路径 B：HTTP/2 Extended CONNECT（RFC 8441 §3–§5）
        P-->>C: SETTINGS（SETTINGS_ENABLE_CONNECT_PROTOCOL = 1）
        C->>P: HEADERS :method=CONNECT, :protocol=websocket<br/>:scheme=https, :authority=..., :path=/ws, origin=...
        Note over P: 禁用 Connection/Upgrade/Sec-WebSocket-Key<br/>可原样转 H2 或翻译为后端 H1.1 Upgrade
        P->>U: 建立后端 WebSocket（H2 Extended CONNECT 或 H1.1 Upgrade）
        U-->>P: 200 OK（或 101 翻译为 H2 200）
        P-->>C: HEADERS :status=200（无 END_STREAM）
    end

    C->>U: 上行 RFC 6455 数据帧（强制 MASK=1）与控制帧
    U->>C: 下行 RFC 6455 数据帧与 Ping(0x9)/Pong(0xA) 心跳
    C->>U: Close 帧（0x8 + Status Code，如 1000）
    U-->>C: 回应 Close 帧（完成优雅关闭握手）
```

#### 1. HTTP/1.1 Upgrade vs. HTTP/2 Extended CONNECT 关键差异

| 对比维度 | HTTP/1.1 Upgrade（RFC 6455 §4） | HTTP/2 Extended CONNECT（RFC 8441 §3–§5） |
| --- | --- | --- |
| **前置能力协商** | 无需前置协商，直接发起 `GET` 握手 | 服务端必须先下发 `SETTINGS_ENABLE_CONNECT_PROTOCOL = 1`（§3），未收到前客户端不得发送 `:protocol` |
| **请求方法与伪头** | `GET /path HTTP/1.1` + `Host` + `Upgrade: websocket` + `Connection: Upgrade` | `:method: CONNECT` + `:protocol: websocket` + `:scheme`（`https`/`http`）+ `:authority` + `:path`；**严禁**携带 `Connection`、`Upgrade`、`Host` |
| **握手校验头** | 必需 `Sec-WebSocket-Key` 与服务端响应 `Sec-WebSocket-Accept`（SHA-1 + GUID） | **废弃** `Sec-WebSocket-Key` / `Sec-WebSocket-Accept`（由 `:protocol` 伪头替代防跨协议混淆，§5） |
| **成功状态码** | `101 Switching Protocols`（RFC 9113 §8.6 明确禁止 HTTP/2 使用 `101`） | `200 OK`（HEADERS 帧不带 `END_STREAM`），随后在该 Stream 的 `DATA` 帧内承载 RFC 6455 帧 |
| **连接与流控特性** | 升级后整条 TCP 连接被该 WebSocket 独占，脱离 HTTP 语义 | 仅占用一条 HTTP/2 Stream，与其它 API/WS 共享单条 TLS 连接并受 HTTP/2 独立流控管理 |

#### 2. 安全、心跳与生命周期治理
- **强制 `Origin` 校验防 CSWSH（RFC 6455 §10.2）**：浏览器发起 WebSocket 握手时**不受 CORS 同源策略阻断**且会自动附带目标域 Cookie。若服务端依赖 Cookie 鉴权而未校验 `Origin` 头，恶意网页即可代表已登录用户建立跨站 WebSocket 会话（Cross-Site WebSocket Hijacking）。网关与服务端**必须严格按白名单比对 `Origin`**，拒绝非法来源并返回 `403 Forbidden`；同时严禁绕过浏览器头限制把长期令牌直接放进 URL Query（推荐通过 HTTPS API 签发短时一次性 Ticket 交换或 Cookie + 严格 Origin 校验）。
- **强制客户端帧 Masking（RFC 6455 §5.3 & §10.3）**：客户端发往服务端的所有帧必须设置 `MASK=1` 并用 32 位随机密钥掩码载荷（防止恶意载荷污染途经的透明 HTTP 代理缓存）；服务端收到未掩码的客户端帧必须立即关闭连接并返回 `1002 Protocol Error`。
- **Ping / Pong 心跳保活（RFC 6455 §5.5.2–§5.5.3）**：代理或服务端应周期性发送 `Ping (0x9)` 控制帧（载荷 ≤125 字节），对端必须尽快回传相同载荷的 `Pong (0xA)`。心跳既用于刷新中间 NAT/LB 的空闲计时器，也是及时回收静默断网死连接（Half-open TCP）的唯一可靠手段。
- **全双工与半关闭局限（RFC 6455 §5.5.1 & §7.1）**：WebSocket 支持收发独立并发全双工，但协议层**不存在 TCP `SHUT_WR` 风格的半关闭数据通道**——任一端一旦发送 `Close (0x8)` 控制帧即进入 `CLOSING` 状态且不得再发任何数据帧，对端收到后应尽快回送 `Close` 帧并关闭底层连接。反向代理在隧道化转发时，若简单映射 TCP 半关闭或一侧读取出错未取消另一侧写协程，极易导致单向挂死、Goroutine/FD 泄漏或丢失对端尾帧。
- **背压、载荷与时长上限（RFC 6455 §10.4）**：
  - **单帧 / 单消息最大尺寸限制**：防范超大帧导致内存放大（OOM），超限时发送 `1009 Message Too Big` 关闭连接。
  - **写缓冲水位与写超时（慢消费者治理）**：客户端读取停滞时，代理必须设定有界写队列与单次写超时，超时直接断连释放资源，防止慢连接拖垮整个节点内存。
  - **空闲超时（Idle Timeout）与连接总时长上限（Max Connection Lifetime）**：无有效业务帧或 Pong 响应超过空闲阈值立即剔除；长连接设置最大存活上限（如数小时至 24 小时并叠加随机抖动），迫使客户端重新握手刷新鉴权态并协助集群平滑扩缩容与无损发版。

---

### 2.4 HTTP/1.1 与 HTTP/2 代理差异

| 维度 | HTTP/1.1 代理（RFC 9112） | HTTP/2 代理（RFC 9113） | 代理转换与工程要点 |
| --- | --- | --- | --- |
| **连接复用与并发** | 每条 TCP 连接串行处理单个请求-响应（Pipelining 存在严重应用层 HoL 且已基本弃用，§9.3.2）；每条 SSE/WS 独占一条后端 TCP 连接 | 单条 TCP/TLS 连接多路复用数百条并发 Stream（受 `SETTINGS_MAX_CONCURRENT_STREAMS` 约束，§5.1.2） | 高并发短连接与多路 SSE 优先启用 H2；注意极高并发单后端 H2 连接可能受单一 TCP 丢包 HoL 影响，需适当配置多连接池 |
| **连接专属头处理** | 允许 `Connection`、`Keep-Alive`、`Transfer-Encoding: chunked`、`Upgrade` | **严格禁止**任何 connection-specific 头（`Connection`、`Keep-Alive`、`Proxy-Connection`、`Transfer-Encoding`、`Upgrade`），仅允许请求携带 `TE: trailers`（§8.2.2） | H1 -> H2 代理转发前**必须彻底清洗**上述头，否则 H2 对端直接判定报文 malformed 并拒收（§8.1.1） |
| **主机标识与防走私** | 依赖 `Host` 头（RFC 9110 §7.2）与 `Content-Length` / `Transfer-Encoding` 定界（RFC 9112 §6.3） | 使用 `:authority` 伪头（§8.3.1），二进制帧长度定界（不再使用 `chunked` 编码） | H2 -> H1 翻译须校验 `:authority` 与 `Host` 一致性及字段值合法性，防止中介封装注入攻击（Intermediary Encapsulation Attacks，RFC 9113 §10.3） |
| **全双工流语义** | 协议允许边读边写，但多数 H1 实现默认“收完请求再发响应”；若未显式开启全双工支持，大请求体与早响应极易互相阻塞 | 原生支持单 Stream 双向独立 `DATA` 帧全双工传输（直到各自发送 `END_STREAM`） | 全双工流（如双向流式 RPC）严禁降级穿透仅支持半双工缓冲的 H1.1 代理 |
| **流控与背压机制** | 仅依赖操作系统 TCP 接收窗口实现逐连接粗粒度背压 | 同时具备 **Stream 级**与 **Connection 级**两级信用窗口（`WINDOW_UPDATE`，初始 65,535 字节，§5.2 & §6.9） | 必须持续消费所有并发 Stream；若一条慢流长期不读数据导致共享连接窗口归零，将引发**整条 TCP 连接上所有正常流集体死锁** |
| **优雅下线与摘流** | 通过响应头 `Connection: close` 提示对端用完后关闭连接，难以通知空闲或并发在途请求 | 发送 `GOAWAY` 帧携带 `Last-Stream-ID`（§6.8），明确告知哪些流已受理、拒绝新流并允许在途流优雅完成 | 代理发版重启必须发送 `GOAWAY`（优先二次 `GOAWAY` 规避竞态），避免粗暴 `FIN`/`RST` 击穿在途长流 |

#### 现代代理（以 Go `net/http` 及主流网关为例）常见死锁与配置坑
1. **全局 `WriteTimeout` 误杀长流**：许多 HTTP 服务框架（如 Go `http.Server.WriteTimeout`）将超时定义为“从读完请求头到写完整个响应体的绝对墙钟时间”，开启后所有 SSE 与大文件流都会在固定秒数后被强行掐断。长流接口应禁用全局 `WriteTimeout`，改用**单次写超时（如 Go `http.ResponseController.SetWriteDeadline`）+ 心跳空闲超时**。
2. **`ReverseProxy` 默认缓冲延迟**：例如 Go `httputil.ReverseProxy` 默认 `FlushInterval == 0` 时仅在底层缓冲满才刷新输出，代理 SSE 时必须显式设为 `-1`（每次收到上游字节块立即 Flush）或极短间隔（如 `100ms`）。
3. **HTTP/1.1 全双工读写死锁**：在 Go 服务端处理流式上传并同时回写流式响应时，HTTP/1.1 默认在写入响应后会关闭未读完的请求体或串行化读写，必须显式调用 `http.ResponseController.EnableFullDuplex()`；而在 HTTP/2 中若上下游互相等待对方先读空请求体或先发送响应头，会直接触发流控窗口耗尽死锁。
4. **H2 连接级流控饿死与响应体未关闭**：代理在放弃某条上游 HTTP/2 响应流时，若未及时 `Close()` 触发 `RST_STREAM`（或排空未读字节），上游持续发送的数据可能占满共享连接窗口或造成连接池泄漏。

---

## 3. 工程落地红线与常见误区

1. **红线：公网边缘代理必须覆盖/剥离不可信的 `Forwarded` / `X-Forwarded-*`，严禁盲信最左端 IP**  
   依据 `RFC 7239 §8.1`，客户端可任意伪造转发头。公网入口必须丢弃外部传入的转发头并基于真实连接对端地址重新写入；后端解析真实客户端 IP 时必须按可信代理 CIDR 或固定跳数**从右向左**提取，且严禁将 `Forwarded` 头回显到响应中泄露内网拓扑（`RFC 7239 §8.2`）。
2. **红线：先清洗客户端 Hop-by-Hop 头、再注入受信任代理头，且跨 H1/H2 转换必须剥离连接专属头**  
   依据 `RFC 9110 §7.6.1` 与 `RFC 9113 §8.2.2`，代理必须按 `Connection` 列表剥离字段并剔除 `Keep-Alive`、`Transfer-Encoding`、`Upgrade`、`Proxy-Connection`（H2 仅允许 `TE: trailers`），防止恶意客户端借 `Connection: <Protected-Header>` 删掉安全头或导致 H2 报文因 malformed 被拒；同时严格拒收同时携带 `Transfer-Encoding` 与 `Content-Length` 的冲突请求，阻断 HTTP Request Smuggling（`RFC 9112 §6.3 & §11.2`）。
3. **红线：SSE 响应严禁缓冲、严禁带 `Content-Length`、严禁在流中途崩溃时输出“截断假 200”**  
   依据 `WHATWG SSE §9.2.5–§9.2.6`、`RFC 9112 §8` 与 `RFC 9113 §6.4`，SSE 必须设置 `Cache-Control: no-cache, no-transform`（必要时配 `X-Accel-Buffering: no`）并逐事件立即 Flush；若上游中途异常中断，代理必须阻断正常流结束（HTTP/1.1 不发 `0\r\n\r\n` 直接中止连接，HTTP/2 发 `RST_STREAM`），确保客户端明确感知流不完整而非静默截断。
4. **红线：WebSocket 握手必须严格校验 `Origin` 白名单防 CSWSH，且禁止未掩码客户端帧通过**  
   依据 `RFC 6455 §10.2 & §5.3`，任何基于浏览器 Cookie 或隐式凭据的 WebSocket 端点必须校验 `Origin` 白名单并对非法来源返回 `403 Forbidden`；客户端发往服务端的帧未置 `MASK=1` 须立即以 `1002` 断连；严禁将长效密钥/令牌直接拼接在 WebSocket URL Query 中。
5. **红线：长连接（SSE / WebSocket）严禁套用短请求全局 `WriteTimeout`，必须落实分层限额与慢消费者淘汰**  
   依据 `RFC 6455 §5.5.2 & §10.4`，必须将“握手超时”“心跳/空闲超时”“单帧/单消息大小上限”“有界写缓冲与写超时”及“连接最大存活总时长（带抖动）”分离配置，既防止正常长流被误杀，又杜绝慢消费者和半开死连接耗尽内存与文件描述符。
6. **红线：HTTP/2 代理必须防范连接级流控饿死，并在发版摘流时正确执行 `GOAWAY` 优雅关闭**  
   依据 `RFC 9113 §5.2, §6.8, §6.9`，代理须为单条流配置读/写超时与取消传播，及时对废弃流发出 `RST_STREAM` 释放共享连接窗口；节点滚动重启时须先发 `GOAWAY` 拒收新流并给予在途长流合理的优雅收敛宽限期，配合客户端退避重连与 `Last-Event-ID` 续传。
7. **误区：把 WebSocket 代理等同于支持半关闭的普通 TCP 转发，忽略 Close 握手与双向生命周期联动**  
   依据 `RFC 6455 §5.5.1 & §7.1`，WebSocket 协议层不支持标准半关闭数据收发。代理在转发 WebSocket 时必须将双向读写绑定到统一取消上下文：一侧收到 `Close` 帧或传输错误时，应完整透传 `Close` 帧并在极短宽限后联动关闭另一侧，杜绝半泄漏协程与孤儿连接。

---

## 4. 与相关标准的配合关系

| 相关标准 | 协作方式与分工边界 |
| --- | --- |
| [API Key 与结构化令牌设计规范](../api-key-design/README.md) | 机器客户端访问 SSE / WebSocket 代理时，应通过请求头 `Authorization: Bearer <token>` 传递结构化令牌，严禁为绕过浏览器限制而把 API Key 放入 WebSocket/SSE URL Query |
| [OWASP Web 认证与会话安全](../owasp-auth-session/README.md) | 浏览器端通过 `HttpOnly` Cookie 建立 SSE / WebSocket 时，必须结合本规范的 `Origin` 白名单校验防范 CSWSH，并在会话失效或吊销时主动切断存量长连接 |
| [SPIFFE & mTLS](../spiffe-mtls/README.md) | 代理与内部上游之间传递受信任 `Forwarded` / 身份头的前提是内网链路已认证加密；采用 SPIFFE/mTLS 可从传输层确保只有受信任代理节点能向下游注入转发元信息（化解 `RFC 7239 §8.1` 的中间篡改风险） |
| [HTTP 限流与 CORS 规范](../http-rate-limiting-and-cors/README.md) | 边缘代理清洗后的真实客户端 IP 是限流归因的输入前提；SSE 跨源请求受标准 CORS 约束（需放行 `Last-Event-ID` 等请求头），而 WebSocket 握手不受 CORS 预检拦截、须单独实施 `Origin` 校验，且长连接除请求速率限制（QPS）外还须叠加并发连接数与帧速率限制 |

---

## 5. 本地官方原文索引

完整归档元信息（校验和、官方 URL）见 `./sources/SOURCES.md`。

| 本地文件 | 官方文档名称 | 核心查阅章节 |
| --- | --- | --- |
| `rfc9110-http-semantics.txt` | RFC 9110: HTTP Semantics | §3.7 Intermediaries、§7.2 Host/`:authority`、§7.6.1 Connection（Hop-by-Hop 清洗）、§7.6.3 Via、§7.8 Upgrade、§17.2 中介安全风险 |
| `rfc9112-http11.txt` | RFC 9112: HTTP/1.1 | §6.1–§6.3 `Transfer-Encoding` 与 `Content-Length` 定界、§7.1 Chunked 编码、§8 不完整响应判定、§9 连接管理、§11.2 Request Smuggling |
| `rfc9113-http2.txt` | RFC 9113: HTTP/2 | §5.1–§5.2 流状态与两级流控、§6.4 `RST_STREAM`、§6.8 `GOAWAY`、§6.9 `WINDOW_UPDATE`、§8.2.2 禁用连接专属头、§8.6 禁止 `101 Upgrade`、§10.3 中介封装攻击 |
| `rfc6455-websocket.txt` | RFC 6455: The WebSocket Protocol | §4 Opening Handshake、§5.3 Client Masking、§5.5 Close/Ping/Pong 控制帧、§7 关闭握手与状态码（§7.4.1）、§10.2 Origin 防 CSWSH、§10.4 资源上限 |
| `rfc8441-ws-over-http2.txt` | RFC 8441: Bootstrapping WebSockets with HTTP/2 | §3 `SETTINGS_ENABLE_CONNECT_PROTOCOL`、§4–§5 Extended `CONNECT` 与 `:protocol: websocket`、§7 Intermediaries、§8 Security Considerations |
| `rfc7239-forwarded.txt` | RFC 7239: Forwarded HTTP Extension | §4–§5 `for`/`by`/`host`/`proto` 语法、§6 IPv6 引号与混淆标识、§7.1–§7.3 列表拼接与 `Via` 关系、§8.1–§8.2 可信性与防拓扑泄露 |
| `whatwg-sse.html` | HTML Living Standard — 9.2 Server-sent events | §9.2.3 Processing Model（含 `204` 停连）、§9.2.4 `Last-Event-ID`、§9.2.5–§9.2.6 流解析与不完整事件丢弃、`retry`、§9.2.7/§9.2.10 缓冲与 HTTP/2 建议 |
