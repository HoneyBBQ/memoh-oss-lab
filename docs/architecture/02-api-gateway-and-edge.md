# A2 · 边缘接入层、API 直连安全管线与专职网关

- **定位**：定义 Memoh Cloud 2.0 公网流量接入拓扑——通过 **外层 K8s Envoy Gateway（Gateway API）按域名直连统一无状态 `api` 服务**，在同一 Go 1.27 `net/http.ServeMux` 上由 **`kernel/httpkit` `EdgeMiddleware` 统一承接边缘安全与鉴权终结**、**`kernel/rpckit` 承载 95% 客户面与管理面 ConnectRPC 接口**、**`httpkit` 四类受控原语承载 5% 固定协议边缘 HTTP 端点**，仅对**不可信云沙箱预览（`sandbox-gateway`）**与**24 小时常驻反向设备隧道（`tunnel-gateway`）**保留专职数据面网关。
- **状态**：`Proposed Baseline`（Envoy 直连分流、端口物理隔离、`ConnectRPC + Connect-Web + httpkit` 统一协议栈（`A2-D1/D2`）与流式规范已锁定；剩余 **2 项工程选型 `A2-D3 ~ A2-D4`** 留给团队评审拍板）。
- **术语约定**：项目内统一使用 **团队（`Team` / `team_id`）** 作为隔离与限流归属根单元。本模块工程术语见 [架构术语词典](glossary.md)，身份与安全术语见 [IAM 术语词典](../domains/iam/glossary.md)。
- **关联纯技术标准**：[HTTP 代理与流式传输（SSE / WebSocket）](../standards/http-proxy-and-streaming/README.md) · [HTTP 限流、CORS 与边缘安全](../standards/http-rate-limiting-and-cors/README.md) · [API Key 设计规范](../standards/api-key-design/README.md) · [OWASP 会话安全](../standards/owasp-auth-session/README.md) · [SPIFFE & mTLS](../standards/spiffe-mtls/README.md)。

---

## 一、架构定位：Envoy 直连统一 `api` + 两个专职零数据库隔离网关

在 2.0 中，所有平台核心域与 Memoh 业务域同处单一仓库并合跑于统一无状态 **`api`** 服务（进程内共享单一 PostgreSQL 18 主 OLTP 库连接池 `*db.Pool` 及 `:8081` 可选隔离只读 `AdminROPool`），集群最外层由 **K8s Envoy Gateway** 承接公网入口。通用业务、管理与外部回调流量由 Envoy 直接按域名路由至 `api:8080` / `api:8081`（外层由 `kernel/httpkit` `EdgeMiddleware` 原地完成边缘防卫与鉴权终结，内层在同一 `net/http.ServeMux` 上由 `kernel/rpckit` 处理 95% ConnectRPC 请求、由 `httpkit` 四类受控原语处理 5% 边缘 HTTP 端点，零中间 Go 反代跳数），仅高危不可信沙箱内容与 24h 设备隧道保留独立专职网关：

```mermaid
flowchart TB
    subgraph Clients["外部调用方"]
        direction LR
        Web["客户 Web / Desktop / CLI / SDK"]
        Staff["内部职员管理台"]
        ExtHook["平台 PSP/邮件回调 & 外部 IM 回调"]
        SandboxUser["沙箱网页预览访问者"]
        PeerDev["用户电脑常驻守护进程"]
    end

    Envoy["Envoy Gateway（唯一公网 L4/L7 基础设施入口 · Gateway API HTTPRoute）\nTLS 终结 · cert-manager 泛域名证书 · 可信 XFF 重写 · IP 基础防洪 · 关闭 SSE 缓冲\n严格只允许路由至后端公网端口 :8080 / :8081（内网 :9090 RPC 物理不可达）"]

    subgraph DirectServices["Envoy 直连统一 API 与两个专职隔离网关"]
        direction LR
        API["api（全站统一无状态服务）\n:8080 主站客户域 ConnectRPC/ServerStream & 边缘回调/WS (*db.Pool / role_app_tenant)\n:8081 独立职员管理面 ConnectRPC（绑可选隔离只读 AdminROPool / role_admin_ro）\n(内置 httpkit EdgeMiddleware + rpckit)"]
        SandboxGW["sandbox-gateway（必须独立）\n*.<sandbox-root> 独立根域\n不可信沙箱代码隔离 · POST Handoff · 零 DB 凭据"]
        TunnelGW["tunnel-gateway（必须独立）\nconnect.<root> 24h 反向 yamux 长连\n慢速分批排空 · 零 DB 凭据"]
    end

    subgraph InternalOnly["纯内网算力与模型隔离舱（零公网暴露）"]
        direction LR
        LLMRelay["llm-relay（纯内网双池 · 零 DB 凭据）\n专供 api / 云沙箱调上游模型"]
        Runtime["Kibotos 云沙箱数据面"]
    end

    Web & Staff & ExtHook & SandboxUser & PeerDev --> Envoy
    Envoy -->|"app.<root> · hooks.<root> -> :8080\nadmin.<root> -> :8081"| API
    Envoy -->|"*.<sandbox-root>"| SandboxGW
    Envoy -->|"connect.<root>"| TunnelGW

    API --> LLMRelay
    LLMRelay & SandboxGW & TunnelGW <-->|"内网 ConnectRPC (:9090)"| API
    SandboxGW --> Runtime
```

### 五大公网域名信任面与后端承接矩阵（注：`llm-relay` 为纯内网服务，不对外暴露）

| 公网域名边界 | Envoy 转发目标 | 认证方式 | 为什么这样切分？ |
| --- | --- | --- | --- |
| **主站客户域（`app.<root>`）**<br>承载 Passkey [`rpID`](../domains/iam/glossary.md#rpid) | ConnectRPC 服务路径（`/<pkg>.v1.<Svc>/*`）及少量 `httpkit` 边缘端点（OAuth 回调 / Sandbox Handoff / WS）→ `api:8080` | 客户 `__Host-` Cookie、Desktop/CLI OAuth 2.1 Bearer、Team API Key、一次性 WS Ticket | Envoy 直达 `api:8080`，Connect Server Streaming / WS 连接开销减半；各 OLTP 域共享主库 `*db.Pool` 并通过 Go 窄接口零延迟交互 |
| **职员管理域（`admin.<root>`）**<br>独立域名 + 独立 Cookie | 管理面 ConnectRPC 服务路径（`/<pkg>.v1.<AdminSvc>/*`）及 OIDC 回调 → `api:8081` | 仅公司 Authentik OIDC 职员会话 / 离线 Break-Glass（可叠内网/VPN/Zero-Trust 策略） | 物理端口级隔离客户面与职员面，主站 `app.<root>` 在 Envoy 层永远不可达管理路由，且独立绑定跨队只读 `AdminROPool`（`role_admin_ro`） |
| **平台回调专属域（`hooks.<root>`）** | `/webhooks/v1/{provider}/{route_key}`（`httpkit.RegisterWebhook`）→ `api:8080`（受独立并发信号量 `max=64` 保护） | 第三方平台来源验签（Stripe / Airwallex / Alipay / Resend / AWS SES-SNS） | 平台金融/退信回调落 `Main DB` 分区 `wh_inbox_events` 即 `< 50ms` 回 ACK；高频 IM 渠道回调走独立路径进 `Redis Streams` 削峰后再落业务表，边缘信号量与队列互不抢占 |
| **独立沙箱根域（`*.<sandbox-root>`）** | **`sandbox-gateway`**（专职独立进程） | 一次性 [POST Handoff](glossary.md#preview-handoff) 换取的沙箱域隔离 Cookie / 短令牌 | 反代沙箱内**用户任意不可信代码**吐出的 HTML/JS 与大流量流，必须独立根域（防污染主站 `rpID`/Cookie）且物理阻断一切数据库与内网访问 |
| **常驻设备连接域（`connect.<root>`）** | **`tunnel-gateway`**（专职独立进程，见 [A7](07-persistent-device-connections.md)） | 独立机器凭证（Device Flow 签发，绑定 `tunnel:connect`） | 托管数万台客户端电脑 24h 有状态反向 `yamux` 隧道，发版需 10–30m 慢速排空，避免被每日高频发版的 `api` 连累重连 |

---

## 二、外层 Envoy Gateway 与内层 `kernel/httpkit` + `rpckit` 的严密安全分工

通过 **「Envoy L7 边界清洗 + `api` 三端口物理隔离 + `httpkit.EdgeMiddleware` 边缘防线 + `rpckit` 方法级完全中介」** 构建纵深防御：

| 防御层次 | 强制执行的硬性护栏 |
| --- | --- |
| **1. 外层 Envoy Gateway（基础设施边缘层）** | ① 终结 TLS 并管理 `cert-manager` 证书；② 按精确可信代理跳数重写 `X-Forwarded-For` / `X-Forwarded-Proto`，全量剥离客户端伪造的内部头与非法 [Hop-by-Hop 头](glossary.md#hop-by-hop-headers)；③ 配置 `ReadHeaderTimeout`（防 Slowloris）、IP 级基础防洪限流与流式路由 `disable_response_buffering`；④ **`HTTPRoute` 白名单硬锁仅转发 `api:8080`（及管理域 `api:8081`）**。 |
| **2. `api` 进程内三端口物理隔离（防内网 RPC 与管理面暴露）** | `cmd/api` 严格分离三个独立 `http.Server` 监听端口：<br>• **`:8080`（Public ConnectRPC / ServerStream / Edge HTTP / WS）**：强制包裹 `otelhttp.WithPublicEndpoint()`（阻断外部伪造 `traceparent` 劫持内部 TraceID，仅建 Span Link）与完整 `kernel/httpkit` `EdgeMiddleware` 防御链，数据库仅允许使用受 `FORCE RLS` 锁死的 `role_app_tenant`；<br>• **`:8081`（Admin ConnectRPC / Edge HTTP，仅 `admin.<root>` 可达）**：强制包裹 Authentik 职员会话校验、`rpckit` 管理面拦截器与 `AuditReceipt` 见证，跨队只读查询使用独立 `role_admin_ro` 池；<br>• **`:9090`（Internal ConnectRPC）**：Envoy 零路由暴露 + K8s `NetworkPolicy` 仅对集群内 `llm-relay`、`sandbox-gateway`、`tunnel-gateway` 放行，公网物理不可达。 |
| **3. `kernel/httpkit` 凭据终结与内存擦除（防日志/SSRF 泄密）** | 请求进入 `:8080` / `:8081` 后，由 `httpkit.EdgeMiddleware` 原地完成 **AuthN 终结**（Cookie / OAuth Bearer / API Key CRC32 预检 + Redis 热缓存查验），将身份还原为 Go `ctx` 中的不可变强类型 `authctx.AuthContext`，**随即当场执行 `r.Header.Del("Cookie")` 与 `r.Header.Del("Authorization")`**——确保后续所有 ConnectRPC Handler、边缘 HTTP 原语与异常日志钩子完全接触不到明文长期凭据！ |
| **4. `kernel/rpckit` 与 `httpkit` 完全中介 AuthZ 裁决** | 紧接 AuthN 之后，95% ConnectRPC 请求由 `rpckit.AuthInterceptor`（同时覆盖 Unary 与 Server/Bidi Streaming）对照 `.proto` 方法 `option (common.v1.method_auth)` 声明的 `plane` 与 `permission` 原地完成 **AuthZ 裁决**（5% 边缘 HTTP 端点则由 `httpkit` 注册原语编译期必填的 `Permission` 或 `SignatureVerifier` 守卫），通过后将已验签 `team_id` 交由 `Main DB` 的 `WithinTeamTx`（`db.TeamTransactor`）驱动 PG 18 `FORCE RLS`；同进程内的平台域与 Agent 业务域直接调构造函数显式注入的 `public/` 窄接口，零跨进程 RPC 损耗。 |

---

## 三、原生直出流式（SSE / WebSocket）与专职网关透明桥接规范

标准依据见 [HTTP 代理与流式传输](../standards/http-proxy-and-streaming/README.md)，工程实践参考 `Kibotos 调研`。

### 1. 服务端单向流（`api` Connect Server Streaming & `llm-relay` 原生 SSE）四条硬规范
1. **一等帧级流与数据面 `ReverseProxy{Rewrite}`**：主站与管理台单向流（如 Memoh AI 对话、异步进度）统一通过 `ConnectRPC Server Streaming` 直接向 Envoy 输出长度前缀帧流（`oneof` 判别联合载荷，零中间 Go 反代缓冲）；`llm-relay` 兼容 OpenAI/Anthropic SDK 的原生 `text/event-stream` 则经 `httpkit.RegisterRawHTTP` 自动下发 `Cache-Control: no-cache, no-transform` 与 `X-Accel-Buffering: no` 并逐事件 `Flush`；`sandbox-gateway` 与 `llm-relay` 等确需反向代理的数据面统一使用 Go 1.26+ `httputil.ReverseProxy{Rewrite: ...}`（废弃旧 `Director`）。
2. **[严禁“截断假 200”](glossary.md#sse-truncated-200)**：Connect Server Streaming 中途发生上游模型断流或余额耗尽时，服务端直接在流尾 EndStream 帧写入结构化 `common.v1.ErrorDetail`，前端 SDK 精确捕获错误码而非误判正常结束；对于 `llm-relay` 等原生 SSE 端点，已发出 `200 OK` 流头后若上游异常断开，严禁静默正常关闭响应流，必须触发 `panic(http.ErrAbortHandler)` 强制中断底层分块传输，确保客户端触发 `onerror` 感知异常。
3. **断线续传支持**：Connect 流请求消息携带 `resume_cursor` / `after_sequence`（原生 SSE 端点读取 `Last-Event-ID` 请求头），支持有状态执行流从断点恢复。
4. **周期性心跳保活**：模型长考无增量输出时，每 15–30 秒下发类型化 `Heartbeat` 流帧（原生 SSE 下发 `: keepalive\n\n` 注释心跳），穿透公网 LB 与 NAT 空闲回收。

### 2. HTTP/1.1 全双工与 WebSocket 安全生命周期
1. **防 HTTP/1.1 双向流死锁**：对双向流或边读边写接口显式调用 `http.ResponseController.EnableFullDuplex()`。
2. **防跨站劫持（[CSWSH](glossary.md#cswsh)）与一次性短命 Ticket**：
   * Go 标准库 `net/http.CrossOriginProtection.Check` 对 `GET`/`HEAD`/`OPTIONS` 直接返回 `nil` 放行，而 WebSocket 握手恰为 **`GET` + `Upgrade: websocket`**，**不会被 `CrossOriginProtection` 自动拦截**！
   * 因此 `kernel/httpkit` WebSocket 升级辅助器必须单独强制校验 **`Origin` 精确白名单 + `Sec-Fetch-Site`**，并统一采用**短命一次性 WS Ticket**（先调受 CSRF 保护的 ConnectRPC 方法换取秒级单次票据，用完即焚，严禁在 WS URL Query 拼接长期 API Key 或会话 Token）。
3. **`sandbox-gateway` 连接接管与优雅半关闭**：`Hijack()` 接管沙箱 WebSocket / 端口转发连接后，正确处理对端半关闭信号，强制启用 Ping/Pong 心跳与单帧体积上限（防 OOM）。

### 3. 长连接四维资源预算（防慢速连接与僵尸流）
所有挂在 `api`、`sandbox-gateway` 与 `tunnel-gateway` 上的长连接均受四维硬上限保护：
* **双向空闲超时（Idle Timeout）**：如 15 分钟无收发自动回收（原子时间戳驱动，避免每包重建定时器）；
* **单连接最大存续时长（Max Duration）**：如 24 小时强制平滑重连，防陈旧权限或僵尸连接永久驻留；
* **单流累计字节上限（Bounded Stream）**：`sandbox-gateway` 对开放预览流设单流总量上限（如 16 GiB），防单流打满出口带宽；
* **请求头/体尺寸与头数量上限**：`kernel/httpkit` 统一包裹 `http.MaxBytesHandler`（大文件上传一律走对象存储预签名直传）、`MaxHeaderBytes`、Go 1.27 **`http.Server.MaxHeaderValueCount`**（防请求头数量泛洪）与 `ReadHeaderTimeout`。

---

## 四、边缘安全护栏：抗放大漏斗、双维限流与浏览器隔离

标准依据详见 [HTTP 限流、CORS 与边缘安全](../standards/http-rate-limiting-and-cors/README.md)。

### 1. 五级防缓存穿透与抗放大漏斗（内置于 `kernel/authctx`、`domains/webhook` 与 `sandbox-gateway`）
针对外部 API Key、Webhook `route_key` 与公开沙箱预览子域，防止高频随机串穿透打垮 Redis / PostgreSQL：

```mermaid
flowchart LR
    Req["公网请求\n(API Key / route_key / 预览子域)"] --> S1["1. 本地零回源预检\n格式 + CRC32 / HMAC\n不合法数十纳秒直接 401/404"]
    S1 --> S2["2. 独立 Miss 负缓存\n短 TTL 隔离未知串\n不污染正常热缓存"]
    S2 --> S3["3. Singleflight 合并\n同 Key 并发只回源 1 次"]
    S3 --> S4["4. 冷读并发信号量\n限制最大回源并发数"]
    S4 --> S5["5. Redis 热缓存 + 实时吊销\n短 TTL + Pub/Sub 秒级失效"]
```

* 本地预检与独立负缓存原理见 [IAM 词典 · 本地零回源预检](../domains/iam/glossary.md#local-precheck)，合并回源与信号量见 [架构词典 · Singleflight 与冷读限流](glossary.md#singleflight-cold-read)。

### 2. 双维限流模型与标准响应码
* **[速率限流（Token Bucket / GCRA）+ 并发槽位预算（Concurrency Slots）](glossary.md#gcra-concurrency-slots)**：
  * 短平快 Unary RPC 与边缘 HTTP 接口在 `httpkit` / `rpckit` 中按 **IP / Team / API Key / 方法档位** 走 Redis GCRA 速率限流；
  * 长连接（`api` AI 对话 ServerStream/WS、`sandbox-gateway` 沙箱预览）额外叠加 **三级并发槽位预算**（单资源/单预览 → 单团队 → 实例全局），防止少数团队挂满整组 Pod 连接槽。
* **状态码语义严格区分**：单客户端/单团队超配额返 **`429 Too Many Requests` / Connect `ResourceExhausted`**（附 `Retry-After`、`RateLimit` 头或 `ErrorDetail.retry_after`）；实例自身触发全局并发天花板或下游熔断返 **`503 Service Unavailable` / Connect `Unavailable`**。

### 3. 浏览器边界：CORS、Fetch Metadata 与跨根域交接
* **[严格 CORS 与 Fetch Metadata 防护](glossary.md#cors-fetch-metadata)**：
  * `kernel/httpkit` 内置 ~40 行精准白名单 CORS 中间件（`Vary: Origin`，严禁带凭据时通配 `*` 或盲目反射 `Origin`，零 `rs/cors` 依赖）；
  * 所有带主站/管理台 Cookie 的非只读请求直接启用 Go 1.25+ 标准库 **`net/http.CrossOriginProtection`**（即使同时带了 `Authorization` 头，只要请求携带认证 Cookie 仍强制校验，防双凭证绕过）；
  * 桌面端统一走 [OAuth 2.1 PKCE](../domains/iam/glossary.md#pkce-device-flow) Bearer Token（零浏览器 Cookie），彻底取消 1.0 Electron User-Agent CSRF 特例。
* **统一安全响应头与沙箱防枚举**：
  * `httpkit` 默认下发 `Strict-Transport-Security`、`X-Content-Type-Options: nosniff`、`Referrer-Policy: strict-origin-when-cross-origin`、`Cross-Origin-Opener-Policy`；
  * `sandbox-gateway` 对未注册子域、已过期预览、已删团队及无权访问恒定返回 `404`，并通过一次性 [POST Handoff](glossary.md#preview-handoff)（`api` 签发短命 `code` → 自动 POST 表单交接 `sandbox-gateway` 种沙箱域 Cookie）杜绝 URL Query 泄密。

---

## 五、`kernel/httpkit` + `kernel/rpckit` 同 `ServeMux` 管线与边缘原语契约

### 1. 固定洋葱编织顺序（写死在 `kernel/httpkit` 与 `kernel/rpckit`，杜绝人为配反顺序）
`cmd/api` 启动公网 `:8080` 与管理面 `:8081` HTTP Server 时，在同一个标准库 `net/http.ServeMux` 外层强制包裹 `otelhttp.NewHandler(..., otelhttp.WithPublicEndpoint())` 与 `httpkit.EdgeMiddleware`：
`otelhttp (WithPublicEndpoint) + WideEvent` → `Recover + MaxBytesHandler + MaxHeaderValueCount` → `剥离不可信内部头` → `安全响应头 + 精准 CORS` → `RateLimit / 并发槽位` → `CrossOriginProtection CSRF` → `AuthN 终结 + Header.Del("Cookie"/"Authorization")` → `ServeMux 路由匹配（未命中 Fail-Closed 404）` → 分流进入：
* **95% ConnectRPC 服务路由**：`rpckit.AuthInterceptor`（同时覆盖 Unary 与 Streaming，核验 `.proto` `common.v1.method_auth` 平面、权限与管理面写审计）→ `ConnectRPC Handler`；
* **5% 固定协议边缘 HTTP 路由**：`httpkit` 四类强封装原语自带的签名校验器 / 权限守卫 / Open-Redirect 白名单拦截器 → `Edge Handler`。

### 2. 零网关改动扩接口：Envoy 极简 4 条域名路由规则
运维侧 K8s `HTTPRoute` 仅维护 **4 条静态域名规则**，平台域与 Memoh 业务域日常新增任意数量 ConnectRPC 服务或边缘路由时，Envoy 配置 **100% 零改动**：
1. `app.<root>`（含业务 ConnectRPC 与 IM 回调前缀）→ `api:8080`
2. `admin.<root>` → `api:8081`
3. `hooks.<root>` → `api:8080`
4. `*.<sandbox-root>` → `sandbox-gateway` · `connect.<root>` → `tunnel-gateway`

### 3. 95% ConnectRPC 方法注解 + 5% `httpkit` 四类强封装边缘原语（严禁裸 `mux.HandleFunc`）
业务域与各专职网关严禁裸调 `mux.Handle` / `mux.HandleFunc` 挂载无护栏路由，所有入口收敛为两套强制约束机制：
1. **95% 客户面 / 管理面 / 内网接口（`rpckit.ServiceRegistrar` + `common.v1.method_auth`）**：
   * 在 `.proto` 方法上显式标注 `option (common.v1.method_auth) = { plane: ..., permission: "..." }`（公开方法须显式声明公开策略，管理面写方法必填审计动作），经 `rpckit.ServiceRegistrar` 挂载至 `ServeMux`，并由 `bootstrap_test.go` 离线 100% 扫描校验零遗漏。
2. **5% 非 RPC 固定协议边缘 HTTP 端点（`kernel/httpkit` 四大原语）**：
   * **`httpkit.RegisterWebhook`**：专用于入站第三方回调（PSP 支付回调、邮件退信、外部 IM Webhook），内置有界请求体读取（防超大载荷打爆内存）并将 **`SignatureVerifier`** 设为编译期必填参数；
   * **`httpkit.RegisterRedirect`**：专用于浏览器 OAuth/OIDC 登录回调与云沙箱 `POST Handoff` 重定向，将 **`authctx.Permission`** 设为编译期必填参数，并内置 **Open-Redirect 白名单防护**（硬性拒绝 `//evil.com` 协议相对路径及未在白名单内的外部 Host）；
   * **`httpkit.RegisterRawHTTP`**：专用于原生流式兼容协议（如 `llm-relay` 暴露的 OpenAI / Anthropic 兼容 REST+SSE 端点），将 **`authctx.Permission`** 设为编译期必填参数；
   * **`httpkit.RegisterProbes`**：统一挂载 `/healthz`（纯进程存活，零外部依赖 IO）与 `/readyz`（优雅排空状态位 + 有界超时依赖探活）。

---

## 六、留给团队评审拍板的 A2 决策清单（A2-D1 ~ A2-D4）

以下 4 项边缘与接入层选型中 `A2-D1/D2` 已锁定，`A2-D3 ~ A2-D4` 留待团队评审会共同拍板并沉淀为 [ADR](../adr/README.md)：

| 编号 | 待拍板议题 | 备选方案与核心权衡 | 推荐倾向 |
| --- | --- | --- | --- |
| **A2-D1** | **职员管理面（`admin.<root>`）的端口与连接池隔离形态？** | **A. `cmd/api` 独立监听 `:8081` 管理端口 + 独立只读 `role_admin_ro` 连接池**（Envoy 仅将 `admin.<root>` 路由至 `:8081`，不额外增加服务数量，主站 `:8080` 物理不可达且保持零 `role_system_ro` 权限）<br>**B. 单独拆出独立管理台二进制进程**：CPU/内存完全独立，但多维护 1 套服务 Deployment | **直接锁定 A（`api:8081` 双端口双连接池，保持 5 核心服务精简终态）**，备选 B 列出供团队对照参考 |
| **A2-D2** | **公网 API 协议与前端 SDK 契约形态？** | **A. 全站统一 `ConnectRPC v2 + Protobuf + Buf`（覆盖 `:8080` 客户面、`:8081` 管理面与 `:9090` 内网）+ 前端 `@connectrpc/connect-web` v2 / `@connectrpc/connect-query` v2 生成 TS SDK + `kernel/httpkit` 四类边缘原语（承接 5% Webhook / OAuth 重定向 / `llm-relay` 原生流 / Probes）**：单一契约真源根除双 IDL 分裂，原生支持 `oneof` 帧级 Server Streaming 与流尾结构化 `ErrorDetail`<br>**B. 对外 REST/OpenAPI 3.1（如代码优先 OpenAPI REST 框架 + `@hey-api/openapi-ts`），内部跨进程 `:9090` 另用 ConnectRPC v2**：需并行维护两套契约与两套代码生成链 | **直接锁定 A（`ConnectRPC + Proto + Connect-Web` 统一协议栈 + `httpkit` 边缘原语）**，备选 B 保留对照（详见 [A0 技术选型总览](00-overview-repo-and-tech-stack.md)） |
| **A2-D3** | **分布式限流的底层执行策略？** | **A. `kernel/httpkit` 基于 Redis 原子 Lua（GCRA）做 Team/Key 全局控频 + 实例本地内存限流兜底**（Redis 抖动时认证敏感路由 Fail-Closed，普通读降级本地令牌桶）<br>**B. 仅认证/计费高敏路由走 Redis，常规路由按 API 副本数本地均分限流** | 偏向 **A**（会话鉴权本身已连 Redis，直接复用零新增组件；极高频流式路径可按路由配置本地令牌桶） |
| **A2-D4** | **独立根域名矩阵与公网 Envoy 缓冲/超时基线？** | 需由基建与安全团队一次性锁定：① 主站根域（绑定 Passkey `rpID`）、② 管理台独立域名、③ `hooks.<root>` 回调域、④ `sandbox-gateway` **独立根域**及泛域名证书自动化（`cert-manager` DNS-01）、⑤ 前置 CDN/Envoy 关闭 SSE 响应缓冲及匹配长连接超时 | 必须在 2.0 首次公测前定案并写入环境清单（主站 `rpID` 根域与沙箱根域拆分不可逆） |
