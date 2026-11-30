# 全局架构术语词典（Architecture Glossary）

> **归属范围**：仅收录 **平台底座与全局大架构（A0–A7）** 公共工程术语，随架构文档演进增量补充。各业务领域专属术语按需归口在各自 `domains/<domain>/glossary.md`（如 [IAM 术语词典](../domains/iam/glossary.md)），跨处引用直接走锚点链接，绝不重复拷贝。  
> 每条固定三段：**一句话人话** / **例子或反例** / **延伸阅读**。

---

## 一、模块组装与服务边界（A0 / A1）

<a id="explicit-di-wiring"></a>
### 包级显式构造与平铺组装（Explicit Constructor Wiring）
- **一句话人话**：不搞任何基于 `reflect` 查字典的 DI 容器或插件注册表——每个业务域只暴露一个普通的 `domain.New(pool, depA, depB)` 构造函数，在顶层 `internal/bootstrap/` 里用 60 行普通顺序 Go 代码从上往下组装。
- **为什么优于反射容器（`Provide/Require`）与 `google/wire`**：反射 Service Locator 会把“少传依赖、类型错配、循环引用”这种 `go build` 0.1 秒就能报出的编译期错误推迟到运行期崩溃，还废掉 IDE 的跳转导航；每个域把内部 `store + service` 封装在自己的 `New()` 里后，十几个域在顶层平铺组装仅需一屏代码，直观、零魔法且 100% 编译期安全。
- **延伸阅读**：[A0 整体架构与技术选型](00-overview-repo-and-tech-stack.md) · [A1 模块边界与接入模板](01-platform-kernel-and-domain-template.md)

<a id="modular-monolith"></a>
### Modular Monolith（模块化单体）与多二进制装配
- **一句话人话**：写代码时把所有业务领域放在编译期严格隔离的统一模块体系里（零微服务胶水代码），部署时只按**安全攻击面与连接生命周期**切分为极少数核心进程（统一无状态 `api`、统一后台 `worker`，以及零数据库凭据的 `llm-relay` / `sandbox-gateway` / `tunnel-gateway`）。
- **例子**：平台域与 Agent 业务域同跑在 `api` 内走零延迟内存窄接口调用，共享单一主 OLTP 库 `*db.Pool` 并靠 `internal/store/` 表前缀软隔离 + 全量 `FORCE RLS` 守住数据边界；而高危不可信的云沙箱预览（`sandbox-gateway`）和 24h 常驻设备连接（`tunnel-gateway`）物理拆开，兼顾单体开发效率与核心安全边界。
- **延伸阅读**：[A1 平台内核与接入模板](01-platform-kernel-and-domain-template.md)

<a id="outbox-inbox"></a>
### Transactional Outbox 与幂等 Inbox
- **一句话人话**：**Outbox** 指发消息时先跟业务数据在**同一个数据库事务**里落盘（如写不可变事件表 `sys_domain_events` + 同事务 `river.InsertTx` 扇出作业），再由后台异步投递，彻底杜绝“业务落库成功但发 MQ 失败丢事件”；**幂等 Inbox**（`event_inbox`）是消费端记下已处理过的 `event_id`，同一条消息重试十次也只生效一次。
- **反例**：删掉团队的业务事务提交了，接着调消息队列时进程刚好重启——没有事务型落盘的话，下游 Bot 和云沙箱永远收不到清理通知，变成孤儿资源一直扣钱。
- **延伸阅读**：[A1 平台内核与接入模板](01-platform-kernel-and-domain-template.md) · [A4 RPC 与异步作业](04-rpc-events-and-async.md)

<a id="pg-search-path"></a>
### Go `Store` 表前缀软隔离与无跨领域外键（vs 多 Schema `search_path`）
- **一句话人话**：在单一主 OLTP 库（`Main DB`）的单 Schema 内，要求每个领域只能在自身 `internal/store/` 目录里访问本域专属前缀表（`iam_*`、`audit_*`、`bill_*`、`wh_*`、`notif_*`、`llm_*`、`agt_*` 等），并由 CI 机器门禁严禁跨领域 SQL `JOIN` 与跨领域 SQL `FOREIGN KEY`（`REFERENCES <other_domain>_*`）。
- **好处**：既避免了多 Schema `search_path` 与 PgBouncer Transaction Pooling 的摩擦、消除了根表 `iam_teams` 父行 `FOR KEY SHARE` / `MultiXact ID` 锁争用，又保证将来任一高吞吐域流量暴涨时可通过逻辑复制**零 SQL 重写**拆出独立物理库。
- **延伸阅读**：[A1 平台内核与接入模板](01-platform-kernel-and-domain-template.md) · [A3 数据与存储层](03-team-isolation-and-data-layer.md)

<a id="ast-boundary-gate"></a>
### AST 静态边界门禁
- **一句话人话**：在 CI 自动化检查阶段解析 Go 源代码的抽象语法树（AST），用机器规则强行拦截越界行为——比如业务域偷导了另一个域的 `internal/` 包，或 Service 层直接操作了原始数据库事务，PR 直接红灯合不进去。
- **原因**：靠文档写“请不要跨模块耦合”半年后一定烂尾，靠 CI 机器检查能把架构边界长期焊死（Kibotos 生产仓用 `policy/boundaries.json` + `tools/boundarycheck` 验证过极有效）。
- **延伸阅读**：`Kibotos 生产架构调研` · [A1 平台内核与接入模板](01-platform-kernel-and-domain-template.md)

<a id="connectrpc"></a>
### ConnectRPC v2
- **一句话人话**：Buf 团队推出的现代 RPC 框架，直接建立在 Go 标准库 `net/http.ServeMux` 之上——写一份 Protobuf 接口定义，就能**同时驱动浏览器标准 HTTP/1.1 JSON/Proto 调用（`Connect-Web`）、帧级 Server Streaming 流式输出以及内网标准 gRPC/H2C 调用**，全站客户面（`:8080`）、管理面（`:8081`）与内网跨进程调用（`:9090`）彻底统一契约真源，不需要额外架设 gRPC-Gateway 二次转换层。
- **对比**：相比 Kratos v2 或对外 REST + 对内 gRPC 双栈，直接贴合标准库 `net/http`、原生生成 `@connectrpc/connect-web` + `@connectrpc/connect-query` 前端 SDK，并由 `kernel/rpckit` 统一执行 `common.v1.method_auth` 拦截与 `ErrorDetail` 映射。
- **延伸阅读**：`Kibotos 生产架构调研` · [A1 平台内核与接入模板](01-platform-kernel-and-domain-template.md) · [A2 边缘接入层](02-api-gateway-and-edge.md)

---

## 二、边缘接入层与流式代理（A2）

<a id="hop-by-hop-headers"></a>
### Hop-by-Hop 请求头与边界头剥离
- **一句话人话**：HTTP 里有些头只对“相邻两跳连接”有效（如 `Connection`、`Keep-Alive`、`Transfer-Encoding`、`TE`、`Upgrade`），叫 **Hop-by-Hop 头**，代理不能原样透传给后端；同时客户端可以随便伪造 `X-Forwarded-For` 或内部身份头，边缘网关必须在入口全量清洗剥离再重写。
- **反例**：如果网关没剥离外部传入的 `X-Forwarded-For` 或自定义内部头，攻击者在请求里自己塞个 `X-Forwarded-For: 127.0.0.1` 就能绕过按 IP 限流，甚至伪造内部调用身份。
- **延伸阅读**：[HTTP 代理与流式传输](../standards/http-proxy-and-streaming/README.md) · [A2 边缘接入层](02-api-gateway-and-edge.md)

<a id="sse-truncated-200"></a>
### 流式防缓冲与防“截断假 200”（Connect ServerStream & 原生 SSE）
- **一句话人话**：AI 对话逐字输出时，代理必须立刻关掉缓冲逐帧冲刷出去；对于主站/管理台的 **Connect Server Streaming**，中途报错直接在流尾 EndStream 帧写入结构化 `ErrorDetail`；对于 `llm-relay` 兼容外部 SDK 的原生 **SSE（Server-Sent Events）**，一旦上游回答到一半崩溃断流，必须**强行掐断底层 TCP 连接**，绝不能顺手正常结束响应。
- **反例**：裸 HTTP SSE 的响应头 `200 OK` 在吐第一个字时就已经发给客户端了；如果上游回答一半突然报错，代理层若只是“安静地不再写数据并返回正常 EOF”，调用方会误以为“模型回答完整结束了（200 OK）”，看到莫名被腰斩的半句话。Connect Server Streaming 从帧协议层带流尾错误包根治该问题，原生 SSE 则通过 Go `panic(http.ErrAbortHandler)` 强行断链让客户端立刻感知异常。
- **延伸阅读**：[HTTP 代理与流式传输](../standards/http-proxy-and-streaming/README.md) · `Kibotos 调研`

<a id="cswsh"></a>
### CSWSH（跨站 WebSocket 劫持）与一次性 WS Ticket
- **一句话人话**：浏览器的跨站拦截（CORS）**管不住 WebSocket 握手**——如果 WebSocket 只靠 Cookie 鉴权且不校验 `Origin`，用户点开恶意网页时，恶意 JS 可以直接静默连上你的 WebSocket 并读写双向消息，这就是 **CSWSH**。
- **防线**：① 网关把 `GET + Upgrade: websocket` 当作高危写请求，严格校验 `Origin` 白名单；② 建连前先通过受 CSRF 保护的 POST 接口换取一张**几秒过期的单次 Ticket**，连上即作废，绝不在 URL Query 暴露长期 Cookie 或 API Key。
- **延伸阅读**：[HTTP 代理与流式传输](../standards/http-proxy-and-streaming/README.md) · [OWASP 会话安全](../standards/owasp-auth-session/README.md)

<a id="preview-handoff"></a>
### 跨根域沙箱安全交接（POST Handoff）
- **一句话人话**：主站（`app.example.com`）与云沙箱网关（`sandbox-gateway`，`*.sandbox-root.app`）分属不同根域，主站 Cookie 不会自动带给沙箱域；打开受保护预览或暴露端口时，主站先签发一个极短命的一次性 `code`，通过一个极简自动提交的 **POST 表单页** 交给 `sandbox-gateway`，核销 `code` 后种下仅限该沙箱域的 `__Host-` Cookie。
- **为什么不用 URL Query 传 Token**：如果直接跳转 `https://xxx.sandbox-root.app/?token=...`，Token 会永久残留在浏览器历史记录、代理日志、甚至沙箱网页里加载外部图片时的 `Referer` 请求头里导致泄露；POST Handoff 彻底规避 URL 泄露。
- **延伸阅读**：[A2 边缘接入层](02-api-gateway-and-edge.md) · [OWASP 会话安全](../standards/owasp-auth-session/README.md)

<a id="gcra-concurrency-slots"></a>
### 速率限流（Token Bucket / GCRA）vs 并发槽位预算
- **一句话人话**：**速率限流**限制“每秒最多来多少次请求”（Token Bucket 令牌桶 / GCRA 通用信元速率算法，适合短平快 API）；**并发槽位预算（Concurrency Slots）**限制“同一时刻最多同时挂着多少条活连接”（专治 AI 对话 SSE、WebSocket、沙箱预览这种一挂就是几十分钟的长连接）。
- **反例**：只限“每秒 10 次请求”挡不住长连接攻击——攻击者每秒只建 10 条永不断开的 SSE 流，1 分钟就能挂满 600 条长连接把网关内存和后端连接池吃光；必须叠加「单预览 / 单团队 / 全局」三级并发槽位天花板。
- **延伸阅读**：[HTTP 限流、CORS 与边缘安全](../standards/http-rate-limiting-and-cors/README.md) · [A2 边缘接入层](02-api-gateway-and-edge.md)

<a id="singleflight-cold-read"></a>
### Singleflight 合并回源与冷读并发信号量
- **一句话人话**：**Singleflight** 指同一个 Key 缓存刚过期瞬间涌来 500 个并发请求时，网关只放 **1 个请求** 去查后端，其余 499 个在内存里共享这 1 次查询结果；**冷读并发信号量（Cold-Read Semaphore）** 则限制网关同时最多只能有多少个**不同**的未命中 Key 并发回源，防止突刺打穿数据库。
- **场景**：某个大客户的缓存正好到期，瞬间上千个并发请求砸向网关；没有 Singleflight 和冷读信号量的话，这上千个请求会同时击穿打到上游 IAM 和数据库造成雪崩。
- **延伸阅读**：[HTTP 限流、CORS 与边缘安全](../standards/http-rate-limiting-and-cors/README.md) · `Kibotos 调研`

<a id="cors-fetch-metadata"></a>
### 严格 CORS 白名单与 Fetch Metadata（`Sec-Fetch-*`）
- **一句话人话**：**CORS** 决定哪些外部域名网页能读取你的 API 响应；**Fetch Metadata（`Sec-Fetch-Site` / `Sec-Fetch-Mode` / `Sec-Fetch-Dest`）**是现代浏览器自动附加、网页 JS **绝对无法伪造**的请求头，直接告诉服务端“这笔请求是同源发起（`same-origin`）还是恶意跨站偷偷发来的（`cross-site`）”。
- **反例**：有些后端图省事把请求里的 `Origin` 原样反射进 `Access-Control-Allow-Origin` 又开启 `Access-Control-Allow-Credentials: true`，等价于把登录态接口向全互联网所有钓鱼网站敞开大门；正确做法是精确白名单校验 `Origin` + 写请求强验 `Sec-Fetch-Site: same-origin`。
- **延伸阅读**：[HTTP 限流、CORS 与边缘安全](../standards/http-rate-limiting-and-cors/README.md) · [A2 边缘接入层](02-api-gateway-and-edge.md)

---

## 三、多团队数据隔离、迁移与存储层（A3）

<a id="pg-rls"></a>
### PostgreSQL RLS（行级安全策略）与 `set_config` / `SET LOCAL ROLE`
- **一句话人话**：RLS（Row-Level Security）是 PostgreSQL 内核自带的“行级门禁”——给每张团队表挂一条策略，每次事务开始由内核执行 `SELECT set_config('app.team_id', $1, true)`，数据库自己只允许读写匹配这个 `team_id` 的行；极少数跨团队只读扫描则在只读事务内通过 `SET LOCAL ROLE role_system_ro`（`NOLOGIN` + `INHERIT FALSE`）按白名单策略放行，全程**全库零 `BYPASSRLS`**。
- **反例与红线**：哪怕业务 SQL 不小心漏写了 `WHERE team_id = $1`，数据库也会直接拦住不吐别人团队的数据。三个必守红线：① 任何应用登录角色绝不能拥有 `SUPERUSER` 或 `BYPASSRLS`；② 必须开 `FORCE ROW LEVEL SECURITY`；③ 必须用事务局部生效的 `set_config(..., true)` / `SET LOCAL ROLE`（事务结束自动复位），绝不能用污染连接池的 Session 级 `SET`。
- **延伸阅读**：[PostgreSQL 隔离与迁移标准](../standards/postgres-multi-tenancy-and-migrations/README.md) · [A3 数据与存储层](03-team-isolation-and-data-layer.md)

<a id="pgbouncer-transaction-pooling"></a>
### PgBouncer Transaction Pooling（事务级连接池）
- **一句话人话**：站在应用和 PostgreSQL 中间的轻量连接复用代理——业务 Pod 扩到 30 个、开几百条逻辑连接时，PgBouncer 把它们复用到后端几十条真实的 PG 物理连接上，每次事务执行完立刻把物理连接归还给下一个请求用。
- **注意点**：正因为同一条物理连接会轮流服务不同请求的事务，应用代码**绝对不能依赖跨事务的 Session 级状态**（例如连上后执行一次 `SET search_path` 或建会话级临时表），否则下一个事务会继承上一个请求的脏状态。
- **延伸阅读**：[PostgreSQL 隔离与迁移标准](../standards/postgres-multi-tenancy-and-migrations/README.md) · [A3 数据与存储层](03-team-isolation-and-data-layer.md)

<a id="expand-and-contract"></a>
### Expand-and-Contract（先扩后缩零停机迁移）
- **一句话人话**：不停服改数据库表结构的两阶段标准做法——先 **Expand（只加不删）** 保证老代码和新代码能同时正常运行，等线上所有旧 Pod 全部滚动下线后，下一个版本再 **Contract（安全清理旧列/旧约束）**。
- **反例**：如果在滚动发布时直接 `ALTER TABLE ... RENAME COLUMN` 或 `DROP COLUMN`，正在运行的老版本 Pod 会瞬间全部 SQL 报错 500；即便紧急回滚应用，数据库删掉的列也回不来。
- **延伸阅读**：[PostgreSQL 隔离与迁移标准](../standards/postgres-multi-tenancy-and-migrations/README.md) · [A3 数据与存储层](03-team-isolation-and-data-layer.md)

<a id="uuidv7"></a>
### UUIDv7（时间有序全局唯一主键）
- **一句话人话**：IETF `RFC 9562` 定义的新一代标准 UUID——前 48 位是毫秒级时间戳、后 74 位是高熵随机数，既像 UUIDv4 一样全局唯一且无法被猜出业务量，又像自增 ID 一样按时间顺序递增。
- **为什么在 PostgreSQL 里明显优于 UUIDv4**：完全随机的 UUIDv4 每次插入都会随机扎进 B-Tree 索引的任意叶子节点，导致频繁页分裂、索引膨胀和内存缓存命中率暴跌；UUIDv7 顺序追加写入索引尾部，写入吞吐和索引紧凑度好得多。
- **延伸阅读**：[HTTP 写幂等与 UUIDv7 标准](../standards/http-idempotency-and-identifiers/README.md) · [A3 数据与存储层](03-team-isolation-and-data-layer.md)

<a id="idempotency-key"></a>
### `Idempotency-Key` 写幂等与请求指纹
- **一句话人话**：客户端在发重要写请求（如充值、建队、创建订阅）时附带一个唯一 `Idempotency-Key` 头——就算网络超时重发了 3 次，服务端认出同一个 Key 只执行 1 次并直接返回第一次的结果，绝不重复扣款或建出 3 个团队。
- **为什么还要比对请求指纹（Request Fingerprint）**：防止客户端写出 Bug——拿上次已经用过的同一个 `Idempotency-Key`，却换了完全不同的请求参数（比如把金额从 10 元改成了 100 元）；服务端对比参数 SHA-256 指纹不一致时直接报错 `422` 拒绝，绝不静默返回旧结果骗过调用方。
- **延伸阅读**：[HTTP 写幂等与 UUIDv7 标准](../standards/http-idempotency-and-identifiers/README.md) · [A3 数据与存储层](03-team-isolation-and-data-layer.md)

<a id="opaque-tx-token"></a>
### 不透明事务令牌（Opaque `db.Tx` Token）与禁用 `ctx` 隐式事务
- **一句话人话**：Service 层需要把多个 Store 写入、Outbox 事件与 River 作业放进同一个数据库事务时，不把 `pgx.Tx` 藏进 `context.Context` 偷偷传递，也不把 `pgx` 暴露给 Service，而是显式传递一个没有任何 `Exec`/`Query`/`Commit` 方法的非泛型“信封令牌”（团队 RLS 令牌 `db.Tx` / `db.ReadTx` / `db.Reader`，全局非 RLS 句柄 `db.GlobalTx` / `db.GlobalReader` / `db.GlobalExec`），只有 `internal/store/` 和 `kernel/` 能通过受限包 `kernel/db/raw` 拆开它执行 SQL。
- **反例与收益**：如果把事务藏进 `ctx`，很容易发生只读事务误吞写操作、`FOR UPDATE` 静默自动提交、`errgroup` 并发共用单连接报 `conn busy` 以及单测假绿；改用显式不透明令牌后，`db.ReadTx` 误调写方法、全局句柄与团队 RLS 令牌混传、裸 `*db.Pool` 直查 `FORCE RLS` 表全部在 **Go 编译期直接报错**。
- **延伸阅读**：[A1 平台内核与接入模板](01-platform-kernel-and-domain-template.md) · [A3 数据与存储层](03-team-isolation-and-data-layer.md)

---

## 四、内部 RPC、领域事件与异步作业（A4）

<a id="river-tx-queue"></a>
### River 事务型队列（`InsertTx`）与 `SKIP LOCKED`
- **一句话人话**：River 是跑在 PostgreSQL 上的 Go 后台任务队列——`InsertTx` 能把“改业务表”和“塞后台任务”放进**同一个数据库事务**里原子提交，天然免双写；Worker 拉取任务时用 PG 原生 `SELECT ... FOR UPDATE SKIP LOCKED` 跳过别人正在处理的任务，多副本并发消费互不阻塞、绝不抢重。
- **适用边界**：点对点后台任务（发邮件、重试 Webhook、单队清理）直接用 `InsertTx` 最省事，没必要再套一层 Outbox 表；但 1 对 N 跨域广播或跨独立数据库仍需要事件层解耦。
- **延伸阅读**：[CloudEvents 与 Transactional Outbox](../standards/cloudevents-and-transactional-outbox/README.md) · [A4 RPC 与异步作业](04-rpc-events-and-async.md)

<a id="cloudevents"></a>
### CloudEvents（标准化事件信封）
- **一句话人话**：CNCF 制定的统一异步事件“快递面单”格式——不管事件由哪个域发出，外层信封都统一带 `id`（UUIDv7）、`source`（发出域）、`type`（带版本号，如 `iam.team.deleted.v1`）、`time`、`team_id` 和 `traceparent`，业务详情放在 `data` 里。
- **好处**：平台通用域、Memoh 业务域以及未来的外部 Webhook 都可以用同一套基础设施做日志解析、链路追踪串联、幂等去重和版本升级，不用每个域各造各的 JSON 字段名。
- **延伸阅读**：[CloudEvents 与 Transactional Outbox](../standards/cloudevents-and-transactional-outbox/README.md) · [A4 RPC 与异步作业](04-rpc-events-and-async.md)

<a id="dlq-full-jitter"></a>
### 死信队列（DLQ）与指数退避 Full Jitter
- **一句话人话**：**指数退避 + Full Jitter** 指任务失败后按指数拉长重试间隔（如 2s、4s、8s…）并在 `[0, 当前上限]` 内完全随机打散，防止成千上万个失败任务在同一秒齐刷刷重发打垮刚恢复的下游；**死信队列（DLQ，Dead-Letter Queue）**用来收容重试多次仍失败的“毒丸消息”，既不卡死主队列，又能告警并留待人工修 Bug 后安全重放。
- **反例**：如果不加随机抖动（Jitter），下游支付接口抖动 10 秒恢复后，所有挂起的 5000 个任务会在第 16 秒同时重试，立刻把下游再次打挂（惊群效应）。
- **延伸阅读**：[CloudEvents 与 Transactional Outbox](../standards/cloudevents-and-transactional-outbox/README.md) · [A4 RPC 与异步作业](04-rpc-events-and-async.md)

<a id="fencing-token"></a>
### 租约选主（Leader Election）与 Fencing Token（防脑裂）
- **一句话人话**：多副本部署 `worker` 对账器时，各 Pod 通过抢数据库里带过期时间的“租约（Lease）”选出唯一主节点；每次成功换主都会把一个单调递增的整数 **`epoch`（Fencing Token，隔离令牌）** 加 1，后续关键写操作必须带上这个 `epoch` 让数据库核验。
- **反例（为什么光靠租约还不够）**：假设主节点 A 发生了 35 秒 GC 停顿或网络卡死，租约过期后备节点 B 接管成了新主（`epoch = 2`）；此时节点 A 突然醒过来，手里还以为自己是主节点（`epoch = 1`）并继续发写请求——有了 Fencing Token 后，数据库看到 `1 < 2` 直接拒掉过期旧主的写入，彻底杜绝双主脑裂破坏数据。
- **延伸阅读**：[CloudEvents 与 Transactional Outbox](../standards/cloudevents-and-transactional-outbox/README.md) · `Kibotos 调研` · [A4 RPC 与异步作业](04-rpc-events-and-async.md)

<a id="per-team-drainer"></a>
### Per-Team Drainer（单队排空器公平调度）
- **一句话人话**：把高频突发任务（如 Webhook 投递、知识库索引）的明细存在业务表里，而后台队列里**每个团队最多只挂 1 个“排空任务（Drainer）”**；它每次只领一小批（10–20 条）处理完，还有剩余就把自己重新排到队尾，轮流让所有活跃团队雨露均沾。
- **反例**：如果大客户 A 瞬间塞进 50,000 条独立任务到共享 FIFO 队列，队列会被大客户 A 彻底堵死几个小时，其他几十个小客户的任务完全被饿死，且队列大表瞬间膨胀；用 Per-Team Drainer 后，大客户 A 无论积压多少条，在队列里最多只占 1 行和 1 个并发槽。
- **延伸阅读**：[A4 RPC 与异步作业](04-rpc-events-and-async.md)

<a id="level-triggered-reconciler"></a>
### 电平触发对账环（Level-Triggered Reconciler）与 Finalizer 墓碑删除
- **一句话人话**：**电平触发对账环**（源自 Kubernetes Controller）指后台定期把「数据库里期望的状态（`desired_state`）」与「外部沙箱/云资源实际状态」做全量比对并自动纠偏，而不只指望某一次异步回调永远不丢包；**Finalizer 墓碑删除**指删外部资源时先把数据库行标成 `DELETING`，必须等外部系统确认彻底销毁后才落终态，绝不提前硬删数据库记录。
- **反例**：如果创建云沙箱时 Kibotos 已经建好但回包断网，或用户秒点删除时直接把数据库行 `DELETE` 掉了，系统就永久失去了这台沙箱的追踪记录，变成持续扣费的“孤儿 VM”；电平对账环 + 归属 Labels + Finalizer 能把所有崩溃与丢包窗口 100% 闭合。
- **延伸阅读**：[A4 RPC 与异步作业](04-rpc-events-and-async.md)

---

## 五、可观测性、错误契约与机器护栏（A5）

<a id="wide-event-logging"></a>
### 宽事件日志（Canonical Wide Event）
- **一句话人话**：传统日志在代码里到处散落 `log.Info("进入函数")`、`log.Error("查询失败")`，一次请求打出十几行碎日志既贵又难搜；**宽事件日志**是在请求/作业结束的统一边界，**只打 1 行字段极其丰富的结构化 JSON**（把 `trace_id`、`team_id`、耗时、错误归因、关键业务参数全聚在一行里）。
- **好处**：去 VictoriaLogs 里按 `team_id` 或 `error_reason` 搜一条记录，就能一眼看全这次请求是谁发的、慢在哪、为什么失败，同时把日志量和存储费用压低数倍。
- **延伸阅读**：[OpenTelemetry 与宽事件规范](../standards/opentelemetry-and-telemetry/README.md) · [A5 可观测性与护栏](05-observability-errors-and-guardrails.md)

<a id="telemetry-cardinality-allowlist"></a>
### 高基数爆炸与导出期属性白名单
- **一句话人话**：**高基数爆炸**指把有几百万种不同取值的字段（如 `user_id`、`team_id`、`request_id`）塞进监控指标（Metrics）的 Label 里，会瞬间衍生出上亿条时间线把 VictoriaMetrics 内存撑爆；**导出期属性白名单**指 Trace 在发往后端前，强制只放行预先登记过的安全字段名，防止业务代码随手塞进 Token、邮箱或 SQL 导致敏感数据泄漏。
- **分工口诀**：低基数维度（路由模板、状态码、错误归因）进 Metrics；高基数定位字段（`team_id`、`request_id`）进 Wide Event 日志与白名单 Trace。
- **延伸阅读**：[OpenTelemetry 与宽事件规范](../standards/opentelemetry-and-telemetry/README.md) · `Kibotos 调研`

<a id="fault-attribution"></a>
### 四归因错误模型（`client` / `server` / `dependency` / `canceled`）
- **一句话人话**：每个内部错误在诞生或跨边界时都会被精确贴上“谁的锅”的标签——客户端传错参（`client`）、我们自己的 Bug（`server`）、第三方/数据库挂了（`dependency`）、还是用户自己关掉了网页（`canceled`）。
- **价值**：值班告警和 SLO 只盯 `server` 与 `dependency`，彻底消除“爬虫乱发 400 或用户中途点停止生成 AI 回答，结果把研发半夜叫醒”的无效告警风暴。
- **延伸阅读**：[A5 可观测性与错误契约](05-observability-errors-and-guardrails.md)

<a id="machine-guardrails"></a>
### 机器护栏（Machine-Enforceable Guardrails）
- **一句话人话**：不要指望大家每次提 PR 都能背下 50 页架构规范文档——把红线写成自动化程序（AST 导入检查、错误 Lint、离线 `method_auth` 与装配校验、Protobuf/Connect-Web SDK 与 Config Schema 零漂移校验、DDL 锁表检查），接入 CI 自动跑，**违规代码根本合不进主干**。
- **例子**：文档里写“Memoh 业务域不要直接 import `domains/iam/internal`”，半年后肯定有人图省事偷导；挂上 Go 编译器 `internal/` + `golangci-lint`（`depguard`/`forbidigo`）+ `policy/` 规则单测后，PR 提交 10 秒就自动标红并指明该调哪个公开接口。
- **延伸阅读**：[A5 可观测性与机器护栏](05-observability-errors-and-guardrails.md) · `Kibotos 调研`

---

## 六、高可用就绪、安全边界与研发体验（A6）

<a id="graceful-shutdown-probes"></a>
### 优雅停机（Graceful Shutdown）与 `/healthz` / `/readyz`
- **一句话人话**：`/healthz`（存活探针）回答“进程是不是卡死了，需不需要重启”；`/readyz`（就绪探针）回答“我现在能不能接新流量”。滚动升级发来 `SIGTERM` 停机信号时，应用立刻把 `/readyz` 变成 503 让负载均衡摘掉新流量，同时耐心等正在跑的请求和长连接排空后再退出，做到**发版零 502、零截断**。
- **经典大坑**：千万别在 `/healthz` 里去 ping 数据库！一旦数据库闪断 3 秒，K8s 会误以为全站 Pod 全死锁了，把所有 Pod 一起杀掉重启造成雪崩；外部依赖状态只影响 `/readyz`。
- **延伸阅读**：[云原生高可用与安全标准](../standards/cloud-native-ha-and-security/README.md) · [A6 高可用与 DevEx](06-runtime-ha-security-and-devex.md)

<a id="pdb-keda"></a>
### `PDB`（中断预算）与 `KEDA`（事件/指标驱动弹性扩容）
- **一句话人话**：**`PDB`（PodDisruptionBudget）** 给 K8s 下死命令——“节点维护或缩容时，核心服务至少必须保证有 N 个健康副本在线”，防一次全摘光；**`KEDA`** 是 K8s 的事件/自定义指标弹性扩容标准组件，弥补原生 HPA 只看 CPU/内存的短板。
- **场景**：AI 对话 SSE 流或云沙箱预览连接快把网关撑满时，CPU 可能只有 20%，普通 HPA 根本不会扩容；用 KEDA 直接盯“活跃连接数”或“River 队列积压数”就能精准弹性扩缩。
- **延伸阅读**：[云原生高可用与安全标准](../standards/cloud-native-ha-and-security/README.md) · [A6 高可用与 DevEx](06-runtime-ha-security-and-devex.md)

<a id="network-policy-least-exposure"></a>
### 最小暴露面与 K8s `NetworkPolicy`
- **一句话人话**：**最小暴露面**指“只把不得不对公网开放的极少数入口暴露出去，其余全部藏在内网”；**K8s `NetworkPolicy`** 就是集群内部 Pod 之间的白名单防火墙——默认全部禁止互通，只放行明确登记的调用路线。
- **价值**：即便未来运行不可信网页的 `sandbox-gateway` 或某个沙箱容器遭到攻破，攻击者在内网也连不上 PostgreSQL、Redis 或账务服务，把爆炸半径锁死在单点。
- **延伸阅读**：[云原生高可用与安全标准](../standards/cloud-native-ha-and-security/README.md) · [A6 高可用与 DevEx](06-runtime-ha-security-and-devex.md)

<a id="devex-ephemeral-env"></a>
### `DevEx` 与 CI 抛弃式临时环境（Ephemeral Env）
- **一句话人话**：**`DevEx`（Developer Experience，开发者体验）** 衡量团队成员拉代码、起本地环境、加新模块、生成 SDK 和跑验证有多顺手；**CI 抛弃式临时环境**指每个 PR 自动起一套干净的临时数据库和 Redis 跑完测试就销毁。
- **好处**：彻底告别大家挤在同一个共用“测试环境”里互相把表改烂、数据踩脏的经典噩梦，同时大幅降低维护多套常驻测试集群的云成本。
- **延伸阅读**：[A6 高可用与 DevEx](06-runtime-ha-security-and-devex.md)

<a id="config-secret-file"></a>
### `*_FILE` 密钥挂载与 `config.Secret` 防泄密
- **一句话人话**：把数据库密码、API 私钥挂成 K8s 只读文件（通过 `DB_PASSWORD_FILE=/var/run/secrets/...` 指定路径）而非裸塞进环境变量，防止密钥被子进程或 `kubectl describe` 扫出；代码里再用专用 `config.Secret` 类型包装，不管谁手滑把它打进日志都永远只输出 `[REDACTED]`。
- **延伸阅读**：[A6 配置契约与 DevEx](06-runtime-ha-security-and-devex.md)

---

## 七、常驻设备反向长连接（A7）

<a id="presence-routing"></a>
### Presence 在线路由表（通讯录模式）
- **一句话人话**：数万台用户电脑分散连在多台 `tunnel-gateway` 上时，网关把每台电脑的“所在网关内网地址 + `conn_id`”（不到 200 字节）记进带 TTL 心跳续期的 Redis 通讯录；业务服务发终端或文件流时先查通讯录，再点对点一跳直连对应网关，**大流量字节流完全不经过 Redis**。
- **延伸阅读**：[A7 常驻设备反向长连接规范](07-persistent-device-connections.md)

<a id="staggered-drain-mbb"></a>
### 分批驱逐（Staggered Drain）与建新断旧（Make-Before-Break）
- **一句话人话**：**分批驱逐**指升级挂着 5,000 台电脑的网关时，绝不在 1 秒内全踢断（会引发惊群重连雪崩），而是在 1–2 分钟内匀速按每秒 ~100 台发重连指令削平尖峰；**建新断旧（Make-Before-Break）**指设备收到换连通知时，先跟新网关建好新连接再关旧连接，做到用户无感零中断。
- **延伸阅读**：[A7 常驻设备反向长连接规范](07-persistent-device-connections.md)
