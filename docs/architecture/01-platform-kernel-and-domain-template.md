# A1 · 平台内核、模块边界与业务域接入模板

- **定位**：Memoh Cloud 2.0 云平台底座（Platform Core）的总体代码结构、进程装配架构，以及面向 Memoh 等业务团队的 **领域接入模板（Golden Path Template）**。
- **状态**：`Proposed Baseline`（核心模块化原则、统一 ConnectRPC + `httpkit` 底座（`A1-D1`）、5 核心二进制拓扑（`A1-D2`）、Open-Core 嵌套 `/ee/go.mod` 仓库结构（`A1-D3`）与严禁跨领域外键策略（`A1-D4`）均已锁定）。
- **术语约定**：项目内统一使用 **团队（`Team` / `team_id`）** 作为资源归属与多团队隔离的根单元，不使用“租户/组织/Workspace”混称（仅在引用外部标准原文如 [AWS 多租户 SaaS 架构](../standards/aws-saas-architecture/README.md) 时括注对应原词）。本模块工程术语见 [架构术语词典](glossary.md)，身份与安全术语见 [IAM 术语词典](../domains/iam/glossary.md)。

---

## 一、定位与职责边界：Platform Core vs 接入业务域

Memoh Cloud 2.0 采用 **「平台底座 + 可插拔业务域」** 的分层定位：

```mermaid
flowchart TB
    subgraph Edge["公网接入层（Envoy Gateway 直连 API · 仅高危/长连保留专职网关）"]
        Envoy["Envoy Gateway (Gateway API)\napp.<root> · admin.<root> · hooks.<root> 直转 API"]
        SandboxGW["sandbox-gateway\n云沙箱独立根域隔离入口"]
        TunnelGW["tunnel-gateway\n常驻设备 24h 反向长连入口"]
    end

    subgraph Kernel["Platform Kernel（共享基础库 kernel/* & 编译期边界护栏）"]
        K["边缘安全 (CORS/CSRF/限流/凭据擦除) · AuthN/AuthZ · 单一主库 *db.Pool & 不透明 db.Tx 令牌\n统一错误契约 · sys_domain_events/event_inbox · 异步作业与灰度开关 · OTel/Audit · CI 边界门禁"]
    end

    subgraph PlatformDomains["平台通用域（由平台团队维护，对业务透明）"]
        direction LR
        P1["iam\n身份/团队/权限/凭证"]
        P2["billing\n订阅/权益/单免费槽/钱包/复式账本/多PSP"]
        P3["llm & agentruntime\n模型中转 / 云沙箱"]
        P4["webhook & notifications\n纯平台入站回调 / 触达"]
        P5["audit & analytics\n不可变审计 / 活跃度与用量聚合\n(区域进 kernel/config · 开关进 kernel/flags · 客服见 M4)"]
    end

    subgraph ProductDomains["业务接入域（由 Memoh 等业务团队按模板融入）"]
        direction LR
        M1["bot / agent\n(按模板接入)"]
        M2["conversation / webaccess\n(对话执行 / 联网搜索)"]
        M3["memory / knowledge\n(按模板接入)"]
        M4["channel\n(IM 渠道连接器 · Memoh 自治)"]
    end

    Edge --> Kernel
    Kernel --> PlatformDomains
    Kernel --> ProductDomains
    ProductDomains -->|"通过平台标准能力接口与事件契约集成"| PlatformDomains
```

### 职责切分原则
* **平台底座负责**：让任何业务域接入后，**开箱即具备**完整的认证与三面身份隔离、团队（`Team`）上下文隔离、权限管理、套餐权益与计费扣费、模型中转与云沙箱、外部回调与通知、不可篡改审计、可观测性及标准化部署。
* **业务团队（如 Memoh）负责**：专注自身产品领域逻辑（Bot、对话、记忆、渠道等），按本模板声明接口、权限、排他表前缀与事件订阅——**严禁自己重造登录态、团队成员校验、扣费账本，或跨领域直查他域前缀表 / 建立跨领域外键**。

---

## 二、总体架构范式：[Modular Monolith + 纯 Go 显式构造 + 5 核心二进制](glossary.md#modular-monolith)

综合 Martin Fowler *Monolith First*、Shopify 组件化单体与 Go 社区正统显式构造实践（Prometheus / Tailscale / CockroachDB 风格），2.0 底座采用 **「编译期强隔离模块化单体 + 零反射显式构造 + 5 核心二进制部署」**：

1. **包级显式构造，彻底摒弃反射 DI 容器与 Service Locator**
   * 每个平台域和业务域都只是一个**标准、普通的 Go 包**，严禁引入 `Provide[T]/Require[T]` 反射查找表或字符串依赖数组（拒绝将编译期错误推迟到运行期）：
     * 在 `domains/<name>/module.go`（商业域位于 `ee/domains/<name>/module.go`）暴露显式构造函数 `New(pool, depA, depB) *Module`（内部自行完成本域 `store` 与 `service` 组装），以及直白的挂载方法 `RegisterPublicServices(appReg, appEdge)`、`RegisterAdminServices(adminReg, adminEdge)`、`RegisterInternalServices(internalReg)`、`RegisterWorkers(workerReg)`；
     * 在顶层开源核 `internal/bootstrap/`（及云端覆盖层 `ee/bootstrap/` 经 `Extension` 窄缝注入）中用 **60–80 行平铺直叙的顺序 Go 代码**完成全站十余个域的初始化与挂载——少传依赖、接口不匹配或循环依赖由 **`go build` 编译器在 0.1 秒内直接报错**，IDE 一键跳转直达源码。
2. **一步到位收敛为 5 个核心生产二进制（严按安全边界与连接生命周期切分，不按业务部门拆微服务）**
   * 代码在同一仓库统一治理，K8s 生产部署一步到位定为 **5 个核心常驻进程**：
     * **`api`**：全站统一无状态 ConnectRPC / HTTP 边缘接入 / WebSocket 服务（`:8080` 承接主站平台域、Agent 业务域 ConnectRPC Unary/ServerStream 接口及 `httpkit` 外部回调/OAuth 重定向；`:8081` 承接独立管理面 ConnectRPC 接口并绑定可选隔离只读 `AdminROPool` / `role_admin_ro`；`:9090` 仅供内网隔离舱调用 ConnectRPC）。所有 OLTP 域在进程内共享单一 PostgreSQL 18 主库连接池 `*db.Pool`（`:8080` 绑 `role_app_tenant`），通过构造函数注入的 `public/` 窄接口零延迟交互，并靠 `internal/store/` 表前缀软隔离 + 全量 `FORCE RLS` 守住数据边界。
     * **`worker`**：全站统一后台异步作业、跨域事件扇出与云沙箱电平对账进程（共享单一主库 `River` 实例并绑定 `role_worker`，按队列物理隔离并发上限，互不饥饿；Cloud 模式下同步承载独立 `Analytics DB` 的遥测微批归集）。
     * **`llm-relay` / `sandbox-gateway` / `tunnel-gateway`（三个零数据库凭据隔离舱）**：`llm-relay` 纯内网隔离上游模型流与高危用户 BYOK SSRF 出网（去留联动产品决策 `L1/L0`）；`sandbox-gateway` 独立根域隔离不可信用户沙箱网页预览；`tunnel-gateway` 独立托管用户电脑 24h 常驻反向 `yamux` 长连接与慢速分批排空（避免 `api` 高频发版触发全网设备重连）。
3. **共享底座 `kernel/*` 的清晰克制边界（只做库，不做重型框架）**
   * **编译期与静态门禁优先**：① 跨域私有实现靠 Go 编译器原生 `internal/` 规则 + [静态边界门禁](glossary.md#ast-boundary-gate) 100% 锁死；② 路由权限靠 Protobuf `common.v1.method_auth` 方法注解（由 `rpckit.ServiceRegistrar` + `AuthInterceptor` 强制执行并经 `bootstrap_test.go` 离线全量核验）及 `httpkit` 四类边缘原语编译期必填 `Permission` / `SignatureVerifier` 形参，强制实施默认 [Fail-Closed](../domains/iam/glossary.md#complete-mediation-fail-closed) 鉴权；③ 内置 **[三面强类型 `AuthContext`](../domains/iam/glossary.md#principal-planes)**（Customer / Staff / Machine 物理分离）；④ 库内单 Schema 域表前缀软隔离与严禁跨领域 SQL `JOIN` / `FOREIGN KEY` 见 [A3](03-team-isolation-and-data-layer.md)；
   * **统一基础工厂但严禁过度包装**：统一提供 `db`（`otelpgx` + 不透明 `Tx`）、`redis`（`redisotel`）、`storage`（预签名）、`httpclient`（分级超时 + SSRF 防护）、`crypto`（KMS 信封加密）、`flags`（OpenFeature 灰度分桶）、`rpckit` 与 `httpkit`，同时**严禁封装**泛型 CRUD / 通用 `Get/Set` 假抽象、不造反射插件生命周期引擎（基础设施在 `main.go` 显式按序关闭）、不重复造已被 Go 1.27 标准库覆盖的 `uuid`/`clock` 包装层。

---

## 三、新业务域标准目录模板与接入指南（Golden Path Template）

业务团队新增一个领域（例如 `domains/bot`）时，只需复制 `domains/_template/` 标准目录，实现 `New(...)` 并在 `internal/bootstrap/` 中显式挂载那 3–4 行初始化代码即可无缝融入云平台：

### 推荐的标准领域目录模板（`domains/_template/`）

```text
domains/<domain_name>/
├── module.go            # 显式构造函数 New(...) *Module + Register*Services / RegisterWorkers（零反射）
├── config.go            # 本域强类型配置片段（经 kernel/config 校验与导出 Schema）
├── public/              # 唯一允许被其他领域导入的公开契约（窄 Go 接口、DTO、事件定义、错误码）
│   ├── api.go           # 对外提供的同步能力窄接口（作为其他域 New() 的显式形参注入）
│   ├── permissions.go   # 本域声明的 Permission 常量与默认团队角色映射
│   └── events.go        # 本域对外发布的领域事件契约（带版本号）
├── internal/            # 严禁外部导入（Go 编译器 + CI AST 门禁双重锁死）
│   ├── service/         # 领域编排与 ports.go 窄端口（仅持有非泛型不透明 db.Tx / db.ReadTx 令牌，零 pgx/sqlcgen/river/connect 导入）
│   ├── store/           # 持久化与错误翻译（queries/、sqlcgen/，唯一允许导入 pgx 与 kernel/db/raw 并排他访问本域表前缀；共享主库 DDL 集中放顶层 db/migrations/*.sql）
│   ├── transport/       # 实现生成的 ConnectRPC Handler + 按需挂载 httpkit 边缘 HTTP 原语（零 store/db 导入）
│   ├── consumer/        # 异步领域事件消费者（幂等 Inbox）
│   ├── jobs/            # 后台异步作业与周期扫描任务
│   └── seed/            # 本域确定性全状态开发种子数据（//go:build devseed，不进生产）
└── AGENTS.md            # 本域核心不变量与开发说明
```

### 领域内部 4 层职责与单向依赖契约

每个业务域内部遵循 Go 社区务实 4 层结构，避免过度抽象成“每表一份 DAO + DTO + Entity + Mapper 样板”，同时彻底杜绝驱动与传输框架互相污染：

```text
transport / consumer / jobs  ──▶  service (+ ports.go)  ◀──  store (+ sqlcgen/)
         │                               │                         │
         └──────────────▶  public/（纯领域模型、错误码、事件） ◀──────┘
```

1. **`public/`（唯一对外暴露面）**：放纯 Go 领域结构体、枚举、对外窄接口、`Permission` 常量、带版本号事件结构与域错误码；**严禁**导入 `pgx`、`river`、`connect`、`kernel/db*` 或任何 `internal/*`。
2. **`transport/`（与 `consumer/`、`jobs/` 入口层）**：仅负责实现 `gen/proto/` 生成的 ConnectRPC 服务接口（及极少数 `httpkit` 受控边缘原语）、请求转换、调用 `service`，并将结果或 `*apperr.Error` 映射为协议响应；**禁止**导入 `store/` 或 `kernel/db*`。
3. **`service/`（业务编排与事务边界协调）**：在 `ports.go` 中按 **消费方定义小接口（Accept Interfaces, Return Structs）** 声明本域依赖的 `Store`、`EventPublisher`、`JobEnqueuer` 窄端口；通过 `WithinTeamTx` / `WithinTeamRead` 显式编排多表原子写与事件/作业入队，**只传递不透明 `db.Tx` / `db.ReadTx` 令牌**，对 `pgx`、`sqlcgen`、`river`、`connect`、`store`、`kernel/db/raw` 保持**零 import**。
4. **`store/`（唯一基础设施持久化边界）**：持有 `sqlcgen.Queries`，经 `kernel/db/raw` 解包令牌执行 SQL；负责把 `pgx.ErrNoRows`、`23505`、`42501` 等底层驱动错误翻译为统一 `apperr` / 域错误，并把 `sqlcgen` 结构体转换为纯领域类型——**绝不向 `service/` 泄漏 `pgtype.*` 或 `sqlcgen.*`**。
5. **纯内存单测配套**：`kernel/` 同步提供 `dbtest`、`eventstest`、`jobstest` 三个轻量测试辅助包（含 `FakeTeamTransactor`、假事件记录器与假作业收集器），让各域 `service/` 单测零数据库、零 `pgx` Mock 即可快速验证核心编排逻辑。

### 业务域接入平台的 7 项标准对接清单

| 接入维度 | 业务域需要做什么 | 平台内核自动兜底什么 | 红线（CI / 启动期拦截） |
| --- | --- | --- | --- |
| **1. 身份与团队上下文** | 从 `ctx` 直接读取强类型 `AuthContext`（`ActorType`, `ActorID`, `TeamID`, `Permissions`） | `kernel/httpkit` `EdgeMiddleware` 统一完成 Cookie/OAuth/Passkey/API Key 验真与原始凭据头擦除，`kernel/rpckit` 校验目标平面 | 业务域**严禁**读 Cookie、解析原始 Token、或允许空 `TeamID` 降级 |
| **2. 权限与路由注册** | 在 `public/permissions.go` 声明本域 Permission（如 `bot:read`、`bot:manage`），在 `proto/` 方法上声明 `option (common.v1.method_auth)` 并通过 `rpckit.ServiceRegistrar` 挂载（非 RPC 边缘端点调 `httpkit` 受控原语必填权限或验签器） | 自动纳入 IAM 权限目录与管理台展示；Unary 与 Streaming RPC 进入 Handler 前统一由 `AuthInterceptor` 执行 `Authorize` | 业务代码**严禁**写死 `role == ADMIN`；漏标 `method_auth` 注解（公开接口须显式标公开）在启动期与 `bootstrap_test.go` 直接拦截，`httpkit` 边缘原语漏传权限无法通过 `go build` |
| **3. 数据与多团队隔离** | 在顶层 `db/migrations/*.sql` 创建 UTC 时间戳迁移（`Pattern A` 共享主库统一迁移流），在本域 `internal/store/queries/` 写查询（仅访问本域专属表前缀如 `iam_*`/`audit_*`/`bill_*`/`wh_*`/`notif_*`/`llm_*`/`agt_*`）；所有团队表必带 `team_id UUID NOT NULL` 并经 `db.TeamTransactor`（`WithinTeamTx` / `WithinTeamRead`）传入非泛型不透明令牌 `db.Tx` / `db.ReadTx` / `db.Reader` 访问 | 原厂 `goose` 单一 `goose_db_version` 迁移追踪（`WithAllowOutofOrder(true)` 支持并行合入）、PgBouncer 兼容单一主池 `*db.Pool` 与事务内 `SELECT set_config('app.team_id', $1, true)` `FORCE RLS` 注入（见 [A3](03-team-isolation-and-data-layer.md)） | **严禁**跨领域 SQL `JOIN`、跨领域 SQL `FOREIGN KEY`（`REFERENCES <other_domain>_*`）或在 `internal/store/` 外直触 DB；`service/` **严禁**导入 `pgx`/`sqlcgen`/`kernel/db/raw` 或使用 `ctx` 隐式事务 |
| **4. 权益准入与计量扣费** | 开源域在 `New(...)` 中依赖领域无关窄缝 `kernel/quota.Guard` / `quota.Meter`（`ee/` 商业域可直接注入 `billing.EntitlementGuard` / `billing.SpendMeter`） | 开源 `cmd/memoh-oss` 注入 `UnlimitedGuard`/`NoopMeter`；云端 `ee/bootstrap` 显式注入 `ee/domains/billing` 闭环套餐、免费槽、积分块预留、复式账本与多 PSP 支付 | 开源核**严禁**导入 `ee/**` 或第三方 PSP SDK；业务域**严禁**自建计费账本或硬编码套餐名（如 `if plan == "pro"`） |
| **5. 事件与后台异步作业** | ① 在 `module.go` 的 `RegisterWorkers` 显式订阅平台生命周期事件（[`Outbox`](glossary.md#outbox-inbox) / `iam.team.deleted`、`billing.subscription.soft_locked` 等）实现幂等清理/冻结；② 注册后台 River Job 与周期扫描 `PeriodicSchedule` | 基于共享主库 River 的同事务事件扇出（`sys_domain_events`）、`event_inbox` 幂等去重、Per-Team Drainer 公平调度、死信驻留与人工重放 | `bootstrap_test.go` 离线校验所有已入队队列均有活跃消费者；所有事件消费者与作业必须幂等并声明有限 `Timeout()` |
| **6. 平台公共能力调用** | 按需在 `New(...)` 构造函数中显式注入 `llm`、`agentruntime`、`notifications`、`audit`、`analytics` 的公开窄接口 | 模型目录与计量、云沙箱编排、邮件/站内信模板触达、不可篡改审计与用量统计 | 业务域高敏变更必须记录团队审计；禁止绕过受控模型通道硬编码上游主密钥 |
| **7. 脚手架与机器护栏** | 用 `make new-domain` 从 `domains/_template/` 起新域，按规范返回统一 `apperr` 错误与结构化 `slog` | 自动注入 Request-ID / Trace / 宽事件日志 / Metrics；CI 运行 `golangci-lint` + `policy/` + `bootstrap_test.go` | 禁止导入他域 `internal/`、禁止在公开接口泄漏底层驱动类型、禁止未登记字段进入 Trace |

---

## 四、平台通用域对业务域承诺的“标准事件目录”（供 Memoh 订阅）

为了让 Memoh 业务域与平台彻底解耦（无需平台代码里 `if` 硬调 Memoh），平台底座对外承诺一组稳定的基础生命周期事件（后续随各域基线持续补齐）：

| 事件名 | 发布域 | 业务接入域（如 Memoh）典型响应 |
| --- | --- | --- |
| `iam.team.created` | `iam` | *(可选)* 按需初始化团队级业务默认配置（**严禁**复制团队/成员身份表！） |
| `iam.team.member.removed` | `iam` | 清理该成员在本域的个人偏好、活跃连接或资源级协作授权 |
| `iam.team.deleted` | `iam` | 异步级联清理该团队名下的 Bot、会话、向量记忆、外部渠道与定时任务 |
| `iam.user.deleted` | `iam` | 清理或假名化该用户的个人 PII 引用，保留所属团队的共享资产 |
| `billing.subscription.plan_changed.v1` | `billing` | 刷新缓存的有效配额或触发超额降级检查 |
| `billing.subscription.soft_locked.v1` | `billing` | 暂停该团队的定时自动化任务与外部渠道触发（保留数据只读，等待恢复） |
| `billing.subscription.unlocked.v1` | `billing` | 恢复被软锁团队的正常运行 |

---

## 五、留给团队评审拍板的 A1 决策清单（A1-D1 ~ A1-D4）

以下 4 项属于平台骨架级别的不可逆工程选型，需研发团队共同拍板后沉淀为 `ADR`：

| 编号 | 待拍板议题 | 备选方案与核心权衡 | 推荐倾向 |
| --- | --- | --- | --- |
| **A1-D1** | **基础底座与 HTTP/RPC 技术栈选型？** | **A. [ConnectRPC v2](glossary.md#connectrpc) + Protobuf + Buf（统一承载 `:8080` 客户面、`:8081` 管理面与 `:9090` 内网 RPC）+ `kernel/httpkit` 四类受控边缘 HTTP 原语（5% Webhook/OAuth/LLM-Relay/Probes）+ 轻量共享库 `kernel/*` + 纯 Go `New()` 显式构造（零反射框架）**：全仓统一 `net/http.ServeMux` 栈、单一 Protobuf 契约真源直生前后端 SDK、100% 编译期校验<br>**B. 延续重型微服务框架 Kratos v2（HTTP + gRPC）**：运行时约定重且流式/前端契约割裂 | **直接锁定 A（`ConnectRPC v2` + `Protobuf` + `httpkit` 边缘原语 + 轻量 `kernel/*`）**，详见 [A0 技术选型总览](00-overview-repo-and-tech-stack.md) |
| **A1-D2** | **常驻服务进程切分边界？** | **A. 一步到位 5 核心二进制（`api` + `worker` + `llm-relay` + `sandbox-gateway` + `tunnel-gateway`）**：全量 OLTP 域合跑于统一无状态 `api` 与统一 `worker`（共享单一 `Main DB` `*db.Pool` + 编译期不透明 `db.Tx`/`db.ReadTx` 令牌 + Go `Store` 表前缀软隔离 + 零跨进程 CRUD RPC 损耗），仅将 SSRF/不可信沙箱/24h 设备隧道拆为独立零 DB 凭据舱<br>**B. 按部门/子域继续拆 `control-api`、`product-api`、`platform-worker`、`product-worker`、`runtime-worker` 等 8–10 个服务**：故障域更细，但运维对象翻倍且引入大量内部胶水 Protobuf RPC | **直接锁定 A（5 核心二进制终态架构）**，备选 B 列出供团队对照参考 |
| **A1-D3** | **Open-Core 代码仓库与 Go Module 组织形态？** | **A. 前后端同仓 + 根纯开源 `/go.mod` + 嵌套商业 `/ee/go.mod` + `/go.work`**：上游私有真源仓 `felinics/ragdoll` 剥离 `ee/**`、`go.work*`、`copy.bara.sky` 与 `.github/workflows/ee-*` 后以 `Origin-RevId` 增量 Fast-Forward 同步至公开仓 `felinics/memoh`；根 `/go.mod`（`github.com/felinics/memoh/v2`）保持 100% 纯开源依赖，嵌套 `/ee/go.mod`（`github.com/felinics/memoh/v2/ee`，`replace => ..`）物理隔离 Stripe/Airwallex/私有 Kibotos SDK 并经 `internal/bootstrap.Extension` 接入；商业前端隔离于 `/ee/web/pnpm-lock.yaml`，根 `web/pnpm-lock.yaml` 100% 纯净<br>**B. 多仓拆分或单 `go.mod` 混入闭源 SDK 依赖**：前者带来跨仓契约同步负担，后者污染开源 `go.mod`/`go.sum` | **直接锁定 A（嵌套 `/ee/go.mod` + 单顶层 `/ee/` + `Origin-RevId` 增量同步）** |
| **A1-D4** | **跨领域表的数据库外键策略？** | **A. 严禁跨领域 SQL `FOREIGN KEY`（`REFERENCES <other_domain>_*`）与跨领域 `JOIN`**：遵循 Vaughn Vernon *Effective Aggregate Design*「按 ID 引用其他聚合」与 Shopify 模块化单体准则，消除高频子表写入对根表 `iam_teams` 父行的 `FOR KEY SHARE` / `MultiXact ID` 锁争用；**同域内部**强父子关系允许使用外键（如 `iam_team_members -> iam_teams`），**跨领域**级联清理统一走异步 CloudEvents（如 `iam.team.deleted.v1`），由 `tools/migrationlint` + `policy/` AST 强拦<br>**B. 允许任意业务域建外键直接 `REFERENCES iam_teams(id)`**：换取数据库级外键兜底，但造成跨领域耦合与根表行锁热点，阻塞未来逻辑复制拆库 | **直接锁定 A（零跨领域外键 + 允许同域父子外键）**，保留未来任一高吞吐域零 SQL 重写逻辑复制拆库路径 |
