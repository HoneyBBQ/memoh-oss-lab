# A0 · 整体架构全景、仓库目录结构与技术选型总览

- **定位**：Memoh Cloud 2.0 云平台底座的顶层蓝图——用一页讲清**运行期全景拓扑、端到端核心链路、前后端同仓完整目录树、全栈技术选型基线，以及显式装配与 Protobuf / Connect-Web SDK 工程规范**。
- **状态**：`Proposed Baseline`（核心选型与目录结构已形成基准方案，细节议题随各专题文档留待团队评审固化为 [ADR](../adr/README.md)）。
- **术语约定**：项目内统一使用 **团队（`Team` / `team_id`）** 作为资源归属与多团队隔离根单元。工程术语见 [架构术语词典](glossary.md)，身份与安全术语见 [IAM 术语词典](../domains/iam/glossary.md)。

---

## 一、整体运行期全景架构

Memoh Cloud 2.0 一步到位采用 **「K8s Envoy Gateway 直连分流 + 模块化单体 5 核心二进制（`api` · `worker` · `llm-relay` · `sandbox-gateway` · `tunnel-gateway`）+ 单一 PostgreSQL 18 主 OLTP 库（`Main DB`）+ Go `Store` 软隔离 + 全量 `FORCE RLS`」** 的终态运行期拓扑——所有平台核心域与 Agent 业务域在统一 `api` 与 `worker` 进程内共享唯一主 OLTP 库（单 `*db.Pool`、单 `PgBouncer` 事务池、单 `River` 队列、单 `sys_domain_events` + `event_inbox` 事务型 Outbox，及 `:8081` 可选隔离只读 `AdminROPool`）并通过窄接口零网络开销协作，仅非 OLTP 分析遥测（`Analytics DB`）保留为独立 Cloud 专属物理存储，同时将高危不可信流量（BYOK 模型出网、用户沙箱预览）与 24h 常驻设备隧道拆为独立零数据库凭据隔离舱：

### 1. 纵向运行期拓扑（Envoy 直连分流 → 5 核心服务 → 存储与外部底座）

```mermaid
flowchart TB
    Envoy["Envoy Gateway（唯一公网 L4/L7 入口 · Gateway API HTTPRoute）\nTLS 终结 · cert-manager 泛域名证书 · 可信 XFF 重写 · IP 限流 · 关闭 SSE 缓冲\n严格只路由至公网端口 :8080 / :8081（内网 :9090 RPC 物理不可达）"]

    subgraph PublicTier["公网直达服务与专职长连/隔离网关"]
        API["api（全站统一 ConnectRPC / HTTP 边缘接入 / WS）\n:8080 主站客户域 RPC/ServerStream & 平台/IM 边缘回调 (*db.Pool / role_app_tenant)\n:8081 独立职员管理面 RPC（绑可选隔离只读 AdminROPool / role_admin_ro）"]
        TunnelGW["tunnel-gateway (connect.<root>)\n常驻设备 24h 反向 yamux 长连 · 慢速排空 · 零 DB 凭据"]
        SandboxGW["sandbox-gateway (*.<sandbox-root>)\n独立沙箱根域 · 不可信代码隔离 · POST Handoff · 零 DB 凭据"]
    end

    subgraph InternalTier["纯内网异步队列与无状态模型隔离舱（零公网暴露）"]
        Worker["worker（全站统一异步队列 · 跨域事件扇出 · 周期对账）\n单一主库 River 实例 (role_worker) · 多队列并发槽隔离"]
        Relay["llm-relay（纯内网无状态双池 · 零 DB 凭据）\nmanaged 平台密钥池 · byok 零密钥 SSRF 隔离池"]
    end

    subgraph Infra["数据存储与外部算力 / IM 底座"]
        MainDB["Main DB（单一主 OLTP 库）\nPostgreSQL 18 (+ pgvector) + PgBouncer + River\nsys_* · iam_* · audit_* · notif_* · bill_* · wh_* · llm_* · agt_* · Agent 域表"]
        Shared["Redis / Valkey & S3 / OSS\n会话 · 限流 · Streams · 预签名 · WORM"]
        AnalyticsDB["Analytics DB（Cloud 专属独立物理库）\nPostgreSQL 18 分区预聚合 + S3 Parquet"]
        ExtIM["外部 IM 平台\n飞书 · Slack · Telegram · Discord · 企微"]
        ExtLLM["上游模型商\nOpenAI · Anthropic · Gemini · BYOK"]
        Kibotos["Kibotos 云沙箱集群\nConnectRPC + mTLS"]
    end

    Envoy -->|"app.<root> · admin.<root> · hooks.<root>"| API
    Envoy -->|"connect.<root>"| TunnelGW
    Envoy -->|"*.<sandbox-root>"| SandboxGW

    TunnelGW --> API
    SandboxGW --> Kibotos

    API & Worker --> MainDB
    API & Worker --> Shared
    API & Worker -.->|"异步遥测微批 / 管理面 BI 只读"| AnalyticsDB
    API & Worker <-->|"发消息/流式卡片 & BYO WS"| ExtIM
    Relay --> ExtLLM
    Worker --> Kibotos

    classDef edge fill:#e8f4fd,stroke:#2b6cb0,color:#1a365d
    classDef mono fill:#f3e8ff,stroke:#6b46c1,color:#322659
    classDef ai fill:#fffaf0,stroke:#c05621,color:#652b19
    classDef infra fill:#f7fafc,stroke:#4a5568,color:#1a202c

    class Envoy,TunnelGW,SandboxGW edge
    class API,Worker mono
    class Relay,ExtLLM,Kibotos ai
    class MainDB,AnalyticsDB,Shared,ExtIM infra
```

### 2. 核心跨进程通信关系（同进程走 Go 窄接口 · 仅隔离舱走内网 `:9090` RPC）

```mermaid
flowchart LR
    API["api\n(平台域 + Agent 域同进程共享 Main DB\n跨域调用 100% 走 Go public/ 窄接口)"] -->|"1. 内网 HTTP/SSE\n模型透传"| LLMRelay["llm-relay\n(managed / byok)"]
    LLMRelay -->|"2. ConnectRPC (:9090)\nSpendMeter 扣费 & BYOK 取密"| API
    API <-->|"3. ConnectRPC (:9090)\n流拨号 & 设备凭证核验"| TunnelGW["tunnel-gateway\n(A7 反向长连)"]
    SandboxGW["sandbox-gateway\n(沙箱预览舱)"] -->|"4. ConnectRPC (:9090)\n暴露元数据与 Handoff 核验"| API
    Worker["worker\n(单一主库 River + sys_domain_events 扇出)"] -->|"5. ConnectRPC + mTLS\n沙箱编排与电平对账"| Kibotos["kibotos-ctrl\n(云沙箱控制面)"]
    Kibotos -->|"6. 短命 run_token\n沙箱零密钥调模型"| LLMRelay

    classDef mono fill:#f3e8ff,stroke:#6b46c1,color:#322659
    classDef ai fill:#fffaf0,stroke:#c05621,color:#652b19
    classDef edge fill:#e8f4fd,stroke:#2b6cb0,color:#1a365d

    class API,Worker mono
    class LLMRelay,Kibotos ai
    class TunnelGW,SandboxGW edge
```

### 三条核心端到端链路

1. **客户普通业务写请求（如创建 Bot / 邀请成员）**
   * `浏览器` → `Envoy Gateway (TLS + XFF 重写 + 直转 api:8080)` → `api`（`kernel/httpkit` `EdgeMiddleware` 固定管线：`Sec-Fetch-Site` CSRF 校验 → CRC32 预检 + Redis 查验会话/Key → 当场 `Header.Del("Cookie"/"Authorization")` 擦除内存明文凭据 → `kernel/rpckit` `AuthInterceptor` 对照 Protobuf `common.v1.method_auth` 注解执行 `Authorize(ctx, perm)` → ConnectRPC 请求反序列化 → 进程内零延迟调 `quota.Guard` / `billing.EntitlementGuard` 查配额 → 开启 `Main DB` 的 `WithinTeamTx`（`db.Tx`）单事务写本域业务表 + River 作业）→ 返回强类型 Connect JSON / Protobuf 响应。
2. **Memoh AI 对话流（Connect Server Streaming · 零中间 Go 反代跳数）**
   * `浏览器` → `Envoy Gateway (关闭响应缓冲)` → 直达 `api:8080`（`httpkit` 边缘鉴权 + 团队三级并发槽位预算 + `rpckit` 流式权限拦截 + 进程内调 `quota.Meter` / `billing.SpendMeter` 预留额度 + 调内网 `llm-relay` 拉上游模型流 + ConnectRPC Server Streaming `oneof` 帧直出流式输出）→ 逐帧冲刷回客户端（中途异常通过流尾 Trailer 返回结构化 `common.v1.ErrorDetail`，彻底杜绝裸 SSE“截断假 200”），结束结算用量。
3. **跨领域异步生命周期事件（如团队删除 / 付费降级软锁）**
   * `api` 在 `Main DB` 同一事务内更新本域状态并调用 `events.PublishTx`（写不可变月分区 `sys_domain_events` + 同事务 `river.InsertTx` 扇出作业）→ `worker` 从单一主库 `River` 消费后，为所有已订阅消费域批量入队 `InsertMany` → 各域消费者在各自事务内写入 `event_inbox` 幂等去重后独立并发清理 Bot、记忆、外部渠道与云沙箱（零跨领域外键耦合、零跨进程投递 RPC）。

---

## 二、完整仓库目录结构（Open-Core 嵌套 `/ee/go.mod` + `Pattern A` 统一主库迁移）

项目采用 **上游私有商业真源仓 `https://github.com/felinics/ragdoll` → 下游公开开源仓 `https://github.com/felinics/memoh`** 的单向增量发布拓扑，并遵循 **「根目录 = 100% 纯净可独立编译开源核（`module github.com/felinics/memoh/v2`）+ 唯一专有顶层目录 `/ee/` = 嵌套 `/ee/go.mod` 商业覆盖层」** 的物理隔离架构——业务代码 **零 `//go:build ee` 条件编译标签**，剥离 `ee/**`、`go.work*`、`copy.bara.sky` 与 `.github/workflows/ee-*` 后，开源树可 100% 独立通过 `buf lint`、`go build ./cmd/...`、`pnpm install --frozen-lockfile` 与全量单测（由 `make oss-check` 每次构建强校验，并以 `Origin-RevId` 水位标签向 `felinics/memoh` 推送**增量非强推 Fast-Forward 提交**）：

* **双 `go.mod` 依赖物理隔离 + 本地 `go.work` 无缝联调**：根 `/go.mod`（`module github.com/felinics/memoh/v2`）仅包含 100% 纯开源依赖；嵌套 `/ee/go.mod`（`module github.com/felinics/memoh/v2/ee`，含 `replace github.com/felinics/memoh/v2 => ..`）独占封装所有商业第三方 SDK（Stripe、Airwallex、私有 Kibotos SDK 等），同时合法单向导入根 `internal/bootstrap`（通过 `Extension` 窄缝注入 `quota.Guard`、`quota.Meter`、商业 ConnectRPC/HTTP 挂载与 River Workers）；根 `/go.work`（`use ( . ./ee )`）保障本地 IDE 与多 Worktree 开发丝滑联调，商业前端同理独立隔离于 `/ee/web/` 与专属 `/ee/web/pnpm-lock.yaml`，确保根 `web/pnpm-lock.yaml` 100% 纯净无私有包污染。
* **`Pattern A` 统一主库迁移（GitLab / Coder / Mattermost 行业标准）**：共享主 OLTP 库（`Main DB`）的所有迁移（含开源表 `sys_*`、`iam_*`、`audit_*`、`notif_*`、`llm_*`、`agt_*` 与共享库商业表 `bill_*`、`wh_*`）**统一扁平存放于根目录 `db/migrations/*.sql`**，由标准 `goose` 单一 `goose_db_version` 版本表追踪（启用 `WithAllowOutofOrder(true)` + `Squawk` + `migrationlint`）。在开源自托管部署中，商业表仅作为无害的 0 行空表静置，而 100% 商业 Go 逻辑与 `sqlc` 查询严密保留在私有 `/ee/domains/*` 内（`ee/sqlc.yaml` 直接指向 `schema: "../db/migrations"`）；仅 Cloud 专属独立物理库（`Analytics DB`）将迁移私有存放于 `ee/db/migrations/analytics/*.sql`。

```text
ragdoll/ (Upstream EE SoT -> Downstream OSS github.com/felinics/memoh)
├── cmd/                              # 【OSS 入口】开源自托管单二进制入口（零 ee/ 依赖）
│   └── memoh-oss/                    # 开源一体化服务端（自动执行主库 Goose/River 迁移 + HTTP/RPC + Worker，注入 UnlimitedGuard）
│
├── internal/
│   └── bootstrap/                    # 【OSS 组装】纯开源核心显式组装层（暴露 Extension 窄缝承接 quota.Guard / quota.Meter / 额外路由与 Workers）
│
├── db/
│   └── migrations/                   # 【Pattern A 统一主库迁移】扁平 *.sql（记录于单一 goose_db_version + WithAllowOutofOrder(true)）
│                                     # 覆盖共享 Main DB 全量表（sys_* · iam_* · audit_* · notif_* · llm_* · agt_* · bill_* · wh_* · Agent 域表）
│
├── kernel/                           # 【OSS 内核】共享基础设施底座库（严格零业务名词、零反射 DI 容器、零 ee/ 导入）
│   ├── config/                       # 极薄配置加载（koanf/v2 [Tag:"json"] + 只读 Cell DeploymentConfig + os.OpenRoot *_FILE + config.Secret）
│   ├── flags/                        # 极薄特性开关与 A/B 分桶（默认 Main DB 单表 + 内存缓存，按 team_id 白名单/哈希分流，零外部服务）
│   ├── quota/                        # 商业配额与计量扩展窄缝（Guard / Meter 接口 + 开源默认 UnlimitedGuard / NoopMeter）
│   ├── apperr/                       # 零框架依赖的一等领域错误契约（Kind/Code/Retryable/Fields）
│   ├── authctx/                      # 三面强类型 AuthContext、Session/API Key CRC32 预检与负缓存、Authorize 拦截器
│   ├── db/                           # db.Open(ctx, cfg) *db.Pool（及可选 AdminROPool）、otelpgx、非泛型不透明令牌（Tx/ReadTx/Reader + GlobalTx/GlobalReader/GlobalExec）、set_config RLS 与 MigrateUp
│   ├── redis/                        # Redis/Valkey 连接池初始化、redisotel、ReadyCheck 与 Key 前缀（不包通用 Get/Set）
│   ├── storage/                      # 对象存储（S3/OSS/MinIO）统一预签名直传与白名单约束
│   ├── httpclient/                   # 出网 HTTP 客户端工厂（Trusted 分级超时 + Untrusted SSRF 防护）
│   ├── crypto/                       # 版本化 KMS 信封加密 Sealer（NewGCMWithRandomNonce）与 API Key CRC32 编解码
│   ├── typeid/                       # ~80 行零依赖强类型前缀 ID（type ID[P] [16]byte，基于标准库 uuid，对外 tm_/usr_+Base32，零适配直通 pgx）
│   ├── events/                       # CloudEvents PublishTx 门面（sys_domain_events + River 扇出）、幂等 event_inbox 与 eventstest
│   ├── jobs/                         # River 作业薄封装（JobArgs/InsertOpts 屏蔽 river 依赖）与 jobstest
│   ├── tunnel/                       # 业务无关反向长连接寻址原语（Target{Team,NS,Peer} + Dialer）
│   ├── httpkit/                      # 边缘安全中间件（EdgeMiddleware）、4 类非 RPC 边缘 HTTP 强封装原语（Webhook/Redirect/RawHTTP/Probes）与 WS 升级守卫
│   ├── rpckit/                       # 全站 ConnectRPC v2 服务端/客户端封装、ServiceRegistrar + method_auth 拦截器、ErrorDetail 映射与 H2C 配置
│   └── telemetry/                    # OTel Trace 导出白名单、结构化 slog 宽事件日志与指标
│
├── domains/                          # 【OSS 领域】开源核心域与 Agent 域（仅经 kernel/quota 留出商业配额窄缝，严禁 import ee/）
│   ├── _template/                    # 【黄金接入模板】供业务团队复制起新域（make new-domain NAME=foo）
│   │   ├── module.go                 # 显式构造函数 New(...) *Module + RegisterPublic() / RegisterAdmin() / RegisterWorkers()
│   │   ├── config.go                 # 本域强类型配置片段
│   │   ├── public/                   # 唯一允许外部导入的公开契约（api.go · errors.go · events.go · permissions.go）
│   │   ├── internal/                 # 强隔离实现（service/ · store/ · transport/ · consumer/ · jobs/ · seed/）
│   │   └── AGENTS.md                 # 本域核心不变量与接入说明
│   ├── iam/                          # [OSS 平台域] 身份、团队、权限、凭证与会话（iam_* 表，建队前调 quota.Guard）
│   ├── audit/                        # [OSS 平台域] Append-Only 不可变审计流与 WORM 防篡改约束（audit_* 表）
│   └── ... (开源平台域与 Agent 产品域) # 如 notifications/ · llm/ · agentruntime/ · bot/ · conversation/ · memory/ · channel/
│
├── proto/                            # 【OSS 契约】开源公共 Protobuf 契约真源（common/v1 · iam/v1 · audit/v1 · template/v1）
├── gen/proto/                        # 由根 buf.yaml + buf.gen.yaml 生成的 OSS Go Protobuf & ConnectRPC v2 桩代码
│
├── web/                              # 【OSS 前端】100% 纯开源前端工作区（独立 web/pnpm-lock.yaml，--frozen-lockfile 安全）
│   └── packages/api-sdk/             # 由开源 proto/ 生成的 @memoh/api-sdk（Connect-Web v2 + Connect-Query v2）
│
├── ee/                               # 【唯一闭源顶层目录】嵌套独立 Go Module，剥离即可导出纯开源仓 felinics/memoh
│   ├── go.mod & go.sum               # module github.com/felinics/memoh/v2/ee（replace => ..），物理隔离 Stripe / Airwallex / 私有 Kibotos SDK
│   ├── cmd/                          # SaaS 生产 5 核心二进制与云端研发工具
│   │   ├── api/                      # [核心服务 1] 云端统一 ConnectRPC + HTTP 边缘服务 (:8080 主站 · :8081 管理面 · :9090 内网 RPC)
│   │   ├── worker/                   # [核心服务 2] 云端统一后台异步作业、跨域事件扇出与周期对账
│   │   ├── llm-relay/                # [核心服务 3] 纯内网无状态模型透传与计量舱（零 DB 凭据）
│   │   ├── sandbox-gateway/          # [核心服务 4] 云沙箱独立根域专职预览网关（零 DB 凭据）
│   │   ├── tunnel-gateway/           # [核心服务 5] 常驻设备 24h 反向长连接专职网关（零 DB 凭据，见 A7）
│   │   ├── local-allinone/           # [云端本地联调] 单进程挂载 OSS + EE 全量模块
│   │   ├── config-schema-export/     # [离线工具] 同步导出 oss.schema.json 与 Cloud EE 各进程 JSON Schema
│   │   └── seed/                     # [开发工具] 确定性幂等种子数据 CLI（//go:build devseed）
│   ├── bootstrap/                    # 云端显式叠加组装层（组装 EE 商业域并注入 internal/bootstrap.Extension）
│   ├── db/migrations/analytics/      # Cloud 专属独立物理库 Analytics DB 的私有 SQL 迁移（*.sql）
│   ├── domains/                      # 闭源商业化领域切片（100% 商业 Go 逻辑与 sqlc 查询私有化）
│   │   ├── billing/                  # [EE 商业域] 订阅目录、权益配额（实现 quota.Guard / quota.Meter）、复式账本与多 PSP（bill_* 表）
│   │   └── ...                       # 其他商业化/云专属模块（如 analytics/、商业支付/渠道扩展）
│   ├── proto/ & gen/proto/           # 闭源商业化 Protobuf 契约与由 ee/buf.yaml 独立生成的 ConnectRPC 桩代码
│   ├── buf.yaml & buf.gen.yaml       # EE 专属 Buf 模块配置（根 buf.yaml 不引用 ee/，删掉 ee/ 后根构建零感知）
│   ├── sqlc.yaml                     # EE 专属 sqlc 配置（共享主库表直接指向 schema: "../db/migrations"，分析库指向 ee/db/migrations/analytics）
│   └── web/                          # 闭源商业化收银台与内部职员管理台前端（含独立隔离的 ee/web/pnpm-lock.yaml）
│
├── policy/                           # 机器可执行的轻量架构边界规则测试（配合 golangci-lint depguard/forbidigo）
│   └── boundaries_test.go            # AST 门禁（严禁 internal/store 外直触 DB、严禁非 ee/ 代码导入 github.com/felinics/memoh/v2/ee/**）
│
├── tools/                            # 工程脚手架与领域 SQL 校验（同时校验根 db/domains 与 ee/db + ee/domains）
│   ├── migrationlint/                # 领域红线检查（FORCE RLS / 域内排他表前缀 / 禁跨领域 SQL JOIN 与跨领域 FOREIGN KEY / 禁整行通配序列化）
│   └── scaffold/                     # 一键从 domains/_template/ 生成新域的 CLI
│
├── .github/workflows/
│   ├── oss-ci.yml                    # 开源公共 CI（同时运行于上游 ragdoll 与下游公开仓 felinics/memoh）
│   └── ee-sync-oss.yml               # 主干推送先跑 make oss-check，剥离 ee/**、go.work*、copy.bara.sky 与 ee-* 工作流，以 Origin-RevId 增量 Fast-Forward 推送至 felinics/memoh
│
├── copy.bara.sky                     # Copybara 同步规则与 Origin-RevId 增量水位配置（导出开源时剥离）
├── deploy/                           # 应用交付物与本地联调环境（含 deploy/dev/configs/oss.yaml 与 Cloud 各进程配置）
├── docs/                             # 架构设计、ADR、术语词典与纯技术标准库
├── go.mod                            # 根开源 Go Module（module github.com/felinics/memoh/v2，Go 1.27，100% 纯 OSS 依赖）
├── go.work                           # 本地多模块开发工作区 use ( . ./ee )（支持本地 IDE 与多 Worktree，导出开源时剥离）
├── sqlc.yaml                         # 开源核心 sqlc 配置（指向 schema: "db/migrations"）
├── buf.yaml & buf.gen.yaml           # 开源核心 Protobuf Lint / Breaking / 代码生成配置
└── Makefile                          # 统一 gen / lint / proto-check / config-schema-check / oss-check / test / check 入口
```

---

## 三、全景技术选型总表

| 层次 / 能力 | 2.0 推荐基线选型 | 选择理由与关键工程注意点 |
| --- | --- | --- |
| **后端语言与版本** | **Go 1.27** | 原生吃满 Go 1.24–1.27 标准库与测试能力（`uuid.NewV7()`、`encoding/json/v2` + `jsontext`、`net/http.ServeMux` / `Protocols` / `HTTP2Config` / `CrossOriginProtection`、cgroup 感知 `GOMAXPROCS`、`crypto/hkdf`/`pbkdf2`/`NewGCMWithRandomNonce`、`os.OpenRoot`、`errors.AsType`、`sync.WaitGroup.Go`、内建 `new(expr)`、`testing/synctest`、`testing/cryptotest`、`httptest.NewTestServer`、`t.Context()`、`b.Loop()`、`omitzero`、`go.mod tool`），由 `golangci-lint` v2（`modernize` + `exptostd` + `depguard` + `gofumpt`/`gci` + `decorder`/`funcorder`）机器强推，禁止重复造轮子 |
| **全站统一 RPC 协议栈（95% 客户面 / 管理面 / 内网）** | **`ConnectRPC v2` + `Protobuf` + `Buf`（运行于标准库 `net/http.ServeMux`）** | 客户主站（`:8080`）、职员管理台（`:8081`）与内网跨进程隔离舱（`:9090`）全面收敛至单一 Protobuf IDL 与 ConnectRPC v2（原生同时支持浏览器 HTTP/1.1 JSON/Proto Unary、Connect Server Streaming 帧级流式传输与内网 H2C/gRPC，彻底根除双套 IDL 与双套代码生成分裂）；方法级平面与权限通过 `option (common.v1.method_auth)` 声明并由 `kernel/rpckit` 统一强制拦截。<br>**K8s 负载均衡护栏**：Unary 内部调用默认可走 Connect HTTP/1.1 规避 ClusterIP L4 粘滞；HTTP/2 流经内部 L7 Envoy/Mesh 或 DNS 感知 Transport 均衡 |
| **5% 固定协议边缘 HTTP 原语** | **`kernel/httpkit` 四类受控注册原语 + `net/http.ServeMux`** | 与 ConnectRPC 共用同一个 `ServeMux` 与外层 `EdgeMiddleware`，专职承载不适合 RPC 信封的固定协议端点：`RegisterWebhook`（有界读体 + 编译期必填 `SignatureVerifier`）、`RegisterRedirect`（OAuth/OIDC 浏览器回调与沙箱 POST Handoff，必填 `Permission` + 内置 Open-Redirect 白名单防护）、`RegisterRawHTTP`（如 `llm-relay` 兼容 OpenAI/Anthropic 的原生 REST+SSE 流，必填 `Permission`）与 `RegisterProbes`（`/healthz` + `/readyz`）；严禁裸调 `mux.HandleFunc` |
| **依赖装配与模块化** | **[包级显式构造与平铺组装](glossary.md#explicit-di-wiring)（`domain.New` + `internal/bootstrap/` + `ee/bootstrap/`）** | 严禁反射 Service Locator 容器与已归档的 `google/wire`；各域暴露普通 `New(...)` 构造函数，开源核（`internal/bootstrap`）通过 `kernel/quota` 与 `Extension` 零编译宏接入云端专有层（`ee/bootstrap`），少传依赖或循环依赖由 `go build` 编译期 100% 拦截（详见第四节） |
| **发布与特性灰度 / A/B 测** | **K8s 原生 `RollingUpdate` + 极简 `kernel/flags`（`Main DB` 单表 + 内存缓存）** | 首发不上重型 Argo Rollouts 金丝雀；进程内按 `team_id` 白名单与一致性哈希做灰度/A/B 分流及 1 秒熔断，零外部服务依赖，求值结果自动记入请求宽事件日志 |
| **边缘接入与安全管线** | **K8s Envoy Gateway（Gateway API）直连 API + `kernel/httpkit` `EdgeMiddleware` + 独立 `sandbox`/`tunnel-gateway`** | 外层 Envoy 负责 TLS、`cert-manager` 泛域名证书、可信 XFF 重写与按域名/前缀直连分流（免除通用 Go 反代跳数，流式/WS 连接减半）；`httpkit` 内聚 `otelhttp.WithPublicEndpoint()`、CORS、CSRF、CRC32 预检、鉴权与凭据擦除；仅不可信沙箱预览与 24h 设备反向长连接保留专职网关 |
| **主数据库与查询** | **单一 PostgreSQL 18 主 OLTP 库（`Main DB`） / `pgx/v5` / `sqlc` + PgBouncer** | 全量 OLTP 域共享单一 `Main DB`（单 `*db.Pool` + 单 `PgBouncer` 事务池 + 可选 `:8081` 只读 `AdminROPool`，仅 `Analytics DB` 为独立 Cloud 物理库）+ Go `internal/store/` 表前缀软隔离 + 严禁跨领域 `JOIN` 与跨领域 `FOREIGN KEY` + 全量 `FORCE RLS` + `Pattern A` 根级统一 `db/migrations/*.sql`（单 `goose_db_version`）；推荐 Stripe/TypeID 风格强类型前缀 ID（底层原生 16B `uuid`，见 [A3-D5](03-team-isolation-and-data-layer.md)）；`sqlc` 配合非泛型 [不透明 `db.Tx` 令牌](glossary.md#opaque-tx-token) 实现编译期强类型读写隔离 |
| **缓存与分布式限流** | **Redis / Valkey** | 承载浏览器 Opaque Session、分布式 GCRA 限流、短期吊销广播与网关共享缓存 |
| **事件与后台异步作业** | **单一主库 River 事务队列（`role_worker`）+ `events.PublishTx` 门面（`sys_domain_events` + `event_inbox`）** | 零自研 Outbox 轮询中继：全量 OLTP 域在 `Main DB` 同事务 `InsertTx` / `PublishTx` 防双写丢失，消费端经 `event_inbox` 幂等去重；Worker 启用 `PollOnly` 兼容 PgBouncer Transaction Pooling + Per-Team Drainer 公平调度 + 6 项生产护栏 |
| **前端与 SDK 契约** | **同仓 `pnpm`（`web/` 纯开源 + `ee/web/` 独立 lockfile）+ `Buf` + `@bufbuild/protobuf` v2 + `@connectrpc/connect-web` v2 + `@connectrpc/connect-query` v2** | 从单一 `proto/` 直接生成 `web/packages/api-sdk/` 全类型客户端与 TanStack Query Hooks，原生覆盖 Unary 与 `oneof` 判别联合 Server Streaming 及流尾结构化 `ErrorDetail`，彻底消灭手写 `fetch`（详见第四节） |
| **认证安全协议库** | **`go-webauthn/webauthn` + 标准 OIDC / OAuth2 库** | 严禁手写密码学与协议解析原语；内部职员直连现有 Authentik OIDC |
| **配置与校验** | **`koanf/v2`（`Tag:"json"` 读 YAML）+ 显式 `Validate()` + 纯 Go `ee/cmd/config-schema-export`** | 五层严格优先级（`config.Load(defaults, ...)`）+ `os.OpenRoot` 安全读 `*_FILE` K8s Secret + `ErrorUnused` 拒未知字段 + `config.Secret` 物理防泄密 + 按进程角色隔离配置结构体（`oss.yaml` / `APIConfig` / `WorkerProcessConfig` / `RelayConfig` / `SandboxGatewayConfig` / `TunnelGatewayConfig` / `AllInOneConfig`）直接从 Go struct `json`/`doc` 标签离线导出 JSON Schema（零 `validator/v10` / `invopop/jsonschema` 第三方库依赖） |
| **测试与 DevEx** | **`Testcontainers` / Docker PG18 + `make dev/gen/oss-check/check` + 三档外部依赖驱动** | PR 级抛弃式干净容器测试；每次 `make check` 自动运行 `make oss-check`（剥离 `ee/` 与 `go.work` 后校验纯开源根 `go.mod` 与 `web/pnpm-lock.yaml --frozen-lockfile` 独立构建测试）；默认 Fake 30 秒离线全栈启动 |
| **可观测性、错误追踪与护栏** | **OTel SDK + `slog` 宽事件 + Grafana Alloy + Victoria 生态 + 6 道 CI 机器护栏**（Error Tracking 见 `A5-D5`） | 统一 OTLP 协议与后端存储解耦（VM + VL GA/LTS + VictoriaTraces/Tempo 见 `A5-D1`）；前后端 Error Tracking / Session Replay 不做预设选型，仅在 `A5-D5` 客观罗列市面主流方案供团队讨论；一等 `apperr` 错误契约 + `golangci-lint` v2 + 轻量 `policy/` 单测 |

---

## 四、两项核心工程规范（提前定死，防止中后期腐化）

### 1. 「包级显式构造 + 顶层平铺组装」工程规范（零反射、100% 编译期校验）
* **规则 1（彻底禁用反射 DI 容器与 Service Locator）**：严禁使用 `map[reflect.Type]any`、`Provide[T]/Require[T]` 或字符串依赖列表等将编译期错误推迟到运行期的容器黑盒；每个业务域在 `domains/<name>/module.go` 仅暴露普通 Go 构造函数 `New(...) *Module`，内部自行完成 `store + service` 局部构造。
* **规则 2（全站 ~60 行平铺组装，IDE 一键跳转）**：在开源核 `internal/bootstrap/` 中从上往下顺序初始化开源域模块并接收 `kernel/quota` 接口，在云端覆盖层 `ee/bootstrap/` 中实例化 `ee/domains/billing` 并通过 `Extension` 注入（零 `//go:build` 标签、开源核零 `ee/` 导入）——变量先后顺序天然构成拓扑序，少传依赖、接口未实现或循环引用在 **`go build` 阶段 0.1 秒直接报错**。
* **规则 3（完全中介权限与审计约束上移至契约与编译期签名）**：95% ConnectRPC 接口在 `.proto` 方法上强制声明 `option (common.v1.method_auth) = { plane: ..., permission: "..." }`（公开方法须显式标注公开策略，管理面写方法强制附带审计动作），由 `rpckit.ServiceRegistrar` + `AuthInterceptor`（覆盖 Unary 与 Streaming）在运行期 Fail-Closed 拦截并经 `bootstrap_test.go` 离线 100% 校验；5% 非 RPC 边缘端点通过 `httpkit.RegisterWebhook` / `RegisterRedirect` / `RegisterRawHTTP` 将 `SignatureVerifier` 或 `authctx.Permission` 锁死为编译期必填参数；优雅停机仅在 `cmd/memoh-oss` 与 `ee/cmd/*/main.go` 对底层 `HTTP Server → River → pgxpool → Redis → OTel` 按固定顺序显式关闭，不造复杂的框架生命周期引擎。
* **规则 4（按入口显式挂载，零闲置开销）**：开源单二进制 `cmd/memoh-oss` 与云端 `ee/cmd/api` 仅调用各模块的 `RegisterPublic` / `RegisterAdmin`，`ee/cmd/worker` 仅调用 `RegisterWorkers(...)`，代码直白无回调套娃。

### 2. Protobuf + Buf → ConnectRPC Go & Connect-Web 前端 SDK 单源契约规范

```mermaid
flowchart LR
    Proto["proto/**/*.proto\n单一契约真源 (App / Admin / Internal)\n+ common.v1.method_auth & ErrorDetail"] --> BufGate["buf lint + buf breaking\nCI 向后兼容与风格强检"]
    BufGate --> BufGen["buf generate\n(make gen 离线确定性生成)"]
    BufGen --> GoGen["gen/proto/**\nGo Protobuf + ConnectRPC v2\n(domains/*/transport + rpckit)"]
    BufGen --> TSGen["web/packages/api-sdk/\n@bufbuild/protobuf v2 +\n@connectrpc/connect-web v2 +\n@connectrpc/connect-query v2"]
    TSGen --> WebApps["web/app (:8080) &\nweb/admin (:8081)"]
```

* **规则 1（单一 IDL 离线确定性生成，消灭双栈分裂）**：主站（`:8080`）、管理台（`:8081`）与内网跨进程 RPC（`:9090`）共享同一套 `proto/` 契约真源；执行 `make gen`（底层运行 `buf generate`，不依赖任何运行态进程或数据库）同步生成后端 `gen/proto/` 桩代码与前端 `web/packages/api-sdk/`。
* **规则 2（CI 契约零漂移与破坏性变更门禁）**：PR 流水线执行 `buf lint`、`buf breaking` 以及 `buf generate` 零 `git diff` 检查；后端改动 `.proto` 但未同步刷新 `gen/proto/` 与 `web/packages/api-sdk/` 直接红灯拦截。
* **规则 3（大整型精度与类型安全 ID 约束）**：Protobuf `int64` / `uint64` 字段（如 `nano-USD` 与 ISO-4217 最小单位金额）在 Connect JSON 线上格式自动按**十进制字符串**序列化，并在 `@bufbuild/protobuf` v2 中生成原生 TypeScript `bigint` 类型，彻底消除 JS `Number.MAX_SAFE_INTEGER` 溢出；资源标识统一采用带类型前缀的字符串（如 `tm_...`、`usr_...`）。
* **规则 4（Server Streaming、`ErrorDetail` 与 WebSocket 契约护栏）**：
  * **Connect Server Streaming（一等帧级流式传输）**：AI 对话生成、任务进度等服务端单向流统一声明为 Protobuf `returns (stream XxxStreamResponse)`，通过 `oneof event` 表达判别联合事件（前端直接对 `msg.event.case` 做 TypeScript 穷举分支）；流中途发生欠费或上游异常时，Connect 协议直接在流尾 EndStream 帧携带结构化 `common.v1.ErrorDetail`（含 `code`、`retryable`、`retry_after`、`fields`），从协议层根治裸 SSE“已发 200 OK 后静默断流”问题。
  * **5% 原生边缘流与双向 WebSocket**：`llm-relay` 面向外部 SDK/CLI 兼容的 OpenAI/Anthropic 原生 REST+SSE 协议通过 `httpkit.RegisterRawHTTP` 暴露；全双工低延迟终端/桌面控制走 WebSocket（建连前先调受 CSRF 保护的 ConnectRPC 方法换取秒级一次性 Ticket），帧消息载荷直接复用 Protobuf 类型。

---

## 五、当前全局待拍板决策索引

除本页已基本拉齐的技术底座外，目前各文档已沉淀待团队评审会拍板的决策清单如下：

| 所属文档 | 待拍板编号 | 核心议题摘要 |
| --- | --- | --- |
| [A1 · 平台内核与接入模板](01-platform-kernel-and-domain-template.md) | `A1-D1` ~ `A1-D4` | `A1-D1 ~ A1-D4` 已全部锁定（`ConnectRPC v2` + `httpkit`、5 核心二进制、嵌套 `/ee/go.mod` Open-Core 仓库形态、严禁跨领域 SQL 外键与跨域 `JOIN`） |
| [A2 · 边缘接入层、直连安全管线与专职网关](02-api-gateway-and-edge.md) | `A2-D1` ~ `A2-D4` | 管理面端口/进程隔离形态、公网 API 契约（`A2-D1/D2` 已锁定 `:8081 AdminROPool` 与 `ConnectRPC + Connect-Web` + `httpkit` 边缘原语）、分布式限流策略、独立根域名矩阵 |
| [A3 · 多团队数据隔离、迁移与存储层](03-team-isolation-and-data-layer.md) | `A3-D1` ~ `A3-D5` | `A3-D1 ~ A3-D4` 已锁定（单一 `Main DB` + Go `Store` 表前缀软隔离、全量 `FORCE RLS`、`Pattern A` 根级统一 `db/migrations/*.sql` + 单 `goose_db_version`、仅 `Analytics DB` 独立物理库）；`A3-D5` 主键/对外前缀 ID 策略待确认 |
| [A4 · 内部 RPC、领域事件与异步作业](04-rpc-events-and-async.md) | `A4-D1` ~ `A4-D4` | 跨域事件底层（PG Outbox Relay vs NATS JetStream）、ConnectRPC K8s 均衡模式、River 队列分组反压、Durable Execution（Temporal）去留 |
| [A5 · 可观测性、统一错误契约与机器护栏](05-observability-errors-and-guardrails.md) | `A5-D1` ~ `A5-D5` | Traces 后端（VictoriaTraces vs Tempo）、`slog` 走 stdout 采集 vs OTLP 直推、头采样 vs 尾采样、错误码自治注册、错误追踪/回放市面方案对比 |
| [A6 · 应用高可用就绪规范、配置契约与 DevEx](06-runtime-ha-security-and-devex.md) | `A6-D1` ~ `A6-D5` · `M3` ~ `M4` | 初期 1 套 Staging、本地沙箱替身、`local-allinone`、配置格式、GitHub CI 预算、Feature Flags 与公告/客服拆分（附远期上海区备忘 `M1~M2`） |
| [A7 · 常驻设备反向长连接规范（`kernel/tunnel`）](07-persistent-device-connections.md) | `A7-D1` ~ `A7-D3` | `tunnel-gateway` 维护归属、公网协议（`wss://:443` vs H2+WS 双模）、多路复用选型（`yamux` vs 轻量帧） |
| [IAM 2.0 架构基线](../domains/iam/baseline.md) | `D1` ~ `D7` | 资源级权限、浏览器 Session 形态、服务间身份（Ed25519 / mTLS / SPIFFE）、PAT 去留、软删/软锁宽限期、客服代登、密码登录去留 |
| [Billing 2.0 架构基线](../domains/billing/baseline.md) | `B1` ~ `B6` | LLM 展示积分换算比、周期附带额度是否结转、流式尾款超额策略、中国区续费默认交互、税务引擎首发时机、1.0 存量 Stripe 迁徙路径 |
| [LLM 2.0 架构基线](../domains/llm/baseline.md) | `L0` ~ `L4` | **单二进制双池隔离 + 4 协议原生透传 vs 极窄 IR**、纯内网 vs 开放本机 `cc`/`codex`、单副本熔断、`byok` 凭据注入方式与沙箱 BYOK 节奏 |
| [Webhook / Notifications / Audit / Analytics](../domains/audit/baseline.md) | `W1` · `N1~N3` · `AU1~AU2` · `AN1~AN3` | 回调载荷留存、邮件商与模板方案、S3 WORM 锁模式与 GDPR 留存、前端点击流选型与分析库缓冲部署形态 |
| [AgentRuntime 2.0 模板](../domains/agentruntime/baseline.md) | `R1` ~ `R4` | 云沙箱算力商业化口径、对账与扩缩容、底层控制面集成范围、预览网关分工（留待团队补充拍板） |

> 63 项首发待拍板议题的分场次会序与责任人汇总见 **[团队架构评审会总议程](../adr/review-meeting-agenda.md)**。
