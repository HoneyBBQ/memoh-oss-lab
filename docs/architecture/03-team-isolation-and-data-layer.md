# A3 · 多团队数据隔离、迁移与存储层

- **定位**：定义 Memoh Cloud 2.0 的数据面边界划分、多团队（`Team`）纵深隔离防线、PgBouncer 弹性连接池与事务并发规范、零停机数据库迁移铁律、统一写幂等契约以及大对象/热冷存储分工。
- **状态**：`Proposed Baseline`（单一 PostgreSQL 18 主 OLTP 库 `Main DB`、Go `Store` 表前缀软隔离、全量 `FORCE RLS`、`Pattern A` 统一主库迁移、PgBouncer 兼容与零停机迁移红线［`A3-D1 ~ A3-D4`］均已锁定；仅留 **1 项对外 ID 选型（`A3-D5`）** 供团队评审确认）。
- **术语约定**：项目内统一使用 **团队（`Team` / `team_id`）** 作为数据归属与隔离根单元。本模块工程术语见 [架构术语词典](glossary.md)，身份与安全术语见 [IAM 术语词典](../domains/iam/glossary.md)。
- **关联纯技术标准**：[PostgreSQL 多租户隔离、连接池与零停机迁移](../standards/postgres-multi-tenancy-and-migrations/README.md) · [HTTP 写幂等、UUIDv7 与 RFC 9457 错误格式](../standards/http-idempotency-and-identifiers/README.md) · [AWS 多租户 SaaS 架构](../standards/aws-saas-architecture/README.md) · [GDPR 数据擦除标准](../standards/gdpr-data-erasure/README.md)。

---

## 一、数据面总体拓扑：单一主 OLTP 库（`Main DB`）+ Go `Store` 软隔离 + 独立 Cloud 分析库

2.0 彻底摒弃过早按“平台控制面 / 业务产品面”强拆两套 OLTP 数据库所带来的双连接池、双 River 队列与分布式补偿复杂度——所有 OLTP 业务域（`iam`、`audit`、`notifications`、`billing`、`webhook`、`llm`、`agentruntime` 及核心 Agent 产品域）**共享唯一主 PostgreSQL 18 OLTP 数据库（`Main DB`）**（单一主连接池 `*db.Pool`、单一 `PgBouncer` 事务池、单一 `River` 作业队列、单一 `sys_domain_events` + `event_inbox` 事务型 Outbox，以及 `:8081` 职员管理面可选隔离只读连接池 `AdminROPool`）；仅非 OLTP 高吞吐分析遥测（**`Analytics DB`**）保持为独立 Cloud 专属物理存储：

```mermaid
flowchart TB
    subgraph Compute["计算面（5 核心服务无状态多副本弹性扩缩）"]
        direction LR
        API["api（全站统一 ConnectRPC / HTTP / WS）\n主库 *db.Pool (role_app_tenant)\n+ 可选 :8081 AdminROPool (role_admin_ro)"]
        Worker["worker（全站统一队列 / 事件扇出 / 对账）\n单一主库 River 实例 (role_worker)"]
        GW["llm-relay / sandbox-gateway / tunnel-gateway\n专职隔离数据面舱（零 DB 直连）"]
    end

    subgraph Pooling["连接池层（防弹性扩容打爆 PG max_connections）"]
        direction LR
        PGB["PgBouncer / RDS Proxy\n(Main DB Transaction Pooling)"]
    end

    subgraph Storage["分层存储底座（Multi-AZ 高可用）"]
        direction LR
        MainDB["Main DB（单一主 OLTP 库）\nPostgreSQL 18 (含 pgvector · 主备 + 只读副本预留)\nsys_* · iam_* · audit_* · notif_* · bill_* · wh_* · llm_* · agt_* · Agent 域表"]
        Redis["Redis / Valkey (HA)\nOpaque Session / 分布式限流 / Streams 削峰"]
        Obj["S3 / OSS 对象存储\n大文件预签名直传 / WORM 审计归档 / Parquet 冷湖"]
        Analytics["Analytics DB（Cloud 专属独立物理库）\n活跃度 / 用量与毛利预聚合（不进主 OLTP 库）"]
    end

    API --> PGB
    Worker --> PGB
    PGB --> MainDB
    API & Worker & GW --> Redis
    API & Worker --> Obj
    API & Worker -.->|"异步遥测微批 / 管理面 BI 只读"| Analytics
```

### Go 侧 `Store` 软隔离与跨领域外键禁令（DDD + 模块化单体最佳实践）
虽然全量 OLTP 域共处单一 `Main DB`，但架构通过 **CI `tools/migrationlint` + `policy/` AST 门禁** 严格锁死模块化边界，绝不退化为大泥球：
1. **表前缀排他归属与 `internal/store/` 唯一入口**：每个业务领域仅允许在自身 `domains/<domain>/internal/store/`（商业域为 `ee/domains/<domain>/internal/store/`）内访问本域专属前缀表（`iam_*`、`audit_*`、`bill_*`、`wh_*`、`notif_*`、`llm_*`、`agt_*` 等；平台底座表为 `sys_*`），**严禁在 `internal/store/` 之外访问数据库，严禁跨领域 SQL `JOIN` 或直查他域表**；
2. **严禁跨领域 SQL `FOREIGN KEY`（`REFERENCES <other_domain>_*`）**：遵循 Vaughn Vernon *Effective Aggregate Design*「按唯一标识引用其他聚合（Reference Other Aggregates by Identity）」与 Shopify *Deconstructing the Monolith* 模块化单体准则，同时彻底消除高频业务子表写入在根表 `iam_teams` 父行上触发 PostgreSQL `FOR KEY SHARE` 行锁争用与 `MultiXact ID` 膨胀风暴——**同域内部**强父子关系允许建立外键（如 `iam_team_members -> iam_teams`），**跨领域**资源生命周期清理统一走异步 CloudEvents（如 `iam.team.deleted.v1`）。这为未来任何高吞吐域超出单主库容量时保留了**零 SQL 重写的逻辑复制平滑拆库路径**；
3. **只读隔离与非 OLTP 负载物理剥离**：`:8081` 管理台跨团队检索绑定独立只读 `AdminROPool`（可随时零改造切往只读副本）；高频活跃度统计与多维遥测事件**绝不写 `Main DB` OLTP 热表**，独立进入 Cloud `Analytics DB` 管道。

---

## 二、多团队数据隔离纵深防线

多团队 SaaS 最致命的事故是“接口漏写 `WHERE team_id = $1` 导致跨团队串数据”。2.0 采用 **4 层纵深防线**，绝不把数据隔离押在“每位开发者每次都记得手写过滤条件”上：

1. **表结构与索引铁律（Team-as-Root）**
   * 所有归属团队的业务表强制包含 `team_id UUID NOT NULL`；
   * 业务唯一约束与高频查询索引**强制以 `team_id` 为前导列**（如 `UNIQUE (team_id, slug)`、`INDEX (team_id, created_at DESC)`），既防不同团队命名撞车，又保证开启行级安全时命中索引而非全表扫描；
   * **同域内部**的强父子表推荐采用复合外键 `FOREIGN KEY (team_id, parent_id) REFERENCES <same_domain>_parent(team_id, id)`，从数据库约束层杜绝“A 团队的子记录误挂到 B 团队父记录下”（跨领域表之间严禁建 SQL 外键）。
2. **Store 与 [非泛型不透明事务令牌（Opaque `db.Tx`）](glossary.md#opaque-tx-token) 编译期契约**
   * 所有归属团队的 `store` 方法签名按读写意图强制接收由 `kernel/db` 签发的非泛型不透明令牌：读方法接收 `db.Reader`（仅由团队读事务 `db.ReadTx` 与写事务 `db.Tx` 实现，**裸 `*db.Pool` 无法编译通过**），写与 `FOR UPDATE` 方法接收 `db.Tx`（`db.ReadTx` 无法编译通过）；
   * 事务入口（`db.TeamTransactor`）只消费已验签 `AuthContext` 中的 `teamID`（**严禁**从 HTTP Query/Body 盲信 `team_id`），`sqlc` 编译期生成强类型 SQL，CI 规则校验所有团队表 SQL 必须显式按 `team_id` 约束。
3. **PostgreSQL [RLS（行级安全策略）](glossary.md#pg-rls) 全量内核兜底（`A3-D2` 已锁定）**
   * 业务进程使用**非超级用户、且严格关闭 `BYPASSRLS`** 的专用数据库角色（DDL 迁移另走独立高权角色）；
   * 所有团队表（`team_id UUID NOT NULL`）一律开启 `ENABLE ROW LEVEL SECURITY` 与 **`FORCE ROW LEVEL SECURITY`**（防止表所有者绕过策略）；
   * 事务入口由内核统一执行 **`SELECT set_config('app.team_id', $1, true)`**（PostgreSQL 扩展协议下绑定参数无法直接用于 `SET LOCAL app.team_id = $1`，而 `set_config(..., true)` 等价事务局部生效且同时兼容 `ReadWrite` 与 `pgx.ReadOnly` 事务）；RLS 策略统一写成 `team_id = NULLIF(current_setting('app.team_id', true), '')::uuid`（同时覆盖 `USING` 与 `WITH CHECK`），缺少上下文或重置为空字符串时安全返回 0 行并拒绝写入（[Fail-Closed](../domains/iam/glossary.md#complete-mediation-fail-closed)），不触发空串转 UUID 异常；
   * **全库零 `BYPASSRLS` 角色分离与 Worker / Admin 标准解法**（严禁给任何应用登录角色授 `BYPASSRLS`，也严禁在业务角色里用 `OR app.is_admin = 'true'` 开关绕过 RLS——前者破坏托管 PG 兼容性且难以按表审计，后者易被提权并破坏 `(team_id, ...)` 索引规划）：
     * **受控跨团队只读角色（`NOLOGIN` + `INHERIT FALSE` + `SET LOCAL ROLE`）**：建立 `NOLOGIN` 角色 `role_system_ro`，仅对白名单表授予 `SELECT` 与显式 RLS 策略 `CREATE POLICY system_read ON <whitelisted_table> FOR SELECT TO role_system_ro USING (true)`（在 `pg_policies` 中清晰可审计）；再将其以 **`WITH INHERIT FALSE, SET TRUE`**（PG 16+）授给 `role_worker` 与 `role_admin_ro` 登录角色——平时完全受 `FORCE RLS` 锁死，仅在内核 `WithinSystemTx`（`READ ONLY` + `REPEATABLE READ`）内执行 **`SET LOCAL ROLE role_system_ro`**，事务结束自动复位（100% 兼容 PgBouncer Transaction Pooling）；进程启动 `SelfCheck` 与 CI 系统目录测试强制校验全库应用登录角色**零 `rolsuper`、零 `rolbypassrls`**；
     * **五类最小权限数据库角色**：① `role_app_tenant`（`NOBYPASSRLS`，供 `api:8080` 主站与回调路径 `*db.Pool` 持有；策略纯粹绑定 `TO role_app_tenant`；对其仅开放不可变事件归档表 `sys_domain_events` 的 `INSERT` 与 `river_job` 的 **`SELECT, INSERT, UPDATE (kind)` + `USAGE, SELECT ON SEQUENCE river_job_id_seq`**——River v0.51+ `InsertTx` 的 `ON CONFLICT DO UPDATE SET kind = river_job.kind` 在查询计划期强检 `UPDATE (kind)`，仍保持零 `DELETE` 及零 `river_leader`/`river_queue` 权限）；② `role_worker`（`NOBYPASSRLS`，供统一 `worker` 的 `Main DB` `*db.Pool` 持有，拥有 `river_*` 完整 DML 与 `INHERIT FALSE` 的 `role_system_ro`）；③ `role_admin_ro`（`NOBYPASSRLS`，仅供 `api:8081` 可选独立只读 `AdminROPool` 持有，经 `SET LOCAL ROLE role_system_ro` 走只读白名单，与主站 `role_app_tenant` 池物理隔离）；④ `role_system_ro`（`NOLOGIN` + `INHERIT FALSE` 受控跨团队只读角色）；⑤ `role_migrator`（仅 K8s 迁移 Job / 启动迁移与 `rivermigrate` 持有）；
     * **Worker 两段式扇出**：90% 单团队任务（载荷必带 `team_id`）直接走 `WithinTeamTx` + `set_config('app.team_id', $1, true)`；少数全局周期扫描（如过期免费槽回收、过期软锁检查）在 `worker` 内经 `WithinSystemTx`（`READ ONLY` + `SET LOCAL ROLE role_system_ro`）扫出 `(team_id, id)` 清单并派发为单团队 River Job，**实际业务写入仍收回 `FORCE RLS` 沙盒内执行**；
     * **管理面（`api:8081`）双轨访问**：单团队排障/修改在同事务记录 `Staff Admin Audit` 后仍绑定目标 `team_id` 走 RLS 路径（防误伤他队）；仅跨团队搜索/汇总走 `:8081` 独占的只读 `AdminROPool`（`role_admin_ro`）白名单路径并强制经过审计包装 `WithAdminAuditScope(staffID, reason)`（注意：因 `WithinSystemTx` 为物理 `READ ONLY` 事务，`WithAdminAuditScope` 必须**先经 `db.GlobalExec` 独立提交 `audit_staff_events` 记录［写失败直接拒绝执行，Fail-Closed］，再开启 `WithinSystemTx`**，详见 [Audit 2.0 基线](../domains/audit/baseline.md)）；
     * **本地防漂移纪律**：本地 `docker-compose` 与自动化测试严禁使用 `postgres` 超级用户跑业务代码，必须从第一天使用 `role_app_tenant`、`role_worker` 与 `role_system_ro`，避免“本地全过、上预发 RLS 炸一片”。
4. **自动化串户回归测试**
   * 数据层测试套件必须包含跨团队隔离断言：构造 `Team A` 与 `Team B` 同类型资源，验证使用 `Team A` 上下文（或空上下文）访问 `Team B` ID 时稳定返回 `NotFound` / 0 行，不暴露资源存在性。

---

## 三、弹性连接池、事务边界与数据建模规范

### 1. [PgBouncer Transaction Pooling](glossary.md#pgbouncer-transaction-pooling) 生产兼容铁律
为了支持 K8s HPA / KEDA 弹性扩缩容至数十个 Pod 而不打爆 PostgreSQL `max_connections`：
* 生产环境在应用与 PostgreSQL 之间统一部署 **PgBouncer（Transaction Pooling 模式）** 或云厂商 RDS Proxy，同时锁死单 Pod 的 `pgxpool.MaxConns`；
* **严禁依赖任何跨事务的 Session 级状态**：禁止使用会话级 `SET`、会话级临时表或跨事务持有的 Advisory Lock；任何上下文变量（如 `app.team_id`）必须且只能在事务内使用 **`SET LOCAL`**；
* `pgx/v5` 需显式适配 Transaction Pooling（匹配 PgBouncer 1.21+ 协议级预编译语句支持，或采用 `QueryExecModeCacheDescribe` / Simple Protocol 防止命名语句错乱）；
* **River 队列与 Transaction Pooling 兼容条款**：API 进程的 Insert-Only River 客户端 100% 兼容 PgBouncer Transaction Pooling；Worker 进程的活跃 River 客户端默认显式启用 **`PollOnly: true`**（如 `200ms–500ms` 轮询）同走 Transaction Pooling，避免默认 `LISTEN/NOTIFY` 在交易池失效或 KEDA 扩缩泄漏 Session 连接（仅极少数硬需亚 50ms 延迟的场景，才另配独立 1 连接直连 Session DSN 专供 Notifier）；
* 若使用长时间 DDL 迁移，必须走绕过 Transaction Pooling 的独立直连配置，不占用交易池；同时禁止在高频业务事务内直接执行 `NOTIFY`（PostgreSQL `PreCommit_Notify` 会获取实例级 `AccessExclusiveLock` 串行化全库提交）。

### 2. 事务边界、显式非泛型不透明令牌与 `sqlc` 持久化规范
* **全面禁止 `context.Context` 隐式事务传播与事务嵌套**：
  * 2.0 **严禁**把 `pgx.Tx` 藏进 `ctx` 自动向下传递（杜绝只读事务吞写、行锁 `FOR UPDATE` 静默自动提交、`errgroup` 并发共用单连接触发 `conn busy` 以及单测“空事务假绿”等经典事故）；
  * `kernel/db` 仅在 `ctx` 中置入一个不可执行的布尔嵌套哨兵 `inTxCtxKey`——一旦在已开启事务内误调嵌套 `WithinTeamTx`/`WithinTeamRead`/`WithinGlobalTx`，立刻返回 `db.ErrNestedTx` 防连接池自死锁。
* **简洁非泛型不透明事务令牌（`kernel/db` + `kernel/db/raw`）**：
  * 连接池由 `db.Open(ctx, cfg)` 初始化为非泛型 `*db.Pool`（及 `:8081` 可选只读 `AdminROPool`），底层解包函数物理隔离在 **`kernel/db/raw`**；对外 `kernel/db` 暴露干净无泛型噪声的不透明令牌与事务接口：
    * **团队 RLS 令牌（`db.TeamTransactor`）**：`db.Tx`（读写事务）、`db.ReadTx`（`pgx.ReadOnly` 只读事务）、`db.Reader`（仅由 `db.Tx` 与 `db.ReadTx` 实现，编译期硬性拦截裸 `*db.Pool` 直查 RLS 表）；
    * **全局非 RLS 句柄（`db.GlobalTransactor`，用于 `iam_users`、`iam_sessions`、`audit_staff_events` 等全局表）**：`db.GlobalTx`、`db.GlobalReader`、`db.GlobalExec`（由 `pool.Global()` 与 `db.GlobalTx` 实现，编译期拦截只读句柄误写）。
  * `service/` 仅导入 `kernel/db` 传递不透明令牌，IDE 与编译器均不可见 `Exec`/`Query`/`Commit`/`Unwrap*`；`depguard` + `policy/` AST 门禁将 `kernel/db/raw` 严格锁死在 `kernel/*`、`domains/*/internal/store/*` 与 `ee/domains/*/internal/store/*`。
* **显式事务入口、取消回滚与重试纯净性**：
  * 常规入口提供 **`WithinTeamTx(ctx, teamID, fn)`**（默认 `READ COMMITTED` + 对 SQLSTATE `40001`/`40P01` 最多 3 次带抖动重试）、**`WithinTeamTxWithOpts(ctx, teamID, opts, fn)`**（按需指定 `SERIALIZABLE` 或关闭重试）、**`WithinTeamRead(ctx, teamID, fn)`**（`pgx.ReadOnly` + `set_config`）以及全局表 **`WithinGlobalTx`** / **`WithinGlobalRead`**；
  * 错误返回或 `panic` 时统一使用 **`context.WithoutCancel(ctx)` + 5s 超时**执行 `Rollback`，保证调用方取消请求时绝不泄漏脏连接回池；
  * **事务内绝对禁止外部网络 IO 与非幂等外部副作用**：严禁在事务闭包内调上游 LLM、支付网关、Kibotos 或跨进程 RPC，且闭包体必须保持重试纯净（`40001`/`40P01` 自动重试时不重复累积外部切片或外部状态）；
  * **固定锁序 `READ COMMITTED` 为主**：多行/多表行锁按全局约定固定顺序（如按主键 UUID 升序或固定表序）获取以彻底消除死锁；无法锁未创建行的强并发不变量采用 **数据库约束 TCC（部分唯一索引）**（参见 [IAM 词典 · TCC 槽位预留](../domains/iam/glossary.md#tcc-soft-lock)）或白名单 `SERIALIZABLE` + 自动重试。
* **`sqlc` 与 PostgreSQL 18 工程规范（根 `sqlc.yaml` 指向 `schema: "db/migrations"`，闭源 `ee/sqlc.yaml` 指向 `schema: "../db/migrations"` 与 `ee/db/migrations/analytics`，生成代码分散落各域 `internal/store/sqlcgen/`）**：
  * 统一启用 `sql_package: "pgx/v5"`、`emit_methods_with_db_argument: true`、`emit_empty_slices: true`、`emit_pointers_for_null_types: true`；
  * 因 `sqlc` 对 `overrides` 不自动套用 `emit_pointers_for_null_types`，凡覆盖类型（如 `uuid` → Go 1.27 标准库 `uuid.UUID`［底层 `[16]byte` 与 `pgx/v5` 零适配直通，彻底零 `google/uuid` 依赖］、`timestamptz` → `time.Time`）必须**成对声明非空与可空两条规则**（默认 `nullable: false` 值类型 + `nullable: true, pointer: true` 指针类型），确保 `store/` 彻底零 `pgtype.*` 样板；
  * 直接吃满 **PostgreSQL 18** 原生能力：云盘下启用 **AIO（异步 I/O）** 加速扫描与 `VACUUM`；联合索引 `(team_id, ...)` 受益于 **B-Tree Skip Scan** 减少冗余单列索引；状态机/审计变更优先使用 **`UPDATE/DELETE ... RETURNING old.col AS old_col, new.col AS new_col`** 单往返拿变更前后快照（配合 `sqlc` 显式列别名）；默认启用 **Data Checksums** 防静默磁盘位翻转。

### 3. 主键、时间与金额数据类型红线
* **主键与对外 ID 基线（推荐 Stripe / TypeID 风格前缀 ID，其余备选见 `A3-D5`）**：
  * **推荐形态（`kernel/typeid` ~80 行零外部依赖）**：定义泛型值类型 `type ID[P Prefix] [16]byte`（基于 Go 1.27 标准库 `uuid.NewV7()`，高敏隐匿时序实体可选 `uuid.NewV4()`；具体域在 `public/ids.go` 声明如 `TeamID` [`tm`]、`UserID` [`usr`]、`InvoiceID` [`inv`]）。因底层即 `[16]byte`，**零 `pgx` 依赖即可与 `pgx/v5` 及 PostgreSQL 18 原生 16B `uuid` 列二进制直通**（含 `*ID[P]` 可空）；在 JSON / URL / 日志边界通过 `MarshalText`/`UnmarshalText`/`AppendText` 自动编解码为 `<prefix>_<26位小写 Crockford Base32>`（如 `tm_01h455vb4pex5vsknk084sn02q`，无连字符可双击全选，前缀错传边界直接 `400` 拦截，编译期彻底杜绝 `UserID`/`TeamID` 传串）；
  * **不可妥协的两条硬红线**：① **严禁将 `TEXT`/`VARCHAR` 字符串直接作为 PostgreSQL 代理主键**（避免索引膨胀 2–4 倍）；② **严禁将「前缀 + 裸自增数字」（如 `usr_10042`）作为对外资源主键**（泄商业总量 + 放大 IDOR 遍历，仅允许用于团队作用域内的可读业务编号，如发票号 `MEM8F2A1-0001`、工单号 `#42`）；
  * 若底层采用 [UUIDv7 / `RFC 9562`](glossary.md#uuidv7)，直接调用 Go 1.27 标准库 `uuid.NewV7()` 或 PostgreSQL 18 原生 `uuidv7()`，禁止引入第三方 UUID 库，CI 禁调隐式随机的 `uuid.New()`。
* **金额与计量禁用浮点**：所有货币金额、钱包余额、Token 计费严禁使用 `FLOAT`/`DOUBLE`，统一按最小货币单位存 `BIGINT` 或精确 `NUMERIC`。
* **时间统一 `TIMESTAMPTZ`（UTC）**：所有数据库时间列一律使用带时区的 `TIMESTAMPTZ` 并统一以 UTC 存取。

---

## 四、零停机数据库迁移规范（[Expand-and-Contract](glossary.md#expand-and-contract)）

弹性扩容与滚动升级期间，旧版 Pod 与新版 Pod 必然同时在线并共用同一数据库。所有 DDL 变更必须通过以下 **5 条工程铁律**：

```mermaid
flowchart LR
    P1["阶段 1 · Expand（兼容扩展）\n新增列/表/索引(CONCURRENTLY)\n新旧版本代码同时可读写"] --> P2["阶段 2 · Rollout（双写与回填）\n滚动上线新版应用写新结构\n后台分批回填历史数据"]
    P2 --> P3["阶段 3 · Contract（安全收缩）\n确认旧版 Pod 全部下线后\n下个发布窗口删除废弃列/约束"]
```

1. **禁止原地破坏性 DDL**：改列名、改字段类型、直接删列、给已有大表直接加非空且无默认值的 `NOT NULL`，一律拆成 Expand 与 Contract 两个独立发布窗口执行。
2. **强制锁超时护栏（防阻塞线上全站）**：每条在线迁移脚本开头必须设置 `SET lock_timeout = '2s'; SET statement_timeout = '30s';`——获取 `ACCESS EXCLUSIVE` 锁超过 2 秒宁可让迁移 Job 快速失败重试，绝不允许阻塞队列拖垮线上业务读写。
3. **并发建索引与两步加约束**：线上建索引必须用 `CREATE INDEX CONCURRENTLY`（不阻塞写）；给大表加 `CHECK` 或外键约束必须先 `ADD CONSTRAINT ... NOT VALID`（毫秒拿元数据锁），再单独执行 `VALIDATE CONSTRAINT`（仅拿 `SHARE UPDATE EXCLUSIVE` 锁不阻塞读写）。
4. **警惕全表重写陷阱**：PostgreSQL 11+ 中 `ADD COLUMN ... DEFAULT <常量>` 为瞬时元数据操作，但带**易变函数默认值**（如 `DEFAULT random()`）或更改字段类型（如 `INT -> BIGINT`）仍会触发全表重写，需纳入 CI 迁移 Lint 检查。
5. **独立发布门禁、只向前滚与幂等回填**：迁移始终由独立的 K8s Job（`migrations` release）在应用滚动升级前执行，生产环境**严禁执行 `schema down`**（回退靠向前发布修补迁移 + 业务闸门止血，本地/CI 保留 `up → down → up` 验卫生）；迁移 DDL 须保证可重放，且一次性数据回填**严禁以 `WHERE target_table IS EMPTY` 判重**（防重放误把已下架数据重新激活），须使用显式回填完成标记或独立幂等作业。
6. **`Pattern A` 统一主库迁移流与 Open-Core 私有逻辑隔离（GitLab / Coder / Mattermost 行业标准）**：
   * **共享主 OLTP 库（`Main DB`）**：开源表（`sys_*`、`iam_*`、`audit_*`、`notif_*`、`llm_*`、`agt_*` 等）与共享主库商业表（`bill_*`、`wh_*` 等）的 DDL 迁移**全部扁平存放在根级唯一目录 `db/migrations/*.sql`**（采用原厂 `goose` UTC 时间戳文件名 + 单一 `goose_db_version` 版本表 + `goose.WithAllowOutofOrder(true)` 支持多分支并行合入补跑 + 开源 `Squawk` 与 `tools/migrationlint` 门禁）。在开源自托管环境中，商业表仅作为无害的 0 行空表存在，而 100% 商业 Go 代码与 `sqlc` 查询严密保留在私有 `/ee/domains/*` 中（`ee/sqlc.yaml` 直接引用 `schema: "../db/migrations"`），彻底消灭双迁移版本表交错依赖问题；
   * **Cloud 专属独立物理库（`Analytics DB`）**：其 DDL 迁移私有存放于 **`ee/db/migrations/analytics/*.sql`**。

---

## 五、统一写幂等契约与热冷/大文件存储分工

### 1. 标准化写幂等协议（[Idempotency-Key](glossary.md#idempotency-key)）
依据 [HTTP 写幂等与 RFC 9457 标准](../standards/http-idempotency-and-identifiers/README.md)，所有会产生不可逆副作用的核心写接口（建队、创建订阅、充值/支付、开通云沙箱等）由内核中间件统一提供幂等保障：

* **强绑定作用域**：幂等主键为 `(team_id, actor_id, method, route_pattern, idempotency_key)`，杜绝跨团队或跨接口键碰撞；
* **请求指纹防篡改**：对规范化请求体计算 `SHA-256` 摘要（`request_fingerprint`）入库；
* **四态确定性裁决**：
  1. **首次到达**：原子写入 `IN_PROGRESS` 占位记录（带过期窗口防崩溃死锁）后放行执行，成功结算时在同一事务或提交后保存状态码与响应体并置 `COMPLETED`（默认保留 24 小时）；
  2. **同 Key + 同指纹 + `COMPLETED`**：直接重放已保存响应，零重复执行；
  3. **同 Key + 同指纹 + `IN_PROGRESS`**：返回 `409 Conflict`（附 `Retry-After` 与 RFC 9457 详情），告知客户端并发请求尚未结束；
  4. **同 Key + 不同指纹**：直接拒绝返回 `422 Unprocessable Content`（RFC 9457），防止客户端复用旧 Key 误传不同参数；
  5. **未结算的 5xx / 瞬时故障**：释放或标失败回收 Key，允许客户端携带原 Key 安全重试。

### 2. 大文件直传与热冷分层
* **大对象不进数据库、不穿主 API 网关**：用户上传的头像、知识库文档、对话附件与导出文件统一走「API 鉴权签发 S3/OSS 预签名 URL → 客户端直传对象存储 → 回调或确认接口仅将元数据写入数据库」，保护主网关带宽与数据库体量。
* **按时间分区与冷归档**：审计日志、用量账单明细、以及 Memoh 历史消息等只增不改的高增长表，设计期预留 PostgreSQL 声明式按月分区（Declarative Partitioning），过期分区按合规策略冷归档至对象存储（审计表进 [WORM](../domains/iam/glossary.md#worm-audit)）后整分区 `DROP`，彻底消除大表 `DELETE` 引发的 Vacuum 膨胀风暴。

---

## 六、A3 数据层架构决策汇总（`A3-D1 ~ A3-D4` 已锁定 · `A3-D5` 待确认）

| 编号 | 议题 | 备选方案与核心权衡 | 结论 / 推荐倾向 |
| --- | --- | --- | --- |
| **A3-D1** | **库内 Schema 与领域表边界组织方式？** | **A. 单一主 OLTP 库（`Main DB`）内单 Schema + 域表前缀（`iam_*`/`audit_*`/`bill_*`/`wh_*`/`notif_*`/`llm_*`/`agt_*`）+ Go `internal/store/` 排他软隔离 + CI `migrationlint`/`policy` 门禁**：零多迁移流 DAG 编排摩擦、单连接池完美适配 PgBouncer Transaction Pooling，同时严格禁止跨领域 `JOIN` 与跨领域 `FOREIGN KEY`<br>**B. 一域一 Schema（`iam.*`/`billing.*`）+ 每域独立迁移版本表**：引入多迁移流编排与 `search_path` / PgBouncer 摩擦 | **直接锁定 A（单一 `Main DB` + 域表前缀 + Go `Store` 软隔离 + 严禁跨领域 `JOIN`/外键）** |
| **A3-D2** | **PostgreSQL `FORCE RLS` 的启用范围？** | **A. 全量团队表（`team_id UUID NOT NULL`）强制开启 `ENABLE / FORCE ROW LEVEL SECURITY` + 事务内 `SELECT set_config('app.team_id', $1, true)`**：数据库内核级兜底防串户，跨团队管理台与后台扫描走零 `BYPASSRLS` 的 `role_system_ro`（`NOLOGIN` + `INHERIT FALSE`）<br>**B. 仅部分高敏表开启 `FORCE RLS`**：少了内核级统一硬兜底 | **直接锁定 A（全量团队表 `FORCE RLS` + 零 `BYPASSRLS`）** |
| **A3-D3** | **数据库迁移与 Open-Core 迁移目录组织（`Pattern A`）？** | **A. `Pattern A`（GitLab / Coder / Mattermost 标准）：共享 `Main DB` 全量迁移扁平置于根 `db/migrations/*.sql`，由原厂 `goose` 单一 `goose_db_version` 表 + `WithAllowOutofOrder(true)` + 开源 `Squawk` + `tools/migrationlint` 追踪（商业逻辑与 `sqlc` 查询私有保留在 `/ee/domains/*`，独立物理库 `Analytics DB` 迁移置于 `ee/db/migrations/analytics/*.sql`）**<br>**B. 双迁移目录双版本表 / GitLab `post_migrate` / `pgroll` / `Atlas`**：引入开源与闭源迁移时序冲突或重型工具链绑定 | **直接锁定 A（`Pattern A` 根级统一 `db/migrations/*.sql` + 单 `goose_db_version` + `WithAllowOutofOrder(true)` + `Squawk` + `migrationlint`）** |
| **A3-D4** | **OLTP 数据库物理拆分策略？** | **A. 消除过早的“平台库 / 产品库”双 OLTP 库拆分，全量 OLTP 域合并共享唯一 PostgreSQL 18 `Main DB`（单 `*db.Pool` + 单 `PgBouncer` + 单 `River` + 单 `sys_domain_events`/`event_inbox` + 可选 `:8081 AdminROPool`），仅非 OLTP 分析遥测 `Analytics DB` 独立为 Cloud 专属物理库**<br>**B. 首日强拆两套 OLTP 物理库与两套 River**：过早引入双连接池、双队列与跨库事件投递负担 | **直接锁定 A（单一主 OLTP 库 `Main DB` + 独立 Cloud `Analytics DB`；靠零跨领域 `JOIN`/外键保住未来按需逻辑复制零重写拆库能力）** |
| **A3-D5** | **主键与对外资源 ID 形态选型？** | **A. Stripe / TypeID 风格强类型前缀 ID（推荐基线）**：PG 18 存原生 16B `uuid`（常规用 `UUIDv7`，高敏隐匿时序实体可选 `UUIDv4`），Go 侧 `type ID[P] [16]byte` 零适配直通 `pgx/v5`，API/URL/日志自动编解码为 `tm_<26位Base32>`；编译期防串 ID、前缀错传直接 400、双击全选、零额外索引；缺点是直查 DB 为 hex UUID 需轻量 SQL 函数/小工具互转<br>**B. 全站统一裸 `UUIDv7`（16B 原生 `uuid`）**：零编解码层、日志/API/DB 肉眼一致，大表索引与 WAL 优于 UUIDv4；缺点是无法一眼区分实体类型、对外暴露创建时间、中小表体感收益有限<br>**C. 分层混用裸 UUID（大流水表 `UUIDv7` + 低频外部实体 `UUIDv4`）**：大表吃满 B-Tree 顺序追加与 WAL 减负，`users`/`teams` 等不泄时间；缺点是无类型前缀且规则略分裂<br>**D. 原生 8B `BIGINT IDENTITY` + 边界 64-bit 可逆混淆（如 `usr_73918402651`）**：索引与外键内存减半、不泄总量与时间；缺点是全局混淆盐永久不可轮换、无法插库前预生成 ID、排障需解码 | **强烈偏向 A（Stripe / TypeID 风格前缀 ID，PG 底层原生 16B `uuid` + Go 1.27 `ID[P] [16]byte`）**；B / C / D 并列保留供团队成员审阅对照（硬红线不变：禁 `TEXT` 代理主键、禁对外裸自增数字） |
