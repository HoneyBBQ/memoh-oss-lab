# PostgreSQL 多租户隔离、连接池与零停机迁移规范速查导读

> **标准/参考全称**：PostgreSQL 17 Official Documentation（§5.9 Row Security Policies、§5.10 Schemas、§13.2 Transaction Isolation、§13.3 Explicit Locking、SQL `SET`）& PgBouncer Official Documentation（Pooling Modes & SQL Feature Map）  
> **发布机构**：PostgreSQL Global Development Group / PgBouncer Project  
> **当前版本**：PostgreSQL 17；PgBouncer 1.26.x（含 1.21+ 协议级 Prepared Statements 支持）  
> **一句话定位**：定义多租户 SaaS 关系型数据层的**引擎级租户硬隔离（Database/Schema 边界与 RLS 纵深防线）**、**PgBouncer `Transaction Pooling` 兼容铁律**、**Expand-and-Contract 零停机 DDL 迁移**以及**事务并发隔离与防死锁工程规范**。

---

## 1. 核心定位与适用边界

### 解决什么问题
- **将多租户隔离防线下沉至数据库引擎**：通过角色最小权限、Row-Level Security（RLS）强制策略与事务级上下文注入，即便业务 SQL 遗漏 `WHERE tenant_id = ?`，PostgreSQL 引擎层仍会阻断跨租户读、写、改、删。
- **消除高并发连接池复用引发的上下文串用与协议冲突**：确立 PgBouncer `Transaction Pooling` 模式下严格兼容的 SQL 写法，安全支撑数万并发客户端复用少量后端数据库连接。
- **保障生产库在线演进零锁表停机**：结合 PostgreSQL 锁冲突矩阵与 Expand-and-Contract（先扩后缩）发布流程，避免 `ACCESS EXCLUSIVE` 锁队列雪崩、意外全表重写及滚动发布期间的新旧代码 Schema 不兼容。
- **提供确定性的并发一致性与无锁/防死锁工程范式**：界定 `READ COMMITTED` + 固定加锁顺序、`SERIALIZABLE`（SSI 重试）与部分唯一索引（Partial Unique Index）的适用场景。

### 不解决什么问题
- **不替代应用层身份认证与细粒度业务鉴权（RBAC/ABAC）**：RLS 仅负责划定租户数据硬边界，不校验身份令牌签名，也不能替代租户内部的角色权限校验；注入数据库的 `tenant_id` 必须来自经可信认证层验签的不可伪造上下文。
- **不涵盖物理集群高可用、分片与灾备运维拓扑**：流复制、自动故障转移、物理备份恢复（WAL 归档）及跨区域分布式分片属于数据库基础设施运维规范范畴。
- **不覆盖非关系型数据存储的租户隔离**：缓存（Redis）、消息队列、全文搜索引擎与对象存储仍需各自实施命名空间隔离、上下文透传与作用域凭证策略。

---

## 2. 核心机制与工程规范

### 2.1 多租户 PostgreSQL 隔离模式对比

根据 PostgreSQL 17 §5.10（Schemas）：单个 PostgreSQL 集群可包含多个 Database，**每个客户端连接只能访问所连单一 Database 中的数据**（Role 属于集群级共享对象，但可通过 `CONNECT` 权限严格限定其可访问的数据库）；而同一 Database 内的 Schema 仅是逻辑命名空间，彼此并非物理隔离——拥有权限的角色可通过 `schema.table` 跨 Schema 访问。

| 隔离模式 | 物理/逻辑边界 | 跨边界查询与事务 | 连接池与 Catalog 开销 | 迁移运维复杂度 | 典型适用场景 |
| --- | --- | --- | --- | --- | --- |
| **Database-per-Plane / Database-per-Tenant** | 独立数据库（连接级硬边界，不可跨库直接查询） | 不支持跨库 JOIN 与单库 ACID 事务 | 连接池无法跨库复用，高租户数下后端连接数线性膨胀 | 按库独立执行迁移与备份恢复；大客户可独立升级窗口 | **控制面 vs 应用面物理分离**；强合规、数据驻留或高付费企业版（Silo）租户 |
| **Schema-per-Domain / Schema-per-Tenant** | 同库内独立命名空间（`domain_a.tbl` / `tenant_x.tbl`） | 支持同库事务与受控跨 Schema 引用 | Schema 过多（数千级以上）会显著膨胀 `pg_catalog` 并拖慢规划与备份；依赖 `search_path` 切换与连接池冲突 | **Schema-per-Domain** 固定数量易治理；**Schema-per-Tenant** 迁移呈 `O(N)` 放大，部分失败回滚棘手 | **推荐按业务领域划分 Schema（Schema-per-Domain）**；每租户一 Schema 仅适用于租户总数有限（百级以下）的中型 Bridge 场景 |
| **Shared Schema + `tenant_id` + RLS** | 共享表结构，通过 `tenant_id` 分区键 + 引擎级 RLS 强制过滤 | 租户内全表同库事务；全局统计/运营查询需专用受控角色 | **极致连接池复用与零 Catalog 膨胀**，支持毫秒级自助入驻与百万级租户 | 单套 Schema 一次迁移即覆盖全部租户（`O(1)` 复杂度） | **标准云原生多租户 Pool 池化架构（默认首选）** |

> **安全边界提示（PG 17 §5.10.3–§5.10.4）**：把任意可被非超级用户写入的 Schema 加入 `search_path` 等价于信任该 Schema 的所有写入者（攻击者可借同名函数/操作符劫持未限定表名查询）。PostgreSQL 15+ 默认仅允许数据库属主在 `public` Schema 创建对象；**从 PG 14 及更早版本升级的数据库必须显式执行 `REVOKE CREATE ON SCHEMA public FROM PUBLIC;`**，并在生产 SQL 中坚持显式 Schema 限定名或收敛固定 `search_path`。

---

### 2.2 PostgreSQL RLS（Row-Level Security）纵深防线与硬约束

```mermaid
flowchart LR
    Req["1. 认证网关验签 Token<br/>提取不可伪造 tenant_id"] --> Tx["2. 应用开启显式事务 BEGIN<br/>执行 set_config('app.tenant_id', $1, true)"]
    Tx --> Role["3. Runtime App 角色执行 SQL<br/>非 Superuser + NOBYPASSRLS + 仅 DML 权限"]
    Role --> Rls["4. PG 引擎强制拦截<br/>ENABLE + FORCE ROW LEVEL SECURITY<br/>先评估 RESTRICTIVE 与 PERMISSIVE 策略"]
    Rls --> Check{"策略校验结果"}
    Check -- "上下文缺失或 tenant_id 不匹配" --> Deny["Fail-Closed 拦截<br/>读操作返回 0 行 / 写操作抛出 WITH CHECK 错误"]
    Check -- "匹配当前租户" --> Idx["5. 命中 (tenant_id, ...) 联合索引<br/>执行业务查询并返回租户内数据"]
    Idx --> End["6. COMMIT / ROLLBACK<br/>SET LOCAL 自动失效，连接安全归还 PgBouncer"]
```

依据 PostgreSQL 17 §5.9（Row Security Policies）与 `SET` 文档，生产级多租户 RLS 必须同时满足以下 **5 项硬约束**：

1. **角色职责分离（非超级用户 + 显式 `NOBYPASSRLS`）**：`SUPERUSER` 与带 `BYPASSRLS` 属性的角色**始终无条件绕过 RLS**。必须将数据库账号拆分为：
   - **Migration / Owner 角色**：持有建表、建策略与 DDL 权限，仅限 CI/CD 迁移流水线使用，**严禁配置给线上应用进程**；
   - **Runtime App 角色**：显式声明 `NOSUPERUSER NOBYPASSRLS`，仅授予业务表的 `SELECT, INSERT, UPDATE, DELETE`（及序列 `USAGE`）权限。
2. **双开表级强制开关（`ENABLE` + `FORCE ROW LEVEL SECURITY`）**：仅执行 `ENABLE ROW LEVEL SECURITY` 时，**表所有者（Table Owner）默认不受 RLS 约束**；必须同时执行 `FORCE ROW LEVEL SECURITY`，防止任何情况下因使用属主账号导致静默全表越权。开启 RLS 且未建策略时，表进入 **Default-Deny** 状态（零行可读可写）。
3. **`USING` / `WITH CHECK` 双重校验 + `RESTRICTIVE` 租户底线**：
   - `USING` 过滤 `SELECT`、`UPDATE`、`DELETE` 可见的存量行；`WITH CHECK` 校验 `INSERT`、`UPDATE` 产生的新行（杜绝恶意或缺陷代码把行改写归属到其他租户）；
   - 多条 `PERMISSIVE`（默认类型）策略以 **`OR`** 合并，后续若新增业务可见性策略容易意外放宽租户边界；将租户隔离策略定义为 **`AS RESTRICTIVE`** 会以 **`AND`** 强制叠加到一切查询与写入之上（注意：表上必须同时存在至少一条匹配的 `PERMISSIVE` 策略，否则仍会被默认拒绝）。
4. **事务级上下文注入（`SET LOCAL`）与 Fail-Closed 表达式**：
   - 必须通过 `SELECT set_config('app.tenant_id', $1, true);`（等价于 `SET LOCAL`）将已验签的 `tenant_id` 绑定到当前事务生命周期；
   - 策略条件必须采用 `tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid`：当会话未注入参数或注入空串时，`NULLIF` 返回 `NULL`，等值判断永不为 `true`，严格保证 **Fail-Closed**；
   - 针对需要全局读取的备份/巡检任务，若要确保不会因 RLS 静默遗漏数据，可显式设置 `SET row_security = off;`——PG 17 §5.9 明确规定该选项**绝不会绕过 RLS**，而是会在查询本应受 RLS 过滤时直接抛出错误，避免静默数据残缺。
5. **`(tenant_id, ...)` 前导联合索引与防隐蔽信道（Covert Channel）**：
   - 除被标记为 `LEAKPROOF` 的函数外，RLS 策略谓词总在用户查询条件之前评估；所有主键、唯一索引及核心业务索引都应将 `tenant_id` 置于**前导列**（如 `PRIMARY KEY (tenant_id, id)`、`INDEX (tenant_id, created_at DESC)`），避免策略评估触发全表扫描；
   - PG 17 §5.9 特别警示：**唯一约束、主键与外键引用检查始终绕过 RLS**，全局唯一索引可能成为跨租户探测某值是否存在的隐蔽信道；除全局账号标识外，业务唯一约束应统一包含 `tenant_id`（如 `UNIQUE (tenant_id, external_code)`），既符合租户命名空间语义又封堵侧信道。

```sql
-- 1. 分离运行时非特权角色
CREATE ROLE app_runtime NOINHERIT LOGIN PASSWORD '...' NOSUPERUSER NOBYPASSRLS;
GRANT USAGE ON SCHEMA app TO app_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON app.orders TO app_runtime;

-- 2. 强制启用 RLS（即使表属主也受约束）
ALTER TABLE app.orders ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.orders FORCE ROW LEVEL SECURITY;

-- 3. 租户硬边界采用 RESTRICTIVE（AND 强制叠加）+ 基础 PERMISSIVE 放行
CREATE POLICY tenant_isolation_guard ON app.orders
    AS RESTRICTIVE FOR ALL TO app_runtime
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

CREATE POLICY app_runtime_access ON app.orders
    AS PERMISSIVE FOR ALL TO app_runtime
    USING (true) WITH CHECK (true);

-- 4. 以 tenant_id 为前导列的联合索引，避免 RLS 过滤退化为全表扫描
CREATE INDEX CONCURRENTLY idx_orders_tenant_created
    ON app.orders (tenant_id, created_at DESC);
```

---

### 2.3 PgBouncer 连接池模式与 `Transaction Pooling` 兼容铁律

PgBouncer 提供三种池化模式（单连接仅约 `2 kB` 内存开销）：
- **`Session Pooling`**：客户端连接期间独占一条后端连接，兼容全部 PostgreSQL 特性，但无法解决微服务海量空闲连接压垮数据库内存与进程数的问题；
- **`Transaction Pooling`（多租户 OLTP 生产默认）**：仅在事务执行期间为客户端分配后端连接，事务 `COMMIT`/`ROLLBACK` 后连接立即回归池中供其他客户端复用；
- **`Statement Pooling`**：禁止多语句事务（强制 autocommit），不适用于常规事务型应用。

基于 PgBouncer 官方 **SQL Feature Map for Pooling Modes** 与 PG 17 `SET` / §13.3.5 文档，`Transaction Pooling` 必须恪守如下兼容矩阵：

| PostgreSQL 特性 | `Session Pooling` | `Transaction Pooling` | 生产工程规范与替代方案 |
| --- | --- | --- | --- |
| **会话级 `SET` / `RESET`（含 `SET search_path`）** | 兼容 | **禁止（Never）** | 严禁执行无 `LOCAL` 的 `SET`；租户上下文与超时配置必须在显式事务内使用 `SET LOCAL` 或 `set_config(k, v, true)`；SQL 使用显式 Schema 限定名 |
| **SQL 级 `PREPARE` / `DEALLOCATE`** | 兼容 | **禁止（Never）** | 禁止手动编写 SQL `PREPARE` 语句 |
| **协议级 Prepared Plans（Extended Query Protocol）** | 兼容 | **兼容（需配置）** | PgBouncer 1.21+ 原生支持，**必须显式将 `max_prepared_statements` 设为非零值**；旧版本或未开启时须在驱动侧关闭预编译语句缓存 |
| **临时表 `ON COMMIT PRESERVE/DELETE ROWS`** | 兼容 | **禁止（Never）** | 仅允许在显式事务内使用 `CREATE TEMP TABLE ... ON COMMIT DROP`，或改用 CTE |
| **`LISTEN`（异步订阅）** | 兼容 | **禁止（Never）** | `NOTIFY` 兼容，但 `LISTEN` 必须路由至独立的 `Session Pooling` 池或直连通道 |
| **`WITH HOLD CURSOR`** | 兼容 | **禁止（Never）** | 仅允许事务内 `WITHOUT HOLD CURSOR`；分页场景改用 Keyset Pagination（游标条件分页） |
| **会话级咨询锁（`pg_advisory_lock`）** | 兼容 | **禁止（Never）** | 会话级咨询锁不随事务回滚释放且会残留至下一租户（PG §13.3.5）；**必须改用事务级 `pg_advisory_xact_lock`** |
| **Startup Parameters**（`client_encoding`、`Timezone`、`application_name` 等 6 项） | 兼容 | 兼容 | PgBouncer 自动追踪维护一致性；其他自定义参数勿依赖连接串透传，统一走事务内 `SET LOCAL` |

> **关键陷阱（PG 17 `SET` 文档）**：
> 1. 在无显式 `BEGIN ... COMMIT` 包裹的 autocommit 单语句模式下执行 `SET LOCAL` 会触发警告且**完全不生效**！因此在 `Transaction Pooling` + RLS 架构中，**哪怕只有一条只读 `SELECT`，应用层也必须包裹在显式事务内**：`BEGIN` → `SELECT set_config('app.tenant_id', $1, true)` → `SELECT ...` → `COMMIT`。
> 2. 若同一事务内先执行会话级 `SET` 再执行 `SET LOCAL`，事务提交后 `SET LOCAL` 失效而此前的会话级 `SET` 会持久留在后端连接上并污染下一个租户；因此应通过代码静态检查/中间件彻底禁用无 `LOCAL` 的 `SET`。

---

### 2.4 零停机 Expand-and-Contract（先扩后缩）DDL 迁移规范

PostgreSQL 中各类 DDL 自动获取不同级别的表锁（PG 17 §13.3.1 Table 13.2）。在线变更最大的停机元凶并非 DDL 本身耗时，而是**锁队列雪崩（Lock Queue Blocking）**：当一条需要 `ACCESS EXCLUSIVE` 锁的 `ALTER TABLE` 排在一个尚未结束的长查询（持有 `ACCESS SHARE`）之后等待时，**后续所有新进入的普通 `SELECT`/`UPDATE`/`INSERT` 都会阻塞在该 `ACCESS EXCLUSIVE` 等待请求之后**，即使该 DDL 实际执行只需 1 毫秒也会导致整表业务全面卡死。

```mermaid
flowchart LR
    P1["阶段 1：Expand（扩展）<br/>配 lock_timeout 增量加新列<br/>CONCURRENTLY 建新索引<br/>加 NOT VALID 约束"] --> P2["阶段 2：Dual-Write & Backfill<br/>发布新代码同时写新旧字段<br/>低速分批回填历史数据<br/>VALIDATE CONSTRAINT 在线校验"]
    P2 --> P3["阶段 3：Switch Read（切读）<br/>发布代码切换为仅读新字段<br/>停止写入旧字段<br/>确认旧版本实例 100% 下线"]
    P3 --> P4["阶段 4：Contract（收缩）<br/>DROP INDEX CONCURRENTLY 删旧索引<br/>配 lock_timeout 删除旧列/旧约束"]
```

#### 核心表级锁冲突与零停机操作对照（PG 17 §13.3.1）

| 常见 DDL 操作 | 获取表锁级别 | 是否阻塞并发读（`ACCESS SHARE`） | 是否阻塞并发写（`ROW EXCLUSIVE`） | 零停机工程规范 |
| --- | --- | --- | --- | --- |
| `CREATE / DROP INDEX`（普通） | `SHARE` / `ACCESS EXCLUSIVE` | `CREATE` 不阻塞；`DROP` **全阻塞** | **全部阻塞** | **严禁生产大表使用**，必须替换为 `CONCURRENTLY` |
| `CREATE / DROP INDEX CONCURRENTLY` | `SHARE UPDATE EXCLUSIVE` | 不阻塞 | 不阻塞 | **标准在线建删索引方式**；不能在事务块内运行；失败后须排查并清理 `pg_index.indisvalid = false` 的无效索引 |
| `ALTER TABLE ... ADD COLUMN ... DEFAULT <const>`（PG 11+） | `ACCESS EXCLUSIVE`（极短暂元数据锁） | 短暂阻塞队列 | 短暂阻塞队列 | 常量默认值（含 `NOT NULL`）在 PG 11+ **免全表重写**；**若默认值为 `VOLATILE` 函数（如 `gen_random_uuid()`、`random()`）仍会全表重写**，须改为先加可空列再分批回填 |
| `ALTER TABLE ... ADD CONSTRAINT ... NOT VALID` | `SHARE ROW EXCLUSIVE` / `ACCESS EXCLUSIVE`（仅改元数据） | 极短暂 | 极短暂 | 不扫描历史数据，立即拦截后续非法写入；必须配合 `lock_timeout` |
| `ALTER TABLE ... VALIDATE CONSTRAINT ...` | `SHARE UPDATE EXCLUSIVE` | 不阻塞 | 不阻塞 | 在线全表校验历史数据，**完全不阻断读写**；给存量列加 `NOT NULL` 应先建并校验 `CHECK (col IS NOT NULL) NOT VALID`，PG 12+ 随后执行 `SET NOT NULL` 时可直接复用该约束秒级完成 |
| `ALTER TABLE ... ALTER COLUMN TYPE ...` / `VACUUM FULL` / `CLUSTER` | `ACCESS EXCLUSIVE`（全表重写） | **全程阻塞** | **全程阻塞** | **严禁直接执行**；类型变更走 Expand-and-Contract 建新列迁移，表膨胀清理使用常规 `VACUUM` 或在线重打包工具 |

#### 迁移脚本强制超时守卫模板

```sql
-- 每次元数据 DDL 均须独立设置短 lock_timeout：拿不到锁立即失败并由发布器退避重试，绝不阻塞线上读写队列
SET LOCAL lock_timeout = '3s';
SET LOCAL statement_timeout = '15s';

ALTER TABLE app.orders
    ADD CONSTRAINT chk_orders_amount_nonneg CHECK (amount_cents >= 0) NOT VALID;

-- 第二阶段在线校验存量数据（仅持有 SHARE UPDATE EXCLUSIVE，不阻塞业务读写；可单独放宽 statement_timeout）
SET LOCAL lock_timeout = '3s';
SET LOCAL statement_timeout = '0';
ALTER TABLE app.orders VALIDATE CONSTRAINT chk_orders_amount_nonneg;
```

---

### 2.5 事务隔离级别与防死锁

#### PostgreSQL 17 事务隔离级别能力边界（§13.2 Table 13.1）

| 隔离级别 | 脏读（Dirty Read） | 不可重复读 | 幻读（Phantom Read） | 序列化异常（如 Write Skew） | 工程选型与重试要求 |
| --- | --- | --- | --- | --- | --- |
| `READ COMMITTED`（默认） | 不可能（PG 中 `READ UNCOMMITTED` 也等价于此级） | 可能 | 可能 | 可能 | **绝大多数高吞吐多租户业务默认级别**；每条语句独立快照，并发写冲突自动等待并重评估 `WHERE`；`INSERT ... ON CONFLICT DO UPDATE` 保证插入或更新二选一 |
| `REPEATABLE READ`（Snapshot Isolation） | 不可能 | 不可能 | **不可能**（强于 SQL 标准） | 可能（如双边余额检查写偏斜） | 适合报表导出、多表一致性只读快照；并发写同一行时抛出 **SQLSTATE `40001`**（`could not serialize access due to concurrent update`），写事务须具备重试逻辑 |
| `SERIALIZABLE`（SSI） | 不可能 | 不可能 | 不可能 | **不可能** | 基于非阻塞谓词锁（SIRead Locks）检测读写依赖环；适合复杂跨行资金/配额不变量；必须对 **SQLSTATE `40001`** 实施事务级指数退避重试 |

> **`SERIALIZABLE` 生产调优要点（PG 17 §13.2.3）**：只读事务尽量声明 `READ ONLY`（必要时 `SERIALIZABLE READ ONLY DEFERRABLE` 以零谓词锁获取安全快照）；避免全表顺序扫描（顺序扫描会升级为整表级谓词锁导致假阳性 `40001` 激增）；控制事务短小并配置 `idle_in_transaction_session_timeout` 清理悬空事务。

#### 防死锁与无锁并发守卫规范（PG 17 §13.3.4）

1. **确定性固定加锁顺序（防死锁第一铁律）**：PostgreSQL 自动检测死锁并中止其中一方（返回 **SQLSTATE `40P01`**），但不可预测中止哪方。任何涉及多表或多行更新的事务，**必须全局约定一致的加锁顺序**（多表按固定拓扑序，同表多行按 `(tenant_id, id)` 升序先执行 `SELECT ... FOR UPDATE` 或 `FOR NO KEY UPDATE`），且**首次即申请该事务对该对象所需的最高级别锁**（避免 `FOR SHARE` 升级 `FOR UPDATE` 形成死锁环）。
2. **部分唯一索引（Partial Unique Index）实现无锁并发守卫**：对于“同一租户下每个业务资源最多只能存在一条活跃记录（如 `status = 'ACTIVE'` 或 `deleted_at IS NULL`）”等并发不变量，**禁止在 `READ COMMITTED` 下依赖“先 `SELECT` 判重再 `INSERT`”**（存在 TOCTOU 竞态），也无需动用表锁或 `SERIALIZABLE`——直接使用部分唯一索引配合 `ON CONFLICT` 由 B-Tree 原子保障唯一性：

```sql
-- 无锁并发守卫：同一租户内同一 slug 仅允许一条未删除记录，历史软删/归档记录不冲突
CREATE UNIQUE INDEX CONCURRENTLY uq_projects_tenant_slug_active
    ON app.projects (tenant_id, slug)
    WHERE deleted_at IS NULL;

-- 原子抢占写入，无需显式行锁或先查后插
INSERT INTO app.projects (tenant_id, id, slug)
VALUES ($1, $2, $3)
ON CONFLICT (tenant_id, slug) WHERE deleted_at IS NULL
DO NOTHING
RETURNING id;
```

---

## 3. 工程落地红线与常见误区

1. **红线：严禁使用 `SUPERUSER`、表所有者（Table Owner）或带 `BYPASSRLS` 的角色承接线上业务流量**  
   依据 PG 17 §5.9，`SUPERUSER` 与 `BYPASSRLS` 角色永远绕过 RLS，表所有者默认也会绕过 RLS。必须将 Migration Owner 与 Runtime App 角色彻底分离，并对全部多租户表同时执行 `ENABLE ROW LEVEL SECURITY` 与 `FORCE ROW LEVEL SECURITY`。
2. **红线：在 PgBouncer `Transaction Pooling` 下严禁使用会话级 `SET` / `search_path` / `pg_advisory_lock` / 跨事务临时表，且 `SET LOCAL` 必须在显式事务块内调用**  
   依据 PgBouncer SQL Feature Map、PG 17 `SET` 与 §13.3.5，会话级状态与会话级咨询锁不会随事务结束清理，必然跨租户污染复用的后端连接；而在无 `BEGIN` 的 autocommit 模式下执行 `SET LOCAL` 仅触发 WARNING 且完全无效，导致租户上下文为空。
3. **红线：严禁在生产大表上执行不带 `lock_timeout` 的 `ALTER TABLE`、普通 `CREATE INDEX` 或意外触发全表重写的 DDL**  
   依据 PG 17 §13.3.1（Table 13.2），普通 `CREATE INDEX` 持有 `SHARE` 锁阻塞全部写入，而缺少 `lock_timeout` 熔断的 `ACCESS EXCLUSIVE` 请求一旦排在长查询后将瞬间锁死整表全部读写队列；新增索引与约束必须严格遵循 `CONCURRENTLY`、`NOT VALID` + `VALIDATE CONSTRAINT` 及 Expand-and-Contract 流程。
4. **红线：严禁编写“上下文为空时默认放行”、缺少 `WITH CHECK` 或缺少前导 `tenant_id` 索引的 RLS 策略**  
   依据 PG 17 §5.9，租户隔离策略应声明为 `AS RESTRICTIVE` 同时约束 `USING` 与 `WITH CHECK`，并使用 `NULLIF(current_setting('app.tenant_id', true), '')::uuid` 保障 Fail-Closed；所有高频查询与业务唯一约束应将 `tenant_id` 设为前导列，既防止全表扫描，又杜绝利用唯一键/外键冲突报错跨租户探测数据的隐蔽信道（Covert Channel）。
5. **红线：严禁在数据库事务内调用外部网络 RPC、队列阻塞等待或保留 `idle in transaction` 空闲事务**  
   依据 PG 17 §13.2.3 & §13.3.4，表锁与行锁在事务提交或回滚前不会释放，长事务会急剧放大锁等待、死锁概率及 `VACUUM` 膨胀风险；数据库服务端必须强制配置 `idle_in_transaction_session_timeout` 自动断连兜底。
6. **红线：使用 `REPEATABLE READ` / `SERIALIZABLE` 或存在多行交叉更新的写路径，严禁忽略 `40001` / `40P01` 错误而不做幂等重试**  
   依据 PG 17 §13.2.2–§13.2.3 & §13.3.4，序列化冲突（`40001`）与死锁检测中止（`40P01`）是 PostgreSQL 保证事务一致性的正常机制，应用层必须在事务边界实现有上限的退避重试；单键唯一不变量则应优先采用部分唯一索引 + `ON CONFLICT` 消除显式锁竞争。
7. **误区：认为 PgBouncer `Transaction Pooling` 完全不支持任何 Prepared Statements，或忽视老版本升级库中 `public` Schema 的默认写入风险**  
   依据 PgBouncer SQL Feature Map，被禁止的是 SQL 级 `PREPARE/DEALLOCATE`，但 PgBouncer 1.21+ 已支持协议级 Prepared Plans（只需显式设置 `max_prepared_statements > 0`）；同时依据 PG 17 §5.10.4，从 PostgreSQL 14 及更早版本升级的数据库仍默认向 `PUBLIC` 开放 `public` Schema 的 `CREATE` 权限，必须手工 `REVOKE` 防范 `search_path` 劫持攻击。

---

## 4. 与相关标准的配合关系

| 相关标准 | 协作方式与分工边界 |
| --- | --- |
| [AWS 多租户 SaaS 架构](../aws-saas-architecture/README.md) | 承接 SaaS Lens 的 Control/Application Plane 分层、Silo/Bridge/Pool 拓扑与“Layers Hide Tenant Details”原则，在 PostgreSQL 层将其落地为分库/分 Schema/共享表 + 强制 RLS 与中间件透明注入 `SET LOCAL` 上下文 |
| [GDPR 第 17 条被遗忘权](../gdpr-data-erasure/README.md) | 底层数据分区直接决定合规擦除成本：Silo 独立库可整库销毁或加密擦除；Pool 共享表依赖 `(tenant_id, subject_id)` 复合索引实施精准硬删/Tombstone 清洗，并借助部分唯一索引（`WHERE deleted_at IS NULL`）避免墓碑记录阻塞重新注册 |
| [HTTP 幂等性与分布式标识符规范](../http-idempotency-and-identifiers/README.md) | 应对 `40001`（序列化冲突）、`40P01`（死锁）或 `lock_timeout` 触发的事务重试，依赖 `(tenant_id, idempotency_key)` 幂等记录表保障写操作安全重放；同时时间有序主键（如 UUIDv7）与 `(tenant_id, id)` 联合索引协同提升 B-Tree 写入局部性 |

---

## 5. 本地官方原文索引

完整归档元信息（文件大小、SHA-256 校验和、官方 URL）见 `./sources/SOURCES.md`。

| 本地文件 | 官方文档名称 | 核心查阅章节 |
| --- | --- | --- |
| `pg17-ddl-rowsecurity.html` | PostgreSQL 17 Documentation — 5.9. Row Security Policies | `ENABLE`/`FORCE ROW LEVEL SECURITY`、`BYPASSRLS`、`PERMISSIVE` vs `RESTRICTIVE`、`USING`/`WITH CHECK`、`row_security = off`、外键/唯一键 Covert Channel |
| `pg17-ddl-schemas.html` | PostgreSQL 17 Documentation — 5.10. Schemas | Database vs Schema 隔离边界、§5.10.3 `search_path` 安全风险、§5.10.4 `REVOKE CREATE ON SCHEMA public FROM PUBLIC`、§5.10.6 安全使用模式 |
| `pg17-sql-set.html` | PostgreSQL 17 Documentation — SET | `SET SESSION` vs `SET LOCAL` 生命周期语义、autocommit 下 `SET LOCAL` 无效警告、Savepoint 回滚行为、`set_config()` 等价函数 |
| `pg17-explicit-locking.html` | PostgreSQL 17 Documentation — 13.3. Explicit Locking | §13.3.1 Table 13.2 表级锁冲突矩阵（`SHARE UPDATE EXCLUSIVE` / `SHARE` / `ACCESS EXCLUSIVE`）、§13.3.2 行级锁、§13.3.4 死锁成因与固定锁序防线、§13.3.5 会话级 vs 事务级咨询锁 |
| `pg17-transaction-iso.html` | PostgreSQL 17 Documentation — 13.2. Transaction Isolation | Table 13.1 四大隔离级别对照、§13.2.1 `READ COMMITTED` 与 `ON CONFLICT`、§13.2.2 `REPEATABLE READ`（Snapshot Isolation）、§13.2.3 `SERIALIZABLE`（SSI 谓词锁与 SQLSTATE `40001` 重试） |
| `pgbouncer-features.html` | PgBouncer Features & SQL Feature Map for Pooling Modes | Session / Transaction / Statement 三种池化模式、Transaction Pooling SQL 特性兼容矩阵（`SET`/`PREPARE`/协议级 Prepared Plans/`max_prepared_statements`/临时表/`LISTEN`/咨询锁） |
