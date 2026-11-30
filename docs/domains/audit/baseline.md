# Memoh Cloud 2.0 · Audit（不可变安全与合规审计）架构基线与待拍板清单

- **定位**：定义平台控制面与业务域接入的安全合规审计域（`domains/audit/`）完整架构基线，涵盖三类受众物理拆表、同事务 ACID 写入与跨域事件幂等汇聚、认证失败防泛洪折叠、PostgreSQL 18 零删改角色防线、小时级批次 Merkle 签名清单链 + S3 Object Lock（WORM）冷归档、PG 18 `RETURNING OLD, NEW` 白名单脱敏，以及 GDPR 第 17 条注销权与不可变存储的无冲突闭环。
- **状态**：`Proposed Baseline`（核心三流隔离、ACID/防洪写入与 Merkle WORM 架构已定为基线；仅留 **2 项存储锁定期限与隐私口径决策 `AU1–AU2`** 交由团队评审拍板）。
- **部署宿主与依赖边界**：直接装配于统一 `api` 与 `worker`（本地开发随 `local-allinone` 单进程启动），**零新增独立二进制、零新增外部中间件（不引 Kafka / ClickHouse / OpenSearch）、零新增 `go.mod` 第三方依赖**（归档压缩与确定性 JSON 哈希 100% 复用 Go 1.27 标准库 `compress/gzip` 与 `encoding/json/jsontext`）。
- **术语约定**：本域专属术语首次出现直接链接至 [Audit 术语词典](glossary.md)，全局与身份术语链接至 [全局架构术语词典](../../architecture/glossary.md) 与 [IAM 术语词典](../iam/glossary.md)。
- **关联纯技术标准**：[NIST SP 800-53 审计控制](../../standards/nist-sp-800-53-iam-audit/README.md) · [GDPR 数据擦除标准](../../standards/gdpr-data-erasure/README.md) · [CloudEvents 与幂等投递](../../standards/cloudevents-and-transactional-outbox/README.md)。

---

## 一、全景数据流与跨文档咬合拓扑

```mermaid
flowchart TB
    subgraph Producers["事件产生面（零业务漏记 · 按语义分流）"]
        direction LR
        P1["api / worker 同步业务写路径\niam / billing / llm / webhook / notifications / agt\n同事务 RecordTeamTx / RecordSecurityTx / RecordStaffTx"]
        P2["worker 异步事件汇聚\nAgent 业务域高价值生命周期事件 (bot / channel)\n经 sys_domain_events 幂等写入 audit_team_events"]
        P3["回滚外安全事件池\n登录挑战失败 / MFA 失败 / 越权拒绝\nRecordSecurityFailure (非阻塞防洪)"]
        P4["管理面路由 (admin.<root>)\n全量写接口 AuditReceipt 强验\n+ WithAdminAuditScope 先写审计再开只读事务"]
    end

    subgraph HotPG["Main DB（PostgreSQL 18 · audit_* 按月声明式分区 · 零 UPDATE/DELETE 授权）"]
        direction LR
        T1["1. audit_team_events\nFORCE RLS (team_id 前导主键)\n客户 OWNER / ADMIN 可查可导"]
        T2["2. audit_security_events\n个人账号安全活动流\n含法律条款签署存证"]
        T3["3. audit_staff_events\n纯内部隔离 · 强制非空 reason\n含四眼审批与 Break-Glass"]
        T4["4. audit_archive_manifests\n连续 SHA-256 哈希链与 WORM 水位"]
        T5["5. audit_export_jobs\nFORCE RLS 异步 CSV/JSONL 导出"]
    end

    subgraph ColdWORM["worker 归档与外部不可篡改底座"]
        direction LR
        Arch["AuditArchiveWorker (每小时 · 5m 静默水位)\n流式生成 .jsonl.gz + Merkle 签名 .manifest.json"]
        WORM["独立隔离 S3 Bucket\nS3 Object Lock (WORM)\nIf-None-Match 禁覆盖 · 90d 沉降 Glacier"]
        Ver["AuditIntegrityVerifier\n每日自动巡检 + 审计官离线一键验真 CLI"]
    end

    P1 --> T1 & T2 & T3
    P2 -->|"UNIQUE(occurred_at, source_event_id)"| T1
    P3 -->|"双维滑窗限流 + 窗口折叠"| T2 & T3
    P4 --> T3
    P4 -.->|"对客户可见的平台变更\n双轨脱敏记 actor=platform_support"| T1

    T1 & T2 & T3 --> Arch
    Arch --> WORM
    Arch --> T4
    WORM --> Ver
    T4 --> Ver
```

---

## 二、[三流物理拆表隔离](glossary.md#audit-three-stream-isolation)与可见性边界（拒绝单表多态大泥球）

将三类受众、隔离策略与法规留存周期截然不同的审计流**物理拆分为 3 张按月分区表**，从物理结构上杜绝“管理台内部风控备注或跨队认证记录误透给客户管理员”的越权风险：

| 维度 | **Stream 1 · 团队审计流 (`audit_team_events`)** | **Stream 2 · 个人安全流 (`audit_security_events`)** | **Stream 3 · 职员与特权内控流 (`audit_staff_events`)** |
| --- | --- | --- | --- |
| **面向受众与权限** | 客户团队 `OWNER` / `ADMIN`（绑定 `audit:read`、`audit:export`；对普通 `MEMBER` 隐藏，对齐 [前端交付简报](../../handoffs/frontend-and-uiux-brief.md)） | 登录用户本人（`ListMySecurityEvents` RPC，严格锁定已验签 `authCtx.UserID`） | **纯管理面隔离**（仅独立管理域 `admin.<root>` 下持 `staff:audit:read` 的安全合规审计员 / `READONLY` / `SUPERADMIN` 可读，落实 NIST `AC-5` 职责分离） |
| **数据库硬隔离** | `team_id UUID NOT NULL` + [开启并强制 `FORCE RLS`](../../architecture/glossary.md#pg-rls) | 全局表，读接口强制绑定 `WHERE user_id = $1` | 全局表，主站 `role_app_tenant` **零 `SELECT` 权限**（物理阻断客户面进程读取职员审计表） |
| **覆盖事件边界（`AU-2`）** | • **`iam`**：建队/改名/软删/恢复、Owner 转让、成员邀请/改角色/移出、Team API Key 签发/轮换/吊销（**仅记 `key_prefix`**）<br>• **`billing`**：订阅激活/升降级/取消/软锁/恢复、默认支付方式变更（**仅记 `brand`+`last4`**）、发票结清、退款成功、充值与兑换码核销、开票资料变更<br>• **`llm`**：团队模型开关覆盖、BYOK 渠道增删改（**仅记 `provider` + `host` + 掩码提示，零密钥**）<br>• **`memoh`/`runtime`**：Bot 创建/发布/转移/删除、IM 渠道连接/解绑、云沙箱创建/端口暴露/销毁 | • 登录成功与已识别账号的认证挑战失败（Passkey / OAuth / Email OTP / MFA）<br>• Passkey 增删、OAuth 绑定/解绑、TOTP 启停、恢复码生成与消费<br>• 主邮箱换绑发起与完成、密码修改（若 [IAM D7](../iam/baseline.md) 保留）<br>• 会话主动踢出/全量吊销<br>• **法律条款签署存证（`iam.terms.accepted`，含条款版本与文档 SHA-256，对齐 [A6 第八节](../../architecture/06-runtime-ha-security-and-devex.md)）**<br>• 账号注销申请（`iam.user.erasure_requested`） | • **全量职员写操作**（目录发版、赠金/权益调整、手工核销、黑名单增删、Waitlist 审批、Webhook 路由轮换与 DLQ 重放、职员角色变更）<br>• **`WithAdminAuditScope` 跨团队敏感只读排查**（强制带非空 `reason` / 工单号）<br>• **`DualApprovalGate` 四眼审批全周期**（`proposed` / `approved` / `rejected` / `withdrawn` / **`break_glass_self_approved`**，对齐 [Billing 基线](../billing/baseline.md)）<br>• Authentik 职员登录与离线 **[Break-Glass](../iam/glossary.md#break-glass) 应急通道启用** |
| **查询与导出能力** | Keyset 游标分页 `(occurred_at DESC, event_id DESC)`；按 `actor_id`、`action`、`target_type`、`target_id`、时间窗过滤；支持**异步导出 CSV / JSONL** | Keyset 游标分页（默认展示近 90 天本人安全活动流） | 管理台多维检索（按 `staff_id`、`target_team_id`、`action`、`is_break_glass`、`approval_id`、时间窗过滤） |

### 关键安全与业务边界法则
1. **职员代操作客户团队资源的“双轨脱敏记录”法则**：
   - 当内部职员执行**改变客户可见团队状态**的操作（如手工补发积分块、调整套餐权益、解除软锁）时：在同一事务内，**`audit_staff_events`** 记录真实 `staff_id`、工单号与内部风控备注；同时向 **`audit_team_events`** 写入一条客户可见记录，但其 `actor_type` 固定为 `'platform_support'`、**`actor_id = NULL`（严禁向客户暴露内部员工 ID、员工邮箱或内部风控备注）**，两者通过 `request_id` 内部关联。
   - 当内部职员执行**纯反欺诈调查、拒付取证或 `WithAdminAuditScope` 跨队只读排查**时：**仅写 `audit_staff_events`**，绝不写入 `audit_team_events` 惊动潜在恶意租户。
2. **客户异步导出护栏（零对外 SIEM 膨胀）**：
   - 同步查询单次限时间跨度 `<= 90d`、每页 `<= 100` 条；大跨度合规取证走 `RequestTeamAuditExport` RPC 入队 `audit_exports`（复用 [Per-Team Drainer](../../architecture/glossary.md#per-team-drainer)，单团队并发导出上限 2 个），流式生成文件直传对象存储并签发 15 分钟有效期的预签名下载链接（不穿主网关内存）；
   - **防 CSV 公式注入（CSV Injection / `CWE-1236`）**：生成 CSV 时，任何以 `=`、`+`、`-`、`@`、`\t`、`\r` 开头的字符串单元格强制前置单引号 `'` 转义，防止攻击者构造恶意资源名在客户安全人员用 Excel 打开审计报表时触发命令执行；
   - **导出行为自审计**：发起导出与换取下载链接均必须写回 `audit_team_events`（`audit.export.requested` / `audit.export.downloaded`）；
   - **首发不做客户侧实时 SIEM Webhook 推送（YAGNI）**：2.0 首发通过「游标 Pull API + 异步 S3 CSV/JSONL 导出」满足企业合规拉取需求；远期 v2.x 若大客户需要实时 SIEM 日志流，可直接在 `audit_team_events` 挂载增量消费者平滑扩展，首发零冗余包袱。

---

## 三、三条写入链路、跨文档咬合校准与防泛洪护栏

### 1. 同库强事务同步写（`Main DB` · 零漏记 ACID 铁律）
各 OLTP 业务域（`iam`、`billing`、`llm`、`webhook`、`notifications`、`agentruntime` 等）通过构造函数显式注入的 `audit.Recorder` 调用编译期强类型非泛型接口：
- `RecordTeamTx(ctx, tx db.Tx, entry TeamEntry) error`
- `RecordSecurityTx(ctx, tx db.GlobalTx, entry SecurityEntry) error`
- `RecordStaffTx(ctx, tx db.GlobalTx, entry StaffEntry) error`

**硬不变量**：审计行与业务状态变更处于同一个[不透明事务令牌 `db.Tx` / `db.GlobalTx`](../../architecture/glossary.md#opaque-tx-token) 内（严禁将 `Tx` 藏进 `ctx`）；若参数校验不合法（如 `RecordStaffTx` 缺失 `reason`）或 `INSERT` 失败，**整个业务事务强制回滚**，从物理上消灭“高危操作已生效但审计漏记”。

### 2. 关键咬合校准：`WithAdminAuditScope` 必须“先落审计写、再开只读事务”
依据 [A3 数据层规范](../../architecture/03-team-isolation-and-data-layer.md)，管理面跨团队只读排查走 `WithinSystemTx`（物理开启 **`READ ONLY` + `REPEATABLE READ` + `SET LOCAL ROLE role_system_ro`**），在 `READ ONLY` 事务内部无法执行 `INSERT`。因此 `audit.WithAdminAuditScope(ctx, staff, reason, fn)` 的标准时序锁定为：
1. **先通过 `db.GlobalExec` 独立提交一条 `staff.cross_team.read` 审计行到 `audit_staff_events`**（若 `reason` 为空或数据库写入失败，直接返回错误拒绝执行 `fn`，严格 Fail-Closed）；
2. **审计落盘成功后**，再开启 `WithinSystemTx` 执行跨团队只读查询闭包，并将生成的 `audit_event_id` 绑定至当前请求[宽事件日志](../../architecture/glossary.md#wide-event-logging)。

### 3. 跨域事件异步幂等汇聚（零附加表幂等去重）
全量 OLTP 域共享单一 `Main DB` 后，核心控制面写操作优先在同一 `db.Tx` 内直调 `RecordTeamTx`；对于希望与审计域保持松耦合的 Agent 产品域（如 `bot` 创建/删除、`channel` 连接/解绑），同样支持异步事件汇聚：
- 业务域在 `Main DB` 本地事务内调用 `events.PublishTx(ctx, tx, evt)` 写入 `sys_domain_events`（**严禁将逐条 AI 聊天消息或高频遥测灌入审计流**）；
- 统一 `worker` 消费高价值团队审计事件后，调用 `audit.Recorder` 在 `WithinTeamTx` 内写入 `audit_team_events`（**零跨进程 RPC 开销**）；
- 依靠分区表原生唯一索引 **`ON CONFLICT (occurred_at, source_event_id) WHERE source_event_id IS NOT NULL DO NOTHING`**（CloudEvents `(id, time)` 出生即固化不变）实现 100% 精确一次落盘，**无需额外维护未分区去重表**。

### 4. 回滚外认证失败异步池 + [三级防撞库泛洪折叠](glossary.md#audit-anti-flood-coalescing)（`NIST AU-4 / AU-5`）
针对登录失败、OTP/MFA 错误、Passkey 验签失败等**主事务已回滚或未开启事务**的场景，提供非阻塞 `RecordSecurityFailure(ctx, FailureEntry)`，实施三级抗存储 DoS 漏斗：
1. **第 0 级 · 边缘零入库拦截**：API Key CRC32 校验失败、非法格式 Token 及**未命中任何真实 `user_id`/`staff_id` 的随机枚举请求**，100% 留在网关层由 [A2 五级抗放大漏斗](../../architecture/02-api-gateway-and-edge.md) 与宽事件/指标吸收，**绝不写入 PostgreSQL `audit_*` 表**；
2. **第 1 级 · 已识别主体双维滑窗限流与窗口折叠（Window Coalescing）**：对命中真实账号的失败尝试，按 `(principal_id, action)` 与 `(ip_subnet, action)` 维护令牌桶——每 5 分钟窗口内前 **10 次**经有界通道（`cap=2048`）+ 后台 `100ms` `pgx.Batch` 逐条落库；超出阈值的洪水攻击停止逐条写库，窗口内折叠为 **1 条 `outcome = 'failure_throttled'` 汇总审计行**（记录 `suppressed_count`），将每秒万次撞库对数据库的写入压降至 5 分钟 11 行；
3. **第 2 级 · 审计通道故障兜底（`NIST AU-5`）**：若数据库抖动导致异步缓冲池满，绝不阻塞主站登录协程，立即递增 P1 告警指标 `audit_sink_dropped_total` 并将完整结构化载荷带 `"audit_fallback": true` 输出至 `stdout` `slog` 宽事件，由节点级 Grafana Alloy 保底采集进 VictoriaLogs 供事后回补。

### 5. 防漏记机器护栏（`common.v1.method_auth` 审计注解 + `AuditReceipt`）
- **契约注解约束与离线单测**：管理面（`:8081`）ConnectRPC 写方法在 `.proto` `option (common.v1.method_auth)` 中强制声明审计动作（极少数无副作用只读/探针方法须显式声明豁免理由；边缘 HTTP 端点则由 `httpkit` 强封装原语约束），由 `rpckit.ServiceRegistrar` 在启动注册期核验并经 [A5 护栏 #3 `bootstrap_test.go`](../../architecture/05-observability-errors-and-guardrails.md) 离线 100% 扫描校验全量管理面服务与边缘路由；
- **运行期回执见证（`AuditReceipt`）**：管理面拦截器在请求 `ctx` 中置入轻量布尔回执槽（非事务句柄）；每次 `RecordStaffTx` 或 `WithAdminAuditScope` 调用自动盖章。若管理面写接口成功返回却未盖章，在本地与 CI 测试中**直接触发 `panic` 红灯**，在线上输出 `ERROR` 宽事件并触发安全告警。

---

## 四、不可篡改存储、[小时级批次 Merkle 清单链](glossary.md#audit-batch-merkle-manifest)与 [WORM 冷归档](../iam/glossary.md#worm-audit)

### 1. PostgreSQL 18 层防篡改三道硬锁
1. **按月声明式分区 + 零 `DELETE` 淘汰**：三张审计主表统一 `PARTITION BY RANGE (occurred_at)`；热数据到期后**严禁执行 `DELETE`**，仅允许在核验 WORM 归档完成后整月 `DROP TABLE` 历史子分区（零 `VACUUM` 风暴）。
2. **最小权限角色锁死（零 `UPDATE` / 零 `DELETE` / 零 `TRUNCATE`）**：
   - `role_app_tenant`：对 `audit_team_events`、`audit_security_events` 仅授 `SELECT, INSERT`，对 `audit_staff_events` **仅授 `INSERT`（零 `SELECT`）**；
   - `role_worker`：对三张 `audit_*_events` 仅授 `SELECT, INSERT`，对 `audit_archive_manifests` 授 `SELECT, INSERT, UPDATE (verified_at, verify_status)`；
   - `role_admin_ro`：对审计表仅授只读 `SELECT`；
   - **受控分区维护收口**：预建未来 6 个月子分区与摘除超期已归档冷分区，统一封装在由 `role_migrator` 拥有的极窄 `SECURITY DEFINER` 函数 `audit_maintain_partitions()` 中，函数内硬校验目标月分区的三流均已满足 `verified_at IS NOT NULL` 且早于最低热留存天数，否则直接 `RAISE EXCEPTION`。
3. **防御纵深触发器 + CI 真库断言**：三张主表挂载 `BEFORE UPDATE OR DELETE OR TRUNCATE` 触发器（任何角色误删改均立即抛 `SQLSTATE '55000'`），并在 [A5 CI 护栏 #6](../../architecture/05-observability-errors-and-guardrails.md) 的 `Testcontainers` PG 18 测试中强制断言应用角色在 `audit_*_events` 上的 `UPDATE/DELETE/TRUNCATE` 授权数恒为 `0`。

### 2. 摒弃库内逐行哈希链，采用 CloudTrail 级「小时级批次 Merkle 签名清单 + [S3 Object Lock](glossary.md#audit-object-lock-modes)」
- **为什么不做 PG 写事务内逐行 `prev_hash` 串行链**：① 计算上一行哈希必须争抢末尾排他行锁，直接把高并发 `RecordTeamTx` 变成串行瓶颈并与 [Billing 固定锁序](../billing/baseline.md) 产生死锁风险；② 并发事务乱序提交会产生断号；③ 一旦攻击者拿到 DB Superuser 权限，篡改数据后 2 秒内即可重算整表后续哈希，不具备异地独立防篡改效力（违反 NIST `AU-9(2)`）。
- **标准批次归档与验真流水线**：
  1. **小时级切片与静默水位**：`worker` 内置 `AuditArchiveWorker` 每小时处理 `[T_start, T_end)` 窗口（带 `5 分钟` 安全静默水位 `T_end <= now() - 5m`，确保窗口内所有长短事务 100% 已提交定型，零漏行）；
  2. **流式 `.jsonl.gz` + 二叉 Merkle Root + 连续清单链**：按 `(occurred_at ASC, event_id ASC)` 流式读取，经 Go 1.27 `jsontext.Value.Canonicalize` 计算每行 SHA-256 叶子哈希构建 **Merkle Root**（空窗口同样生成心跳空清单，证明“该小时确无事件”而非整段文件被恶意删除）；在 `<window>.manifest.json` 中写入 `prev_manifest_sha256`（串联上一小时清单哈希）并使用 KMS / Ed25519 私钥签名；
  3. **窄权限写入 S3 Object Lock（WORM）**：归档桶开启 **Versioning + Object Lock**；Worker 所持 IAM 角色**仅具 `s3:PutObject` 与受限 `GetObject`/`HeadObject` 权限，零 `s3:Delete*`、零 `BypassGovernanceRetention` 权限**；上传强制携带 `If-None-Match: "*"` 与 `ChecksumSHA256`，核实返回有效 `VersionId` 与 `ObjectLockRetainUntilDate` 后置位 `verified_at = now()`，90 天后经生命周期规则自动沉降至 Glacier 压降 70%+ 成本（注：远期若开辟国内独立站点，底层对象存储切换为同等效力的阿里云 OSS 合规保留策略 WORM 即可）；
  4. **每日自动巡检与离线一键验真 CLI**：`AuditIntegrityVerifyWorker` 每日回溯核验最近 48 小时清单链连续性与 Object Lock 状态，滞后 `> 2h` 或校验异常立即经 `notifications` `OpsAlertProvider` 触发最高优安全告警；同时提供纯标准库离线验真小工具供外部 SOC 2 审计师只读拉取 S3 文件直接完成数学验真。

---

## 五、标准六要素 Schema（`AU-3`）、5 表模型与 [PG 18 `RETURNING OLD, NEW` 白名单 Diff](glossary.md#audit-returning-allowlist-diff)

### 1. 极简 5 张核心表（位于 `Main DB`，表前缀 `audit_*`，主键底层采用原生 16B [UUIDv7](../../architecture/glossary.md#uuidv7)，对外映射 `aud_` 前缀 ID）

| 表名 | 主键 / 分区 / 索引 | 核心职责与关键列约束 |
| --- | --- | --- |
| **`audit_team_events`** | `PRIMARY KEY (team_id, occurred_at, event_id)`<br>`PARTITION BY RANGE (occurred_at)`（按月）<br>`UNIQUE (occurred_at, source_event_id) WHERE source_event_id IS NOT NULL` | 开启 `FORCE RLS`；`team_id` 前导主键使单队分页与导出 100% 走主键索引；含 `actor_type`、`actor_id`、`credential_ref`、`action`、`outcome`、`target_type`、`target_id`、`client_ip`、`request_id`、`trace_id`、`changes JSONB`（`<= 16 KiB`）、`metadata JSONB`（`<= 8 KiB`） |
| **`audit_security_events`** | `PRIMARY KEY (occurred_at, event_id)`<br>`PARTITION BY RANGE (occurred_at)`（按月）<br>索引：`(user_id, occurred_at DESC, event_id DESC)` | 含 `user_id`、`action`、`outcome`（含 `'failure_throttled'`）、`auth_method`、`session_id`、`client_ip`、`user_agent`、`changes`、`metadata`（如条款签署 `version` + `doc_sha256` 或防洪 `suppressed_count`） |
| **`audit_staff_events`** | `PRIMARY KEY (occurred_at, event_id)`<br>`PARTITION BY RANGE (occurred_at)`（按月）<br>索引：`(staff_id, occurred_at DESC)` · `(target_team_id, occurred_at DESC)` | 强制 **`reason TEXT NOT NULL CHECK (char_length(btrim(reason)) >= 4)`**；含 `staff_id`、`staff_role`、`target_team_id`、`ticket_ref`、`approval_id`、`maker_staff_id`、`checker_staff_id`、`is_break_glass`、`changes`、`metadata` |
| **`audit_archive_manifests`** | `PRIMARY KEY (stream, window_start)`（非分区小表，年均仅 ~2.6 万行） | 记录 `window_end`、`record_count`、`data_sha256`、`merkle_root_sha256`、`prev_manifest_sha256`、`manifest_sha256`、`signature`、`s3_object_key`、`s3_version_id`、`worm_retain_until`、`verified_at` |
| **`audit_export_jobs`** | `export_id UUID PRIMARY KEY`（开启 `FORCE RLS`，30 天自动清理过期记录与临时对象） | 记录 `team_id`、`requested_by_user_id`、`format`（`csv`/`jsonl`）、`filter_spec`、`status`、`row_count`、`s3_temp_key`、`expires_at` |

### 2. 安全发挥 PostgreSQL 18 `RETURNING OLD, NEW` 的两条铁律（零凭据泄漏）
坚持 **「显式 `sqlc` `RETURNING OLD.col, NEW.col` + 应用层强类型 `audit.Diff` 白名单构造器」**，严禁使用数据库 `AFTER UPDATE` 触发器自动拼整行日志（触发器丢失已验签 `AuthContext` 与审批理由，且会在表新增敏感列时发生静默泄漏）：
1. **SQL 层封禁整行通配序列化**：在 `tools/migrationlint`（[A5 护栏 #5](../../architecture/05-observability-errors-and-guardrails.md)）静态拦截 `queries/*.sql` 中任何 `to_jsonb(OLD.*)` / `row_to_json(NEW)` 调用，强制显式投影白名单列：
   ```sql
   -- name: UpdateTeamMemberRole :one
   UPDATE iam_team_memberships
   SET role = $3, updated_at = now()
   WHERE team_id = $1 AND user_id = $2
   RETURNING OLD.role AS old_role, NEW.role AS new_role;
   ```
2. **Go 层强制不透明 `audit.Diff` 白名单构造 + 敏感键名二次扫描**：`TeamEntry.Changes` 为不透明值类型 `audit.Diff`（禁止直接塞入裸 `map[string]any` 或业务 struct，仅输出发生变更的 `{"before": ..., "after": ...}` 或掩码提示 `RedactedChanged`）；落库前内置敏感键名哨兵扫描 `metadata` 键名（命中 `password|secret|token|api_key|private_key|cookie|authorization|cvv|client_secret|otp|dek` 在单测直接报错，线上强制替换为 `"[REDACTED_VIOLATION]"`）。

---

## 六、破解 GDPR 第 17 条注销权 vs WORM 永不重写的悖论

WORM 对象存储一旦加锁在物理上绝不可修改。本域通过三层分流做到 **S3 WORM 文件永不重写且 100% 满足 GDPR Art. 17**：
1. **绝对禁入红线（`NIST AU-3(3)` & `GDPR Art. 5(1)(c)`）**：密码、OTP、Session/OAuth Token、API Key 明文、BYOK 密钥、完整卡号/CVV 与 AI 对话 Prompt 正文在任何情况下严禁进入 `audit_*`；
2. **身份[墓碑化解耦（Tombstone Pseudonymization）](../iam/glossary.md#tombstone-pseudonymization)（`GDPR Recital 26`）**：审计表**绝不冗余拷贝用户姓名与明文邮箱**，只存不透明 `usr_` UUID；前端展示时批量关联 `iam.users` 水合名称。当用户注销并将 `iam.users` 转为无 PII Tombstone 后，PG 与历史 7 年 S3 WORM 中的 `usr_` 自动退化为无法关联自然人的匿名符号（UI 显示为 `Deleted User`）；
3. **法定财税留存豁免（`GDPR Art. 17(3)(b),(e)`）与瞬时网络标识对齐（见 `AU2`）**：账单结清、退款与争议单据依法保留单据号与整数金额；登录/操作时刻的 `client_ip` 则按 `AU2` 在「365 天网络安全正当利益留存到期整片销毁」或「[按主体信封密钥加密擦除（Crypto-Shredding）](glossary.md#audit-crypto-shredding)（单 KMS 主密钥包装每主体 32B 随机 DEK，\$0 额外 KMS 成本）」间拍板落地。

---

## 七、留给团队评审拍板的 Audit 决策清单（`AU1–AU2`）

以下 2 项涉及云存储不可逆锁定期限与法务隐私口径的决策留待团队评审会拍板，并沉淀为 [ADR](../../adr/README.md)：

| 编号 | 待拍板议题 | 备选方案与核心权衡 | 推荐倾向与拍板方 |
| --- | --- | --- | --- |
| **`AU1`** | **[S3 Object Lock 锁模式](glossary.md#audit-object-lock-modes)（`COMPLIANCE` vs `GOVERNANCE`）与三流热/冷留存周期矩阵？** | **A. 分阶段锁模式 + 分级热冷周期（务实方案）**：<br>• **PG 热表留存**：`audit_team_events` **90 天**（企业套餐未来可按配额放宽至 365 天）、`audit_security_events` **90 天**、`audit_staff_events` **365 天**<br>• **S3 WORM 冷存**：`security` **1 年**（对齐 GDPR 安全正当利益上限）、`team` **400 天**（覆盖完整 SOC 2 Type II 审计周期 + 缓冲）、`staff` **3–7 年**（对齐财务与内控追责）<br>• **锁模式**：`Staging` 与生产首月磨合期启用 `GOVERNANCE`（用云账号根 SCP 锁死绕过权限，防止初期配置失误产生不可删天价账单），验证稳定后生产切换为 **`COMPLIANCE`**<br>**B. 生产上线首日全流直接启用 `COMPLIANCE` + 统一 7 年留存**：一步到位最硬核，但需承担早期配置误写不可删的存储风险及 `security` 流长期保留 IP 的隐私评估压力 | **强烈偏向 A**（400 天 `team`/`security` + 3–7 年 `staff` 精准契合 SOC 2 Type II 与 GDPR 比例原则，首月 `GOVERNANCE` 过渡防运维踩坑）<br>*拍板方：安全 + 运维 + 法务* |
| **`AU2`** | **审计流中瞬时网络与联系标识（`client_ip` / 换绑邮箱事件）的 GDPR 对齐策略？** | **A. 轻量零加密基线（不透明 `usr_` 墓碑解耦 + 审计零明文邮箱 + `client_ip` 依 `Art. 6(1)(f)` 满 365 天整片销毁）**：<br>• 任何 `audit_*` 绝不写明文新旧邮箱（换绑详情留在可擦除的 `iam` 表，审计仅记变更动作与不可逆 pepper 指纹）；<br>• `client_ip` 依据 GDPR `Art. 6(1)(f)` & `Recital 49`（网络安全防欺诈正当利益）保留 365 天后随月分区与 WORM 生命周期彻底销毁；零加解密开销，SQL 可直接按 IP 网段排查攻击<br>**B. [每主体信封 DEK 加密擦除（Crypto-Shredding）](glossary.md#audit-crypto-shredding)**：<br>• 将 `client_ip` 与瞬时敏感快照封入 `pii_ciphertext BYTEA`（由 `kernel/crypto` 单 KMS 主密钥包装每用户 32B 随机 DEK 存于 `Main DB`，\$0 额外 KMS 成本 + 90 天轮换 HMAC 盲索引供近期按 IP 检索）；用户注销且无未决拒付/欺诈立案时硬删该行 DEK，使多年 WORM 冷归档密文即刻数学销毁 | **首发偏向 A**（配合 `AU1` 将含 IP 的安全流 WORM 上限锁在 365–400 天内，处于欧洲 CNIL/EDPB 合规安全港内且排障体验最佳）；若法务要求 `team`/`security` 流也必须锁满 3–7 年 WORM，则启用 **B**<br>*拍板方：法务 + 安全 + 后端* |
