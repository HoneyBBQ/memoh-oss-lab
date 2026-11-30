# Memoh Cloud 2.0 · Analytics（产品内用量与活跃度聚合）架构基线与待拍板清单

- **定位**：定义平台核心域 `domains/analytics/` 的绿地架构基线——在彻底剥离 1.0 热路径 `UPDATE users SET last_active_at` 写放大与消除 `+=` 增量双计隐患的前提下，以最低首日运维成本提供毫秒级客户多维用量看板、内部管理台真实毛利/留存 BI 及 S3 Parquet 冷湖深潜能力。
- **状态**：`Proposed Baseline`（核心四平面切分、脏桶覆盖预聚合、三级去抖动活跃管线与无损 GDPR 匿名化已定为基线；前端点击流与缓冲部署形态共 **3 项选型 `AN1–AN3`** 留给团队评审拍板）。
- **术语约定**：本域专属术语首次出现直接链接至 [Analytics 术语词典](glossary.md)，全局术语链接至 [全局架构术语词典](../../architecture/glossary.md)。
- **关联纯技术标准**：[GDPR 数据擦除标准](../../standards/gdpr-data-erasure/README.md) · [OpenTelemetry 遥测规范](../../standards/opentelemetry-and-telemetry/README.md) · [PostgreSQL 多团队隔离](../../standards/postgres-multi-tenancy-and-migrations/README.md)。

---

## 一、[四类数据与遥测平面正交切分](glossary.md#analytics-four-planes)（防职责腐化）

对齐 [A3 数据层](../../architecture/03-team-isolation-and-data-layer.md)、[A5 可观测性](../../architecture/05-observability-errors-and-guardrails.md)、[Billing 2.0](../billing/baseline.md) 与 [LLM 2.0](../llm/baseline.md)，全平台非纯业务 CRUD 的数据流严格切分为 **4 个正交平面**（不可篡改安全合规日志另由 [Audit 域](../audit/baseline.md) 独立承载）：

| 平面 | 宿主域 / 底层底座 | 真相源职责与精度 | 多团队与基数边界 | 严禁越界红线 |
| --- | --- | --- | --- | --- |
| **Plane A · 权威计费账本** | `ee/domains/billing/`<br>(`Main DB` · `bill_*`) | `nano-USD` (`10^-9 USD`) 积分块与 ISO-4217 法币复式分录；**100% ACID 强一致、零采样、零近似** | `team_id` [`FORCE RLS`](../../architecture/glossary.md#pg-rls)；仅消费 `TEAM_BILLING` (`BUILTIN`) 实扣流水 | **严禁**拿 `analytics` 聚合数参与 `ReserveHold` 余额准入或发票结算；**严禁**客户多维图表每次现扫账本分录表拖慢账务锁 |
| **Plane B · 基础设施可观测** | `kernel/telemetry` → Alloy → **VictoriaMetrics / VictoriaLogs / Traces** | 系统健康、网关/API RED 黄金指标、River 队列积压（KEDA 信号）、宽事件排障与链路追踪；14–30d 滚动淘汰 | 严守[遥测标签白名单](../../architecture/glossary.md#telemetry-cardinality-allowlist)，**VM 指标严禁出现 `team_id` / `user_id` / `bot_id` 高基数 Label** | **严禁**把 VictoriaMetrics 当客户 Token 用量库查询，也**严禁**拿 VictoriaLogs 跑管理台留存/毛利 BI 报表 |
| **Plane C · 站内用量与运营 BI** *(本域核心)* | **`ee/domains/analytics/`**<br>(Cloud 专属独立物理库 `Analytics DB`，迁移位于 `ee/db/migrations/analytics/*.sql` + S3 Parquet 冷湖) | **C1 客户团队用量看板**：按小时/天、模型、`BUILTIN` vs `BYOK`、`bot_id`、成员拆解 5 互斥桶 Token、费用、延迟与沙箱核时；<br>**C2 职员管理台运营 BI**：DAU/WAU/MAU、留存 Cohort、套餐分布、**模型/渠道真实毛利**、去抖动 `last_active_at` | C1 开启 `FORCE RLS` + **[物理隔离上游采购底价列](glossary.md#analytics-column-cost-isolation)**；<br>C2 仅限独立管理域 `admin.<root>` 经 `role_analytics_admin_ro` + `WithAdminAuditScope` 访问 | **严禁**在业务 API 请求热路径同步写分析表；**严禁**向客户暴露 `upstream_cost_nano_usd` 与 `PLATFORM_AUXILIARY` 内部辅助调用成本 |
| **Plane D · 前端行为点击流与漏斗** | 外部可插拔方案（见 `AN1`）+ 前端 `web/` ~40 行薄门面 `trackEvent()` | 页面 PV/UV、UTM 营销归因、按钮点击流、未登录官网 → 注册 → 首聊 → 首付交互转化漏斗 | 严禁上报 Prompt/回复正文、API Key、明文邮箱/姓名；仅传不透明 UUID 或无 Cookie 模式 | **坚决不在 `domains/analytics/` 内自研通用前端点击流 SDK、会话切分与任意多步漏斗计算引擎** |

### Plane D（前端行为点击流与漏斗）市面主流方案客观中立对比（不做预设强绑，归入 `AN1`）

前端交互点击流 Schema 随 UI 高频演进，代码层仅在 `web/packages/` 提供 ~40 行厂商中立 `analytics.track(event, safeProps)` 门面，由团队结合 [A5-D5 错误追踪/回放](../../architecture/05-observability-errors-and-guardrails.md) 与 [A6 M3 Feature Flags](../../architecture/06-runtime-ha-security-and-devex.md) 在以下主流方案中客观讨论拍板：

| 方案 | 协议 / 许可 | 部署形态与真实资源占用 | GDPR / Cookie 合规性 | 漏斗与产品分析深度 | 客观权衡要点 |
| --- | --- | --- | --- | --- | --- |
| **1. Umami** | **MIT**（宽松开源，自托管无企业功能墙） | Node.js 单无状态容器 + **直接复用现有 PG 18（独立 `umami` 库）**；仅占 **~512MB–1GB RAM** | 默认 **Cookieless（免 Cookie 弹窗）**、IP 不落盘、数据 100% 不出境 | 支持 Pageviews、UTM 归因、Custom Events、基础多步 Funnel 与 Retention；不含录屏回放 | 自托管极轻量（零 ClickHouse/Kafka 运维负担），许可干净，适合轻量流量归因 + 核心漏斗 |
| **2. Plausible (CE / Cloud)** | **AGPLv3** | Elixir + **ClickHouse** + PG；自建需额外维护 ClickHouse（**~2–4GB+ RAM**） | 默认 **Cookieless（免 Cookie 弹窗）**，欧盟合规友好 | 官网营销渠道/SEO 面板直观；自托管社区版在复杂用户级深潜分析上较克制 | 为轻量 Web 统计单独维护一套自建 ClickHouse + AGPLv3 协议，工程复杂度高于同栈 PG 方案 |
| **3. PostHog** | **MIT 核心** + `ee/` 企业目录商业授权 | • **PostHog Cloud**（免费含 100 万事件 + 5,000 回放/月，可选 US/EU 区）<br>• **自部署**：官方已弃用 K8s Helm 支持，仅剩单机 Hobby 版（ClickHouse + Kafka + PG + Redis，**16–32GB+ RAM**，无生产 SLA） | 默认第一方 Cookie / `distinct_id`（可配 memory-only 免 Cookie，但损失跨会话漏斗）；Cloud 版需签 DPA 并强制输入脱敏 | 全栈 Product OS：任意多维漏斗、用户路径、Cohort、A/B 实验，且原生合一覆盖 **`A5-D5` Session Replay / Error Tracking + `M3` Flags** | 若合规允许托管 SaaS 且希望一站式解决「深度漏斗 + 报错录屏回放 + 灰度开关」，Cloud 版协同度高；不适合轻量私有化自建 |
| **4. 首发零点击流组件** | 无额外许可 | **0 额外组件 / 0 MB 额外内存** | 100% 后端既有领域数据，零额外前端采集 | 靠 Plane C 后端确定性事件统计核心漏斗（Waitlist → 建队 → 首条对话 → 首次付费），无未登录官网 UV/UTM 与前端放弃点诊断 | 首发最极简收敛；官网着陆页后续可随时花 10 分钟按需挂载独立统计脚本 |

---

## 二、Plane C 核心工程架构：重放幂等预聚合与零写放大活跃度管线

```mermaid
flowchart LR
    subgraph Producers["事件与活跃信号源（热路径零 PG 同步写）"]
        GW["api / tunnel-gateway\nPod 内存 5m L1 去抖动缓存"]
        Relay["llm-relay (managed + byok)\n只读旁路探针 -> 内存 1s 微批"]
        RT["worker · agentruntime\n云沙箱 60s Checkpoint 计量"]
        Dom["iam / billing / memoh\n低频生命周期事件 (PublishTx)"]
    end

    subgraph Buffer["Redis / Valkey 削峰与分槽缓冲"]
        Slot["不可变 5m 时间槽 Hash\nanalytics:touch:*:<slot5m>\n+ 当日实时 HLL (PFADD)"]
        Stream["有界 Redis Stream\nanalytics:usage_stream\n(MAXLEN ~ 1M)"]
    end

    subgraph Worker["worker (analytics 消费与聚合队列)"]
        FlushAct["5m 批量活跃刷盘器\n主键排序后单条 UNNEST + GREATEST()"]
        IngestFact["微批事实落盘器 (5-15s)\nUNNEST -> ON CONFLICT DO NOTHING\n同事务点亮 dirty_buckets"]
        Rollup["确定性覆盖聚合器\n按 (bucket_hour, team_id) 重算\nSET col = EXCLUDED.col (严禁 +=)"]
        Archiver["冷数据归档器 (>90d)\n导出 S3 ZSTD Parquet (剥离 user_id)\n核对 Checksum 后 DROP PARTITION"]
    end

    subgraph Storage["独立 Analytics DB (PG 18) + S3 冷湖"]
        ActTbl["活跃读模型 & 日活明细\nuser/team_last_active\ndaily_member_activity"]
        FactTbl["分区不可变事实表\nanalytics_usage_facts (90d)"]
        RollTbl["小时(13m) & 天(3y+) 预聚合表\nllm_usage_hourly / daily\nplatform_daily_kpis"]
        S3["S3 / OSS Hive Parquet\nDuckDB 按需谓词下推直查"]
    end

    GW -.->|"5m 节流异步 Pipeline"| Slot
    Relay -->|"XADD 微批"| Stream
    RT -->|"XADD 微批"| Stream
    Slot --> FlushAct --> ActTbl
    Stream --> IngestFact --> FactTbl
    Dom --> IngestFact
    IngestFact --> Rollup --> RollTbl
    FactTbl --> Archiver --> S3
```

### 1. [脏桶标记与确定性覆盖重算](glossary.md#analytics-dirty-bucket-overwrite)：为什么严禁 `+=` 增量累加？
在预聚合表中直接写 `ON CONFLICT DO UPDATE SET tokens = rollup.tokens + EXCLUDED.tokens` 存在三大致命缺陷：① At-Least-Once 网络重试或人工从 DLQ 回放历史消息会直接造成**双倍计数（Double-Counting）**；② 上游 `ProviderProfile` 缓存折算或采购底价配置勘误后无法原地自愈；③ 大团队同一小时 200 路并发调用会争抢同一行锁制造 MVCC 死元组风暴。

**2.0 标准两步幂等微批流水线**（全程在后台 `worker` 执行，零 API 热路径阻塞）：
1. **Step A · 原始事实幂等去重并登记脏桶（每 5–15 秒微批 `UNNEST` 500–2,000 条）**：
   - 每条 `UsageEvent` 携带确定性 `(occurred_at, event_id)`；
   - 执行 `INSERT INTO analytics_usage_facts (...) SELECT * FROM UNNEST(...) ON CONFLICT (occurred_at, event_id) DO NOTHING RETURNING date_trunc('hour', occurred_at) AS bucket_hour, team_id`——重复重放的事件在入口即被静默去重，**仅有真正新落盘的事实**才会在同事务内点亮 `analytics_dirty_buckets (bucket_hour, team_id)`（迟到数小时的重放事件同样精准点亮对应历史小时桶）。
2. **Step B · 按脏桶 `(bucket_hour, team_id)` 确定性全量覆盖重算（永远写 `SET col = EXCLUDED.col`）**：
   - Rollup Worker 用 `DELETE FROM analytics_dirty_buckets ... FOR UPDATE SKIP LOCKED RETURNING bucket_hour, team_id` 认领脏桶，扫描 `analytics_usage_facts` 的 `(team_id, occurred_at)` 索引（单团队 1 小时通常数十至数百行，PG 18 内存命中 `< 1ms`），先清理或 `MERGE` 覆盖该 `(bucket_hour, team_id)` 切片：
     ```sql
     -- 铁律：永远用 EXCLUDED 确定性聚合快照覆盖，严禁写 col + EXCLUDED.col！
     INSERT INTO analytics_llm_usage_hourly (
         bucket_hour, team_id, model_id, billing_source, bot_id, actor_user_id,
         request_count, error_count,
         uncached_input_tokens, cache_read_input_tokens, cache_write_input_tokens,
         output_text_tokens, reasoning_output_tokens,
         billed_nano_usd, upstream_cost_nano_usd, latency_ms_sum
     )
     SELECT
         date_trunc('hour', occurred_at), team_id, model_id, billing_source,
         COALESCE(bot_id, '00000000-0000-0000-0000-000000000000'::uuid),
         COALESCE(actor_user_id, '00000000-0000-0000-0000-000000000000'::uuid),
         COUNT(*), COUNT(*) FILTER (WHERE status <> 'ok'),
         SUM(uncached_input_tokens), SUM(cache_read_input_tokens), SUM(cache_write_input_tokens),
         SUM(output_text_tokens), SUM(reasoning_output_tokens),
         SUM(billed_nano_usd), SUM(upstream_cost_nano_usd), SUM(latency_ms)
     FROM analytics_usage_facts
     WHERE team_id = $1 AND occurred_at >= $2 AND occurred_at < $2 + INTERVAL '1 hour'
     GROUP BY 1, 2, 3, 4, 5, 6
     ON CONFLICT (bucket_hour, team_id, model_id, billing_source, bot_id, actor_user_id)
     DO UPDATE SET
         request_count            = EXCLUDED.request_count,
         error_count              = EXCLUDED.error_count,
         uncached_input_tokens    = EXCLUDED.uncached_input_tokens,
         cache_read_input_tokens  = EXCLUDED.cache_read_input_tokens,
         cache_write_input_tokens = EXCLUDED.cache_write_input_tokens,
         output_text_tokens       = EXCLUDED.output_text_tokens,
         reasoning_output_tokens  = EXCLUDED.reasoning_output_tokens,
         billed_nano_usd          = EXCLUDED.billed_nano_usd,
         upstream_cost_nano_usd   = EXCLUDED.upstream_cost_nano_usd,
         latency_ms_sum           = EXCLUDED.latency_ms_sum,
         updated_at               = now();
     ```
   - 随后级联由 `hourly` 覆盖派生 `analytics_llm_usage_daily`。即便 90 天前的 `analytics_usage_facts` 分区归档 S3 后被 `DROP`，13 个月小时表与 3 年+天级表依然毫秒级可用。

### 2. [三级零写放大活跃度管线](glossary.md#analytics-three-tier-activity)与 [HLL + 日活明细双轨模型](glossary.md#analytics-hll-vs-cohort)
> **为什么不用 Redis `SETBIT` 统计 DAU？** `SETBIT` 依赖稠密自增整数 ID，而全站主键采用 16B 原生 [`UUIDv7`](../../architecture/glossary.md#uuidv7)，直接哈希取模写 Bitmap 要么撞位失真、要么单 Key 膨胀至数百 MB。

1. **Tier 1 · 边缘 Pod 内存 5 分钟 L1 去抖动（挡掉 99% 重复请求，零网络 IO）**：
   - `api`（`httpkit` 验真身份后）与 `llm-relay` 维护有界分片 Map（64k 上限仅占 ~4MB 内存），按 `(user_id, team_id, activity_kind)` 与 `api_key_id` 做 5 分钟节流；
   - **严格区分 `presence`（普通已登录请求，忽略 `/healthz`、红点轮询与 SSE 心跳）与 `core_action`（发起对话、调用模型、连接沙箱等实质核心动作）**，防止后台静默轮询虚增假活跃。
2. **Tier 2 · Redis 不可变 5 分钟时间槽 Hash + 盘中实时 HyperLogLog**：
   - 每 `1s` 异步 Pipeline 写入按 5 分钟整除时间戳分槽的 Hash `analytics:touch:members:<slot5m>`（TTL `24h`）；一旦墙钟跨过该 5 分钟窗口，旧 `<slot5m>` 即变为**只读不可变快照**，Worker 安全 `HSCAN` 刷库后直接 `DEL`，彻底消除读写竞态；
   - 顺手执行 `PFADD analytics:hll:dau:<YYYY-MM-DD> <user_id_16b>`（每 Key 恒定 `<= 12 KB`），供管理台亚毫秒级查看今日盘中实时在线与滚动基数。
3. **Tier 3 · 每 5 分钟主键排序批量 `UNNEST` 刷入 `Analytics DB`（与 `iam.users` 物理隔离）**：
   - Worker 先在内存按主键字典序排序（消除页锁死锁），批量 `UNNEST` 更新 `analytics_user_last_active`（用 `GREATEST()` 保证乱序幂等，并用 `WHERE EXCLUDED.last_active_at > current` 过滤无变化行杜绝无效 MVCC 死元组）；
   - 同步写入按月分区的 **`analytics_daily_member_activity (activity_date, team_id, user_id, has_core_action, first_seen_at, last_seen_at)`**（每人每队每天至多 1 行；10 万 DAU 每月仅 ~250MB，几十毫秒即可精确算出真实 WAU/MAU 与按周注册留存 Cohort 矩阵）。

---

## 三、PostgreSQL 18 表结构、[底价列级隔离](glossary.md#analytics-column-cost-isolation)与[数学无损 GDPR 擦除](glossary.md#analytics-lossless-gdpr-anonymization)

### 1. 核心表清单与冷热分层（独立逻辑库 `memoh_analytics`）

| 表名 | 主键与分区策略 | 留存与冷热分层 | `FORCE RLS` 与商业机密隔离 |
| --- | --- | --- | --- |
| **`analytics_usage_facts`** | `PRIMARY KEY (occurred_at, event_id)`<br>`PARTITION BY RANGE (occurred_at)` | PG 热存 **90 天** → 导出 S3 ZSTD Parquet（**剥离 `actor_user_id` 列**）→ `DROP PARTITION` | 开启 `FORCE RLS` (`team_id`)；**收回列级权限**：客户侧角色严禁 `SELECT upstream_cost_nano_usd, channel_id` |
| **`analytics_dirty_buckets`** | `PRIMARY KEY (bucket_hour, team_id)` | 消费即删（常驻仅数百行） | 仅 `role_analytics_worker` 可读写 |
| **`analytics_llm_usage_hourly`**<br>**`analytics_llm_usage_daily`** | `PRIMARY KEY (bucket_*, team_id, model_id, billing_source, bot_id, actor_user_id)`<br>`PARTITION BY RANGE (bucket_*)` | Hourly **13 个月**；<br>Daily **3 年+**（1 万活跃团队全年仅 ~2GB） | 开启 `FORCE RLS`；客户 DTO 仅投影公开计费列并过滤 `PLATFORM_AUXILIARY` 辅助调用 |
| **`analytics_sandbox_usage_hourly`** | `PRIMARY KEY (bucket_hour, team_id, spec_code, bot_id)` | Hourly **13 个月**（派生 Daily **3 年+**） | 开启 `FORCE RLS`；对齐 Billing 按核秒与法币口径展示 |
| **`analytics_daily_member_activity`** | `PRIMARY KEY (activity_date, team_id, user_id)`<br>`PARTITION BY RANGE (activity_date)` | **13–24 个月**（支撑年度留存 Cohort） | 开启 `FORCE RLS`；管理台经 `role_analytics_admin_ro` 跨队聚合 |
| **`analytics_user_last_active`**<br>**`analytics_team_last_active`**<br>**`analytics_apikey_last_used`** | 单表 `PRIMARY KEY (id)`（行数等于存量实体数，体量极小） | 随实体生命周期常驻 | `team` / `apikey` 开启 `FORCE RLS`；`user` 仅供管理台与本人会话读取 |
| **`analytics_platform_daily_kpis`**<br>**`analytics_staff_margin_daily`** | `PRIMARY KEY (metric_date, ...)`（**零 `team_id` / 零 `user_id` 纯匿名经营汇总**） | **永久留存**（MRR、DAU/MAU、各模型/渠道实收 vs 采购毛利） | 仅管理台 `role_analytics_admin_ro` 可读，客户侧角色**零权限** |
| **`analytics_erasure_tombstones`** | `PRIMARY KEY (subject_type, subject_id)` | 永久留存（极小） | 灾难恢复从冷备份回滚后自动重放擦除，防止已注销主体复活 |

> **PostgreSQL 18 原生特性加成**：启用 PG 18 **AIO（异步 I/O）** 加速分区扫描；复合主键 `(bucket_day, team_id, model_id, ...)` 受益于 PG 18 **B-Tree Skip Scan**，管理台跨团队按 `model_id` 汇总毛利无需冗余建多套单列索引；所有对外 JSON 中的 `nano-USD` 统一编码为十进制字符串。

### 2. 数学无损的 GDPR Art. 17 注销擦除闭环（团队总账与历史 DAU 分毫不缩水）
1. **全表零明文 PII**：本域物理禁止存储邮箱、姓名、手机号、IP、Prompt 正文或凭据，仅存不透明 16B UUID；
2. **响应个人注销 `iam.user.deleted.v1`**：
   - 硬删 `analytics_user_last_active` 对应行，登记 `analytics_erasure_tombstones('user', $1)`；
   - 将 90 天热事实表 `analytics_usage_facts` 中该用户的 `actor_user_id` 置为全零匿名 UUID 并触发对应脏桶覆盖重算 → **团队总 Token 与总费用 100% 不变**（UI 归入 `Deleted Member`）；
   - **日活表防 DAU 缩水设计**：将 `analytics_daily_member_activity` 中该用户每一天的行 `SET user_id = uuidv4()`（**每行生成独立一次性随机 UUIDv4**，绝不压成同一个全零常量！）——既彻底切断跨天自然人关联，又保证历史任意日期窗口 `COUNT(DISTINCT user_id)` 的 DAU 统计值 **100% 不缩水**；
   - **S3 Parquet 永久免重写**：满 90 天分区导出 S3 ZSTD Parquet 时**直接剔除 `actor_user_id` 列**（冷湖仅保留 `team_id` / `bot_id` / `model_id` 粒度），自然人删号**永远无需重写不可变的 S3 历史 Parquet 文件**。

---

## 四、Day-1 存储选型权衡：PG 18 分区预聚合 (+ DuckDB) vs ClickHouse vs TimescaleDB

| 评估维度 | **推荐 Day-1 基线：PG 18 独立逻辑库分区 + 脏桶覆盖预聚合 + S3 Parquet (DuckDB)** | **备选 A：Day-1 引入 ClickHouse** | **备选 B：Day-1 引入 TimescaleDB** |
| --- | --- | --- | --- |
| **开源许可与云 RDS 兼容** | **PostgreSQL License + MIT (DuckDB)**；100% 兼容所有主流云托管 RDS 及单机 Docker | Apache 2.0；引入异构列存技术栈与第二套 SQL 方言 | 核心列式压缩与连续聚合受 **TSL 商业限制协议**约束，标准 AWS / 阿里云 RDS 无法直接安装 TSL 扩展 |
| **首日固定成本与运维负担** | **增量固定成本 ≈ \$0**（首发共实例拆独立逻辑库 + 独立连接池；独立 DuckDB 按需 HTTP Range 直查 S3 Parquet，平时占 **0 MB 常驻内存**） | K8s 生产高可用需 `3×Keeper + ≥2×Server`（16–32GB+ RAM/节点，首日额外增加 **\$300–\$800+/月** 算力与重运维负担） | 需自建定制镜像 PG 集群或单独采购商业托管服务 |
| **`FORCE RLS` 与生态复用** | 100% 复用 [不透明 `db.Tx`](../../architecture/glossary.md#opaque-tx-token)、`sqlc`、`Testcontainers` 与 PG 内核 `FORCE RLS` | 无 PG 事务级 RLS；`MergeTree` 异步合并存在最终一致毛刺，`sqlc` 不支持 | 连续聚合视图对 `FORCE RLS` 与历史覆盖重算限制较多 |
| **平滑演进逃生口** | `internal/service/ports.go` 以窄接口隔离 `Store`；**仅当原始事件持续突破 `5,000–10,000 events/s`（月均 >150 亿条）或需对数亿原始行做任意高基数交互检索时**，再平滑切换底层 `Store` 实现至 ClickHouse | 首日过度设计 | 演进受限于扩展许可 |

---

## 五、留给团队评审拍板的 Analytics 决策清单（`AN1–AN3`）

以下 3 项选型留待团队评审会拍板，并沉淀为 [ADR](../../adr/README.md)：

| 编号 | 待拍板议题 | 备选方案与核心权衡 | 倾向与讨论要点 |
| --- | --- | --- | --- |
| **`AN1`** | **Plane D（前端行为点击流与转化漏斗）首发方案？（联动 `A5-D5` / `M3`）** | **A. 自托管 `Umami`（MIT，复用 PG 18 独立库，~512MB RAM，免 Cookie 横幅）+ Plane C 后端漏斗**<br>**B. 托管 `PostHog Cloud`（一站式覆盖前端漏斗 + `A5-D5` Session Replay/Error Tracking，须配输入遮罩与 DPA）**<br>**C. 首发暂不部署前端点击流组件**，仅在 `web/` 留 ~40 行 `trackEvent` 空门面，靠 Plane C 后端确定性事件统计核心漏斗 | **无预设强绑**——看重私有化免 Cookie 与轻量成本选 **A**；同时需要前端录屏排障选 **B**；追求首发极致收敛选 **C**<br>*拍板方：PM + 前端 + 安全* |
| **`AN2`** | **`llm-relay` 高频 `UsageEvent` 进入 `Analytics DB` 的缓冲通道？** | **A. 进程内 1s 微批 + 有界 `Redis Streams`（`XADD MAXLEN ~ 1M`）削峰 → `worker` 批量 `UNNEST` 落库**<br>**B. 进程内微批经内网 ConnectRPC 直推 `api:9090` 同步写 `Analytics DB`**（免 Redis 消费组，但分析库重启/迁移抖动超内存窗口易丢点） | **强烈偏向 A**（严守 `llm-relay-byok` 零 DB 直连红线，分析库维护期间零丢点、零阻塞模型 SSE 流，100% 复用现有 Redis）<br>*拍板方：后端* |
| **`AN3`** | **Cloud 专属独立 `Analytics DB`（`ee/db/migrations/analytics/*.sql`）的实例规格与 PG 热留存窗口？** | **A. 与主 OLTP 库 `Main DB` 分离的独立 `Analytics DB` 连接池（锁死连接上限与 `statement_timeout = '5s'`）+ `90 天` 热分区（超期剥离 `user_id` 归档 S3 Parquet 后 `DROP PARTITION`）**<br>**B. 高规格独立云实例 + `30 天` 热分区** | **强烈偏向 A**（作为唯一独立于 `Main DB` 的 Cloud 专属非 OLTP 物理分析库，连接池与锁已同主 OLTP 库完全隔离，按吞吐弹性扩容即可）<br>*拍板方：后端 + 运维* |
