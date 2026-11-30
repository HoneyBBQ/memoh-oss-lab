# Analytics 领域术语词典（Analytics Glossary）

> **归属范围**：仅收录 **产品内用量与活跃度聚合域（`domains/analytics/`）** 专属术语；全局工程术语见 [全局架构术语词典](../../architecture/glossary.md)，跨处引用直接走锚点链接，绝不重复拷贝。  
> 每条固定三段：**一句话人话** / **例子或反例** / **延伸阅读**。

---

<a id="analytics-four-planes"></a>
### 四类数据与遥测平面正交切分（Four Data & Telemetry Planes）
- **一句话人话**：把「扣钱算账的精确账本（`billing`）」、「看服务器死活的监控日志（`Victoria`）」、「给客户看用量图表和给运营看 DAU 毛利的业务报表（`analytics`）」以及「记录前端按钮点击的漏斗工具」彻底拆成四套互不串味的底座。
- **反例**：如果图省事把 `team_id` / `user_id` 塞进 Prometheus/VictoriaMetrics 标签里当客户用量看板查，百万时间序列会直接把监控内存打爆（高基数爆炸）；反过来让客户图表每次现扫 `billing` 账本分录表，又会拖慢核心扣费事务锁。
- **延伸阅读**：[Analytics 2.0 架构基线](baseline.md) · [A5 可观测性规范](../../architecture/05-observability-errors-and-guardrails.md)

<a id="analytics-dirty-bucket-overwrite"></a>
### 脏桶标记与确定性覆盖重算（Dirty-Bucket Overwrite vs 严禁 `+=`）
- **一句话人话**：统计每小时 Token 用量时，绝不写“在原数字上直接 `+` 本次增量”，而是先把原始明细按唯一 ID 去重落盘，标记“哪支团队哪个小时有新数据（脏桶）”，再由后台把那 1 小时明细重新 `SUM` 一遍**整行覆盖**写进汇总表。
- **反例**：如果汇总表用 `tokens = tokens + EXCLUDED.tokens` 累加，一旦网络超时触发消息重发或工程师重放死信队列，客户的用量图表就会翻倍虚高且无法原地修复。
- **延伸阅读**：[Analytics 2.0 架构基线](baseline.md)

<a id="analytics-three-tier-activity"></a>
### 三级零写放大活跃度管线（Three-Tier Debounced Activity Pipeline）
- **一句话人话**：统计用户“最后活跃时间”时，绝不在每次 API 请求里顺手 `UPDATE users`，而是先在网关内存挡掉 5 分钟内的重复请求，再写进按 5 分钟分槽的只读 Redis 快照，最后每 5 分钟排好序一次性批量刷进独立的 `Analytics DB`。
- **反例**：1.0 模式在主身份表上高频更新 `last_active_at`，一个重度用户连发 100 条请求就会在核心认证表上制造 100 个 PostgreSQL 死元组（MVCC 膨胀），拖慢全站登录查询。
- **延伸阅读**：[Analytics 2.0 架构基线](baseline.md) · [IAM 2.0 基线](../iam/baseline.md)

<a id="analytics-hll-vs-cohort"></a>
### HyperLogLog 盘中实时基数 vs 日活明细精确留存（Cohort）
- **一句话人话**：用每个仅占 `12 KB` 内存的 Redis HyperLogLog（HLL）秒出“今天盘中实时有多少人在线”，同时用每天每人仅存 1 行的 PG 月分区表精确计算“上周注册的用户这周还剩百分之几留存（Cohort）”。
- **原因**：HLL 极省内存但不能算精确跨周交集留存，也不能用于原生 16 字节 `UUIDv7` 上的 `SETBIT` 位图；两者互补既拿到亚毫秒实时看板，又保留 100% 精确的运营留存矩阵。
- **延伸阅读**：[Analytics 2.0 架构基线](baseline.md)

<a id="analytics-lossless-gdpr-anonymization"></a>
### 数学无损 GDPR 擦除（逐行随机 UUIDv4 保 DAU + 冷归档剥离 `user_id`）
- **一句话人话**：当某个人注销账号要求删除痕迹时，把日活表里他每天的记录替换成**每一行互不相同的随机一次性 UUIDv4**，并在满 90 天导出 S3 Parquet 冷归档时直接删掉 `user_id` 列。
- **好处**：如果在日活表里把所有已删用户都改成同一个全零 UUID，那天注销了 50 个人就会在统计 `COUNT(DISTINCT user_id)` 时变成“1 个人”，导致公司历史 DAU 越删越少；逐行换独立随机 UUID 既 100% 切断了个人追踪，又让历史 DAU 和团队总账单分毫不差，且永远不用去重写 S3 历史冷文件。
- **延伸阅读**：[Analytics 2.0 架构基线](baseline.md) · [GDPR 数据擦除标准](../../standards/gdpr-data-erasure/README.md)

<a id="analytics-column-cost-isolation"></a>
### 上游采购底价列级物理隔离（Cost & Margin Column Isolation）
- **一句话人话**：在分析库权限与 DTO 映射层物理剥离平台的模型上游采购成本列（`upstream_cost_nano_usd`）和渠道 ID，确保客户团队永远只能查到对客计费金额（`billed_nano_usd`），只有内部管理台专用角色能看真实毛利率。
- **反例**：如果客户侧数据库角色拥有整张汇总表的 `SELECT *` 权限，一旦后端某个序列化结构体不小心导出了底价字段，平台的供应商折扣底牌就会在浏览器 Network 面板一览无余。
- **延伸阅读**：[Analytics 2.0 架构基线](baseline.md) · [LLM 2.0 基线](../llm/baseline.md)
