# Analytics（产品内用量与运营活跃度聚合）领域文档（Memoh Cloud 2.0）

负责 Memoh Cloud 2.0 面向**客户团队的站内多维用量/费用看板**与面向**内部管理台的运营活跃度（DAU/WAU/MAU、留存 Cohort、模型真实毛利、去抖动 `last_active_at`）聚合分析**（Cloud 专属独立物理库 `Analytics DB`，私有迁移位于 `ee/db/migrations/analytics/*.sql`）——基于 **PostgreSQL 18 独立分析库分区预聚合 + Redis/Valkey 分槽削峰 + S3 ZSTD Parquet（DuckDB 按需冷查）** 构建，首日零 ClickHouse/Kafka 重运维负担、零 `Main DB` OLTP 热表写放大、100% 重放幂等不双计。

> **核心设计原则**：
> 1. **四类数据平面严格正交隔离**：将权威扣费账本（`billing`）、系统可观测指标（`A5` Victoria 生态）、站内用量与运营 BI（本域 `analytics`）以及前端点击流漏斗（外部可插拔 `AN1`）物理切分，严禁相互越界混用；
> 2. **严禁 `+=` 累加，统一采用「分区事实去重 + `dirty_buckets` 脏桶覆盖重算」**：彻底根治异步重放、网络重试或费率修正引发的双倍计数与热点行锁争抢；
> 3. **消灭热路径刷 `users.last_active_at` + 数学无损 GDPR 擦除**：通过「网关 5m L1 去抖 → Redis 不可变时间槽 + HLL → 5m 排序批量 `UNNEST`」隔离 OLTP 库，并在用户注销时保留团队总账与历史 DAU 100% 精确不缩水。

## 文档索引

| 文件 | 用途 | 状态 |
| --- | --- | --- |
| [baseline.md](baseline.md) | Analytics 2.0 架构基线（四平面隔离与前端点击流客观对比、脏桶覆盖预聚合、三级活跃度管线、PG 18 分区表与底价列隔离、无损 GDPR 擦除、Day-1 存储选型权衡）与 3 项待评审决策（`AN1–AN3`） | `Proposed Baseline` |
| [glossary.md](glossary.md) | Analytics 领域通俗术语词典（6 个高频术语：一句话人话 + 正反例） | 随基线维护 |

## 关联纯技术标准库与相邻基线

- [GDPR 数据擦除与匿名统计豁免（`Art. 17` / `Recital 26`）](../../standards/gdpr-data-erasure/README.md)
- [OpenTelemetry 与遥测基数治理](../../standards/opentelemetry-and-telemetry/README.md)
- [PostgreSQL 多团队隔离与分区管理](../../standards/postgres-multi-tenancy-and-migrations/README.md)
- [A3 数据层与 `FORCE RLS`](../../architecture/03-team-isolation-and-data-layer.md) · [A5 可观测性与错误追踪对照](../../architecture/05-observability-errors-and-guardrails.md) · [IAM 2.0 基线](../iam/baseline.md) · [Billing 2.0 基线](../billing/baseline.md) · [LLM 2.0 基线](../llm/baseline.md)
