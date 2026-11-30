# Audit（不可变安全与合规审计）领域文档（Memoh Cloud 2.0）

负责 Memoh Cloud 2.0 全平台安全追责、客户团队合规取证与内部特权操作内控的不可变审计底座（`domains/audit/`）——基于现有 Go 1.27 + PostgreSQL 18 按月分区表 + River + 独立隔离 S3 Object Lock（WORM）原生实现（**零新增独立二进制进程、零新增外部中间件、零新增第三方 Go 依赖**），直接对标 **SOC 2 Type II、ISO/IEC 27001 `A.8.15`、NIST SP 800-53 `AU-2~AU-11` 与 GDPR Art. 17**。

> **核心设计原则**：
> 1. **三流物理拆表隔离**：将面向客户管理员的团队审计流（`audit_team_events`）、面向本人的个人安全流（`audit_security_events`）与纯内部合规隔离的职员操作流（`audit_staff_events`）物理拆表，从根源消灭内部风控备注或跨队记录误透给客户团队的越权面；
> 2. **强事务同生共死 + 认证失败防泛洪折叠**：控制面写操作与审计落盘处于同一个不透明数据库事务；回滚外认证失败流经双维令牌桶做窗口折叠，防止暴力撞库引发存储 DoS；
> 3. **CloudTrail 级批次 Merkle 签名清单 + S3 Object Lock WORM**：摒弃制造行锁瓶颈且无法防御数据库超管重算的库内逐行哈希链，每小时流式归档 `.jsonl.gz` 并构建连续签名清单链锁入独立对象存储，同时通过不透明主键墓碑解耦做到 **GDPR 注销权零 WORM 重写**。

## 文档索引

| 文件 | 用途 | 状态 |
| --- | --- | --- |
| [baseline.md](baseline.md) | Audit 2.0 架构基线（三流物理拆表、三条写入与防泛洪链路、PG 18 三道防篡改硬锁、批次 Merkle 清单 + S3 WORM、PG 18 `RETURNING OLD, NEW` 白名单 Diff、GDPR 无损共存）与 2 项待评审决策（`AU1–AU2`） | `Proposed Baseline` |
| [glossary.md](glossary.md) | Audit 领域通俗术语词典（6 个高频术语：一句话人话 + 正反例） | 随基线维护 |

## 关联纯技术标准库与相邻基线

- [NIST SP 800-53 访问控制与审计控制（`AC-5` / `AC-6` / `AU-2~AU-11`）](../../standards/nist-sp-800-53-iam-audit/README.md)
- [GDPR 数据擦除与法定留存豁免（`Art. 17` / `Recital 26`）](../../standards/gdpr-data-erasure/README.md)
- [PostgreSQL 多团队隔离与零停机迁移](../../standards/postgres-multi-tenancy-and-migrations/README.md)
- [A3 数据层与 `FORCE RLS`](../../architecture/03-team-isolation-and-data-layer.md) · [A5 可观测性与机器护栏](../../architecture/05-observability-errors-and-guardrails.md) · [IAM 2.0 基线](../iam/baseline.md) · [Billing 2.0 基线](../billing/baseline.md) · [Webhook 2.0 基线](../webhook/baseline.md)
