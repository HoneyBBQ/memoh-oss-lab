# Billing（商业化、订阅与财务）领域文档（Memoh Cloud 2.0）

负责 Memoh Cloud 2.0 的商业目录与定价、平台自管订阅生命周期与权益准入、预付费积分块钱包与两阶段实时预留、不可变复式分录账本、多 PSP 统一支付编排（Airwallex / Stripe / Alipay）、法定票据、退款与拒付风控。

## 文档索引

| 文件 | 用途 | 状态 |
| --- | --- | --- |
| [baseline.md](baseline.md) | Billing 2.0 架构基线（「单一事务边界 × 5 大正交平面 + 多 PSP 防腐层」）与 6 项待团队评审决策清单（B1–B6） | `Proposed Baseline` |
| [glossary.md](glossary.md) | Billing 领域通俗术语词典（18 个高频术语：一句话人话 + 正反例） | 随基线维护 |

## 关联纯技术标准库

本域定论与基线所依赖的行业标准（纯标准说明 + 原文存档）统一维护在 [../../standards/README.md](../../standards/README.md)，重点关联：

- [复式记账账本、ASC 606 收入确认与预付费积分块](../../standards/double-entry-ledger-and-revrec/README.md)
- [多 PSP 支付通道、PCI-DSS SAQ-A、3DS2 SCA 与拒付风控](../../standards/payment-rails-sca-and-pci/README.md)
- [HTTP 写幂等、UUIDv7 与 RFC 9457 错误格式](../../standards/http-idempotency-and-identifiers/README.md)
- [PostgreSQL 多租户隔离、连接池与零停机迁移](../../standards/postgres-multi-tenancy-and-migrations/README.md)
