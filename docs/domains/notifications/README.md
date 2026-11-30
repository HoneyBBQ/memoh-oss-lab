# Notifications（平台通知与站内信触达）领域文档（Memoh Cloud 2.0）

负责 Memoh Cloud 2.0 平台控制面面向**客户账号/团队成员**与**内部值班职员**的通知触达（`domains/notifications/`）——基于现有 Go 1.27 + PostgreSQL 18 + River + `//go:embed` 编译期模板原生实现（零新增中间件、零新增进程），覆盖 **Email（三流隔离）**、**个人站内信收件箱（In-App Inbox）** 与 **内部值班告警（Ops Webhook）** 三大首发通道。

> **精简边界声明**：
> 1. **告别 1.0 动态规则引擎与模板 CMS**：平台控制面通知（验证码、安全告警、账单催缴、发票收据、团队邀请）总数仅约 15–20 种，全部收敛为 Git 版本化强类型 Go 结构体 + 编译期嵌入模板，直接咬合 CI 枚举全覆盖校验；
> 2. **2.0 首发聚焦全球区（零短信包袱）**：首发仅启用 Email + 站内信 + 内部值班 Webhook（远期若开辟国内独立站点需手机验证码时，再通过独立 `SMSProvider` 接口按需扩展，首发零冗余）；
> 3. **与 Memoh 业务 IM 渠道完全隔离**：客户团队自己的飞书/Slack/Telegram AI 机器人归属业务域 `domains/channel/`，与本域零运行期耦合。

## 文档索引

| 文件 | 用途 | 状态 |
| --- | --- | --- |
| [baseline.md](baseline.md) | Notifications 2.0 架构基线（三大首发通道、5 张核心表、送达率与 HMAC 退信抑制、防风暴冷却、预编译多语言模板安全防线）与 3 项待评审选型（N1–N3） | `Proposed Baseline` |
| [glossary.md](glossary.md) | Notifications 领域通俗术语词典（6 个高频术语：一句话人话 + 正反例） | 随基线维护 |

## 关联纯技术标准库与相邻基线

- [GDPR 数据擦除标准（HMAC 退信抑制零 PII 残留）](../../standards/gdpr-data-erasure/README.md)
- [CloudEvents 与幂等消费](../../standards/cloudevents-and-transactional-outbox/README.md)
- [A4 异步队列与 River](../../architecture/04-rpc-events-and-async.md) · [A5 可观测性与 CI 护栏 #4](../../architecture/05-observability-errors-and-guardrails.md) · [IAM 2.0 基线](../iam/baseline.md) · [Billing 2.0 基线](../billing/baseline.md) · [Webhook 2.0 基线](../webhook/baseline.md)
