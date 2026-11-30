# Webhook（纯平台入站外部回调底座）领域文档（Memoh Cloud 2.0）

负责 Memoh Cloud 2.0 平台自身外部账户入站回调的统一接入（直接装配于统一 `api`，由 Envoy 将 `hooks.<root>` 路由至 `/webhooks/v1/*` 并配独立并发信号量）、插件化签名与重放校验、按月分区持久化去重落盘、同事务 River 隔离队列投递以及管理端 DLQ 重放——专职服务 `billing`（Stripe / Airwallex / Alipay 支付与拒付回调）与 `notifications`（Resend / AWS SES-SNS / 阿里云退信与投诉回调）等金融与基础通知级低吞吐高可靠入口。

> **严格边界声明**：
> 1. **仅管平台级入站回调（Zero Outbound YAGNI）**：2.0 首发无对外客户 Outbound Webhook 需求，不建出站表、不拆独立 `webhook-worker` 进程（仅在基线末尾预留 `Standard Webhooks v1` 远期扩展口径）；
> 2. **与 Memoh 业务 IM 渠道链路严格隔离**：客户团队的飞书 / Slack / Telegram / Discord / 企微等高突发 IM 机器人回调与出站长连接 100% 归属业务域 `domains/channel/`（独立边缘前缀、Redis Streams 缓冲削峰与独立业务队列），绝不与平台支付回调混用边缘并发信号量、验签路由或高优 `critical_billing` River 队列（共享 `Main DB` 内按 `wh_*` 与业务域表前缀严格软隔离）。

## 文档索引

| 文件 | 用途 | 状态 |
| --- | --- | --- |
| [baseline.md](baseline.md) | Webhook 2.0 纯平台入站架构基线（插件化验签与路由、3 张核心表、主流 PSP/邮件协议实战防坑、抗放大与 DLQ 重放）及 1 项待评审运维口径（W1） | `Proposed Baseline` |
| [glossary.md](glossary.md) | Webhook 领域通俗术语词典（7 个高频术语：一句话人话 + 正反例） | 随基线维护 |

## 关联纯技术标准库与相邻基线

- [支付通道、SCA 与 PCI 合规（含 Stripe / Airwallex 回调规范）](../../standards/payment-rails-sca-and-pci/README.md)
- [HTTP 限流、CORS 与边缘安全](../../standards/http-rate-limiting-and-cors/README.md)
- [CloudEvents、Transactional Outbox 与幂等消费](../../standards/cloudevents-and-transactional-outbox/README.md)
- [A2 边缘接入层与直连安全管线](../../architecture/02-api-gateway-and-edge.md) · [A4 异步队列与 River](../../architecture/04-rpc-events-and-async.md) · [Billing 2.0 基线](../billing/baseline.md)
