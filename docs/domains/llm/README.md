# LLM（模型目录、路由与纯内网模型中转）领域文档（Memoh Cloud 2.0）

负责 Memoh Cloud 2.0 的模型能力与定价目录、上游渠道路由与熔断治理、纯内网 `cmd/llm-relay` 协议适配与推理重放、与 `billing.SpendMeter` 对接的实时计量预留、平台托管辅助调用出资隔离，以及全路径计费错误防火墙。

## 文档索引

| 文件 | 用途 | 状态 |
| --- | --- | --- |
| [baseline.md](baseline.md) | LLM 2.0 架构基线（全局单一多协议目录、单二进制双池隔离 `managed`/`byok`、4 协议原生透传、统一 `UsageEvent` 探针、零密钥沙箱与错误防火墙）与 5 项待评审决策清单（L0–L4） | `Proposed Baseline` |
| [glossary.md](glossary.md) | LLM 领域通俗术语词典（13 个高频术语：一句话人话 + 正反例） | 随基线维护 |

## 关联纯技术标准库与相邻基线

- [HTTP 代理与流式传输（SSE / 全双工 / 防假 200）](../../standards/http-proxy-and-streaming/README.md)
- [HTTP 限流、抗放大与边缘安全](../../standards/http-rate-limiting-and-cors/README.md)
- [复式记账账本与两阶段预留](../../standards/double-entry-ledger-and-revrec/README.md)
- [Billing 2.0 架构基线](../billing/baseline.md)（`SpendMeter` 与展示积分映射）
