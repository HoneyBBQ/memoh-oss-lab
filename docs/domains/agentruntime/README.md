# AgentRuntime（云沙箱编排与算力底座对接）领域文档模板（Memoh Cloud 2.0）

负责 Memoh Cloud 2.0 的云沙箱算力编排、生命周期管理、持久卷治理与数据面通道接入。

> **当前状态**：`Template · 待团队填充与评审`。本目录仅锁定**由全局平台底座（A0–A6）与相邻域（IAM / Billing / LLM）决定的非选型硬边界**；所有 AgentRuntime 内部架构选型、数据建模与底层算力控制面集成方案均已清空预设倾向，留给熟悉 Kibotos 与云沙箱实现的团队成员共同填写与评审拍板。

## 文档索引

| 文件 | 用途 | 状态 |
| --- | --- | --- |
| [baseline.md](baseline.md) | 平台既定非选型边界（进程隔离、跨领域契约、安全红线）+ 留给 AgentRuntime 团队填写的设计模板与待评审决策表（R1–R4） | `Template · 待团队填充` |
| [glossary.md](glossary.md) | AgentRuntime 领域术语词典模板（待团队确定内部设计后增量补充） | `Template` |

## 关联纯技术标准库与相邻基线

- [HTTP 代理与流式传输（全双工 / SSE / WS）](../../standards/http-proxy-and-streaming/README.md)
- [ConnectRPC 与 Protobuf 契约演进](../../standards/connectrpc-and-protobuf-contracts/README.md)
- [CloudEvents、Outbox 与租约 Fencing Token](../../standards/cloudevents-and-transactional-outbox/README.md)
- [A1 插件内核与域接入模板](../../architecture/01-platform-kernel-and-domain-template.md) · [A2 边缘接入层](../../architecture/02-api-gateway-and-edge.md) · [A4 异步与重型外部依赖幂等](../../architecture/04-rpc-events-and-async.md) · [Billing 2.0 基线](../billing/baseline.md) · [LLM 2.0 基线](../llm/baseline.md)
