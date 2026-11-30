# Memoh Cloud 2.0 架构与设计文档库

本目录承载 **Memoh Cloud 2.0（全新重写）** 的全景架构规划、各业务领域调研与基线、不可逆架构决策（ADR）以及与项目无关的纯技术标准参考库。

> 仓库采用 **Open-Core 单顶层专有目录（`Nested /ee/go.mod`）+ `Pattern A` 统一主库迁移** 架构（上游私有真源仓 `https://github.com/felinics/ragdoll` → 下游公开开源仓 `https://github.com/felinics/memoh`）：根 `/go.mod`（`module github.com/felinics/memoh/v2`）承载 100% 纯开源依赖（`kernel/`、`proto/`、`gen/`、`domains/`、`internal/bootstrap/`、`cmd/memoh-oss/`、`web/`），唯一闭源顶层目录 `/ee/` 通过嵌套 `/ee/go.mod`（`module github.com/felinics/memoh/v2/ee`，本地配根 `/go.work`）物理隔离全部商业 SDK（Stripe、Airwallex、私有 Kibotos SDK）与商业前端 `/ee/web/pnpm-lock.yaml`（零 `//go:build` 业务宏）；共享主 OLTP 库（`Main DB`）全量迁移统一置于 `db/migrations/*.sql`（单 `goose_db_version`），仅 Cloud 专属独立分析库置于 `ee/db/migrations/analytics/*.sql`；每次提交经 `make oss-check` 校验后剥离 `ee/**`、`go.work*`、`copy.bara.sky` 与 `.github/workflows/ee-*`，以 `Origin-RevId` 水位标签向 `felinics/memoh` 推送增量非强推 Fast-Forward 提交。
>
> **统一术语约定**：2.0 文档与建模统一使用 **团队（`Team` / `team_id`）** 作为资源归属与多团队隔离的根单元，不再混称“租户 / Org / Workspace”（仅在对照外部权威标准原文时括注原词）。

## 目录规划

```text
docs/v2/
├── README.md                  # 总索引与文档治理约定（本文件）
├── architecture/              # 全局大架构视角（拓扑、网关、多团队隔离、数据、可观测性、部署 + 全局工程 glossary.md）
├── domains/                   # 按业务领域展开（每域独立目录：基线、按需本域 glossary.md、待拍板清单、终版 Spec）
│   ├── iam/                   # 身份与访问控制（已完成初版基线、本域术语词典与决策清单）
│   ├── billing/               # 商业化、订阅、权益、积分块钱包、复式账本与多 PSP 支付（已完成基线与词典）
│   ├── llm/                   # 模型目录、渠道路由、纯内网 llm-relay 计量与错误防火墙（已完成基线与词典）
│   ├── webhook/               # 纯平台入站外部回调（PSP / 邮件退信）验签、分区落盘与 River 分发（已完成基线与词典）
│   ├── notifications/         # 轻量原生通知与站内信底座（Email 三流隔离 + 站内信 + 值班告警，已完成基线与词典）
│   ├── audit/                 # 三类不可变安全合规审计流、批次 Merkle 签名清单与 S3 Object Lock WORM（已完成基线与词典）
│   ├── analytics/             # 独立活跃度与站内多维用量/毛利聚合（脏桶覆盖重算 + 三级去抖活跃管线，已完成基线与词典）
│   └── agentruntime/          # 云沙箱编排与算力对接（已锁平台非选型边界，内部选型清空留作团队模板）
│   # 业务边界说明：原 1.0 platform 上帝域已彻底拆解；bot/ · conversation/ · memory/ · channel/ · webaccess/ 归 Memoh 业务团队按模板自治接入
├── handoffs/                  # 跨职能协同交付简报（面向前端、UI/UX、运维的契约摘要）
│   └── frontend-and-uiux-brief.md
├── adr/                       # 团队评审会总议程与拍板后的不可逆架构决策记录（只增不改）
├── research/                  # 与项目相关的横向对比与现状盘点（1.0 复盘、内部项目借鉴）
└── standards/                 # 纯技术标准与行业参考库（与项目完全无关，一标准一子目录，含原文存档）
```

## 文档分层与流转规则

1. **按模块自治的 `glossary.md`（渐进式术语词典）**：不堆全仓大杂烩，全局工程术语放在 [architecture/glossary.md](architecture/glossary.md)，各业务领域专属术语按需建在 `domains/<domain>/glossary.md`（每条一句话人话 + 正反例，跨处直接锚点引用、绝不重复拷贝），保证主设计文档紧凑且新人能秒懂。
2. **`standards/`（纯客观标准库）**：完全不写 Memoh 业务概念，只讲标准/RFC/白皮书本身是什么、核心流程与踩坑点，并附官方原文存档（`sources/`），供团队成员随时查阅及被设计文档引用。
3. **`research/`（项目背景调研）**：记录历史版本复盘（如 1.0 领域盘点）或内部项目对照（如 Kibotos 生产架构调研），历史冻结，不事后篡改。
4. **`architecture/` & `domains/<domain>/`（设计与基线）**：按全局架构与业务领域组织；行业公认基线直接引用 `standards/`，真正存在取舍的议题显式列为决策项供团队会议评审。
5. **`adr/`（定案决策台账）**：团队会议对关键取舍拍板后，沉淀为 1 页纸的 `ADR-XXXX-*.md` 并回链对应 `domains/` 或 `architecture/` 文档；未来推翻时不改旧 ADR，写新 ADR 标 `Supersedes`。

## 当前进度导航

| 模块 | 入口 | 状态 |
| --- | --- | --- |
| **全局大架构** | [architecture/README.md](architecture/README.md) | **A0–A7 全部 8 篇基线已完成** + 36 条全局工程术语词典（2.0 首发聚焦全球区，拆解 `platform` 上帝域，共 32 项首发待评审） |
| **领域 · IAM** | [domains/iam/README.md](domains/iam/README.md) | 基线 + 21 条本域术语词典已完成，7 项决策待团队评审 |
| **领域 · Billing** | [domains/billing/README.md](domains/billing/README.md) | 基线 + 18 条本域术语词典已完成，6 项决策待团队评审 |
| **领域 · LLM** | [domains/llm/README.md](domains/llm/README.md) | 基线 + 13 条本域术语词典已完成，5 项决策（含 `L0` 双池透传路线）待团队评审 |
| **领域 · Webhook** | [domains/webhook/README.md](domains/webhook/README.md) | 基线 + 7 条本域术语词典已完成（纯平台入站回调，零 Outbound 膨胀，与 Memoh `channel` 物理隔离），1 项口径 `W1` 待评审 |
| **领域 · Notifications** | [domains/notifications/README.md](domains/notifications/README.md) | 基线 + 6 条本域术语词典已完成（原生单栈零 Novu、Email 三流隔离、HMAC 退信抑制、轻量站内信），3 项选型 `N1–N3` 待评审 |
| **领域 · Audit** | [domains/audit/README.md](domains/audit/README.md) | 基线 + 6 条本域术语词典已完成（三流物理拆表、同事务 ACID + 认证防泛洪折叠、批次 Merkle 清单 + S3 Object Lock WORM、无损 GDPR 共存），2 项决策 `AU1–AU2` 待评审 |
| **领域 · Analytics** | [domains/analytics/README.md](domains/analytics/README.md) | 基线 + 6 条本域术语词典已完成（四平面切分、脏桶覆盖重算禁 `+=`、三级去抖动活跃管线、底价列隔离与无损 GDPR 擦除），3 项选型 `AN1–AN3` 待评审 |
| **领域 · AgentRuntime** | [domains/agentruntime/README.md](domains/agentruntime/README.md) | **`Template` 团队模板**（仅锁平台非选型硬边界，清空内部技术选型留待熟悉 Kibotos 的团队填充与评审） |
| **跨职能交付 · 前端 & UI/UX** | [handoffs/frontend-and-uiux-brief.md](handoffs/frontend-and-uiux-brief.md) | **`Draft` 预梳理草稿**（待团队评审拍板 ADR 后刷定终版再正式交付） |
| **纯技术标准库** | [standards/README.md](standards/README.md) | 24 项核心标准导读 + 144 份官方原文已归档 |
| **项目横向调研** | `research/README.md` | 已归档 Kibotos 调研、1.0 领域清单与 1.0 计费重构踩坑复盘 |
| **架构评审与 ADR** | [adr/review-meeting-agenda.md](adr/review-meeting-agenda.md) · [adr/README.md](adr/README.md) | **一页纸 63 项首发评审会总议程** + ADR 模板就绪 |
