# Memoh Cloud 2.0 · 团队架构评审会总议程（一页纸拍板清单）

- **目标**：集中拍板 Memoh Cloud 2.0 平台底座与全部平台核心领域（**IAM / Billing / LLM / Webhook / Notifications / Audit / Analytics**，以及由团队补齐的 **AgentRuntime 模板**）共 **63 项首发待决策议题**（另附 2 项远期上海扩区备忘 `M1–M2` 不阻塞首发），每项拍板后立即按 [ADR 模板](template.md) 沉淀为不可逆 `ADR-XXXX-*.md`。
- **建议会序**：按「**不可逆基础设施骨架 → 安全与 CI 预算 → 运行时与异步细节 → 产品/商业/AI 策略**」拆成 **2 场 90 分钟评审会**（研发核心架构会 + 产品/前端/财务联合会），会前要求参会人先读 [A0 全景总览](../architecture/00-overview-repo-and-tech-stack.md)。

---

## 第一场 · 核心架构与基建拍板会（90 分钟 · 后端 / 运维 / 安全负责人）

### Track 1 · 不可逆骨架与数据底座（35 分钟 · 决定建仓与建库）
| 编号 | 议题摘要 | 推荐倾向（会前预对齐） | 详参 |
| --- | --- | --- | --- |
| **`A1-D1`** | 基础底座与协议栈：`ConnectRPC v2 + Protobuf + Buf + httpkit 四类边缘原语 + 轻量共享库 kernel/*（纯 Go New 显式构造）` vs `Kratos v2` | **直接锁定 A（单一 Protobuf 契约真源 + 全 `net/http.ServeMux` + 零反射 100% 编译期校验 + `Connect-Web` SDK）** | [A1](../architecture/01-platform-kernel-and-domain-template.md) |
| **`A1-D2`** | 常驻服务进程边界（一步到位 5 核心二进制 vs 多 API/多 Worker 细拆） | **直接锁定 A（`api` + `worker` + `llm-relay` + `sandbox-gateway` + `tunnel-gateway` 5 核心服务终态）**，其余列出供团队对照 | [A1](../architecture/01-platform-kernel-and-domain-template.md) |
| **`A1-D3`** | 仓库与 Open-Core Go Module 形态：同仓嵌套 `/ee/go.mod` + `/go.work` + `/ee/web/` vs 多仓 | **直接锁定 A（上游私有仓 `felinics/ragdoll` → 下游开源仓 `felinics/memoh` `Origin-RevId` 增量 Fast-Forward 同步；根 `/go.mod` 100% 纯开源 + 嵌套 `/ee/go.mod` 隔离商业 SDK + `/ee/web/pnpm-lock.yaml` 物理隔离）** | [A1](../architecture/01-platform-kernel-and-domain-template.md) |
| **`A1-D4`** | 跨领域外键策略：严禁跨领域 SQL `FOREIGN KEY`（`REFERENCES <other_domain>_*`）与跨域 `JOIN` | **直接锁定 A（仅允许同域内部父子外键如 `iam_team_members -> iam_teams`，跨域清理走异步 CloudEvents，由 `migrationlint` + `policy` AST 强拦，规避 `iam_teams` 父行锁争用并保住零重写拆库路径）** | [A1](../architecture/01-platform-kernel-and-domain-template.md) |
| **`A3-D1`** | 库内组织：单一主 OLTP 库 `Main DB` + 单 Schema 域表前缀 + Go `internal/store/` 软隔离 vs 一域一 Schema | **直接锁定 A（单一 `Main DB` + 域表前缀 `iam_*`/`audit_*`/`bill_*`/`wh_*`/`notif_*`/`llm_*`/`agt_*` + `internal/store/` 排他访问）** | [A3](../architecture/03-team-isolation-and-data-layer.md) |
| **`A3-D2`** | PostgreSQL `FORCE RLS` 启用范围（全量团队表 vs 仅高敏数据面） | **直接锁定 A（全量团队表开启 `ENABLE / FORCE RLS` + `set_config('app.team_id', $1, true)` + 零 `BYPASSRLS` + `role_system_ro`）** | [A3](../architecture/03-team-isolation-and-data-layer.md) |
| **`A3-D3`** | 数据库迁移与 Open-Core 迁移组织（`Pattern A` — GitLab / Coder / Mattermost 标准） | **直接锁定 A（共享主库 `Main DB` 全量 OSS+商业表迁移扁平置于根 `db/migrations/*.sql`，由原厂 `goose` 单表 `goose_db_version` + `WithAllowOutofOrder(true)` + `Squawk` + `migrationlint` 追踪；仅 Cloud 独立物理库 `Analytics DB` 置于 `ee/db/migrations/analytics/*.sql`）** | [A3](../architecture/03-team-isolation-and-data-layer.md) |
| **`A3-D4`** | OLTP 数据库拓扑：合并消除过早的 `Platform`/`Product` 双库拆分，收敛为单一主库 `Main DB` | **直接锁定 A（全量 OLTP 域共享唯一 PG 18 `Main DB` + 单 `*db.Pool` + 单 `PgBouncer` + 单 `River` + 单 `sys_domain_events`/`event_inbox` + 可选管理面只读 `AdminROPool`；仅非 OLTP 分析遥测 `Analytics DB` 保持独立 Cloud 物理库）** | [A3](../architecture/03-team-isolation-and-data-layer.md) |
| **`A3-D5`** | **主键与对外资源 ID 形态**：Stripe-TypeID 前缀映射 / 全站裸 `UUIDv7` / 分层裸 `UUIDv7`+`UUIDv4` / `BIGINT`+可逆混淆 | **强烈偏向 A（Stripe/TypeID 风格：`tm_`/`usr_`+26 位 Base32，PG 18 原生 16B `uuid` + Go `ID[P] [16]byte` 零适配直通 `pgx`）**，其余备选列出供团队对照 | [A3](../architecture/03-team-isolation-and-data-layer.md) |

### Track 2 · 网关、身份安全、DevEx 与 GitHub CI 预算（35 分钟）
| 编号 | 议题摘要 | 推荐倾向（会前预对齐） | 详参 |
| --- | --- | --- | --- |
| **`A2-D1`~`D4`** | 管理面端口隔离（`api:8081` 独立管理池）；对外统一 `ConnectRPC + Connect-Web` 与 `httpkit` 边缘原语（`A2-D2`）；Redis GCRA 限流；独立根域名矩阵 | **锁定 Envoy 直连统一 `api`（`:8080` 公网 / `:8081` 管理池 / `:9090` 内网）+ `ConnectRPC/Connect-Web` 统一栈 + `httpkit` 四类边缘原语 + `sandbox-gateway` 独立根域**；集中拍板 `D3/D4` | [A2](../architecture/02-api-gateway-and-edge.md) |
| **`IAM D1`~`D3`** | 资源级权限演进；浏览器 Opaque Session；服务间身份（Ed25519 / mTLS / SPIFFE C1/C2） | 聚焦敲定 **D3**（是否与 `A4-D2` 联动上 Cilium/Linkerd Mesh） | [IAM](../domains/iam/baseline.md) |
| **`IAM D6`** | 客服代登（Impersonation）是否需要及强审计约束 | 偏向初期纯只读排障，必要时再开短命受控代登 | [IAM](../domains/iam/baseline.md) |
| **`A6-D1`~`D4` & `M3`~`M4`** | 云上 1 套 Staging；本地沙箱替身；`local-allinone`；YAML vs TOML；Feature Flags 后端；解散 `platform` 后的公告与客服工单方案 | 偏向 1 套高保真 Staging + `koanf/v2` + OpenFeature 薄接口（远期上海 Cell 路线 `M1–M2` 仅作备忘不阻塞首发） | [A6](../architecture/06-runtime-ha-security-and-devex.md) |
| **`A6-D5`** *(含预算)* | **GitHub Team 私有仓 CI 安全扫描、依赖升级与主干合并预算档位** | 按预算在 **A（`+$0/月` 开源满血）** / **B（加购 Code Security/Secret Protection）** / **C（升 GHEC）** 间拍板，同步定 **Renovate vs 受控 Dependabot** | [A6](../architecture/06-runtime-ha-security-and-devex.md) |

### Track 3 · 异步队列、可观测性与设备长连（20 分钟）
| 编号 | 议题摘要 | 推荐倾向（会前预对齐） | 详参 |
| --- | --- | --- | --- |
| **`A4-D1`~`D4`** | River 扇出 vs NATS；ConnectRPC HTTP/1.1 vs L7 Mesh；Per-Team Drainer vs River Pro；Temporal 边界 | 偏向全 River OSS + Per-Team Drainer + 平台底座不上 Temporal | [A4](../architecture/04-rpc-events-and-async.md) |
| **`A5-D1`~`D5`** | Traces（VictoriaTraces vs Tempo）；`slog` 走 `stdout` vs OTLP；采样策略；域自治错误码；**Error Tracking / Session Replay 市面方案讨论** | `D1–D4` 偏向 `stdout` JSON + Alloy + OTLP 解耦；**`D5` 错误追踪无预设选型**，附 7 个市面主流方案客观对比供团队讨论 | [A5](../architecture/05-observability-errors-and-guardrails.md) |
| **`A7-D1`~`D3`** | `tunnel-gateway` 维护归属；公网协议（`wss://:443` vs H2+WS）；多路复用（`yamux` vs 轻量帧） | 平台维护 `kernel/tunnel` + `tunnel-gateway`，`wss://:443` 必选 | [A7](../architecture/07-persistent-device-connections.md) |
| **`Webhook W1`** | 纯平台入站回调（`domains/webhook/`）原始载荷 `raw_body` 留存周期（7 天清原文 + 30 天整分区删除 vs 行级 KMS 加密） | 偏向 7 天清原文 + 30 天分区删除（纯平台入站已与 Memoh `channel` 物理隔离，无 Outbound 膨胀） | [Webhook](../domains/webhook/baseline.md) |
| **`Notifications N1`~`N3`** | 首发全球区邮件商（Resend/Postmark vs SES）；HTML 模板编写方式（纯 Go `html/template` vs 离线 MJML/React Email）；公告横幅目录归属 | 偏向 Resend/Postmark + 纯 Go 共享单套骨架 + 横幅收进 `notifications` 子包 | [Notifications](../domains/notifications/baseline.md) |
| **`Audit AU1`~`AU2`** | S3 Object Lock 锁模式（首月 `GOVERNANCE` 过渡 `COMPLIANCE` vs 首日全量 `COMPLIANCE`）与三流热/冷留存年限；瞬时 `client_ip` 的 GDPR 365 天留存销毁 vs 按主体信封 DEK `Crypto-Shredding` | 偏向首月 `GOVERNANCE` 转 `COMPLIANCE`（`team`/`security` 400d、`staff` 3–7y）+ 审计零明文邮箱 & 365d IP 到期销毁 | [Audit](../domains/audit/baseline.md) |
| **`Analytics AN2`~`AN3`** | 高频 `UsageEvent` 入库缓冲（`Redis Streams` 微批削峰 vs 内部 RPC 直写）；`Analytics DB` 首日部署形态（共实例独立逻辑库 `memoh_analytics` + 90d 热存 vs 独立云实例） | 强烈偏向 `Redis Streams` 削峰 + 首日共实例独立逻辑库与独立连接池（零额外云实例费） | [Analytics](../domains/analytics/baseline.md) |

---

## 第二场 · 产品、商业化、前端与 AI 算力拍板会（90 分钟 · PM / UIUX / 前端 / 财务 / 平台）

> 会前可参考预梳理的 [前端 & UI/UX 协同交付简报（草稿）](../handoffs/frontend-and-uiux-brief.md)，待本场拍板后再刷新终版正式交付。

### Track 4A · IAM 与 Billing 产品/商业/财务口径（50 分钟）
| 编号 | 议题摘要 | 推荐倾向 | 责任拍板方 | 详参 |
| --- | --- | --- | --- | --- |
| **`IAM D4` / `D5` / `D7`** | 个人 PAT 去留；软删与软锁宽限天数；是否彻底取消密码登录（保留 Passkey/OTP/OAuth） | 明确宽限期天数与登录页入口形态 | PM + 安全 + UIUX | [IAM](../domains/iam/baseline.md) |
| **`Billing B1`** | **LLM 展示积分与 `nano-USD` 换算比**（`$0.001/Credit` vs `$0.01/Credit`）与前端取整口径（仅限 LLM 额度） | 偏向 `$0.001/Credit`（底层已锁 `nano-USD`） | PM + UIUX + 财务 | [Billing](../domains/billing/baseline.md) |
| **`Billing B2`** | 套餐周期附带 LLM 额度是否允许结转 + 积分块扣除优先级 | 偏向周期重置不结转 + 套餐附带/赠金优先于实付 | PM + 财务 | [Billing](../domains/billing/baseline.md) |
| **`Billing B3`** | 流式 LLM 尾款略超预留（Hold）时的处理策略 | 偏向允许最后 1 笔受控微额溢出入欠债并立即冻结后续请求 | PM + 后端 | [Billing](../domains/billing/baseline.md) |
| **`Billing B4`** | 中国区 / 无 MIT 渠道续费默认交互（CIT 链接 + 可选钱包代扣）与微信支付排期 | 偏向 CIT 链接 + 可选钱包代扣，微信支付二期 | PM + 运营 + UIUX | [Billing](../domains/billing/baseline.md) |
| **`Billing B5`** | 自动税务引擎（Airwallex Tax / Stripe Tax）首发接入时机 | 架构已留 `TaxProvider` 端口，上线节奏由法务/财务拍板 | 财务 + 法务 | [Billing](../domains/billing/baseline.md) |
| **`Billing B6`** | 1.0 存量 Stripe 订阅用户的迁徙策略 | 强烈偏向 2.0 保持纯净 `PLATFORM_BILLING`，老客自然到期或离线迁徙 | 后端 + 运营 | [Billing](../domains/billing/baseline.md) |
| **`Analytics AN1`** | **前端行为点击流与转化漏斗首发方案**（自托管 `Umami` MIT vs `PostHog Cloud` 联动 `A5-D5` vs 首发零点击流组件仅靠后端核心漏斗） | **无预设倾向**，结合 `A5-D5` 录屏回放需求与数据出境边界联合拍板 | PM + 前端 + 安全 | [Analytics](../domains/analytics/baseline.md) |

### Track 4B · LLM 与 AgentRuntime 算力边界（40 分钟）
| 编号 | 议题摘要 | 推荐倾向 | 责任拍板方 | 详参 |
| --- | --- | --- | --- | --- |
| **`LLM L1`** *(产品前置)* | **是否允许用户侧本机 External Agent（如用户电脑上的 Claude Code / Codex / LocalAgent）通过公网接入 Memoh LLM Provider？**（注：沙箱内 External Agent 接入已定为必选硬需求） | **待产品拍板（无预设倾向）**——直接决定下方 `L0` 独立服务边界与公网反滥用投入 | PM + 平台 + 安全 | [LLM](../domains/llm/baseline.md) |
| **`LLM L0` / `L4`** *(核心)* | **独立 `llm-relay` 服务去留与 `AgentCore Worker` 接入路径**（A 全调用方统一经独立原生透传服务 vs B 独立服务专供沙箱/外部 Agent + `AgentCore` 直连共享计量包 vs C 不拆独立服务）及沙箱内 BYOK 支持范围 | 待 `L1` 定案后联合拍板（已锁定 100% 铲除 1.0 跨家族协议互译，采用原生多协议通道 + `ProviderProfile`） | PM + 平台 + Memoh Agent | [LLM](../domains/llm/baseline.md) |
| **`LLM L2` / `L3`** | 单副本内存熔断 vs Redis 共享；`llm-relay-byok` 极窄 mTLS `GrantBroker` 取密 vs 直读库 | 偏向单副本 Fail-Open 熔断 + 极窄 `GrantBroker` 零 DB/KMS 爆炸半径 | 后端 + 安全 | [LLM](../domains/llm/baseline.md) |
| **`Runtime R1`~`R4`** *(模板)* | 云沙箱算力商业化口径、异步对账与扩缩容、底层算力控制面集成范围、预览网关与数据面分工 | **无预设倾向**（已清空内部选型，由熟悉 Kibotos 的 AgentRuntime 团队补充方案并拍板） | AgentRuntime + PM + 安全 | [AgentRuntime 模板](../domains/agentruntime/baseline.md) |

---

## 会后产出动作（每项拍板 24h 内闭环）
1. 每组拍板结论按 [ADR 模板](template.md) 建 `ADR-0001-*.md` 归档进 `docs/v2/adr/`，并在对应 `baseline.md` 标为 `Accepted (ADR-XXXX)`；
2. 后端立即基于拍板结论初始化 2.0 仓库骨架（`proto/` + `gen/proto/` + `kernel/` + `domains/_template/` + `.golangci.yml` + GitHub Actions CI + 纯 Go `cmd/config-schema-export`）；
3. 同步通过 `buf generate` 交付首版 `proto/` 契约与 `web/packages/api-sdk/`（`@bufbuild/protobuf` v2 + `@connectrpc/connect-web` v2 + `@connectrpc/connect-query` v2），UI/UX 与前端团队并行开工。
