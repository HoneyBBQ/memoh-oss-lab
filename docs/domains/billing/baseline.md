# Billing 2.0 架构基线（商业化、订阅、钱包账本与多 PSP 支付）

- **定位**：Memoh Cloud 2.0 平台底座的商业化与资金核心域基线——统一承载 **商品与定价目录、平台自管订阅与权益、预付费积分块与两阶段实时预留、不可变复式分录账本、多 PSP 支付编排、法定票据与风控**。
- **状态**：`Proposed Baseline`（核心领域边界、五平面模型、单位精度与资金安全铁律已锁定；剩余 **6 项产品/运营口径（B1–B6）** 留给团队评审拍板）。
- **术语约定**：项目内统一使用 **团队（`Team` / `team_id`）** 作为订阅、权益、钱包与票据归属根单元。本域术语见 [Billing 术语词典](glossary.md)，全局工程术语见 [架构术语词典](../../architecture/glossary.md)，身份与软锁术语见 [IAM 术语词典](../iam/glossary.md)。
- **关联纯技术标准**：[复式记账账本、ASC 606 与预付费积分块](../../standards/double-entry-ledger-and-revrec/README.md) · [多 PSP 支付通道、PCI-DSS SAQ-A 与 3DS2 SCA](../../standards/payment-rails-sca-and-pci/README.md) · [HTTP 写幂等、UUIDv7 与 RFC 9457](../../standards/http-idempotency-and-identifiers/README.md) · [PostgreSQL 多租户隔离与迁移](../../standards/postgres-multi-tenancy-and-migrations/README.md)。

---

## 一、核心架构定位：单一 `billing` 事务域 × 五大正交平面

2.0 将紧密耦合的商业订阅、权益准入、预付费钱包、资金账本与支付编排收敛为 **单一闭源商业域 `ee/domains/billing/`**（表前缀统一为 **`bill_*`**，遵循 `Pattern A` 将 DDL 置于根 `db/migrations/*.sql`，而 100% 商业 Go 逻辑、PSP SDK 依赖与 `sqlc` 查询严密封装于嵌套 `/ee/go.mod` 内，在共享主库 `Main DB` 内享有本地 PostgreSQL ACID 事务，并通过 `internal/bootstrap.Extension` 实现开源核 `kernel/quota.Guard` 与 `quota.Meter` 窄缝），彻底消除“同库强拆两个域禁止跨 Schema 事务”带来的冗余双份命令表、发行围栏与多跳补偿 Saga；同时在内部按 **5 个正交平面 + 多 PSP 防腐层** 严格解耦，对外仅暴露 **2 个极窄同步端口 + 标准生命周期事件**：

```mermaid
flowchart TB
    subgraph Callers["调用方（OSS 平台域 / Agent 业务域 / 云端隔离舱）"]
        direction LR
        IAM["iam\n免费团队单槽位 / 建删队守卫 (经 quota.Guard)"]
        LLM["llm / llm-relay\n实时 LLM 预留/结算 (展示积分)"]
        ART["agentruntime / Agent 业务域\n权益准入 / 配额 / 沙箱分段计费"]
        Web["ee/web\nHosted Redirect 跳转收银台 / 票据"]
    end

    subgraph PublicPorts["ee/domains/billing/public/（实现 kernel/quota 窄缝）"]
        direction LR
        EntPort["EntitlementGuard (quota.Guard)\nCheckEntitlement / CheckQuota\nFreeTeamSlot / SoftLock 状态"]
        SpendPort["SpendMeter (quota.Meter)\nReserveHold / RenewHold\nSettleHold / VoidHold / Balance"]
        EvtOut["Domain Events\nbilling.subscription.*\nbilling.invoice.paid / credit.*"]
    end

    subgraph BillingDomain["ee/domains/billing/internal/（同一 Main DB ACID 事务边界 · bill_* 表前缀）"]
        direction LR
        P1["1. catalog\n不可变价格版本\nplan_sale_points / coupons"]
        P2["2. subscription\nPLATFORM_BILLING 周期/锚点\n多 Item / Proration / Dunning"]
        P3["3. wallet\ncredit_blocks (nano-USD)\ncredit_holds 租约 / debts / FIFO"]
        P4["4. ledger\n不可变复式分录\nledger_transactions & entries\nASC 606 科目 / FX Variance"]
        P5["5. invoicing\ninvoices / receipts / TaxPort\nrefunds(四眼) / disputes / 风控"]
        P6["6. psp (防腐层)\nPaymentEngine / RecurringEngine\nEvidenceEngine (零 SDK 泄漏)"]
    end

    subgraph ExternalPSPs["外部支付商（纯 CIT/MIT 通道，非真相源）"]
        direction LR
        AWX["Airwallex (主力)\n卡 CIT/MIT / APAC / 批发结汇"]
        STR["Stripe\n全球卡 CIT/MIT / 局部钱包"]
        ALI["Alipay\n中国区 CIT / 受限额续费"]
    end

    IAM --> EntPort
    ART --> EntPort
    LLM --> SpendPort
    ART --> SpendPort
    Web --> P2
    Web --> P5

    EntPort --> P2
    SpendPort --> P3
    P2 --> P1
    P2 --> P5
    P3 --> P4
    P5 --> P4
    P5 --> P6
    P2 -.-> EvtOut
    P5 -.-> EvtOut

    P6 --> AWX
    P6 --> STR
    P6 --> ALI
```

### 三条顶层边界铁律
1. **全量 [平台自管计费（`PLATFORM_BILLING`）](glossary.md#platform-billing)**：订阅状态机、升降级折算、催缴重试、权益配额、预付费积分与账单全部由 Memoh 平台掌握，零 Stripe Billing / Customer Portal 绑定与历史双驱镜像包袱；第三方支付商仅作为 CIT/MIT 资金通道。
2. **明确分离“展示积分”与“法币金额”**：
   * **仅 LLM 用量与额度部分**在前端通过展示换算比呈现为 **积分（Credits）**（涵盖套餐周期附带 LLM 额度与充值/活动赠金）；
   * **非 LLM 部分**（套餐订阅费、钱包充值金额、法定发票/收据、退款金额、以及未来按法币计价的云沙箱/存储费）一律直接以明确法币金额表达与结算，绝不混淆。
3. **域内遵循标准 4 层 + 不透明 `db.Tx` 契约**：严格按 [A1](../../architecture/01-platform-kernel-and-domain-template.md) 与 [A3](../../architecture/03-team-isolation-and-data-layer.md) 落地 `public` / `transport` / `service` / `store`；绝不在打开的 PG 事务内发任何 PSP HTTP 请求（所有 PSP 调用均走「事务内落 Intent/状态 + 事务外调用 + CAS 证据回写」）。

---

## 二、平面一 & 二：商业目录与订阅生命周期（`catalog` & `subscription`）

### 1. 商品目录与不可变版本（`catalog`）
* **去冗余化目录**：不设多余的 `orders` / `offer_packages` / `amendments` 中间层，直接建模为 `plans` → `plan_versions` → `plan_version_prices(plan_version_id, currency_code, billing_interval)` + `plan_entitlements`；
* **[不可变发布与销售点解耦](glossary.md#plan-sale-point)**：已发布版本的价格与权益行通过数据库触发器锁死不可原地篡改；新购上架/停售由独立 `plan_sale_points(plan_id, billing_interval)` 控制，下架老套餐不影响存量老客户续费；
* **优惠券与兑换码分离**：
  * 订阅折扣走 `coupons`（不可变条款）+ `promotion_codes`（大小写不敏感唯一）+ `applied_discounts`（按发票锁定，叠加顺序确定为 `PERCENTAGE` 优先于 `FIXED_AMOUNT`，支持 `ONCE` / `REPEATING` / `FOREVER`）；
  * 兑换码走 `activation_codes`（按 `reward_kind` 清晰区分 `PLAN` 套餐授予与 `WALLET_CREDIT` 钱包赠金）。

### 2. 多 Item 订阅模型、锚点与折算（`subscription`）
* **原生支持多 Item（预留席位与增购包）**：每张 `subscriptions` 下挂 `subscription_items(item_role ∈ {BASE, SEAT, ADDON}, price_id, quantity)`（首发业务只启用单 `BASE(quantity=1)`，未来开放按席位计费或沙箱/存储增购包零 Schema 迁移）；团队维度用部分唯一索引强制至多 1 条活跃付费订阅（`ux_subscriptions_one_live_recurring_per_team`）和至多 1 条默认免费订阅；
* **单免费团队 TCC 槽位守卫**：在本域维护一等实体 `free_team_allocations`（`UNIQUE (owner_user_id, slot_index) WHERE status IN ('RESERVED', 'ACTIVE')`），通过 `EntitlementGuard` 供 `iam` 在建队时零竞态预留/确认，彻底消除循环依赖；
* **纯函数零 DB 计费数学内核**：
  * **[计费周期锚点保日](glossary.md#billing-cycle-anchor)**（`1/31 → 2/28 → 3/31` 不漂移），所有报价与折算入口强制经 `BillingQuoteTime(t.UTC().Truncate(time.Microsecond))` 对齐 PostgreSQL 微秒精度（避免 Go 纳秒精度导致回读指纹漂移）；
  * **升降级时机规则**：升级与同套餐拉长周期为 **`IMMEDIATE` 立即生效**；降级与同套餐缩短周期为 **`PERIOD_END` 期末生效**（写入单订阅至多 1 条的 `subscription_pending_changes`）；跨周期升级必须保留已授予且未用完的 `FREE_TAIL` 赠送期并顺延至新周期末尾；
  * **[微秒级服务价值段折算](glossary.md#service-value-proration)**：每张已付订阅单按净实付金额生成 `service_value_segments`（区分 `PRICED_VALUE` / `FREE_HEAD` / `FREE_TAIL`），严格区分 `invoice.period_start/end`（账期）与 `invoice_line.service_start/end`（实际履约窗口）；用 `math/big` 按 `UnixMicro()` 差值扣除 `refund_principal_applications`（只增防跨升级链重复扣减）后计算升级抵扣额；若存在未用折算作废（`forfeited_credit_minor > 0`），**强制客户端显式确认作废金额与下次扣款日**（`409 FORFEITED_CREDIT_ACKNOWLEDGEMENT_REQUIRED`）；首单（含 `$0`）与升级提交均强制校验 `expected_amount_minor` + 报价指纹（`409 PRICE_CHANGED` 刷新报价、清空确认态且绝不自动重提）；
* **删队与在途结账守卫**：`EntitlementGuard` 的删队前置检查除活跃订阅外，必须同时阻断或经 PSP 关闭在途未付 Checkout；若已删/墓碑团队仍收到迟到付款回调，一律路由进隔离待退队列而非重新激活权益；
* **有效权益与前端能力投影**：`EffectiveEntitlements = plan_entitlements + manual_entitlement_adjustments`，读接口直接用与扣款/变更**同一套选择器函数**投影 `allowed_actions`、`past_due_reason` 与卡 `availability_status`（禁止前端自行拼接猜测）；优惠码与激活码保持后端分表，同时提供双向误填智能引导（共享防爆破限流）。

### 3. 订阅状态机、催缴重试与 IAM 2.0 软锁闭环

```mermaid
stateDiagram-v2
    [*] --> ACTIVE : 首次付费成功 / 激活码 / 管理员授予
    ACTIVE --> ACTIVE : 续费成功 / 立即升级 / 期末降级生效
    ACTIVE --> PAST_DUE : 周期续费失败 (MIT 失败或 CIT 到期未付)
    PAST_DUE --> ACTIVE : 72h 内扣款或 CIT 补缴成功
    PAST_DUE --> SOFT_LOCKED : 72h 催缴耗尽 -> 发票标 UNCOLLECTIBLE\n发 billing.subscription.soft_locked.v1
    SOFT_LOCKED --> ACTIVE : 软锁宽限期内补缴恢复\n发 billing.subscription.unlocked.v1
    SOFT_LOCKED --> ENDED : 软锁宽限期满 / 主动取消期末到期\n发 billing.subscription.ended.v1 -> 回落默认免费套餐
    ACTIVE --> ENDED : 主动期末取消到期 / 拒付终止
```

* **[`PAST_DUE` 72h 催缴窗口](glossary.md#dunning-past-due)**：
  * 期间团队权益保持可用，给客户平滑补救时间；
  * `SOFT_DECLINE` / `REQUIRES_ACTION` 按 `0h → +24h → +72h` 最多重试 3 次并触达补救邮件；`HARD_DECLINE` / `NO_MANDATE` 停止自动重扣，仅发补缴链接等待至 `+72h`；
* **`SOFT_LOCKED` 软锁宽限期**（对齐 [IAM 2.0 基线](../iam/baseline.md)）：
  * 72h 催缴耗尽后不直接粗暴删数据，发布 `billing.subscription.soft_locked.v1`，下游 Memoh 业务域与 `agentruntime` 立即暂停定时自动化任务、外部渠道触发与新沙箱启动，保留数据只读；宽限期满仍未恢复才回落免费套餐。

---

## 三、平面三：预付费积分块、LLM 展示积分与两阶段实时预留（`wallet`）

### 1. 双精度体系与展示边界
* **底层计量与额度账本 — [`nano-USD` (`10^-9 USD`, `BIGINT`)](glossary.md#nano-usd-precision)**：
  * 覆盖低至 `$0.05 / 1M tokens`（`50 nano-USD/token`）的 Cached Token 计量而零舍入漂移，单条 `int64` 上限 92.2 亿美元，彻底消除“微额调用向上取整 1 美分超收”与亚分结转补丁复杂度；
  * 同步用于 LLM 实时计费与云沙箱按秒/按分钟计量；
* **法币现金流水 — ISO-4217 最小货币单位（`BIGINT`）**：
  * 发票、收据、支付意向、退款、争议一律按对应币种 ISO-4217 小数位（0 位如 `JPY`、2 位如 `USD`/`CNY`/`HKD`、3 位如 `BHD`，拒绝未知币种）存储整数，与 PSP 结算银行回款 1 分不差；
* **前端展示映射与大整型精度红线（仅限 LLM 额度）**：
  * ConnectRPC Protobuf JSON 与边缘 JSON 中**所有 `nano-USD` 与 `int64` 金额必须序列化为十进制字符串**（Protobuf `int64` 线上规范原生满足，`@bufbuild/protobuf` v2 在前端直接映射为 `bigint`；JavaScript `Number.MAX_SAFE_INTEGER` 在 `nano-USD` 单位下仅够表示约 `$900 万`），前端所有法币输入与展示强制驱动自共享 ISO-4217 小数位表（0/2/3 位），严禁硬编码 `/ 100`；
  * `wallet` 存储与运算全程使用 `nano-USD`；仅面向用户的 **LLM 套餐附带额度、LLM 消耗明细与 LLM 可用余额** 经前端/BFF 展示层按配置换算比（见 `B1`）展示为 **积分（Credits）**；订阅费、钱包充值法币额、发票与退款保持真实法币展示。

### 2. [积分块（`wallet_credit_blocks`）与确定性 FIFO 消耗](glossary.md#credit-block-fifo)
钱包不依赖单一可变余额字段，而是由不可变来源块驱动：
* **`wallet_credit_blocks`**：`block_id`、`team_id`、`funding_type`（`PAID` | `PROMOTIONAL`）、`source_type`（`PLAN_INCLUDED` | `TOPUP` | `PROMO_GRANT` | `REFUND_CREDIT` | `ADJUST`）、`applicability_scope`（如 `ALL` 或 `LLM_ONLY`）、`consume_priority`（默认：套餐周期附带 `10` → 活动赠金 `20` → 限时实付 `100` → 永不过期实付 `200`）、`amount_nano`、`remaining_nano`、`cost_basis_nano_usd`（`PROMOTIONAL` 恒为 `0`，`PAID` 按入账锁汇实付记录）、`refundable`、`invoiceable`、`effective_at`、`expires_at`、`idempotency_key`；
* **确定性全序消费规则**：`ORDER BY scope_specificity DESC, consume_priority ASC, expires_at ASC NULLS LAST, created_at ASC, block_id ASC`；单次结算跨多块消耗时写入只增 `wallet_allocations(consumer_type, consumer_ref, block_id, amount_nano)`；
* **幂等发/撤赠金**：通过 `wallet_promo_revocations` 只增墓碑表解决异步发放与撤销乱序到达问题；
* **[欠债与防白嫖铁律](glossary.md#wallet-debt-shortfall)**：
  * 有效可用额度 `available_nano = MAX(credit_remaining_nano - reserved_nano - debt_outstanding_nano, 0)`；
  * 只要 `debt_outstanding_nano > 0`（任何 `SPEND_SHORTFALL` / `REFUND_SHORTFALL` / `CHARGEBACK_SHORTFALL`），立刻冻结新消费；**仅新入账的 `PAID` 实付块可按 FIFO 自动清债，`PROMOTIONAL` 赠金块严禁抵债**。

### 3. [一等两阶段预留租约表（`credit_holds`）](glossary.md#two-phase-credit-hold)与计费错误防火墙
* **彻底告别“长事务握锁”与“折叠流水推导会话”**：建立独立 `credit_holds(hold_id, team_id, scope, amount_nano, staged_usage, status ∈ {PENDING, SETTLED, VOIDED, EXPIRED}, expires_at, idempotency_key)` 与团队汇总投影 `wallets(credit_remaining_nano, reserved_nano, debt_outstanding_nano)`；**`refund_holds` 物理分表或按 `hold_kind` 硬隔离**，确保消费预留收割器永不误放退款冻结；
* **Phase 1 — 预扣（<5ms 短事务）**：LLM / 沙箱请求进入前在 `WithinTeamTx` 校验 `available_nano >= estimated_hold_nano`，插入 `credit_holds`（LLM 租约 2–6 分钟；云沙箱按 5–15 分钟分段）并累加 `reserved_nano` 后立刻提交放锁；余额不足直接返回 `402`；
* **心跳续租与阶段进度上报**：`llm-relay` 在流式生成期间按 `TTL/3` 心跳调用 `RenewHold` 并携带最新 **`staged_usage`**（防网关崩溃后把已吐出 Token 全部 `Void` 归零）；若 `RenewHold` 返回 `HOLD_CLOSED`（已被收割），`llm-relay` 必须**立刻中断上游模型流**；
* **Phase 2 — 冻结结算 / 释放（<5ms 短事务）**：
  * 结束或沙箱到达 60s Checkpoint 时，在 `credit_holds` 行锁内写入**只写一次的冻结结算快照**（`usage`、`unit_price_snapshot`、`actual_nano`）并原子转换 `PENDING → SETTLED`（与 `VoidHold` 严格互斥，防重复扣费或价格漂移重算），释放多余预留、按 FIFO 拆扣 `wallet_credit_blocks`（保护并发会话的 `reserved_nano`）并同事务写入复式分录；若实际尾款略超预留（视 `B3`），差额记入 `wallet_debts(SPEND_SHORTFALL)`；
  * 上游首字节前失败直接 `VOIDED` 全额解冻；后台 1 分钟 River `PeriodicJobs` 收割过期僵死 Hold（有 `staged_usage` 则按已交付量结算而非归零），对账任务强校验 `wallets.reserved_nano == SUM(credit_holds.amount_nano WHERE status = 'PENDING')`；
* **LLM Relay 计费错误防火墙**：上游模型商账户欠费、鉴权失效或限流（含 HTTP `402`/`429 insufficient_quota`、`credit balance is too low`、`Arrearage` 及 SSE `response.failed`/`error` 帧）**严禁向终端客户透出 `401/402/403/429` 或 `insufficient_quota`**，必须统一改写为 `502/503 upstream_unavailable/upstream_error`；只有本平台确认为客户欠费/超额时才返回 `402` 及穷举类型化错误码。

---

## 四、平面四：[不可变复式分录账本](glossary.md#double-entry-ledger)与 ASC 606（`ledger`）

在业务运行表之上仅增加 **2 张只增不改的表**（`ledger_transactions` + `ledger_entries`），把资金正确性从“靠业务代码自觉”升级为 **数据库事务级数学不变量**：

### 1. 三条账本硬不变量
1. **绝对借贷平衡**：每笔 `ledger_transaction` 内按币种/单位强校验 `SUM(debit) == SUM(credit)`，不平则事务强制回滚；
2. **只增不改（Append-Only）**：严禁 `UPDATE` 或 `DELETE` 任何已记账分录（按月声明式分区归档），任何纠错、退款与争议反转一律追加新的冲正分录；
3. **双账本清晰关联**：
   * **法币现金账本（ISO 最小单位）**：1:1 对齐 Stripe / Airwallex / Alipay 结算回款、手续费、税费、退款、拒付扣款与汇兑损益；
   * **积分/递延收入账本（`nano-USD`）**：按每块 `cost_basis_nano_usd` 追踪 [ASC 606 递延收入 → 确认收入](glossary.md#deferred-revenue-asc606) 全流程。

### 2. 标准业务分录对照表

| 业务终态事件 | 借方（Debit） | 贷方（Credit） | 财务核算含义 |
| --- | --- | --- | --- |
| **1. 实付充值 / 订阅收款（\$100）** | `Asset:PSP_Receivable` (\$100) | `Liability:Deferred_Revenue` (\$100) | 支付商欠款增加；对客户产生未履约负债（尚未确认收入） |
| **2. PSP 银行回款与手续费（\$2.90）** | `Asset:Bank_Operating` (\$97.10)<br>`Expense:PSP_Fees` (\$2.90) | `Asset:PSP_Receivable` (\$100) | 对平银行打款净额与通道费 |
| **3. 发放套餐附带 / 活动赠金（\$10）** | `ContraRev:Promo_Pool` (\$10) | `Liability:Promo_Credits` (\$10) | 与实付递延收入物理隔离 |
| **4. LLM 用量结算（\$4 赠金 + \$6 实付）** | `Liability:Promo_Credits` (\$4)<br>`Liability:Deferred_Revenue` (\$6) | `ContraRev:Promo_Consumed` (\$4)<br>`Revenue:Usage_Recognized` (\$6) | 仅实付消耗确认为真实营收（\$6），赠金消耗零虚增营收 |
| **5. 实付块到期未用完（\$20）** | `Liability:Deferred_Revenue` (\$20) | `Revenue:Breakage_Expired` (\$20) | 过期实付额度按规则转 Breakage 收入（赠金过期则反向冲销 `Promo_Pool`） |
| **6. 部分退款（退未消费实付 \$60）** | `Liability:Deferred_Revenue` (\$60) | `Asset:PSP_Receivable` (\$60) | 回收未消费实付块；若破例退已消费额，借记 `ContraRev:Refunds`（绝不改历史用量） |
| **7. 银行拒付（\$60 未用 + \$40 已用 + \$15 争议费）** | `Liability:Deferred_Revenue` (\$60)<br>`ContraRev:Chargeback_Suspense` (\$40)<br>`Expense:Dispute_Fees` (\$15) | `Asset:PSP_Receivable` (\$115) | 秒级回收未用块，已消费部分入欠债与争议暂记；胜诉时追加反向冲正分录 |
| **8. 多币种结汇差额（[FX Variance](glossary.md#fx-variance)）** | `Asset:Bank_Operating` / `GainLoss:FX_Variance` | `Asset:PSP_Receivable` / `GainLoss:FX_Variance` | 下单锁汇铸造的 `nano-USD` 永不回溯改动，实际银行结汇差单独入汇兑损益 |

---

## 五、平面五 & 六：多 PSP 支付编排、法定票据与风控（`invoicing` & `psp`）

### 1. 多 PSP 防腐层与区域通道现实（`psp`）
* **严格引擎接口隔离**：所有支付商实现收敛在 `internal/psp/engine/{airwallex,stripe,alipay}`，统一实现 `PaymentEngine`、`RecurringPaymentEngine`、`IntentEvidenceEngine`、`VerifiedWebhookEngine`，由 `golangci-lint` `depguard` 禁止任何核心业务域直接导入第三方 PSP SDK；
* **按 `provider_id` 物理隔离**：`provider_customers`、`payment_instruments`、`payment_mandates` 与卡指纹（`<provider>:<fingerprint>`）严禁跨通道复用；通过 `payment_channel_routing` 按币种/通道能力路由主力通道（2.0 首发聚焦全球区，远期若扩展上海独立站点则由新站点独立配置本地法人主体与票据通道，无需单库混管跨境主体，见 [A6 · 八](../../architecture/06-runtime-ha-security-and-devex.md)）；
* **[PCI-DSS v4.0.1 SAQ-A 纯跳转收银台（Hosted Redirect 优先）](glossary.md#pci-saq-a)**：三家 PSP 统一收敛为同一套跳转契约——后端 `CreateCheckout` RPC 返回 `{ redirect_url }`，用户跳转至 `checkout.airwallex.com`（HPP `mode=recurring`/`payment`）/ `checkout.stripe.com`（`mode=payment` + `setup_future_usage=off_session` 或 `mode=setup`）/ Alipay 官方收银台完成 3DS2、Apple Pay/Google Pay 与绑卡授权；Memoh 域下**零第三方支付 JS SDK**（合规最轻、Web/Desktop/移动端完全一致），嵌入式组件仅留作未来可选演进；回跳 `/billing/return?intent_id=...` 时**绝不轻信 URL 查询参数**，强制轮询自家 `GetPaymentIntent` RPC 以 Webhook + 主动查询 CAS 结果为准；
* **正视区域通道与三家 PSP 实测约束**：
  * **Airwallex 专项护栏**：① MIT 支持 `create → confirm` 两步中间态落库；② Hosted `$0` 绑卡统一走**零元 `PaymentIntent (amount=0, merchant_order_id=setup-<cmd>)`**，不依赖无服务端可追踪对象的裸 customer `client_secret`；③ Webhook 事件列表创建后不可原地修改（更新需「新建 → 回读校验全量事件 → 切密钥 → 实测生效 → 删旧」+ 周期 `webhook_endpoint_drift` 巡检），事件解析锁死官方事件名白名单且仅 `CIT` 回调可激活 Mandate（严禁 `MIT` 回调生成幽灵卡）；④ 并发重复 Customer 兜底需校验 `has_more=false && len==1` 且精确 `GET` 核对 `merchant_customer_id == team_id`；⑤ 密钥轮换通过新建 Provider 实例平滑切换，老 Provider 停售（`is_active=false`）后仍保留历史退款/争议查询与处置能力；
  * **Stripe 与 Alipay 专项护栏**：① Stripe SDK `Backend` 出口必须强制脱敏 `*stripe.Error`（彻底清除内嵌 `PaymentIntent` 中的 `client_secret` 与 PII）；② 退款创建/发现后须精确 `GET` 回读实证，银行事后退票支持**转退钱包实付块（`reissue_of_refund_id`）**；③ Alipay 全部同步响应必须对原始 JSON 信封手工验 RSA 签名，付款实证核验 `ReceiptAmount`，严禁将裸 `TRADE_CLOSED` 当未付证据；④ 派发前校验单通道/币种最小起付额与 `livemode` 一致性；⑤ 网关 `401/403` 配置错、远端 `504` 超时或 Airwallex Step-1 失败严禁误判为卡硬拒并触发吊销 Mandate；
  * **默认支付方式唯一真相源与无 MIT 双轨续费**：禁止在 `payment_instruments` 冗余 `is_default` 布尔列，仅保留带 CAS 版本号的 `team_default_payment_method(team_id PK, mandate_id NULLABLE, version)`；CIT 存卡不覆盖显式已选默认卡，删除/失效置 `NULL` 进 `NO_MANDATE` 宽限（**绝不静默回退扣 `usable[0]`**），且**绑卡动作绝不隐式自动扣缴逾期账单**；无 MIT 或受限额通道（如中国区支付宝单笔 100 CNY 上限）采用 **「可选勾选钱包实付余额自动扣缴套餐费（收据 `external_id = receipt_id` 按次唯一）→ 未开或不足则签发 CIT 支付链接续费」**，与欧美卡 [CIT/MIT](glossary.md#cit-vs-mit) 共用同一套发票与 `PaymentIntent` 状态机。

### 2. [Fail-Closed 支付证据状态机](glossary.md#fail-closed-payment-evidence)、全局锁序与 Webhook 管道
* **防重复扣款硬锁与同 Key 重试保护**：`ux_payment_intents_one_active_per_invoice` 锁死单账单至多 1 个活跃 `PaymentIntent`；同 `Idempotency-Key` 重试直接返回已有活跃 Intent（绝不顶掉在途 3DS）；用户放弃原通道切换支付方式前，必须先调 PSP `CancelIntent`——若 PSP 返回 `AlreadySucceeded` 则立刻入账并返回 `409 PAYMENT_IN_PROGRESS_PLEASE_WAIT`，严禁覆盖 `DISPATCHING`/`UNKNOWN` 或活跃 `MIT`；
* **派发期账号钉死、操作级回跳轮询与严禁猜失败**：发往 PSP 前冻结 `VerifiedAccount` 快照；Webhook 与主动轮询汇聚到统一 CAS `ApplyPaymentReport` 并原子落 `terminal_payment_proof`；回跳页只按精确 `operation_id`/`attempt_id` 轮询，前端硬区分 `PROCESSING`、`MANUAL_REVIEW`（硬停禁用重试）与 `RELEASE_GATE_CLOSED`（`503` 保留原 `idempotency_key`）；404/超时/记录过旧均不构成未付证明，歧义进人工核销队列（4h 认领 / 24h 处置 SLA）；支持 [全局发单闸门（`release_gate`）](glossary.md#release-gate)；
* **Billing 全局表锁序（防多表并发死锁）**：所有跨表写事务严格按固定顺序拿行锁：`1. team_default_payment_method → 2. subscriptions → 3. invoices → 4. disputes → 5. payment_intents / payment_mandates → 6. refunds → 7. wallets → 8. wallet_credit_blocks (ORDER BY block_id ASC)`，由双连接真实 PostgreSQL 并发屏障测试锁定；
* **Webhook 持久化与防漏收铁律（详见 [Webhook 2.0 基线](../webhook/baseline.md)）**：`api` 的 `/webhooks/v1/` 入口（经 `httpkit.RegisterWebhook` 强制有界读体与编译期必填 `SignatureVerifier`）实施独立并发信号量限流（满载先回 `503 + Retry-After` 防占满主池），按插件 Verifier 一次验签后单事务写入分区 Inbox 与 `critical_billing` River 队列即 `< 50ms` 回 ACK；签名时间戳严禁在异步 Worker 拿 `time.Now()` 重验导致延迟重试与 DLQ 重放全失败；消费端走 [A4](../../architecture/04-rpc-events-and-async.md) 多小时 Full Jitter 退避 + DLQ 安全重放；任何被忽略的 `event_type` 必打 `WARN` 宽事件日志并计指标。

### 3. 法定票据、通用双人审批、退款与争议分级风控（`invoicing`）
* **法定发票与收据**：冻结 `seller_snapshot` 与 `team_billing_profiles`，生成防枚举团队发票号（`<8位团队前缀>-0001`）与收据号（`XXXX-XXXX`），提供独立 A4 Invoice 与 Receipt；预留可插拔 **`TaxProvider` 端口**（Airwallex Tax / Stripe Tax / Anrok，见 `B5`）；
* **退款闭环与统一 `DualApprovalGate`**：
  * 钱包充值默认仅退未消费实付块（发起即挂独立 `refund_holds`，成功回收原块，不足记 `REFUND_SHORTFALL`）；订阅退款通过 **[最大余额法](glossary.md#largest-remainder-refund)** 将净服务本金分摊记入不可变 `refund_principal_applications`（剔除税费）；
  * 按币种整行优先解析 `refund_policies`（本币种行 → `*` 全局行；缺失配置或实付不足自动冻结并强制双人审批）；统一复用 **`DualApprovalGate`**（高额退款、争议资金确认、手工账本修正共用：`FOR SHARE` 锁活着的 `SUPERADMIN`、`maker != checker`、仅 checker 可幂等重放、支持 maker 撤回、审批终结原子作废竞争提案；Break-Glass 告警强制排除操作者本人）；
* **RFI 质询与 [正式拒付（Dispute）](glossary.md#dispute-chargeback) 分级止损**：
  * **预争议质询（RFI）走独立 `PAYMENT_INQUIRY_HOLD`**：仅在扣款锁内暂停受影响卡的自动 MIT（不冻团队、不拉黑指纹、不删订阅），允许手动 CIT 与换卡，支持 `SUPERADMIN` 粘性豁免且不被后续回读重锁；
  * **正式拒付（Chargeback）秒级止损 + 案/资分离**：立即冻结未消费积分块并挂起 API Key/沙箱准入；将「案件状态（`CASE_APPLIED`）」与「资金结算入账（按唯一 `(provider_id, settlement_tx_id)` 记分录）」严格分离，Airwallex 禁拉截断列表仅按 ID 精确 `GET`，胜诉钱包回补严格封顶于本案 `previously_reclaimed_wallet_nano` 且不自动解封已吊销 Mandate；黑名单采用 `payment_blocklist` + `payment_blocklist_reasons`（`ADMIN` / `AUTO_DISPUTE` / `AUTO_VELOCITY` 独立解封）+ 同卡跨队限流（默认 3 队/卡）；
* **上线前真沙箱验收硬门禁**：任何支付通道（Airwallex / Stripe / Alipay）开启生产流量前，必须完成真实 PSP 沙箱端到端验收清单（Hosted 跳转 + 3DS2 质询 + 真实 Webhook + 退款 + Stripe 退票卡 `4000000000005126` 钱包重发）。

---

## 六、对外标准事件与窄接口目录

### 1. 对外同步窄端口（`ee/domains/billing/public/` · 适配根 `kernel/quota` 窄缝）
| 端口 | 核心方法 | 典型调用方 |
| --- | --- | --- |
| **`EntitlementGuard`** | `GetEffectiveEntitlements(ctx, teamID)`、`CheckQuota(ctx, teamID, key, delta)`、`ReserveFreeTeamSlot(ctx, ownerID, idempKey)` / `ConfirmFreeTeamSlot` / `ReleaseFreeTeamSlot` | `iam`、Memoh 业务域、`agentruntime` |
| **`SpendMeter`** | `ReserveHold(ctx, req)`、`RenewHold(ctx, holdID, ttl)`、`SettleHold(ctx, holdID, actualNano)`、`VoidHold(ctx, holdID)`、`GetBalance(ctx, teamID)` | `llm-relay`、`agentruntime` |

### 2. 对外标准领域事件（经 `events.PublishTx` 广播）
| 事件类型 | 触发时机 | 下游典型订阅方 |
| --- | --- | --- |
| `billing.subscription.activated.v1` / `plan_changed.v1` | 新购、升降级、续费生效 | Memoh 业务域（刷新权益缓存）、`notifications` |
| `billing.subscription.past_due.v1` | 续费失败进入 72h 催缴窗口 | `notifications`（邮件/站内信补缴提醒） |
| `billing.subscription.soft_locked.v1` | 72h 催缴耗尽进入欠费软锁 | Memoh 业务域（暂停自动化/渠道）、`agentruntime`（停沙箱） |
| `billing.subscription.unlocked.v1` | 补缴或恢复解锁 | Memoh 业务域、`agentruntime` |
| `billing.subscription.ended.v1` | 取消到期或拒付终止回落免费套餐 | Memoh 业务域、权益缓存、`analytics` |
| `billing.invoice.paid.v1` / `refund.succeeded.v1` | 发票结清、退款完成 | `notifications`（发送收据/发票）、`audit` |
| `billing.dispute.opened.v1` | 收到银行拒付通知 | `iam`（可选风险标记）、`llm-relay` / `agentruntime`（即时止损冻结）、`notifications`（值班告警） |

---

## 七、留给团队评审拍板的 Billing 决策清单（B1–B6）

以下 6 项属于产品策略、财务合规或迁徙取舍，留待团队会议拍板后固化为 [ADR](../../adr/README.md)：

| 编号 | 待拍板议题 | 备选方案与核心权衡 | 倾向与讨论要点 |
| --- | --- | --- | --- |
| **B1** | **LLM 前端展示积分与 `nano-USD` 的换算比及取整口径？** | **A. `1 Credit = $0.001`（`1,000,000 nano-USD`）**：\$10 = 10,000 Credits，细粒度直观且避免小数点过多<br>**B. `1 Credit = $0.01`（`10,000,000 nano-USD`）**：\$10 = 1,000 Credits，展示数字紧凑但微额调用需保留小数位 | 底层已锁定 `nano-USD`，展示换算比可配置；偏向 **A（`$0.001/Credit`）** 并明确前端展示截断/四舍五入口径（仅限 LLM 额度，订阅与法币充值直接展示法币） |
| **B2** | **套餐周期附带 LLM 额度是否允许结转，以及扣除优先级？** | **A. 周期重置不结转（到期清零）+ 消耗优先级：`套餐周期附带 (10) → 活动赠金 (20) → 限时实付 (100) → 永久实付 (200)`**：符合 Cursor/主流 AI SaaS 惯例且财务递延负债清晰<br>**B. 允许未用完额度按上限（如 1 倍月额）结转至下月**：提升客户好感但增加负债沉淀 | 偏向 **A（周期重置 + 先扣套餐附带与先到期块）**，具体商业策略由产品最终拍板 |
| **B3** | **流式 LLM 实际消耗略超预留（Hold）时的处理策略？** | **A. 允许单笔受控溢出记入 `SPEND_SHORTFALL` 欠债（如封顶单次不中断当前完整回复，下一笔立即 `402` 阻断）**：用户体验最顺滑，风险锁死在单次输出上限内<br>**B. 严格按 `max_tokens` 保守高预扣或流中途硬截断**：绝对零欠债，但低余额用户在多标签并发时极易被提前挡在门外 | 强烈偏向 **A（合理估算预扣 + 允许最后 1 笔受控微额溢出入欠债并立即冻结后续请求）**，兼顾体验与资金安全 |
| **B4** | **中国区 / 无 MIT 渠道续费默认交互与微信支付范围？** | **A. 默认发 CIT 支付链接续费提醒，并在计费页提供可选开关「余额充足时自动从钱包实付余额扣缴套餐费」；首发覆盖 Airwallex + Stripe + Alipay（微信支付视跨境主体审批排二期）**<br>**B. 首发强制要求绑定微信支付跨境委托代扣** | 偏向 **A（CIT 链接 + 可选钱包代扣双轨，首发稳跑三通道，微信支付独立排期）** |
| **B5** | **自动税务引擎（VAT / GST / Sales Tax）首发接入时机？** | **A. 首发即对接 `TaxProvider`（Airwallex Tax / Stripe Tax 自动算税并留存税率快照）**：欧美/APAC 跨国合规一步到位，减少事后补税风险<br>**B. 首发先走固定定价/含税价 + `TaxProvider` 空实现 + 人工税票申请，营收达各州/国起征点（Nexus）前再开启自动算税** | 无论选 A 或 B，**架构层均预留 `TaxProvider` 接口与发票 `tax_amount` 字段**；具体上线节奏由财务与法务按目标市场体量拍板 |
| **B6** | **1.0 存量 Stripe 订阅用户的迁徙路径？** | **A. 2.0 绿地保持 100% 纯净 `PLATFORM_BILLING`，1.0 存量 Stripe 订阅留在老系统自然跑完周期或通过一次性离线迁移脚本 + 客户重绑卡迁入 2.0**<br>**B. 在 2.0 内继续维护一套 `driver='STRIPE'` 双驱镜像体系** | 强烈偏向 **A（绝不把历史双驱泥潭带进 2.0 干净内核）**，具体切流窗口按发版计划与老客数量制定 |
