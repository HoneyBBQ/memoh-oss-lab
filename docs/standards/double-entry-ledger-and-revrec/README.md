# 复式记账账本、预付额度、两阶段预占与收入确认规范速查导读

> **标准/参考全称**：IFRS 15 / FASB ASC Topic 606（Revenue from Contracts with Customers）、ISO 4217（Codes for the representation of currencies，SIX Group Table A.1）、TigerBeetle Financial Accounting & Two-Phase Transfers、Modern Treasury Ledgers Architecture & Concurrency、Stripe Ledger & Revenue Recognition / Billing Credits、Orb Prepaid Credits & Credit Systems、Lago Wallets & Revenue Recognition  
> **发布机构**：IASB / FASB / ISO 4217 Maintenance Agency（SIX Group）/ TigerBeetle / Modern Treasury / Stripe / Orb / Lago  
> **当前版本**：IFRS 15 / ASC 606（联合趋同准则，Commission Regulation (EU) 2016/1905 全文）；ISO 4217 Table A.1（2026-09-17 发布，280 条目）；各账本与计费引擎现行官方文档（2025–2026）  
> **一句话定位**：定义面向现代 SaaS 与按量计费系统的**不可变复式记账账本、ASC 606 / IFRS 15 权责发生制收入确认、预付额度批次（Credit Lots）扣减、两阶段预占（Two-Phase Holds）与定点整数精度计算**的权威会计语义与工程红线。

---

## 1. 核心定位与适用边界

### 解决什么问题
- **不可变财务完整性（Immutable Financial Integrity）**：通过复式记账（Double-Entry Bookkeeping）的强恒等式与仅追加（Append-Only）分录日志，确保每一笔资金与额度流动“有源有向、借贷必平、不可篡改”，彻底消除单列余额表 `UPDATE balance = balance - x` 引发的幽灵扣款、静默漂移与对账黑洞。
- **权责发生制收入确认（Accrual Revenue Recognition）**：严格落实 ASC 606 / IFRS 15 核心原则，将**现金收款（Cash）**、**递延收入负债（Deferred Revenue / Contract Liability）**、**已确认收入（Recognized Revenue）**、**促销冲减收入（Contra-Revenue）**、**过期沉没收益（Breakage）**、**退款/拒付暂挂（Refunds & Chargeback Suspense）**与**汇兑损益（FX Variance）**分离核算，避免预充值虚增收入或赠送额度污染财务报表。
- **多批次预付额度治理（Prepaid Credit Lots / Buckets）**：为付费预充、促销赠金、订阅配额与定向 SKU 额度建立带优先级、有效期、成本基础（Cost Basis）与适用范围的批次模型，定义确定性 FIFO 消耗顺序、跨批次原子拆分结算与欠费隔离边界。
- **高并发与流式调用下的实时扣费（Real-Time Concurrency & Two-Phase Holds）**：通过 `Hold -> Renew -> Settle / Void / Expire` 两阶段预占机制与租约回收器（TTL Lease Reaper），在不跨越外部网络/流式 I/O 持有数据库行锁的前提下，防止高并发超卖与进程崩溃导致的资金永久冻结。
- **零浮点误差的定点精度体系（Fixed-Point Integer Precision）**：统一法币结算层（遵循 ISO 4217 0/2/3/4 位最小货币单位）与微计费层（`micro-USD 10^-6` 或 `nano-USD 10^-9` 定点 `BIGINT`）的整数表示，并采用最大余数法（Largest-Remainder Method）保证分摊求和零误差。

### 不解决什么问题
- **不替代支付网关路由、收单通道与 PCI-DSS 合规**：本规范定义账本记录与财务语义，不涵盖银行卡敏感数据存储、3DS 验签、清分通道接入或反洗钱（AML/KYC）风控流程。
- **不替代各国税务引擎（VAT / GST / Sales Tax）**：本规范明确税费在账本中属于 `Tax Liability`（代收代缴负债，不计入收入），但不涵盖各地税率判定、税务申报或电子发票签章规则。
- **不替代法定总账 ERP 套件（如 NetSuite / SAP）**：运营级业务账本（Operational / Sub-Ledger）是高并发交易的实时事实来源，应按账期汇总导出分录至法定总账系统，而非在在线交易库中实现固定资产折旧、薪酬核算或合并报表编报。

---

## 2. 核心概念、会计模型与不变量

### 2.1 复式记账引擎与核心不变量（Double-Entry Accounting）

依据 TigerBeetle《Financial Accounting》、Modern Treasury《Ledgers Guarantees》与 Stripe Ledger 工程实践，复式记账本质上是资金流动的**静态类型系统**：任何价值变动都不会凭空产生或消失，而是从至少一个借方科目（Debit）流向至少一个贷方科目（Credit）。

#### 五大基础会计科目与借贷方向矩阵

扩展会计恒等式始终成立：

$$\text{Assets} - \text{Liabilities} = \text{Equity} + \text{Revenue} - \text{Expenses}$$

移项后得借贷平衡基础形式：$\text{Assets} + \text{Expenses} = \text{Liabilities} + \text{Equity} + \text{Revenue}$。每一科目归属唯一大类并拥有固定的**正常余额方向（Normal Balance）**：

| 科目大类 | 正常余额方向 | 借方分录（Debit）效果 | 贷方分录（Credit）效果 | 典型 SaaS / 预付账本科目示例 |
| --- | --- | --- | --- | --- |
| **资产（Asset）** | Debit | **增加（`+`）** | 减少（`-`） | `1010 Cash`、`1020 Pending Cash / Clearing`、`1100 Accounts Receivable`、`1150 Unbilled AR / Overdraft` |
| **负债（Liability）** | Credit | 减少（`-`） | **增加（`+`）** | `2100 Deferred Revenue (Paid Credits)`、`2110 Long-Term Deferred Revenue`、`2200 Tax Liability`、`2300 Refund / Escheatment Payable` |
| **权益（Equity）** | Credit | 减少（`-`） | **增加（`+`）** | `3000 Retained Earnings`、`3100 Owner Capital` |
| **收入（Revenue / Income）** | Credit | 减少（`-`） | **增加（`+`）** | `4000 Usage Recognized Revenue`、`4010 Subscription Revenue`、`4090 Breakage Revenue` |
| **备抵收入（Contra-Revenue）** | Debit | **增加冲减（`+`）** | 减少冲减（`-`） | `4910 Promotional Credits / Discounts`、`4920 Refunds Contra-Revenue`、`4930 Disputes / Chargebacks Contra-Revenue`、`4940 Bad Debt` |
| **费用与损益（Expense / Loss）** | Debit | **增加（`+`）** | 减少（`-`） | `5100 Payment Processing Fees`、`5200 Dispute Fees`、`5300 FX Loss`、`5390 Rounding Variance` |
| **过渡 / 清分科目（Clearing / Suspense）** | 按业务定义 | 记入在途待核销 | 核销清零 | `9100 Payment Gateway Clearing`、`9200 Chargeback Suspense`、`9300 FX Conversion Bridge` |

> **备抵科目（Contra-Account）的价值**：收入大类下的退款、拒付、促销折扣不直接对已确认收入做负向修改，而是记入独立的 **Contra-Revenue（借方正常余额）** 科目，从而在财务报表中同时保留**总收入（Gross Revenue）**、**各类冲减项**与**净收入（Net Revenue）**的完整审计轨迹（Stripe Revenue Recognition）。

#### 账本五大硬性不变量（Ledger Invariants）

1. **单事务与单币种借贷必平（Per-Transaction & Per-Currency Balance）**：
   对任意一笔原子记账事务 `tx` 及其涉及的每一种币种/计价单位 `c`，必须同时满足（Modern Treasury Guarantees）：
   $$\sum_{e \in \text{Debits}(tx, c)} \text{amount}(e) = \sum_{e \in \text{Credits}(tx, c)} \text{amount}(e), \quad \text{且每条分录 } \text{amount}(e) > 0$$
   单事务内**严禁**使用负金额分录替代反向记账（反向冲销通过调换借贷方向表达）；跨币种交易必须经由各自的 `FX Conversion Bridge` 科目拆成两组独立平衡的单币种分录组，绝不允许 USD 借方直接配平 EUR 贷方。
2. **已过账分录严格仅追加不可变（Append-Only Immutability）**：
   事务一旦进入 `POSTED` 状态，其分录行（`ledger_entries`）在数据库层应通过触发器或权限策略**永久禁止 `UPDATE` 与 `DELETE`**（Modern Treasury / TigerBeetle / Stripe Ledger）。任何差错更正、退款或账单作废均只能追加新的**红字/冲销事务（Reversing / Adjusting Journal Entry）**并通过 `reverses_tx_id` 关联原事务。
3. **写原子性与幂等唯一性（Write Atomicity & Idempotency）**：
   一笔 `ledger_transaction` 及其所有 `ledger_entries` 必须在同一 ACID 事务内全成功或全回滚；每笔事务强制绑定全局/作用域唯一的 `idempotency_key`（或 `external_id`），防止网络重试导致重复入账。
4. **热点账户并发隔离（Hot-Account Concurrency Control）**：
   依据 Modern Treasury《Design a Ledger for Concurrency》，切忌对所有参与账户施加同步行锁：
   - **低并发用户账户 / 额度批次账户**：在扣减或预占时必须执行**同步余额锁校验**（如 `available_balance >= 0` 或乐观 `lock_version`），从根源杜绝透支；
   - **高并发共享热点账户**（如平台总现金 `Cash`、总收入 `Revenue`、总清分账户）：**严禁**在每笔高频请求中对该单行账户加行锁或同步校验余额，应采用仅追加分录 + 异步汇总物化余额（或按分片子账户 `Revenue#00..#63` 写入、读时聚合）来消除行锁串行化瓶颈。
5. **持续数据质量与清分归零核验（Continuous Clearing & DQ）**：
   借鉴 Stripe Ledger Data Quality 平台原则，账本旁路对账任务应持续验证三项指标：
   - **Clearing（清分归零）**：资金经过 `Payment Gateway Clearing` 等过渡科目时，正常生命周期结束后净余额必须严格归零；长期滞留非零余额即意味着漏单、Webhook 丢失或渠道差错；
   - **Completeness（完整性）**：所有上游支付/计费事件与账本分录按外部主键 1:1 对齐；
   - **Timeliness（时效性）**：监控事件发生时间到入账时间的延迟 SLA，防止跨账期漏记。

#### 最小核心关系表结构参考（Schema Sketch）

```text
ledger_accounts      (account_id, tenant_id, code, type, normal_balance, currency, minor_unit, lock_version)
ledger_transactions  (tx_id, tenant_id, idempotency_key, status[PENDING|POSTED|VOIDED], event_type,
                      effective_at, posted_at, reverses_tx_id, metadata)
ledger_entries       (entry_id, tx_id, account_id, direction[DEBIT|CREDIT], amount_minor BIGINT CHECK (>0),
                      currency, lot_id NULLABLE, created_at)   -- APPEND-ONLY: REVOKE UPDATE, DELETE
```

---

### 2.2 SaaS 与预付额度场景的 ASC 606 / IFRS 15 收入确认

IFRS 15 与 FASB ASC Topic 606 为 IASB 与 FASB 联合发布的趋同收入确认准则，其核心原则是：**企业应当在履行合同中的履约义务、将所承诺商品或服务的控制权转移给客户时，按预期有权收取的对价金额确认收入**（IFRS 15 §2, §31）。

#### 五步法模型在 SaaS / 按量预付计费中的映射

1. **识别与客户订立的合同（IFRS 15 §9）**：具商业实质、双方批准、权利与付款条款明确且收回对价很可能（Probable）。
2. **识别合同中的履约义务（IFRS 15 §22）**：订阅访问权（Stand-Ready Obligation，随时间按期确认）与按量消耗服务（按实际消费量确认）需分别识别；预充购买的通用额度本身是未来获取服务的权利而非已交付服务。
3. **确定交易价格（IFRS 15 §47, §70）**：扣减商业折扣、促销额度与应付客户对价（IFRS 15 §70 明确规定向客户提供的优惠券/免费抵扣额度应作为交易价格及收入的冲减项，而非成本或虚拟收入）。
4. **将交易价格分摊至各履约义务（IFRS 15 §73）**：若捆绑销售（如年费订阅 + 赠送/包含额度），按各义务的单独售价（SSP）比例分摊。
5. **在履行履约义务时确认收入（IFRS 15 §31–38, §106, B44–B47）**：
   - **预付收款时**：依据 **IFRS 15 §106 与 B44**，收到客户预付款项时**严禁确认为收入**，必须确认为**合同负债（Contract Liability / Deferred Revenue）**；
   - **实际消耗 / 服务期间流逝时**：随履约完成冲减 `Deferred Revenue` 并确认 `Recognized Revenue`；
   - **过期沉没收益（Expiration Breakage，IFRS 15.B44–B47 / ASC 606-10-55-46..49）**：针对不可退还预付额度中客户最终未行使的部分：
     - *比例法（Proportional Method，B46）*：仅当拥有充分历史数据、能可靠估计沉没率且满足可变对价限制（高度可能不发生重大收入转回，IFRS 15 §56）时，按客户行使权利的比例同步确认预期沉没收益；
     - *极低可能法（Remote Method，B46）*：若无法可靠估计（绝大多数新业务或按量预付 SaaS 的保守默认做法），仅当客户行使剩余权利的可能性变得**极低（Remote）**——即额度正式到期失效且无延期承诺时，将未用付费余额从 `Deferred Revenue` 转入 `Breakage Revenue`；
     - *法定无人认领财产上缴例外（Escheatment，IFRS 15.B47）*：若适用司法管辖区的法律要求将未消费预付余额上缴政府机构，则企业**无权**确认为 Breakage 收入，必须重分类为对政府的金融负债（`Escheatment Payable`）。
   - **退款与拒付（IFRS 15.B20–B27 & Stripe RevRec）**：
     - 退还**尚未消耗**的预付余额：直接冲减 `Deferred Revenue` 负债与 `Cash`，不影响已确认收入；
     - 退还或拒付**已经消耗/已确认收入**的服务：不得篡改历史已关账期分录，而在当期借记 `Contra-Revenue (Refunds / Disputes)` 冲减净收入；拒付发生时先经由 `Chargeback Suspense` 暂挂，胜诉转回或计入 `Recoverables`，败诉则结转为 `Disputes Contra-Revenue` 并将渠道申诉罚金记入 `Dispute Fees` 费用。

#### 标准会计分录对照表（Canonical Journal-Entry Table）

假设所有金额均为正整数最小单位（以结算币种计），每行均满足借贷平衡：

| 业务生命周期事件 | 借方科目（Debit） | 贷方科目（Credit） | 金额与会计语义说明 |
| --- | --- | --- | --- |
| **1. 预付额度购买 — 支付发起（延迟确认渠道如 ACH）** | `1020 Pending Cash` | `9100 Payment Clearing` | 资金尚未实收，批次处于 `pending_payment` 不可用（Orb / Lago / Stripe） |
| **2. 预付额度购买 — 支付实收确认（100 USD）** | `1010 Cash`（97 USD）<br/>`5100 Payment Fees`（3 USD） | `2100 Deferred Revenue (Paid)`（100 USD） | 净实收进现金，手续费进费用，**全额 100 USD 进递延收入负债**（IFRS 15 §106, B44）；批次激活为 `active` |
| **3. 付费额度实际按量消耗（30 USD 成本基础）** | `2100 Deferred Revenue (Paid)` | `4000 Usage Recognized Revenue` | 履约完成：冲减合同负债 30 USD，确认营业收入 30 USD（Lago / Orb / Stripe） |
| **4. 免费/促销额度发放（面值 20 USD，成本基础 0）** | *(仅记入额度批次台账 / 备查账)* | *(不产生资产与财务负债)* | 免费赠金无现金流入、不构成法定现金偿付义务，不影响资产负债表 |
| **5a. 促销额度消耗 — 净额法（成本基础 0）** | *(仅扣减促销批次剩余额度)* | *(Recognized Revenue = 0)* | 不虚增任何收入（Orb Zero Cost Basis 默认法） |
| **5b. 促销额度消耗 — 总额+备抵法（面值 20 USD）** | `4910 Promotional Contra-Revenue` | `4000 Usage Recognized Revenue` | 毛收入 +20 USD、冲减收入 -20 USD，**净收入严格为 0**（IFRS 15 §70 / Lago / Stripe Discounts） |
| **6a. 付费额度到期失效 — 合法沉没（Breakage，15 USD）** | `2100 Deferred Revenue (Paid)` | `4090 Breakage Revenue` | 合同不可退且已到期失效、无上缴义务，满足 Remote 条件后确认沉没收益（IFRS 15.B46） |
| **6b. 付费额度到期失效 — 法定上缴（Escheatment，15 USD）** | `2100 Deferred Revenue (Paid)` | `2310 Escheatment Payable` | 受当地无人认领财产法约束，严禁确认收入，转列对政府应付款负债（IFRS 15.B47） |
| **7a. 退款 — 退还未消耗预付额度（40 USD）** | `2100 Deferred Revenue (Paid)` | `1010 Cash`（或 `2300 Refund Payable`） | 仅冲减剩余合同负债，不触碰损益表（Stripe RevRec） |
| **7b. 退款 — 退还已消耗/已确认收入部分（25 USD）** | `4920 Refunds Contra-Revenue` | `1010 Cash` | 通过备抵收入科目冲减当期净收入，保留历史已确认收入轨迹（Stripe RevRec） |
| **8a. 拒付发起（Chargeback，含未用 30 + 已用 20 + 罚金 15）** | `9200 Chargeback Suspense`（50）<br/>`5200 Dispute Fees`（15） | `1010 Cash`（65） | 渠道先行扣划争议款与不可退申诉费，冻结对应未用批次防止继续消耗 |
| **8b. 拒付裁决 — 商户胜诉（退回本金 50）** | `1010 Cash`（50） | `9200 Chargeback Suspense`（50） | 清分暂挂归零，解冻批次；若原已做冲减则转回 `Disputes` / `Recoverables` |
| **8c. 拒付裁决 — 商户败诉（确认损失 50）** | `2100 Deferred Revenue`（30）<br/>`4930 Disputes Contra-Revenue`（20） | `9200 Chargeback Suspense`（50） | 未用部分销负债、已用部分记备抵收入，暂挂科目严格清零 |
| **9. 跨币种结算汇兑损益（开票按 100 USD，实收结汇 98 USD）** | `1010 Cash`（98）<br/>`5300 FX Loss`（2） | `1100 Accounts Receivable`（100） | 汇兑差额独立进 `FX Loss` / `FX Gain`，绝不污染 AR 或递延收入余额（Stripe Multi-Currency） |
| **10. 订阅开票含税（服务 90 USD + 税 10 USD）** | `1100 Accounts Receivable`（100） | `2100 Deferred Revenue`（90）<br/>`2200 Tax Liability`（10） | 税款归属税务负债而非递延收入；待收款后 `Dr Cash / Cr AR` |

---

### 2.3 预付额度批次模型（Prepaid Credit Lots / Buckets）

依据 Stripe Billing Credits、Orb Prepaid Credits 与 Lago Wallets 的工程共性，**严禁用单一标量余额字段替代批次模型**——标量余额无法回答“本次消耗了多少实付资金、多少免费赠金、哪批即将过期、应确认多少收入”。

#### 批次核心属性与状态机

每个预付批次（Credit Lot / Credit Block）均为独立受管实体：

| 字段 | 语义与硬性约束 |
| --- | --- |
| `lot_id` | 唯一标识（推荐时间有序 UUIDv7） |
| `category` | 资金性质：`paid`（客户实付，具非零成本基础）vs. `promotional` / `granted`（免费赠送，成本基础为 0） |
| `scope` | 适用范围约束（如指定币种/计价单位、指定 SKU / Meter 列表，或全局通用） |
| `priority` | 显式消耗优先级（数值越小优先级越高，如 `1..100`） |
| `effective_at` / `expires_at` | 生效时间与过期时间（`NULL` 表示永不过期；严格遵循半开区间 `[effective_at, expires_at)`） |
| `cost_basis_numerator / denominator` | 单位额度的实付对价成本基础（如 100 USD 购得 125 Credits -> `cost_basis = 0.80 USD/credit`；促销赠金为 `0`），决定每消耗 1 单位额度对应的收入确认金额 |
| `initial_amount` / `remaining_amount` | 初始额度与当前剩余可用额，数据库层强制 `CHECK (remaining_amount >= 0 AND remaining_amount <= initial_amount)` |
| `status` | `pending_payment` -> `active` -> `depleted` / `expired` / `voided`（已发生消耗的批次不可直接 `void`，仅可对剩余余额执行 `expire` 或按退款流程冲销） |

#### 确定性扣减顺序（Deterministic Drawdown Ordering）

当一笔符合适用范围与生效窗口的用量需要扣减额度时，系统必须按严格全序（Total Order）选取批次，避免并发或重试导致扣减路径漂移（综合 Stripe / Orb / Lago）：

1. **适用范围优先（Scope Specificity）**：定向限定至当前 SKU/Meter 的专用批次优先于通用批次（Orb），避免通用资金被本可用专用券抵扣的消费消耗；
2. **显式优先级（`priority ASC`）**：合同或产品策略定义的优先级数值越小越先扣减（Stripe / Lago）；
3. **最早过期优先（`expires_at ASC NULLS LAST`）**：即将过期的批次优先消耗，永不过期批次排在最后，最大化客户权益并减少非预期沉没争议；
4. **成本基础 / 类别次序（`promotional` / `cost_basis = 0` 优先，或依合同明确约定）**：主流计费引擎（Stripe / Orb）默认优先消耗 `promotional`（零成本基础）以保留客户的付费余额；若合同要求先耗付费承诺再赠返点，须通过第 2 步 `priority` 显式覆盖，严禁隐式混用；
5. **先进先出兜底（FIFO Tie-Breaker）**：`effective_at ASC, created_at ASC, lot_id ASC`，保证任意两批次之间顺序唯一确定。

#### 跨批次拆分结算（Split Settlements）

当单笔用量金额 `A` 大于首个候选批次的 `remaining_amount` 时，结算引擎必须在**同一数据库事务**内沿上述全序循环分配：

```text
示例：需结算 120 单位用量
  - Lot #1 (promotional, expires 12-01, rem=50, cost_basis=0.00) -> 扣减 50  => Recognized Revenue: 0,    Contra/Promo: 50
  - Lot #2 (paid,        expires 12-31, rem=40, cost_basis=0.80) -> 扣减 40  => Recognized Revenue: 32.00 (40 × 0.80)
  - Lot #3 (paid,        never expires, rem=90, cost_basis=1.00) -> 扣减 30  => Recognized Revenue: 30.00 (30 × 1.00)
结果：单笔 ledger_transaction 内生成 3 组带 lot_id 的精确分录，总计扣减 120、确认收入 62.00，每批 remaining_amount >= 0。
```

#### 欠费隔离与两套额度体系的边界（Debt Isolation & Credit Systems Separation）

- **严禁批次负余额（Debt Isolation）**：任何预付批次的 `remaining_amount` 永远不得跌破 `0`。当预付总额度不足以覆盖已发生的超额用量（如流式请求超出预估上限、或后付费超额 Overage）时，应将已用尽的批次清零为 `depleted`，并将超出部分**显式路由至独立的后付应收/欠费账户（`1150 Unbilled AR / Overdraft`）**，防止欠费与预付负债相互抵消导致账龄丢失或新赠促销额度被静默吞噬。
- **区分预付额度账本 vs. 客户应收余额（Orb Credit Systems & Stripe Billing Credits）**：

| 对比维度 | 预付额度账本（Prepaid Credit Lots / Wallet） | 客户应收余额（Customer AR Balance） |
| --- | --- | --- |
| **业务定位** | 用量承诺、预付套餐、试用/促销配额 | 发票应收调整、退费留存、小额结转 |
| **计税时机** | **税前抵扣**（计价小计后、算税前，视法域及预付卡税规） | **税后抵扣**（发票含税总额之后冲减应付金额） |
| **收入确认影响** | **有**：按批次 `cost_basis` 在消耗时确认收入或冲减收入 | **无**：纯应收账款（AR）往来调节 |
| **过期与多币种** | 支持按批次过期、支持自定义计价单位与多池隔离 | 永不过期、仅限客户默认开票币种 |

---

### 2.4 两阶段预占与结算协议（Two-Phase Holds / Reservations）

在流式推理、长耗时计算任务或外部支付网关调用中，实际最终消费量往往在调用结束后才能确定，且耗时可能从数秒延伸至数十分钟。**严禁在跨网络或流式 I/O 期间持有数据库事务或行锁（`SELECT ... FOR UPDATE`）**——这会迅速耗尽数据库连接池并引发级联雪崩。

依据 TigerBeetle《Two-Phase Transfers》的两阶段资金状态模型，核心原则是**分离已过账余额与在途预占额**，并以**短事务 + 租约状态机**驱动全生命周期：

$$\text{available\_balance} = \text{posted\_balance} - \text{pending\_holds}$$

```mermaid
stateDiagram-v2
    [*] --> HELD : "1. Hold (短事务悲观校验 available >= est; 写入 pending + TTL 租约)"
    HELD --> HELD : "2. Renew (长耗时/流式心跳续期 expires_at; 可选追加预占)"
    HELD --> SETTLED : "3a. Settle (新增不可变 Posted 分录; 实耗 < 预占则自动退还差额)"
    HELD --> VOIDED : "3b. Void (上游失败/取消; 新增不可变冲销记录, 100% 释放 pending)"
    HELD --> EXPIRED : "3c. TTL Lease Reaper (超时未结算; 后台安全回收 pending)"
    SETTLED --> [*]
    VOIDED --> [*]
    EXPIRED --> SETTLED : "迟到终态补偿 (若确认服务已交付: 原子直扣或转 Unbilled AR)"
```

#### 四大关键工程机制

1. **悲观预占防超卖（Pessimistic Pending Invariant，TigerBeetle）**：
   在 Phase 1（`Hold`）即执行账户不变量校验（`debits_posted + debits_pending <= credits_posted`，即 `available_balance >= hold_amount`）。只要 `Hold` 成功，后续 Phase 2 的 `Settle`（当 `actual <= hold_amount`）与 `Void` **在数学上保证永不违背余额不变量**，彻底消除多并发请求同时通过余额检查导致的透支竞争。
2. **所有阶段记录不可变（Immutable Resolution，TigerBeetle）**：
   `Settle` 与 `Void` 不直接篡改初始 `Hold` 的资金流水，而是生成绑定 `pending_id`（`hold_id`）的新不可变结算/释放分录，并借助状态机单向跃迁约束（`WHERE status = 'HELD'` + 唯一约束）确保同一 `hold_id` **严格仅能被结算、撤销或过期一次**（防重复扣款或释放后再扣款）。
3. **部分结算与超预估溢出处理（Partial & Overshoot Settlement）**：
   - `actual == held`：全额转为 `POSTED`，清空 `pending`；
   - `actual < held`（最常见场景）：仅将 `actual` 转为 `POSTED`，剩余 `held - actual` 在同一事务中原子退回 `available_balance`；
   - `actual > held`（如流式输出突发超出预估）：同一事务先将 `held` 全额结算，差额 `actual - held` 尝试从剩余可用批次直接补扣；若可用余额不足，因服务已实际交付，必须将无法覆盖的残差原子转入隔离的 `1150 Unbilled AR / Overdraft` 账户并触发欠费风控，**严禁静默丢弃用量或让预付批次变负**。
4. **租约续期与 TTL Lease Reaper（防止孤儿预占永久锁死资金）**：
   - 每个 `Hold` 必须绑定服务端时钟计算的有限租约 `expires_at = NOW() + ttl_seconds`（TigerBeetle 明确建议接口传入相对秒数 `timeout` 而非客户端绝对时间戳，避免客户端时钟偏移）；
   - 长流式请求按固定心跳间隔（如 `TTL / 3`）调用短事务 `Renew` 续约，并可按累计用量动态追加预占；
   - 后台 **TTL Lease Reaper** 定期使用 `SELECT ... FROM credit_holds WHERE status = 'HELD' AND expires_at < NOW() ORDER BY expires_at LIMIT N FOR UPDATE SKIP LOCKED` 无冲突批量认领过期预占，在短事务内标记为 `EXPIRED` 并释放 `pending`；
   - **迟到结算互斥（Late Settle vs. Reaper Race）**：`Settle` 事务必须先锁住 `hold_id` 行判断状态——若已被 Reaper 抢先置为 `EXPIRED` 但上游明确已交付服务，须走确定性补偿路径（按原始 `idempotency_key` 执行直接扣减/欠费落账），绝不可覆盖已释放的 `pending` 计数导致 `pending` 变负。

---

### 2.5 定点整数精度与余数分摊算法（Fixed-Point Integer Precision & Allocation）

#### 铁律：严禁使用 IEEE-754 二进制浮点数

`FLOAT` / `DOUBLE` / JavaScript `Number` 无法精确表示绝大多数十进制小数（如 `0.1 + 0.2 = 0.30000000000000004`），在高频累加与对账中必然产生不可收敛的尾差。账本、计费与收入确认全链路必须使用**定点数整数（`BIGINT` / `INT128`）或定标十进制（`DECIMAL` / `NUMERIC`）**。

#### 双层定点整数精度架构

| 账本层级 | 推荐存储类型与尺度 | 覆盖范围与适用场景 | 标准依据 |
| --- | --- | --- | --- |
| **法币资金与清分层（Fiat Settlement Ledger）** | `BIGINT` + 显式 `(currency, minor_unit)`，按 **ISO 4217 最小货币单位**存储 | 收款、退款、开票、银行清分、税务负债、ERP 总账导出 | **ISO 4217 Table A.1**（SIX Group 官方 XML，2026-09-17）：<br/>• `0` 位小数（17 种）：`JPY`、`KRW`、`VND`、`CLP`、`ISK` 等<br/>• `2` 位小数（139 种）：`USD`、`EUR`、`GBP`、`CNY`、`SGD` 等<br/>• `3` 位小数（7 种）：`BHD`、`IQD`、`JOD`、`KWD`、`LYD`、`OMR`、`TND`<br/>• `4` 位小数（2 种记账单位）：`CLF`、`UYW` |
| **微用量计费与额度消耗层（Micro-Usage Rating Ledger）** | `BIGINT` 定标 **`micro-USD (10^-6)`**（1 USD = `1,000,000`）或 **`nano-USD (10^-9)`**（1 USD = `1,000,000,000`）；超高动态范围用 `NUMERIC` / `INT128` | 按 Token、按毫秒计算、按 KiB 传输等单价远低于 1 美分（`$0.01`）的高频细粒度实时扣费 | **Modern Treasury Currencies**（支持 `currency_exponent` 最高 30 的自定义精度单位）：<br/>• 有符号 64-bit `BIGINT` 上限 `9.22 × 10^18`：<br/>  - `10^-6` 可无溢出表示 ±9.22 万亿 USD<br/>  - `10^-9` 可无溢出表示 ±92.2 亿 USD |

> **跨精度层桥接规则（Micro-to-Fiat Bridge）**：微计费层长期以 `10^-6` 或 `10^-9` 整数累算，仅在**开票、结汇或月度总账汇总**时向 ISO 4217 法币最小单位舍入（常用 Half-Even 银行家舍入或合同约定的向上/向下取整），并将舍入产生的亚分残差显式记入 `5390 Rounding Variance` 科目，确保借贷在两层各自恒等平衡。

#### 最大余数法（Largest-Remainder / Hamilton Allocation）

当需要将一个精确整数总额 `T` 按权重 $w_1, w_2, \dots, w_n$（总权重 $W = \sum_{i=1}^n w_i > 0$）无损拆分为 `n` 个整数分摊项 $a_1, \dots, a_n$（例如：将 1000 美分按 3 个月均摊、按比例把优惠券分摊至多行订单明细、或把带折扣批次的成本基础分摊至单次消费），**逐项独立四舍五入会破坏守恒恒等式**（如 `333 + 333 + 333 = 999 ≠ 1000`）。

标准解法为**最大余数法（Largest-Remainder Method）**：

1. 对每一项计算精确整商与余数（全程仅用整数算术或大整数 `INT128` 防乘法溢出）：
   $$q_i = \left\lfloor \frac{T \cdot w_i}{W} \right\rfloor, \qquad r_i = (T \cdot w_i) \bmod W$$
2. 计算待分配的余数总份数（必有 $0 \le R < n$）：
   $$R = T - \sum_{i=1}^n q_i$$
3. 将所有项按 `(r_i DESC, 确定性打破平局键 ASC)`（如 `line_item_index ASC` 或 `lot_id ASC`）排序，为前 `R` 项各加 `+1` 最小单位：
   $$a_i = \begin{cases} q_i + 1 & \text{if } i \text{ 在前 } R \text{ 名中} \\ q_i & \text{otherwise} \end{cases}$$

**数学保证**：$\sum_{i=1}^n a_i \equiv T$ 严格恒成立，且任意单项偏差绝对值严格小于 1 个最小货币单位，同时结果完全确定、可重放、可审计。

---

## 3. 工程落地红线与常见误区

1. **红线：仅用单表可变余额列（`UPDATE accounts SET balance = balance - ?`）记账，缺乏不可变复式分录**  
   直接改写余额列既无法证明资金来源去向，也无法在遭遇并发竞态、回滚异常或对账差异时追溯任意历史时点状态。**所有影响资金与额度的变更必须先写入借贷平衡、仅追加的复式分录**，余额表仅作为受事务同步保护的派生投影（或由分录流汇总验证），严禁绕过账本直接修改余额或 `UPDATE`/`DELETE` 已过账分录。
2. **红线：将客户预充值（Top-Up）或免费促销赠金直接确认为营业收入**  
   依据 **IFRS 15 §106、§70 与 B44**，预付充值是未履约的**合同负债（Deferred Revenue）**而非收入，必须随实际服务交付或消费消耗逐步确认；促销/试用赠金无真实对价，确认消耗时净收入必须为 `0`（零成本基础或借记 `Promotional Contra-Revenue` 对冲）。混淆现金流与权责发生制收入会导致严重的财务报表失真与审计不通过。
3. **红线：跨越外部网络调用、支付网关或流式输出全程持有数据库事务与行锁**  
   在调用上游 API 或流式响应期间持有 `FOR UPDATE` 行锁会造成连接池枯竭、锁等待雪崩与长事务阻塞 VACUUM。高延迟或不确定消耗场景**必须采用两阶段预占（`Hold -> Renew -> Settle / Void`）**，所有数据库操作拆分为毫秒级短事务，并配齐服务端 TTL 租约与 `SKIP LOCKED` 过期回收器。
4. **红线：在高频共享热点账户（如平台总收入/总现金）上加同步余额行锁**  
   依据 Modern Treasury 并发设计准则，每笔用户消费都锁住同一行平台总账户会把全系统吞吐量压垮为单行串行 TPS。同步锁与余额不变量校验**仅作用于用户账户或批次账户**；平台级汇总账户应采用无锁仅追加分录 + 异步物化汇总或分片子账户聚合。
5. **红线：使用 IEEE-754 浮点数存储金额，或全系统硬编码 `× 100` 换算最小货币单位**  
   浮点运算在高频微用量累加与汇总时会引入不可复现的精度漂移；硬编码 `× 100` 则会直接破坏 0 位小数币种（如 `JPY`、`KRW`，金额放大 100 倍）与 3 位小数币种（如 `KWD`、`BHD`，截断最小单位）。必须以 **ISO 4217 官方表驱动**法币最小单位，并在微计费层统一采用 `10^-6` / `10^-9` 定点 `BIGINT`，分摊一律采用最大余数法。
6. **红线：允许预付批次余额扣成负数，或混用预付额度与后付欠费 / 客户 AR 余额**  
   让预付批次变负会破坏批次成本基础、过期清算与促销边界，甚至造成新购买或赠送额度在无账单记录下被静默吞没。数据库必须对批次 `remaining_amount >= 0` 加硬约束；流式超额或后付费用须隔离入独立的 `Unbilled AR / Overdraft` 账户，同时严格区分税前预付额度与税后客户 AR 余额（Orb Credit Systems）。
7. **红线：无视法律归属将过期预付余额一律确认为 Breakage 收入，或缺少清分账户归零对账**  
   依据 **IFRS 15.B47**，若业务所在法域的无人认领财产法（Escheatment）要求上缴未用预付款，过期余额**严禁**确认为收入而须转列政府应付款负债。此外，若缺乏针对 `Payment Clearing`、`Chargeback Suspense` 等过渡科目的持续归零核验（Stripe Ledger DQ），漏收 Webhook、半边失败与渠道扣费差异将长期潜伏直至月末关账才集中爆发。

---

## 4. 与相关标准的配合关系

| 相关标准 | 协作方式与分工边界 |
| --- | --- |
| [HTTP 写幂等、UUIDv7 标识符与统一错误契约规范](../http-idempotency-and-identifiers/README.md) | 充值、预占（`Hold`）、结算（`Settle`）与退款写接口必须强制携带 `Idempotency-Key` 并映射至账本事务唯一约束，杜绝网络重试双记账；`tx_id`、`entry_id`、`lot_id` 与 `hold_id` 统一采用 UUIDv7 保障时间有序与 B-Tree 写入局部性 |
| [PostgreSQL 多租户隔离与数据库迁移规范](../postgres-multi-tenancy-and-migrations/README.md) | 账本表与批次表须在统一多租户边界与严格锁序下运行（批量扣减多批次时按固定 `lot_id` 顺序加锁防死锁），并利用 PostgreSQL 原生 `BIGINT`、`CHECK` 约束、防篡改触发器与按时间分区高效管理海量仅追加分录 |
| [CloudEvents、Transactional Outbox 与分布式协调规范](../cloudevents-and-transactional-outbox/README.md) | 账本过账事务与下游事件（余额耗尽告警、自动充值触发、ERP 总账同步）通过同一本地 ACID 事务写入 Transactional Outbox，TTL Lease Reaper 通过 `FOR UPDATE SKIP LOCKED` 无锁竞争认领过期预占 |
| [HTTP 反向代理与流式传输规范](../http-proxy-and-streaming/README.md) | 长连接 SSE / WebSocket 流式计费请求必须在建立流之前完成短事务 `Hold`，在流式传输期间通过心跳执行 `Renew`，在流正常结束或客户端异常断连时可靠触发最终 `Settle` 或 `Void` |
| [GDPR 第 17 条被遗忘权与合规留存规范](../gdpr-data-erasure/README.md) | 账本分录受法定财税审计留存年限豁免（GDPR Art. 17(3)(b)）**不得物理删除**；用户申请注销时仅对身份 PII 做假名化/墓碑化处理，保留脱敏的匿名主体 ID 以维系全账本借贷平衡与历史报表可复算性 |

---

## 5. 本地官方原文索引

完整归档元信息（精确字节大小、完整 SHA-256 校验和、官方源 URL）见 `./sources/SOURCES.md`。

| 本地文件 | 官方文档名称 | 核心查阅章节与主题 |
| --- | --- | --- |
| `iso-4217-list-one.xml` | ISO 4217 Currency & Funds Code List (Table A.1) | SIX Group 维护的全球货币官方最小单位（`<CcyMnrUnts>`：`0`/`2`/`3`/`4`/`N.A.`）权威机器可读清单 |
| `ifrs-15-eu-regulation-2016-1905.html` | IFRS 15 Revenue from Contracts with Customers (Full Official Text) | 收入确认五步法（§9, §22, §31–38, §47, §73）、应付客户对价/抵扣券（§70）、合同负债（§106）、退款负债（B20–B27）、预付款与沉没收益/上缴例外（B44–B47）、不可退初装费（B48–B51） |
| `ifrs-15-overview.html` | IFRS 15 Standard Overview | IFRS Foundation 关于 IFRS 15 与 FASB ASC Topic 606 联合趋同背景、核心原则与适用范围总览 |
| `tigerbeetle-financial-accounting.md` | TigerBeetle: Financial Accounting | 五大科目类型、扩展会计恒等式、借贷符号语义与“会计即类型系统”设计心智 |
| `tigerbeetle-two-phase-transfers.md` | TigerBeetle: Two-Phase Transfers | `pending` / `post_pending_transfer`（全额与部分结算）/ `void_pending_transfer` / `timeout` 过期语义、悲观余额不变量校验与不可变二次分录 |
| `moderntreasury-ledgers-overview.md` | Modern Treasury: Ledgers Overview | 不可变可扩展复式账本作为核心资金事实来源的架构定位 |
| `moderntreasury-debits-and-credits.md` | Modern Treasury: Debits and Credits | Debit Normal 与 Credit Normal 账户分类及分录增减方向对照 |
| `moderntreasury-ledgers-guarantees.md` | Modern Treasury: Ledgers Guarantees | 单事务与单币种借贷平衡、已过账不可变、归档替代删除、写原子性、幂等性与账本隔离承诺 |
| `moderntreasury-handle-concurrency.md` | Modern Treasury: Design a Ledger for Concurrency | 同步余额锁（用户账户）vs. 异步批量过账（热点汇总账户）的高并发账本锁粒度最佳实践 |
| `moderntreasury-currencies.md` | Modern Treasury: Ledger Currencies | ISO 4217 法币最小单位与自定义高精度计价单位（`currency_exponent` 最高 30）建模 |
| `stripe-ledger-blog.html` | Stripe Engineering: Ledger for Tracking and Validating Money Movement | 语义化不可变复式账本设计、跨系统 Fund Flows 统一抽象及 Data Quality 平台（Clearing 归零、Timeliness、Completeness） |
| `stripe-billing-credits.md` | Stripe Docs: Billing Credits (Credit Grants) | 预付与促销 Credit Grants 状态机、确定性 5 级优先扣减顺序、Ledger Balance 与 Available Balance 语义 |
| `stripe-revenue-recognition-methodology.md` | Stripe Docs: How Revenue Recognition Works | 完整 SaaS 损益表/资产负债表科目表、备抵收入（Refunds/Disputes/Discounts）、递延收入、多币种 FX Loss 与标准分录对照表 |
| `orb-prepaid-credits.md` | Orb Docs: Configure Prepaid Credits | Credit Blocks 结构、Cost Basis 收入确认映射、5 级确定性扣减顺序、先付款后激活（`pending_payment`）与延迟事件宽限期 |
| `orb-credit-systems.md` | Orb Docs: Credit Systems | 预付额度账本（税前、过期、影响收入确认）vs. 客户 AR 余额（税后、永不过期、纯应收调整）的严格边界与发票计算流水线 |
| `lago-wallets-overview.mdx` | Lago Docs: Prepaid Credits and Wallets Overview | 多钱包优先级（1–50）、过期策略、付费/免费额度区分与 `invoiced_balance` vs. 实时 `ongoing_balance` |
| `lago-revrec-wallets-and-prepaid-credits.mdx` | Lago Docs: Revenue Recognition for Wallets and Prepaid Credits | 付费预充入负债/消耗确收入、免费赠金消耗记为 Contra-Revenue 与作废/退款冲销会计原则 |
