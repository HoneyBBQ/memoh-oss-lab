# 支付轨道、PCI-DSS SAQ-A、PSD2 SCA/3DS2 与拒付防线规范速查导读

> **标准/参考全称**：PCI DSS v4.0.1 & SAQ A Rev. 1（含 §6.4.3 / §11.6.1 支付页脚本安全与防 E-Skimming 指南）、Commission Delegated Regulation (EU) 2018/389（PSD2 Strong Customer Authentication RTS）、EMV 3-D Secure 2 (3DS2)、Stripe Official Documentation（Security / SCA / 3DS2 / PaymentIntents / SetupIntents / Declines / Webhooks / Refunds / Credit Notes / Disputes & Card Monitoring Programs / Radar Lists）、Airwallex Official Documentation（PaymentIntents / PaymentConsents & CoF / Network Tokenization / Webhooks / Alipay CN & WeChat Pay / Billing / Disputes）  
> **发布机构**：PCI Security Standards Council (PCI SSC) / European Commission (EU) / EMVCo / 主流全球收单与支付服务商（Stripe / Airwallex）  
> **当前版本**：PCI DSS v4.0.1（2025-03-31 生效新规及 2025-01 SAQ A 修订版）；EU 2018/389（PSD2 SCA RTS 持续现行）；EMV 3DS2（至 2.3.1，3DS1 已退网）；Visa VAMP / MERP 与 Mastercard ECP / EFM（现行监控阈值）  
> **一句话定位**：定义在线支付与订阅扣款系统在**最小化 PCI-DSS 合规范围（SAQ-A 与防 E-Skimming）、应对全球 3DS2/SCA 与离会话扣款（CIT/MIT）恢复、构建多 PSP 防腐层与区域电子钱包非对称约束治理、实施 Fail-Closed 结算收敛与 Webhook 安全验签、以及建立退款/贷项通知单/拒付抗辩与反滥用防线**时的权威工程标准。

---

## 1. 核心定位与适用边界

### 解决什么问题
- **将支付系统 PCI-DSS 合规半径压降至最低（SAQ-A）**：通过托管结账页（Hosted Checkout）或 PSP 托管嵌入式元素（Embedded/Drop-in Elements）实现客户端直接令牌化，确保商户自有服务端、数据库与日志**零接触原始卡号（PAN）与安全码（CVV/CVC）**，并同步满足 PCI-DSS v4.0.1 针对客户端 E-Skimming 攻击的脚本与响应头防篡改基线。
- **保障欧洲及全球强客户认证（SCA / EMV 3DS2）场景的授权率与离会话连续性**：厘清 EU 2018/389 动态链接与豁免边界、CIT（客户发起）与 MIT（商户发起）授权协议（Mandate / PaymentConsent）、Soft Decline vs Hard Decline 精确分流，以及 `authentication_required` 离会话扣款失败后的原 Intent 召回认证闭环。
- **消除多 PSP 接入与区域钱包带来的协议耦合与隐性踩坑**：在内部统一领域模型与外部 PSP 之间构建防腐层（Anti-Corruption Layer），显式吸收货币单位差异、单步 vs 两步 MIT 扣款差异、区域电子钱包单笔/日/月限额与退款资金池限制，以及每 PSP 独立的凭据、客户 ID 与卡指纹命名空间隔离。
- **以 Fail-Closed 结算原则杜绝“漏履约”与“重复扣款”**：确立单账单单活跃 PaymentIntent 约束、锁定远端商户主体身份、Webhook 原始字节流 HMAC 验签与防重放，以及“Webhook 推送 + 主动回查（Active Query）统一 CAS 收敛”机制，严禁以 404、网络超时或单边超龄推断“未支付”。
- **构建财务合规冲销与拒付（Chargeback）抗损闭环**：区分未捕获取消（Cancel）、交易撤销（Reversal）、原路退款（Refund）与贷项通知单（Credit Note）；应对 Visa VAMP 与 Mastercard ECP/EFM 监控阈值红线，建立早期欺诈预警（EFW）/问询（Inquiry）/拒付证据一次性提交规范、未消耗预付额度即时回撤与多因独立黑名单防滥用机制。

### 不解决什么问题

| 职责边界维度 | 本规范覆盖（支付轨道、合规范式与资金安全边界） | 本规范不覆盖（外部或上游业务域职责） |
| --- | --- | --- |
| **合规与认证体系** | SAQ-A 架构隔离、零 PAN/CVV 后端契约、PCI-DSS v4.0.1 §6.4.3 / §11.6.1 客户端防篡改与 CSP 基线 | SAQ-D / Cardholder Data Environment (CDE) 自建卡库审计、HSM 密钥管理、物理 POS 终端 P2PE/MPoC 合规 |
| **计费与财务核算** | 支付意图状态机、结算收敛、原路退款、Credit Note 与拒付对资金流的影响 | 商品定价模型、用量聚合计量、复式记账总账（General Ledger）设计、各国 VAT/GST 税务申报计算 |
| **反欺诈与风控算法** | 3DS2 责任转移边界、卡/账户指纹与多因独立黑名单工程治理、卡组织拒付率红线 | 机器学习风控特征工程与实时评分模型训练、KYC/KYB 反洗钱（AML）客户尽职调查流程 |
| **通用分布式基础设施** | 支付领域特定的幂等键、单活跃 Intent 约束与 Webhook 验签入队 | 通用 HTTP `Idempotency-Key` 协议细节、Outbox/Inbox 底层投递与数据库连接池治理（详见第 4 节关联标准） |

---

## 2. 核心标准与工程模式

### 2.1 PCI-DSS v4.0.1 SAQ-A 极小化与客户端防窃取

#### 1. 零 PAN / 零 CVV 服务端架构与可落库字段边界
依据 `stripe-pci-security-guide.md` 与 `pci-ssc-blog-saq-a-updates.html`，如果商户服务器直接接收、透传或存储未令牌化的原始主账号（PAN）或敏感认证数据（SAD，含 CVV/CVC、磁道数据、PIN），组织将落入完整 PCI-DSS（超过 300 项安全控制与年度 QSA 现场审计）。生产系统必须通过 **Hosted Checkout（全页跳转）** 或 **PSP 托管 iframe 嵌入式元素（Embedded / Drop-in Elements）** 将敏感卡数据采集完全隔离在 PCI Level 1 合规的第三方服务商（TPSP / PSP）域内：

```mermaid
sequenceDiagram
    participant Browser as 用户浏览器 (商户前端)
    participant Merchant as 商户后端 (SAQ-A 范围外无 PAN)
    participant PSP_Edge as PSP 托管域 (Elements iframe / HPP)
    participant PSP_API as PSP 服务端 API

    Browser->>Merchant: 1. 发起结账 / 绑卡请求
    Merchant->>PSP_API: 2. 服务端计算权威金额并创建 PaymentIntent / SetupIntent
    PSP_API-->>Merchant: 返回 intent_id + client_secret (临时会话令牌)
    Merchant-->>Browser: 仅下发 client_secret (严禁暴露主 API Secret Key)
    Browser->>PSP_Edge: 3. 加载 PSP 托管 iframe / 跳转 HPP，用户输入 PAN/CVV
    PSP_Edge->>PSP_API: 4. 敏感卡数据直达 PSP Vault 令牌化并完成 3DS2
    PSP_API-->>PSP_Edge: 返回令牌结果 (PaymentMethod / PaymentConsent ID)
    PSP_API-->>Merchant: 5. 服务端 Webhook 推送 (或主动 Retrieve) 确认终态
    Note over Merchant: 商户库仅保存脱敏摘要：brand / bin / last4 / expiry / fingerprint / pm_id
```

| 数据类别 | 具体字段示例 | 商户后端/数据库允许处理方式 |
| --- | --- | --- |
| **严禁触碰的敏感卡数据** | 完整 PAN、CVV/CVC/CID、完整磁道数据、PIN、银行密码 | **绝对禁止**经过商户 API 网关、应用内存、表单代理、请求日志、错误堆栈或监控链路 |
| **受限临时前端凭证** | `client_secret`（如 Airwallex 有效期 **60 分钟且不可续期**） | 仅通过 TLS 1.2+ 下发给对应持卡人会话；**严禁写入明文日志、URL Query 参数或公开缓存** |
| **脱敏范围外安全字段** | 卡组织 `brand`、`bin`（前 6–8 位）、`last4`、有效期 `exp_month`/`exp_year`、发卡国、卡类型（Debit/Credit）、PSP 生成的 `fingerprint` 与 `payment_method_id` / `payment_consent_id` | 不属于 PCI 持卡人敏感数据，可安全落库用于前端展示、重复卡识别与风控黑名单 |

#### 2. PCI-DSS v4.0.1 §6.4.3 & §11.6.1 与 SAQ A Rev.1 演进
针对近年频发的客户端 **E-Skimming / Magecart**（恶意第三方 JS 注入支付页窃取表单或替换 iframe）攻击，PCI-DSS v4.0 / v4.0.1 引入了两项核心条款（2025-03-31 正式生效），并在 2025 年 1 月发布的 **SAQ A 修订版** 中作出关键适用范围调整（`pci-ssc-blog-saq-a-updates.html`、`pci-ssc-blog-e-skimming-643-1161.html`）：

| 合规控制项 | 核心技术要求 | 对不同集成模式的实际适用性 |
| --- | --- | --- |
| **PCI-DSS §6.4.3（支付页脚本治理）** | 凡在消费者浏览器支付页加载和执行的**全部脚本**（含第一方与第三方），必须满足：① 有显式授权机制；② 有完整性校验机制（如 **SRI** `integrity` 哈希或严格 CSP Nonce/Hash）；③ 维护带书面业务/技术理由的脚本清单 | **SAQ A-EP / SAQ D**：强制逐条审计。<br/>**SAQ A（2025-01 Rev.1，2025-03-31 生效）**：PCI SSC 从 SAQ A 条目中移除了 §6.4.3、§11.6.1 及配套 §12.3.1 专项风险分析（TRA），**改为新增强制资格准入条件**——商户须“确认其站点不受可能影响电商系统的脚本攻击”。 |
| **PCI-DSS §11.6.1（篡改检测与告警）** | 部署变更与篡改检测机制，监控发送至浏览器的支付页**安全相关 HTTP 响应头**（如 `Content-Security-Policy`）及页面脚本内容，至少每 7 天（或按 TRA 定义频次）检测并对未授权变更即时告警 | 依据 PCI SSC 后续澄清（FAQ 1588）：采用 **全页跳转（Hosted Payment Page 重定向）** 的商户不受该嵌入式脚本准入条件约束；采用 **嵌入式 iframe（Elements）** 的 SAQ A 商户，须通过以下二者之一证明达标：① 自主落地类似 §6.4.3/§11.6.1 的 CSP/SRI/监控控制；或 ② 获取合规 PSP 对其嵌入式防护能力的书面确认并严格按其安全指南集成。 |

#### 3. 支付页前端安全基线（TLS、CSP 与 iframe 约束）
- **全链路强制 TLS 1.2+ / 1.3**：支付页及其全部子资源（JS、CSS、字体、图标）必须通过有效证书的 HTTPS 提供，彻底杜绝 Mixed Content；所有服务端至 PSP 的 API 与 Webhook 通道必须强制 TLS 1.2+（`stripe-pci-security-guide.md`）。
- **最小化第三方脚本与严格 CSP 白名单**：支付页应剥离非必要营销/分析第三方脚本；通过 `Content-Security-Policy` 精确收敛 `script-src`、`frame-src`、`connect-src` 与 `img-src`（例如 Stripe Elements 须显式放行 `https://js.stripe.com`、`https://*.js.stripe.com`、`https://api.stripe.com`，以及 3DS 重定向所需的 `frame-src https://hooks.stripe.com`；启用 Trusted Types 时仅允许受控脚本源策略）。
- **关键兼容禁忌**：
  1. **严禁自托管 PSP 核心 JS SDK**（须从 PSP 官方 CDN 实时加载最新安全版本）；
  2. **严禁对 3DS2 验证 iframe 添加 HTML `sandbox` 属性**（发卡行 ACS 页面在沙箱约束下常直接失败导致付款中断，`stripe-3ds-authentication.md`）；
  3. 明确支付页与跨源隔离头（COOP/COEP Cross-Origin Isolation）的兼容性限制，上线前须实测全部支付方式与 3DS 弹窗。

---

### 2.2 PSD2 SCA、EMV 3DS2、CIT/MIT 与 Network Token / Fingerprint

#### 1. EU 2018/389（PSD2 SCA RTS）核心法规要求与豁免矩阵
依据欧盟委员会授权条例 **Commission Delegated Regulation (EU) 2018/389**（`eu-2018-389-psd2-sca-rts.html`），凡收单方与发卡行均位于欧洲经济区（EEA，含欧盟及英国等同实施机制）的在线电子支付（Two-Leg In-Scope），默认强制实施 **Strong Customer Authentication（SCA）**：
- **双因子独立认证（Art. 4、Art. 6–9）**：必须验证至少两类相互独立的要素——**知识（Knowledge）**、**持有（Possession）**、**固有生物特征（Inherence）**，并生成一次性认证码；单要素泄露不得推导出其他要素或伪造新码；认证失败不得提示具体哪一要素错误；连续失败达 **5 次**须临时或永久锁定；在线访问账户无活动超时上限为 **5 分钟**。
- **动态链接（Dynamic Linking，Art. 5）**：远程支付生成的认证码必须与**精确的交易金额和收款方身份**密码学绑定，且全程向付款人清晰展示；一旦金额或收款方发生任何改动，已生成的认证码立即失效。

| 场景 / 豁免类型 | EU 2018/389 条款 | 核心触发条件与硬性阈值 | 责任转移（Liability Shift）与工程注意要点 |
| --- | --- | --- | --- |
| **首次定额定期扣款后续期** | Art. 14（Recurring transactions） | 首次创建、修改金额或发起首笔定额定期交易**必须做 SCA**；此后相同收款方、**相同金额**的后续扣款可豁免 | 金额变动（如用量计费/升级加价）不再满足 Art. 14 严格定额豁免，须依靠规范建立的 MIT Mandate |
| **远程低额交易豁免** | Art. 16（Low-value transactions） | 单笔 **≤ €30**，且距上次 SCA 以来累计金额 **≤ €100** 或连续免密笔数 **≤ 5 笔** | 由发卡行维护全局计数器，商户无法保证必获豁免，前端仍须随时准备好接住 3DS 挑战 |
| **交易风险分析（TRA）豁免** | Art. 18 + Annex | 经 PSP/发卡行实时风控评估低风险，且对应参考欺诈率不超过 Annex 硬上限（卡基远程交易：**≤ €100 限 0.13%**；**≤ €250 限 0.06%**；**≤ €500 限 0.01%**） | **申请 TRA 豁免的交易不享有欺诈拒付责任转移**（风险自担）；超 €500 不可适用 TRA |
| **可信受益人 / 企业安全协议** | Art. 13 / Art. 17 | Art. 13 需持卡人经 SCA 将商户加入发卡行白名单；Art. 17 仅限非消费者法人的专用安全支付协议 | B2B 虚拟公司卡/采购卡常具备发卡行侧豁免 |
| **商户发起交易（MIT）** | Out-of-Scope（非付款人发起） | 客户不在会话内，依据既有授权协议（Mandate / PaymentConsent）发起的周期订阅、分期或用量代扣 | **前提铁律**：首次绑卡/首单必须在会话内完成 SCA（如 `setup_future_usage=off_session` 或 Airwallex `next_triggered_by=merchant`），且后续扣款须携带首次网络交易引用；发卡行仍保留随时退回要求重新认证的权利 |

#### 2. EMV 3DS2 认证流与责任转移（Liability Shift）
- **EMV 3DS2（当前支持至 2.3.1，3DS1 已被主流卡组织彻底停用）** 利用浏览器/原生 App 设备遥测信号，支持两种流向（`stripe-3ds-authentication.md`）：
  - **Frictionless Flow（无感流）**：发卡行 ACS 基于设备、历史行为与交易上下文直接评估通过，无弹窗完成认证；
  - **Challenge Flow（挑战流）**：状态进入 `requires_action` / `REQUIRES_CUSTOMER_ACTION`，在标准尺寸 iframe（250×400、390×400、500×600、600×400 或全屏）或跳转页中由发卡行引导持卡人完成 App 生物识别或 OTP 校验。
- **Liability Shift 边界**：成功通过 3DS 认证（并记录有效 ECI 指标）的卡交易若发生欺诈类拒付，资金赔付责任通常由商户转移至发卡行；但若交易通过豁免跳过 3DS、3DS 仅返回非认证降级结果、或商户触发卡组织 3DS 过度欺诈监控（如美国境内 Visa Secure Excessive Fraud Program 达 `$75,000` 且 `0.9%`），**责任转移将失效或被暂停**（`stripe-strong-customer-authentication.md`、`stripe-disputes-monitoring-programs.md`）。

#### 3. CIT vs MIT 授权协议（Mandate / PaymentConsent）
- **客户知情与授权条款披露（`stripe-strong-customer-authentication.md`）**：建立 MIT 协议时，结账/绑卡界面必须明确向用户展示：① 授权商户代表其发起单次或系列扣款；② 预期扣款频次（固定周期或不定期）；③ 扣款金额的计算或确定规则。
- **声明意图与后续使用一致**：
  - 仅用于用户主动一键结账（CIT）：配置 `setup_future_usage=on_session` / `next_triggered_by=customer`（减少首单不必要摩擦）；
  - 用于自动续费、用量补扣或分期（MIT）：首单或零元绑卡时**必须**显式声明 `setup_future_usage=off_session` / `SetupIntent(usage=off_session)` 或 Airwallex `payment_consent: { next_triggered_by: 'merchant', merchant_trigger_reason: 'scheduled' | 'unscheduled' | 'installments' }`（分期须附带 `terms_of_use`）。

#### 4. Soft Decline vs Hard Decline 与 `authentication_required` 离会话恢复闭环
发卡行拒绝交易时会返回卡组织原始码（`network_decline_code`）及商户建议码（`advice_code` / Mastercard MAC：`try_again_later`、`confirm_card_data`、`do_not_try_again`，`stripe-declines-card.md`、`stripe-decline-codes.md`）。扣款编排器必须对拒付码实施严格三分流，**严禁对硬拒绝做盲目重试**（否则将触发卡组织过度重试惩罚性费用并拉低整体授权率）：

```mermaid
flowchart TD
    Attempt["发起 Off-Session MIT 扣款 (携带原 Mandate / Consent)"] --> Result{"PSP 授权结果"}
    Result -- "SUCCEEDED" --> Settle["走统一 CAS 收敛入账并标记账单 PAID"]
    Result -- "authentication_required (发卡行要求重新 SCA)" --> KeepPI["保留原 PaymentIntent 状态 (requires_action / requires_payment_method)<br/>禁止新建第二笔 Intent"]
    KeepPI --> Notify["发送站内信 / 邮件召回链接 (含订单标识，禁止暴露 client_secret 于 URL)"]
    Notify --> OnSession["用户登录回到受鉴权结账页，服务端换取原 Intent client_secret"]
    OnSession --> Challenge["前端调起 3DS2 Challenge 完成强认证并收敛"]

    Result -- "Soft Decline (advice: try_again_later)<br/>如 insufficient_funds / issuer_not_available / processing_error" --> RetryPolicy["进入智能催款退避重试 (Dunning Schedule)<br/>遵守卡组织重试频次与总量上限"]
    RetryPolicy -- "仍失败/超限" --> AskUpdate["通知用户更换支付方式"]

    Result -- "Hard Decline (advice: do_not_try_again / confirm_card_data)<br/>如 stolen_card / lost_card / fraudulent / expired_card /<br/>revocation_of_all_authorizations / stop_payment_order" --> Stop["立即终止该支付方式自动重试，标记 Mandate 失效"]
    Stop --> MaskMsg["对高敏安全拒码 (stolen/lost/fraudulent/blacklist)<br/>前端统一降级提示 generic_decline，引导用户换卡"]
```

- **防信息泄露红线（`stripe-decline-codes.md`）**：对于 `stolen_card`、`lost_card`、`fraudulent`、`merchant_blacklist` 等拒码，**绝对禁止**向终端用户透出真实拒绝原因，必须统一呈现为通用拒绝提示（`generic_decline`），防止盗刷团伙借商户结账页探测卡片挂失或风控黑名单状态。

#### 5. Network Tokens（网络令牌）、Card Account Updater 与 Card Fingerprints
- **Network Tokenization（`airwallex-network-tokenization.md`）**：由 Visa / Mastercard 等卡组织签发的、绑定至“特定商户 + 特定持卡人”的 PAN 替代令牌。相比明文 PAN 扣款具备三大收益：① 持卡人换卡、补卡或到期时卡组织后台自动维护令牌映射，显著降低周期订阅非自愿流失（可与 **Card Account Updater (CAU)** 协同生效）；② CIT 交易为每次请求附加动态 Cryptogram 显著提升授权率，且如 Airwallex 在 `number_type = AIRWALLEX_NETWORK_TOKEN` 时可免采 CVC 实现无摩擦一键结账；③ 规避卡组织对未令牌化 CoF 交易加收的附加费（Scheme Fee）。
- **Card Fingerprint 语义与局限（`stripe-radar-lists.md`、`airwallex-network-tokenization.md`）**：
  - 同一 PSP 账户下，相同物理卡号映射到确定性的唯一 `fingerprint` 字符串，可用于去重统计失败率、跨账号识别同卡套利与拉黑欺诈卡；
  - **两大边界必须牢记**：① **跨 PSP 不通用**（各 PSP 采用私有盐值与哈希算法，同一张卡在 Stripe 与 Airwallex 产生的 `fingerprint` 完全不同）；② **移动钱包令牌隔离**（通过 Apple Pay / Google Pay 支付生成的设备主账号 DPAN 指纹通常与底层实体卡的 `fingerprint` 不一致，风控规则不可假定二者相等）。

---

### 2.3 多 PSP 防腐层与区域钱包非对称约束

当业务同时接入多个 PSP（如全球卡收单 + 亚太/欧洲本地钱包）或需要按地域/币种动态路由时，必须将 PSP 协议细节严格封装在 **Payment Rail Anti-Corruption Layer（防腐层）** 之后，防止业务逻辑被单一供应商模型绑架：

#### 1. 核心协议不对称性对比与防腐层标准化契约

| 维度 | Stripe 协议语义 | Airwallex 协议语义 | 防腐层统一内部契约要求 |
| --- | --- | --- | --- |
| **金额表达单位** | **最小货币单位整数（Minor Units）**，如 USD `$9.99` → `999`（注意零小数币种如 JPY `¥100` → `100`） | **ISO 4217 主货币单位十进制数（Major Units）**，如 USD `$9.99` → `9.99`（`airwallex-payment-intents.md`） | 内部账单、账本与领域事件**统一以 `amount_minor`（整数）+ `currency`（ISO 4217 大写）存储与流转**，严禁使用二进制浮点数；仅在 PSP Adapter 出入口按币种小数位数（Exponent）做精确字符串/十进制换算 |
| **幂等键机制** | HTTP Header `Idempotency-Key` | 请求体字段 `request_id`（UUIDv4，`airwallex-payment-intents.md`） | 领域层为每次创建/确认/退款操作生成持久化确定性 `idempotency_key`，由各 Adapter 映射至对应 Header 或 Body 字段 |
| **Off-Session MIT 扣款步骤** | 支持**单步** `POST /v1/payment_intents`（`confirm=true` + `off_session=true` + `payment_method`） | 标准为**显式 2 步流程**：① `POST /payment_intents/create`（带 `customer_id` + `request_id`）；② `POST /payment_intents/{id}/confirm`（带 `triggered_by=merchant`、`payment_method.id`；多协议账户须带 `payment_consent_id`，`airwallex-save-and-reuse-payment-consents.md`） | 防腐层暴露统一异步语义 `InitiateOffSessionCharge(invoice_id, mandate_ref)`；两步 Adapter 必须在 Step 1 返回 `intent_id` 后**先持久化远端 `intent_id` 再执行 Step 2 Confirm**，防止 Step 2 超时丢失远端关联 ID 造成孤儿扣款 |
| **客户与凭据命名空间** | `cus_*`、`pm_*`、`pi_*`、`whsec_*` 绑定于特定 Stripe 账户（或 Connect Account） | `cus_*`、`mtd_*`、`cst_*`、`int_*` 绑定于特定 `account_id` / `org_id` | 所有外部对象引用必须以复合键 **`(provider, provider_account_id, external_id)`** 落库隔离，禁止将裸 ID 当作全局主键或跨主体复用 |
| **Webhook 验签格式** | `Stripe-Signature` 含 `t`（秒）与多个 `v1`，待签串 `"{t}.{raw_body}"` | `x-timestamp`（毫秒）+ `x-signature`，待签串 `"{x-timestamp}{raw_body}"`（**无 `.` 分隔符**） | 各 PSP 独立配置 Webhook 路由与密钥槽位，统一通过 `WebhookVerifier` 接口完成原始字节流验签后转化为内部标准化事件 |

#### 2. 区域电子钱包与移动钱包非对称约束矩阵
不同区域钱包在 MIT 自动代扣能力、限额、会话寿命、退款与拒付规则上存在根本性差异，**严禁将信用卡 MIT 模型硬套到所有钱包上**（数据核验自 `airwallex-alipay-cn.md`、`airwallex-wechat-pay.md`、`airwallex-save-and-reuse-payment-consents.md`）：

| 支付方式 | 单次支付上限与会话超时 | MIT 周期/离会话代扣约束 | 退款与资金池规则 | 拒付（Chargeback）特性 |
| --- | --- | --- | --- | --- |
| **国际卡（Visa / MC）** | 视发卡行额度；3DS 鉴权超时 ≥ 5 分钟 | 支持定额、变额、用量及分期 MIT；受 PSD2 SCA 与卡组织重试规范约束 | 支持原路全额/部分退款；短窗口内可走 Reversal | 完整卡组织拒付流程（120 天窗口、VAMP/ECP 监控） |
| **Alipay CN（支付宝）** | 单次最高 **300,000 CNY**；会话超时 **10 分钟** | 支持经 `PaymentConsent` 签约代扣，但**受监管硬限额严格约束：单笔 ≤ 100 CNY、单日 ≤ 1,000 CNY、单月 ≤ 30,000 CNY** | 支持履约后 **1 年内**全额或部分退款 | 支持争议/拒付流程 |
| **WeChat Pay（微信支付）** | 单次最高 **300,000 CNY**；移动端 H5 超时仅 **5 分钟**（桌面扫码等为 2 小时） | 需额外准入审批，且要求**预定义固定金额与固定扣款周期**（适合定额包月订阅，**不适配**不可预估的浮动按量计费） | 履约后 **1 年内**支持退款；**强资金池限制**：CN 与 HK 微信钱包按独立钱包类型隔离，退款前须在**同钱包类型 + 同交易币种**下已累计 ≥ 退款额的交易池，否则退款失败 | **不支持卡组织式拒付（✗）** |
| **Apple Pay / Google Pay** | 视底层绑定卡与钱包策略 | CIT 需重新 Face ID / Touch ID 授权；MIT 须在初始化时声明 `mode: 'recurring'` 及 `FIXED`/`VARIABLE` 金额模式；Web 端 Apple Pay 须托管域名验证文件 | 遵循底层卡/钱包原路退款规则 | 遵循底层卡组织拒付规则；注意 DPAN 指纹与实体卡不同 |

> **多轨道路由设计原则**：在防腐层引入显式的 **Rail Capability Matrix（能力矩阵）**，按 `(payment_method_type, currency, amount_minor, billing_mode)` 在下单/扣款前静态预检——例如 Alipay CN 单笔超出 100 CNY 的自动续费账单直接降级为“站内发起一次性 CIT 结账链接”而非盲目调用必然失败的 MIT 代扣；WeChat Pay 退款失败时自动识别资金池不足并转入延迟重试/分笔退款工单流。

---

### 2.4 Fail-Closed 支付结算、状态机收敛与 Webhook 安全

#### 1. 单账单单活跃 Intent 不变量与远端身份锁定
- **Single Active Intent per Invoice**：每一张待支付账单/订单在任意时刻**至多只能有一个未进入确定终态的活跃 PaymentIntent**。必须在关系型数据库层使用部分唯一索引（Partial Unique Index）强制落盘：
  ```sql
  CREATE UNIQUE INDEX uq_payment_intents_one_active_per_invoice
      ON billing.payment_intents (invoice_id)
      WHERE status IN ('CREATED', 'REQUIRES_ACTION', 'PROCESSING', 'REQUIRES_CAPTURE', 'UNCERTAIN');
  ```
  当用户刷新结账页、购物车改价或网络重试时，优先复用并更新该活跃 Intent（Stripe `Update PaymentIntent` / Airwallex `Update PaymentIntent` 均明确建议确认前原地更新，`stripe-payment-intents.md`、`airwallex-payment-intents.md`），彻底阻断并发点击或定时任务重叠造成的双重扣款。
- **Pinned Remote Account Identity**：创建支付意图与注册 Webhook 端点时，必须在本地记录其绑定的远端 PSP 商户账户标识（Stripe `account` / `context`、Airwallex `account_id` / `org_id`），在收到 Webhook 或执行主动反查时校验账户标识完全一致，并隔离测试沙箱与生产密钥，防止多实体/多区域账户事件串入错误账本。

#### 2. Webhook 密码学验签、防重放与快响应入队
依据 `stripe-webhooks.md`、`stripe-webhooks-signature.md` 与 `airwallex-webhooks-verification.md`，Webhook 处理必须遵循五条不可妥协的安全铁律：
1. **验签先于任何解析（Raw Body First）**：直接读取原始 HTTP Request Body 字节流参与 HMAC-SHA256 运算；禁止在中间件先做 `JSON.parse` 再 `JSON.stringify`（空格、键顺序与转义差异将导致合法签名全部失败）。
2. **仅信任受签名的密码学字段 + 恒定时间比对**：
   - **Stripe**：解析 `Stripe-Signature` 头（须容忍未知键与乱序，忽略测试用 `v0` 及未签名的 `secret`/`destination`/`payload` 调试字段），构造 `signed_payload = "{t}.{raw_body}"`，用 `whsec_*` 计算 HMAC-SHA256 并以**恒定时间比较（Constant-Time Compare）**匹配全部 `v1`（密钥滚动期 7 天内会同时存在新旧多个 `v1`，任一匹配即通过）。
   - **Airwallex**：取原始字符串 `x-timestamp`（毫秒）直接拼接 `raw_body`（无分隔符），用对应通知 URL 的专属 Secret 计算 HMAC-SHA256 十六进制摘要并与 `x-signature` 恒定时间比对（测试事件注意区分 `client-secret-key` 测试密钥路径，严禁在生产端点信任请求头自带密钥）。
3. **强制时间戳防重放窗口**：签名验证通过后，校验 `|now - timestamp| <= tolerance`（典型 **300 秒 / 5 分钟**，并保障服务器开启 NTP 校时）；**严禁将容差设为 `0`**（Stripe 官方明确警告设为 `0` 会彻底关闭防重放校验）。
4. **快速返回 `200 OK` + 持久化异步消费**：验签并将原始事件以 `UNIQUE (provider, provider_account_id, event_id)` 原子写入本地收件箱后立即返回 `200 OK`（严禁返回 `3xx` 重定向，Stripe 视 `3xx` 为投递失败）；所有耗时账本入账、发信与外部 RPC 交由异步 Worker 执行，避免超时引发 PSP 持续 3 天的重试风暴。同时豁免 Webhook 路由的浏览器 CSRF 校验，并按需在网关层叠加 PSP 官方 Webhook IP 白名单。
5. **不依赖事件顺序与秒级时间戳**：PSP **不保证**事件按产生顺序投递（例如 `invoice.paid` 可能先于 `invoice.created` 到达），且秒级 `created` 时间戳会发生碰撞；禁止以时间戳判新旧，须以事件 ID 去重并结合主动 API 查询拉取权威对象状态。

#### 3. Fail-Closed 结算原则：为什么 404 / 超时 / 超龄永不能证明“未支付”
在真实分布式网络与跨机构清算链路中，以下信号**一律属于“状态不确定（Indeterminate）”而非“确定未支付”**：
- **API 调用超时或连接断开**：请求可能已抵达 PSP 甚至完成卡组织扣款，仅回包在半途丢失；
- **前端 `return_url` 未回调或用户关闭页面**：3DS 挑战或钱包 App 内扣款完全可能在用户关掉浏览器后异步完成（`airwallex-payment-intents.md`、`airwallex-save-and-reuse-payment-consents.md`）；
- **偶发 `404 Not Found` 或缺失 Webhook**：PSP 内部偶发事件生成失败（Stripe 已专门引入 `v2.core.health.event_generation_failure.resolved` 通知不可恢复的丢事件，要求商户主动 `GET /v1/payment_intents/{id}` 拉取状态，`stripe-webhooks-signature.md`）或异步读写副本延迟；
- **单边超过预设等待时长（Age / TTL）**：本地支付单等待超过 30 分钟或 24 小时，仅表明尚未收到终态通知，绝不代表银行端不会延迟入账（例如银行借记 `PENDING` 或风控复核 `PENDING_REVIEW` 可能持续数小时至数天）。

**Fail-Closed 硬规则**：
- 面对超时、未知错误或超龄未决的活跃 Intent，系统必须将其保持在非终态或迁入显式 **`UNCERTAIN / RECONCILING`** 状态，**禁止**本地单方面将其标为 `FAILED` 后自动向用户发起第二笔扣款；
- 只有在满足以下条件之一时才允许释放“单活跃 Intent 锁”并允许重付：① 主动调用 PSP `Retrieve` 确认其已处于确定失败/取消终态（如 `CANCELLED` 或确认已 `Cancel` 成功且无成功 Charge）；② 明确确认需要客户在**同一原 Intent** 上重试支付方式（`requires_payment_method`）或完成动作（`requires_action`）。

#### 4. Webhook + 主动查询（Active Query）统一 CAS 收敛架构

```mermaid
flowchart LR
    WH["PSP Webhook 推送<br/>(HMAC 验签 + 防重放 + Inbox 去重)"] --> Hydrate["权威状态获取<br/>(Thin Event / 状态冲突 / 超龄时主动 Retrieve API)"]
    Poll["定时对账巡检 Worker<br/>(扫描 PROCESSING / REQUIRES_ACTION / UNCERTAIN)"] --> Hydrate
    Health["PSP 健康告警事件<br/>(如 event_generation_failure)"] --> Hydrate

    Hydrate --> Normalizer["防腐层状态归一化<br/>(校验 pinned account_id + 币种 + 金额完全匹配)"]
    Normalizer --> CAS{"数据库单事务 CAS 状态机推进<br/>WHERE id = $1 AND status IN (合法前置态)"}
    CAS -- "CAS 命中：首次跃迁至 SUCCEEDED" --> Ledger["同事务写入财务入账 / 发放权益 / 写入 Outbox"]
    CAS -- "CAS 命中：确认终态 CANCELLED / FAILED" --> Release["记录 decline_code / advice_code，按规则释放锁或触发召回"]
    CAS -- "CAS 0 行受影响 (已终态或重复/乱序旧态)" --> Noop["幂等跳过 (零重复履约，告警核查终态冲突)"]
```

- **金额与币种二次防篡改核对**：在 CAS 跃迁至 `SUCCEEDED` 前，收敛器必须核对远端 PSP 权威快照中的 **`account_id`、`currency`、`amount_received`（实收金额）与本地账单应付金额完全一致**，发现任何不一致立即阻断自动履约并升级为人工财务异常告警。
- **终态不可逆冲突告警**：若本地已记录终态 `CANCELLED`/`FAILED` 却意外收到远端 `SUCCEEDED`（例如延迟异步入账或人工干预解冻），系统**不得静默丢弃**，必须立即落盘异常记录、触发 P1 财务告警并进入自动/人工补偿或原路退款对账流。

---

### 2.5 退款、贷项通知单、拒付（Chargebacks）与反滥用防线

#### 1. 取消、撤销、退款与贷项通知单（Credit Notes）精确区分

| 机制 | 适用阶段与语义 | 财务与工程红线（依据 `stripe-refunds.md`、`stripe-credit-notes.md`） |
| --- | --- | --- |
| **Cancel（取消授权）** | PaymentIntent 尚未完成或处于 `requires_capture`（已预授权未捕获） | 预授权未捕获交易**不可调用 Refund API**，必须调用 `Cancel` 释放冻结额度，无退款费用 |
| **Reversal（原交易撤销）** | 已捕获但尚在清算截点前的短窗口内（通常约 **2 小时内**）发起退款 | 原交易直接从持卡人账单抹除而非新增一条贷记记录；**无 ARN 追踪号**；往往可避免部分网络费用及阻止早期欺诈报告演进 |
| **Refund（原路退款）** | 已结算成功交易的全额或部分退回 | ① 仅能原路退回原支付方式，累计不可超原交易额；② **原交易支付手续费通常不退**；③ 退款是异步状态机（`pending` / `requires_action` / `succeeded` / `failed` / `canceled`），须监听 `refund.updated` / `refund.failed`（如商户余额不足持续 **45 天**或用户关户退票会转 `failed`）；④ **高危防重**：银行借记（ACH / SEPA Direct Debit 等）若在银行同时发起退票争议期间主动退款，易造成**双重退款损失**；⑤ 卡退款到账约 5–10 个工作日，可通过 **ARN / STAN / RRN** 供客户向发卡行查账 |
| **Credit Note（贷项通知单）** | 对已定稿的 `open` 或 `paid` 发票进行合规财务冲减，**保留原发票编号连续性** | ① 累计贷项不可超发票总额，且不可在存在 `pending` PaymentIntent 的 `open` 发票上直接开具；② **开具 Credit Note 不会自动触发打款退款**，对 `paid` 发票必须显式分拆“原路退回 / 记入客户账面余额 / 线外退款”且三者之和等于贷项总额；③ **不会自动恢复**已抵扣的预付赠金/Billing Credit Grants，须按业务规则单独签发新 Grant；④ 启用自动计税时须关联原发票行项目，禁止挂自定义无税率行项目 |

#### 2. 拒付全生命周期、一次性举证规则与卡组织监控红线

```mermaid
stateDiagram-v2
    [*] --> PreDispute: 早期信号
    state PreDispute {
        EFW: Early Fraud Warning (Visa TC40 / MC SAFE)<br/>~40% 演变为正式拒付；超2h普通退款不撤回TC40
        Inquiry: Pre-Dispute Inquiry (Amex / Discover)<br/>未回复极易升级为必败正式拒付 (120天无升级则关闭)
    }
    PreDispute --> ChargebackOpen: 持卡人发起正式拒付 (通常120天内；LPM可达180天)
    [*] --> ChargebackOpen
    ChargebackOpen: needs_response<br/>立即扣回本金 + 不可退争议接收费<br/>禁止在争议打开期走外部普通退款
    ChargebackOpen --> AcceptedLost: 主动接受 (不可逆) 或逾期未答 (7-21天)
    ChargebackOpen --> UnderReview: 一次性提交证据包 (不可追加/修改)<br/>≤4.5MB / MC ≤19页 / 禁外链音视频
    UnderReview --> Won: 发卡行裁决胜诉 (60-75天)<br/>退回本金 (原接收费通常不退)
    UnderReview --> Lost: 发卡行裁决败诉<br/>(极少数场景可走预仲裁或罕见 Late-Win 翻盘)
```

- **高危异常金额与不可抗辩情形（`stripe-disputes-how-it-works.md`）**：
  - **拒付金额可能高于原交易金额**：跨币种交易按拒付发起日实时汇率折算，或发卡行把多期定期订阅合并为单笔总额拒付挂在其中一笔交易上；账本模型绝不可假设 `dispute_amount <= charge_amount` 或单笔交易至多一条拒付记录；
  - **部分退款后遭全额拒付**：举证时必须附上既有部分退款凭证防止双倍赔付；
  - **不可抗辩拒付**：部分本地网络（如 SEPA 境内 Cartes Bancaires）在规则上禁止商户抗辩，创建即直接落 `lost`。
- **强证据与自动化抗辩要点（`stripe-disputes-responding.md`）**：
  - **严格一次性提交**：商户仅有 **7–21 天** 响应窗口，证据一旦提交立即转交发卡行且**不可补充或编辑**；
  - **优先锁定 Visa Compelling Evidence 3.0（CE 3.0）与 3DS2 Liability Shift**：针对 Visa 10.4（无卡欺诈）拒付，提供同一客户此前 ≥ 2 笔超过 120 天且无争议的历史交易及匹配的设备/IP/账户标识，不仅大幅提升胜诉率，还可将该笔 TC40 欺诈从 Visa VAMP 计数中豁免。
- **卡组织监控红线（严防巨额罚款与 VMSS / MATCH 全网拉黑，`stripe-disputes-monitoring-programs.md`）**：

| 监控项目 | 计算口径与关键陷阱 | 核心阈值 | 严重后果与退出条件 |
| --- | --- | --- | --- |
| **Visa VAMP（争议与欺诈）** | 按月统计 `(TC15 全部争议 + TC40 早期欺诈预警) / 当月捕获交易笔数`；**致命陷阱：同一笔欺诈交易同时出现在 TC40 与 TC15 时会被重复计数两次！** 预争议解决方案与 CE 3.0 豁免项不计入 | Non-compliant：`≥ 5 笔` 且 `≥ 0.5%`<br/>Excessive：一般地区 `≥ 1,500 笔` 且 `≥ 1.5%`（CEMEA `≥ 150 笔` / `≥ 2.2%` / `≥ 75,000 USD`） | 按笔/按月罚金、强制整改计划；另对亚太区新商户叠加 **MERP** 早期高风险识别（可触发追回过期交易拒付与 VMSS 名单） |
| **Visa VAMP（测卡枚举监控）** | 统计触达处理器的测卡枚举尝试（含授权成功与失败）占总授权尝试比例 | Excessive：`≥ 300,000 笔` 且 `≥ 20%` | 进入枚举专项监控，要求紧急部署防测卡限流与人机校验 |
| **Mastercard ECP（ECM / HECM）** | 按月统计 `当月拒付笔数 / 上月捕获交易笔数`；**致命陷阱：无论是否胜诉、是否提前退款、是否享有 3DS 责任转移，全部计入拒付率！** | ECM：`100–299 笔` 且 `1.5%–2.99%`<br/>HECM：`≥ 300 笔` 且 `≥ 3%` | 第 2 个月起阶梯罚款（1,000 USD → 最高 200,000 USD/月 + 超 300 笔每笔 5 USD）；须**连续 3 个月**低于阈值方可退出 |
| **Mastercard EFM（过度欺诈）** | 电商月交易 `≥ 1,000 笔`、净欺诈额 `> 50,000 USD`、欺诈率 `> 0.50%` 且 3DS 占比过低（非监管区 `≤ 10%`、监管区 `≤ 50%`） | 同步满足上述四项即触发（澳区更严：15,000 USD / 0.20%） | 最高 100,000 USD/月罚款，优先于 ECP 适用并累计违规月数 |

#### 3. 拒付即时额度回撤与多因独立黑名单（Abuse Defense）
1. **即时未消耗额度回撤（Instant Unspent-Credit Revocation）**：
   - 在消费到 `charge.dispute.created`（正式拒付）或高置信度 `radar.early_fraud_warning.created`（EFW）事件时，支付收敛链路必须**自动、原子地冻结关联账号的高危外放权益并回撤该笔交易尚未消耗的预付额度/配额（Unspent Credits）**，防止盗刷者或恶意拒付者在 60–75 天发卡行裁决期内继续消耗算力或资源；
   - 若后续争议裁决为 `won`（或客户正式撤回并经发卡行确认），再按可审计状态机决定是否恢复对应冻结余额或转人工复核。
   - 对每笔交易同步留存防伪使用审计证据（服务开通时间戳、登录 IP、设备/会话记录、资源消耗摘要、退款与服务条款同意版本号），以便在 7–21 天窗口内一键装配抗辩证据包。
2. **多因独立黑名单治理（Multi-Reason Independent Blocklists）**：
   - 依据 `stripe-radar-lists.md`，结合 PSP 侧值列表（Card Fingerprint、ACH/SEPA Bank Fingerprint、Card BIN、Customer ID、Email、IP）与商户自有风控库构建分层阻断体系；
   - **数据结构必须以 `(entity_type, entity_value, reason_code)` 为独立条目主键**（而非单布尔字段 `is_blocked = true`）：例如同一 `card_fingerprint` 或账号可能同时因 `chargeback_fraud` 与 `card_testing_velocity` 被拉黑；当客服核实并解除其中某一误报原因时，仅撤销该 `reason_code` 对应记录，其余有效阻断原因继续保持生效，杜绝“解封 A 原因时顺带放行 B 欺诈原因”的安全穿孔；
   - **白名单（Allowlist）强制短生命周期**：所有人工豁免/允许名单条目必须设置明确 TTL（参考 Stripe 默认卡指纹 Allowlist 最长 **30 天** 自动过期机制，`stripe-radar-lists.md`），防止临时放行演变为永久风控绕过漏洞。

---

## 3. 工程落地红线与常见误区

1. **红线：严禁让原始 PAN 或 CVV/CVC 经过商户后端 API、网关日志或前端自建表单，并严禁忽视支付页客户端脚本安全**  
   依据 `stripe-pci-security-guide.md`、`pci-ssc-blog-saq-a-updates.html` 与 `pci-ssc-blog-e-skimming-643-1161.html`：任何原始卡数据触达商户服务器都会瞬间击穿 SAQ-A 边界并触发完整 PCI-DSS 审计；即使采用嵌入式 Elements 维持 SAQ-A，仍须满足 2025-03-31 生效的防脚本攻击准入要求（最小化第三方脚本、严格 CSP/SRI 或合规 PSP 书面防护确认、全链路 TLS 1.2+），且绝不可对 3DS iframe 添加 `sandbox` 属性。
2. **红线：严禁把 `off_session` MIT 拒付直接当成普通失败新建 Intent 重试，或对硬拒绝/高敏安全拒码盲目重扣与透出明细**  
   依据 `stripe-strong-customer-authentication.md`、`stripe-save-and-reuse.md`、`stripe-declines-card.md` 与 `stripe-decline-codes.md`：遇到 `authentication_required` 必须保留原 PaymentIntent 召回用户完成 On-Session 3DS2 认证；遇到 `advice_code = do_not_try_again`（如 `stolen_card`、`lost_card`、`revocation_of_all_authorizations`、`stop_payment_order`）必须立即停止自动扣款以规避卡组织罚金，且严禁将 `stolen_card`/`lost_card`/`fraudulent`/`merchant_blacklist` 明细暴露给前端用户。
3. **红线：严禁将单 PSP 假设（最小单位 vs 主单位、单步 MIT、信用卡无单笔限额）泄露至核心业务层**  
   依据 `airwallex-payment-intents.md`、`airwallex-save-and-reuse-payment-consents.md`、`airwallex-alipay-cn.md` 与 `airwallex-wechat-pay.md`：不同 PSP 在金额单位（Stripe 分 vs Airwallex 元）、MIT 步数（单步 vs Create→Confirm 两步）、区域钱包 MIT 限额（Alipay CN 100 CNY/笔、WeChat Pay 固定金额周期与分钱包资金池退款）及卡指纹作用域上高度不对称；核心域必须用最小单位整数金额、能力矩阵预检和 `(provider, provider_account_id, external_id)` 复合键隔离。
4. **红线：严禁把前端跳转回调（`return_url`）、API 超时、偶发 404 或等待超龄当作支付结果权威依据**  
   依据 `stripe-payment-intents.md`、`stripe-webhooks-signature.md`、`airwallex-payment-intents.md` 与 `airwallex-save-and-reuse-payment-consents.md`：客户端回调极易被中途关闭或伪造，网络超时与事件生成故障更不能证明未扣款。必须通过数据库部分唯一索引强制单账单单活跃 Intent，遵循 **Fail-Closed** 原则，经“Webhook 推送 + 主动 Retrieve 查询”统一汇入校验了账户/金额/币种的 CAS 状态机完成履约。
5. **红线：严禁在反序列化 JSON 后再做 Webhook 验签、关闭防重放时间窗或同步阻塞 Webhook 响应**  
   依据 `stripe-webhooks.md`、`stripe-webhooks-signature.md` 与 `airwallex-webhooks-verification.md`：必须读取原始 HTTP Body 字节流执行 HMAC-SHA256 恒定时间比对，丢弃未签名的调试字段与测试方案（`v0`），强制校验时间戳容差（严禁设为 `0`），持久化收件箱后立即返回 `200 OK` 并异步处理，且不依赖事件到达顺序。
6. **红线：严禁在争议打开期走外部普通退款、对未捕获交易调用退款接口，或将 Credit Note 误等同于自动打款退款**  
   依据 `stripe-refunds.md`、`stripe-credit-notes.md` 与 `stripe-disputes-how-it-works.md`：未捕获交易须走 `Cancel`；争议打开期间外部退款通常被阻断或导致银行借记类支付双重赔付；开具 Credit Note 仅调减发票账面金额而不自动触发资金退回且不恢复预付赠金；此外必须监控退款异步 `failed` 事件与单笔多争议/超原额拒付场景。
7. **红线：严禁无视早期欺诈预警（EFW）与预争议问询（Inquiry），或使用单布尔标志位替代多因独立黑名单**  
   依据 `stripe-disputes-how-it-works.md`、`stripe-disputes-monitoring-programs.md` 与 `stripe-radar-lists.md`：忽略 Inquiry 会演变为必败拒付，TC40 欺诈与 TC15 争议在 Visa VAMP 下会被双重计数，Mastercard ECP 无论胜败与否均计入拒付率；系统必须自动化响应拒付/EFW 实现未消耗预付额度即时回撤、装配一次性抗辩证据（含 CE 3.0 历史数据），并以多因独立条目管理封禁列表且为 Allowlist 强制设置短 TTL。

---

## 4. 与相关标准的配合关系

| 相关标准 | 协作方式与分工边界 |
| --- | --- |
| [HTTP 写幂等、UUIDv7 标识符与统一错误契约](../http-idempotency-and-identifiers/README.md) | 为支付意图创建、确认与退款提供全链路写幂等协议基线（`Idempotency-Key` / `request_id` 指纹校验与防重放），并以 UUIDv7 作为本地 PaymentIntent / Invoice / Dispute 事件主键 |
| [CloudEvents、Transactional Outbox 与可靠异步调度](../cloudevents-and-transactional-outbox/README.md) | 承接 Webhook 验签后的 Transactional Inbox 幂等落盘、CAS 结算成功后的 Outbox 领域事件发布（发放权益/开票），以及对账巡检与智能催款重试（Full Jitter + 单活租约 Fencing Token） |
| [PostgreSQL 多租户隔离、连接池与零停机迁移](../postgres-multi-tenancy-and-migrations/README.md) | 落地单账单单活跃 Intent 部分唯一索引、高并发 CAS 行级原子状态跃迁与多租户账本隔离（RLS / `tenant_id`），防止长事务在持有行锁期间调用外部 PSP HTTP API |
| [HTTP 分层限流、严格 CORS 与边缘安全头](../http-rate-limiting-and-cors/README.md) | 协同构建支付页 CSP 安全响应头防护（支撑 PCI-DSS v4.0.1 §6.4.3 / §11.6.1 抗 E-Skimming），并在结账与绑卡入口实施分层限流与反自动化防护，遏制测卡枚举攻击（避免触碰 Visa VAMP Enumeration 监控线） |
| [GDPR 第 17 条被遗忘权与财税留存豁免](../gdpr-data-erasure/README.md) | 协调支付凭证清理与合规留存冲突：账号注销时可撤销/脱敏可复用的 PaymentMethod/PaymentConsent，但已发生的结算账单、Credit Note、退款与拒付审计记录依法受财税与抗辩留存义务豁免，须以假名化而非物理删除处理 |
| [OWASP Web 认证、会话管理与安全速查](../owasp-auth-session/README.md) | 保障 3DS2 离会话召回认证页与支付方式管理页面的强会话鉴权与防 CSRF（同时明确服务端对服务端 Webhook 端点须豁免浏览器 CSRF 令牌而改用 HMAC 签名校验） |

---

## 5. 本地官方原文索引

完整归档元信息（精确字节大小、完整 SHA-256 校验和、官方来源 URL 与抓取说明）见 `./sources/SOURCES.md`。

| 本地文件 | 官方文档名称 | 核心查阅章节与主题 |
| --- | --- | --- |
| `pci-ssc-blog-saq-a-updates.html` | PCI SSC: Important Updates Announced for Merchants Validating to SAQ A | PCI-DSS v4.0.1 SAQ A Rev.1（2025-03-31 生效）：移出 §6.4.3 / §11.6.1 / §12.3.1 条目并新增脚本攻击免疫资格准入准则 |
| `pci-ssc-blog-e-skimming-643-1161.html` | PCI SSC: Payment Page Security and Preventing E-Skimming (§6.4.3 & §11.6.1) | E-Skimming 客户端脚本攻击面、§6.4.3 脚本授权/完整性/清单与 §11.6.1 响应头及脚本篡改监测指引 |
| `eu-2018-389-psd2-sca-rts.html` | Commission Delegated Regulation (EU) 2018/389 (PSD2 SCA RTS) | Chapter II（Art. 4 认证码/5 次锁定/5 分钟超时、Art. 5 动态链接）、Chapter III（Art. 13–18 豁免）与 Annex（TRA 参考欺诈率阈值表） |
| `stripe-pci-security-guide.md` | Stripe: Integration security guide | 低风险令牌化集成、可安全落库范围外卡字段、TLS 1.2+、Stripe.js/Checkout/Link 完整 CSP 指令与 Cross-Origin Isolation 说明 |
| `stripe-strong-customer-authentication.md` | Stripe: Strong Customer Authentication readiness | EEA 适用条件、`setup_future_usage=off_session` / `SetupIntent`、`off_session=true`、MIT 授权条款最小披露要求与 3DS Liability Shift 边界 |
| `stripe-3ds-authentication.md` | Stripe: Authenticate with 3D Secure (EMV 3DS2) | 3DS2（至 2.3.1）无感流与挑战流、状态跃迁、`request_three_d_secure`、标准 iframe 尺寸与**禁止 `sandbox` 属性**红线 |
| `stripe-save-and-reuse.md` | Stripe: Save a customer's payment method without making a payment | SetupIntent 零元绑卡、Off-Session 发起扣款与捕获 `authentication_required` 后用原 Intent `client_secret` 召回认证 |
| `stripe-payment-intents.md` | Stripe: The Payment Intents API | 单购物会话/账单复用与更新原 PaymentIntent、`Idempotency-Key`、`client_secret` 安全要求与 `setup_future_usage` 矩阵 |
| `stripe-declines-how-it-works.md` | Stripe: How declines work | Issuer Declines、Radar/Adaptive Acceptance Blocked Payments 与 Invalid API Calls 三类失败模型与 `outcome` 结构 |
| `stripe-declines-card.md` | Stripe: Card declines | `network_decline_code`、`network_advice_code` / `advice_code`（`try_again_later` / `do_not_try_again` / `confirm_card_data`）与卡指纹去重分析 |
| `stripe-decline-codes.md` | Stripe: Stripe decline codes | 全量卡与本地支付方式拒码表（`authentication_required`、硬拒码与 `stolen_card`/`lost_card`/`fraudulent` 禁止透出明细红线） |
| `stripe-webhooks.md` | Stripe: Receive Stripe events in your webhook endpoint | `Stripe-Signature`（`t` + `.` + Raw Body、多 `v1` 滚动密钥、忽略 `v0` 与调试字段）、5 分钟防重放窗口（禁设 `0`）、不保序声明与快回 2xx |
| `stripe-webhooks-signature.md` | Stripe: Manage webhook endpoints | 断线补拉（`List Events`）、Raw Body 中间件排错、`3xx` 判失败规则与 `v2.core.health.event_generation_failure.resolved` 主动回查恢复 |
| `stripe-refunds.md` | Stripe: Refund and cancel payments | `Cancel` vs `Reversal` vs `Refund`、45 天余额不足失败、银行借记双重退款风险、`requires_action` 状态流与 ARN/STAN 追踪 |
| `stripe-credit-notes.md` | Stripe: Issue credit notes | 已定稿 `open`/`paid` 发票贷项冲减、不自动退款、不恢复 Billing Credit Grants、自动计税行关联约束 |
| `stripe-disputes-how-it-works.md` | Stripe: How disputes work | EFW（TC40/SAFE）、Inquiry（120 天窗口与必败升级）、Chargeback 时效（120d / 7–21d / 60–75d）、不可抗辩拒付、单笔多争议与超原额拒付场景 |
| `stripe-disputes-responding.md` | Stripe: Respond to disputes | 一次性提交证据不可逆约束、4.5 MB / 19 页与禁外链规则、Visa CE 3.0 资格核验与 3DS ECI 责任转移自动填充 |
| `stripe-disputes-monitoring-programs.md` | Stripe: Dispute and fraud card monitoring programs | Visa VAMP（TC15+TC40 重复计数与枚举阈值）、MERP、Visa Secure 3DS 欺诈线与 Mastercard ECP（ECM/HECM）/ EFM 阈值与罚款机制 |
| `stripe-radar-lists.md` | Stripe: Radar Lists | 卡指纹 / ACH / SEPA 指纹列表、欺诈退款自动拉黑联动、每表 50,000 条上限与默认 Allowlist 30 天最长有效期 |
| `airwallex-payment-intents.md` | Airwallex: PaymentIntents | ISO 4217 主货币单位金额、`request_id` 幂等键、`client_secret` 60 分钟有效期不可续期、确认前更新原 Intent 与异步结果监听 |
| `airwallex-save-and-reuse-payment-consents.md` | Airwallex: Save and reuse payment details | `Customer`/`PaymentMethod`/`PaymentConsent`/`PaymentIntent` 模型、零元绑卡、CIT vs 显式两步 MIT（Create → Confirm）与钱包 `mode: 'recurring'` |
| `airwallex-network-tokenization.md` | Airwallex: Network Tokenization | Visa/Mastercard 网络令牌生命周期自动刷新、CIT 动态 Cryptogram、`number_type` 免 CVC 一键结账与卡指纹字段结构 |
| `airwallex-payment-statuses.md` | Airwallex: Payment statuses | `PaymentIntent` 与多次 `PaymentAttempt` 关系及 `REQUIRES_PAYMENT_METHOD` / `REQUIRES_CUSTOMER_ACTION` / `PENDING` / `PENDING_REVIEW` / `SUCCEEDED` / `CANCELLED` 全量状态表 |
| `airwallex-webhooks-verification.md` | Airwallex: Listen for webhook events | `x-timestamp`（毫秒）+ 原始 Body 无分隔符拼接 HMAC-SHA256 验签、`account_id`/`org_id` 归属字段、快速 `200 OK` 与 IP 白名单 |
| `airwallex-alipay-cn.md` | Airwallex: Alipay CN | 单次 300,000 CNY vs **定期代扣 100 CNY/笔、1,000 CNY/日、30,000 CNY/月硬限额**、10 分钟超时与 1 年退款窗口 |
| `airwallex-wechat-pay.md` | Airwallex: WeChat Pay | H5 5 分钟超时、固定金额周期代扣准入要求、无拒付流程与 **CN/HK 同钱包同币种累计余额退款资金池限制** |
| `airwallex-billing-overview.md` | Airwallex: How Airwallex Billing works | Product / Price / Invoice / Subscription / Meter / Rate Card 对象层级与多实体组织统一计费边界 |
| `airwallex-dispute-flow.md` | Airwallex: How card disputes work | 卡组织拒付状态流转及各阶段对收单钱包余额与不可退拒付手续费的财务影响 |
