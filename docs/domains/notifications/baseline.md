# Notifications 2.0 架构基线（轻量原生通知与站内信底座）

- **定位**：Memoh Cloud 2.0 平台底座的通知与收件箱核心域（`domains/notifications/`），直接装配于统一 `api` 与 `worker`（**零新增进程、零外部重型编排中间件**），统一承接 `iam`、`billing`、`webhook` 等域的邮件、个人站内信与内部值班告警触达。
- **状态**：`Proposed Baseline`（原生轻量架构、三大首发通道、5 张核心表、送达率合规与防风暴/防枚举红线已定为基线；剩余 **3 项轻量选型（N1–N3）** 留给团队评审拍板）。
- **术语约定**：项目内统一使用 **团队（`Team` / `team_id`）** 作为团队级通知与偏好的作用域单元。本域术语见 [Notifications 术语词典](glossary.md)，全局术语见 [架构术语词典](../../architecture/glossary.md)。
- **关联标准与基线**：[GDPR 数据擦除标准](../../standards/gdpr-data-erasure/README.md) · [CloudEvents 与幂等消费](../../standards/cloudevents-and-transactional-outbox/README.md) · [A4 异步队列](../../architecture/04-rpc-events-and-async.md) · [A5 CI 护栏 #4](../../architecture/05-observability-errors-and-guardrails.md) · [IAM 2.0 基线](../iam/baseline.md) · [Billing 2.0 基线](../billing/baseline.md) · [Webhook 2.0 基线](../webhook/baseline.md)。

---

## 一、架构定位与瘦身原则（为什么不引 Novu / 不做动态规则 CMS）

1. **原生单栈极简实现（~600 行核心代码）**：不引入自托管 Novu（需额外维护 4 个 Node.js 容器 + MongoDB）或第三方商业编排 SaaS，直接复用既有 **Go 1.27 + PostgreSQL 18 + River + `//go:embed`**，天然获得同事务 `river.InsertTx` 防丢保证。
2. **彻底废除 1.0 动态规则引擎与后台改模板 CMS**：平台控制面通知（登录 OTP、安全变更告警、发票收据、72h 催缴、软锁、团队邀请等）总数仅 ~15–20 种，全部固化为 **Git 版本化强类型 Go 结构体 + 编译期嵌入模板**，消除多环境模板漂移与线上语法事故。
3. **[三层前端提示形态严格解耦（防扇出写放大）](glossary.md#notif-three-tier-ui-prompts)**：
   * **全站维护/发版公告横幅**：全库仅 0–3 条活跃记录，单表读缓存输出（见 `N3`），**严禁向十万用户站内信表扇出插行**；
   * **强业务状态粘性顶栏**（如 `PAST_DUE`、`SOFT_LOCKED`、`DISPUTE_FROZEN`）：由前端直接读取 `iam`/`billing` 实时状态投影，状态恢复即刻消失，不靠站内信驱动；
   * **个人事件型站内信（`notif_inbox_items`）**：仅承接账单出单、扣款失败、额度预警、成员变动等可回溯事件。

```mermaid
flowchart LR
    subgraph Producers["上游触发源（Main DB）"]
        IAM["domains/iam\nOTP / 安全告警 / 邀请 / 删队"]
        BILL["domains/billing\n催缴 / 软锁 / 发票 / 拒付 / Break-Glass"]
        WH["domains/webhook\n邮件退信与投诉回执"]
    end

    subgraph Queues["River 物理隔离双队列（worker）"]
        QC["notifications_critical\n独立并发池 · <1s 触达 · 过期即弃"]
        QD["notifications_default\n常规通知 / 站内信 / 退信回执"]
    end

    subgraph Core["domains/notifications"]
        Router["收件人解析 · 偏好裁决\nHMAC 抑制名单 · Cooldown 防风暴\n预编译多语言模板渲染"]
    end

    subgraph Channels["三大首发触达通道（预留远期 SMSProvider 接口）"]
        C1["1. EmailProvider\nProd: Resend / Postmark / SES\nLocal: Mailpit (SMTP)"]
        C2["2. In-App Inbox\nnotif_inbox_items (90d 月分区)\n轻量轮询未读角标"]
        C3["3. OpsAlertProvider\nSlack / 飞书签名机器人 / PagerDuty\n(经 kernel/httpclient)"]
    end

    IAM -->|"EnqueueCriticalTx"| QC
    BILL -->|"Break-Glass / 紧急止损"| QC
    IAM -.->|"events.PublishTx"| QD
    BILL -.->|"events.PublishTx"| QD
    WH -->|"IngressRegistry (notifications.email)"| QD

    QC --> Router
    QD --> Router
    Router --> C1 & C2 & C3
```

---

## 二、三大首发触达通道规范（及远期扩展预留）

### 1. Email 通道：[三流发信身份隔离](glossary.md#notif-stream-isolation)与送达率合规
为防止账单催缴或提醒邮件的偶发投诉拖慢登录验证码，按用途切分三条独立发信流（对应服务商独立 Message Stream / Configuration Set 与子域）：

| 流名称（`Stream`） | 发件域示例 | 承载内容 | 退订头策略 | River 队列 |
| --- | --- | --- | --- | --- |
| **`critical_auth`** | `no-reply@auth.<root>` | 6 位 OTP、Passkey/MFA/改绑邮箱安全告警、职员 Break-Glass | **禁止携带**（纯安全事务） | `notifications_critical` |
| **`transactional_billing`** | `billing@notify.<root>` | 发票/收据、退款确认、`PAST_DUE` 催缴、`SOFT_LOCKED`、拒付通知 | **禁止携带**（法定履约通知） | `notifications_default` (P1) |
| **`operational_digest`** | `updates@notify.<root>` | 团队邀请、Waitlist 通过、额度 `80%` 预警、可选动态 | **强制携带 [RFC 8058 一键退订头](glossary.md#notif-rfc8058-unsubscribe)** | `notifications_default` (P2) |

* **Gmail / Yahoo / Microsoft 硬性合规基线**：
  1. 强制配置 **SPF + DKIM（≥2048-bit）+ DMARC（起步 `p=quarantine`，稳定后 `p=reject`）** 对齐；
  2. 对 `operational_digest` 自动注入 `List-Unsubscribe: <https://<app>/webhooks/v1/unsubscribe/{hmac_token}>` 与 `List-Unsubscribe-Post: List-Unsubscribe=One-Click`，通过 `httpkit` 受控边缘端点暴露免登录一键退订 `POST` 入口并秒级落库；
  3. 垃圾投诉率 `>= 0.08%`（封禁红线 `0.3%`）或硬退信率 `>= 2%` 自动触发内部值班告警；全量市场营销群发不走平台 OLTP 库。
* **本地与远期扩展**：本地 `core` Profile 通过标准 `smtp` 直连 Docker **`Mailpit`**；`EmailProvider` 保持纯无状态接口（远期若考虑扩展上海站点，仅需配阿里云 DirectMail `SingleSendMail` 即可直接复用同一套本地预编译 HTML 模板，手机验证码同理按需扩展带 `(sign_name, template_code)` 的 `SMSProvider` 插件，2.0 首发均不引入）。

### 2. In-App Inbox（个人站内信收件箱 · 零独立 WebSocket 服务）
* **按权限精准落个人行**：团队级通知（如账单逾期、发票出单）在消费时通过 `iam` 只读窄接口解析该团队具有对应权限的活跃成员（如持 `billing:write` 的 `OWNER`/`ADMIN`，通常 1–5 人，设单队扇出硬上限 50 人）直接写入 `notif_inbox_items`，使未读计数、`mark-read`、`mark-all-read` 全部为单表索引毫秒级操作，免除“广播表 `LEFT JOIN` 已读表”的分页性能损耗。
* **克制实时性**：**绝不为铃铛红点单独维护一套通知 WebSocket 服务**；前端采用页面切回 `visibilitychange` + 60s 轻量轮询 `GetUnreadCount` Unary RPC（响应仅数十字节）。

### 3. Internal Staff / Ops Webhook（内部值班与安全告警 · `< 80` 行）
* 经 `kernel/httpclient` 直推配置的内部值班群 Webhook（Slack / 飞书签名机器人 / PagerDuty Events API v2），与 Memoh 业务 `channel` 零耦合；
* **强制覆盖三类高危事件**：① [Billing `DualApprovalGate` Break-Glass 紧急自批告警](../billing/baseline.md)（点对点职员告警**硬性过滤操作者本人 `staff_id != actor_id`**，并同步强推独立安全审计群）；② `billing.dispute.opened.v1` 拒付止损与 `webhook` DLQ / 端点漂移告警；③ 本域退信/投诉率越界告警。

---

## 三、PostgreSQL 18 核心表模型与防坑闭环

### 1. 极简 5 张核心表（`Main DB` · `notif_*` 表前缀）
1. **`notif_deliveries`（外发投递流水表 · 按月分区 `PARTITION BY RANGE (created_at)`，保留 90 天）**：
   * 复合主键 `(created_at, delivery_id)`；配合轻量 30 天去重索引表 `notif_delivery_dedup(dedup_key PK, delivery_id, created_at)` 保证单业务事件绝对零重复外发；
   * **敏感内容零落库**：仅存 `recipient_hmac`、掩码地址 `recipient_masked`（如 `b***@acme.com`）、`template_id`、脱敏 `template_meta JSONB`、`provider_message_id` 与状态（`QUEUED`/`SENT`/`DELIVERED`/`SUPPRESSED`/`BOUNCED`/`COMPLAINED`/`FAILED`），**严禁将含 OTP 明文的渲染后 HTML 存入数据库**。
2. **`notif_inbox_items`（个人站内信表 · 按月分区，保留 90 天）**：
   * 主键 `(created_at, item_id)`、`recipient_user_id`、`team_id NULL`、`category`（`SECURITY`/`BILLING`/`TEAM`/`SYSTEM`）、`severity`、`title`、`body`、**`action_path`（仅允许站内相对路径如 `/billing/invoices/inv_xxx`，严禁存外部 URL 防钓鱼跳转）**、`read_at`、`archived_at`；带未读部分索引。
3. **`notif_preferences`（用户 × 可选团队通知偏好表）**：
   * 主键 `(user_id, team_scope, category)`；**硬不变量**：`SECURITY`（OTP/登录与凭据变更告警）与法定 `BILLING_MANDATORY`（发票、退款、催缴停服）在代码层强制旁路此表，不允许关闭。
4. **[`notif_suppressions`（不可逆 HMAC 退信与投诉抑制表）](glossary.md#notif-hmac-suppression)**：
   * **主键 `recipient_hmac BYTEA PRIMARY KEY`**（`HMAC-SHA256(suppression_pepper, 'email:' || lower(trim(email)))`）——即使用户行使 GDPR 第 17 条注销擦除全部明文 PII，仍能凭不可逆 HMAC 永久拦截向历史硬退信/投诉死信箱发信以保护发信域信誉，且**零明文邮箱残留**；
   * 经 [`domains/webhook` `IngressRegistry`](../webhook/baseline.md) 消费回执：`Soft Bounce` 走退避重试不入表；`Spam Complaint` 永久拦截 `operational_digest` 但放行本人主动发起的 `critical_auth`（防误点举报永久锁死账号）；`Hard Bounce` 拦截全流，满 14 天后若用户主动修改或发起高意图登录验证，允许每 24h 最多 1 次探测解封。
5. **[`notif_cooldowns`（防告警风暴原子冷却表）](glossary.md#notif-atomic-cooldown)**：
   * 主键 `cooldown_key TEXT`（如 `team:<team_id>:credit_low_80pct:<cycle_id>`）；通过单条无锁条件 Upsert `INSERT ... ON CONFLICT (cooldown_key) DO UPDATE SET ... WHERE notif_cooldowns.expires_at <= now() RETURNING cooldown_key` 原子裁决，确保并发 1,000 次扣费触线只发 1 封预警邮件。

### 2. [OTP 同事务恒定耗时入队（防侧信道账号枚举）](glossary.md#notif-otp-constant-time-enqueue)
* 登录/验证接口绝不在 HTTP Handler 内同步阻塞调用外部邮件服务商（否则已注册邮箱耗时 `500ms`、未命中或被抑制邮箱耗时 `5ms`，直接暴露全站注册邮箱枚举侧信道）；
* 统一由 `iam` 在写事务内调窄接口 `EnqueueCriticalTx` 写入独立高优队列 `notifications_critical` 后恒定 `< 5ms` 返回；Worker 消费时强校验 `now() < args.ExpiresAt`，过期验证码直接丢弃绝不迟到补发。

### 3. 团队账单收件人合并规则
* 消费 `billing.*` 账务事件时，自动取 **「团队内持 `billing:write` 权限的活跃成员邮箱」$\cup$「`team_billing_profiles.billing_email`」** 归一化去重后投递，确保企业财务公共邮箱与团队 Owner 均不漏收发票与 72h 催缴提醒。

---

## 四、预编译多语言模板安全防线与 CI 护栏 #4

1. **双格式输出与安全清洗**：
   * 每张模板绑定唯一强类型 Go 参数结构体，同时渲染 `multipart/alternative`（`text/plain` + 内联 CSS `text/html`）；
   * HTML 强制走标准库 `html/template` 自动转义；邮件头（`Subject` / 显示名）强制剥离 `\r`、`\n` 防头注入；嵌入邀请/团队通知的用户可控名称（如 `TeamName`、`InviterName`）强制打断/剥离 `http://`、`https://` 与域名样式文本（防止恶意注册名为网址的团队借官方域名群发钓鱼邮件）。
2. **咬合 [A5 护栏 #4（枚举与多语言全覆盖门禁）](../../architecture/05-observability-errors-and-guardrails.md)**：
   * `go test ./domains/notifications/...` 遍历 `AllTemplates × {zh-CN, en-US}` 与全部 `billing.PastDueReason` / 安全告警枚举，开启 `missingkey=error` 断言零缺键、零残留占位符，且渲染后 HTML 体积 **`< 90 KB`**（远离 Gmail `102 KB` 截断阈值）。

---

## 五、留给团队评审拍板的 Notifications 决策清单（N1 ~ N3）

| 编号 | 待拍板议题 | 备选方案与核心权衡 | 倾向与讨论要点 |
| --- | --- | --- | --- |
| **N1** | **2.0 首发全球区邮件上游服务商选型？** | **A. `Resend` 或 `Postmark`**：开发者体验极佳、原生支持 `Idempotency-Key`、独立交易发信流隔离与开箱即用的退信 Webhook（`Standard Webhooks v1`）<br>**B. `AWS SES v2`**：大发信量单价最低（约 `$0.10/千封`），需配套配置 SNS 退信主题与申请生产出沙盒（Production Access） | 底层由无状态 `EmailProvider` 接口屏蔽，切换仅改配置；起步阶段 **A（Resend/Postmark）** 接入最快、送达率隔离省心，规模化后可随时切或混用 **B** |
| **N2** | **响应式邮件 HTML 模板的源码维护方式（运行期均为 Go `//go:embed` 零 Node）？** | **A. 纯 Go `html/template`（1 套共享响应式基础骨架 + ~15 张简洁内容卡片 + `text/template`）**：零前端编译步骤，后端改结构体字段即改模板<br>**B. 构建期 `MJML` 或 `React Email`（在 `web/` 经 `make gen` 离线编译为 `.html.tmpl` 提交入库，`make check` 校验零 diff）**：复杂视觉排版体验好，多一步离线生成链 | 平台 ~15 张事务邮件版式高度统一，偏向 **A（纯 Go 共享单套骨架最轻）**；若设计团队要求高定制邮件视觉选 **B** |
| **N3** | **全站维护/发版公告横幅（`site_announcements`）的目录归属（联动 [A6 · M4](../../architecture/06-runtime-ha-security-and-devex.md)）？** | **A. 收口进 `domains/notifications/` 独立子包**（少维护 1 个仅 1 张表的顶层迷你域，保持 1 张小表读缓存输出）<br>**B. 保持独立顶层叶节点 `domains/siteops/`**（与用户级通知目录完全分开） | 无论选 A 或 B，运行期均保持「1 张小表读缓存、绝不扇出写站内信」；偏向 **A** 减少顶层目录碎片 |
