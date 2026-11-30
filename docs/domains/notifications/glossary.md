# Notifications 领域术语词典（Notifications Glossary）

> **归属范围**：仅收录 **平台通知与收件箱域（`domains/notifications/`）** 专属术语；全局工程术语见 [全局架构术语词典](../../architecture/glossary.md)，退信回调验签见 [Webhook 术语词典](../webhook/glossary.md)，跨处引用直接走锚点链接，绝不重复拷贝。  
> 每条固定三段：**一句话人话** / **例子或反例** / **延伸阅读**。

---

<a id="notif-stream-isolation"></a>
### 三流发信身份隔离（Stream & Subdomain Isolation）
- **一句话人话**：把「登录验证码/安全告警（`auth.<root>`）」、「法定账单发票/催缴（`notify.<root>`）」和「可退订产品/额度提醒」拆成独立发信流与子域，配不同队列与信誉池。
- **反例**：如果所有邮件混用同一个发信身份和队列，某天批量发送额度提醒触发部分用户点“举报垃圾邮件”或队列排队，会直接连累新用户收不到 6 位登录验证码。
- **延伸阅读**：[Notifications 2.0 架构基线](baseline.md)

<a id="notif-rfc8058-unsubscribe"></a>
### RFC 8058 一键免登录退订（One-Click Unsubscribe）
- **一句话人话**：在非强制运营/提醒类邮件头里注入标准 `List-Unsubscribe` + `List-Unsubscribe-Post: List-Unsubscribe=One-Click`（附带 HMAC 签名令牌），让 Gmail / Apple Mail 用户点客户端顶部的“退订”按钮就能后台发一个免登录 POST 请求秒级退订。
- **原因**：Gmail 与 Yahoo 自 2024 起将此列为硬性发信门槛；提供丝滑的一键退订能避免用户因找不到退订入口而直接点“举报垃圾邮件”打崩域名信誉。
- **延伸阅读**：[Notifications 2.0 架构基线](baseline.md)

<a id="notif-hmac-suppression"></a>
### 不可逆 HMAC 退信抑制表（Zero-PII Suppression List）
- **一句话人话**：当某邮箱发生硬退信（地址不存在）或垃圾投诉时，不存明文邮箱，而是把 `HMAC-SHA256(pepper, email)` 存进永久抑制表拦截后续发信。
- **好处**：一箭双雕——既能在用户按 GDPR 注销擦除全部明文个人信息后做到**零明文 PII 残留**，又能继续拦截向历史死信箱重复发信，保护平台发信域名不被云邮厂商封禁。
- **延伸阅读**：[Notifications 2.0 架构基线](baseline.md) · [GDPR 数据擦除标准](../../standards/gdpr-data-erasure/README.md)

<a id="notif-atomic-cooldown"></a>
### 单 SQL 原子冷却防风暴（Atomic Notification Cooldown）
- **一句话人话**：利用 PostgreSQL 单条带 `WHERE expires_at <= now()` 条件的 `INSERT ... ON CONFLICT DO UPDATE RETURNING` 语句，在零分布式锁的前提下给同类提醒设冷却期（例如“每账期每团队最多发 1 封额度剩余 20% 预警”）。
- **反例**：团队并发跑 100 个 Agent 在同一秒撞上额度 80% 阈值，如果没有原子冷却窗，团队 Owner 邮箱瞬间会被连塞 100 封一模一样的预警邮件。
- **延伸阅读**：[Notifications 2.0 架构基线](baseline.md)

<a id="notif-otp-constant-time-enqueue"></a>
### 同事务恒定耗时入队防枚举
- **一句话人话**：发登录验证码时，API 接口绝不同步等待外部邮件服务商返回（耗时数百毫秒），而是与写验证码哈希在同一个数据库事务里极速入队 `notifications_critical` 后恒定 `< 5ms` 返回。
- **反例**：如果注册过的邮箱在接口里同步调第三方发信花 `500ms`，而未注册或退信抑制的邮箱 `5ms` 就直接返回，攻击者靠测接口耗时就能把全站注册邮箱名单扫出来。
- **延伸阅读**：[Notifications 2.0 架构基线](baseline.md) · [IAM 2.0 基线](../iam/baseline.md)

<a id="notif-three-tier-ui-prompts"></a>
### 三层前端提示防扇出写放大
- **一句话人话**：把前端提示按生命周期拆成三层——① 全站维护公告放 1 张缓存小表、② 欠费/软锁粘性横幅直接读团队实时状态、③ 只有个人/团队历史事件才写进 `notif_inbox_items` 站内信表。
- **反例**：发一条“今晚 2 点系统维护”全站公告时，如果往 20 万用户的站内信表里循环插入 20 万行，不仅造成瞬间写放大风暴，维护结束后还得再全表批量更新撤回。
- **延伸阅读**：[Notifications 2.0 架构基线](baseline.md)
