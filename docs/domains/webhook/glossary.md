# Webhook 领域术语词典（Webhook Glossary）

> **归属范围**：仅收录 **平台入站回调域（`domains/webhook/`）** 专属术语；全局工程术语见 [全局架构术语词典](../../architecture/glossary.md)（含 [五级抗放大漏斗](../../architecture/glossary.md#singleflight-cold-read)、[宽事件日志](../../architecture/glossary.md#wide-event-logging)），支付术语见 [Billing 术语词典](../billing/glossary.md)，跨处引用直接走锚点链接，绝不重复拷贝。  
> 每条固定三段：**一句话人话** / **例子或反例** / **延伸阅读**。

---

<a id="webhook-channel-physical-split"></a>
### 平台回调与业务 IM 渠道链路隔离
- **一句话人话**：把“给平台自己收钱、收邮件退信”的低吞吐金融级回调（`hooks.<root>` 独立并发信号量 `max=64` → `Main DB` `wh_*` 分区 Inbox → `critical_billing`/`notifications` 高优 River 队列）和“客户团队的飞书/Slack/Telegram 机器人聊天”（独立边缘前缀 → `Redis Streams` 削峰缓冲 → `channel` 域表与独立业务队列）从边缘信号量、缓冲管道、队列到 Go `Store` 表前缀严格切开。
- **反例**：如果两者混用同一套入站路由、同一张收件箱表和同一个 FIFO 队列，某个客户的 Telegram/飞书大群被刷屏打爆时，就会直接把 Stripe / Airwallex 支付成功回调挤超时甚至延误入账。
- **延伸阅读**：[Webhook 2.0 架构基线](baseline.md) · [A2 边缘接入层](../../architecture/02-api-gateway-and-edge.md)

<a id="webhook-self-check-route-key"></a>
### 自校验路由键（`whr_` Route Key）
- **一句话人话**：回调 URL 中的路由标识（如 `whr_<22B><6B crc32>`）自带前缀与 CRC32 校验码，公网恶意扫描随机路径时网关几十纳秒在本地就能算出校验不通过并直接回恒定 `404`，完全不回源查 Redis 和 PostgreSQL。
- **例子**：类似 API Key 的本地零回源预检；并且 URL 不再暴露内部 `namespace`（如 `billing`），减少攻击面探测信息。
- **延伸阅读**：[Webhook 2.0 架构基线](baseline.md) · [IAM 词典 · 本地零回源预检](../iam/glossary.md#local-precheck)

<a id="webhook-partitioned-inbox-dedup"></a>
### 按月分区 Inbox 与独立去重索引表
- **一句话人话**：PostgreSQL 声明式按月分区表要求唯一索引必须包含分区时间列，因此把“跨月去重”抽到一张极轻的 `wh_inbox_dedup(route_id, dedup_key)` 表里，而承载原始报文的大表 `wh_inbox_events` 按月直接整分区 `DROP` 回收空间。
- **好处**：既有 `ON CONFLICT DO NOTHING` 的强原子去重，又彻底避免了在大表上执行百万行 `DELETE` 引起的 `VACUUM` 膨胀与 I/O 抖动。
- **延伸阅读**：[Webhook 2.0 架构基线](baseline.md) · [A3 数据层规范](../../architecture/03-team-isolation-and-data-layer.md)

<a id="webhook-once-at-edge-verify"></a>
### 边缘一次验签与受信任 `received_at`
- **一句话人话**：第三方回调的加密签名和 ±5 分钟防重放窗口，只在入站接收请求的当下校验一次，并把入库时刻 `received_at` 固化下来；之后异步 Worker 重试或隔天人工 DLQ 重放时，严禁再拿当前系统时间 `time.Now()` 重验签名时间戳。
- **反例**：若下游异步 Worker 拿 `time.Now()` 检查 5 分钟防重放窗口，只要一次重试延迟超过 5 分钟或事后人工重放补单，所有合法支付回调都会被全部拒收导致漏入账。
- **延伸阅读**：[Webhook 2.0 架构基线](baseline.md) · [Billing 2.0 基线](../billing/baseline.md)

<a id="webhook-whsec-encoding-trap"></a>
### 双 `whsec_` 密钥编码陷阱
- **一句话人话**：虽然 Stripe 与 Standard Webhooks（Svix / Resend）都以 `whsec_` 开头给 Webhook 签名密钥命名，但算法解码规则完全不同——Stripe 把整串 `whsec_...` 当普通 UTF-8 字节直接做 HMAC，而 Standard Webhooks 必须先去掉 `whsec_` 再做 Base64 解码得到真正密钥字节。
- **反例**：照抄 Stripe 的写法去验 Resend 退信回调（或反过来），会让 100% 的合法请求全部报 `401` 验签失败。
- **延伸阅读**：[Webhook 2.0 架构基线](baseline.md)

<a id="webhook-sns-cert-ssrf"></a>
### SNS `SigningCertURL` 证书 SSRF 防护
- **一句话人话**：AWS SES 通过 SNS 推送邮件退信回调时，报文里自带一个签名证书下载地址 `SigningCertURL`；服务器下载该证书验签前，必须严格校验它是 `https://` 且域名确实属于 `sns.<region>.amazonaws.com` 下的 `.pem` 文件。
- **反例**：如果盲目 `http.Get(msg.SigningCertURL)`，攻击者伪造一条指向内网元数据 `http://169.254.169.254/...` 或内网服务的 JSON 就能诱使回调网关发起 SSRF 探测。
- **延伸阅读**：[Webhook 2.0 架构基线](baseline.md)

<a id="webhook-ignored-event-alert"></a>
### 忽略事件强制可观测告警
- **一句话人话**：当消费域收到一条合法验签、但代码里未识别或被分支忽略的 `event_type` 时，绝不允许静默返回 `200` 吞掉，必须强制打印一条 `WARN` 级结构化宽事件日志并增加低基数指标 `webhook_inbound_ignored_total`。
- **反例**：第三方支付商上线新版事件名或配置多勾选了事件后，如果代码里 `default: return nil` 静默忽略，可能连续 7 天漏掉续费或拒付回调而无人察觉。
- **延伸阅读**：[Webhook 2.0 架构基线](baseline.md) · [A5 可观测性与宽事件](../../architecture/05-observability-errors-and-guardrails.md)
