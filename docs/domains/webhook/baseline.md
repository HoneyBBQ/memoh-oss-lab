# Webhook 2.0 架构基线（纯平台入站回调底座）

- **定位**：Memoh Cloud 2.0 平台底座的**纯平台入站外部回调域（`domains/webhook/`）**——直接装配于统一 `api`（由外层 Envoy Gateway 将回调专属域 `hooks.<root>` 路由至 `/webhooks/v1/{provider}/{route_key}`，内置独立并发信号量隔离保护），专职承接平台自身外部服务商的高可靠低吞吐回调（如 `billing` 的 Stripe / Airwallex / Alipay 支付与拒付事件、`notifications` 的 Resend / AWS SES-SNS / 阿里云邮件退信与投诉事件），**同事务落盘并直接注入 `worker` 的各域隔离 River 队列**（零自研轮询进程、零 `webhook-worker`）。
- **状态**：`Proposed Baseline`（纯平台入站边界、插件化验签注册表、3 张核心表与协议防坑铁律已定为基线；仅留 **1 项载荷留存与加密运维口径（W1）** 待团队评审确认）。
- **术语约定**：项目内统一使用 **团队（`Team` / `team_id`）** 作为客户隔离根单元（本域路由均属平台全局回调，`team_id` 在消费端按业务载荷解析）。本域术语见 [Webhook 术语词典](glossary.md)，全局术语见 [架构术语词典](../../architecture/glossary.md)。
- **关联标准与基线**：[支付通道、SCA 与 PCI 合规](../../standards/payment-rails-sca-and-pci/README.md) · [HTTP 限流与边缘安全](../../standards/http-rate-limiting-and-cors/README.md) · [CloudEvents 与幂等消费](../../standards/cloudevents-and-transactional-outbox/README.md) · [A2 边缘接入层](../../architecture/02-api-gateway-and-edge.md) · [A4 异步队列](../../architecture/04-rpc-events-and-async.md) · [Billing 2.0 基线](../billing/baseline.md)。

---

## 一、严格边界与物理隔离红线

### 1. [平台回调与业务 IM 渠道物理拆分](glossary.md#webhook-channel-physical-split)
| 维度 | **平台入站回调（`domains/webhook/` · 本文范围）** | **Memoh 业务 IM 渠道（`domains/channel/` · 业务团队自治）** |
| --- | --- | --- |
| **承载流量** | 平台自有外部账户：Stripe / Airwallex / Alipay（`billing`）、Resend / AWS SES-SNS / 阿里云退信（`notifications`） | 客户团队自有或商店接入的飞书 / Slack / Telegram / Discord / 企微机器人消息与交互 |
| **吞吐与故障模型** | 低吞吐（秒级数条至数十条）、**金融级零丢失**、需短期原始报文审计与人工重放 | 高突发、大量非触发群聊噪声、强耦合 AI 流式卡片与对话体验 |
| **存储与队列隔离** | 落 `Main DB`（`wh_*` 表前缀按月分区 Inbox）+ 同事务 `river.InsertTx` 直投 `worker` 高优隔离队列（`critical_billing` / `notifications`） | 走业务域独立路径 → 内存滤噪 → `Redis Streams` 削峰 → 本域表唯一键真幂等（由 Go `Store` 表前缀软隔离禁止触碰 `wh_*`，不逐条塞 `river_job`） |
| **共享内容** | 共享 `kernel/` 无状态原语（限体读 Raw Body、CRC32 校验、`kernel/crypto` 信封加密、`kernel/httpclient` SSRF 防护）与主库基础设施，**边缘信号量、缓冲管道、River 队列与 `internal/store/` 表前缀严格隔离** | 同左 |

### 2. 零对外 Outbound 膨胀（YAGNI 原则）
* 当前产品规划**无向团队客户外发自定义事件 Webhook 的需求**，因此 2.0 首发**不建任何 `webhook_outbound_*` 表、不建 `OutboundCatalog`、不部署独立 DMZ `webhook-worker` 进程**；
* **远期扩展约定**：若未来 v2.x 明确需要对外开放客户事件 Webhook，直接按开放标准 **`Standard Webhooks v1`**（固定 `webhook-id` + 每次重试刷新 `webhook-timestamp` + `whsec_` 双密钥轮换 + `410 Gone`/连续失败自动禁用）叠加独立 Egress 隔离的 `--queues=webhook_delivery` 进程增量扩展，复用现有 `kernel/httpclient` Untrusted SSRF 拨号器与 `events.PublishTx` 体系，首发零包袱。

---

## 二、总体架构与 A1 插件化零耦合接入

彻底消灭 1.0 硬编码 `kind ∈ {channel, finance, subscription}`、硬编码内网分发路径以及静态共享头密钥的历史包袱，遵循 [A1 模块边界规范](../../architecture/01-platform-kernel-and-domain-template.md) 显式依赖注入原则：

```mermaid
flowchart LR
    PSP["外部平台\nStripe / Airwallex / Alipay\nResend / AWS SES-SNS"] -->|"HTTPS POST\nhooks.<root>/webhooks/v1/{provider}/{route_key}"| Envoy["Envoy Gateway\nTLS / IP 限流 / 可选白名单"]
    Envoy --> WGW["api · domains/webhook（独立并发信号量 max=64）\n1. io.LimitReader(1MiB+1) 读原始字节\n2. CRC32 预检 -> 负缓存 -> L1/Redis 热缓存\n3. 插件 Verifier 一次验签 + 防重放\n4. 单事务 Dedup + 分区 Inbox + River InsertTx\n5. < 50ms 立刻回 200 / 'success' ACK"]
    WGW -->|"单 PG 事务提交"| PG["Main DB (wh_* 表前缀)\nwh_routes\nwh_inbox_dedup\nwh_inbox_events (按月分区)\nriver_job"]
    PG -->|"critical_billing 队列 (最高优)"| BillW["worker · ee/domains/billing\n幂等消费 + ApplyPaymentReport"]
    PG -->|"notifications 队列"| NotifW["worker · domains/notifications\n退信/投诉抑制名单更新"]
```

### `public/` 暴露的 3 个窄端口（零反向 import `billing` / `notifications`）
1. **`VerifierRegistry`（验签器注册表）**：
   * `webhook` 域内置平台通用验签器（`stripe_v1`、`airwallex_v1`、`alipay_rsa2`、`standard_webhooks_v1`［覆盖 Resend/Svix］、`aws_sns_x509`、`aliyun_dm_rsa` 等），也允许平台域在 `bootstrap` 组装时显式注册专属 `ProviderVerifier`；
   * 统一返回 `VerifyResult{ProviderEventID, EventType, SyncResponse, CustomACK, ForwardHeaders, PayloadSHA256}`；`bootstrap_test.go` 离线单测校验 Verifier 名称唯一且与已登记路由匹配。
2. **`IngressRegistry`（消费队列与处理器注册表）**：
   * 消费域（如 `billing`、`notifications`）在 `RegisterWorkers` 中按开放命名空间 `namespace`（如 `billing.psp`、`notifications.email`）显式登记 `(namespace, targetQueue, HandlerFunc)`；
   * 入站 Handler 落盘 `wh_inbox_events` 时在同一 PG 事务内直接调用 `river.InsertTx` 投递到对应的 `targetQueue`（如 `critical_billing` 独立高优并发池），**无需任何中间轮询中继进程**。
3. **`RouteManager`（管理面路由与密钥轮换窄接口）**：
   * 仅供管理面（`admin.<root>`）与内部运维工具执行路由创建、双密钥平滑轮换、禁用与旧账号过渡期并存（如 Airwallex 停售老 Provider 后仍保留旧路由接收历史退款与拒付回调）。

---

## 三、极简 3 张核心表与端到端可靠性链路

### 1. 数据模型（`Main DB` · `wh_*` 表前缀 · `Pattern A` 根级统一迁移 · `UUIDv7`）

1. **`wh_routes`（平台路由与验签配置表，仅数十行）**：
   * `route_id UUID PK`（UUIDv7）；
   * **[`route_key TEXT UNIQUE NOT NULL`](glossary.md#webhook-self-check-route-key)**：自校验不透明键 `whr_<22B base62><6B crc32>`，公网路径固定为 `https://hooks.<root>/webhooks/v1/{provider}/{route_key}`（不暴露内部 `namespace` 或目标 ID）；
   * `namespace TEXT NOT NULL`（如 `billing.psp`、`notifications.email`）、`provider TEXT NOT NULL`、`provider_account_ref TEXT NOT NULL`（标识具体上游账号/环境，如 `airwallex_jp_prod_v2`）、`verifier_type TEXT NOT NULL`、`target_queue TEXT NOT NULL`；
   * `verification_config_enc BYTEA NOT NULL` + `kms_key_version SMALLINT NOT NULL`（经 `kernel/crypto` AES-256-GCM 信封加密，支持主/备双密钥并存轮换）；
   * `config_version INT NOT NULL DEFAULT 1`（变更即递增，通过 Redis Pub/Sub 秒级驱逐网关热缓存）、`status TEXT CHECK (status IN ('ACTIVE','PAUSED','DISABLED'))`。
2. **[`wh_inbox_dedup`（独立轻量去重索引表）](glossary.md#webhook-partitioned-inbox-dedup)**：
   * `PRIMARY KEY (route_id, dedup_key)`、`event_id UUID NOT NULL`、`received_at TIMESTAMPTZ NOT NULL`；
   * 解决 PostgreSQL 声明式分区表唯一索引必须包含分区键的限制——入库单事务内先执行 `INSERT INTO wh_inbox_dedup ... ON CONFLICT DO NOTHING RETURNING event_id`，冲突即判定幂等重放并立刻回 `200 ACK`（零跨分区全表扫描）；通过周期清理任务移除超 30 天历史去重键。
3. **`wh_inbox_events`（按月声明式分区收件箱 `PARTITION BY RANGE (received_at)`）**：
   * 复合主键 `(received_at, event_id)`、`route_id UUID NOT NULL`、`namespace TEXT NOT NULL`、`provider TEXT NOT NULL`、`provider_account_ref TEXT NOT NULL`；
   * `provider_event_id TEXT NOT NULL`、`event_type TEXT NOT NULL DEFAULT ''`、`payload_sha256 BYTEA NOT NULL`；
   * `headers JSONB NOT NULL`（**严格头白名单**：剥离 `Cookie`/`Authorization`/`Proxy-Authorization`/`X-Forwarded-*`，仅保留 `Content-Type`、Verifier 声明的签名/事件 ID 头与平台生成的 `traceparent`）；
   * `raw_body BYTEA NULL`（保留原始字节供异步消费与短期人工重放；到期后按 `W1` 清空或随月分区 `DROP`，彻底零 `VACUUM` 膨胀）；
   * `received_at TIMESTAMPTZ NOT NULL DEFAULT now()`（**全链路唯一受信任入站时钟真相源**）；
   * `status TEXT CHECK (status IN ('RECEIVED','PROCESSED','IGNORED','DEAD'))`、`attempts INT`、`last_error TEXT`、`processed_at TIMESTAMPTZ`。

### 2. 入站边缘处理与抗放大防线
1. **严格并发反压与限体**：对 `/webhooks/v1/` 路径设独立硬并发信号量（如单 Pod `max=64`，满载立即回 `503 Service Unavailable` + `Retry-After`，确保突发回调绝不挤占主站登录与账务连接池）；读原始字节强制 `io.LimitReader(r.Body, 1MiB+1)`（超限即回 `413`），**严禁在验签前做任何 JSON 反序列化或结构体解析**；
2. **五级抗放大漏斗（复用 A2 边缘原语）**：纳秒级本地校验 `route_key` 格式与 CRC32 → 独立 Miss 负缓存（30–60s）→ 进程内 LRU + Redis 热缓存（Singleflight + `config_version` 校验）→ 查 PG 路由表（未命中/已禁用/`provider` 不匹配统一恒返 `404` 防枚举；DB 瞬时故障回 `503` 触发上游安全重试）；
3. **原子入队秒回 ACK（`< 50ms`）**：验签通过后在**单 PG 事务**完成 `wh_inbox_dedup` + `wh_inbox_events` + `river.InsertTx(target_queue)`，提交成功立即按 Provider 约定返回 ACK（默认 `200 {"ok":true}`；Alipay 返回纯文本 `success`）。

---

## 四、协议实战防坑红线（全部强制覆盖单元测试）

1. **[边缘一次验签，严禁异步 Worker 拿 `time.Now()` 重验时间戳](glossary.md#webhook-once-at-edge-verify)**：
   * 签名校验与 ±5 分钟重放窗口**必须在入站接收当下一次性完成**（或由消费端对照不可变的 `inbox.received_at` 校验）；
   * 严禁在异步 `worker` 里对延迟重试或 DLQ 人工重放的事件拿 `time.Now()` 二次校时，否则任何超过 5 分钟的重试与事故补单都会 100% 误杀。
2. **[两个 `whsec_` 的编码陷阱](glossary.md#webhook-whsec-encoding-trap)**：
   * **Stripe（`stripe_v1`）**：`whsec_...` 整串直接作为 **UTF-8 原始字节** 参与 HMAC-SHA256（签 `<t>.<rawBody>`；遍历全部 `v1=` 支持密钥轮换；忽略不可信调试键）；
   * **Standard Webhooks / Svix / Resend（`standard_webhooks_v1`）**：必须**剥离 `whsec_` 前缀后做 Base64 解码**得到原始密钥字节，再对 `<webhook-id>.<webhook-timestamp>.<rawBody>` 计算 HMAC-SHA256 并比对全部空格分隔的 `v1,<b64>` 签名。
3. **Airwallex 与 Alipay 专项协议约束**：
   * **Airwallex（`airwallex_v1`）**：`x-timestamp` 为**毫秒**，待签原文为 `<x-timestamp><rawBody>`（**中间无 `.` 分隔符**）；生产严格忽略测试事件 `client-secret-key` 头；配合 [Billing 基线](../billing/baseline.md) 周期 `webhook_endpoint_drift` 巡检防订阅事件漏配；
   * **Alipay（`alipay_rsa2`）**：对 `application/x-www-form-urlencoded` 表单参数**同时剔除 `sign`、`sign_type` 及空值参数**，剩余 Key 按 ASCII 升序拼 `k=v&...`（取 URL 解码后原值，严禁二次编码）验 `RSA2`；入库成功后必须返回无引号、无换行的纯文本小写 **`success`**。
4. **[AWS SES 经 SNS 回调的证书 SSRF 防护](glossary.md#webhook-sns-cert-ssrf)**：
   * 处理 `x-amz-sns-message-type: SubscriptionConfirmation` 与 `Notification` 时，拉取 `SigningCertURL` 前必须硬校验：`https://` 协议、Host 严格匹配 `^sns\.[a-z0-9-]+\.amazonaws\.com$`、路径以 `.pem` 结尾，经 `kernel/httpclient` Untrusted 客户端拉取并缓存校验证书后，再由受控异步作业确认 `SubscribeURL`，杜绝伪造证书 URL 触发内网 SSRF。
5. **[忽略事件强制可观测与人工 DLQ 重放](glossary.md#webhook-ignored-event-alert)**：
   * 消费域 Handler 遇到未识别或显式忽略的 `event_type` 时，**必须**输出 `WARN` 级宽事件日志并递增低基数指标 `webhook_inbound_ignored_total{namespace, provider}`（严禁将高基数 `route_key` 或 `team_id` 放进指标 Label），彻底根绝事件名漂移静默丢单；
   * `DEAD` 事件保留完整上下文与原始报文，通过管理面（`admin.<root>`）提供幂等单条/批量重放接口（记录职员审计流）。

---

## 五、留给团队评审确认的运维口径（W1）

本域架构与协议不变量已高度收敛，仅留 **1 项存储合规口径** 交由团队评审确认：

| 编号 | 待拍板议题 | 备选方案与核心权衡 | 倾向与讨论要点 |
| --- | --- | --- | --- |
| **W1** | **入站原始载荷（`raw_body`）的留存周期与行级加密粒度？** | **A. 短周期自动擦除 + 磁盘加密 + 极窄角色隔离**：`PROCESSED`/`IGNORED` 的 `raw_body` 满 7 天自动置 `NULL`（元数据随 30 天月分区 `DROP`），`DEAD` 留 30 天供人工排障重放；仅路由验签密钥走 `kernel/crypto` KMS 信封加密（法定支付凭证由 `billing` 独立落 `terminal_payment_proof` 与复式账本）<br>**B. 对 `raw_body` 额外强制行级 KMS 信封加密 + 可配 30–90 天留存**：防止 DB 快照或只读误泄原始报文中的客户邮箱/账单字段，但增加每次入站与消费的加解密开销 | 偏向 **A（7 天清空原文 + 30 天整分区删除 + 极窄角色访问）**，运维极简零膨胀；若后续合规审计明确要求防 DBA 读原文，再按需切 **B** |
