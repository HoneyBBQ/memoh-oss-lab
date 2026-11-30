# A4 · 内部 RPC、领域事件与异步作业

- **定位**：定义 Memoh Cloud 2.0 跨领域通信的三种标准原语边界、内外统一的 `ConnectRPC v2` 协议契约（`common.v1.method_auth` 完全中介注解、`common.v1.ErrorDetail` 错误保真与 K8s 负载均衡/滚动升级护栏）、River 统一事务型作业与内核事件发布（`PublishTx`）的分工、生产护栏与跨团队公平调度、重型外部依赖双写幂等规范，以及多副本高可用周期调度与单活对账规范。
- **状态**：`Proposed Baseline`（通信边界、事件信封、幂等消费与单活防脑裂基线已锁定；剩余 **4 项异步与通信选型（A4-D1 ~ A4-D4）** 留给团队评审拍板）。
- **术语约定**：项目内统一使用 **团队（`Team` / `team_id`）** 作为事件与作业隔离根单元。本模块工程术语见 [架构术语词典](glossary.md)，身份与安全术语见 [IAM 术语词典](../domains/iam/glossary.md)。
- **关联纯技术标准**：[ConnectRPC 与 Protobuf 契约演进](../standards/connectrpc-and-protobuf-contracts/README.md) · [CloudEvents 与 Transactional Outbox](../standards/cloudevents-and-transactional-outbox/README.md) · [PostgreSQL 隔离与迁移](../standards/postgres-multi-tenancy-and-migrations/README.md) · [HTTP 写幂等、UUIDv7 与 RFC 9457](../standards/http-idempotency-and-identifiers/README.md)。

---

## 一、三种跨域通信原语的清晰边界（严禁混用）

为了避免同步链式雪崩，也避免给不需要异步的强一致操作硬套最终一致，2.0 将跨领域交互严格收口为 **3 种通信原语**：

```mermaid
flowchart LR
    subgraph SyncLocal["1. 同进程显式窄接口注入"]
        SL["api / worker 内部跨域同步调用\n构造函数显式注入 public/ 窄接口\n100% 编译期校验 · 零网络序列化"]
    end

    subgraph SyncRPC["2. 跨进程同步 RPC (ConnectRPC v2)"]
        SR["仅用于独立零 DB 数据面隔离舱与外部控制面\nllm-relay -> api:9090 (SpendMeter / 取密)\nsandbox/tunnel-gateway <-> api:9090\nworker -> kibotos-ctrl"]
    end

    subgraph Async["3. 异步作业与领域事件（共享 Main DB）"]
        A1["点对点后台任务 (River InsertTx)\n邮件 / Webhook 重试 / 单队清理\n同事务入队，免双写"]
        A2["1 对 N 领域事件 (events.PublishTx)\nsys_domain_events + River 扇出\n消费端 event_inbox 幂等执行"]
    end
```

### 选型红线对照

| 交互特征 | 选用原语 | 严禁反模式 |
| --- | --- | --- |
| `api` 或 `worker` 同进程内（如 `bot` 调 `quota`/`billing` 查配额、`iam` ↔ `billing`）实时调用 | 构造函数显式注入 `public/`（或 `kernel/quota`）窄接口 | 禁止反射 Service Locator、禁止导入对方 `internal/`、禁止嵌套事务或跨领域直查他域前缀表 |
| 独立数据面隔离舱跨进程调用（`llm-relay` 预留结算、`sandbox`/`tunnel-gateway` 核验、`kibotos-ctrl` 控制） | **`ConnectRPC v2`**（Protobuf 契约） | 禁止在打开的 DB 事务内发同步 RPC；禁止深度 >2 跳的同步链式调用 |
| 1 对 1 耗时后台任务（发邮件、回调重试、清理过期资源） | 直接同事务 **[River `InsertTx`](glossary.md#river-tx-queue)** | 不必为了普通后台任务再额外手写一张冗余的 Outbox 表 |
| 1 对 N 跨域生命周期广播（如删队、降级软锁、成员移出）异步解耦 | 内核统一 **`events.PublishTx(ctx, tx, evt)`** + 幂等 `event_inbox` | 发布方严禁反向 `import` 或硬编码调用下游业务域，也严禁依赖跨领域外键级联删除 |
| 高频遥测 / 活跃打点 / 日志 | 轻量异步内存缓冲 → OTel / 独立分析管道 | **严禁**灌进 PostgreSQL Outbox 或 River 队列表（防止 WAL 与表膨胀打爆 OLTP 库） |

---

## 二、全站统一 `ConnectRPC v2` 契约规范（三平面同栈隔离 + K8s 均衡与滚动升级）

标准依据见 [ConnectRPC 与 Protobuf 契约演进](../standards/connectrpc-and-protobuf-contracts/README.md)。

### 1. 三平面同栈物理隔离与 K8s 多副本负载均衡防粘滞
Memoh Cloud 2.0 将外部客户面（`:8080`）、职员管理面（`:8081`）与内网跨进程调用（`:9090`）全面统一在 **`ConnectRPC v2` + `Protobuf` + Go `net/http.ServeMux`** 之上：
* **三端口与平面双锁死**：虽然共用同一套 `kernel/rpckit` 协议栈，但公网/管理/内网严格绑定三个独立 `http.Server` 监听端口，且每个 `.proto` 方法必须通过 `common.v1.method_auth` 显式声明所属平面（`CUSTOMER` / `STAFF` / `INTERNAL`），`rpckit.ServiceRegistrar` 在启动注册期硬性拦截任何跨平面错挂（内网服务绝无可能暴露在 `:8080` / `:8081`）。
* **K8s 多副本负载均衡防粘滞（关键生产坑）**：若内网客户端用 **HTTP/2 长连接** 直连 K8s `ClusterIP` Service（L4 负载均衡），所有请求会被钉死在最初连上的 1 个 Pod，弹性扩容出的新 Pod 吃不到流量：
  * **Unary（常规一问一答）内部调用**：默认采用 **Connect 协议 over HTTP/1.1**（或带连接生命周期轮换），让 `kube-proxy` L4 天然跨 Pod 均衡，零额外 Mesh 运维成本；
  * **内部流式（Server/Bidi Stream）RPC**：通过内部 L7 Envoy / Service Mesh 或 Headless Service DNS 轮询 Transport 均衡（具体模式由 `A4-D2` 拍板）。

### 2. 统一注册器与拦截器链（`ServiceRegistrar` + `AuthInterceptor`）
所有公网、管理面与内网 ConnectRPC 服务端及客户端均由 `kernel/rpckit` 统一装配，业务域不手写公共逻辑：
1. **声明式完全中介门禁（`common.v1.method_auth`）**：所有 RPC 方法强制标注 `option (common.v1.method_auth) = { plane: ..., permission: "..." }`（公开方法须显式声明公开策略，管理面写操作强制声明审计动作），由 `ServiceRegistrar` 解析描述符注册并经 `bootstrap_test.go` 离线 100% 扫描校验；
2. **观测传播**：`otelconnect` / `otelhttp` 自动传播 W3C `traceparent`（公网入口启用 `otelhttp.WithPublicEndpoint()` 建 Span Link 防外部伪造 TraceID）与单行宽事件日志；
3. **Unary + Streaming 全覆盖鉴权拦截（`AuthInterceptor`）**：公网/管理面消费 `httpkit.EdgeMiddleware` 验真并擦除原始头后的强类型 `AuthContext`，内网 `:9090` 校验工作负载身份与短期签名上下文（依 IAM D3 选型），统一对 Unary 与 Server/Bidi Streaming RPC 执行平面核验与 `Authorize` 裁决；所有跨进程 RPC 强制带显式 Deadline（禁止无超时调用）；
4. **结构化错误保真（`common.v1.ErrorDetail` + `AIP-193`）**：`rpckit` 将领域 `*apperr.Error` 确定性映射为标准 Connect 状态码，并在错误 Details（含 Server Streaming 流尾 EndStream 帧）中附带强类型 `common.v1.ErrorDetail`（携带稳定机器码 `code`、`retryable`、`retry_after`、多字段校验明细 `fields` 与安全白名单 `meta`，对齐 `AIP-193` `ErrorInfo`/`BadRequest`/`RetryInfo` 语义），区分可自动退避的瞬态错误与不可重试错误；对写操作不确定是否落库的超时错误，仅在请求带 `Idempotency-Key` 时允许客户端重试。

### 3. Protobuf 零破坏演进与代码生成零漂移纪律
* CI 强制跑 `buf lint` + `buf breaking` + `buf generate` 零 diff 检查（禁止改字段编号、改字段类型、删除已发布字段而不标 `reserved`，确保 `gen/proto/` 与 `web/packages/api-sdk/` 严格同步）；
* 所有枚举必须以 `*_UNSPECIFIED = 0` 开头；滚动升级混合运行期间，客户端遇到不认识的新枚举值一律走最保守策略，并用标准 `Unimplemented` 精确识别旧副本尚未部署的新方法。

---

## 三、异步解耦分层：River 事务型队列 vs 跨域领域事件

标准依据见 [CloudEvents 与 Transactional Outbox](../standards/cloudevents-and-transactional-outbox/README.md)。

### 1. 双泳道模型（精准治理，不滥用 Outbox）
1. **泳道一 · 点对点后台作业（[River `InsertTx`](glossary.md#river-tx-queue)）**
   * 通过 `kernel/jobs` 提供的 `Client.InsertTx(ctx, tx, args, opts)` 接收编译期非泛型不透明写事务令牌 `db.Tx`（`kernel/jobs` 内部经 `kernel/db/raw` 解包为 `pgx.Tx`，并轻包 `jobs.JobArgs` 与 `jobs.InsertOpts`，确保业务 `service/` 零 `river` 导入），业务写入与任务入队在 `Main DB` **同一个 `pgx.Tx`** 中原子提交，彻底杜绝双写丢失；
   * 任务队列按优先级与故障域物理分队（如 `critical_billing`、`notifications`、`bulk_cleanup`），各队列独立并发上限，防止大批量清理饿死支付与登录邮件；高突发非事务流（如业务侧 IM 聊天回调）**严禁**逐条塞进 `river_job`，应走 `Redis Streams` 削峰后再落业务表唯一键真幂等；
   * **禁止在 River Job 中长时间同步阻塞等待外部大模型流**（会迅速占满 Worker 并发槽）；长耗时编排拆分为状态机步骤或交给专用执行器。
2. **泳道二 · 1 对 N 跨域领域事件（内核统一门面 `events.PublishTx`，底层复用单一主库 River 零自研中继）**
   * 发布域（如 `iam`、`billing`）在业务事务内只调用 `events.Publisher.PublishTx(ctx, tx, evt)`（接收非泛型写事务令牌 `db.Tx` / `db.GlobalTx`），**不感知下游有哪些消费域，也不自建另一套带轮询、租约、卡死恢复与 DLQ 的 Outbox Relay**；
   * **底层混合实现**：`PublishTx` 在 `Main DB` 同一 `pgx.Tx` 内将不可变 CloudEvents 信封写入**按月分区只增归档表 `sys_domain_events`**（永不 `UPDATE`/`DELETE`，零 Dead Tuples，支持合规回溯与整分区 `DROP`），同时调用 `river.InsertTx` 入队 `DomainEventFanoutArgs`；
   * **同库扇出与幂等消费闭环**：`DomainEventFanoutWorker`（运行于统一 `worker`，绑定 `role_worker`）对所有已注册订阅域调用 `river.InsertMany` 扇出独立消费作业；各订阅域消费者在本地业务事务内执行 `INSERT INTO event_inbox (consumer_name, event_id) VALUES ($1, $2) ON CONFLICT DO NOTHING` 幂等去重后完成各自清理/变更——全量 OLTP 域共享 `Main DB` 免除了跨库双写中继，同时保持严格的事件边界解耦；
   * **平滑演进逃生口**：若未来持续吞吐突破数千事件/秒或某域拆出独立物理库，只需扩展 `DomainEventFanoutWorker` 下游投递适配器（如 NATS JetStream），业务发布与消费代码零改动（见 `A4-D1`）。

### 2. 标准事件信封（对齐 [CloudEvents v1.0](glossary.md#cloudevents)）
所有跨域事件必须遵循统一 JSON 信封规范，便于跨平台域、Memoh 业务域及未来外部 Webhook 统一解析：

```json
{
  "specversion": "1.0",
  "id": "019a1b2c-3d4e-7f5a-8b6c-7d8e9f0a1b2c",
  "source": "memoh.platform.iam",
  "type": "iam.team.deleted.v1",
  "subject": "0199f000-0000-7000-8000-000000000001",
  "team_id": "0199f000-0000-7000-8000-000000000001",
  "time": "2026-11-27T11:20:00Z",
  "traceparent": "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
  "datacontenttype": "application/json",
  "data": {
    "deleted_by_actor_id": "0199e000-0000-7000-8000-000000000099",
    "reason": "owner_requested"
  }
}
```

* `id` 强制使用 **UUIDv7**；`type` 强制带主版本号（`.v1`），非兼容变更必须发 `.v2` 并在过渡窗口双发；
* `traceparent` 必填，确保异步消费 Span 能自动关联回发起请求的主链路（Trace Link）；
* `data` 保持**瘦事件载荷（Thin Event）**：只放核心变更快照与 ID，严禁把大段对话内容、PII 敏感明文或凭据塞进事件体。

### 3. 消费端铁律：幂等 Inbox + Full Jitter + 死信治理
* **At-Least-Once + 幂等 Inbox**：任何事件或 Job 都可能因网络抖动被投递多次；消费者必须在同一本地业务事务内执行 `INSERT INTO event_inbox (consumer_name, event_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`——冲突即视为已处理直接 ACK；
* **指数退避 + [Full Jitter 与死信队列（DLQ）](glossary.md#dlq-full-jitter)**：瞬时错误按指数退避叠加随机抖动重试（防止下游恢复瞬间被成千上万个同步重试打垮）；不可恢复错误或超次失败进入 DLQ 并触发告警，严禁无限重试堵死队列，同时提供按 `event_id` / 消费者维度的人工安全重放工具；
* **自动继承多团队 RLS 沙盒**：带 `team_id` 的常规事件与 Job，由 Worker 内核中间件在执行 Handler 前自动切入 `role_app_tenant` 并执行 `SELECT set_config('app.team_id', $1, true)`。

### 4. 重型外部有状态依赖的双写幂等规范（以直连生产 `kibotos-ctrl` 为例）
对于云沙箱、外部算力容器、云主机等创建/销毁耗时数秒至数十秒且直接产生成本的重型外部依赖，2PC 与纯边沿 Saga 均会在「外部已创建成功但回包断网/本地崩溃」窗口泄漏孤儿实例。2.0 统一采用 **「Intent-First 状态机 + 事务外异步 Worker + [电平触发对账环与 Finalizer 墓碑删除](glossary.md#level-triggered-reconciler)」**：

```text
API ──▶ [PG Tx 1: 写 Intent + 递增 spec_gen + 落库确定性 command_id + river.InsertTx] ──▶ 202
                                        │（事务外异步执行）
                                        ▼
                       worker · agentruntime 队列（按资源 ID 串行 + 核验 spec_gen）
                       ├─ Create：确定性 command_id + 不可变归属 Labels + 安全网 TTL
                       └─ Mutate/Delete：执行前核对 spec_gen，结果 CAS 回写
                                        │
                                        ▼
                  [PG Tx 2: CAS 写入 external_id / observed_gen / status]
                                        ▲
                                        │（周期兜底）
                Forward Reconcile（30–60s）+ Reverse Orphan GC（5–15min）
```

1. **Intent-First 与永不丢 `external_id`**：
   * 绝不在打开的 PG 事务内调外部算力 API；Tx 1 先落业务行（`desired_state`、`status = PROVISIONING`、单调递增 `spec_generation`、确定性 `provision_command_id`）并同事务 `river.InsertTx`，**绝不使用 SDK 每次调用随机生成的 UUID**；
   * 外部返回 `external_id` 后，Tx 2 必须通过 CAS 将其持久化——即便在途期间用户已将 `desired_state` 改为 `DELETED`，也必须先落 `external_id` 并立即触发删除流转，绝不可丢弃。
2. **Finalizer 墓碑删除**：
   * 删除请求仅把 `desired_state = DELETED`、`status = DELETING` 并递增 `spec_generation`，**在外部控制面明确确认已删除前绝不硬删业务行**；
   * 若 `external_id IS NULL`（创建在途收到删除），须先按 `memoh.io/sandbox-id` 标签反查外部实例并调用删除（`kibotos-ctrl` 原生支持 `DeleteWorkspace` 抢占在途 `Create`）；若暂未查到，须等待创建宽限期满后复查一次才落终态。
3. **双轨电平触发对账（Forward + Reverse GC）**：
   * **Forward Reconcile（30–60s）**：扫描 `observed_generation < spec_generation` 或滞留在中间态超时的行；`external_id IS NULL` 时先按标签反查认领（Observe-before-Create），未命中再用**同一个** `provision_command_id` 重放 Create；
   * **Reverse Orphan GC（5–15min）**：按 `memoh.io/env` 拉取外部实例清点孤儿。强制两道安全闸：① 仅在外部列表返回 `Completeness == COMPLETE` 时执行 GC（防止网络抖动触发误删）；② 仅回收 `created_at < now() - 15min` 的无主/已终态实例（保护在途创建窗口）。
4. **直连生产 `kibotos-ctrl`（ConnectRPC + mTLS）具体对接纪律**：
   * **原生复用能力**：直接复用 `kibotos-ctrl` 永不清理的 `CommandMetadata.command_id` + SHA-256 `InputDigest`、`GetWorkspaceCommand`、`Kibotos-Tenant`（直接映射 `team_id`）、Create 原子归属 Labels（`memoh.io/env`、`memoh.io/team-id`、`memoh.io/sandbox-id`，遵守单值 ≤ 63 ASCII 字符约束）以及原生安全网 `WorkspaceExpirationPolicy`（活跃会话由心跳续期，兜底孤儿成本上限）；
   * **修订号重试护栏（`priorCommand` 模式）**：`kibotos-ctrl` 会把 `expected_*_revision` 计入 `InputDigest` 并在受理时递增——重试带 `expected_*_revision` 的变更操作时，必须复传原请求快照里的修订号或先查 `GetWorkspaceCommand(command_id)` 确认上次是否已受理，严禁重读最新 live revision 后用老 `command_id` 重发；
   * **`command_settled` 区分策略**：超时或 `command_settled == false` 时原地重放同 `command_id`；`command_settled == true` 的确定性失败（如临时容量不足）须先在 PG 事务内登记失败并生成新确定性 `command_id`（如 `...:attempt2`）再重建；
   * **协同演进项（非阻塞 Day 1）**：① 建议 `kibotos-ctrl` 在拒绝错误中结构化透出 `AdmissionRefusal.Reason` 与 `ObservedWorkspace`（减少幂等 `Delete` 命中 `DELETING`/`DELETED` 时的二次查询）；② 在 `Start`/`Stop`/`Delete` 增加可选单调 `fencing_token` / `expected_generation` 彻底消灭迟到 RPC 脑裂（落地前由 `worker` 对账环兜底纠偏）；③ 远期新增 `WatchWorkspaces` ConnectRPC 服务端流以替代高频轮询。

### 5. `kernel/jobs` River 生产护栏与 [跨团队公平调度（Per-Team Drainer）](glossary.md#per-team-drainer)

为避免 River 在多团队高并发与 PgBouncer 环境下触发隐蔽故障，所有后台作业由 `kernel/jobs` 统一强制执行以下 **6 条生产护栏与公平调度机制**：

1. **防 25 天静默自锁（唯一键状态白名单）**：River 默认 `JobTimeout = 1m` 且 `UniqueOpts.ByState` 默认包含 `completed` 与 `retryable`；周期任务一旦超时进入 `retryable`，唯一键会静默丢弃后续所有周期触发乃至重启 `RunOnStart`。`kernel/jobs` 强制 `UniqueByArgsOpts` **只含 `[Available, Pending, Running, Scheduled]`（排除 `completed` 和 `retryable`）**；对 `Running` 碰撞导致的唤醒去重，采用单键有界补偿重试保证「最多 1 个在跑 + 1 个排队」。
2. **禁止唯一任务设无限超时（防 OOMKill 永久死锁）**：River `JobRescuer` 会永久跳过 `Timeout() < 0` 的任务，Pod 崩溃后孤儿 `running` 行将永久占住唯一键。所有 Worker 必须声明**有限 `Timeout()`**（如常规扫描 `5m`、大汇总 `30m`）并与客户端 `RescueStuckJobsAfter` 对齐，确保崩溃在数分钟内自动救援。
3. **有上限指数退避 + Full Jitter**：覆盖 River 默认 `attempt^4` 退避曲线（25 次约 24.9 天），统一提供有上限指数退避 + Full Jitter；外发客户 Webhook 支持按业务曲线（如 `5s/5m/30m/2h/5h/10h` + ±15% 抖动）并透传 `429 Retry-After`（设封顶上限）与 `410 Gone` 自动禁用。
4. **三层严格嵌套优雅停机**：强制 `SoftStopTimeout < StopBudget < K8s terminationGracePeriodSeconds`（如 `5s < 9s < 30s`），且调用 `river.Stop` 时必须传入 **`context.WithoutCancel(ctx)`**（防止 SIGTERM 取消外层 `ctx` 瞬间打断排空留下孤儿 `running` 行）；启动期校验连接池预算与 Schema 版本一致。
5. **PgBouncer 兼容与标配观测**：Worker 端 River 默认启用 **`PollOnly: true`**（`200ms–500ms` 轮询）以 100% 兼容 PgBouncer Transaction Pooling 与 KEDA 弹性扩缩；标配 `since_last_success` 哨兵指标（初值 `-1`，防“从未成功却无告警”）、`queue_depth` 指标、OTel 仅透传 `TraceContext`（不传 Baggage）+ Span Links，并通过 `JobSpans` 将失败 Span Context 准确交接给 `ErrorHandler`。
6. **跨团队公平调度（防单团队 5 万任务突发饿死小团队）**：
   * **高频突发队列（Webhook 投递、知识库索引、渠道同步、批量清理）采用 Per-Team Drainer**：待处理明细落本域业务状态表（天然用于前端查历史与失败原因），每个团队在 `river_job` 中**最多只挂 1 个唯一 Drainer 任务**（`TeamDrainArgs{TeamID}`）；每次执行在 `WithinTeamTx` 内用 `FOR UPDATE SKIP LOCKED` 认领一小批（10–20 条），**立即释放 DB 连接**再做有界并发外部 IO（外发 Webhook 专用 `httpx` SSRF 校验客户端：`net.Dialer.Control` 拦截私网/IMDS + 禁代理 + 禁重定向），若该团队仍有积压则把自己重新插回队列尾部——天然实现 DRR 跨团队公平并把 `river_job` 体量锁死在 `O(活跃团队数)`；
   * **零散按条入队任务叠加 Redis 滑窗优先级降级**：按 `(queue, team_id)` 统计近 1 分钟入队量，自动将突刺团队的新任务从 River `Priority 1` 逐级降至 `2 → 3 → 4`，保障普通小团队的 `Priority 1` 任务自动插队先行；
   * **周期扫描执行纪律**：窄 SQL 过滤 → `errgroup.SetLimit` 有界并发 + 单项超时 + **单项错误仅记日志与指标、绝不向 River 返回错误**（防止 1 条毒数据触发整轮退避）→ 确定性环形游标 `(md5(id), id)` + 仅统计真实写入的 `writeBudget` 保障跨团队扫描公平。

---

## 四、高可用周期调度与单活防脑裂（统一 `worker` 承载单一主库周期任务与单活租约对账）

所有周期调度与外部状态机对账一步到位合入统一 **`worker`** 服务（生产默认部署 **≥2 副本**，绑定 `role_worker`，彻底消除独立调度器进程与多套 Worker 拆分）：

```mermaid
flowchart LR
    subgraph HA["worker（>=2 副本 · 内置单一主库 River 选主与对账租约）"]
        W1["Worker Pod A\n(持有 river_leader / lease_epoch)"]
        W2["Worker Pod B\n(热备待命 · 自动接管)"]
    end

    W1 -->|"1. WithinSystemTx (READ ONLY)\nSET LOCAL ROLE role_system_ro (零 BYPASSRLS)"| Scan["扫描白名单表待处理清单\n仅取 (team_id, target_id)"]
    Scan -->|"2. 写入 Main DB river_job\n派发单团队任务 / Drainer"| Queue["river_job 队列"]
    Queue -->|"3. 回归 FORCE RLS 沙盒\nset_config('app.team_id', $1, true)"| Exec["在单团队 RLS 沙盒内\n执行实际业务修改"]
```

1. **常规周期任务（过期免费槽回收、过期软锁、账单提醒、数据裁剪）**：直接运行于 `worker` 内置的单一主库 **River `PeriodicJobs`**（依赖 `river_leader` 选主去重，保留 `minReplicas: 2` 并对小时/天级任务采用挂钟对齐 `PeriodicSchedule` 消除重启与 KEDA 扩缩带来的时钟漂移）；跨团队读取一律走 **`WithinSystemTx`（`READ ONLY` + `SET LOCAL ROLE role_system_ro`，零 `BYPASSRLS`）** 扫出 `(team_id, id)` 后扇出单团队 Job 回归 `FORCE RLS` 落写。
2. **严格单活状态机对账（云沙箱对账循环）**：在 `worker` 内由 `domains/agentruntime` 独占持有 `kibotos-ctrl` 凭据，采用 PostgreSQL **[租约选主 + 单调递增 Fencing Token（`epoch`）](glossary.md#fencing-token)**（参考 Kibotos `execution_owner`：如 30s 租约 TTL、10s 续租、25s 本地失联自杀窗口 `stopAfter < TTL`），关键写操作带 `WHERE lease_epoch = $current_epoch` 校验，彻底消除 GC 停顿或网络分区导致的“双主脑裂写”。

---

## 五、给业务域（Memoh）的异步接入契约

Memoh 业务域在自身 `module.go` 的 `RegisterWorkers` 中接入平台异步体系时，仅需遵守 4 条极简约定：
1. **显式注册即生效**：在 `internal/consumer/` 实现幂等事件 Handler 并在 `RegisterWorkers` 中调用 `w.Subscribe(EventType, ConsumerName, handler)`，平台自动负责投递、`event_inbox` 去重、Trace 关联与 DLQ 告警；
2. **后台 Job 必带 `team_id` 与队列分组**：所有团队级 River JobArgs 必须嵌入 `TeamID`，并显式归属到预设队列分组；
3. **跨领域生命周期清理靠事件而非跨领域外键/直查**：遵循无跨领域外键规范，业务域通过订阅 `iam.team.deleted.v1`、`billing.subscription.soft_locked.v1`、`billing.subscription.unlocked.v1` 等平台标准事件完成本域资源的异步回收/冻结/解冻；
4. **消费幂等与乱序容忍**：消费者不得假设所有事件严格按全局绝对顺序到达（例如携带资源版本号或状态单调校验，忽略过期乱序事件）。

---

## 六、留给团队评审拍板的 A4 决策清单（A4-D1 ~ A4-D4）

以下 4 项通信与异步架构选型留待团队会议拍板并固化为 [ADR](../adr/README.md)：

| 编号 | 待拍板议题 | 备选方案与核心权衡 | 倾向与讨论要点 |
| --- | --- | --- | --- |
| **A4-D1** | **跨域领域事件（`events.PublishTx`）的底层传输方案？** | **A. 复用单一主库 River `InsertTx` 扇出 + 月分区不可变 `sys_domain_events` 表 + 消费端幂等 `event_inbox`**：零额外 MQ 运维负担、零跨进程投递 RPC，且靠 `PublishTx` 门面屏蔽底层<br>**B. 引入 NATS JetStream（Fanout 下游直推 NATS → 各域消费）**：原生支持多语言高扇出事件总线与主题通配订阅，但新增一套需高可用运维的中间件 | 偏向 **A（零 MQ、零冗余中继，超数千事件/秒或出现非 Go 大规模订阅时一键切 B）** |
| **A4-D2** | **ConnectRPC 内部调用的 K8s 负载均衡策略？** | **A. Unary 内部调用走 Connect HTTP/1.1（kube-proxy 天然均衡），仅少量内部双向流走内部 L7 Envoy 或 DNS 轮询 Transport**：零 Service Mesh 运维负担<br>**B. 集群内引入轻量 L7 Service Mesh（Cilium L7 / Linkerd）统一接管 HTTP/2 均衡与传输层 mTLS**：一箭双雕解决均衡与 IAM D3，但提升集群基建门槛 | 偏向 **A**（若基建团队暂不计划上 Mesh）；若 IAM D3 决定启用 Cilium/Linkerd mTLS，则自然走 **B** |
| **A4-D3** | **River 队列隔离档位与跨团队公平机制？** | **A. 纯开源 River OSS + 分队列组（平台：`critical_billing`/`notifications`/`domain_events`/`bulk_cleanup`；业务：`product_inbox`/`agent_tasks`/`channel_sync`/`bulk_indexing`）+ 高突发队列用 Per-Team Drainer + Redis 滑窗优先级降级**：零商业许可且消除 `river_job` 膨胀<br>**B. 采购 River Pro 启用按 `team_id` 分区的全局并发限额**：代码更省事，但引入闭源许可依赖且突发仍写入大量作业行 | 偏向 **A（纯开源零表膨胀，首个 Sprint 前固化队列常量进 `kernel/jobs`）**；若后续商业许可与企业打包无冲突可评估 **B** |
| **A4-D4** | **复杂多步长流程是否引入 Durable Execution（如 Temporal / Restate）？** | **A. 平台底座坚决不引入**，统一用「PG 状态机 + River 作业/ResumableStep + 数据库约束 TCC + 电平对账环」闭环平台业务（付费降级、删队、沙箱启停）<br>**B. 引入 Temporal / Restate**：仅在业务侧满足「昂贵 LLM/工具记忆化 + 动态多轮循环 + 人工审批挂起数小时 + 亚秒步进」等长程自主 Agent 门槛时有明显收益 | 平台底座强烈锁定 **A**；若 Memoh 业务域长程 Agent 编排触及上述门槛，再在业务侧独立评估 Temporal 或 Restate（不绑架平台底座） |
