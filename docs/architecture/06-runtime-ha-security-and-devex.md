# A6 · 应用高可用就绪规范、安全访问边界与研发体验（DevEx）

- **定位**：明确 Memoh Cloud 2.0 **应用开发侧向运维/基建交付的运行期契约**（进程属性、高可用探针与优雅排空、弹性伸缩指标、最小暴露面访问矩阵、统一配置契约 `kernel/config`）、**1.0 `platform` 上帝域拆解（附远期上海区扩展备忘）**，以及面向平台与 Memoh 业务团队的 **环境分层、重型外部依赖本地解耦方案、DevEx 与 GitHub 4 层 CI 蓝图**。
- **状态**：`Proposed Baseline`（2.0 首发聚焦全球单区域［东京］，应用高可用契约、访问白名单矩阵、统一配置规范、3+1 环境模型与 GitHub 4 层 CI 骨架已定为基线；剩余 **7 项首发决策（A6-D1 ~ A6-D5、M3 ~ M4）** 留给团队拍板，另附 2 项远期上海扩区备忘 `M1 ~ M2`）。
- **术语约定**：项目内统一使用 **团队（`Team` / `team_id`）** 作为隔离与归属根单元。本模块工程术语见 [架构术语词典](glossary.md)。
- **关联纯技术标准**：[云原生高可用、优雅停机与最小暴露面安全](../standards/cloud-native-ha-and-security/README.md) · [HTTP 代理与流式传输](../standards/http-proxy-and-streaming/README.md) · [PostgreSQL 隔离与零停机迁移](../standards/postgres-multi-tenancy-and-migrations/README.md) · [OpenTelemetry 与宽事件规范](../standards/opentelemetry-and-telemetry/README.md)。

---

## 一、开发与运维的清晰职责边界（不越界、不缺位）

基础设施的物理选型与集群级组件生命周期（云厂商、VPC/可用区、RDS/Redis/S3 WORM、Envoy Gateway 控制器、`cert-manager`、PgBouncer，以及 **Grafana Alloy / Victoria 可观测全家桶** 等）**全部归属独立的基建仓库（Infra / GitOps Repo）维护**；业务应用仓只通过 `kernel/config` 消费标准连接端点（如 `OTEL_EXPORTER_OTLP_ENDPOINT`、数据库 DSN、`REDIS_URL`、`S3_ENDPOINT`、`AUTHENTIK_ISSUER_URL`），并负责把**本仓 5 个核心二进制的运行期契约与高可用前提条件**在代码和自身应用 Helm Chart 里写扎实：

| 维度 | 应用开发侧负责交付（本文件范围） | 运维 / 基建侧负责落地 |
| --- | --- | --- |
| **进程与状态契约** | 编译出按负载切分的二进制，声明哪些纯无状态、哪些需租约选主、哪些禁暴露公网 | K8s Deployment、多可用区 `TopologySpreadConstraints`、节点亲和与规格配置 |
| **高可用与优雅发布** | 实现 `/healthz` & `/readyz`（统一经 `httpkit.RegisterProbes` 挂载）、优雅排空（Graceful Shutdown）、零本机业务状态、PgBouncer 兼容、Expand-and-Contract 迁移 | K8s `PDB`、滚动升级 `maxUnavailable: 0`、Envoy 摘流与 `preStop` 参数调优 |
| **弹性扩缩容** | 暴露标准业务弹性指标（活跃 ServerStream/WS 连接数、River 队列积压数） | 配置 K8s HPA 与 KEDA `ScaledObject` 阈值及冷却窗口 |
| **最小暴露面安全** | 交付服务间访问白名单矩阵、环境变量/密钥清单、非 root 只读兼容镜像 | 配置 K8s `NetworkPolicy`、Secret Manager 注入、`cert-manager` 证书与公网 WAF |

### 5 核心二进制运行期契约清单（一步到位终态）

| 二进制进程 | 公网暴露（经 Envoy）？ | 状态与扩缩属性 | 弹性扩容核心信号 | 优雅停机宽限建议 |
| --- | --- | --- | --- | --- |
| **`api`** | **是**（`:8080` 主站 ConnectRPC/ServerStream/回调/WS；`:8081` 独立管理面 ConnectRPC；`:9090` 纯内网 RPC） | 纯无状态，≥2 副本（共享主库 `*db.Pool` + 可选 `:8081 AdminROPool`；回调配独立并发信号量） | CPU + **活跃 AI 对话 ServerStream/WS 流数** | 60–120s（排空存量流） |
| **`worker`** | **否（纯内网）** | 无状态队列执行 + 主库 `river_leader` 周期调度 + 沙箱租约对账（`minReplicas: 2`） | **主库 River 队列积压数（KEDA 弹性）** | 30–60s（严格嵌套排空 + `WithoutCancel`） |
| **`llm-relay`** | **否（纯内网）** | 无状态（K8s 分 `managed` 与 `byok-untrusted` 双池部署，≥2 副本，零 DB 凭据） | 并发模型流数 / 内存 | 60–120s |
| **`sandbox-gateway`** | **是**（独立沙箱根域 `*.<sandbox-root>`） | 纯无状态，≥2 副本（不可信代码物理隔离，零 DB 凭据） | **活跃沙箱流连接数** + 带宽 | 60–120s |
| **`tunnel-gateway`** | **是**（常驻连接域 `connect.<root>`） | 有状态长连（≥2，见 [A7](07-persistent-device-connections.md)，零 DB 凭据） | **活跃常驻连接数 + 内存**（快扩慢缩） | 90–120s（分批驱逐） |

---

## 二、应用级高可用与弹性就绪规范

标准依据见 [云原生高可用与最小暴露面安全](../standards/cloud-native-ha-and-security/README.md)。

### 1. [探针与零丢包优雅停机（Graceful Shutdown）](glossary.md#graceful-shutdown-probes)

```mermaid
sequenceDiagram
    participant K8s as K8s / Envoy
    participant App as Go 应用进程
    participant DB as PostgreSQL / Redis

    K8s->>App: 1. 触发滚动升级 / 缩容，并发执行 preStop (等待 5-10s) 并准备发 SIGTERM
    App->>App: 2. 收到 SIGTERM：立即将 /readyz 切换为 503 Not Ready
    K8s-->>App: 3. Envoy 摘除该 Pod，不再分配新流量
    App->>App: 4. 放行存量短请求跑完；长连接(SSE/WS)按宽限期优雅收尾或发重连提示
    App->>DB: 5. 刷出 OTel 缓冲指标与 Trace、主动释放选主租约、关闭 pgx/Redis 连接池
    App-->>K8s: 6. 进程以 Exit Code 0 退出（早于 terminationGracePeriodSeconds）
```

* **严禁把外部依赖探活写进 `/healthz`（Liveness Probe）**：`/healthz` 只检查本进程是否死锁存活；如果 `/healthz` 去 ping PostgreSQL 或 Redis，一旦数据库抖动 3 秒，K8s 会同时杀掉并重启全站所有 Pod 引发雪崩！依赖连通性只允许反映在 `/readyz`（Readiness Probe，且按依赖关键度区分降级）。
* **绝对零本机业务状态**：浏览器 Session、OAuth `state`/PKCE、WS 一次性 Ticket、Sandbox Handoff `code`、限流计数全进 Redis/PG；本地内存只放可随时丢弃的只读短缓存与 `miss` 负缓存（见 A2），确保死掉任意 Pod 零用户态丢失。
* **弹性指标与防抖**：常规短请求接口走 CPU/延迟 HPA，长连接网关/业务面与队列 Worker 通过标准 Prometheus/OTel 指标对接 **[KEDA + `PDB`](glossary.md#pdb-keda)**；所有进程上线即严格兼容 **PgBouncer Transaction Pooling**（见 A3），杜绝扩容时打爆 PostgreSQL 连接上限。

### 2. 发布基本盘与特性开关 / A/B 测底座（`RollingUpdate` + 极简 `kernel/flags`）

* **发版基本盘（不上重型容器金丝雀）**：结合 AI Agent 请求低频长流式的真实特征，2.0 首发**不引入 Argo Rollouts 容器级权重金丝雀**，直接使用 K8s 原生 **`RollingUpdate`（`maxUnavailable: 0, maxSurge: 1` + `/readyz` 探针 + `PreStop` 优雅排空）** 保障发版零中断、启动异常不切流；数据库变更遵循原厂 `goose` 向前兼容迁移纪律（见 [A3](03-team-isolation-and-data-layer.md)）。
* **特性灰度与 A/B 测基本盘（`kernel/flags` · 零外部服务起步）**：
  1. **克制边界**：不在底座预埋复杂的分支重构花活，仅在 `kernel/flags` 提供最朴素的进程内求值原语（底层默认复用 `Main DB` 单表 + 进程内存缓存 + Redis 广播刷新，零外部服务依赖；远期如需可视化运营后台再按 `M3` 平滑替换后端存储）。
  2. **核心三要素**：仅覆盖日常研发与产品迭代的基本盘——① 全局一键熔断（`enabled`）；② 指定 `team_id` 白名单（自家团队线上先行验证与种子客户开放，IAM 表零污染）；③ 基于 `hash(flag_key + ":" + team_id)` 的粘性百分比分桶（严禁团队协作功能按个人 `user_id` 随机切分，防同一团队内体验割裂），求值命中结果自动记入请求宽事件日志供 `VictoriaLogs` / `Analytics DB` 对比指标。
  3. **异步作业 `Consumer-First` 纪律**：新增 River Job 类型时，先随正常发版上线 `worker` 消费者代码，再通过开关放开生产端入队，杜绝滚动升级窗口内老 `worker` 抢到新任务报反序列化错误。

---

## 三、[最小暴露面安全边界](glossary.md#network-policy-least-exposure)与发版契约

### 1. 服务间访问白名单矩阵（供运维直接生成 K8s 默认拒绝 `NetworkPolicy`）
集群内默认开启 **Default-Deny Ingress / Egress**，仅放行以下显式声明的通信路径：

| 源进程 | 允许访问的内部目标（白名单） | 明确禁止访问（物理阻断） |
| --- | --- | --- |
| **外层 Envoy Gateway** | `api:8080/:8081`、`sandbox-gateway`、`tunnel-gateway` | **严禁直连 `api:9090` 内网 RPC 端口**、`llm-relay`、`worker`、DB、Redis |
| **`api`** | `Main DB`（`:8080` 仅绑 `role_app_tenant`；`:8081` 独立管理池 `AdminROPool` 绑只读 `role_admin_ro`）及管理面只读 `Analytics DB`（`role_analytics_admin_ro`）、`llm-relay`（纯内网）、`tunnel-gateway`（内网流拨号）、Redis、S3、Authentik OIDC、外部支付/邮件/IM 出口、Alloy | 禁止持有 `role_migrator`；主站 `:8080` 严禁使用 `role_admin_ro` / `role_system_ro`；禁止绕过 `llm-relay` 直调上游模型商 |
| **`worker`** | `Main DB`（`role_worker`）与 Cloud 专属独立 `Analytics DB`（`role_analytics_worker`）、`llm-relay`、`kibotos-ctrl`（mTLS ConnectRPC）、Redis、S3、外部支付/邮件/IM 出口、Alloy | 零公网入站；**严禁持有 `role_migrator` 或 `BYPASSRLS`** |
| **`llm-relay-managed`** | `api:9090`（`SpendMeter` 计量）、**硬白名单官方上游模型商出口**、Redis、Alloy | 零公网入站；**物理禁止拨任意用户自定义 BYOK URL**；**零数据库直连凭据** |
| **`llm-relay-byok`** | `api:9090`（仅极窄 mTLS 凭据代理）、公网 HTTPS 出口（叠加 `Dialer.Control` 封死 RFC1918/IMDS/`100.64.0.0/10` + 禁重定向）、Alloy | **零平台主密钥、零 Cloud IAM、零 DB/Redis 直连**；Egress 物理封死全部私网、集群 CIDR 与云元数据 |
| **`sandbox-gateway`** | `api:9090`（暴露元数据查询）、云沙箱数据面、Redis、Alloy | **严禁直连任何数据库、严禁访问 `llm-relay` 与内部账务** |
| **`tunnel-gateway`** | `api:9090`（设备身份验签）、Redis（Presence/踢线）、Alloy（仅接受 `api` 内网入站） | **严禁直连任何数据库、严禁访问 `llm-relay` 与内部账务** |

### 2. 容器安全与不可变发版纪律
* **容器运行基线（对齐 K8s Pod Security `Restricted` 档）**：所有 Go 二进制采用极简无 Shell 基础镜像（如 `distroless/static`）、非 root 用户（`runAsNonRoot: true`）、只读根文件系统（`readOnlyRootFilesystem: true`）、丢弃全部 Linux Capabilities（`drop: ["ALL"]`）。
* **密钥与镜像铁律**：仓库代码、Helm `values.yaml`、日志与错误文案严禁出现任何明文密钥；所有敏感凭据经集群外部 Secret Manager 挂载注入；生产与预发镜像强制使用不可变 40 位 **Git SHA / Digest** 标签，禁用 `:latest`。
* **固定发布顺序**：`基础设施（infra）` → **`数据库迁移 Job（Expand 兼容迁移，预检通过再执行）`** → `应用滚动升级`；绝不依赖 Helm `--atomic` 回滚已落库的 DDL。

---

## 四、3+1 环境矩阵与重型外部依赖本地解耦方案

### 1. 精简务实的 3+1 环境分层
| 环境 | 核心用途 | 与生产的一致性 | 核心边界 |
| --- | --- | --- | --- |
| **`Local`（研发本机）** | 日常编码、单测、页面联调 | 同款 PG 18（默认受限非超级用户 `role_app_tenant` 跑 RLS）+ Redis | 重型外部依赖默认走本地 Fake/Mock，30 秒离线启动 |
| **[`CI Ephemeral`](glossary.md#devex-ephemeral-env)（PR 临时抛弃环境）** | 每个 PR 通过 **Testcontainers** 自动拉起干净临时 PG/Redis（动态分配端口）跑全量单测、RLS 防串户回归、Expand-and-Contract 迁移兼容检查 | 跑完即销毁，100% 干净零脏数据 | 彻底替代多人抢占互相踩踏的“共用测试库” |
| **`Staging`（预生产 + 联调）** | 发生产前必经真演练场：验真迁移 Job、真 Envoy + 泛域名证书、Authentik、Stripe Test Mode、真 Kibotos 沙箱及平台↔Memoh 联调 | **拓扑、Helm Chart、PgBouncer、RLS 角色与独立沙箱根域 100% 对齐生产**（仅缩容副本与机器规格） | **严禁导入真实生产客户数据**；前期 1 套兼顾联调与预发，并行冲突大时再克隆 `Dev`（见 `A6-D1`） |
| **`Prod`（生产）** | 真实付费客户流量 | Multi-AZ 高可用、多副本 + PDB + KEDA + WORM 审计 + 独立密钥 | 严禁人工直连调试或手工 `kubectl edit` |

> **为什么本地联调首选“接口抽象 + Fake/Remote 切换”而非 `mirrord` / `Telepresence`？** `mirrord` 等进程级流量拦截工具非常适合几十个内部微服务强耦合的大型架构，但需要较高 K8s Pod RBAC 权限且依赖强联网；2.0 采用模块化单体架构，真正重型的外部依赖屈指可数，用端口抽象 + `Testcontainers` + 三档驱动即可做到零集群入侵、30 秒离线开跑。

### 2. 重型外部依赖（Sandbox / LLM / IdP / 支付）三档本地驱动
通过内核端口抽象 + `.env` 单个环境变量无缝切换，**确保 95% 的日常开发完全不需要在本机运行微虚拟机或申请一堆外部测试账号**：

| 重型外部依赖 | **默认档（Fake / Stub · 30 秒全离线）** | **本地轻量替身档（按需开启）** | **远端联调档（`*_DRIVER=remote`）** |
| --- | --- | --- | --- |
| **云沙箱（Kibotos / `agentruntime`）** | `FakeSandboxProvider`：内存模拟生命周期状态机 + 起极简本地 HTTP 页接通 `sandbox-gateway`（完整可测 POST Handoff、计费与软锁冻结） | `DockerSandboxProvider`（可选，见 `A6-D2`）：本机 Docker 轻量容器模拟真实端口预览 | 直连共享 Dev/Staging Kibotos 集群（配自动 TTL 清理防孤儿资源） |
| **常驻设备隧道（`kernel/tunnel`）** | `InProcessDialer` + `FakePeerDaemon`：内存直通双向流，离线断点调试终端与文件流 | `make dev-split` 走本地 Redis + `127.0.0.1:19090` 实测跨实例寻址 | 连接 Staging `tunnel-gateway` |
| **上游大模型（LLM）** | `MockLLMServer`：本地模拟 SSE 逐字吐 `delta`/`tool_call`，支持注入慢速、中途断流与 `429` 限流（测断流防假 200 与计量扣费极佳） | — | 配测试 Key 走 `llm-relay` 低价模型 |
| **职员登录（Authentik）** | `MockOIDC`：本地极简登录页，一键选 `SUPPORT`/`OPS`/`SUPERADMIN` 进管理台 | — | 连公司测试 Authentik |
| **外部支付（Stripe 等）** | `FakeBillingProvider`：一键触发支付成功、续费失败与退订降级（秒测 TCC 槽位与软锁） | `Stripe CLI` 转发官方 Test Mode Webhook 至本机 | Staging 绑定官方 Test Mode |
| **邮件验证码（OTP）** | **Mailpit**（本地 Docker）：截获所有外发邮件提供 Web 收件箱，直接复制 6 位 OTP | — | Staging 用测试邮箱/Mailpit |

---

## 五、[统一配置契约（`kernel/config`）](glossary.md#config-secret-file)

告别散落各处的 `os.Getenv`（由 `golangci-lint` `forbidigo` 门禁拦截）与 800 行“上帝配置结构体”，采用 **「成熟轻量开源库 + ~100 行极薄平台封装 + 强类型 Schema」**：

### 1. 严格分层优先级与密钥分离
* **固定五层覆盖顺序（低 → 高，`config.Load(defaults, yamlPaths, envPrefix)`）**：`代码安全默认 defaults` < `结构化配置文件（YAML，由 Helm values.yaml 渲染挂 K8s ConfigMap，承载复杂嵌套与列表）` < `环境变量（MEMOH_*，双下划线 __ 分隔层级以保留 snake_case 字段名）` < **`*_FILE` 挂载密钥文件（优先使用 Go 1.24+ `os.OpenRoot` 安全读取 K8s Secret 挂载只读文件，兼容 `..data` 符号链接并防路径穿越）** < `CLI Flags`。
* **动静分离红线**：`kernel/config` 只管启动期静态基础设施、Deployment Cell 元数据（`DeploymentConfig`）与能力声明（改配置走 GitOps/Helm 滚动发布，可追溯可回滚）；运行期动态灰度开关统一走极薄 **`kernel/flags`**（基于 CNCF OpenFeature Go SDK，后端引擎按 `M3` 拍板），严禁将静态部署能力与动态灰度混为一谈。

### 2. 推荐基础库与 `kernel/config` 薄封装（~100 行）
| 职责 | 推荐基础组件 | 平台 `kernel/config` 封装的 3 条硬兜底 |
| --- | --- | --- |
| **分层加载与合并** | **`knadh/koanf/v2`**（`config.Load[T](defaults, yamlPaths, envPrefix)` 叠合 YAML + Env + `*_FILE`，反序列化统一用 `Tag: "json"`，无 `viper` 全局单例与重依赖） | 1. 开启 **`ErrorUnused: true`（严格拒绝未知字段）**：拼错配置名启动第一秒 Fail-Fast 退出，绝不静默忽略 |
| **按角色隔离进程配置与校验** | 6 套角色隔离进程配置结构体（`APIConfig`、`WorkerProcessConfig`、`RelayConfig`、`SandboxGatewayConfig`、`TunnelGatewayConfig`、`AllInOneConfig`）+ 显式 **`Validate() error` + `errors.Join`**（零 `validator/v10` 反射标签） | 2. **最小权限物理隔离**：`cmd/api` 配置不含 Migrator/Worker 凭据，`llm-relay` / `sandbox-gateway` / `tunnel-gateway` 配置物理不含任何数据库字段，仅校验当前进程所需域配置 |
| **纯 Go Schema 离线导出** | **`cmd/config-schema-export`** 直接解析 Go struct `json` 与 `doc` 标签生成 JSON Schema（**零 `invopop/jsonschema` 等第三方库依赖**） | 3. **`config.Secret` 强类型包装**（实现 `Stringer`/`GoStringer`/`LogValuer`/`TextMarshaler`/`TextAppender` 恒输出 `[REDACTED]`，同时覆盖 `fmt`/`slog`/`json` v1 & v2）+ 离线导出 `config.schema.json` 及分进程 `schemas/*.schema.json` 供本地 YAML IDE 补全、Helm 与 CI 零漂移校验 |

---

## 六、[平台开发者体验（DevEx）](glossary.md#devex-ephemeral-env)：按需组合的本地环境、种子数据规范与黄金命令

不同研发同学关注的切面完全不同（写普通业务 CRUD 只需最轻底座，调可观测性需要 Victoria 三件套 + Alloy，验证多实例 `tunnel-gateway` / PgBouncer 路由需要多副本拓扑）。平台采用 **「Docker Compose `profiles` + `kernel/config` 配置叠加层 + 各域自治种子数据」**，零自造私有编排器，按需拼装。

### 1. 按需组合的本地环境 Profiles（`make dev PROFILES=...`）
通过复用标准 Docker Compose `profiles` 与 `kernel/config` 分层配置叠加，按需启动组件而不拖慢每个人的电脑：

| Profile 名称 | 启动的附加组件与配置叠加 | 典型适用场景 |
| --- | --- | --- |
| **`core`（默认）** | PG 18（预建受限 `role_app_tenant` / `role_system_ro` 等零 `BYPASSRLS` 角色）+ Redis + Mailpit + MinIO + `local-allinone` 单进程 + `configs/base.yaml`（全 Fake 离线） | 90% 日常业务接口、IAM/计费逻辑与前端页面开发（~500MB 内存，30 秒启动） |
| **`obs`** | 追加 Grafana + Alloy + VictoriaMetrics + VictoriaLogs + VictoriaTraces + `configs/obs.yaml`（开启 OTLP 上报） | 开发/调试宽事件日志、Trace 链路串联、指标面板与白名单脱敏 |
| **`multi-pod`** | 追加本地 Envoy + PgBouncer + `configs/multi-pod.yaml`，起 **2×`tunnel-gateway` + 2×`api` + 2×`worker`** | 验证跨实例 Redis Presence 寻址、分批排空、选主防脑裂与 PgBouncer 事务池兼容 |
| **`remote-sandbox`** | 叠加 `configs/remote-sandbox.yaml`（将 `SANDBOX_DRIVER` 切为 `remote`） | 联调真实远端 Dev Kibotos 沙箱与 Agent 执行 |

> 支持任意组合叠加，例如 `make dev PROFILES=obs,multi-pod`；所有 Profile 配置文件共享同一套 `config.schema.json` 校验。

### 2. 规范化开发种子数据（`domains/<domain>/internal/seed/`）
为避免“每个开发自己手工插脏数据、冷门状态根本测不到”，平台将种子数据收口为 **5 条强制工程规范**：

1. **按域自治 + 显式顺序编排**：禁止维护 2000 行的全局大 `seed.sql`；每个域在自身 `internal/seed/` 暴露幂等 `Seed(ctx)` 方法，由 `cmd/seed` 按明确的领域依赖顺序调用（如先 `iam` 建测试用户与团队 → 再 `billing` 挂免费/付费/软锁套餐并充入多类积分块 → 最后 Memoh 域建测试 Bot 与对话）。
2. **「全生命周期状态矩阵」覆盖要求**：每个核心实体**必须为每一个合法状态提供确定性样本**（例如：`iam` 须覆盖活跃 Passkey/OAuth/OTP 用户、Waitlist `PENDING`/`APPROVED`、已注销 Tombstone、正常免费/付费团队、`SOFT_LOCKED` 软锁团队、软删宽限期团队，以及 4 个职员角色账号）。
3. **三档数据规模（`--scale`）**：
   * `minimal`（默认，`make seed` 秒级完成）：全状态覆盖的精简基线（每状态 2–3 条，供功能开发与前端联调）；
   * `pagination`：50–200 条含多页边界、长字符、Unicode/Emoji 与空值边界样本（专测分页/搜索/筛选）；
   * `stress`（可选）：万级确定性合成数据（专测索引与高并发性能）。
4. **固定确定性 ID + 绝对幂等 + 生产物理隔离**：
   * 种子数据使用固定可记忆的确定性 UUID 与邮箱（如 `owner@demo.local`、`locked@demo.local`），方便前端与 E2E 复用；写入逻辑必须 100% 幂等（反复执行 `make seed` 结果一致），并提供 `make seed-reset` 一键重置；
   * `cmd/seed` 与所有 `internal/seed/` 强制加 Go 构建标签 **`//go:build devseed`**（生产二进制物理不包含种子代码）+ 运行前环境变量双校验；严禁引入脱敏/拷贝的真实生产数据。
5. **CI 持续验活（防烂尾）**：`make check` 包含 **`seed smoke test`**（在干净 Testcontainers PG 里跑 `migrate → seed(minimal) → 再次 seed 验幂等`），改动表结构忘同步种子数据 PR 直接拦截。

### 3. 本地环境与种子数据目录结构（定稿）
```text
deploy/dev/
├── compose.yaml              # core (PG18/Redis/Mailpit/MinIO) + profiles (obs / pgbouncer / gateway-lb)
├── process-compose.yaml      # 本地多 Go 进程编排（allinone 与 multi-pod 双副本模式）
├── configs/                  # 本地分层配置文件（受 config.schema.json 与分进程 schemas/*.schema.json 校验）
│   ├── base.yaml             # 默认离线配置（Fake 沙箱 / Mock LLM / Mock OIDC / Mailpit）
│   ├── schemas/              # 纯 Go config-schema-export 导出的 6 套分进程 JSON Schema
│   ├── obs.yaml              # 叠加：OTLP 上报本地 Alloy -> Victoria 三件套
│   ├── multi-pod.yaml        # 叠加：2x tunnel-gateway + 2x api + 2x worker + PgBouncer + Presence
│   └── remote-sandbox.yaml   # 叠加：切远端共享 Dev Kibotos 集群
├── envoy/                    # 本地 Envoy 配置（验证 SSE 禁缓冲与多副本均衡）
├── observability/            # 本地 Alloy、Victoria 与 Grafana 预置看板配置
└── postgres/
    └── init-roles.sql        # 初始化零 BYPASSRLS 的 role_app_tenant / role_worker / role_admin_ro / role_system_ro / role_migrator

cmd/seed/                     # 种子数据 CLI 入口（//go:build devseed，不进生产镜像）
domains/<domain>/internal/seed/
├── fixtures.go               # 确定性 ID 与全状态样本定义（minimal / pagination / stress）
└── seeder.go                 # 幂等写入实现（挂入内核 Seed 槽位）
```

### 4. 四条黄金 `Makefile` 命令
1. **`make dev [PROFILES=...]`**：按需拉起本地设施与配置叠加，默认单进程 `local-allinone` 秒起，传入 `PROFILES=obs,multi-pod` 即刻切换组合环境。
2. **`make seed [SCALE=minimal|pagination|stress]` / `make seed-reset`**：按插件依赖顺序幂等灌入全状态确定性种子数据，或一键清库重建。
3. **`make new-domain name=<domain>`** & **`make gen`**：一键从 `domains/_template/` 起新域（自带 `config.go` 与 `internal/seed/` 骨架）；一条命令跑完 `sqlc` → `buf generate`（同步生成 Go `gen/proto/` 与前端 `web/packages/api-sdk/`）→ `config-schema-export`。
4. **`make check`（本地与 CI 100% 同源门禁）**：一次执行 `golangci-lint` v2（格式化/排序/现代化/`depguard`/`forbidigo`/`sloglint`）+ `go test -race`（含 `policy/` 规则单测、`bootstrap_test.go` 离线 `method_auth`/孤儿队列/错误码单测、Testcontainers 与 `seed smoke test`）+ `buf lint` + `buf breaking` + `buf generate` 零漂移校验 + `config-schema-export` 零漂移校验 + 开源 `Squawk` + `tools/migrationlint`。

---

## 七、GitHub 私有仓 4 层 CI 架构与付费 / 免费替代选型（预算决策依据）

无论各安全与合并槽位最终选择免费开源还是 GitHub 官方付费 Add-on，**4 层 CI 架构本身保持稳定不变**（仅替换对应槽位插件，零流水线返工），且全部 GitHub Actions Workflow 强制遵守两条供应链硬铁律：① 所有第三方 Action 锁死 **40 位 Commit SHA**（禁止浮动 `@v4` 标签防投毒）；② Workflow 顶层默认最小权限 **`permissions: contents: read`**。

### 1. 固定 4 层流水线架构（快慢分层，防拖慢研发）

| 层级 | 触发与耗时目标 | 必过检查项（Required Checks） |
| --- | --- | --- |
| **Layer 1 · PR 快速门禁** | 每 PR（按路径过滤 + `concurrency: cancel-in-progress`）<br>**目标 < 2–3 分钟** | ① **`go-lint-fmt`**：`golangci-lint fmt --diff` + `golangci-lint run`（`goimports`/`gci`/`gofumpt` + `decorder`/`funcorder` + `modernize` + `sloglint` + `depguard`/`gomodguard_v2`/`forbidigo` + `gosec`）<br>② **`go-unit-contract`**：`go test -race ./...`（含 `policy/` 边界单测、`testing/synctest`、`bootstrap_test.go` 50ms 离线 `common.v1.method_auth`/边缘路由/孤儿队列/错误码自检、负例编译测试）<br>③ **`contract-drift`**：`buf lint` + `buf breaking` + `buf generate`（`gen/proto/` 与 `web/packages/api-sdk/` 零 diff）+ `config-schema-export` 零漂移<br>④ **`migration-lint`**：开源 **`Squawk`**（PG 锁超时 / `CONCURRENTLY` / 非兼容 DDL 检查）+ 极薄 `tools/migrationlint`（`FORCE RLS` / 跨域表前缀 / 禁整行通配导出）<br>⑤ **`web-check`**（仅 `web/` 或 `proto/` 变更触发）：`pnpm typecheck` + lint + 单测 + build<br>⑥ **密钥防泄漏槽位**（见下表选型） |
| **Layer 2 · PR 真库集成门禁** | 后端 / SQL / 迁移变更触发<br>**目标 3–6 分钟** | ⑦ **`pg-integration-rls-seed`**：Testcontainers 起真实 PG 18 + Redis，跑全量迁移、非超管 `role_app_tenant` `FORCE RLS` 串户回归与零 `rolbypassrls` 校验、资金安全双连接死锁测试、零 `t.Skip` 门禁（`go test -json`）、`seed smoke test`（走真实域 Service 幂等验活）与生产构建不含 `devseed` 校验 |
| **Layer 3 · 安全与漏洞门禁** | PR 增量 + 每日 / 每周定时 | ⑧ **漏洞扫描（恒定免费高准度）**：**`govulncheck ./...`**（覆盖根 `/go.mod` 与 `/ee/go.mod`，Go 官方调用图可达性分析，零垃圾误报）+ **`Trivy`**（扫 `web/pnpm-lock.yaml`、`ee/web/pnpm-lock.yaml`、`Dockerfile`、`deploy/helm/`，High/Critical 阻断）+ **GitHub 原生 Dependabot Security Alerts**<br>⑨ **深度 SAST 槽位**（见下表免费 vs 付费选型）<br>⑩ **依赖自动升级槽位**（见下表选型，强制 7 天冷却期 + 按生态分组聚合） |
| **Layer 4 · 主干保护与不可变发布** | 主干合入保护 + Tag 发布 | ⑪ **主干合入防语义冲突槽位**（见下表选型；所有 PR Workflow 提前加 `merge_group:` 触发器便于随时无缝切 Merge Queue）<br>⑫ **Release Pipeline**：构建多架构 `distroless/static` 不可变镜像（按 Git SHA/Digest 禁 `:latest`）+ `Trivy` 镜像门禁 + 生成 **SBOM（SPDX/CycloneDX）** 与 **GitHub Artifact Attestations（SLSA Provenance）** |

### 2. GitHub Team 私有仓可替换槽位价格对照表（供团队评审拍板 `A6-D5`）

> 基准背景：组织当前为 **GitHub Team（`$4/席位/月`，17 活跃 / 19 总席位，私有仓）**；价格按 2025–2026 官方公开目录价估算（实际结算以账单口径与年付折扣为准）。注意 **CodeQL 许可条款规定商业私有仓运行必须持有 GitHub Code Security 许可，不可自行在私有仓免费跑 CodeQL CLI**。

| 可替换槽位 | 免费 / 开源替代方案（`$0` 额外 License） | 付费官方 / 商业方案（含公开单价与 ~10–17 人月成本估算） | 差异与取舍要点 |
| --- | --- | --- | --- |
| **1. 深度 SAST 污点分析** | **`Semgrep CE`**（开源，支持 Go + TS 安全规则，PR 直接红灯拦截）+ `gosec` + `golangci-lint` v2 | **GitHub Code Security**（原生 CodeQL + Security Tab SARIF 面板 + Copilot Autofix）：**`$30 / 活跃提交者 / 月`**（近 90 天有提交者计费；10–17 人约 **`$300–$510/月`**） | 免费组合已覆盖 ~85–90% 常见安全漏洞；CodeQL 胜在跨文件深层污点分析、原生 Security Tab 体验与企业客户合规问卷背书（可在 Team 直接加购，无需升 Enterprise） |
| **2. 密钥防泄漏** | 本机 `lefthook` + PR Actions 双重跑 **`Gitleaks`**（开源） | **GitHub Secret Protection**（服务端 Push Protection 硬拦截 + 密钥有效性检测）：**`$19 / 活跃提交者 / 月`**（10–17 人约 **`$190–$323/月`**） | `Gitleaks` 在 PR/本机拦住绝大多数误提交；若硬要求服务端 `git push` 物理拒收且防成员绕过本机钩子，选 Secret Protection（可在 Team 直接加购） |
| **3. 依赖自动升级 PR** | **二选一均为 `$0`**：<br>• **Mend Renovate**（托管 App 或 Actions 自托管，原生支持 `minimumReleaseAge: 7d`、跨生态合并分组、自动 rebase 解锁冲突、`go.mod tool`）<br>• **GitHub 原生 Dependabot**（Team 免费自带，须配 `cooldown: 7d` + `groups` 周更聚合 + `open-pull-requests-limit: 5`） | —（无需额外付费） | Monorepo 多生态下 **Renovate** 体验明显优于 Dependabot（自托管 Actions 模式还可避免给三方 App 授私有代码读权限）；如追求零三方依赖则选受控版 `dependabot.yml` |
| **4. 主干合入防语义冲突（Merge Queue）** | GitHub Team 原生免费 **`Require branches to be up to date before merging` + `Auto-merge`**（配 <2–3 分钟快速路径过滤 CI） | **二选一**：<br>• **升 GitHub Enterprise Cloud**（`$21/席位/月`，19 席位比 Team 多 **`+$323/月`**，解锁原生私有仓 Merge Queue + SAML SSO，不含安全 Add-on）<br>• **Mergify Max**（≤5 活跃贡献者免费；>5 人 **`$21 / 活跃贡献者 / 月`**，10–15 人约 **`$210–$315/月`**） | 15 人内团队用免费 `Auto-merge + up-to-date` 通常足够顺手；并发合入频繁出现“抢车位重跑”痛点时，升级 GHEC（顺带拿 SAML SSO）通常比单买 Mergify 更划算 |
| **5. 漏洞扫描（固定推荐，零争议）** | **`govulncheck ./...` + `Trivy` + Dependabot Security Alerts**（全部 `$0` 免费） | —（官方免费组合本身即是行业最优精度） | `govulncheck` 只报调用图真可达 CVE，搭配 `Trivy` 扫前端/容器/Helm，无需花钱买泛化 SCA |

---

## 八、彻底拆解 1.0 `platform` 上帝域（附远期上海区扩展预留）

**2.0 首发聚焦全球单区域（机房在日本东京），中国大陆（上海）属于远期规划而非 2.0 首发范围。** 因此 2.0 首发的重点是**彻底拆解 1.0 杂糅 9 项职责的 `platform` 上帝域**，并在代码结构上顺手保持零成本的“无区域硬编码”好习惯即可：

### 1. 拆解 1.0 `platform` 上帝域（9 项职责归位，消灭循环依赖）
原 1.0 中 `iam ↔ platform` 循环依赖、`agentruntime → platform` 强耦合，2.0 将其全部拆散归位，使 `iam` / `billing` / `llm` / `agentruntime` 零反向依赖：

| 原 `platform` / 杂项职责 | 2.0 归位去向 | 架构收益 |
| --- | --- | --- |
| **站点与区域元数据（原 `regions` 表）** | **删除业务表** → `kernel/config` 只读 `DeploymentConfig`（对外经只读可缓存公开 RPC `GetSiteMeta` 暴露能力声明） | 根治 `IAM ↔ Platform` 循环依赖与 `AgentRuntime → Platform` 强耦合 |
| **证书管理 / 队列调度控制面 / 平台日志** | **移出业务域** → 分别交由 `cert-manager` + Envoy、内网开源 **River UI**、VictoriaLogs（业务合规审计归 `domains/audit/`） | 严格守住基建运维与业务代码的边界 |
| **Waitlist & 法律条款同意** | Waitlist 已归 **`domains/iam/`**；条款元信息进 `kernel/config`，用户签署存证归 **`domains/iam/`** + **`domains/audit/`** | 认证注册链路自闭环，零外域反向依赖 |
| **Feature Flags（动态灰度）** | 代码层统一极薄 **`kernel/flags`**（CNCF OpenFeature Go SDK）；后端引擎按 `M3` 拍板 | 与启动期静态 `kernel/config` 动静严格分离，零厂商锁定 |
| **公告 / 维护横幅 + `GetSiteMeta`** | 收敛为 1 张小表 + 缓存，按 `M4` 放 `domains/notifications/` 子包或极薄叶节点 `domains/siteops/` | 消灭模糊的 `platform` 垃圾桶 |
| **客服工单（`support`）** | 踢出平台核心底座，按 `M4` 在外接客服 SaaS、自托管开源 Chatwoot、或独立叶节点 `domains/support/` 间拍板 | 底座保持极简（Memoh 客户 IM 渠道 100% 归业务域 `domains/channel/`，不与工单合并抽象） |

### 2. 远期考虑中国区（上海）时的轻量扩展方案（备忘 · 非 2.0 首发）
* **为什么首发只需保持“能力接口驱动、零 `if region == 'cn'` 分支”**：各域只消费显式能力配置（`iam.auth_methods`、`billing.seller_entity` + `enabled_psps`、`notifications.email_provider`、`llm` 上游目录），不在业务 `service/` 写死区域判断（由 `policy/` 单测守护）；
* **远期扩上海站点时的推荐拓扑**：由于国内 ICP 备案接入核查、个保法（PIPL）数据跨境限制、跨境链路抖动以及支付/税票/OAuth 分叉，“东京单控制面跨海管上海算力”不可行；届时无需改后端架构，直接用**同一份代码库与镜像 + 独立 `values-prod-cn.yaml` 部署一套完全自治的上海 Share-Nothing Cell**（入口可在 **Model 1 独立双根域［如飞书/Lark、Coze］** 与 **Model 2 统一品牌官网带显式区域切换器［如 Datadog、Sentry，禁 Geo-IP 静默强跳］** 间选择，详见 `M1–M2` 远期备忘）。

---

## 九、留给团队评审拍板的 A6 与 `platform` 拆解决策清单

### 1. 2.0 首发必拍项（A6-D1 ~ A6-D5 · M3 ~ M4）

| 编号 | 待拍板议题 | 备选方案与核心权衡 | 倾向与讨论要点 |
| --- | --- | --- | --- |
| **A6-D1** | **初期云上非生产环境数量？** | **A. 起步 1 套 `Staging`（兼顾日常联调与发版前预演）+ PR 级 `CI Ephemeral`（Testcontainers）**：省一半云成本与运维负担，并行发布冲突变多后再克隆 `Dev`<br>**B. 从第一天就建 `Dev`（日常联调）+ `Staging`（严格准生产冻结演练）两套云环境**：联调与发版互不干扰，但云资源与环境维护成本翻倍 | 偏向 **A（先跑通 1 套高保真 `Staging` + 强 `CI Ephemeral`，视平台与 Memoh 并行节奏再裂变 `Dev`）** |
| **A6-D2** | **本地沙箱开发是否维护 `DockerSandboxProvider`？** | **A. 仅维护默认 `FakeSandboxProvider` + 远端共享 Dev Kibotos 两档**：零 Docker 差异适配维护成本，已覆盖 95% 平台开发与 100% 真实联调<br>**B. 额外维护本地 `DockerSandboxProvider`**：离线可测真实容器终端与端口预览，但需持续同步容器与真实微虚拟机的行为差异 | 偏向 **A（极简两档：Fake 离线 + Remote 真集群）**，把精力花在核心平台稳定性上 |
| **A6-D3** | **本地开发是否提供 `cmd/local-allinone` 单进程启动模式？** | **A. 提供 `local-allinone`（默认）+ `make dev-split`（多进程联调模式）**：日常开发一条命令秒起、断点调试极爽，直接复用 `internal/bootstrap/` 同一套显式组装函数<br>**B. 本地也强制起 5 个独立进程**：更贴近生产拓扑，但本地内存占用高、断点调试与日志查看繁琐 | 强烈偏向 **A**（模块化单体显式组装带来的最大本地研发红利） |
| **A6-D4** | **配置文件格式与 Schema 工具选型？** | **A. `koanf/v2`（`Tag: "json"`）+ YAML（或 TOML）+ 纯 Go `cmd/config-schema-export` 直接从 struct `json`/`doc` 标签导出分进程 JSON Schema**：与 K8s Helm `values.yaml` 同源，零 `invopop/jsonschema` 额外依赖与新 DSL 学习成本<br>**B. `CUE` 声明式配置语言生成校验与 Go 类型**：跨字段约束表达力极强，但全员需学习 CUE 语法<br>**C. 纯环境变量派（`caarlos0/env`）**：极简但复杂嵌套与列表配置可读性差 | 偏向 **A（`koanf/v2` + YAML + 纯 Go 零依赖导出分进程 JSON Schema）**；YAML（贴 K8s/Helm）vs TOML（防缩进坑）由研发团队习惯拍板 |
| **A6-D5** | **GitHub 私有仓安全扫描、依赖升级与主干合并预算档位？** | **A. 零额外 License 起步档（`+$0/月`）**：`govulncheck` + `Trivy` + `Semgrep CE` + `Gitleaks` + Renovate（或受控 Dependabot）+ Team 原生 `Auto-merge (up-to-date)`<br>**B. 按需叠加安全 Add-on 档（约 `+$190–$830/月`）**：在 Team 私有仓加购 GitHub Code Security（CodeQL，`$30/活跃提交者/月`）和/或 Secret Protection（`$19/活跃提交者/月`）<br>**C. 全原厂 Enterprise 档（约 `+$323/月` 起 + 安全 Add-on）**：升 GitHub Enterprise Cloud 解锁私有仓原生 Merge Queue 与 SAML SSO | 4 层 CI 架构完全通用、随时零返工切换；建议团队按当前安全合规与预算要求在 **A / B / C** 之间拍板，并同步决定依赖升级选 **Renovate** 还是受控版 **Dependabot** |
| **M3** | **Feature Flags 后端实现（前置统一 `kernel/flags` OpenFeature 抽象）？** | **A. 自部署 Flipt**（Go 单二进制 + UI + PG/GitOps，支持百分比与团队定向）<br>**B. 自部署 Flagd**（CNCF 参考实现，纯 GitOps 零 DB，无 Web UI）<br>**C. 极简 PG+Redis 自建 Provider（~200 行）**（仅支持全局开关 + 团队 ID 白名单）<br>**D. 商业托管 SaaS**（如 LaunchDarkly / PostHog Flags） | 代码层统一 OpenFeature 接口可随时平滑替换；前期只需简单开关/白名单可选 **C**，需频繁运营灰度 UI 可选 **A** |
| **M4** | **原 `platform` 拆解后公告横幅归属与客服工单方案？** | **A. 公告横幅收进 `domains/notifications/` 子包（或极薄 `siteops`）+ 外接成熟客服 SaaS**（如 Plain / Intercom，零自研成本）<br>**B. 同上 + 自托管开源 Chatwoot**（若未来考虑国内扩区可保持自托管体验一致）<br>**C. 同上 + 独立叶节点 `domains/support/` 自研工单**（仅当强依赖内嵌沙箱/对话诊断上下文时启用） | 强烈建议先彻底解散 `platform` 上帝域；客服工单按产品是否强依赖内嵌诊断在 **A / B / C** 间拍板 |

### 2. 远期扩区备忘（M1 ~ M2 · 待未来启动上海区前再评审，不阻塞 2.0 首发）

| 编号 | 远期议题备忘 | 核心选项摘要 |
| --- | --- | --- |
| **M1** | **远期新增上海区时的入口域名与账号边界** | **Model 1 独立双根域站点**（如 `.ai` + `.cn` 完全独立）vs **Model 2 统一品牌官网 + 区域切换器 + 独立自治 Cell**（后台均零共享运行库，避免跨海控制面与 ICP/PIPL 风险） |
| **M2** | **远期跨区 UX 与资产迁移策略** | 禁 Geo-IP 静默强跳（仅未登录可关闭提示条）+ 显式区域切换器 + 企业双站点复用同一 SAML/OIDC IdP + Bot/工作流配置 JSON 导出导入 |
