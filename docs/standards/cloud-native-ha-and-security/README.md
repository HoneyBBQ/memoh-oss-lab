# 云原生高可用、优雅生命周期与容器安全基线规范速查导读

> **标准/参考全称**：The Twelve-Factor App、Kubernetes Official Concepts（Pod Lifecycle / Disruptions & PodDisruptionBudget / Pod Topology Spread Constraints / Network Policies / Pod Security Standards）、KEDA（Kubernetes Event-driven Autoscaling）Concepts  
> **发布机构**：The Twelve-Factor App Contributors / CNCF（Kubernetes & KEDA）  
> **当前版本**：The Twelve-Factor App（持续适用）；Kubernetes Documentation（v1.37，含 PDB Stable v1.21+、PSS Restricted v1.25+/v1.34+、Topology Spread `minDomains` Stable v1.30+）；KEDA Concepts（v2.21）  
> **一句话定位**：定义云原生应用面向容器编排平台的**无状态运行期契约、零丢包探针与优雅停机、多可用区容灾与事件驱动防抖扩缩容、以及默认拒绝网络隔离与 `Restricted` 级容器最小权限安全基线**。

---

## 1. 核心定位与适用边界

### 解决什么问题
- **确立应用与编排平台之间的运行期契约**：以 Twelve-Factor 原则约束应用进程的无状态性、外部化配置、横向扩展能力与可随时销毁重启特性，使工作负载天然适配滚动发布、自动扩缩容与节点迁移。
- **消除发布、缩容与节点维护期流量丢包**：通过语义分离的 `startupProbe` / `readinessProbe` / `livenessProbe` 与 `preStop` 摘流缓冲 + `SIGTERM` 存量排空闭环，化解 Kubernetes `EndpointSlice` 异步同步与容器终止的竞态，并杜绝“在探针里检查外部依赖引发级联重启雪崩”。
- **构建跨可用区容灾与业务负载对齐的弹性能力**：组合 `TopologySpreadConstraints`、`Deployment` 零降容滚动策略、`PodDisruptionBudget`（PDB）与 HPA/KEDA 指标驱动扩缩容，既扛住单节点/单可用区故障，又防止扩缩容抖动（Flapping）与长连接/队列背压失控。
- **将容器与东西向网络收敛至最小暴露面**：通过命名空间级默认拒绝 `NetworkPolicy` 白名单、Kubernetes Pod Security Standards（PSS）`Restricted` 档位、`readOnlyRootFilesystem`、不可变镜像 Digest 锁定与规范化 Secret 治理，大幅缩小容器逃逸与横向移动半径。

### 不解决什么问题
Kubernetes 官方 `Disruptions` 规范（§`Separating Cluster Owner and Application Owner Roles`）明确指出：**应用研发/所有者（Application Owner）**与**集群平台/基础设施运维（Cluster Owner）**之间存在清晰的职责契约边界。本规范聚焦**工作负载与应用侧必须履行的高可用与安全契约**，不替代底层基础设施运维体系：

| 职责边界维度 | 本规范覆盖（应用研发 / 工作负载契约） | 本规范不覆盖（集群与基础设施运维编排） |
| --- | --- | --- |
| **高可用与拓扑调度** | 无状态架构设计、声明 `TopologySpreadConstraints`、配置合理的 `PDB` 与滚动升级策略、容忍任意单实例随时重启 | 底层云厂商跨 Region 灾备、控制面 etcd 高可用、Node Group/Karpenter 节点池扩容、CNI/Ingress 控制器集群运维与 Descheduler 调度策略 |
| **生命周期与发布** | 正确实现 `/startupz`、`/readyz`、`/livez` 语义隔离、`preStop` 摘流等待、`SIGTERM` 存量排空与资源释放 | CI/CD 流水线编排引擎实现、蓝绿/金丝雀流量调度控制器部署、集群版本原地升级与节点 `kubectl drain` 运维排期 |
| **弹性伸缩策略** | 暴露可驱动扩缩的业务指标（活跃连接数、在途请求、队列积压）、声明 `ScaledObject` / HPA `behavior` 防抖窗口与优雅承接缩容 | 集群底层计算节点自动伸缩（Cluster Autoscaler）、GPU/物理机容量规划与云账单 FinOps 成本治理 |
| **安全与网络隔离** | 应用兼容非 root 与只读根文件系统、声明命名空间最小权限 `NetworkPolicy`、遵循 PSS `Restricted` 与不可变镜像 Digest | 主机内核加固、运行时入侵检测（eBPF/Falco）、镜像仓库搭建、KMS/Vault 集群部署、云 VPC 安全组与 WAF 边界防护 |

- **不替代有状态存储的分布式共识与复制协议**：关系型数据库主从故障转移、共识集群（Raft/Paxos）选主与持久化卷跨 AZ 复制，需遵循各数据引擎与基础设施专项规范；PDB 仅能约束计划内主动驱逐，**无法阻止**宿主机宕机、断电或 OOMKill 等非计划中断（Involuntary Disruptions）。
- **不替代应用层 L7 认证鉴权与零信任传输加密**：Kubernetes `NetworkPolicy` 是纯 **L4（IP/端口）** 规则，不提供 TLS 加密、身份验证或 HTTP 路径级访问控制（`k8s-network-policies.html` §`What you can't do`），服务间强身份认证与加密须配合 SPIFFE/mTLS 与应用鉴权标准实施。

---

## 2. 核心标准与工程模式

### 2.1 Twelve-Factor 无状态与运行期契约

依据《The Twelve-Factor App》（`twelve-factor-app.html`），以下五项核心原则直接决定了应用能否在云原生编排平台下实现零停机发布、跨区容灾与秒级弹性伸缩：

| 原则编号与名称 | 核心规范语义 | 云原生 / Kubernetes 落地契约 | 常见违规反模式 |
| --- | --- | --- | --- |
| **Factor III. Config（配置外置）** | 将随部署环境变化的一切配置（连接串、外部端点、开关、凭据引用）严格从代码中剥离并注入运行环境 | 非敏感配置通过 `ConfigMap` / 环境变量注入；敏感凭据通过 Secret / CSI 卷或工作负载身份动态换取；同一不可变镜像贯通所有环境 | 将环境配置文件打包进容器镜像、用 `if env == "prod"` 分支硬编码、将明文密钥提交至 Git |
| **Factor VI. Processes（无状态进程）** | 应用以一个或多个**无状态、无共享（Share-Nothing）**进程运行；任何需持久化的数据必须存入外部后端服务（数据库、分布式缓存、对象存储） | 进程内存与本地 `emptyDir` 仅作单次请求临时缓冲或可随时丢弃的只读缓存；彻底消除黏性会话（Sticky Session）与本地磁盘状态依赖 | 把用户会话、上传文件或定时任务状态保存在容器本地文件系统或单机内存中，导致节点迁移或缩容即丢数据 |
| **Factor VIII. Concurrency（横向并发）** | 通过进程模型（Process Model）横向扩展：按负载特性拆分为独立进程类型（如 Web API、异步 Worker、定时任务），通过增减无状态副本数实现水平伸缩 | 不同负载拆分独立 `Deployment` / `ScaledObject` 分别配额与独立扩缩；容器内禁止使用进程内守护进程化（Daemonize）或内嵌多服务进程管理器 | 在单个大容器内混跑 HTTP 服务、队列消费者与 Cron，导致 Web 突发流量与后台重任务相互争抢 CPU/内存且无法独立扩缩 |
| **Factor IX. Disposability（快速启动与优雅终止）** | 最大化进程健壮性：**数秒内完成冷启动**以支撑快速扩容与故障自愈；收到 `SIGTERM` 后**优雅停止接收新任务、排空在途工作再退出**；对突发崩溃（`SIGKILL` / 断电）具备幂等重入容错 | 精简镜像体积与启动期阻塞初始化；配合 `startupProbe`、`preStop`、`SIGTERM` 信号处理与 `terminationGracePeriodSeconds` 实现零丢包下线；后台任务遵循至少一次语义并保证幂等 | 启动期同步加载 GB 级全量缓存耗时数分钟、忽略 `SIGTERM` 硬扛至超时被 `SIGKILL` 斩杀导致事务截断与请求 502 |
| **Factor X. Dev/Prod Parity（开发/预发/生产等价性）** | 尽量缩小开发、预发与生产在**时间、人员与后端服务选型**上的鸿沟 | 本地开发与 CI 使用与生产一致的容器镜像基础层、同引擎后端服务（如容器化 PostgreSQL/Redis 而非 SQLite 替代）及同套安全基线（非 root、只读根文件系统） | 开发期使用轻量替代存储或 `root` 可写文件系统，上线进入生产受限安全上下文后集中暴露权限错误与 SQL 方言缺陷 |

---

### 2.2 Kubernetes 探针与零丢包优雅停机

#### 1. 三类容器探针的严格语义隔离（`k8s-pod-lifecycle.html` §`Container probes`）

Kubernetes kubelet 提供三类探针，各自承担完全不同的控制面决策职责，**严禁混用同一端点或将三者职责混淆**：

| 探针类型 | 核心职责 | 执行周期与交互规则 | 失败后的控制面动作 | 端点实现准则（推荐路径） |
| --- | --- | --- | --- | --- |
| **`startupProbe`（启动探针）** | 判断慢启动应用是否已完成初始化 | **仅在容器启动阶段执行**；未通过前 kubelet **暂不执行** `livenessProbe` 与 `readinessProbe` | 超过 `failureThreshold` 后 kubelet **杀死并按 `restartPolicy` 重启容器** | `/startupz`：确认配置加载、端口监听与必需本地初始化完成；避免用超大 `initialDelaySeconds` 拖慢正常启动 |
| **`readinessProbe`（就绪探针）** | 判断容器此刻是否具备接收上游流量的能力 | 在容器**整个运行生命周期持续周期性执行** | 失败时 `EndpointSlice` 控制器将该 Pod IP 标记为非就绪并从匹配 Service 摘除（**不重启容器**） | `/readyz`：检查本地服务监听、必要启动缓存已预热、以及**未处于优雅停机排空状态**；面对短暂过载可短时返回 503 卸流 |
| **`livenessProbe`（存活探针）** | 判断容器进程是否陷入**不可自愈的内部死锁或假死** | 在 `startupProbe` 通过后（或启动后）持续执行；**不等待 `readinessProbe` 成功** | 失败超过阈值后 kubelet **杀死并重启容器** | `/livez`：仅校验进程自身事件循环/运行时活跃度（轻量化、低延迟）；**绝对禁止探测外部数据库、缓存或下游微服务** |

> **关键警示：为什么严禁在 `/healthz`（`livenessProbe`）检查外部数据库或下游依赖？**  
> 当共享数据库发生主从切换（如 15 秒瞬断）或网络抖动时，若 `livenessProbe` 执行 `SELECT 1` 或下游健康检查，集群中**所有应用副本会同时判定存活失败** → kubelet 并发杀死全部 Pod → 所有副本陷入 `CrashLoopBackOff` 退避 → 数据库刚恢复又遭海量冷启动连接风暴二次击垮，将原本 15 秒的短暂抖动放大为数十分钟的全局雪崩！外部依赖故障只能由应用内部的**超时、熔断与降级**（或极少数完全无降级能力场景下审慎通过 `readinessProbe` 摘流并保留熔断保护）处理，**绝不能触发容器重启**。

#### 2. 零丢包优雅停机（Zero-Downtime Graceful Shutdown）时序机制

依据 `k8s-pod-lifecycle.html` §`Termination of Pods`，当滚动更新、缩容或节点排空触发 Pod 删除时，**控制面流量摘除与 kubelet 停机是两条异步并行路径**。如果应用收到 `SIGTERM` 后立刻关闭监听端口，而各节点的 `kube-proxy`（iptables/IPVS）、Ingress 控制器或云负载均衡器尚未同步完 `EndpointSlice` 变更，仍在途路由的新请求就会直接撞上 `Connection Refused` / `502 Bad Gateway`。

```mermaid
sequenceDiagram
    participant API as API Server & EndpointSlice
    participant LB as kube-proxy / Ingress / LB
    participant Kubelet as 节点 kubelet
    participant App as 应用容器进程

    Note over API,App: t = 0s：Pod 被标记 DeletionTimestamp（进入 Terminating，terminationGracePeriodSeconds 开始倒计时）

    par 路径 A：异步摘流传播（控制面与数据面）
        API->>API: 更新 EndpointSlice（ready=false, terminating=true）
        API-->>LB: Watch 推送端点变更
        LB->>LB: 刷新 iptables / IPVS / Envoy EDS / Cloud LB 后端表（通常耗时 2–10s）
        Note over LB: 此窗口期内仍有少量新请求按旧路由发往该 Pod
    and 路径 B：节点侧延迟停机与存量排空
        Kubelet->>App: 1. 立即执行 preStop Hook（如 sleep 10）
        Note over App: preStop 期间应用保持监听，继续正常处理已在途与滞后到达的请求
        Kubelet->>App: 2. preStop 结束后发送 SIGTERM 信号
        App->>App: 3. 停止接收新请求（HTTP/1.1 回 Connection: close；HTTP/2 发 GOAWAY；Consumer 停止拉取新消息）
        App->>App: 4. 等待所有在途请求/事务/流式响应优雅排空，Flush 遥测缓冲并关闭 DB 连接池
        App-->>Kubelet: 5. 进程以退出码 0 主动退出
    end

    Note over Kubelet,App: 若超过 terminationGracePeriodSeconds 仍未退出，kubelet 强制发送 SIGKILL 斩杀进程
```

#### 3. 优雅停机时间预算公式与配置要点

1. **倒计时起点陷阱**：`terminationGracePeriodSeconds`（默认仅 **30 秒**）从 Pod 进入 `Terminating` 且 **`preStop` Hook 开始执行的瞬间**即开始计算，**不是**从 `SIGTERM` 发出时才开始！
2. **强制时间预算不等式**：
   $$\text{terminationGracePeriodSeconds} > T_{\text{preStop}} + T_{\text{drain}} + T_{\text{cleanup}}$$
   - `T_preStop`（典型 **5–15 秒**）：覆盖全集群 `EndpointSlice` → `kube-proxy` / Ingress / 云 LB 异步收敛耗时；可使用原生 `sleep` lifecycle action（Kubernetes v1.30+ Stable，无需镜像内包含 `sh`/`sleep` 二进制，完美兼容 Distroless 镜像！）。
   - `T_drain`（典型 **15–45 秒**，长流/大作业按业务最大耗时对齐）：覆盖应用单请求超时上限、在途事务提交、SSE/WebSocket 通知重连与队列消息处理完成。
   - `T_cleanup`（典型 **5–10 秒**）：Flush OpenTelemetry Batch Span/Metric/Log 缓冲、关闭数据库连接池与持久化文件句柄的缓冲余量。
3. **信号直达 PID 1 要求**：容器镜像的 `ENTRYPOINT` 必须使用 **exec 数组形式**（如 `["/app/server"]`），严禁使用 Shell 形式（`sh -c "/app/server"`），否则 `sh` 作为 PID 1 可能吞掉 `SIGTERM` 不转发给业务子进程，导致每次发版硬拖满 `terminationGracePeriodSeconds` 后遭 `SIGKILL` 强杀。
4. **注意 `preStop` 期间 `readinessProbe` 行为**：Pod 进入 `Terminating` 后，控制面已自动将其标记为非就绪，**不需要**也不必依赖等待 `readinessProbe` 失败来触发摘流；应用应在 `preStop` 期间继续服务滞后到达的请求，直到收到 `SIGTERM` 再停止接受新连接。

---

### 2.3 多可用区高可用与指标驱动弹性伸缩

#### 1. 跨可用区打散调度（`TopologySpreadConstraints`）

依据 `k8s-topology-spread.html`，相较于传统的 `podAntiAffinity`（仅支持“严格互斥”或“软偏好”，难以在副本数大于可用区数时实现均匀分布），`topologySpreadConstraints` 专为多故障域均衡打散设计：

| 关键字段 | 推荐生产配置 | 语义与工程注意要点 |
| --- | --- | --- |
| **故障域层级（`topologyKey`）** | 双层组合：<br/>1. 跨区：`topology.kubernetes.io/zone`<br/>2. 跨节点：`kubernetes.io/hostname` | 跨区防整可用区故障，跨节点防单宿主机硬件故障与内核崩溃 |
| **最大偏斜度（`maxSkew`）** | `1` | 任意拓扑域内匹配 Pod 数与全局最小域计数之差不超过 1（例如 3 AZ 跑 5 副本为 `2/2/1`，杜绝 `4/1/0`） |
| **不可满足策略（`whenUnsatisfiable`）** | 跨区常用 `DoNotSchedule`（强容灾）或视容量弹性配 `ScheduleAnyway`；跨节点视节点规模常用 `ScheduleAnyway` | 使用 `DoNotSchedule` 时若某 AZ 无容量会导致新 Pod `Pending`；须结合容量水位与应急预案权衡 |
| **最小域数量（`minDomains`）** | 如 3 AZ 集群配 `minDomains: 3`（仅可配合 `DoNotSchedule`） | 防止弹性节点池中某个 AZ 节点缩至 0 时调度器“看不见该 AZ”而把所有副本堆入剩余 1–2 个 AZ（`k8s-topology-spread.html` §`Known limitations`） |
| **标签匹配与滚动升级（`labelSelector` & `matchLabelKeys`）** | 必须包含**自身 Pod 标签**；推荐增加 `matchLabelKeys: ["pod-template-hash"]` | 1. 若 Pod 不匹配自身 `labelSelector` 会产生 **Ghost Pods** 导致约束失效（§`Known limitations`）；<br/>2. 加入 `pod-template-hash` 可在滚动升级时分别对新旧 ReplicaSet 独立计算均衡，防止新版本副本扎堆落在单一 AZ |

> **缩容失衡提示（`k8s-topology-spread.html` §`Known limitations`）**：`TopologySpreadConstraints` **仅在调度新 Pod 时生效**，缩容或节点故障删除旧 Pod 时不保证剩余副本依然严格均衡；长周期频繁扩缩的集群需配合平台侧 `Descheduler` 定期再平衡。

#### 2. 零降容滚动升级 vs. 主动中断预算（`Deployment` `maxUnavailable: 0` + `PDB`）

生产实践中极易把 **`Deployment.spec.strategy.rollingUpdate.maxUnavailable`** 与 **`PodDisruptionBudget.spec.maxUnavailable`** 混为一谈，进而引发“线上发版掉容量”或“集群节点维护永久卡死”两种极端事故：

| 机制 | 作用对象 | 推荐生产配置 | 工程机制与避坑说明（依据 `k8s-disruptions-pdb.html`） |
| --- | --- | --- | --- |
| **Deployment 滚动策略**（`spec.strategy.rollingUpdate`） | 应用自身的版本滚动更新（Rollout） | **`maxUnavailable: 0`** + **`maxSurge: 1`（或 `25%`）** | **先扩后缩（Surge-First）**：必须等新版本 Pod 通过 `startupProbe` 与 `readinessProbe` 承接流量后，才开始优雅终止旧 Pod；滚动更新不受 PDB 阻断，由 Deployment 自身保障发布全程可用容量 ≥ 100% |
| **PodDisruptionBudget（PDB）** | 集群侧主动中断（Voluntary Disruptions：`kubectl drain`、节点内核升级、Cluster Autoscaler 缩节点） | 多副本服务（`replicas >= 2`，推荐 `>= 3`）配置 **`minAvailable: 1`**（或 `maxUnavailable: 1` / `minAvailable: 50%`），并显式设置 **`unhealthyPodEvictionPolicy: AlwaysAllow`** | **严禁在 PDB 中配置 `maxUnavailable: 0` 或令 `minAvailable == replicas`**！否则 Eviction API 将永远拒绝驱逐任何 Pod，直接锁死集群安全补丁升级与节点排空。设置 `unhealthyPodEvictionPolicy: AlwaysAllow` 是官方明确推荐项（§`Pod disruption budgets`），防止处于 `CrashLoopBackOff` 的故障 Pod 卡死节点维护 |

#### 3. 传统 HPA vs. KEDA 事件与业务指标驱动扩缩容

传统 Kubernetes HPA 默认基于 `metrics-server` 采集的 CPU / 内存利用率扩缩，对于 **I/O 密集型 API 网关、长连接流式服务（SSE/WebSocket）、以及异步消息队列消费者** 往往严重滞后甚至完全失真（例如数万空闲/低频长连接或队列积压十万条消息时 CPU 仅 15%，HPA 毫无反应；或者 JVM/Go 运行时 GC 内存水位迟迟不回落导致无法缩容）。

依据 `keda-concepts.html`，**KEDA（Kubernetes Event-driven Autoscaling）** 并不取代原生 HPA，而是通过三大组件与原生 HPA 协同实现双轨扩缩：
- **`keda-operator`**：监听 `ScaledObject` / `ScaledJob`，**直接负责 `0 ↔ 1` 的冷启动激活与缩容至零**，并代管底层原生 HPA 对象的完整生命周期。
- **`keda-metrics-apiserver`**：从外部事件源（Kafka、RabbitMQ、SQS、Redis、PostgreSQL、Prometheus 等）拉取实时指标并通过 Kubernetes External Metrics API 暴露给 HPA，由原生 HPA 负责 **`1 ↔ N` 弹性扩缩**。
- **`keda-admission-webhooks`**：在准入阶段拦截配置冲突（例如禁止两个 `ScaledObject` 或手动 HPA 同时操控同一 `Deployment` 引发“双控制器互殴”）。
- **`TriggerAuthentication` / `ClusterTriggerAuthentication`**：以安全凭据引用（Pod Identity / Workload Identity / Secret / Vault）访问事件源，避免凭据明文写入 `ScaledObject`。

| 对比维度 | 原生 Kubernetes HPA（CPU / 内存） | KEDA（事件与业务指标驱动） |
| --- | --- | --- |
| **驱动信号** | `metrics-server` 提供的容器 CPU、内存利用率 | 队列深度（Kafka Lag / RabbitMQ / SQS）、活跃连接数、在途并发请求数、HTTP 请求率、Prometheus 业务指标等 |
| **适用工作负载** | 计算密集型（CPU-bound）同步微服务 | I/O 密集型网关/流式服务、异步队列消费者（`ScaledObject`）、事件触发型批处理作业（`ScaledJob`） |
| **缩容至零（Scale-to-Zero）** | **不支持**（常规最低 1 副本；注：即使在 KEDA 中配置 CPU/Memory 触发器也直接走 `metrics-server`，无运行 Pod 就无指标，同样不支持缩容至零） | **原生支持**（`minReplicaCount: 0`；在线低延迟 API 通常设 `minReplicaCount >= 2` 保证多 AZ 高可用，异步/低频 Worker 可按需缩至 0） |
| **防抖动机制（Anti-Flapping）** | `behavior.scaleUp` / `behavior.scaleDown` 中的 **`stabilizationWindowSeconds`** 与阶梯步长 `policies` | 继承底层 HPA `advanced.horizontalPodAutoscalerConfig.behavior` 的 **`stabilizationWindowSeconds`**（管 `N → 1`），叠加 KEDA 自身的 **`cooldownPeriod`**（管 `1 → 0` 静默等待）与 `pollingInterval` |

> **防抖动（Anti-Flapping）黄金配置准则（快速扩容 + 慢速缩容）**：
> - **扩容侧（Scale-Up）**：设置较短稳定窗口（`stabilizationWindowSeconds: 0–30`）与较大步长，确保突发洪峰与队列积压秒级响应；
> - **缩容侧（Scale-Down）**：设置显著更长的稳定窗口（典型 **`stabilizationWindowSeconds: 300`** 秒以上）与受限缩容速率（如每 60 秒最多缩减 10%–20% 或 1–2 个副本），防止因短时流量波谷、长连接重连潮或冷启动延迟引发“扩—缩—扩”锯齿震荡；
> - **资源边界约束**：每个可自动扩缩的容器必须明确声明 `resources.requests`，并配置 `maxReplicaCount` 硬顶上限，防止异常事件洪峰耗尽集群节点配额或击垮下游数据库连接池。

---

### 2.4 最小暴露面与容器安全基线

#### 1. Kubernetes `NetworkPolicy` 默认拒绝白名单模型（`k8s-network-policies.html`）

Kubernetes 集群内默认状态下所有 Pod **完全非隔离（Non-Isolated）**——同集群任意命名空间中的任何 Pod 均可互相访问全部端口，一旦边缘某个非核心容器失陷，攻击者可毫无阻碍地横向扫描整个内网。生产命名空间必须建立 **“默认全拒绝 + 最小白名单放行”** 的东西向隔离基线：

1. **命名空间落地默认拒绝兜底策略（§`Default deny all ingress and all egress traffic`）**：
   每个业务命名空间默认部署 `podSelector: {}` 且 `policyTypes: ["Ingress", "Egress"]`（不含任何 `ingress`/`egress` 规则）的策略，使该命名空间内所有 Pod 在入站与出站双向进入隔离状态。
2. **显式放行集群 DNS 出站（§`Default deny all egress traffic` — Caution）**：
   官方文档特别警示：**默认拒绝所有 Egress 会同时阻断 DNS 解析流量**！必须为需要域名解析的工作负载配套放行通往集群 DNS（如 `kube-system` 中 `kube-dns`/CoreDNS 的 UDP/TCP `53` 端口）的 Egress 白名单。
3. **按需叠加最小权限白名单（Additive Union）**：
   `NetworkPolicy` 规则是**纯白名单累加求并集**（不支持显式 `Deny` 规则）。按“调用方标签 + 目标命名空间标签 + 明确端口号”精准放行（例如仅允许网关 Pod 访问业务 API 端口、仅允许业务 API 访问数据库/缓存代理端口，拒绝同层无业务依赖的服务互访）。
4. **规避三大高频实施陷阱**：
   - **前提检查（§`Prerequisites`）**：集群必须运行支持 `NetworkPolicy` 的 CNI 插件（如 Cilium、Calico、Antrea 等），否则提交 `NetworkPolicy` YAML 虽返回成功但**不会产生任何拦截效果**。
   - **YAML 选择器 `AND` vs `OR` 语法陷阱（§`Behavior of to and from selectors`）**：在 `from`/`to` 数组中，`namespaceSelector` 与 `podSelector` 写在**同一个数组元素下**表示逻辑 **`AND`**（指定命名空间中的指定 Pod）；若在 `podSelector` 前多写了一个 `-` 拆成两个数组元素，语义立刻变成逻辑 **`OR`**（本命名空间内该 Pod **或**目标命名空间内**所有** Pod），极易酿成严重权限放宽漏洞！
   - **对存量连接的影响不确定（§`NetworkPolicy's impact on existing connections`）**：变更策略或修改 Pod/Namespace 标签时，是否立即切断已建立的长连接属于 CNI 实现相关行为，切忌依赖在线改标签来实时踢断已失陷的存量连接。

#### 2. Pod Security Standards（PSS）`Restricted` 档与容器加固基线

Kubernetes Pod Security Standards（`k8s-pod-security-standards.html`）定义了三个累计递增的安全档位：**`Privileged`**（无限制，仅限集群基础设施系统组件）、**`Baseline`**（阻断已知提权向量，如 `privileged`、`hostNetwork`/`hostPID`/`hostIPC`、`hostPath`、`hostPort`、v1.34+ 禁用探针与 Hook 的 `host` 字段等）、**`Restricted`**（面向生产应用工作负载的强加固标准）。

生产业务命名空间必须通过内置 **Pod Security Admission（PSA）** 标签强制实施 `enforce: restricted`（配合 `audit`/`warn` 灰度验证），并在容器安全基线上叠加只读根文件系统与不可变供应链约束：

| 安全控制项 | 来源层级 | 强制配置规范（Pod / Container `securityContext`） | 防护目标 |
| --- | --- | --- | --- |
| **禁止 Root 运行** | PSS `Restricted` | `runAsNonRoot: true`，且 `runAsUser` 为非零 UID（禁止 `0`） | 防止容器进程一旦逃逸直接获得宿主机 root 权限，限制容器内文件系统篡改 |
| **禁止权限提升** | PSS `Restricted` | `allowPrivilegeEscalation: false` | 阻断子进程通过 `setuid`/`setgid` 二进制或文件 Capabilities 获取高于父进程的权限 |
| **清空 Linux Capabilities** | PSS `Restricted` | `capabilities.drop: ["ALL"]`；`capabilities.add` 留空（仅特例允许 `NET_BIND_SERVICE`，强烈建议改监听 `>1024` 非特权端口以零添加） | 剥离 `NET_RAW`、`SYS_ADMIN`、`CHOWN` 等高危内核能力，极大压缩内核提权攻击面 |
| **强制 Seccomp 系统调用过滤** | PSS `Restricted` | `seccompProfile.type: RuntimeDefault`（或定制 `Localhost`） | 拦截数百个高危或容器无需使用的 Linux 系统调用（Syscall），防御内核 0-day 提权 |
| **禁止共享宿主机命名空间与特权模式** | PSS `Baseline` + `Restricted` | `privileged: false`、`hostNetwork: false`、`hostPID: false`、`hostIPC: false`、禁用 `hostPath` 与 `hostPort`、探针/Hook 禁用 `host` 字段（v1.34+） | 防止绕过网络策略、窃听宿主机进程/内存或通过探针 SSRF 访问宿主机本地接口 |
| **受限卷类型** | PSS `Restricted` | 仅允许 `configMap`、`csi`、`downwardAPI`、`emptyDir`、`ephemeral`、`persistentVolumeClaim`、`projected`、`secret` | 彻底杜绝宿主机任意目录挂载逃逸 |
| **只读根文件系统** | 生产纵深加固基线（叠加于 PSS `Restricted` 之上） | **`readOnlyRootFilesystem: true`**；确需临时目录（如 `/tmp`）时仅挂载带 `sizeLimit` 上限的 `emptyDir` | 即使发生远程代码执行（RCE），攻击者也无法向容器镜像层落盘木马、篡改二进制或撑爆节点根盘 |
| **按需关闭默认 SA Token 挂载** | 生产最小权限基线 | 无需调用 Kubernetes API 的业务 Pod 显式设置 `automountServiceAccountToken: false` | 避免应用失陷后攻击者读取默认挂载的 `/var/run/secrets/kubernetes.io/serviceaccount/token` 横向探测集群 API |

#### 3. 不可变镜像供应链与 Secret 管理规范

- **不可变镜像与 Digest 锁定**：生产部署清单**严禁引用可变标签**（如 `:latest`、`:main`、`:v1`），必须锁定至不可变镜像内容摘要 **`image@sha256:<digest>`**，确保多副本扩容与故障重建拉取到逐字节一致的构建产物；优先选用无 Shell、无包管理器的极简基础镜像（如 Distroless / Scratch），在 CI 阶段生成 SBOM、扫描高危 CVE 并做镜像签名校验（Admission 准入验签）。
- **Secret 生命周期与防泄漏治理**：
  - **禁止静态明文落库与打包**：严禁将 Secret 写入 Dockerfile、镜像层、Git 仓库或普通 `ConfigMap`。
  - **优先动态短生命周期凭据**：访问云资源或内部服务优先采用工作负载联邦身份（Workload Identity / SPIFFE X.509-SVID）与临时令牌，逐步淘汰长期静态 Secret。
  - **规避环境变量全量泄露面**：Kubernetes Secret 默认仅做 Base64 编码（非加密，须确保平台层开启 etcd 静态加密与最小 RBAC 授权）；对于高敏凭据，优先通过 **CSI Secrets Store Provider（内存盘 `tmpfs` 挂载）** 或 `projected` 卷按文件读取，避免敏感值经由环境变量在崩溃转储、`/proc/self/environ` 或调试日志中意外外泄，并配套自动轮换机制。

---

## 3. 工程落地红线与常见误区

1. **红线：严禁在 `livenessProbe`（`/healthz`）中探测外部数据库、缓存或下游微服务**  
   依据 `k8s-pod-lifecycle.html` §`Liveness probe` 与 §`Readiness probe`：`livenessProbe` 失败会触发 kubelet 杀死并重启容器，而外部依赖短暂抖动无法通过重启本应用修复。将外部依赖纳入存活探针会导致全集群副本同步重启雪崩与冷启动连接风暴；`/livez` 必须仅检查进程内部是否死锁/假死，外部依赖异常应由客户端超时、熔断与降级消化。
2. **红线：严禁省略 `preStop` 延迟摘流或令 `terminationGracePeriodSeconds` 小于“摘流延迟 + 存量排空耗时”**  
   依据 `k8s-pod-lifecycle.html` §`Termination of Pods` 与 `twelve-factor-app.html` Factor IX（Disposability）：`EndpointSlice` 变更向 `kube-proxy`/Ingress/LB 传播与 kubelet 停止容器是异步并行的，且 `terminationGracePeriodSeconds` 从 `preStop` 启动即开始倒计时。应用必须以 exec 形式作为 PID 1 捕获 `SIGTERM`，配置 `preStop` 缓冲窗口承接滞后流量，并确保 `terminationGracePeriodSeconds > T_preStop + T_drain + T_cleanup`，杜绝发布/缩容期 502 与 `SIGKILL` 截断事务。
3. **红线：严禁在 `PodDisruptionBudget`（PDB）中设置 `maxUnavailable: 0`（或令 `minAvailable == replicas`），且多副本有状态/无状态生产服务不得裸奔无 PDB**  
   依据 `k8s-disruptions-pdb.html` §`Pod disruption budgets`：零降容发布应由 **Deployment `strategy.rollingUpdate.maxUnavailable: 0` + `maxSurge >= 1`** 实现；而 PDB 约束的是集群 Eviction API，设置 `maxUnavailable: 0`（或单副本配 `minAvailable: 1`）会永久阻塞 `kubectl drain` 与安全补丁升级。生产多副本服务必须配置合理的 `minAvailable` / `maxUnavailable >= 1` 并推荐显式启用 `unhealthyPodEvictionPolicy: AlwaysAllow`。
4. **红线：严禁配置不匹配自身标签的 `TopologySpreadConstraints`，或在单靠 CPU 指标扩缩容时忽略长连接/队列场景与缩容防抖**  
   依据 `k8s-topology-spread.html` §`Known limitations` 与 `keda-concepts.html` §`How KEDA works` / §`Scaling Deployments and StatefulSets`：Pod 未匹配自身 `labelSelector` 会产生 Ghost Pods 导致跨区打散完全失效，滚动更新须配 `matchLabelKeys: ["pod-template-hash"]`；队列消费与长连接服务严禁仅依赖滞后的 CPU HPA，应使用 KEDA `ScaledObject` 驱动并严禁同一工作负载同时挂载两个 HPA/ScaledObject；所有自动扩缩均须设置非对称 `stabilizationWindowSeconds`（快扩慢缩）与 `maxReplicaCount` 硬顶。
5. **红线：严禁在生产命名空间裸奔无 `NetworkPolicy`，或在配置默认拒绝 Egress 与双选择器时踩中 DNS 阻断与 `AND`/`OR` 语法坑**  
   依据 `k8s-network-policies.html` §`Prerequisites`、§`Behavior of to and from selectors` 与 §`Default deny all egress traffic`：实施前须确认 CNI 支持策略执行；启用 `default-deny-all` 后必须显式放行集群 DNS（UDP/TCP 53）Egress；同时指定 `namespaceSelector` 与 `podSelector` 时必须谨慎校验 YAML 缩进（单列表项为 `AND`，双列表项为 `OR`），并通过 `kubectl describe networkpolicy` 复核最终语义。
6. **红线：严禁业务工作负载以 `root`、`privileged`、默认完整 Capabilities 或可写根文件系统上线生产**  
   依据 `k8s-pod-security-standards.html` §`Baseline` & §`Restricted`：生产业务命名空间必须强制执行 PSS `Restricted` 准入策略（`runAsNonRoot: true`、非零 `runAsUser`、`allowPrivilegeEscalation: false`、`capabilities.drop: ["ALL"]`、`seccompProfile.type: RuntimeDefault`、禁用 `host*` 与受限卷），并在此基础上叠加 `readOnlyRootFilesystem: true`（临时目录用带 `sizeLimit` 的 `emptyDir`）及 `automountServiceAccountToken: false`（无需访问 K8s API 时）。
7. **红线：严禁生产清单使用可变镜像标签（`:latest`）或将有状态会话、环境配置与明文 Secret 耦合进容器镜像**  
   依据 `twelve-factor-app.html` Factor III（Config）、Factor VI（Processes）与 Factor X（Dev/Prod Parity）：生产容器必须以不可变 `@sha256:<digest>` 锁定镜像版本并剥离环境硬编码；应用进程严禁依赖本地磁盘持久化状态或单机内存会话；严禁将 Secret 提交 Git、烤入镜像或写入普通 `ConfigMap`，应优先采用动态工作负载身份或外部 Secret 注入并定期轮换。

---

## 4. 与相关标准的配合关系

| 相关标准 | 协作方式与分工边界 |
| --- | --- |
| [HTTP 反向代理与流式传输（SSE / WebSocket / HTTP/2）](../http-proxy-and-streaming/README.md) | 承接长连接场景下的优雅下线与连接驱动扩缩闭环：Pod 收到 `SIGTERM` 进入排空阶段时，HTTP/2 代理须发送 `GOAWAY`、WebSocket 须发送 `Close` 帧并配合带抖动的最大连接存活时长引导客户端平滑重连至新副本，同时 `terminationGracePeriodSeconds` 必须覆盖长连接排空预算；边缘长连接服务应由活跃连接数驱动 KEDA 扩缩而非单看 CPU |
| [PostgreSQL 多租户隔离、连接池与零停机迁移](../postgres-multi-tenancy-and-migrations/README.md) | 保障弹性扩缩容与滚动发版期间的数据层稳定：KEDA/HPA 急速扩容或 `maxSurge` 发版会瞬间放大后端连接数，必须配合 PgBouncer `Transaction Pooling` 与 `maxReplicaCount` 上限防止打爆 PostgreSQL 最大连接数；滚动更新期间新旧版本 Pod 并存要求 DDL 严格遵循 Expand-and-Contract 向前/向后兼容；同时严禁在 `livenessProbe` 中直连探测数据库 |
| [OpenTelemetry 可观测性、W3C 链路传播与结构化遥测](../opentelemetry-and-telemetry/README.md) | 支撑优雅停机零丢遥测与业务指标驱动扩缩：容器收到 `SIGTERM` 排空完在途请求后，必须在退出前执行 OTel SDK `Shutdown`/`ForceFlush` 避免丢失末批故障 Span 与 Wide Event；应用暴露的低基数业务 Metrics（队列深度、并发请求、错误率）既是 KEDA/Prometheus 扩缩输入，也用于监控探针失败率、驱逐事件与跨 AZ 流量均衡度 |
| [SPIFFE & mTLS 工作负载身份标准](../spiffe-mtls/README.md) | 补齐 L4 `NetworkPolicy` 无法覆盖的传输加密与强身份边界：`NetworkPolicy` 负责在网络层收敛 IP/端口最小暴露面，SPIFFE/mTLS 在此之上提供短生命周期 X.509-SVID 双向加密认证，消除静态 Secret 分发与轮换痛点，二者叠加构成云原生东西向纵深零信任防线 |

---

## 5. 本地官方原文索引

完整归档元信息（文件大小、SHA-256 校验和、官方来源 URL）见 `./sources/SOURCES.md`。

| 本地文件 | 官方文档名称 | 核心查阅章节与主题 |
| --- | --- | --- |
| `twelve-factor-app.html` | The Twelve-Factor App | Factor III（Config）、Factor VI（Processes 无状态）、Factor VIII（Concurrency 进程并发模型）、Factor IX（Disposability 快速启动与优雅终止）、Factor X（Dev/Prod Parity） |
| `k8s-pod-lifecycle.html` | Pod Lifecycle — Kubernetes Documentation | §`Container probes`（`startupProbe` / `livenessProbe` / `readinessProbe` 语义与交互）、§`Termination of Pods`（优雅停机、`SIGTERM`/`SIGKILL` 与 `terminationGracePeriodSeconds`）、§`Pod conditions` |
| `k8s-disruptions-pdb.html` | Disruptions (PodDisruptionBudget) — Kubernetes Documentation | §`Voluntary and involuntary disruptions`、§`Pod disruption budgets`（Eviction API、不阻断滚动更新、`AlwaysAllow` 不健康驱逐策略）、§`Separating Cluster Owner and Application Owner Roles` |
| `k8s-topology-spread.html` | Pod Topology Spread Constraints — Kubernetes Documentation | §`Spread constraint definition`（`maxSkew` / `minDomains` / `topologyKey` / `whenUnsatisfiable` / `matchLabelKeys`）、§`Comparison with podAffinity and podAntiAffinity`、§`Known limitations`（缩容不均衡、缩零节点池与 Ghost Pods） |
| `k8s-network-policies.html` | Network Policies — Kubernetes Documentation | §`Prerequisites`（CNI 要求）、§`Behavior of to and from selectors`（`AND` vs `OR` 缩进差异）、§`Default policies`（默认拒绝 Ingress/Egress 及 DNS Caution）、§`What you can't do`、§`NetworkPolicy's impact on existing connections` |
| `k8s-pod-security-standards.html` | Pod Security Standards — Kubernetes Documentation | §`Profile Details`（`Privileged` / `Baseline` / `Restricted` 全量控制表：`runAsNonRoot`、非零 `runAsUser`、`allowPrivilegeEscalation: false`、`capabilities.drop: ["ALL"]`、`seccompProfile`、v1.34+ 探针 `host` 限制）、§`Policy Instantiation` |
| `keda-concepts.html` | KEDA Concepts — Kubernetes Event-driven Autoscaling | §`How KEDA works`、§`KEDA Architecture`（`keda-operator` 0↔1 / `keda-metrics-apiserver` + HPA 1↔N / `keda-admission-webhooks`）、§`KEDA Custom Resources`（`ScaledObject` / `ScaledJob` / `TriggerAuthentication`）、§`Scaling Deployments and StatefulSets`（CPU/Memory 不可缩至零） |
