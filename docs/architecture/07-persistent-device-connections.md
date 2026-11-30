# A7 · 常驻设备反向长连接工程规范（`kernel/tunnel` & `tunnel-gateway`）

- **定位**：为 Memoh 的 **`Machine`**（用户电脑 7×24h 在线反向长连接，向云端 Agent 提供本地终端、文件流与命令执行）以及未来所有常驻边缘节点/企业连接器，定义平台底座提供的**业务无关长连接原语（`kernel/tunnel`）**、专用接入网关契约（`tunnel-gateway`）与工程红线。
- **状态**：`Proposed Baseline`（Outbound-First、Presence 寻址直连、零 K8s 耦合、分批优雅排空与设备身份隔离已锁为基线；剩余 **3 项选型与分工（A7-D1 ~ A7-D3）** 留给平台与 Memoh 团队共评）。
- **术语约定**：`kernel/tunnel` 保持 **100% 业务无关**（严禁出现 `machine`/`bot` 等业务名词），统一以 `(team_id, namespace, peer_id)` 抽象；`domains/machine` 仅作为使用 `namespace="machine"` 的典型接入方示例。工程术语见 [架构术语词典](glossary.md)，机器身份术语见 [IAM 术语词典](../domains/iam/glossary.md)。
- **关联纯技术标准**：[HTTP 代理与流式传输（RFC 6455 / 8441）](../standards/http-proxy-and-streaming/README.md) · [OAuth 2.0 / 2.1（Device Flow）](../standards/oauth-2.0-2.1/README.md) · [SPIFFE & mTLS](../standards/spiffe-mtls/README.md) · [CloudEvents 与退避抖动](../standards/cloudevents-and-transactional-outbox/README.md) · [云原生高可用与最小暴露面安全](../standards/cloud-native-ha-and-security/README.md)。

---

## 一、为什么必须与统一 `api` 物理剥离？

7×24h 常驻反向隧道与普通 Web 请求的流量模型完全不同：
1. **防业务发版引发全网重连雪崩**：`api` 迭代频繁（可能每日多次滚动发布）；若数万台用户电脑直连 `api`，每次发版都会触发万人齐刷刷断连重连，瞬间打死认证与数据库。
2. **保护普通 Web 连接池与超时策略**：`api` 针对常规浏览器请求与对话流设置了短空闲超时与连接配额，不能被 7×24h 空闲长连接挤占。
3. **架构解耦**：由极薄、极低变更频率的 **`tunnel-gateway`** 专门托管常驻连接，`api` 每天发 10 次版，用户电脑连接**纹丝不动、零重连**。

---

## 二、行业共识基线（对标 Cloudflare Tunnel / AWS SSM / Tailscale / VS Code Tunnels）

以下 4 条为全行业常驻反向隧道架构的绝对共识，在 2.0 直接锁为强制规范：

1. **Outbound-First（仅设备侧出站连接 443 端口 TLS）**：用户电脑/边缘节点零公网入站端口，由本地守护进程主动向外拨号至公网 `wss://connect.<root>:443`（或 HTTP/2），天然穿透家用 NAT、企业防火墙与 CGNAT。
2. **传输连接与业务执行状态彻底解耦**：隧道发生瞬时网络抖动或换连时，绝不杀死设备侧正在运行的命令、终端会话或 Agent 循环；断线重连后支持按会话 ID 恢复挂接。
3. **守护进程监督 + 心跳探活 + 退避抖动重连**：客户端必须受 OS 级守护进程托管（macOS `launchd` / Linux `systemd` / Windows Service）；应用层强制双向心跳（如每 20s 一次、连续 3 次超时即 60s 摘除半开僵尸连接）；断线重连强制 **[指数退避 + Full Jitter](glossary.md#dlq-full-jitter)**（如 `1s → 60s`）。
4. **独立设备身份与最小权限（纳入 IAM 2.0 机器面）**：严禁在用户电脑落盘人类长期浏览器 Cookie 或高权 API Key；通过 [OAuth Device Flow](../domains/iam/glossary.md#pkce-device-flow) / 一次性激活码完成设备注册，签发绑定唯一 `team_id` 与极窄权限（如 `tunnel:connect`）的独立可轮换凭证；管理页一键踢线时通过 Redis Pub/Sub 广播对应网关**毫秒级掐断物理连接并吊销凭证**。

---

## 三、核心架构：[Presence 路由表](glossary.md#presence-routing) + 点对点双向流 + 零 K8s 耦合

因为 Memoh `Machine` 明确承载**交互式终端（PTY）与文件流**（要求低延迟、有序与 TCP 背压），**严禁把字节流灌进无背压的 Redis Pub/Sub**；平台采用「极轻 Redis Presence 通讯录 + 内部 ConnectRPC 双向流点对点直连」：

```mermaid
flowchart LR
    subgraph EdgeDevice["用户电脑 / 边缘节点（仅出站 443）"]
        Daemon["本地守护进程\n(多路复用：pty / file / cmd / ping)"]
    end

    subgraph TunnelPlane["专用常驻连接面（极低变更频率）"]
        TGW1["tunnel-gateway 实例 A\nINTERNAL_ADVERTISE_ADDR=10.0.1.8:9090"]
        TGW2["tunnel-gateway 实例 B\nINTERNAL_ADVERTISE_ADDR=10.0.1.9:9090"]
    end

    subgraph Registry["极轻在线通讯录（不走业务字节流）"]
        Redis["Redis Presence\ntunnel:{ns}:{team}:{peer} -> {addr, conn_id}\nTTL 45s · 15s 心跳续期 · Lua CAS 删键"]
    end

    subgraph BizPlane["业务计算面（统一无状态 api）"]
        Biz["domains/machine -> kernel/tunnel.Dialer\nOpenStream(ctx, Target{team, 'machine', peer}, 'pty')"]
    end

    Daemon -->|"1. 出站 wss://connect.root:443"| TGW1
    TGW1 -->|"2. 认证后注册/续期路由 (~200B)"| Redis
    Biz -->|"3. 查通讯录拿 addr + conn_id"| Redis
    Biz <-->|"4. 内部 ConnectRPC 双向流\n一跳直连 (终端/文件字节流不经 Redis)"| TGW1
```

### 1. 业务无关的平台底座原语（`kernel/tunnel`）
平台内核绝不引入任何 `machine` / `bot` 等业务词汇（CI `boundarycheck` 硬拦截），仅提供极简通用通道接口：

```go
// kernel/tunnel — 100% 业务无关，可供 machine / connector / runner 等任意域复用
type Target struct {
    TeamID    uuid.UUID // 平台统一隔离根，内核强校验防跨团队操控
    Namespace string    // 接入域命名空间，如 "machine" / "connector" / "runner"
    PeerID    string    // 对端不透明唯一标识
}

type Dialer interface {
    // channel 为多路复用子流标签（如 "pty" / "file" / "cmd"），内核仅透传不做业务解释
    OpenStream(ctx context.Context, target Target, channel string) (io.ReadWriteCloser, error)
    Disconnect(ctx context.Context, target Target, reason string) error // 广播秒级踢下线
}
```

* **Memoh 业务域接入方式**：`domains/machine` 仅需封装 10 行强类型适配（如 `OpenTerminal(ctx, teamID, machineID)` 内部调用 `tunnel.Dialer.OpenStream(ctx, Target{TeamID, "machine", machineID}, "pty")`），业务代码完全不感知 Redis、Pod IP 或连接寻址。
* **内核自动兜底细节**：
  * **Lua CAS 防误删**：网关断开旧连接清理 Redis 时，仅在当前存储的 `conn_id` 与自身一致时才 `DEL`，避免误删设备刚刚重连写到新实例上的路由；
  * **陈旧路由单次自愈重试**：`OpenStream` 拨号到目标实例时若返回 `conn_id` 失配（设备刚好完成换连），内核自动刷新一次 Presence 路由并无感重试。

### 2. 彻底零 K8s 耦合 + 本地开发无缝切换
Go 代码中**严禁引入任何 Kubernetes SDK（`client-go`）**，寻址完全依赖标准配置项 `INTERNAL_ADVERTISE_ADDR`（`host:port` 字符串）与 `Dialer` 双实现：
* **K8s 生产 / Staging**：运维通过标准 K8s Downward API 注入 `MEMOH_INTERNAL_ADVERTISE_ADDR=$(POD_IP):9090`，配合 `NetworkPolicy` 仅放行 `api -> tunnel-gateway:9090` 与内部 mTLS；
* **本地多进程联调（`make dev-split`）**：环境变量配为 `127.0.0.1:19090`（可同时起 `19090` / `19091` 两个本地网关实测跨实例寻址与换连），运行与生产 100% 同一套代码；
* **本地单进程模式（`make dev` / `local-allinone`）**：自动装配极简 **`InProcessDialer`**（直接查本进程内存表走内存管道直通，配合 `FakePeerDaemon` 离线断点调试终端与文件流）。

---

## 四、平滑运维、防惊群排空与安全红线

1. **连接内多路复用防队头阻塞**：单条 24h 连接上必须启用流级多路复用（如 `yamux` 或带 `stream_id` 的轻量帧协议），确保传输一个 50 MiB 文件时不会卡死并行的终端敲键与心跳帧；对单子流施加读写背压与流量上限。
2. **[分批驱逐（Staggered Drain）+ 建新断旧（Make-Before-Break）](glossary.md#staggered-drain-mbb)**：
   * 正常长期连接按 **24h ± 2h 随机抖动** 主动下发 `Reconnect` 控制帧，客户端先与新实例建好新连接再优雅关闭旧连接（零业务中断）；
   * 网关滚动发布收到 `SIGTERM` 时，严禁 1 秒内同时踢断全部连接——在 90–120s 宽限期内按固定速率（如每秒 100 台）匀速下发 `Reconnect` 帧分批驱逐，彻底削平重连尖峰。
3. **「快扩慢缩」弹性策略与防高基数**：
   * `tunnel-gateway` 通过 KEDA 按**单 Pod 活跃连接数 + 内存占用**触发扩容，**缩容设置长冷却窗口（如 15–30 分钟）与极小步长**，避免负载轻微波动反复踢连；
   * **严禁将 `peer_id` / `machine_id` 放入 Metrics Label**（防撑爆 VictoriaMetrics），仅记录聚合连接数与状态码，详细上下线事件进 Wide Event 日志与 Team 审计流。
4. **不可信客户端安全边界**：`tunnel-gateway` 严禁直连任何业务数据库；所有从边缘设备回传的文件流与输出一律视为不可信输入，由业务域校验大小与路径合法性；设备身份 `team_id` 严格取自已验签凭证，绝不信任客户端帧内自报的团队 ID。

---

## 五、留给平台与 Memoh 团队共评的决策清单（A7-D1 ~ A7-D3）

| 编号 | 待拍板议题 | 备选方案与核心权衡 | 倾向与讨论要点 |
| --- | --- | --- | --- |
| **A7-D1** | **`tunnel-gateway` 维护归属？** | **A. 平台团队提供通用 `kernel/tunnel` + `tunnel-gateway` 底座外壳，Memoh 团队仅负责 `domains/machine` 业务协议与客户端 Daemon**：复用平台鉴权、排空、观测与 `NetworkPolicy` 规范，零重复造轮子<br>**B. 平台只定本规范与 IAM 设备鉴权，由 Memoh 团队独立维护专用 `machine-gateway` 进程**：Memoh 迭代定制自由度更高，但需自行落实排空与 Presence 细节 | 偏向 **A（平台出通用 `tunnel-gateway` 壳与 `kernel/tunnel` SDK，业务协议完全透传给 Memoh 域）**，未来新增企业连接器也能直接复用 |
| **A7-D2** | **公网边缘传输协议？** | **A. 统一 `WebSocket over TLS (:443)`**：穿企业代理与各类 L7 负载均衡兼容性最高，生态成熟（AWS SSM / VS Code 路线）<br>**B. 首选 `ConnectRPC HTTP/2` 双向流 + 自动降级 `WebSocket`（参考 Kibotos `frameStream`）**：正常网络下 HTTP/2 原生多路复用开销更低，受限网络自动回落 WS，但客户端双模实现略复杂 | 起步偏向 **A（纯 `wss://:443` + 应用层多路复用）**，最稳最省心；若有超高吞吐并发需求再演进至 **B** |
| **A7-D3** | **连接内多路复用协议选型？** | **A. 成熟 Go 流复用库 `hashicorp/yamux`（跑在单一 WS 二进制流之上）**：开箱自带标准 `net.Conn` / `io.ReadWriteCloser` 流语义、独立流级窗口背压与半关闭，零手写状态机 Bug<br>**B. 轻量自定义帧协议 `[stream_id][opcode][payload]`**：跨多语言客户端（如纯 JS/Rust Daemon）更容易独立实现，需自测流控与半关闭边界 | 若客户端 Daemon 用 Go 写，强烈偏向 **A（`yamux`）**；若客户端 Daemon 为 TypeScript / Rust 等非 Go 语言，优先评估 **B** 或 `WebSocket + 标准精简多路复用规范` |
