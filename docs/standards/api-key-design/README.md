# API Key 与结构化令牌设计规范速查导读

> **标准/参考全称**：IETF RFC 6750（OAuth 2.0 Bearer Token Usage）、OWASP REST Security Cheat Sheet、现代结构化认证令牌工程实践（以 GitHub Token Format 为代表）  
> **发布机构**：IETF / OWASP / 行业安全工程实践  
> **当前版本**：RFC 6750（Standards Track，2012-10）；OWASP Cheat Sheet Series（持续更新）；结构化令牌格式实践（2021–2023）  
> **一句话定位**：定义面向开发者与机器客户端的**高熵、可离线识别、可安全存储与平滑轮换**的 API Key 设计、传输、校验与全生命周期治理规范。

---

## 1. 核心定位与适用边界

### 解决什么问题
- **外部客户端与自动化脚本接入**：为第三方开发者、CLI、CI/CD 流水线、Webhook 及低摩擦 API 调用提供易于签发与撤销的不透明凭证（Opaque Token）。
- **防泄漏快速检测（Secret Scanning）**：通过可识别前缀、明确分隔符与离线校验和，让代码仓库扫描器与网关无需查库即可毫秒级精准识别误提交的泄露密钥，大幅降低误报。
- **配额、限流与计费归因**：将每次 REST 调用精确关联到调用主体、应用或租户，用于速率限制（`429`）与用量计量。

### 不解决什么问题
- **不替代人类交互式认证与强持有证明**：API Key 本质上是 **Bearer 凭证**——任何拿到字符串的人均可直接冒用，无私钥持有证明；OWASP 明确要求**不要仅靠 API Key 保护高度敏感或关键业务资源**。
- **不替代浏览器端用户会话**：严禁将静态长期 API Key 嵌入前端 SPA/移动端安装包中代替 Cookie 会话或 OAuth 2.0 PKCE 短期令牌。
- **不适用于内部微服务高频东西向互信**：内部服务间认证应优先使用短生命周期、自动轮换的工作负载身份（如 SPIFFE/mTLS 或短期 OAuth Client Credentials）。

---

## 2. 核心模型与关键条款拆解

### 2.1 现代结构化 API Key 编码格式

以 GitHub 令牌格式改革为代表的现代结构化设计彻底淘汰了“40 位纯 Hex 字符串”（易与 Git SHA-1 混淆、扫描误报率极高）：

```text
  前缀 (Prefix)    分隔符       随机高熵载荷 (Random Payload)          离线校验和 (Checksum)
┌───────────────┐ ┌───┐ ┌──────────────────────────────────────┐ ┌──────────────────────┐
│   org_pat     │ │ _ │ │  30+ 位 CSPRNG Base62 随机字符          │ │  6 位 Base62 CRC32   │
└───────────────┘ └───┘ └──────────────────────────────────────┘ └──────────────────────┘
  标识归属与类型   非Base64   ≥160-bit 熵（30位Base62 ≈ 178-bit）    32-bit 校验和，左侧补零
                  双击全选
```

| 组成字段 | 设计标准与理由 | 关键量化指标（参考实践） |
| --- | --- | --- |
| **可识别前缀（Prefix）** | 由“厂商/系统标识 + 凭证类型码”构成（如 `ghp`/`gho`/`ghu`/`ghs`/`ghr`，或 `<env>_<type>`），一眼区分环境与密钥类别 | 单靠明确前缀即可将 Secret Scanning 误报率降至约 **0.5%** |
| **分隔符（Separator）** | 推荐使用下划线 `_`：**不属于标准 Base64 字符集**，防止随机 Base64/SHA 碰撞；且在编辑器/终端中**双击即可选中整串密钥**（`-` 会截断选中） | 长度固定 1 字符（`_`） |
| **高熵随机载荷（Entropy）** | 必须由密码学安全伪随机数生成器（CSPRNG）生成，推荐 Base62（`[A-Za-z0-9]`）编码以在较短长度下实现更高熵并避免转义问题 | 下限 **≥128 bit**，推荐 **160–256 bit**（30 位 Base62 ≈ 178 bit，高于旧 40 位 Hex 的 160 bit） |
| **离线校验和（Checksum）** | 对载荷（或前缀+载荷）计算 **CRC32（32 bit）** 后做 Base62 编码并左补零至 6 位；扫描器与网关可**免查库离线剔除伪造/误匹配串** | 仅需 6 字符即可近乎消除 Secret Scanning 离线误报 |

### 2.2 传输规范与标准 HTTP 响应（RFC 6750 & OWASP REST Security）

| 维度 | 规范要求 | 正确示例 / 禁止示例 |
| --- | --- | --- |
| **传输加密** | 全程强制 HTTPS/TLS 并校验服务端证书链（RFC 6750 §5.3） | 禁止任何明文 HTTP 传输 |
| **携带位置** | 首选标准请求头 `Authorization: Bearer <token>`（RFC 6750 §2.1）；`GET` 请求敏感凭证必须放 Header | **严禁**放入 URL Query（`?apiKey=...`），避免泄露至接入日志、浏览器历史与 `Referer` 头 |
| **认证失败响应** | 缺少或无效密钥返回 `401 Unauthorized` + `WWW-Authenticate: Bearer error="invalid_token"`（RFC 6750 §3.1） | **严禁**返回 `200 OK` 加空响应体（调用方无法区分“无数据”与“未认证”） |
| **越权 / 限流响应** | 合法密钥但缺少所需 Scope 返回 `403 Forbidden`（`error="insufficient_scope"`）；触发限流返回 `429 Too Many Requests` | 配合统一泛化错误消息，不泄露堆栈或密钥存在性细节 |
| **服务端存储与校验** | 创建时仅展示一次明文；服务端仅存 **Key ID/展示前缀 + 单向加密哈希（SHA-256 或带服务端 Pepper 的 HMAC-SHA-256）**，校验时采用**常量时间比较** | 禁止明文落库；高熵随机 Key 无需 bcrypt/Argon2 慢哈希，避免高并发 API 网关 CPU 瓶颈 |

### 2.3 轮换宽限期与凭证生命周期

```mermaid
sequenceDiagram
    participant Admin as 管理员 / 自动化系统
    participant IAM as 密钥管理服务
    participant Client as 客户端应用
    participant GW as API 网关

    Admin->>IAM: 1. 触发轮换（创建 Key_v2，设置 Key_v1 宽限过期时间）
    IAM-->>Admin: 返回 Key_v2 明文（仅此一次）
    Note over IAM,GW: 双活宽限窗口（如 24h–7d）：Key_v1 与 Key_v2 同时有效
    Client->>GW: 2. 平滑发布新配置，切换为 Key_v2（期间旧节点仍可用 Key_v1）
    GW-->>Client: 通过哈希校验与 Scope 检查，记录 Key_ID 使用指标
    Admin->>IAM: 3. 确认 Key_v1 调用归零后提前撤销，或等待宽限期自动到期失效
    Note over IAM,GW: 紧急泄露场景：跳过宽限期，立即同步失效 Key_v1 并失效缓存
```

### 2.4 PAT（个人访问令牌）vs. Service Account（服务账号密钥）

| 对比维度 | PAT（Personal Access Token） | Service Account / Machine API Key |
| --- | --- | --- |
| **绑定主体** | 绑定到具体人类用户账号 | 绑定到独立的非人类主体（应用、组织、项目或机器人账号） |
| **权限模型** | 不得超过所属用户的权限上限，支持进一步缩小为细粒度 Scope（Fine-Grained PAT） | 严格按任务独立授予最小权限（RBAC/Scope），不依赖任何员工角色 |
| **人员离职影响** | **员工离职/账号禁用时必须自动连带吊销**，防止离职后门 | 与员工生命周期解耦，避免单人离职导致生产流水线大面积中断 |
| **典型场景** | 个人本地 CLI、个人脚本、开发者临时调试 | 生产环境系统集成、CI/CD 自动化部署、服务端定时任务 |
| **生命周期治理** | 强烈要求强制默认过期时间（如 30–90 天）与活跃度审计 | 优先升级为短期 OAuth 2.0 Client Credentials / Workload Identity；若用长期 Key 须强制轮换计划与 IP/Scope 限制 |

---

## 3. 工程落地红线与常见误区

1. **红线：严禁在 URL Query String、应用日志、错误堆栈或监控指标中记录完整 API Key**  
   RFC 6750 §2.3 与 OWASP REST Security Cheat Sheet 均指出 URL 参数会被代理、CDN、Web 服务器默认落盘；审计日志中仅允许记录脱敏后的 `key_id` 或前 8–12 位公开识别前缀。
2. **红线：服务端严禁明文持久化 API Key，必须只存不可逆哈希并以常量时间比对**  
   即便数据库只读备份泄露，攻击者也无法直接提取可用 Key；高熵随机密钥（≥128 bit）使用 SHA-256 或 HMAC-SHA-256（带密钥 Pepper）即可在防离线碰撞的同时满足网关微秒级校验延迟。
3. **红线：生产系统与团队共享自动化严禁使用个人 PAT**  
   将生产任务绑定到个人 PAT 会引发“员工离职即停服”与“离职员工账号不敢禁用”的双重治理灾难；生产机器接入必须使用独立 Service Account 凭证或短生命周期令牌。
4. **红线：默认拒绝“永不过期 + 全局超级权限（Wildcard Scope）”的 API Key**  
   签发流程必须强制绑定最小 Scope（如 `read:orders`）与明确过期时间；严禁仅凭一把静态 API Key 直接开放高危管理接口（如账户删除、权限提权、支付提现），高危端点需叠加 mTLS、IP 白名单或二次认证。
5. **红线：严禁用普通字符串 `==` 比对哈希或未校校验和直接高频查库**  
   哈希比对必须使用常量时间函数（如 `subtle.ConstantTimeCompare` / `hmac.compare_digest`）防时序侧信道；网关前置格式与 CRC32 校验可挡住海量随机畸形流量，防止数据库穿透 DoS。
6. **误区：把 API Key 的缓存时间设得过长导致“撤销不生效”**  
   若网关本地缓存校验结果，必须配短 TTL 或事件驱动的撤销广播（Pub/Sub / Denylist），确保在密钥泄露应急处置时秒级阻断。

---

## 4. 与相关标准的配合关系

| 相关标准 | 协作方式与分工边界 |
| --- | --- |
| [OAuth 2.0 / 2.1](../oauth-2.0-2.1/README.md) | 涉及第三方代表用户委托授权或需要自动刷新短期令牌时，应使用 OAuth 2.0/2.1 而非静态 API Key；Bearer 传输格式共用 RFC 6750 |
| [SPIFFE & mTLS](../spiffe-mtls/README.md) | 内部微服务与云原生工作负载间认证应采用 SPIFFE/mTLS 替代静态 API Key；高安全外部 API 可在 API Key 之外叠加 mTLS |
| [NIST SP 800-53 访问控制与审计](../nist-sp-800-53-iam-audit/README.md) | 指导 API Key 的生命周期审批、过期清理（`AC-2`）、最小 Scope（`AC-6`）以及密钥创建/使用/撤销审计（`AU-2`/`AU-3`） |
| [AWS 多租户 SaaS 架构](../aws-saas-architecture/README.md) | API Key 必须严格绑定唯一 `tenant_id`，由认证中间件解析后注入不可伪造的 Tenant Context，禁止依赖请求体自报租户 |
| [OWASP Web 认证与会话安全](../owasp-auth-session/README.md) | 浏览器端用户态应采用 `HttpOnly` Cookie 会话 + CSRF 防护，不应将 API Key 存入 `localStorage` |

---

## 5. 本地官方原文索引

完整归档元信息（校验和、官方 URL）见 `./sources/SOURCES.md`。

| 本地文件 | 官方文档名称 | 核心查阅章节 |
| --- | --- | --- |
| `github-token-format-blog.html` | Behind GitHub's new authentication token formats | Identifiable prefixes、`_` 分隔符、CRC32 Base62 Checksum、熵值计算对比 |
| `rfc6750-bearer-token.txt` | RFC 6750: OAuth 2.0 Bearer Token Usage | §2.1 Authorization Header、§2.3 Query 风险、§3.1 错误码、§5 安全建议 |
| `owasp-rest-security-cheat-sheet.md` | OWASP REST Security Cheat Sheet | API Keys 章节、Sensitive information in HTTP requests、HTTP 状态码规范（401/403/429） |
