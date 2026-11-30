# Memoh Cloud 2.0 · IAM 架构基线与决策清单

- **定位**：Memoh Cloud 2.0 全新重写阶段的 IAM 完整调研结论与架构基线文档。
- **状态**：`Proposed Baseline`（行业公认标准与已明确方向已锁定为 2.0 基线；剩余 **7 项产品/团队决策（D1–D7）** 待团队评审拍板）。
- **术语约定**：项目内统一使用 **团队（`Team` / `team_id`）** 作为资源归属与多团队隔离根单元（仅在对照外部权威标准原文时括注原词）。
- **标准参考库**：本文依据的纯技术标准说明与官方原文均归档在 [../../standards/README.md](../../standards/README.md)；陌生术语的通俗解释与正反例统一见 [术语词典](glossary.md)。

---

## 一、IAM 2.0 结构模型：「3 类主体面 × 4 大能力支柱」+ 边界减法

Memoh Cloud 2.0 的 IAM 采用正交结构建模：**客户 / 职员 / 机器**是彼此平行且严格隔离的**三大主体面**；针对每类主体，存在严格顺序依赖的是**请求时访问链路（AuthN → Session & Context → AuthZ）**，**生命周期与供给面**与之并行，**安全审计与防滥用**作为横切护栏贯穿全盘：

```mermaid
flowchart TB
    subgraph Principals["维度一：三大独立主体面（物理/逻辑严格隔离）"]
        direction LR
        P_Cust["客户面 (CIAM)\nUser / Team(根) / Membership"]
        P_Staff["职员面 (Workforce)\n独立 Staff / Authentik OIDC / Break-Glass"]
        P_Mach["机器面 (Machine / NHI)\nTeam API Key / 平台 Token / Workload / Agent"]
    end

    subgraph Runtime["维度二-A：请求时访问链路（严格顺序流）"]
        direction LR
        R1["① 认证 (AuthN)\n客户: Passkey/OAuth/OTP\n职员: Authentik OIDC\n机器: API Key / mTLS"]
        R2["② 会话与上下文 (Session & Context)\n客户: Cookie / Ticket\n职员: 独立会话\n机器: 预检缓存 -> 统一 AuthContext"]
        R3["③ 授权 (AuthZ)\n团队 Permission 化 RBAC\n职员职能分级\n机器最小 Scopes"]
        R1 --> R2 --> R3
    end

    subgraph Lifecycle["维度二-B：生命周期与供给面（与请求链路并行）"]
        direction LR
        L_Cust["客户生命周期\nWaitlist 解耦 / 邀请 / 单免费团队槽位(TCC)\nOwner 转让 / GDPR 删号与删队 / SCIM 预留"]
        L_Staff["职员生命周期\nAuthentik(飞书) 同步入转调离\n离线 Break-Glass 恢复通道"]
        L_Mach["机器凭证生命周期\n统一前缀+CRC32 签发 / 重叠平滑轮换宽限期\n过期与即时吊销"]
    end

    Audit["横切护栏：安全审计与防滥用（贯穿全盘）\nAuth / Staff / Team 三类 Append-Only 审计流 · 限流防爆破 · 防枚举 · 零凭据泄漏"]
    OutOfScope["边界减法（明确移出 IAM）\n活跃度统计 (Analytics) · 运行时开关 (Flags) · 计费/合规区域归属校准"]

    Principals --> Runtime
    Principals --> Lifecycle
    Audit -.-> Runtime
    Audit -.-> Lifecycle
    Runtime -.->|"仅发领域事件解耦"| OutOfScope
```

### 边界减法（已确定移出 IAM）
1. **活跃度统计彻底移出 IAM**：不再在 IAM 内维护 `user_activity_daily` 或 `conversation_activity` 等任何分析表；IAM 只向事件总线发出标准化认证与团队事件（`iam.session.authenticated`、`iam.team.created` 等），由独立 **Analytics / Telemetry** 管道消费聚合。
2. **运行时功能开关移出 IAM**：`feature_flags` 归入独立配置/开关能力，IAM 仅作为读取方消费，不再承担开关宿主职责。
3. **地理与合规属性收口到 Team**：计费币种、税区、数据驻留区归属 `Team` 实体，不再在 User 资料上放不可变国家字段与之打架。

---

## 二、已按业界标准锁定的 2.0 技术基线

### 1. 主体与领域本体（[三类主体面](glossary.md#principal-planes) + Build vs Buy）
* **Team-as-Owner / Organization of One（所有资源归属团队）**（参见 [AWS 多租户 SaaS 架构](../../standards/aws-saas-architecture/README.md)）：所有业务资源、配额、订阅、钱包、发票、API Key 与数据隔离一律归属 `Team`，`User` 仅作为登录主体与操作人审计字段（`created_by`/`actor_id`）。个人注册默认创建 1 人 `Team`，彻底杜绝“资源既可能属 User 又可能属 Team”的多态归属。
* **客户面与职员面物理隔离**（参见 [AWS SaaS 架构](../../standards/aws-saas-architecture/README.md)、[NIST SP 800-53](../../standards/nist-sp-800-53-iam-audit/README.md)）：客户表彻底删除 `platform_role`；独立建设 `staff_users` + `staff_sessions`（与客户 `user_id` 零外键关系），客户表任何漏洞均无法穿透至平台管理面。
* **机器主体一等化（不借用假人账号）**（参见 [API Key 设计规范](../../standards/api-key-design/README.md)）：生产脚本与集成一律绑定团队级凭证（Team API Key / Service Account）而非个人账号，避免员工离职导致生产中断；平台自动化 Token 归属职员/运营侧，与客户账号隔离。
* **Build vs Buy 边界**：
  * **自研**：User / Team / Membership / 权限骨架 / 会话 / 凭证归属与生命周期编排；
  * **用成熟协议库**：WebAuthn（如 `go-webauthn/webauthn`）、OAuth/OIDC 客户端，绝不手写加密或协议解析原语；
  * **外接**：职员面直接对接公司现有 **Authentik（[OIDC](../../standards/oidc/README.md)）**；未来大客户 **[SAML 2.0](../../standards/saml-2.0/README.md) / [SCIM 2.0](../../standards/scim-2.0/README.md)** 绝不自研 XML/SCIM 解析，也不挂进内部员工 Authentik，按需外接 WorkOS（托管+自助门户）或 BoxyHQ（开源自托管）将其翻译为标准 OIDC + 标准化事件。

---

### 2. 请求时访问链路（认证 → 会话与上下文 → 授权）

#### 2.1 认证（AuthN）
* **客户侧核心认证组合（密码登录去留待定，见 D7）**：主推 **[Passkey (WebAuthn / FIDO2)](../../standards/webauthn-passkeys/README.md) + 社交 [OAuth / OIDC](../../standards/oidc/README.md) + 6 位 Email OTP**（认证保证级别见 [NIST SP 800-63-4](../../standards/nist-sp-800-63/README.md)）。**是否彻底移除传统密码登录留待团队与产品拍板（见第三节 D7）**：
  * 若选**纯无密码**：客户侧无密码凭据，省去改密、找回密码流与撞库面；
  * 若选**保留密码作为可选登录方式**：密码凭据独立建表（不写进 `iam.users` 主表），严格执行 [NIST SP 800-63B-4](../../standards/nist-sp-800-63/README.md) 与 [OWASP](../../standards/owasp-auth-session/README.md) 现代基线——`Argon2id` 慢哈希存储、允许长达 ≥64 字符且支持空格/Unicode、按泄露密码库（Breached Password Check）拦截弱口令、禁止强制大小写/特殊字符组合规则与周期性强制改密，并支持搭配 Passkey 或 [TOTP](../../standards/totp-hotp/README.md) 开启 MFA。
* **Passkey 四个不可逆硬规范**（详见 [WebAuthn & Passkeys](../../standards/webauthn-passkeys/README.md)）：
  1. **[`rpID` 域名隔离](glossary.md#rpid)**：参考 GitHub（`github.com` vs `github.io`）与 Vercel（`vercel.com` vs `vercel.app`），沙箱预览等用户可控内容必须使用**独立根域名**，严禁与主站 Passkey 共享根域（防止沙箱脚本污染主站钥匙串或破坏 `SameSite` 隔离）；服务端同时强校验 `clientDataJSON.origin` 与 `rpIDHash`。
  2. **兼容[同步型 Passkey](glossary.md#synced-passkey)**：结合 `BE`（是否可云同步）标志判断，iCloud / Google / 1Password 同步密钥的 `signCount` 合法恒为 `0`，严禁误判克隆（参见 [NIST SP 800-63B-4](../../standards/nist-sp-800-63/README.md)）。
  3. **[Conditional UI（自动填充）](glossary.md#conditional-ui)**：注册默认 `residentKey: "required"` + `userVerification: "required"`，登录页开启 `mediation: "conditional"` 无感唤起；无 Passkey 平滑回落至 Email OTP / OAuth。
  4. **多凭证与恢复**：允许单账号绑定多把 Passkey，提供一次性恢复码或受控邮箱恢复流。
* **防[账号预抢注（Account Pre-Hijacking）](glossary.md#pre-hijacking)与合并铁律**（详见 [OWASP 认证与会话安全](../../standards/owasp-auth-session/README.md)）：
  * 未验证邮箱不得创建正式账号，更不得自动合并；
  * 第三方身份主键永远是 `(provider, subject)`（[OIDC](../../standards/oidc/README.md) `iss` + `sub`），绝不拿邮箱当主键；
  * 仅当提供方断言 `email_verified = true` 且为邮箱主权可信方（Google / Apple / Verified Microsoft）时允许按归一化邮箱自动匹配；其余提供方撞邮箱必须经已有账号显式验证确认绑定。
* **[Email OTP 优于纯点击 Magic Link](glossary.md#email-otp-vs-magic-link)**：企业邮件网关会自动预抓 URL 消费掉 Magic Link；6 位数字 OTP 免疫预取且跨设备友好。OTP 有效期 5–10 分钟、最多 5 次尝试、仅存慢哈希或加 pepper 哈希、按 `(email, ip)` 双维度限流（TOTP 规范见 [TOTP / HOTP](../../standards/totp-hotp/README.md)）。
* **[Step-Up 认证](glossary.md#step-up)防止弱通道绕过强凭证**（详见 [OWASP](../../standards/owasp-auth-session/README.md)）：增删 Passkey、解绑 OAuth、改主邮箱、创建/轮换高权限密钥、职员高危操作必须强制临时二次验证；已绑 Passkey 的账号优先要求现有 Passkey 完成确认，且新 Passkey 绑定必须触发安全告警邮件。
* **职员面认证（Authentik + 飞书）**：管理台仅走公司 **Authentik [OIDC](../../standards/oidc/README.md)（强制 PKCE）**，按 Authentik `groups` 映射职员角色；独立于 Authentik 离线封存 **1–2 个 [Break-Glass](glossary.md#break-glass) 紧急恢复通道**，防 IdP 故障锁死后台（每次启用强告警）。
* **CLI / Desktop 与机器认证**：
  * 桌面端走 [OAuth 2.1](../../standards/oauth-2.0-2.1/README.md) Authorization Code + [PKCE](glossary.md#pkce-device-flow)（`RFC 7636` / `RFC 8252`），纯终端 CLI 支持 **[Device Flow](glossary.md#pkce-device-flow)（`RFC 8628`）**；
  * 外部 API Key 采用统一结构 `<product>_<kind>_<env>_<base62_entropy><base62_crc32>`（参见 [API Key 设计规范](../../standards/api-key-design/README.md)），用 `_` 分隔方便双击选中，尾部 6 位 CRC32 既能让 GitHub 等泄露扫描离线识别零误报（见 [Secret Scanning](glossary.md#secret-scanning)），也能让网关在内存中直接挡掉伪造假 Key 不打穿数据库（见 [本地零回源预检](glossary.md#local-precheck)）；明文仅签发时返回一次，服务端只存 `SHA-256` 哈希。

#### 2.2 会话与团队上下文传播（Session & Context）
* **浏览器安全基线**（详见 [OWASP 会话安全](../../standards/owasp-auth-session/README.md)）：Web 会话仅走 [`__Host-` + `HttpOnly` + `Secure` + `SameSite=Lax` Cookie](glossary.md#host-cookie-csrf)（严禁放进 `localStorage`），写请求统一校验 `Origin`/`Sec-Fetch-Site` 防 CSRF；管理台使用独立域名与独立 Cookie，与主站物理隔离。
* **团队上下文防串户**（参见 [AWS SaaS 架构](../../standards/aws-saas-architecture/README.md)）：认证（`actor_id`）与团队上下文（`team_id`）分离，前端路由显式携带团队标识防止双开 Tab 误操作；每次业务请求经实时 Membership 裁决，禁止 Fail-Open 落入默认团队。
* **高频机器凭证缓存与防写放大**：网关侧结合[本地 CRC32 预检 + 短命缓存 + 独立负缓存](glossary.md#local-precheck)（防海量随机假 Key 击穿正常热缓存），`last_used_at` 在内存节流（如每分钟至多落库一次）。
* **实时连接凭据**：WebSocket / SSE 继续沿用短命一次性 Ticket。
* **告别静态共享密钥**：服务间内部调用淘汰 1.0 的静态全局共享密钥，具体承载形态（纯短期 Ed25519、普通 `mTLS + Ed25519`，还是基于 **SPIFFE X.509-SVID** 的 `SPIFFE mTLS + Ed25519`，概念速查见 [SPIFFE / mTLS / Ed25519](glossary.md#spiffe-mtls-ed25519)，标准参见 [SPIFFE & mTLS](../../standards/spiffe-mtls/README.md) 与 [JWT / JWS (EdDSA)](../../standards/jwt-jws/README.md)）交由团队会议决策（见第三节 D3）。

#### 2.3 授权（AuthZ）
* **机制与策略分离（Permission 化）**（参见 [NIST SP 800-53](../../standards/nist-sp-800-53-iam-audit/README.md)）：业务代码永远只校验抽象 **Permission**（如 `billing:write`、`member:invite`、`bot:manage`），严禁在 Handler 里写死 `role == ADMIN`；角色到权限的映射集中维护，未来扩展自定义角色零业务改动。
* **为资源级授权留好签名口子**：统一授权接口定义为 `Authorize(ctx, actor, teamID, permission, resourceRef)`——即便 2.0 首发只做团队级 RBAC（忽略 `resourceRef`），未来需要按资源控权时零 Handler 重写。
* **职员职能分级**（参见 [NIST SP 800-53 AC-5/AC-6](../../standards/nist-sp-800-53-iam-audit/README.md)）：拆分最小权限职员角色（`SUPPORT` / `OPS` / `FINANCE` / `SUPERADMIN`），控制单个职员凭据被盗的爆炸半径。
* **机器凭证最小权限**：所有外部 API Key / Service Account 必须显式绑定 `scopes`，禁止默认全权限通配。
* **不变量**：[Complete Mediation（所有入口强制过统一授权中介）+ Fail-Closed（异常与缺省一律拒绝）](glossary.md#complete-mediation-fail-closed)。

---

### 3. 生命周期与供给面（客户 / 职员 / 机器并行治理）
* **Waitlist 与 User 彻底解耦**：独立 `waitlist_entries` 实体承接排队与运营审批，**未获批不写 `iam.users`**；批准后签发准入资格/一次性令牌，用户首次验证邮箱登录时原子创建正式 `ACTIVE` User + 初始 Team。
* **「单免费团队守卫」架构（经 `kernel/quota.Guard` 窄缝对接 `ee/domains/billing`，原理见 [TCC 槽位预留与软锁](glossary.md#tcc-soft-lock)）**：
  * 开源域 `domains/iam` 仅依赖 `kernel/quota.Guard` 接口（自托管 `cmd/memoh-oss` 默认注入 `UnlimitedGuard()`），云端则在 **`ee/domains/billing`** 维护一等实体 **`bill_free_team_allocations`**（`owner_user_id`、`slot_index`、`team_id`、`status: RESERVED|ACTIVE|RELEASED`、`reservation_expires_at`、`idempotency_key`），用数据库部分唯一索引 `UNIQUE (owner_user_id, slot_index) WHERE status IN ('RESERVED', 'ACTIVE')` 实现**零竞态、零分布式锁**的绝对并发守卫（`iam` 与 `billing` 零循环依赖，永不查 `sys_domain_events`）。
  * 完整闭环全部 **4 条生命周期路径**：

```mermaid
stateDiagram-v2
    [*] --> RESERVED: "① 建队前 TCC Try 占槽\n(DB 部分唯一索引防并发)"
    RESERVED --> ACTIVE: "Confirm: 建队成功绑定 team_id\n+ 生效默认免费套餐"
    RESERVED --> RELEASED: "Cancel: 建队失败 / 预留超时回收"
    ACTIVE --> ACTIVE: "② 转让 Owner: 原子换绑新 Owner\n(新 Owner 无空槽则拒绝转让)"
    ACTIVE --> RELEASED: "④ 升级付费 或 团队删除\n(立即释放名额)"
```

  * **路径 ③ 付费团队过期/退订降级**（对齐 Supabase / Vercel 范式）：外部支付过期不能阻断；先尝试为 Owner 抢占免费槽——有槽则平滑降级为正常免费团队，**无槽则进入 [`SOFT_LOCKED` 软锁态](glossary.md#tcc-soft-lock)（数据只读保留、暂停算力与调用）**，等用户续费或释放另一免费团队后自动解冻。
  * **策略可扩展**：通过 `slot_index` 上限外置为策略（默认 1，白名单或未来策略可放宽到 N），无需改架构。
* **机器凭证平滑轮换**：支持可选过期时间与**[重叠轮换宽限期](glossary.md#grace-period)**（旧 Key 设 `grace_ends_at` 与新 Key 短暂共存，防止发布中断，详见 [API Key 规范](../../standards/api-key-design/README.md)）。
* **用户注销与团队删除（GDPR Art. 17 合规闭环）**（详见 [GDPR 数据擦除标准](../../standards/gdpr-data-erasure/README.md)）：
  * **团队资产不随个人删号消失**：移出成员关系即可；若用户是某团队的最后 Owner，删号前必须强制 `TransferOwnership` 或先解散该团队。
  * **[PII 清除 + 无 PII Tombstone（匿名占位行）](glossary.md#tombstone-pseudonymization)**：硬删个人资料、联系方式、登录凭据与活跃会话；核心主键行转为无个人信息的匿名 Tombstone（保留 `user_id` 与删除时间，不破坏同域内父子外键如 `iam_team_members -> iam_teams` 及跨领域 UUID 逻辑引用）。
  * **财务与税务法定豁免**：账单与发票依税法保留在财务域（GDPR Art. 17(3)(b) 豁免），解除与活跃用户资料的耦合。
  * **团队注销守卫**：删队前统一校验无活跃付费订阅、无未结账单，并发出 `iam.team.deleted` 驱动下游异步回收资源与释放免费槽。
* **企业自动化供给预留**（详见 [SCIM 2.0](../../standards/scim-2.0/README.md)）：用户与成员表预留外部目录标识（`external_id` / `directory_source_id`），保证未来接 [JIT Provisioning 与 SCIM 2.0](glossary.md#jit-scim) 零重写。

---

### 4. 横切护栏：安全审计与防滥用
* **三类独立审计流**（详见 [NIST SP 800-53 AU-2/AU-3/AU-9](../../standards/nist-sp-800-53-iam-audit/README.md)）：
  1. **Auth Security Events**：登录成功/失败、OTP/MFA/Passkey 变更、会话吊销、异常登录告警；
  2. **Staff Admin Audit**：平台职员所有写操作与敏感只读查询，必须记录 `staff_id`、目标 `team_id`、变更前后差异、及**高危操作必填 `reason`**；
  3. **Team Audit Logs**：团队内成员/角色/密钥/安全配置变更（面向未来企业客户可查询、可按 S3/SIEM 导出）。
* **标准审计事件结构**：统一包含 `event_id`、`occurred_at`、`team_id`、`actor(type, id, ip, ua)`、`action`（如 `iam.member.remove`）、`target(type, id)`、`outcome(success|failure|denied)`、`reason`、`context`。
* **防篡改与隐私工程权衡**：
  * 数据库角色对审计表**仅授予 `INSERT` + `SELECT`，回收 `UPDATE`/`DELETE`**，并定期归档到不可变对象存储（[S3 Object Lock / WORM](glossary.md#worm-audit)）；不建议在高频写入路径对 PG 做同步串行 Hash Chain（避免成为单团队写锁瓶颈）。
  * **GDPR 与审计留存兼容**（参见 [GDPR 标准](../../standards/gdpr-data-erasure/README.md) 与 [NIST AU-3(3)](../../standards/nist-sp-800-53-iam-audit/README.md)）：审计日志记录不透明 `actor_id`（UUID）而非直接冗余邮箱/姓名，删号销毁映射即实现[假名化](glossary.md#tombstone-pseudonymization)；IP 按保留策略脱敏并设自动过期裁剪（如 365 天）。
  * **零凭据泄漏**：Tracing 导出期做 Attribute 白名单过滤，日志做敏感字段递归脱敏（借鉴 `Kibotos 调研`）。
* **防滥用与防枚举**（参见 [NIST SP 800-63](../../standards/nist-sp-800-63/README.md) 与 [OWASP](../../standards/owasp-auth-session/README.md)）：登录/OTP/MFA/邀请接口统一多维度限流；登录与未命中邮箱统一收敛响应与耗时，杜绝账号枚举。

---

## 三、待团队 / 产品拍板的 7 项决策清单（D1–D7）

除上述已锁定的业界标准与确定方向外，IAM 2.0 仅剩以下 **7 个无唯一标准答案的取舍项** 留给团队会议敲定：

| 编号 | 所属支柱 | 待拍板议题 | 备选方案与核心权衡 | 推荐倾向 | 决策主责 | 参考标准 |
| --- | --- | --- | --- | --- | --- | --- |
| **D1** | 授权 (AuthZ) | **2.0 首发是否需要资源级权限？** | **A. 仅团队级 Permission 化 RBAC**（轻、快，预留 `resourceRef` 签名）<br>**B. 首发即支持资源级权限**（同团队内按 Bot/工作区隔离可见性，复杂度显著上升） | 选 **A**（预留口子，有真实客户诉求再启用资源级） | 产品 + 团队 | [NIST 800-53](../../standards/nist-sp-800-53-iam-audit/README.md) |
| **D2** | 会话与上下文 | **浏览器端会话形态？** | **A. [Opaque Session Cookie](glossary.md#opaque-session-vs-jwt)（服务端/Redis）**：毫秒级即时吊销、零刷新竞态、载荷极小，需中心缓存<br>**B. 短期 JWT + Refresh Rotation**：无状态验签，但存在 5–15m 吊销延迟与多 Tab 并发刷新复杂度 | 带边缘网关强烈倾向 **A**（OWASP 首推）；CLI/Desktop 另走 OAuth PKCE | 研发团队 | [OWASP 会话](../../standards/owasp-auth-session/README.md) · [JWT/JWS](../../standards/jwt-jws/README.md) |
| **D3** | 会话与上下文 | **服务间身份与团队上下文传播？** | **A. 纯应用层 60s Ed25519 非对称令牌**（零额外组件，一枚令牌同时承载 `iss` 与 `Actor/Team/Scopes`）<br>**B. `普通 mTLS + 60s Ed25519`**（传输层由集群基建 `cert-manager` / Mesh 托管常规 X.509 mTLS 证书，应用层 Ed25519 传团队上下文并校对 `iss`）<br>**C. [`SPIFFE mTLS + 60s Ed25519`](glossary.md#spiffe-mtls-ed25519)**（以标准 **SPIFFE ID / X.509-SVID** 统一工作负载身份，天然适配跨集群与云沙箱；可按运维成本选 **C1 独立 SPIRE / Mesh 原生 SPIFFE** 或 **C2 控制面内嵌轻量 CA，参考 Kibotos 模式零额外 SPIRE Pod**；应用层同样用 Ed25519 传上下文） | 交由基建与研发团队综合集群现状拍板：若已有 Mesh/SPIRE 倾向 **C1**；若需纳管异构/沙箱节点且不想加控制面组件可评估 **C2**；若只跑同集群常规 K8s 服务选 **B**，初期极简起步选 **A** | 基建/研发团队 | [SPIFFE & mTLS](../../standards/spiffe-mtls/README.md) · [JWT/JWS](../../standards/jwt-jws/README.md) |
| **D4** | 机器主体 | **外部机器凭证是否同时做 [PAT](glossary.md#impersonation-pat)？** | **A. 首发只做 Team API Key / Service Account**（CLI 走 OAuth 换短命用户 Token，自动化全走团队 Key）<br>**B. 同时提供跟人走的 PAT + 团队 Key**（多一套凭证生命周期与权限交集计算） | 倾向 **A**（先聚焦团队凭证，避免用户拿 PAT 跑生产） | 产品 + 研发 | [API Key 规范](../../standards/api-key-design/README.md) · [OAuth 2.1](../../standards/oauth-2.0-2.1/README.md) |
| **D5** | 生命周期 | **删队宽限期与降级软锁宽限期？** | 确定两个业务参数：① 团队删除是否设 7/30 天软删可恢复窗口？② 付费降级因无免费槽进入软锁后，保留数据多久（如 14/30 天）再允许回收？ | 建议设明确软删/软锁窗口（按策略外置为配置，不硬编码） | 产品 + 运营 | [GDPR Art.17](../../standards/gdpr-data-erasure/README.md) |
| **D6** | 授权 / 审计 | **2.0 首发是否做[客服安全代登（Impersonation）](glossary.md#impersonation-pat)？** | **A. 首发不做**，客服仅通过管理台只读接口与工单排障<br>**B. 首发即做**带时效、理由、前端横幅、双主体审计的 Impersonation Token | 倾向 **A**（在 `actor` 审计结构里预留 `impersonator_staff_id` 字段，按需启用） | 产品 + 运营 | [NIST 800-53](../../standards/nist-sp-800-53-iam-audit/README.md) · [OAuth 8693](../../standards/oauth-2.0-2.1/README.md) |
| **D7** | 认证 (AuthN) | **客户侧是否彻底移除密码登录？** | **A. 纯无密码（Passkey + OAuth + 6 位 Email OTP）**：彻底消除撞库、弱口令、改密与找回密码链路，心智最简洁（Linear / Vercel / Notion 等现代 SaaS 主流）<br>**B. 保留密码登录作为可选通道**：照顾偏好传统账密或受限邮件环境的用户，但需额外维护 `Argon2id`、泄露口令检查、找回密码防枚举与密码防爆破体系 | 交由产品与团队拍板；无论选 A 或 B，建议都将认证凭据独立建表（与 `iam.users` 解耦），保证密码通道随时可独立开关 | 产品 + 团队 | [NIST 800-63B-4](../../standards/nist-sp-800-63/README.md) · [WebAuthn](../../standards/webauthn-passkeys/README.md) · [OWASP](../../standards/owasp-auth-session/README.md) |

---

## 四、IAM 2.0 毕业检查清单（收口标准）

当上述 **D1–D7** 在团队评审中敲定，即意味着 Memoh Cloud 2.0 的 IAM 设计正式达到“可进入表结构与接口契约设计”的完善状态：

- [x] **边界减法**：非 IAM 职责（分析、开关）已划清剥离边界
- [x] **不可逆地基基线**：三类主体隔离、Passkey/OAuth/OTP 认证基线、统一 Key 格式、Waitlist 解耦、单免费团队 TCC 4 路径闭环、GDPR 删号与审计规范全部定稿
- [x] **纯技术标准与原文库归档**：14 项核心标准导读与 47 份官方原文已全部归档并完成互链
- [ ] **D1–D7 业务与工程选型拍板**：团队会议确认上述 7 项并固化为 [../../adr/](../../adr/README.md)
