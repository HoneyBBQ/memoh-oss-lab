# AWS 多租户 SaaS 架构基石速查导读

> **标准/白皮书全称**：AWS Well-Architected Framework — SaaS Lens & AWS Whitepaper — SaaS Architecture Fundamentals  
> **发布机构**：Amazon Web Services（AWS）  
> **当前版本**：2026 年持续更新版（Well-Architected SaaS Lens & SaaS Architecture Fundamentals）  
> **一句话定位**：多租户 SaaS 系统的行业通用架构参考模型，系统定义了 **Control Plane（控制面）与 Application Plane（应用面）分层**、**Silo / Pool / Bridge 隔离模式**、**SaaS 身份与 Tenant Context 透传**以及**租户隔离与业务鉴权的严格边界**。

---

## 1. 核心定位与适用边界

### 解决什么问题
- **界定真正的 SaaS 与托管外包（MSP）的本质区别**：无论底层租户资源是物理独占还是共享池化，所有租户都必须运行在**统一的入驻（Onboarding）、身份、部署、运维与可观测性控制面**之上，避免“一客户一套定制分支”。
- **构建防跨租户越权（Cross-Tenant Access）的纵深防线**：通过把“租户隔离”抽离到架构层与公共中间件，避免依赖业务开发人员在每条 SQL/API 中手工拼装租户过滤条件。
- **平衡隔离合规、成本效率与噪声邻居（Noisy Neighbor）治理**：提供按租户套餐等级（Tenant Tiers）弹性组合资源隔离、限流配额与单位租户成本计量（Cost-per-Tenant）的方法论。

### 不解决什么问题
- **不绑定任何特定云厂商的专有 API**：虽然白皮书案例涉及云服务实现，但 Control/Application Plane 划分、Silo/Pool/Bridge 模型、Tenant Context 注入与隔离中间件均是完全云中立的通用架构范式。
- **不替代底层认证协议或合规法律文本**：身份令牌签发需遵循 OIDC/OAuth 2.0/JWT 标准，数据主权与删除义务需结合 GDPR 等法规落地。

---

## 2. 核心模型与关键条款拆解

### 2.1 Control Plane（控制面）vs. Application Plane（应用面）

```mermaid
flowchart TB
    subgraph CP["Control Plane（全局控制面 — 非多租户，统一运营所有租户）"]
        AdminUI["SaaS 运营商管理控制台 / CLI / API"]
        Core["核心控制服务：<br/>Tenant Onboarding（入驻） | Identity & Tenant 管理<br/>Billing & Metering（计量计费） | Tenant-Aware Metrics/Ops"]
        AdminUI --> Core
    end

    subgraph AP["Application Plane（多租户应用面 — 承载租户业务与数据隔离）"]
        Gateway["统一入口网关<br/>(解析签名 Token → 注入不可伪造 Tenant Context)"]
        Prov["资源编排与供给 (Provisioning)<br/>(按套餐创建 Silo/Pool 租户资源)"]
        subgraph Services["多租户业务微服务 + 公共隔离中间件 (Layers Hide Tenant Details)"]
            S1["业务服务 A"]
            S2["业务服务 B"]
        end
        Data["分区数据层<br/>(Silo 独立库 / Bridge 独立 Schema / Pool 共享表+RLS)"]
        Gateway --> Services --> Data
    end

    Core -- "触发租户供给与配置下发" --> Prov
    Prov --> Services
    Prov --> Data
    Services -. "上报带 Tenant Context 的用量/监控/审计事件" .-> Core
```

> **架构关键洞察（`SaaS Architecture Fundamentals`）**：控制面本身**不是**多租户业务域——其核心服务全局服务于全部租户，因此不实施应用面的单租户隔离，但必须执行极其严格的平台运营商权限控制与审计；而业务功能、多租户微服务及数据存储全部位于应用面，严格受 Tenant Context 约束。

### 2.2 Silo / Pool / Bridge 三大资源与数据隔离模型

| 模型 | 资源形态 | 典型数据分区策略 | 核心优势 | 核心挑战与适用场景 |
| --- | --- | --- | --- | --- |
| **Silo（竖井/独占）** | 租户独占整套基础设施栈或关键组件（独立集群/独立数据库） | 每租户独立数据库实例（Database-per-Tenant）或独立 KMS 密钥 | **隔离强度最高**、天然消除噪声邻居、满足强合规/数据驻留与客户自带密钥要求 | 成本高、单租户供给耗时、连接池与 Schema 迁移规模化运维复杂；适合高付费企业版（Premium/Enterprise） |
| **Pool（池化/共享）** | 多租户共享计算、队列、缓存与存储资源 | 共享数据库 + 共享表（带 `tenant_id` 分区键 + 强制数据库 RLS / 策略作用域） | **极致规模经济**、低边际成本、毫秒级自助入驻、弹性利用率最高 | 存在**噪声邻居**与跨租户泄露高风险，必须依赖强隔离中间件与租户级限流；适合免费/基础/标准套餐 |
| **Bridge（桥接/混合）** | 应用层部分组件池化、部分组件竖井化（业界最常见） | 例如：无状态计算层 Pool 共享，数据库按 Schema-per-Tenant 或高端租户独立库路由 | 在成本、敏捷度与隔离需求间取得最优平衡，支持**按套餐等级平滑升降级** | 需维护租户路由映射（Tenant Routing）与跨层统一 Tenant Context |

*(注意：即使采用 Full-Stack Silo，所有租户仍必须共享同一套 Control Plane 与同一套发布流水线，否则即退化为传统托管服务 MSP。)*

### 2.3 SaaS Identity、Tenant Context 与“隔离层下沉”原则

| 核心概念 | 关键架构要求 |
| --- | --- |
| **SaaS Identity（SaaS 身份）** | 超越传统单用户认证：身份系统不仅认证 `user_id`，还必须在认证阶段将用户与所属 `tenant_id`、租户套餐 `tier` 及角色 `role` 绑定，签发加密签名的身份令牌（如 JWT）。 |
| **Tenant Context（租户上下文）** | 由入口网关/认证层从**已验签令牌**中解析生成，贯穿同步 RPC、异步消息队列、定时任务、日志、指标与数据访问全链路；**绝不可由客户端请求头、URL 或请求体自由宣称覆盖**。 |
| **Tenant Isolation vs. Authorization** | **二者本质不同且不可互相替代**：<br/>• **Authorization（RBAC/ABAC）** 回答“租户内某个角色能否执行某动作（如普通成员 vs 租户管理员）”；<br/>• **Tenant Isolation** 仅依据已验证的 `Tenant Context` 划定资源硬边界，**对租户内所有用户（含租户超级管理员）无条件生效**，确保任何业务代码缺陷都无法跨租户读取或写入数据。 |
| **Layers Hide Tenant Details** | 租户隔离、数据路由、动态凭证范围收窄（Scoped Credentials）、租户级限流、日志与计量打标应封装在共享 SDK / Sidecar / 数据访问拦截层中，使业务开发者默认透明获得安全隔离，降低人为漏写 `WHERE tenant_id = ?` 的风险。 |
| **Tenant Tiers & Metering** | 将套餐等级映射到并发配额、速率限制与部署模式（Pool/Silo），并在应用面持续采集按 `tenant_id` 维度的资源消耗与业务活动指标，支撑准确计费与单位租户毛利分析。 |

---

## 3. 工程落地红线与常见误区

1. **红线：严禁信任前端或调用方自报的 `tenant_id`（如 Query/Body/未签名 Header）**  
   任何未经密码学签名绑定到当前会话/令牌的租户标识都可被篡改，直接引发严重横向越权（IDOR / Cross-Tenant Data Leak）。`tenant_id` 必须且只能从已验证的身份凭证（或服务端会话）中提取，并在跨服务调用中由受信任的上下文机制透传。
2. **红线：禁止把业务层的 `WHERE tenant_id = ?` 当作唯一租户隔离手段**  
   手工拼装 SQL 条件或缓存 Key 迟早会在复杂联表、报表查询、全文检索或后台任务中出现漏写。Pool 模式下必须在数据访问层/数据库引擎层实施强制防线（如 PostgreSQL Row-Level Security、按租户动态签发作用域凭证、独立缓存 Key 前缀强制拦截器）。
3. **红线：异步消息队列、后台批处理与对象存储最易丢失 Tenant Context**  
   同步 HTTP 接口往往校验严密，但消息消费者、Webhook 回调、定时巡检任务常因缺少登录态而以“全库超管”身份运行导致跨租户数据串用。所有异步任务载荷必须携带并校验经签名/受控来源的 `tenant_id`，并在消费前激活对应租户隔离作用域。
4. **红线：切勿混淆“多租户隔离”与“角色权限（RBAC）”**  
   给租户管理员授予 `role=admin` 时，若鉴权逻辑写成 `if user.is_admin: allow()` 而缺少租户硬隔离边界，一名租户管理员即可越权读取或修改其他租户数据。
5. **红线：池化环境必须建立租户级限流与配额，防备噪声邻居（Noisy Neighbor）雪崩**  
   单一租户的突发爬虫、大批量导出或死循环 API 调用若无按 `tenant_id` 与 `tier` 划分的令牌桶限流与队列隔离，会耗尽共享数据库连接池和算力，拖垮同池全部租户。
6. **误区：把“一个客户克隆一套独立代码分支与独立运维流程”当成 Silo SaaS**  
   白皮书反复强调：Silo 只是应用面资源的隔离拓扑，**绝不意味着拆散控制面或允许租户定制代码分支**；一旦失去统一版本部署、统一入驻与统一运营监控，SaaS 的敏捷性与单位经济模型将彻底崩塌。

---

## 4. 与相关标准的配合关系

| 相关标准 | 协作方式与分工边界 |
| --- | --- |
| [OIDC](../oidc/README.md) & [JWT / JWS](../jwt-jws/README.md) | 承载 SaaS Identity 的标准令牌机制，将 `sub`、`tenant_id`、`tier`、`roles` 通过加密签名安全传递至应用面网关 |
| [SAML 2.0](../saml-2.0/README.md) & [SCIM 2.0](../scim-2.0/README.md) | B2B SaaS 企业租户接入自有 IdP（BYO IdP）实现单点登录与员工目录自动同步的标准协议 |
| [API Key 设计规范](../api-key-design/README.md) | 为租户编程接入提供绑定唯一 `tenant_id` 与套餐限流策略的外部凭证 |
| [SPIFFE & mTLS](../spiffe-mtls/README.md) | 保护应用面微服务间东西向调用链路，确保 Tenant Context 在跨服务透传过程中不被中间人伪造 |
| [NIST SP 800-53 访问控制与审计](../nist-sp-800-53-iam-audit/README.md) | 指导 SaaS Control Plane 运营商高危权限隔离（`AC-5`/`AC-6`）与带 `tenant_id` 维度的租户审计追踪（`AU-3`/`AU-9`） |
| [GDPR 第 17 条被遗忘权](../gdpr-data-erasure/README.md) | 租户退租（Offboarding）或租户内终端用户申请删除时，数据分区模型（Silo 删库/毁密钥 vs Pool 精准清除与 Tombstone）直接决定合规删除的工程成本 |

---

## 5. 本地官方原文索引

完整归档元信息（校验和、官方 URL）见 `./sources/SOURCES.md`。

| 本地文件 | 官方文档名称 | 核心查阅章节 |
| --- | --- | --- |
| `saas-architecture-fundamentals.pdf` | AWS SaaS Architecture Fundamentals Whitepaper | Control plane vs. application plane、Introducing silo and pool、SaaS vs. MSP、SaaS identity、Tenant isolation、Data partitioning |
| `wellarchitected-saas-lens.pdf` | AWS Well-Architected Framework — SaaS Lens | Definitions（10 大核心概念）、Preventing cross tenant access、Layers hide tenant details、Security & Operational Excellence 最佳实践 |
