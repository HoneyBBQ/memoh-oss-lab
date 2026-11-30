# SAML 2.0 联邦单点登录速查指南

| 元信息 | 内容 |
| --- | --- |
| **标准全称** | Security Assertion Markup Language (SAML) V2.0 |
| **发布机构** | OASIS（Security Services Technical Committee） |
| **核心编号 / 版本** | `saml-core-2.0-os`（Core，2005）、`saml-bindings-2.0-os`、`saml-profiles-2.0-os`、`sstc-saml-tech-overview-2.0-cd-02` |
| **适用场景** | 企业级 B2B **联邦单点登录（Enterprise Web SSO）**与跨域身份属性断言，广泛存在于大型企业身份提供方与 SaaS 应用对接中。 |

---

## 1. 解决什么问题

### 为何诞生
大型企业内部通常维护统一的员工目录与强认证策略，但员工日常需要访问数十个独立域名下的内部系统与外部 B2B SaaS 应用。若每个应用各自维护账号密码，不仅用户体验割裂，企业安全团队也无法统一施加 MFA、条件访问和口令策略。

SAML 2.0 定义了一套基于 XML、XML Digital Signature 与 XML Encryption 的跨安全域断言与通信规范：允许**身份提供方（IdP）**在本地完成员工身份认证后，经由用户浏览器将经密码学签名的身份与属性断言（Assertion）安全传递至**服务提供方（SP）**，SP 仅凭预先交换的元数据与 IdP 公钥证书即可信任该登录，无需接触用户密码。

### 不解决什么
- **不适合现代 API 委托授权与原生移动端应用**：XML 报文体量大、依赖浏览器表单 POST/重定向且解析开销高，移动端/SPA/微服务 API 授权应选择 OAuth 2.0/2.1 与 OIDC。
- **不负责员工全生命周期离线同步**：SAML 仅在用户主动触发登录时传递属性（Just-In-Time Provisioning）；员工离职、调岗或组权限变更若未触发重新登录，SP 端无法实时获知，必须配合 SCIM 2.0 完成自动回收。
- **不提供强可靠的全局实时登出保障**：虽然规范定义了 Single Logout（SLO），但在真实网络环境下高度依赖浏览器前端串联重定向，易发生部分节点登出失败。

---

## 2. 核心概念与标准流程

### 关键角色与四层架构（`sstc-saml-tech-overview` §4）
- **Principal（主体）**：通过浏览器访问服务的终端用户。
- **Identity Provider（IdP，身份提供方）**：负责认证用户并签发 SAML 断言的企业身份中心。
- **Service Provider（SP，服务提供方）**：依赖 IdP 断言建立本地应用会话的目标应用，暴露 **ACS（Assertion Consumer Service）** 端点接收断言。
- **Metadata（元数据 XML）**：双方预先交换的配置契约，声明 `EntityID`、SSO/ACS 端点 URL、支持的 Binding 以及验签/加密 X.509 证书。

**四大核心构件**：
1. **Assertion（断言，`saml-core-2.0-os` §2）**：核心载荷，包含 `<Issuer>`、`<Subject>`（含 `<NameID>` 与 `<SubjectConfirmationData>`）、`<Conditions>`（有效时间窗 `NotBefore`/`NotOnOrAfter` 与 `<AudienceRestriction>`）、`<AuthnStatement>`（认证时间与方式）及 `<AttributeStatement>`（邮箱、部门、角色组等属性）。
2. **Protocols（协议，`saml-core-2.0-os` §3）**：定义 `<AuthnRequest>` / `<Response>`（§3.4）、Artifact 解析（§3.5）、单点登出 `<LogoutRequest>` / `<LogoutResponse>`（§3.7）等消息结构。
3. **Bindings（绑定）**：定义 SAML XML 如何映射到传输层：
   - **HTTP-Redirect**：DEFLATE 压缩 + Base64 + URL 编码放入 Query 参数，常用于 SP 发送较小的 `AuthnRequest`；
   - **HTTP-POST**：Base64 编码后通过隐藏 HTML `<form>` 自动 POST 提交，常用于 IdP 返回较大的签名 `SAMLResponse`；
   - **HTTP-Artifact**：前端仅传短引用句柄，后端直连拉取断言。
4. **Profiles（配置文件）**：组合上述三层形成完整业务场景，最常用的是 **Web Browser SSO Profile**（分 **SP-Initiated** 与 **IdP-Initiated** 两种发起方向）。

### 标准流程：SP-Initiated Web Browser SSO（Redirect + POST Binding）

```mermaid
sequenceDiagram
    autonumber
    participant U as Principal (浏览器)
    participant SP as Service Provider (应用)
    participant IdP as Identity Provider (企业身份中心)

    U->>SP: 访问受保护资源 (无本地会话)
    Note over SP: 生成唯一请求 ID 与防篡改 RelayState，构造 AuthnRequest
    SP-->>U: 302 重定向至 IdP SSO URL (HTTP-Redirect: SAMLRequest + RelayState)
    U->>IdP: 浏览器跳转至 IdP，完成认证 (或复用已有 IdP SSO 会话)
    Note over IdP: 构造 SAMLResponse + Assertion (NameID, Attributes, InResponseTo, Audience, 有效期) 并做 XML 签名
    IdP-->>U: 返回自动提交 HTML 表单 (HTTP-POST 至 SP ACS: SAMLResponse + RelayState)
    U->>SP: POST /saml/acs (提交 SAMLResponse 与 RelayState)
    Note over SP: 禁 XXE 解析 + Schema 校验 + 预置证书验签防 XSW
    Note over SP: 校验 InResponseTo / Destination / Recipient / Audience / 时间窗 / 防重放，建会话
    SP-->>U: 302 重定向至经白名单校验的目标页面
```

---

## 3. 核心安全红线与工程常见坑

1. **严防 XML Signature Wrapping（XSW，签名包裹攻击）**（`saml-core-2.0-os` §5.1–§5.4）
   - XML 签名只绑定 `<ds:Reference URI="#id">` 指向的特定 XML 节点，而非整份文档树结构。攻击者可以将合法签名过的 `<Assertion>` 塞进非标准扩展容器，再在正常路径插入一个未签名的伪造 `<Assertion>`，若验签逻辑只验证「文档里存在至少一个合法签名」，而业务代码又用松散 XPath 提取第一个 `<Assertion>`，就会直接以任意高权用户身份登录！
   - **红线**：必须先对报文执行严格的 SAML XSD Schema 校验；仅从**验签过程实际覆盖的精确 DOM 子树**中提取 `<NameID>` 与 `<AttributeStatement>`；验签必须使用 SP 预先配置的 IdP 证书（绝不盲信 XML `<KeyInfo>` 自带证书）。

2. **彻底封堵 XXE（外部实体注入）与 XML 注释截断绕过**
   - 底层 XML 解析器必须显式关闭 DTD、外部通用实体、外部参数实体与 XInclude，防止攻击者构造恶意 `SAMLResponse` 读取服务端本地文件或发起 SSRF。
   - 解析 `<NameID>` 文本值时须警惕 XML 注释注入（如 `admin@corp.com<!-- -->.evil.com`）：部分解析器只取首个文本节点导致截断为 `admin@corp.com`，而 IdP 实际签发的是攻击者邮箱。必须使用成熟、持续维护的 SAML 协议库并在规范化文本拼接后严格校验。

3. **警惕 IdP-Initiated SSO 的登录 CSRF 与 `RelayState` 开放重定向**（`sstc-saml-tech-overview` §5.1.4、`saml-core-2.0-os` §2.4.1.2）
   - 在 IdP-Initiated 流程中，IdP 主动向 SP 的 ACS 端点发送未经请求（Unsolicited）的 `SAMLResponse`，报文中**不存在 `InResponseTo`**，SP 无法核对其与先前请求会话的关联，因此天然面临**登录 CSRF**（将受害者静默登录到攻击者控制的账号）与断言劫持风险。
   - **红线**：默认应强制 **SP-Initiated SSO** 并严格校验 `InResponseTo` 匹配当前浏览器会话发起的 `AuthnRequest ID`；若企业门户确需开启 IdP-Initiated，须做成显式独立开关，禁止在未确认状态下用于绑定/关联现有账号，且无论哪种模式都必须对 `RelayState` 实施严格的同源相对路径或白名单校验防开放重定向。

4. **完整校验断言全部约束条件并实现 Assertion 防重放缓存**（`saml-core-2.0-os` §2.4.1.2、§2.5.1）
   - 仅验证 XML 签名通过远远不够，ACS 端点必须同时强制验证：
     - `Response/@Destination` 与 `SubjectConfirmationData/@Recipient` 精确等于本 SP 的 ACS URL；
     - `<AudienceRestriction>/<Audience>` 精确包含本 SP 的 `EntityID`（防止多租户或跨应用断言冒用）；
     - 当前 UTC 时间满足 `NotBefore <= now < NotOnOrAfter`（允许极小可控时钟偏差，如 ≤ 60 秒）；
     - 将已成功消费的 `Assertion/@ID` 存入分布式缓存直到 `NotOnOrAfter` 过期，**拒绝任何重复提交的 Assertion**（防重放攻击）。

5. **避免使用可变邮箱作永久标识，正确选择 `NameID` 格式**（`saml-core-2.0-os` §2.2、§8.3）
   - 企业员工更名或并购换域时，邮箱地址会随之变更。若以 `emailAddress` 作为 SP 侧唯一外部 ID，会导致用户无法登录或被误建为新账号。
   - 推荐优先使用 `urn:oasis:names:tc:SAML:2.0:nameid-format:persistent`（不透明且持久稳定）或约定映射企业目录不可变对象 ID（Object ID / GUID）属性作为外部身份关联主键。

6. **规划 IdP 签名证书无缝轮换，勿高估 SLO 可靠性**（`saml-core-2.0-os` §3.7）
   - 企业 IdP 签名证书普遍 1–3 年到期轮换，若 SP 只允许配置单一证书字段，每次证书更新都会导致全企业登录中断。SP 必须支持**同时配置多张有效验签证书（双证书滚动窗口）**或支持从受信任的 HTTPS Metadata URL 自动安全同步。
   - SAML Single Logout（SLO）依赖浏览器逐跳转发登出请求，一旦用户关掉标签页或某个下游 SP 响应超时即中断。对安全要求高的场景，仍须配合短会话超时、后端会话管理与 SCIM 离职联动。

---

## 4. 与相邻标准的关系

| 标准 | 核心定位 | 报文格式与传输 | 与 SAML 2.0 的边界 |
| --- | --- | --- | --- |
| **SAML 2.0** | 企业级联邦 SSO | XML + 浏览器 Redirect/POST | 存量企业 IdP 生态覆盖最广，适合 Web 端 B2B SSO |
| **OpenID Connect (OIDC)** | 现代联邦身份认证 | JSON / JWT + HTTPS REST | 新建系统、移动端与 SPA 的首选 SSO 方案，大幅规避 XML 安全复杂度 |
| **OAuth 2.0 / 2.1** | 委托资源授权 | JSON / 表单 + HTTPS REST | 专注 API 访问授权而非企业单点登录断言 |
| **SCIM 2.0** | 目录用户/组生命周期同步 | JSON + RESTful HTTP | 与 SAML 2.0 黄金搭档：SAML 负责「登录态认证」，SCIM 负责「入离职与群组同步」 |

---

## 5. 本地官方原文索引

完整元信息与校验哈希见 `sources/SOURCES.md`：

- `saml-core-2.0-os.pdf` — Assertions and Protocols for the OASIS SAML V2.0 (Core)
- `sstc-saml-tech-overview-2.0-cd-02.pdf` — SAML V2.0 Technical Overview
