# OpenID Connect (OIDC) Core 1.0 & Discovery 速查指南

| 元信息 | 内容 |
| --- | --- |
| **标准全称** | OpenID Connect Core 1.0 & OpenID Connect Discovery 1.0 |
| **发布机构** | OpenID Foundation |
| **核心编号 / 版本** | `OpenID Connect Core 1.0 (incorporating errata set 2)`、`OpenID Connect Discovery 1.0 (incorporating errata set 2)` |
| **适用场景** | 构建在 OAuth 2.0 之上的现代**联邦身份认证（Authentication）与单点登录（SSO）**标准，适用于 Web、移动端、SPA 及云原生应用的统一登录接入。 |

---

## 1. 解决什么问题

### 为何诞生
纯 OAuth 2.0 只解决「资源委托授权」，并未定义「如何向客户端证明当前用户是谁」。在 OIDC 出现之前，各身份服务商纷纷在 OAuth 2.0 上叠加专有 `/me` 或 `/profile` 接口并把 Access Token 直接当作登录凭证，造成两个严重后果：
1. **互操作性缺失**：每个上游登录提供商的端点路径、字段命名、公钥获取方式各不相同，应用侧需要为每家编写定制胶水代码；
2. **安全模型错配**：客户端直接信任未绑定本应用受众（`aud`）的 Access Token 作为登录依据，极易遭受令牌替用攻击（攻击者将用户在恶意应用授权得到的 Access Token 注入受害应用，实现越权登录）。

OpenID Connect 在 OAuth 2.0 流程之上增加了轻量、标准的身份层：引入密码学签名的 **`ID Token`（JWT）**、标准化的 **`UserInfo` 端点**、统一声明字典（Standard Claims）以及基于 `/.well-known/openid-configuration` 的**自动配置发现协议**。

### 不解决什么
- **不规定具体认证因子**：用户究竟通过密码、TOTP 还是 Passkey 登录，由 OpenID Provider（OP）内部决定，OIDC 只通过 `acr`（认证上下文级别）与 `amr`（认证方式数组）向应用如实声明结果。
- **不替代应用内部细粒度鉴权**：OIDC 解决「你是谁」，不负责应用自身的资源级权限校验（RBAC/ABAC）。
- **不负责离线目录同步与离职账号回收**：用户资料和组织架构变更仅在用户主动登录时才能通过 OIDC 传达，全生命周期异步同步需依赖 SCIM 2.0。

---

## 2. 核心概念与标准流程

### 关键角色与三大支柱
- **End-User（终端用户）**：正在发起登录认证的自然人。
- **Relying Party（依赖方，RP）**：需要验证用户身份的应用（即 OAuth 2.0 中的 Client）。
- **OpenID Provider（身份提供方，OP）**：执行认证并向 RP 签发身份断言的授权服务器。

**三大核心规范组件**：
1. **`ID Token`（`OIDC Core` §2）**：必须是符合 JWS（及可选 JWE）格式的 JWT，向 RP 声明本次认证事件。核心字段包括：
   - 必需：`iss`（签发者 URL）、`sub`（主体唯一标识）、`aud`（目标 RP 的 `client_id`）、`exp`（过期时间）、`iat`（签发时间）；
   - 关键可选：`nonce`（防重放随机串）、`auth_time`（用户实际完成认证的时间戳）、`acr`（认证保证等级标识）、`amr`（认证方法，如 `["pwd", "otp"]`）、`azp`（多 `aud` 时的授权方）。
2. **`UserInfo Endpoint`（`OIDC Core` §5.3）**：受 OAuth Access Token 保护的标准端点，根据请求的 `scope`（`openid` 必选，外加 `profile`、`email`、`address`、`phone`）返回更多用户声明。
3. **`Discovery`（`OIDC Discovery` §3–§4）**：通过请求 `{issuer}/.well-known/openid-configuration` 自动获取 `authorization_endpoint`、`token_endpoint`、`userinfo_endpoint`、`jwks_uri` 及支持的算法与声明列表，实现零手工硬编码对接。

### 认证流程选型
OIDC Core 定义了三种流程（§3）：**Authorization Code Flow**（`response_type=code`，强烈推荐，配合 PKCE）、**Implicit Flow**（`id_token` / `id_token token`，现代实践不推荐）与 **Hybrid Flow**（`code id_token` 等，仅在极少数前端需要即时预检身份断言的场景使用）。

### 标准流程：Discovery + Authorization Code Flow（含 PKCE & `nonce`）

```mermaid
sequenceDiagram
    autonumber
    participant U as End-User (浏览器)
    participant RP as Relying Party (应用)
    participant OP as OpenID Provider

    RP->>OP: GET {issuer}/.well-known/openid-configuration
    OP-->>RP: 返回元数据 (endpoints, jwks_uri, issuer)
    Note over RP: 生成 state, nonce, PKCE (code_verifier / code_challenge)
    RP->>U: 302 重定向至 authorization_endpoint (scope=openid profile email, code, state, nonce, PKCE)
    U->>OP: 用户完成认证与授权同意
    OP-->>U: 302 重定向回 RP redirect_uri (code, state)
    U->>RP: 携带 code 与 state 回调
    Note over RP: 校验 state 匹配会话
    RP->>OP: POST token_endpoint (code, code_verifier, client_auth)
    OP-->>RP: 200 OK (id_token, access_token, refresh_token)
    RP->>OP: GET jwks_uri (按 kid 拉取/缓存验签公钥)
    OP-->>RP: 返回 JWK Set
    Note over RP: 离线验签 ID Token 并校验 iss / aud / exp / nonce，以 (iss, sub) 定位账号
    opt 需要扩展用户资料
        RP->>OP: GET userinfo_endpoint (Authorization: Bearer access_token)
        OP-->>RP: 返回 Standard Claims JSON (校验 sub 与 ID Token 一致)
    end
```

---

## 3. 核心安全红线与工程常见坑

1. **`ID Token` 必须按规范完整验签并逐项校验核心声明**（`OIDC Core` §3.1.3.7、§2）
   - 绝不能只做 Base64 解码直接信任 Payload。即便通过 HTTPS 后端直连 Token Endpoint，实战中仍应强制通过 OP 的 `jwks_uri` 验证非对称签名（禁止接受 `alg: none`），并完整校验：
     - `iss` 与配置/发现的 Issuer 字符串**逐字符精确匹配**；
     - `aud` 包含本 RP 的 `client_id`；若 `aud` 为多值数组，则必须存在 `azp` 且等于本 RP 的 `client_id`；
     - `exp` 未过期、`iat` 合理、且会话内记录的 `nonce` 完全一致。

2. **绝不以 `email` 作为用户主键，必须使用 `(iss, sub)` 二元组**（`OIDC Core` §5.7、§2、§8）
   - 规范明确指出：`sub` 在单个 `iss` 命名空间内**唯一且永不复用**，而 `email` 可修改、可能未经核验，甚至在企业员工离职后被重新分配给新员工。
   - 若自动将相同 `email` 合并到本地已有账号，须同时确认 `email_verified === true` 且仅在受信任的特定企业域或用户完成所有权二次确认后执行，否则会导致严重的「预占邮箱劫持账号（Pre-Account Takeover）」漏洞。
   - 注意部分 OP 启用了 **Pairwise Subject Identifier**（§8.1），同一用户在不同 RP 拿到的 `sub` 是不同的，跨系统关联时需提前确认 OP 的 `subject_types_supported`。

3. **严格隔离 `ID Token` 与 `Access Token` 的职责边界**（`OIDC Core` §2、§16.11）
   - `ID Token` 的 `aud` 是当前 RP，**仅用于向 RP 证明用户完成登录**，不得拿去调用后端业务 API（下游资源服务器不应信任面向前端 RP 的 `ID Token`）。
   - 反之，RP 不应解析 `Access Token` 充当登录身份证明，若通过 `UserInfo Endpoint` 拉取资料，必须校验其响应体中的 `sub` 与 `ID Token` 的 `sub` **严格一致**（`OIDC Core` §5.3.4），防范令牌替换攻击。

4. **同时落实 `nonce`、`state` 与 PKCE，堵死重放与授权码注入**（`OIDC Core` §3.1.2.1、§15.5.2、§16.10）
   - `state` 绑定授权跳转防 CSRF；PKCE 保护授权码换取过程；`nonce` 由 RP 生成并绑定在浏览器会话中（如 HttpOnly Cookie 的哈希），OP 将其原样签入 `ID Token`，能有效阻断攻击者将自己的合法登录断言或 `ID Token` 注入受害者会话。

5. **Discovery 元数据一致性校验与 JWKS 密钥轮换容错**（`OIDC Discovery` §4.3、§7.2、`OIDC Core` §10.1.1）
   - 从 `{issuer}/.well-known/openid-configuration` 拉取配置后，必须验证响应 JSON 中的 `issuer` 字段与请求所用的 Issuer URL 完全一致，防止恶意中间站点冒充合法 OP。
   - OP 会定期轮换签名密钥（§10.1.1）：RP 必须根据 JWT Header 中的 `kid` 在本地缓存的 JWKS 中查找对应公钥；遇到未知 `kid` 时，应触发**带限流保护**的 JWKS 重新拉取，避免 OP 轮换密钥导致全站登录雪崩，同时防止恶意伪造 `kid` 引发对 OP 的缓存击穿（DoS）。

6. **敏感操作重认证必须校验 `auth_time` 与 `acr`/`amr`**（`OIDC Core` §3.1.2.1、§3.1.3.7、§5.5.1.1）
   - 当高危操作（如绑定 MFA、修改安全策略）向 OP 发送 `max_age` 参数要求用户近期重新认证时，仅发参数还不够——RP **必须在验证响应 `ID Token` 时检查 `auth_time`** 是否确在 `max_age` 允许窗口内；同理，请求 `acr_values` 后也必须校验返回的 `acr` 是否满足安全等级要求，因为 OP 有权在无法满足时降级响应。

---

## 4. 与相邻标准的关系

| 标准 | 核心定位 | 传输与编码 | 与 OIDC 的核心差异 |
| --- | --- | --- | --- |
| **OIDC** | 现代联邦身份认证 | JSON / JWT + HTTPS REST | 基于 OAuth 2.0，轻量、对移动端与 SPA 友好，支持自动发现 |
| **OAuth 2.0 / 2.1** | 委托资源授权 | JSON / 表单 + HTTPS REST | OIDC 的底层协议，专注 API 授权而非用户身份认证 |
| **SAML 2.0** | 企业级联邦 SSO | XML + 浏览器 Redirect/POST | 同样解决联邦 SSO，但 SAML 偏传统企业 B2B、报文重、解析复杂 |
| **WebAuthn / Passkeys** | 底层抗钓鱼认证因子 | CBOR / JSON（浏览器↔认证器） | 解决「用户如何向 OP 证明本人」，处于 OIDC 认证流程内部的一环 |

---

## 5. 本地官方原文索引

完整元信息与校验哈希见 `sources/SOURCES.md`：

- `openid-connect-core-1_0.html` — OpenID Connect Core 1.0 (incorporating errata set 2)
- `openid-connect-discovery-1_0.html` — OpenID Connect Discovery 1.0 (incorporating errata set 2)
