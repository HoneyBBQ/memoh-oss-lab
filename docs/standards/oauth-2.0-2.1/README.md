# OAuth 2.0 / 2.1 授权框架速查指南

| 元信息 | 内容 |
| --- | --- |
| **标准全称** | The OAuth 2.0 / 2.1 Authorization Framework 及核心扩展规范 |
| **发布机构** | IETF（OAuth Working Group） |
| **核心编号 / 版本** | `RFC 6749`、`RFC 7636`（PKCE）、`RFC 8252`（Native Apps）、`RFC 8628`（Device Flow）、`RFC 8693`（Token Exchange）、`RFC 9700`（Security BCP）、`draft-ietf-oauth-v2-1` |
| **适用场景** | 面向 Web、SPA、原生应用、CLI/受限设备及微服务间的**委托授权（Delegated Authorization）**，让客户端在不接触用户原始凭据的前提下按最小权限访问受保护 API。 |

---

## 1. 解决什么问题

### 为何诞生
在 OAuth 出现之前，第三方应用访问用户存储在另一服务中的资源时，往往需要直接收集用户的账号与密码（凭据反模式）。这会带来三大结构性风险：
1. **权限失控**：第三方获得与用户本人等同的全局权限，无法限定访问范围与有效期；
2. **凭据扩散**：用户必须向多个不完全可信的客户端暴露主密码，任一端泄漏即波及全局；
3. **无法独立撤销**：取消某一个应用的访问权限必须修改主密码，连带中断所有其他集成。

OAuth 2.0/2.1 通过引入**授权服务器（Authorization Server）**作为信任中介，颁发短生命周期、带明确作用域（`scope`）与受众限制的 **Access Token**，将「资源访问权」与「主凭据」彻底解耦。OAuth 2.1 并非另起炉灶的新协议，而是将过去十余年沉淀的安全最佳实践（PKCE、精确回调匹配、`RFC 9700`）固化为默认强制标准，并正式剔除已知高危模式。

### 不解决什么
- **不是身份认证协议（Authentication）**：持有合法 Access Token 只证明「客户端获得了访问特定资源的许可」，**不证明**当前请求背后的终端用户身份；身份认证应使用构建于其上的 OpenID Connect（OIDC）。
- **不规定令牌内部格式**：Access Token 可以是不透明随机串（Opaque Token，需配合 Token Introspection 校验），也可以是自包含 JWT；OAuth 核心框架本身对此不做强制。
- **不定义资源服务器内部权限模型**：`scope` 表达的是**委托授权边界**（客户端被允许代表用户做什么），而非替代服务端内部的 RBAC / ABAC 细粒度业务鉴权。

---

## 2. 核心概念与标准流程

### 关键角色与令牌类型
- **Resource Owner（资源所有者）**：拥有受保护资源并能授予访问权限的主体（通常是终端用户）。
- **Client（客户端）**：代表用户或自身请求受保护资源的应用，按能否安全保存密钥分为：
  - **Confidential Client（机密客户端）**：运行在受控后端，能安全持有 `client_secret`、非对称私钥或 mTLS 证书；
  - **Public Client（公开客户端）**：运行在浏览器（SPA）、移动端或桌面端，代码可被反编译，**无法保守静态密钥**。
- **Authorization Server（授权服务器，AS）**：认证用户、征得同意并签发令牌的中心。
- **Resource Server（资源服务器，RS）**：托管受保护 API，校验 Access Token 并返回资源。
- **核心令牌**：
  - **Access Token**：短生命周期访问凭证，携带有限 `scope`；
  - **Refresh Token**：长生命周期续期凭证，仅发往 AS 的 Token Endpoint 换取新 Access Token，**绝不**发送给 RS。

### 现代授权模式选型矩阵

| 授权模式（Grant Type） | 适用场景 | OAuth 2.1 状态 |
| --- | --- | --- |
| **Authorization Code + PKCE** | Web 后端、SPA、原生 App（所有面向人类用户的交互式登录/授权） | **唯一推荐（强制 PKCE）** |
| **Client Credentials** | 机器对机器（M2M）、后台守护进程、无用户参与的服务间调用 | **保留** |
| **Device Authorization Grant (`RFC 8628`)** | 无浏览器或输入受限的 CLI、IoT、智能电视 | **官方扩展** |
| **Token Exchange (`RFC 8693`)** | 微服务间令牌换发、明确区分委托（Delegation）与冒充（Impersonation） | **官方扩展** |
| **Implicit (`response_type=token`)** | 早期纯前端 SPA 绕过后端直接拿 Token | **已废弃移除** |
| **ROPC (`grant_type=password`)** | 客户端直接收集用户明文账号密码换 Token | **已废弃移除** |

### 标准流程：Authorization Code + PKCE（`S256`）

```mermaid
sequenceDiagram
    autonumber
    participant U as Resource Owner (浏览器)
    participant C as Client (应用)
    participant AS as Authorization Server
    participant RS as Resource Server

    Note over C: 生成高熵 code_verifier 与 S256 code_challenge 及防 CSRF state
    C->>U: 302 重定向至 AS /authorize (code, client_id, redirect_uri, scope, state, code_challenge)
    U->>AS: 访问授权端点，完成身份认证与权限确认
    AS-->>U: 302 重定向回 redirect_uri (code, state, iss)
    U->>C: 携带 code 与 state 回调客户端
    Note over C: 校验 state 与 iss 匹配当前会话
    C->>AS: POST /token 直连交换 (authorization_code, code, redirect_uri, code_verifier, client_auth)
    Note over AS: 校验 code 单次有效且 SHA256(code_verifier) == code_challenge
    AS-->>C: 200 OK (access_token, refresh_token, expires_in)
    C->>RS: API 请求 (Authorization: Bearer access_token)
    RS-->>C: 返回受保护资源
```

---

## 3. 核心安全红线与工程常见坑

1. **全客户端强制启用 PKCE（`S256`），防范授权码拦截与注入**（`RFC 7636` §4、`RFC 9700` §2.1.1 / §4.5 / §4.8、`draft-ietf-oauth-v2-1` §4.1 / §7.5）
   - 过去常见误区是「只有 Public Client 才需要 PKCE」。`RFC 9700` 与 OAuth 2.1 明确要求**机密客户端与公开客户端一律强制使用 PKCE**，以同时阻断授权码拦截与授权码注入攻击（Authorization Code Injection）。
   - 必须使用 `code_challenge_method=S256` 并拒绝降级为 `plain`；服务端若未在授权请求中收到合法 `code_challenge` 应直接拒绝请求，防止 PKCE 降级攻击（`RFC 9700` §4.8）。

2. **彻底禁止 Implicit 与 ROPC 模式，禁止 URL Query 携带 Access Token**（`RFC 9700` §2.1.2 / §2.4 / §4.3.2、`draft-ietf-oauth-v2-1` §1.8 / §5.1）
   - Implicit 模式将 Access Token 暴露于浏览器地址栏 Fragment、历史记录、Referer 头及恶意脚本中，且无可靠手段校验令牌归属。
   - ROPC 模式迫使客户端经手用户明文密码，直接瓦解 MFA、Passkey 与企业联邦登录能力。
   - 访问受保护资源时，Access Token 必须通过 HTTP `Authorization: Bearer` 请求头传递，严禁放在 URI 查询参数（`?access_token=...`）中以防泄漏至代理与访问日志。

3. **`redirect_uri` 必须精确字符串匹配，杜绝通配符与开放重定向**（`RFC 9700` §2.1 / §4.1 / §4.11、`RFC 8252` §7.3、`draft-ietf-oauth-v2-1` §2.3.1）
   - AS 校验 `redirect_uri` 时**严禁**使用前缀匹配、子域通配符（如 `*.example.com`）或正则表达式，否则攻击者可结合同域下的任意开放重定向点将 `code` 劫持至第三方。
   - 唯一规范允许的例外是原生应用使用本地回环地址（`http://127.0.0.1:<port>/...` 或 `http://[::1]:<port>/...`）时允许动态端口匹配。

4. **同时防御 CSRF 与授权服务器 Mix-Up 攻击**（`RFC 6749` §10.12、`RFC 9700` §4.4 / §4.7、`draft-ietf-oauth-v2-1` §2.3.3 / §2.3.4）
   - 客户端应校验与当前用户代理会话绑定的不可预测 `state`（或严格依赖会话绑定的 PKCE）以防登录/授权 CSRF。
   - 当客户端对接多个 AS 时，易遭受 **Mix-Up 攻击**（恶意 AS 诱导客户端将诚实 AS 签发的 `code` 发往攻击者端点）。必须验证授权响应中返回的 `iss` 参数（Issuer Identification），或为每个 AS 分配彼此隔离的独立 `redirect_uri`。

5. **Refresh Token 必须启用轮换（Rotation）或发送方约束（Sender-Constrained）**（`RFC 9700` §2.2.2 / §4.14、`draft-ietf-oauth-v2-1` §4.3.3）
   - 公开客户端持有的长效 Refresh Token 一旦失窃风险极高，规范强制要求二选一：
     - **Refresh Token Rotation + 重放检测**：每次刷新即作废旧令牌并签发新令牌；若检测到已失效旧令牌再次提交，立即判定令牌泄漏并**吊销整条授权家族**；
     - **Sender-Constrained**：将令牌密码学绑定到客户端密钥（如 mTLS `RFC 8705` 或 DPoP `RFC 9449`）。
   - 此外，授权码 `code` 必须短生命周期（建议 ≤ 60 秒）且**严格单次有效**，若检测到重放应尽可能连带吊销已据此签发的令牌（`RFC 6749` §10.5、`draft-ietf-oauth-v2-1` §7.5.3）。

6. **原生应用禁用嵌入式 WebView，跨服务调用遵循受众隔离与 Token Exchange**（`RFC 8252` §4 / §8.12、`RFC 8628` §5、`RFC 8693` §1.1、`RFC 9700` §4.9 / §4.10）
   - 原生移动端/桌面端应用必须唤起系统外部浏览器（或系统安全浏览会话）完成授权，**严禁**使用应用内嵌入式 WebView（宿主应用可窃听输入凭据与 Cookie，且无法复用系统已登录态与 Passkey）。
   - 受限设备使用 Device Flow（`RFC 8628`）时须实施 `slow_down` 轮询退避、限制 `user_code` 猜解速率，并在授权确认页清晰展示设备信息防远程钓鱼（§5.4）。
   - 下游微服务不得把面向服务 A 的 Access Token 原封不动透传给服务 B；应通过 `RFC 8693` Token Exchange 换取受众（`aud`）与权限收敛的新令牌，并通过 `act`（Actor）声明明确记录「代表用户委托调用」而非直接冒充。

---

## 4. 与相邻标准的关系

| 标准 | 核心定位 | 典型产物 | 与 OAuth 2.0/2.1 的边界 |
| --- | --- | --- | --- |
| **OAuth 2.0 / 2.1** | 委托授权框架 | `Access Token`、`Refresh Token` | 解决「允许客户端访问哪些资源」，不证明用户身份 |
| **OpenID Connect (OIDC)** | 现代身份认证层 | `ID Token`（JWT）+ `UserInfo` | 构建在 OAuth 2.0 之上，补齐身份断言与元数据发现 |
| **SAML 2.0** | 企业级联邦单点登录协议 | 签名 XML Assertion | 偏向浏览器端 B2B 认证与属性传递，不适合现代 API 委托授权 |
| **JWT / JWS (`RFC 7519` / `7515`)** | 令牌数据与签名格式 | 三段式签名 JSON 令牌 | 仅定义数据容器与签名，常被 OAuth 选作 Access Token 格式之一 |

---

## 5. 本地官方原文索引

完整元信息与校验哈希见 `sources/SOURCES.md`：

- `draft-ietf-oauth-v2-1.html` — The OAuth 2.1 Authorization Framework (Internet-Draft)
- `rfc6749-oauth2-core.txt` — RFC 6749: The OAuth 2.0 Authorization Framework
- `rfc7636-pkce.txt` — RFC 7636: Proof Key for Code Exchange (PKCE)
- `rfc8252-oauth2-native-apps.txt` — RFC 8252: OAuth 2.0 for Native Apps
- `rfc8628-device-authorization-grant.txt` — RFC 8628: OAuth 2.0 Device Authorization Grant
- `rfc8693-token-exchange.txt` — RFC 8693: OAuth 2.0 Token Exchange
- `rfc9700-oauth2-security-bcp.txt` — RFC 9700: Best Current Practice for OAuth 2.0 Security
