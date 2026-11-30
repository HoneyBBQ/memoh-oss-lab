# OWASP Web 认证、会话管理与防劫持规范速查导读

> **标准/参考全称**：OWASP Cheat Sheet Series — Authentication、Session Management、CSRF Prevention、Multifactor Authentication、Forgot Password、Logging Cheat Sheets  
> **发布机构**：OWASP（Open Worldwide Application Security Project）  
> **当前版本**：OWASP Cheat Sheet Series（持续滚动维护，已对齐 NIST SP 800-63B-4 与 OWASP ASVS 5.0）  
> **一句话定位**：面向 Web 应用与 API 工程师的实战级安全编码手册，系统覆盖**密码与登录防枚举、Cookie 会话加固、CSRF 纵深防御、预劫持（Pre-Hijacking）防控、敏感操作步进重认证（Step-Up）与安全日志**。

---

## 1. 核心定位与适用边界

### 解决什么问题
- **消除 Web 认证与会话层高频漏洞**：针对暴力破解、撞库、密码喷洒、账号枚举、会话固定（Session Fixation）、XSS 窃取凭证、CSRF 跨站伪造、账号预劫持与不安全密码重置提供可直接落地的编码准则。
- **补齐协议标准之外的浏览器工程细节**：将 Cookie 前缀（`__Host-`）、`SameSite`、`Fetch Metadata`、服务端会话校验器拆分存储、常量时间比对等浏览器/服务端实战约束具体化。

### 不解决什么问题
- **不替代底层联邦或加密协议规范**：OAuth 2.0/2.1、OIDC、SAML 2.0、WebAuthn 与 JWT 签名校验的具体协议状态机需查阅对应 RFC/W3C 规范。
- **无法在存在 XSS 时单靠 CSRF 防护兜底**：OWASP 明确警告，**跨站脚本（XSS）可绕过几乎所有 CSRF 防护机制**（甚至利用 `HttpOnly` Cookie 在页面上下文内发起已认证请求），必须同步落实 XSS 防御与 CSP。

---

## 2. 核心模型与关键条款拆解

### 2.1 Web 认证、会话与步进认证（Step-Up）安全流

```mermaid
sequenceDiagram
    participant U as 浏览器用户
    participant App as Web 服务端
    participant Store as 服务端会话存储

    U->>App: 1. 登录 (恒定时间哈希校验 + 统一泛化错误防枚举)
    App->>Store: 2. 销毁旧预登录 Session，生成新 CSPRNG ID (≥128-bit)
    Note right of Store: 拆分存储：Public ID + SHA-256(Secret Verifier)
    App-->>U: Set-Cookie: __Host-sid=<id.verifier>; Secure; HttpOnly; SameSite=Strict; Path=/
    U->>App: 3. 状态变更请求 (POST/PUT/DELETE) + Cookie + CSRF 校验/Fetch Metadata
    App->>App: 校验 Sec-Fetch-Site / CSRF Token + 服务端 Idle/Absolute 超时
    U->>App: 4. 触发高敏操作 (改密/换绑邮箱/变更 MFA/提权)
    App-->>U: 5. 要求 Step-Up 重认证 (校验已绑定凭证，禁只信存量会话)
    U->>App: 提交当前密码或 Passkey/MFA
    App->>Store: 6. 权限变更后再次轮换 Session ID + 触发带外安全通知
```

### 2.2 认证与防枚举硬性规范（Authentication & Forgot Password）

| 防护主题 | OWASP 核心规范要求 |
| --- | --- |
| **密码策略**（对齐 NIST 800-63B-4） | 启用 MFA 时 ≥8 字符，无 MFA 时 ≥15 字符；最大长度 ≥64 字符；允许全部可打印字符、空格与 Unicode；**禁止组合规则与定期强制改密**；强制对接常见/已泄露密码黑名单（如 Pwned Passwords）；允许密码管理器粘贴；使用恒定时间安全比对函数。 |
| **防账号枚举** | 登录、注册与找回密码在账号不存在、密码错误、账号锁定等场景下，必须返回**完全一致的泛化提示文案与 HTTP 状态码**；禁止“查无此人即提前返回”的 Quick Exit，应对不存在账号执行等价假哈希或异步发送，消除**响应时间差（Timing Discrepancy）**。 |
| **自动化攻击防护** | 区分 Brute Force、Credential Stuffing、Password Spraying：按**账号维度**（而非仅按 IP）做失败计数与指数退避限速，避免锁定策略被滥用成针对已知用户名的拒绝服务（DoS）；找回密码请求不得触发账号锁定。 |
| **密码找回与重置** | 重置令牌须由 CSPRNG 生成、高熵、单次使用、短有效期且服务端安全哈希存储；生成重置链接**严禁信任请求 `Host` 头**（防 Host Header Injection）；重置页面加 `Referrer-Policy: no-referrer`；**重置成功后不得自动登录**，须主动失效所有存量会话与未用重置令牌并发送带外通知。 |

### 2.3 会话与 Cookie 加固清单（Session Management）

| 属性 / 机制 | 强制规范与工程细节 |
| --- | --- |
| **Session ID 熵与内容** | 最低 ≥64-bit 熵，推荐 CSPRNG 生成 **≥128–160 bit**；内容必须完全无意义（不透明），禁止编码 PII 或权限；修改框架默认 Cookie 名（如避免暴露 `PHPSESSID`/`JSESSIONID`）。 |
| **Cookie 安全属性** | 推荐组合：`Set-Cookie: __Host-sid=<val>; Secure; HttpOnly; SameSite=Strict; Path=/`<br/>• `__Host-` 前缀强制要求 `Secure`、无 `Domain`、且 `Path=/`，防子域注入与降级攻击；<br/>• 禁止放宽 `Domain` 跨子域共享高敏会话；<br/>• 仅使用 Cookie 传递会话 ID，**拒绝接受 URL 参数传递的 Session ID**。 |
| **客户端存储禁区** | **严禁在 `localStorage` 或 `sessionStorage` 存储 Session ID、JWT、Refresh Token 或任何认证凭证**（单点 XSS 即可全量窃取）；SPA 应优先使用 `HttpOnly` Cookie 或 BFF（Backend-for-Frontend）模式。 |
| **服务端防只读泄露存储** | 可采用 **Identifier + Secret Verifier 拆分存储**：Cookie 携带两者，服务端仅存公开查找 ID 与 Verifier 的 SHA-256 哈希，每次请求恒定时间校验哈希（防数据库只读备份泄露直接复用未过期会话）。 |
| **严格会话与权限轮换** | 启用 Strict Session 模式（拒绝客户端自造的未知 Session ID）；**每次权限级别变化（匿名→登录、完成 MFA、改密、切管理员）必须强制重新生成并销毁旧 Session ID**，根治会话固定。 |
| **服务端超时与注销** | 强制在服务端同时实施 **Idle Timeout**（高敏 2–5 分钟，常规 15–30 分钟）与 **Absolute Timeout**（如 4–8 小时），长会话可叠加 Renewal Timeout；登出时必须**在服务端主动销毁会话记录**（仅清浏览器 Cookie 无法阻止已被盗 ID 的复用）。 |

### 2.4 CSRF 纵深防御选型矩阵（CSRF Prevention）

| 防护机制 | 适用场景 | 关键实现约束与注意事项 |
| --- | --- | --- |
| **Synchronizer Token（同步器令牌）** | 有状态服务端渲染/传统 Web 应用 | 每会话或每请求由 CSPRNG 生成，随 HTML/JSON 下发，通过隐藏表单域或自定义请求头回传（**禁止放 Cookie 或 URL**），服务端严格比对。 |
| **Signed Double-Submit Cookie** | 无状态架构（推荐替代朴素双提交） | 使用服务端私钥对“**会话相关动态值** + 随机数”计算 **HMAC-SHA-256**（禁止静态绑定用户邮箱/ID），前端须显式经由 Header/表单提交；**朴素 Naive Double-Submit 已被明确标记为不推荐**（易遭子域 Cookie 注入绕过）。 |
| **Fetch Metadata（`Sec-Fetch-Site`）** | 现代浏览器（全球覆盖 >98%） | 服务端拦截 `Sec-Fetch-Site: cross-site` 的非安全方法（POST/PUT/PATCH/DELETE）；若不信任兄弟子域需谨慎处理 `same-site`；**必须配置 `Vary: Sec-Fetch-Site, Origin`** 防缓存污染，并对缺少该头的旧浏览器提供 Origin/Token 降级校验。 |
| **Custom Header + 严格 CORS** | 纯 AJAX/JSON API | 禁止接受简单请求类型（`text/plain`、`application/x-www-form-urlencoded`、`multipart/form-data`）；要求自定义头触发 CORS 预检；带 Cookie（`Allow-Credentials: true`）时 `Allow-Origin` 必须精确白名单，禁用宽泛子域正则。 |
| **防 Client-Side CSRF** | SPA / 富前端应用 | 严禁直接将 URL 参数等攻击者可控输入拼入异步请求的目标路径或参数，否则会绕过 Token 与 `SameSite`。 |

### 2.5 账号预劫持（Pre-Hijacking）、联邦关联与 Step-Up 重认证
- **防预劫持与登录前会话固定**：
  - 绝不在用户完成邮箱/身份验证前将预创建账号或未验证邮箱自动合并到第三方 OAuth/OIDC 登录；
  - 联邦账号绑定（Federated Account Linking）必须以 `iss` + `sub` 组合唯一标识外部身份，**严禁仅凭 `email` 或 `preferred_username` 自动关联已有账号**；添加/解绑外部身份前必须在已认证会话内执行 Step-Up 重认证并发送通知；
  - 若存在预登录匿名 Cookie 与登录后安全 Cookie 双轨并存，已认证接口必须同时校验两者绑定关系，防止攻击者利用预登录凭证劫持后续会话。
- **Step-Up 敏感操作重认证**：
  - 修改密码、换绑注册邮箱、增删/重置 MFA、变更支付/提现设置、进入管理特权态、或检测到异地/新设备等高风险事件时，**不得仅信赖当前活跃会话**；
  - 必须要求用户重新校验**已绑定的有效认证器**（当前密码、TOTP 或 Passkey），禁止使用安全提问替代；换绑邮箱时须向**旧邮箱发告警/确认**且向**新邮箱发限时一次性确认令牌**。
- **MFA 工程加固（Multifactor Authentication）**：
  - TOTP 共享种子（Seed）须经 KMS/HSM 加密存储，禁止注册后再次下发；服务端须记录已接受的时间步（Time Step）并原子化拒绝同时间步重放；
  - Passkey 用作 MFA 时服务端必须校验返回断言中的 `UV`（User Verification）标志。

---

## 3. 工程落地红线与常见误区

1. **红线：把 `SameSite=Lax` 当作唯一的 CSRF 防御手段**  
   OWASP 明确强调 `SameSite` 仅是**纵深防御（Defense in Depth）**而非完整替代品：`SameSite=Lax` 放行跨站顶级 GET 导航（若 GET 接口有状态变更即中招），且无法防御同一主域下被攻陷的兄弟子域发起的 `same-site` 攻击；必须配合 CSRF Token 或 `Sec-Fetch-Site` + `__Host-` Cookie。
2. **红线：在登录或提权后复用原有的 Session ID**  
   任何未在身份认证成功后强制销毁旧 Session ID 并颁发新 ID 的系统，都暴露在会话固定（Session Fixation）风险之下；多角色切换与 Step-Up 提权同样必须轮换会话 ID。
3. **红线：将认证令牌、JWT 或 Refresh Token 写入 `localStorage` / `sessionStorage`**  
   任意第三方前端依赖或单点 XSS 漏洞即可瞬间导出全部长期令牌并离线冒用；浏览器端必须采用 `HttpOnly; Secure; SameSite` Cookie 或 BFF 托管令牌。
4. **红线：仅凭第三方 OIDC/OAuth 返回的 `email` 自动合并本地账号**  
   这是最经典的账号预劫持（Pre-Hijacking）与接管漏洞：攻击者预先用受害者邮箱注册并占用账号，或利用未校验邮箱的 IdP 撞库接管；关联必须绑定在已验证 `iss`+`sub` 与用户主动登录后的显式授权会话中。
5. **红线：使用非恒定时间逻辑或差异化报错暴露账号存在性**  
   登录接口“用户不存在直接 return 404，密码错执行 150ms Argon2 后 return 401”会让攻击者极易批量枚举全量注册用户；找回密码与注册接口同样须统一响应文案、状态码与耗时特征。
6. **红线：在安全日志中打印明文密码、Session ID、Access Token 或未转义用户输入**  
   OWASP Logging Cheat Sheet 要求必须记录认证成败、越权、会话异常与特权操作，但**严禁落盘原始凭证**（如需按会话关联仅记录 Session ID 的哈希值），且必须对换行符（CR/LF）与分隔符做清洗以防日志注入（Log Injection）。

---

## 4. 与相关标准的配合关系

| 相关标准 | 协作方式与分工边界 |
| --- | --- |
| [NIST SP 800-63-4 数字身份指南](../nist-sp-800-63/README.md) | OWASP 认证、密码策略、账号恢复与 MFA 指南均直接引用 NIST SP 800-63B-4/C-4 作为强度基准 |
| [OAuth 2.0 / 2.1](../oauth-2.0-2.1/README.md) & [OIDC](../oidc/README.md) | 浏览器端采用 OAuth/OIDC 时，结合本规范的 BFF / `HttpOnly` Cookie、`iss`+`sub` 安全账号关联与防预劫持约束落地 |
| [WebAuthn & Passkeys](../webauthn-passkeys/README.md) & [TOTP / HOTP](../totp-hotp/README.md) | 分别为抗钓鱼 MFA（需校验 `UV`）与软件 OTP（种子 KMS 加密 + 防单步重放）提供具体协议细节 |
| [NIST SP 800-53 访问控制与审计](../nist-sp-800-53-iam-audit/README.md) | OWASP Logging Cheat Sheet 的“何时/何地/何人/何事”四维日志属性与集中只读防篡改架构直接对应 `AU-2`/`AU-3`/`AU-9` |
| [API Key 设计规范](../api-key-design/README.md) | 明确区分浏览器人类交互态（遵循本规范 Cookie + CSRF）与机器/开发者 API 态（遵循 Bearer API Key 规范） |

---

## 5. 本地官方原文索引

完整归档元信息（校验和、官方 URL）见 `./sources/SOURCES.md`。

| 本地文件 | 官方文档名称 | 核心查阅主题 |
| --- | --- | --- |
| `Authentication_Cheat_Sheet.md` | OWASP Authentication Cheat Sheet | 密码强度、防枚举与时序攻击、Step-Up 重认证、联邦账号安全关联、换绑邮箱流程 |
| `Session_Management_Cheat_Sheet.md` | OWASP Session Management Cheat Sheet | Session ID 熵、服务端拆分哈希存储、`__Host-` Cookie、`localStorage` 禁令、权限变更轮换、三级超时 |
| `Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.md` | OWASP CSRF Prevention Cheat Sheet | Synchronizer Token、Signed Double-Submit、Fetch Metadata (`Sec-Fetch-Site`)、自定义头与 Client-Side CSRF |
| `Multifactor_Authentication_Cheat_Sheet.md` | OWASP Multifactor Authentication Cheat Sheet | OTP 存储与哈希、TOTP 种子加密与防重放、Passkey `UV` 校验、MFA 重置与变更保护 |
| `Forgot_Password_Cheat_Sheet.md` | OWASP Forgot Password Cheat Sheet | 找回密码防枚举、Host Header Injection 防护、被盗账号安全恢复与全量会话吊销 |
| `Logging_Cheat_Sheet.md` | OWASP Logging Cheat Sheet | 安全审计事件清单、四维属性、排除敏感数据列表、防日志注入与网络分区存储 |
