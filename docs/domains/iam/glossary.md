# IAM 领域术语词典（IAM Glossary）

> **归属范围**：仅收录 **IAM 领域** 专属的身份、认证、会话、授权、机器凭证、生命周期与审计术语，服务于 [IAM 基线文档](baseline.md) 及其他引用本域概念的文档。  
> 每条固定三段：**一句话人话** / **例子或反例** / **延伸阅读**。

---

## 一、身份主体与认证（AuthN）

<a id="principal-planes"></a>
### 三大主体面（CIAM / Workforce / NHI）
- **一句话人话**：把“谁在访问系统”切成三类完全隔离的账号体系——**客户面（CIAM）**是付费用产品的外部用户，**职员面（Workforce）**是公司内部运营/研发员工，**机器面（NHI，Non-Human Identity）**是脚本、CI/CD、外部集成和微服务自己。
- **反例**：1.0 把内部管理员也放在客户表里加个 `platform_role` 字段；一旦客户注册/改资料接口有越权 Bug，攻击者就能把自己改成超级管理员。物理拆表后漏洞无法跨面穿透。
- **延伸阅读**：[AWS SaaS 架构](../../standards/aws-saas-architecture/README.md) · [IAM 基线](baseline.md)

<a id="rpid"></a>
### `rpID` 域名隔离（Passkey 绑定范围）
- **一句话人话**：`rpID`（Relying Party ID）是浏览器识别一把 Passkey 归属哪个网站的“域名标签”。若主站把 `rpID` 设为根域名（如 `example.com`），浏览器默认该根域下的**所有子域名**都有权触碰这把 Passkey。
- **反例与正例**：若主站是 `app.example.com`（`rpID = example.com`），却把运行用户/Agent 不可信页面的云沙箱预览放在 `*.browser.example.com`，沙箱里的恶意 JS 可以合法弹窗向用户苹果/谷歌钥匙串写入伪造的 `example.com` Passkey 污染主站列表，服务端 `origin` 校验稍松还会直接失守，且破坏 `SameSite` Cookie 隔离。正确做法是像 **GitHub（`github.com` vs `github.io`）**、**Vercel（`vercel.com` vs `vercel.app`）** 一样，把沙箱预览放到**完全独立的根域名**。Passkey 注册后永久绑定 `rpID` 无法迁移，上线前必须定死。
- **延伸阅读**：[WebAuthn & Passkeys](../../standards/webauthn-passkeys/README.md)

<a id="synced-passkey"></a>
### 同步型 Passkey 与 `BE` / `signCount = 0`
- **一句话人话**：存在苹果 iCloud、Google 密码管理器、1Password 里、能在手机和电脑间自动云同步的通行密钥叫同步型 Passkey（`BE = 1`，Backup Eligibility）。
- **反例**：老式物理 U 盾靠每次签名把计数器 `signCount` 加 1 来防复制；但云同步 Passkey 多台设备离线并发使用时没法全局递增，所以规范允许它**每次都合法返回 `0`**。如果后端套用老校验 `newCount <= oldCount` 就拒登，所有 iCloud / 1Password 用户都会直接登不上去。
- **延伸阅读**：[WebAuthn & Passkeys](../../standards/webauthn-passkeys/README.md) · [NIST SP 800-63-4](../../standards/nist-sp-800-63/README.md)

<a id="conditional-ui"></a>
### Conditional UI（无感自动填充）
- **一句话人话**：点登录页输入框时，浏览器直接像自动填充账号密码一样，在下拉框里弹出本机已有的 Passkey，点一下指纹/面容直接登录，不用先输邮箱再点“Passkey 登录”。
- **场景**：用户在输入框上配置 `autocomplete="username webauthn"` 并用 `mediation: "conditional"` 静默监听；如果用户设备上还没绑 Passkey，输入框照常输邮箱走验证码，毫无打扰。
- **延伸阅读**：[WebAuthn & Passkeys](../../standards/webauthn-passkeys/README.md)

<a id="pre-hijacking"></a>
### 账号预抢注（Account Pre-Hijacking）
- **一句话人话**：攻击者趁受害者还没注册，提前用受害者的邮箱去注册一个账号（甚至没验证邮箱），等日后受害者点击“用 Google 登录”时，如果系统按邮箱自动合并账号，攻击者就白嫖接管了受害者的账号。
- **防线**：① 未验证邮箱严禁落成正式账号；② 第三方登录主键永远是 `(provider, subject)` 而非邮箱；③ 只有可信邮箱主权方（Google / Apple 等）断言 `email_verified = true` 时才允许自动关联，其余撞邮箱必须让原账号显式验证确认绑定。
- **延伸阅读**：[OWASP 认证与会话安全](../../standards/owasp-auth-session/README.md) · [OIDC](../../standards/oidc/README.md)

<a id="email-otp-vs-magic-link"></a>
### Email OTP vs Magic Link（邮件网关预抓风险）
- **一句话人话**：Email OTP 是发 6 位数字验证码手动输入；Magic Link 是发一个一次性登录链接点一下直接登录。
- **反例**：很多企业（尤其是欧美 B2B 客户）的邮箱防火墙为了防钓鱼，会在邮件送达前自动访问邮件里的每个 URL 扫描木马——这会直接把一次性 Magic Link **提前点废**，导致用户点开永远报错“链接已失效”。6 位数字 OTP 邮件防火墙点不了，还能跨设备（手机收码、电脑输入），体验更稳。
- **延伸阅读**：[NIST SP 800-63-4](../../standards/nist-sp-800-63/README.md) · [TOTP / HOTP](../../standards/totp-hotp/README.md)

<a id="step-up"></a>
### Step-Up 认证（阶梯式二次验证）
- **一句话人话**：用户已经登录了，但当他要做高危动作（绑/删 Passkey、改主邮箱、创建高权限 API Key）时，系统要求他**当场重新验一次强身份**。
- **反例**：假设用户已经绑定了强防钓鱼的 Passkey，但电脑借别人用了一下（登录态还在），或邮件被短时偷看；如果没有 Step-Up，攻击者就能直接走弱通道往账号里塞一把自己的 Passkey 或把原来的删掉。Step-Up 要求已绑 Passkey 的账号优先用现有 Passkey 确认高危操作。
- **延伸阅读**：[OWASP 认证与会话安全](../../standards/owasp-auth-session/README.md)

<a id="break-glass"></a>
### Break-Glass（紧急破窗恢复通道）
- **一句话人话**：平时封存在保险箱里的“消防紧急锤”——当公司统一登录系统（Authentik / 飞书）宕机或配置配坏时，用来抢修后台的极少数离线管理员应急通道。
- **反例**：如果后台 100% 只能走公司 Authentik 登录，哪天 Authentik 证书过期或网络中断，连运维自己都进不去后台排障。保留 1–2 个独立离线封存的紧急账号，且一旦动用立刻触发全员高优安全告警。
- **延伸阅读**：[NIST SP 800-53](../../standards/nist-sp-800-53-iam-audit/README.md)

<a id="pkce-device-flow"></a>
### PKCE 与 Device Flow
- **一句话人话**：都是 OAuth 2.1 给非纯网页端设计的标准登录流——**PKCE** 保护桌面客户端/手机 App 登录时授权码不被本机恶意软件截胡；**Device Flow** 让纯命令行 CLI（没浏览器的 SSH 服务器）显示一串短码，用户去手机/电脑浏览器输码完成授权。
- **场景**：用户在远程 Linux 容器里敲 `memoh login`，终端打印 `请访问 https://.../device 输入 ABCD-1234`，这就是标准 Device Flow（`RFC 8628`）。
- **延伸阅读**：[OAuth 2.0 / 2.1](../../standards/oauth-2.0-2.1/README.md)

---

## 二、机器凭证、会话与服务间互信

<a id="secret-scanning"></a>
### Secret Scanning（代码库密钥泄露扫描）
- **一句话人话**：GitHub / GitLab 等代码托管平台自动扫描公开代码仓库，发现开发者手滑提交上去的 API Key 后立刻报警或通知平台自动吊销。
- **例子**：如果 API Key 只是一串 40 位随机字符，扫描器靠正则会抓出一堆普通 Commit Hash 和 UUID，误报率极高；加上固定前缀 + 末尾 6 位 CRC32 校验和（如 `mc_tk_live_<30位随机><6位CRC32>`）后，GitHub 扫描器在本地离线算一遍 CRC32 就能几乎零误报地确认这是真的密钥，立刻回调我们自动作废。
- **延伸阅读**：[API Key 设计规范](../../standards/api-key-design/README.md)

<a id="local-precheck"></a>
### 边缘网关本地零回源预检与负缓存
- **一句话人话**：请求刚到边缘网关，先在内存里花几十纳秒校验 API Key 格式和末尾 6 位 CRC32，算不对直接返回 `401`，**根本不查 Redis、不查数据库、不调上游 IAM**；对于格式合法但实际不存在的 Key，则放进独立的短命“负缓存（Negative Cache）”防止反复穿透。
- **反例**：如果没有本地预检，攻击者每秒发 5 万个随机拼凑的假 Key 就能把网关后面的 Redis 和 PostgreSQL 查库连接直接打爆；如果负缓存和正常热缓存混在同一个 LRU 里，海量假 Key 还会把正常付费客户的缓存全部挤掉。
- **延伸阅读**：[API Key 设计规范](../../standards/api-key-design/README.md) · `Kibotos 调研`

<a id="host-cookie-csrf"></a>
### `__Host-` Cookie 与 `Sec-Fetch-Site` 防 CSRF
- **一句话人话**：名字以 `__Host-` 开头的 Cookie 会触发浏览器最严安全锁（必须 HTTPS、禁止写 `Domain` 属性防子域篡改、路径锁定 `/`）；写请求再配合浏览器自动发送、前端 JS 无法伪造的 `Sec-Fetch-Site` / `Origin` 头，即可彻底防住跨站请求伪造（CSRF）。
- **反例**：如果把登录 Token 存在 `localStorage`，页面上任意一个第三方脚本 XSS 就能一行代码偷走 Token；如果只用普通 Cookie 不加 `__Host-`，同根域下被攻破的边缘子域可以强行覆盖主站 Cookie。
- **延伸阅读**：[OWASP 认证与会话安全](../../standards/owasp-auth-session/README.md)

<a id="opaque-session-vs-jwt"></a>
### Opaque Session Cookie vs 短期 JWT
- **一句话人话**：**Opaque Session** 是一串无意义的随机 ID，真实会话状态存在服务端 Redis，随时删记录就能**毫秒级踢人下线**；**JWT** 把用户和团队信息直接签名塞进令牌本身，网关可以离线验签，但没过期前很难立刻作废。
- **场景**：浏览器访问本身就会经过边缘网关，用 Opaque Session Cookie 最安全轻便（OWASP 首推）；服务间内部调用或极短命（60s）上下文透传则更适合无状态签名令牌。
- **延伸阅读**：[OWASP 认证与会话安全](../../standards/owasp-auth-session/README.md) · [JWT / JWS](../../standards/jwt-jws/README.md)

<a id="spiffe-mtls-ed25519"></a>
### SPIFFE / SVID / mTLS 与 Ed25519
- **一句话人话**：
  - **mTLS**：双向 HTTPS，通信双方互相查验彼此的证书，证明“对面确实是合法的网关/服务，不是冒充的内网进程”；
  - **SPIFFE / X.509-SVID**：给每个微服务/云沙箱发一张全球统一格式的“工作负载身份证”（`spiffe://域名/服务名`），自动塞进短命 mTLS 证书里自动轮换，彻底告别静态共享密钥；
  - **Ed25519**：现代高性能非对称数字签名算法，签发方私钥签名、验证方只拿公钥就能微秒级离线验签，签名短且极快。
- **配合关系**：传输层用 mTLS / SPIFFE 证明“**哪台机器/哪个服务连过来了**”，应用层用 60s Ed25519 令牌传递“**这次请求代表哪个用户和哪个团队**”，双层互验。
- **延伸阅读**：[SPIFFE & mTLS 速查](../../standards/spiffe-mtls/README.md) · [SPIFFE 交互式图解](../../standards/spiffe-mtls/interactive-guide.html) · [JWT / JWS](../../standards/jwt-jws/README.md)

---

## 三、授权、生命周期与合规审计

<a id="complete-mediation-fail-closed"></a>
### Complete Mediation 与 Fail-Closed
- **一句话人话**：**Complete Mediation（完全中介）**指每一个请求入口都必须经过统一鉴权拦截，不能留“内部接口免鉴权”的后门；**Fail-Closed（默认拒绝）**指遇到权限配置缺失、依赖超时或未知状态时一律报错拒绝，绝不兜底放行。
- **反例与护栏**：网关解析不出 `team_id` 时“好心”帮用户落进默认团队，或某个新接口忘记挂权限中间件导致所有人可调用——都是典型的 Fail-Open 事故。2.0 通过 `.proto` 方法必填 `common.v1.method_auth` 注解（由 `rpckit` `ServiceRegistrar` + `AuthInterceptor` 对 Unary 与 Streaming RPC 统一拦截，并经 `bootstrap_test.go` 离线全量校验）与 `httpkit` 四类边缘原语编译期必填 `Permission` / `SignatureVerifier` 形参，从根源消灭无护栏裸路由。
- **延伸阅读**：[NIST SP 800-53](../../standards/nist-sp-800-53-iam-audit/README.md) · [A2 边缘接入层](../../architecture/02-api-gateway-and-edge.md)

<a id="tcc-soft-lock"></a>
### TCC 槽位预留与软锁（`SOFT_LOCKED`）
- **一句话人话**：**TCC（Try-Confirm-Cancel）**是一种两阶段防并发占座手法——建免费团队前先在数据库占一个 `RESERVED` 槽位（Try），建队成功再转正 `ACTIVE`（Confirm），失败或超时自动释放 `RELEASED`（Cancel）；**软锁（`SOFT_LOCKED`）**指付费团队过期降级但 Owner 已没有免费名额时，不粗暴删数据，而是进入“数据只读保留、暂停运行”的冻结态。
- **例子**：用户疯狂双击“创建免费团队”按钮并发发来 5 个请求，数据库部分唯一索引 `UNIQUE(owner_user_id, slot_index) WHERE status IN ('RESERVED','ACTIVE')` 在 Try 阶段就会精准放行 1 个、拦掉 4 个，完全不需要复杂的分布式锁。
- **延伸阅读**：[IAM 基线 · 单免费团队守卫](baseline.md)

<a id="grace-period"></a>
### 密钥重叠轮换宽限期（Grace Period）
- **一句话人话**：更换 API Key 时，签发新 Key 的同时让旧 Key 在短时间内（如 24 小时）继续有效，等业务方把线上配置全量发布成新 Key 后，旧 Key 再自动失效。
- **反例**：如果“点击轮换”瞬间就把旧 Key 作废，客户线上正在跑的几十个微服务会立刻全部报 `401` 停服，导致大家根本不敢定期轮换密钥。
- **延伸阅读**：[API Key 设计规范](../../standards/api-key-design/README.md)

<a id="tombstone-pseudonymization"></a>
### 无 PII Tombstone（墓碑记录）与假名化
- **一句话人话**：**PII** 指个人可识别信息（邮箱、手机号、姓名等）；用户注销账号时，把他的 PII 全部硬删，只留下一个不含任何个人信息的匿名占位行（Tombstone，如只有 `user_id` 和 `deleted_at`），这就是**假名化**。
- **原因**：既满足 GDPR“彻底擦除个人隐私”的法律要求，又不会因为硬删主键行导致历史团队资源外键断裂、或让不可篡改审计日志丢失操作归因链。
- **延伸阅读**：[GDPR 数据擦除标准](../../standards/gdpr-data-erasure/README.md)

<a id="jit-scim"></a>
### JIT Provisioning 与 SCIM 2.0
- **一句话人话**：面向企业大客户的两种员工账号自动管理机制——**JIT（Just-In-Time）**是员工第一次通过公司 SSO 登录时自动帮他建号；**SCIM 2.0** 是企业 IT 系统（Okta / Entra ID）主动实时推送“谁入职、谁换组、谁离职”，员工刚离职几秒内账号就被自动禁用。
- **区别**：纯 JIT 只能管“进来”，管不了“离开”（员工离职如果不登录，系统永远不知道他离职了）；SCIM 2.0 补齐了“离职秒级回收”。
- **延伸阅读**：[SCIM 2.0](../../standards/scim-2.0/README.md) · [SAML 2.0](../../standards/saml-2.0/README.md)

<a id="worm-audit"></a>
### WORM / Object Lock（防篡改归档）
- **一句话人话**：WORM（Write Once Read Many，“一次写入、只读不改”）是对象存储（如 AWS S3 Object Lock）提供的合规锁——审计日志写进去之后，连云账号最高管理员在保留期内都无法修改或删除。
- **原因**：相比在业务数据库里强行做串行区块链式 Hash Chain（会锁死高并发写入），用数据库只给 `INSERT/SELECT` 权限 + 定期归档到 WORM 存储，既满足合规防篡改又不拖慢主库。
- **延伸阅读**：[NIST SP 800-53](../../standards/nist-sp-800-53-iam-audit/README.md)

<a id="impersonation-pat"></a>
### Impersonation（客服安全代登）与 PAT
- **一句话人话**：**Impersonation** 是客服在客户授权下，限时以客户视角排查问题的“受控代登”机制（全程顶栏高亮提示 + 审计同时记下“真实职员是谁、代替了哪个客户”）；**PAT（Personal Access Token）**是绑定在**个人账号**名下的长期 API 令牌。
- **反例**：生产流水线如果绑了某个研发的 PAT，这名研发离职注销账号时，整个公司的线上服务会一起宕机；所以生产集成必须用绑定在团队上的 **Team API Key / Service Account**。
- **延伸阅读**：[API Key 设计规范](../../standards/api-key-design/README.md) · [OAuth 2.0 / 2.1](../../standards/oauth-2.0-2.1/README.md)
