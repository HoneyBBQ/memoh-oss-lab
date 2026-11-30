# JWT / JWS / EdDSA 签名令牌速查指南

| 元信息 | 内容 |
| --- | --- |
| **标准全称** | JSON Web Token (JWT)、JSON Web Signature (JWS)、CFRG EdDSA in JOSE 及 JWT 安全最佳实践 |
| **发布机构** | IETF（OAuth / JOSE Working Groups） |
| **核心编号 / 版本** | `RFC 7519`（JWT）、`RFC 7515`（JWS）、`RFC 8037`（EdDSA in JOSE）、`RFC 8725`（JWT BCP） |
| **适用场景** | 面向分布式微服务、API 网关及联邦认证（OIDC / OAuth）的**紧凑、URL 安全、可离线防篡改验证的自包含 JSON 声明容器**。 |

---

## 1. 解决什么问题

### 为何诞生
在微服务与跨域认证架构中，若每次 API 请求都由网关或业务服务同步回调认证中心查库校验会话，认证中心将迅速成为吞吐瓶颈与单点故障源；同时早期 XML 签名标准（如 SAML）在 JSON/REST 与 HTTP Header 传输场景下显得过于臃肿。

JWT（`RFC 7519`）结合 JWS（`RFC 7515`）将一组结构化 JSON 声明（Claims）封装为 URL 安全的紧凑字符串并附加密码学签名（数字签名或 MAC）：**签发方用私钥签名，任意接收方只需持有对应公钥（如经 JWKS 分发）即可完全离线验证令牌来源真实性与内容完整性**，大幅降低验证延迟并解耦认证面与数据面。

### 不解决什么
- **默认不提供机密性（不加密）**：JWS 仅防篡改，Header 与 Payload 只是普通的 Base64URL 编码，任何人截获后均可直接明文解码。若载荷包含机密数据，必须叠加 JSON Web Encryption（JWE，`RFC 7516`）或改用不透明引用令牌。
- **不提供天然的即时主动吊销能力**：纯无状态 JWT 在 `exp` 到期前始终可离线通过验签；强制踢下线或权限立刻生效必须配合**极短 `exp`（如 5–15 分钟）+ Refresh Token**，或引入黑名单/状态版本号检查（以部分有状态换取可撤销性）。
- **不定义认证与授权交互协议**：JWT 只是数据容器格式，如何获取、刷新和传输令牌由 OAuth 2.0/2.1、OIDC 等上层协议规定。

---

## 2. 核心概念与标准流程

### Compact Serialization 结构（`RFC 7515` §3.1、§7.1）
最常用的 JWS 紧凑序列化由点号 `.` 分隔的三段 Base64URL（无 `=` 填充）字符串构成：

```text
BASE64URL(UTF8(JWS Protected Header)) "." BASE64URL(JWS Payload) "." BASE64URL(JWS Signature)
```

- **JOSE Header 核心参数**（`RFC 7515` §4.1）：
  - `alg`：签名/MAC 算法标识（如 `EdDSA`、`ES256`、`RS256`、`HS256`）；
  - `typ`：显式令牌媒体类型（如 `at+jwt`、`secevent+jwt`，用于防跨类型混淆）；
  - `kid`：密钥标识，配合 JWKS（`RFC 7517`）实现多密钥共存与平滑轮换；
  - `crit`：接收方必须理解并处理的扩展头名称列表（无法识别则必须拒绝整条 JWS）。
- **JWT 标准注册声明（Registered Claims）**（`RFC 7519` §4.1）：
  - `iss`（Issuer，签发者）、`sub`（Subject，主体）、`aud`（Audience，目标受众，字符串或数组）；
  - `exp`（Expiration Time，过期 Unix 秒级时间戳）、`nbf`（Not Before，生效时间）、`iat`（Issued At，签发时间）；
  - `jti`（JWT ID，全局唯一标识符，用于防重放与单令牌吊销追踪）。

### 签名算法选型参考（含 `RFC 8037` EdDSA）

| 算法标识 | 密钥类型 / 曲线 | 特点与适用场景 |
| --- | --- | --- |
| **`EdDSA`** (`RFC 8037`) | `OKP`（`Ed25519` / `Ed448`） | **现代首选非对称方案**：签名极短（64 字节）、验签极快、确定性签名彻底规避随机数熵故障，抗常见侧信道攻击 |
| **`ES256`** | `EC`（NIST P-256 + SHA-256） | 主流非对称方案：生态支持极广、体量小、性能远优于 RSA，但签发端须保证强随机数或确定性签名（`RFC 6979`） |
| **`RS256` / `PS256`** | `RSA`（≥ 2048 bit） | 传统兼容首选（如旧版企业系统）；签名体量较大、签发开销高于椭圆曲线，新系统优先用 `PS256` 替代 `RS256` |
| **`HS256`** | 对称共享密钥（≥ 256 bit） | 仅适用于签发方与验签方**高度互信的内部闭环**；凡多方验签场景一律使用非对称签名，避免验签方反向伪造令牌 |

### 标准流程：服务端严格验签流水线（遵循 `RFC 8725`）

```mermaid
flowchart TD
    IN["接收 Compact JWT"] --> S1["1. 结构解析：校验恰好 3 段且为合法 Base64URL 与 UTF-8 JSON"]
    S1 --> S2["2. 显式类型与算法白名单校验：拒绝 alg=none 并强制命中预期算法"]
    S2 --> S3["3. 解析可信密钥：仅按 kid 查本地配置或白名单 JWKS，忽略 jwk/jku/x5u"]
    S3 --> S4["4. 密码学验签：确认密钥绑定算法与 Header alg 一致后再验签"]
    S4 --> S5["5. 声明校验：精确匹配 iss/aud，检查 exp/nbf(含时钟容差)与必需声明"]
    S5 --> S6["6. 按场景检查 jti 防重放或吊销状态"]
    S6 --> PASS["验签通过：提取已信声明放行请求"]
```

---

## 3. 核心安全红线与工程常见坑

1. **严禁接受 `alg: none`，彻底封堵算法混淆攻击（Algorithm Confusion）**（`RFC 8725` §2.1 / §3.1 / §3.2、`RFC 7515` §10.6）
   - JWT Header 在验签前完全由攻击者可控，**绝不能根据 Header 里的 `alg` 动态决定验签方式**。历史上最经典的两类高危漏洞均源于此：
     - **`alg: none` 绕过**：攻击者篡改 Payload 后将 `alg` 设为 `"none"` 并清空第三段签名，松散验签库直接放行；
     - **非对称降级为对称（RS256 → HS256）**：服务端原本用 RSA 公钥验签，攻击者把 `alg` 改为 `HS256` 并用**公开可见的 RSA 公钥字节作为 HMAC 密钥**自行签出合法 MAC。
   - **红线**：验签方必须通过代码或密钥元数据**强制钉死允许的算法白名单**，并确保每把密钥仅与唯一一种算法绑定。

2. **防范跨类型 JWT 混淆（Cross-JWT Confusion）：强制显式 `typ` 与互斥校验**（`RFC 8725` §2.8 / §3.11 / §3.12）
   - 当同一套签名密钥同时用于签发 Access Token、ID Token、邮箱验证令牌或内部回调令牌时，若消费端不检查用途类型，攻击者可将一种低权 JWT 拿到另一接口重放。
   - **红线**：为不同用途的 JWT 赋予不同的显式 `typ` Header（规范推荐省略 `application/` 前缀，如 `at+jwt`、`secevent+jwt`），并在各消费端对 `typ`、`iss`、`aud` 与必需声明集合实施**严格互斥的校验规则**。

3. **绝不盲信 Header 中的 `jwk`、`jku`、`x5u`、`x5c`，并安全处理 `kid`**（`RFC 8725` §2.9 / §3.4、`RFC 7515` §4.1）
   - 攻击者可在未验签 Header 中塞入自生成公钥（`jwk`）或指向恶意站点的公钥地址（`jku` / `x5u`），直接导致**验签完全失效 + 服务端 SSRF**；若服务端将 `kid` 拼接到文件路径或 SQL 中（如 `../../dev/null`），还会引发路径遍历或注入漏洞。
   - **红线**：服务端必须只从受信任的本地配置或经严格域名白名单校验的 `jwks_uri` 加载验签密钥，且仅将 `kid` 用作内存哈希表的纯字符串键值查找。

4. **强制校验 `iss`、`aud`、`exp`、`nbf`，杜绝令牌替用攻击**（`RFC 8725` §2.7 / §3.8 / §3.9 / §3.10、`RFC 7519` §7.2）
   - 在多服务架构中，遗漏 `aud` 校验会导致**令牌替用攻击（Token Substitution）**——原本只签发给服务 A 的合法令牌被直接拿来访问服务 B。
   - 必须拒绝缺少 `exp` 的永不过期令牌；校验 `exp` 与 `nbf` 时仅允许极小的合理时钟偏差（通常 ≤ 30–60 秒），且所有业务决策只能读取**完整验签通过后**解析出的声明。

5. **保障对称密钥高熵，严守 JWS 非机密性与体积红线**（`RFC 8725` §2.2 / §3.5、`RFC 7519` §11）
   - 使用 HMAC（如 `HS256`）时，共享密钥的随机熵不得低于对应哈希输出长度（`HS256` 至少 256 bit CSPRNG 随机字节），严禁使用人类可读短口令或低熵字符串（极易被离线字典爆破）。
   - JWS 载荷对客户端和网络中间层完全透明，**严禁放入密码、密钥或敏感个人隐私**；同时应控制声明体积（切勿塞入数百条细粒度权限列表），防止触发 HTTP 请求头超限（431 Request Header Fields Too Large）及带宽浪费。

6. **Nested JWT 必须「先签名再加密」，且加密前禁用压缩**（`RFC 8725` §2.3 / §2.4 / §3.6、`RFC 7519` §11.2）
   - 同时需要完整性与机密性时，必须先生成内层 JWS 签名，再将其作为外层 JWE 的明文加密（Sign-then-Encrypt），并在外层 Header 标记 `cty: "JWT"`；显式 `typ` 必须写入内层 JWT。
   - 对包含用户可控数据的 JWE，**禁止启用 `zip` 压缩**（`RFC 8725` §3.6），防止类似 CRIME / BREACH 的密文长度侧信道泄漏敏感明文。

---

## 4. 与相邻标准的关系

| 标准 / 机制 | 机密性 | 可离线校验 | 即时吊销难度 | 典型适用场景 |
| --- | --- | --- | --- | --- |
| **JWT / JWS (`RFC 7519` / `7515`)** | 否（仅签名防篡改） | **是** | 较难（依赖短 TTL 或额外状态） | OIDC ID Token、短生命周期 API Access Token、网关无状态鉴权 |
| **JWE (`RFC 7516`)** | **是（认证加密）** | 是（需共享密钥或私钥） | 同 JWT | 必须在不可信通道携带敏感声明的令牌（常包裹在 JWS 之外） |
| **不透明令牌（Opaque Token）** | **高（仅随机引用）** | 否（须查库或调 Introspection） | **极易（删库即失效）** | 长生命周期浏览器 Session、外部暴露的 Refresh Token 或高敏即时吊销场景 |
| **SAML Assertion** | 可选（XML Encryption） | 是（XML Signature） | 较难 | 传统企业级 Web SSO，报文体积与解析安全复杂度远高于 JWT |

---

## 5. 本地官方原文索引

完整元信息与校验哈希见 `sources/SOURCES.md`：

- `rfc7519-jwt.txt` — RFC 7519: JSON Web Token (JWT)
- `rfc7515-jws.txt` — RFC 7515: JSON Web Signature (JWS)
- `rfc8037-cfrg-eddsa.txt` — RFC 8037: CFRG Elliptic Curve Diffie-Hellman (ECDH) and Signatures (EdDSA) in JOSE
- `rfc8725-jwt-bcp.txt` — RFC 8725: JSON Web Token Best Current Practices
