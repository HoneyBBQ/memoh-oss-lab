# SPIFFE & mTLS 工作负载身份标准速查导读

> **标准全称**：SPIFFE（Secure Production Identity Framework for Everyone）核心规范（SPIFFE ID、X.509-SVID、JWT-SVID、Workload API）与 IETF RFC 8705（OAuth 2.0 Mutual-TLS Client Authentication and Certificate-Bound Access Tokens）  
> **发布机构**：CNCF / SPIFFE 社区 & IETF  
> **当前版本**：SPIFFE Specifications（Stable）；RFC 8705（Standards Track，2020-02）  
> **一句话定位**：为动态分布式环境中的**非人类工作负载（服务、容器、进程）**提供平台无关的加密身份标识、自动签发/轮换短生命周期凭证，并通过双向 TLS（mTLS）与证书绑定令牌彻底消除静态长期密钥。

---

## 1. 核心定位与适用边界

### 解决什么问题
- **消除“零号密钥（Secret Zero）”困境**：传统服务间认证依赖静态 API Key、数据库密码或长期客户端密钥，分发与轮换极易泄露；SPIFFE 通过底层节点/进程证明（Attestation）动态签发短生命周期加密凭证（SVID），实现无静态密钥启动。
- **跨异构环境的统一工作负载身份**：在多云、混合云、Kubernetes 与裸机共存的场景下，用统一的 URI 命名空间（`SPIFFE ID`）替代易变的 IP 地址或紧耦合于单一云厂商的身份模型。
- **传输层与令牌层的强持有证明（Proof-of-Possession）**：借助 X.509-SVID 建立 mTLS 双向认证加密通道；结合 RFC 8705 将 OAuth 2.0 Access Token 绑定到客户端 TLS 证书指纹，即便令牌被截获也无法脱离对应私钥重放。

### 不解决什么问题
- **不解决业务级授权（Authorization）**：SPIFFE 仅回答“调用方是谁（Authentication）”，不定义“调用方能访问什么资源或执行何种操作”，细粒度授权需交由策略引擎（如 RBAC/ABAC/OPA）消费已验证的 SPIFFE ID。
- **不面向人类终端用户认证**：人类用户登录、MFA 与会话管理应采用 OIDC、WebAuthn/Passkeys 与 NIST SP 800-63B 标准。
- **不规定具体的网络路由或加密传输协议**：X.509-SVID 依赖标准 TLS/X.509（RFC 5280）建立通道；JWT-SVID 本身不提供传输加密，必须依赖底层 TLS 或安全本地通道传输。

---

## 2. 核心模型与关键条款拆解

### 2.1 核心架构与工作负载身份签发流程

```mermaid
flowchart LR
    subgraph Control["信任域控制面 (Trust Domain Authority)"]
        CA["签发权威 CA / Server"]
        Bundle["SPIFFE Trust Bundle<br/>(JWKS: x509-svid / jwt-svid)"]
        CA --> Bundle
    end

    subgraph Node["计算节点"]
        Agent["本地代理 / Workload API<br/>(Unix Domain Socket)"]
        W1["工作负载 A<br/>spiffe://prod.example.com/ns/pay/sa/api"]
        W2["工作负载 B<br/>spiffe://prod.example.com/ns/pay/sa/ledger"]
        Agent -- "1. 进程/内核属性证明<br/>(免预置密钥)" --> W1
        Agent -- "2. 流式下发短生命周期 SVID<br/>+ 自动轮换" --> W1
        Agent -- "下发 SVID + Trust Bundle" --> W2
    end

    CA -- "签发与信任包同步" --> Agent
    W1 <-->|"3. mTLS 双向校验 X.509-SVID<br/>或携带 JWT-SVID / Cert-Bound Token"| W2
```

### 2.2 SPIFFE ID 命名规范（`SPIFFE-ID.md` §2）

格式固定为符合 RFC 3986 的 URI：`spiffe://<trust-domain>/<path>`。

| 组成部分 | 强制规范（MUST / MUST NOT） | 示例与说明 |
| --- | --- | --- |
| **Scheme** | 必须为 `spiffe`（解析时大小写不敏感） | 禁止包含 `userinfo`、`port`、query（`?`）与 fragment（`#`） |
| **Trust Domain** | 非空、全小写，仅允许 `[a-z0-9.-_]`，禁止百分号编码，最大 **255 字节** | 建议使用自有域名后缀防冲突（如 `prod.example.com`），代表独立信任根 |
| **Path** | 区分大小写，段内仅允许 `[a-zA-Z0-9.-_]`；禁止空段、`.`、`..`、百分号编码与尾部 `/` | 叶工作负载必须有非根路径，如 `/ns/payments/sa/checkout` 或不透明 UUID |
| **总长度上限** | 实现**必须**支持最长 **2048 字节**，且不应生成超长 ID | 仅允许 ASCII 字符 |

### 2.3 X.509-SVID 与 JWT-SVID 对比（`X509-SVID.md` / `JWT-SVID.md`）

| 维度 | X.509-SVID（L4 通道级首选） | JWT-SVID（L7 跨代理/网关补充） |
| --- | --- | --- |
| **载体与序列化** | 标准 X.509 证书（RFC 5280），持有对应私钥 | 仅允许 JWS Compact Serialization（禁止 JWS JSON 与未保护头部） |
| **身份承载字段** | `SAN` 扩展中的 URI 类型，**必须且仅允许 1 个 URI SAN** | `sub` Claim 必须为工作负载的 SPIFFE ID |
| **关键强制校验项** | 叶子证书 `Basic Constraints` `cA=false`；`Key Usage` 标记 critical 且含 `digitalSignature`、禁 `keyCertSign`/`cRLSign`；EKU 含 `id-kp-serverAuth` & `id-kp-clientAuth` | `alg` 必须命中白名单（RS/ES/PS 256/384/512 及后量子 ML-DSA-44/65/87）；`aud` 与 `exp` **强制校验**，缺失必拒 |
| **持有证明 / 防重放** | **强持有证明（PoP）**：TLS 握手直接验证私钥签名，抗窃取重放 | **Bearer 凭证**：易被中间跳或收件方重放，须极短 `exp` + 单一精确 `aud` + 全程 TLS |
| **Trust Bundle 表示** | RFC 7517 JWK：`use="x509-svid"`、禁设 `kid`、`x5c` 放单张 DER CA 证书 | RFC 7517 JWK：`use="jwt-svid"`、**必须**设置 `kid` |
| **典型适用场景** | 服务间直连 mTLS、Service Mesh、数据库/RPC 双向认证 | 穿越 L7 负载均衡/API 网关且无法端到端透传 TLS 客户端证书的调用 |

### 2.4 Workload API 核心机制
- **零预置凭证接入**：工作负载通过本地节点通信通道（如 Unix Domain Socket）直接调用 Workload API，无需携带任何静态 Token。
- **双层证明（Node & Workload Attestation）**：控制面先验证节点合法性（云平台实例元数据/TPM/Join Token），本地代理再向操作系统内核或容器运行时查验调用进程的 UID、PID、cgroup、Kubernetes ServiceAccount/Pod 标签等不可伪造属性。
- **主动推流轮换**：采用长连接流式接口自动在过期前下发新 SVID 与更新后的 Trust Bundle，应用无需重启或维护轮换定时任务。

### 2.5 RFC 8705：OAuth 2.0 mTLS 客户端认证与证书绑定令牌
RFC 8705 将 mTLS 能力引入 OAuth 2.0 生态，定义两大核心能力：

| 机制 | 规范标识 / 字段 | 核心工作原理 |
| --- | --- | --- |
| **PKI mTLS 客户端认证**（§2.1） | `token_endpoint_auth_method`: `tls_client_auth` | 验证客户端证书链及单个预期 Subject DN 或 SAN（如 URI SAN 即 SPIFFE ID），替代 `client_secret` |
| **自签名证书 mTLS 认证**（§2.2） | `token_endpoint_auth_method`: `self_signed_tls_client_auth` | 客户端预先通过 `jwks`/`jwks_uri` 注册公钥证书，授权服务器直接比对握手证书，免除 CA 链验证 |
| **证书绑定 Access Token**（§3.1） | JWT `cnf` Claim 内的 `x5t#S256` | 授权服务器将客户端 X.509 证书 DER 编码的 base64url-SHA-256 指纹写入令牌 `cnf.x5t#S256`；资源服务器校验请求所用 mTLS 证书指纹与之完全一致才放行，防 Bearer 令牌被盗重放 |

---

## 3. 工程落地红线与常见误区

1. **红线：严格校验 X.509-SVID 的单 URI SAN 与叶子约束，禁止只检证书链**  
   校验器必须确认证书 `cA=false`、不含 `keyCertSign`/`cRLSign`、SPIFFE ID 具有非根路径，且**遇到包含多个 URI SAN 的证书必须直接拒绝**（`X509-SVID.md` §2、§5.2），防止身份混淆与审计绕过。
2. **红线：禁止将易变权限/角色硬编码进 SVID 断言**  
   依据 `SPIFFE-ID.md` §4.1.1（Temporal Accuracy），SVID 在整个有效期内都视为有效且难以实时吊销；若将易变的 `role`、组关系或访问策略塞入 SVID，变更权限后旧凭证在过期前仍会生效。SVID 应仅承载稳定的身份标识。
3. **红线：JWT-SVID 禁止设置宽泛 `aud`（Audience），且禁止明文跨网传输**  
   切忌将 `aud` 设为 `production` 或整个信任域前缀；否则任意同域下游服务被攻破后，可将收到的 JWT-SVID 原样重放给其他服务冒充调用方（`JWT-SVID.md` §7.2）。强烈推荐每个 JWT-SVID 仅绑定**单一目标服务**并配置极短 `exp`。
4. **红线：在 L7 反向代理终结 mTLS 时，必须在边界强制剥离不可信客户端证书头**  
   若遵循 RFC 8705 §6.5 在网关/负载均衡处终结 TLS 并将证书或 SPIFFE ID 通过 HTTP 头（如 `X-Forwarded-Client-Cert`）转发给后端，边界层必须**无条件清除外部请求自带的同名头部**，且网关与后端间需加密隔离，防止客户端证书伪造。
5. **红线：跨域联邦（Federation）不得盲信外部信任域的自定义声明**  
   来自外部信任域的 SVID 仅能证明该外部域内的身份归属，其附带的自定义属性（如 `admin`、`environment`）在语义与真实性上都不应自动跨信任域生效（`SPIFFE-ID.md` §4.1.2–4.1.4）。
6. **误区：把 X.509-SVID 当作长生命周期证书配置（如数月/一年）**  
   SPIFFE 架构的核心防御是**以极短 TTL（如 1 小时或数分钟）配合 Workload API 自动轮换**替代复杂的 CRL/OCSP 吊销体系；设置过长有效期会大幅放大私钥泄露爆炸半径。

---

## 4. 与相关标准的配合关系

| 相关标准 | 协作方式与分工边界 |
| --- | --- |
| [OAuth 2.0 / 2.1](../oauth-2.0-2.1/README.md) | 借助 RFC 8705，工作负载可用 X.509-SVID 完成 OAuth 令牌端点 mTLS 认证并获取证书绑定 Access Token，取代静态 `client_secret` |
| [JWT / JWS](../jwt-jws/README.md) | JWT-SVID 与 RFC 8705 的 `cnf.x5t#S256` 均基于 RFC 7519/7515/7517/7800，并执行更严格的 `alg` 白名单与防混淆约束 |
| [API Key 设计规范](../api-key-design/README.md) | 内部微服务与机器间（S2S）通信应优先采用 SPIFFE/mTLS 而非静态 API Key；API Key 主要用于外部开发者或无 mTLS 能力的第三方接入 |
| [NIST SP 800-53 访问控制与审计](../nist-sp-800-53-iam-audit/README.md) | SPIFFE ID 为系统进程落实 `AC-6`（最小权限）与 `AU-3`（明确记录调用主体身份）提供可加密验证的机器身份基础 |
| [AWS 多租户 SaaS 架构](../aws-saas-architecture/README.md) | 在微服务内部通过 mTLS 验证服务身份（Service AuthN），同时在应用层透传已签名的 Tenant Context 实现租户隔离 |

---

## 5. 本地官方原文索引

完整归档元信息（校验和、官方 URL）见 `./sources/SOURCES.md`。

| 本地文件 | 官方规范名称 | 核心查阅章节 |
| --- | --- | --- |
| `SPIFFE-ID.md` | The SPIFFE Identity and Verifiable Identity Document | §2 SPIFFE ID 语法与长度上限、§3 SVID 结构、§4.1 断言安全四大风险 |
| `X509-SVID.md` | The X.509 SPIFFE Verifiable Identity Document | §2 单 URI SAN、§4 证书约束、§5 叶子校验规则、Appendix A 字段速查表 |
| `JWT-SVID.md` | The JWT SPIFFE Verifiable Identity Document | §2.1 允许算法表、§3 必填 Claims、§7 重放与 `aud` 安全、Appendix A 校验表 |
| `rfc8705-oauth2-mtls.txt` | RFC 8705: OAuth 2.0 Mutual-TLS Client Authentication and Certificate-Bound Access Tokens | §2 客户端 mTLS 认证、§3.1 `x5t#S256` 证书绑定、§6.5 TLS 终结注意事项 |
| `SPIFFE_Trust_Domain_and_Bundle.md` | SPIFFE Trust Domain and Bundle | Trust Bundle 格式、JWKS 公钥束结构与跨域联邦信任锚同步 |
| `SPIFFE_Workload_API.md` | The SPIFFE Workload API | 无静态密钥（Secret Zero）Unix Domain Socket 流式推送 X.509/JWT-SVID 与热轮换 |
| [interactive-guide.html](./interactive-guide.html) | **交互式快速学习页面（浏览器打开）** | SPIFFE ID 可点击解剖、X.509 vs JWT-SVID 对比、步进式 mTLS 握手与攻击拦截模拟器 |
