# WebAuthn (FIDO2) & Passkeys 速查指南

| 元信息 | 内容 |
| --- | --- |
| **标准全称** | Web Authentication: An API for accessing Public Key Credentials (WebAuthn) & CTAP2 |
| **发布机构** | W3C（Web Authentication Working Group） / FIDO Alliance |
| **核心编号 / 版本** | `W3C WebAuthn Level 2 / Level 3`（客户端浏览器 API）、`FIDO CTAP v2.1`（客户端与外部认证器通信协议） |
| **适用场景** | 基于非对称公钥密码学与域名来源绑定的**抗钓鱼无密码认证（Passwordless）与高强度 MFA**，涵盖硬件安全密钥及跨设备同步 Passkeys。 |

---

## 1. 解决什么问题

### 为何诞生
传统口令、短信验证码以及 TOTP 动态口令均属于**共享秘密（Shared Secret）**：服务端必须保存验证秘密（或其派生哈希），用户侧将秘密提交给对端。这种架构存在两大致命缺陷：
1. **无法抵御实时中间人钓鱼（AiTM）**：攻击者搭建高仿反代网站即可原样转发用户的密码和 6 位动态码并劫持会话；
2. **凭据撞库与服务端泄漏风险**：一旦密码库拖库，复用密码的账号大面积沦陷；而早期硬件令牌又缺乏跨浏览器、跨操作系统的统一标准。

FIDO2（由浏览器侧 **WebAuthn** 与认证器侧 **CTAP2** 组成）将认证彻底升级为**域名绑定的公钥挑战-应答协议**：每个站点生成独立公私钥对，私钥永不离开认证器或端到端加密密钥库，服务端只存公钥；每次认证由浏览器自动注入当前真实页面源（`origin`）并参与签名，从密码学层面根除钓鱼网站中继与凭据复用。

### 不解决什么
- **不解决跨组织联邦单点登录（SSO）**：WebAuthn 凭据强绑定到单个 Relying Party（域名），跨域单点登录仍需在认证之上叠加 OIDC 或 SAML 2.0。
- **不定义会话管理与授权令牌**：验签通过后如何签发 Session / JWT 属于应用层或身份提供方职责。
- **不自动解决账号恢复策略**：若用户遗失全部硬件安全密钥且未启用同步 Passkey，应用层仍需自行设计安全的备用因子与恢复链路。

---

## 2. 核心概念与标准流程

### 关键角色与术语
- **Authenticator（认证器）**：生成并保管私钥、执行用户存在/核验并签名的软硬件模块。分为**平台认证器**（内置于设备安全芯片或操作系统密钥库）与**漫游认证器**（USB / NFC / BLE 硬件安全密钥，或通过跨设备扫码通道通信的移动设备）。
- **Client / User Agent（浏览器 / 系统层）**：充当 WebAuthn API 宿主，强制收集当前真实 `origin`、校验 `rpId` 合法性并调度认证器。
- **Relying Party（依赖方，RP）**：服务端应用，负责下发一次性 `challenge`、持久化公钥凭据并执行密码学验签。
- **Discoverable Credential（可发现凭据 / Resident Key / Passkey）**：认证器本地同时保存了 `rpId` 与 `userHandle`，登录时无需先输入用户名或下发 `allowCredentials` 即可直接选号登录（无用户名流）。
- **Synced Passkeys vs Device-Bound Passkeys**：
  - **Synced（多设备同步通行密钥）**：私钥经端到端加密在用户的云端密钥库跨设备同步，大幅降低设备丢失锁定风险；
  - **Device-Bound（单设备绑定密钥）**：私钥永久锁定在单一硬件安全模块内，不可导出，适用于最高等级合规场景。
- **`authenticatorData` 关键字段与标志位**（`W3C WebAuthn Level 3` §6.1）：
  - `rpIdHash`（32 字节）：`SHA-256(rpId)`；
  - `flags`（1 字节）：`UP`（Bit 0，用户触碰存在）、`UV`（Bit 2，本地生物识别或 PIN 核验）、`BE`（Bit 3，Backup Eligibility，凭据是否允许云端同步，创建时固定）、`BS`（Bit 4，Backup State，当前是否已处于备份/同步状态，可在生命周期内变化）、`AT`（Bit 6，携带注册公钥数据）；
  - `signCount`（4 字节）：认证器签名计数器。

### 标准流程：注册（Create）与登录认证（Get）

```mermaid
sequenceDiagram
    autonumber
    participant A as Authenticator (认证器/密钥库)
    participant B as Client (浏览器)
    participant RP as Relying Party (服务端)

    rect rgb(240, 248, 255)
        Note over A,RP: 阶段一：注册新凭据 (Registration)
        RP-->>B: 下发 CreationOptions (随机 challenge, rp.id, user.id, pubKeyCredParams)
        B->>A: 校验 origin 属于 rp.id，下发 clientDataHash 与参数
        A->>A: 完成用户核验 (UP/UV)，生成站点专属公私钥对
        A-->>B: 返回 attestationObject (含 authenticatorData + 公钥)
        B-->>RP: 提交 credentialId + clientDataJSON + attestationObject
        RP->>RP: 校验 challenge/origin/rpIdHash/flags，持久化 credentialId、公钥、BE/BS、signCount
    end

    rect rgb(245, 255, 245)
        Note over A,RP: 阶段二：登录认证 (Authentication)
        RP-->>B: 下发 RequestOptions (一次性随机 challenge, rpId, userVerification)
        B->>A: 绑定当前真实 origin 生成 clientDataJSON，传哈希给认证器
        A->>A: 用户确认 (UP/UV)，用私钥对 authenticatorData || SHA256(clientDataJSON) 签名
        A-->>B: 返回 assertion (authenticatorData, signature, userHandle)
        B-->>RP: 提交 credentialId + clientDataJSON + authenticatorData + signature
        RP->>RP: 查库取公钥，校验 challenge/origin/rpIdHash/flags/签名/signCount，更新 BS 与 signCount
    end
```

---

## 3. 核心安全红线与工程常见坑

1. **严格校验 `origin`、`rpIdHash` 与 `type`，守住抗钓鱼底线**（`W3C WebAuthn` §7.1、§7.2）
   - 注册（§7.1）与认证（§7.2）服务端必须逐项核验：
     - `clientDataJSON.type` 分别精确等于 `"webauthn.create"` 与 `"webauthn.get"`（防仪式混淆）；
     - `clientDataJSON.origin` 精确命中允许的 HTTPS 来源白名单（含端口）；
     - `authenticatorData.rpIdHash` 精确等于 `SHA-256(rpId)`。
   - **架构前置坑（`rpId` 不可迁移 & 用户可控子域隔离）**：
     - `rpId`（Relying Party ID）决定了浏览器允许哪些页面调用这把 Passkey——它必须是当前页面域名的合法可注册后缀，且**凭据一旦注册便永久绑定该 `rpId` 无法事后迁移**。因此多子域产品上线前需提前定好使用根域（如 `example.com`）还是单一登录子域（如 `auth.example.com`）。
     - **切忌让不可信内容共享主站 `rpId` 根域**：浏览器允许 `rpId` 根域下的**任意子域名**调用该 `rpId` 的 WebAuthn API。举例：若主站使用 `rpId = example.com`，却把用户托管页面、沙箱或预览环境放在 `*.preview.example.com`，则预览页里的不可信脚本可以合法唤起主站 `example.com` 的 Passkey 弹窗、向用户钥匙串写入伪造凭据污染主站条目（若服务端 `origin` 校验不严甚至直接越权），同时还会破坏浏览器 `SameSite` Cookie 隔离。业界标准做法是像 `github.com` vs `github.io`、`vercel.com` vs `vercel.app` 一样，将用户可控内容彻底放到**独立根域名**（如 `example-usercontent.net`）。

2. **`challenge` 必须由服务端高熵随机生成、短 TTL 且严格单次消费**（`W3C WebAuthn` §13.5.3、§7.1、§7.2）
   - 每次仪式必须使用密码学安全随机数生成器（CSPRNG）生成**至少 16 字节（128 bit）**的随机 `challenge`，保存在服务端短期状态中。
   - 验证完成后（无论成功或失败），应立即销毁该 `challenge` 防止重放；切忌将 `challenge` 仅放于无签名客户端状态或重复使用同一静态挑战值。

3. **Synced Passkeys 的 `signCount == 0` 陷阱与 `BE` / `BS` 标志位处理**（`W3C WebAuthn Level 3` §6.1、§6.1.1、§6.1.3、§7.2）
   - **最常见生产故障**：早期硬件密钥靠单调递增的 `signCount` 侦测克隆，但跨设备同步的 Passkey（`BE=1`）在多端离线并发使用时无法维护全局严格递增计数器，因此规范允许其**每次均合法返回 `signCount = 0`**！若服务端简单写成 `newCount <= storedCount` 即拒登，会导致所有主流同步 Passkey 全部失效。
   - **正确逻辑**（§7.2 Step 21）：仅当「服务端已存 `signCount > 0` **或** 新返回 `signCount > 0`」且 `newSignCount <= storedSignCount` 时，才视为异常/疑似克隆信号；两者均为 `0` 属完全正常行为。
   - **策略区分**：注册时必须提取并持久化 `BE`（是否可同步，不可变）与 `BS`（是否已同步），并在**每次认证后**检查 `BE` 一致性并更新 `BS` 状态（§6.1.3）。高合规租户若禁止同步密钥，应依据 `BE == 0` 进行策略拦截。

4. **区分 `UP`（存在）与 `UV`（核验），避免单因素被误认为 MFA**（`W3C WebAuthn` §7.1、§7.2）
   - 仅按压安全密钥金属片只会置位 `UP=1`（证明物理在场），不会置位 `UV`；只有当客户端请求 `userVerification: "required"` 且服务端明确校验 **`flags.UV == 1`** 时，才证明完成了本地生物特征或设备 PIN 验证，具备单一仪式满足多因素认证（持有硬件 + 生物/知识）的强度。
   - 若服务端业务按「免密直接登录」放行却忘记校验 `UV`，设备在未解锁验证情况下被触碰即可登录。

5. **默认设置 `attestation: "none"`，勿滥用硬件声明校验**（`W3C WebAuthn` §5.4.7、§6.5、§13.5.4）
   - `attestation`（认证器型号与制造商证书证明）仅在企业合规要求严格限制「只允许特定认证型号硬件钥匙」时才需要设为 `direct`（并配合 FIDO Metadata Service 校验）。
   - 通用场景强开 `direct` 会触发浏览器额外隐私警告弹窗、显著拉低用户注册转化率，且可能因上游证书链更新滞后阻断正常设备。

6. **正确实现 Conditional UI（条件中介自动填充），妥善处理并发取消**（`W3C WebAuthn Level 3` §5.1.4）
   - 为实现「点击用户名输入框即下拉弹出可用 Passkey」的无感体验，前端需在 `<input>` 添加 `autocomplete="username webauthn"`，先检测 `PublicKeyCredential.isConditionalMediationAvailable()`，再以 `mediation: "conditional"` 在后台发起 `navigator.credentials.get()`。
   - 工程常见坑：同一页面同一时刻浏览器只允许一个挂起的 WebAuthn 请求；当用户转而点击显式「使用 Passkey 登录」按钮或路由卸载时，**必须先通过 `AbortController.abort()` 取消进行中的条件请求**，否则会直接抛出 `OperationError` / `AbortError`。

---

## 4. 与相邻标准的关系

| 标准 | 核心定位 | 抗钓鱼能力 | 与 WebAuthn / Passkeys 的边界 |
| --- | --- | --- | --- |
| **WebAuthn / Passkeys** | 公钥认证因子协议 | **强抗钓鱼（Origin 密码学绑定）** | 解决「单站点内证明用户持有私钥并完成本地核验」 |
| **TOTP / HOTP (`RFC 6238` / `4226`)** | 对称共享密钥动态口令 | 弱（易被实时反代钓鱼中继） | 通用备选 2FA，不依赖设备平台能力，但安全强度显著低于 Passkey |
| **OIDC** | 跨应用联邦身份认证 | 取决于底层认证方式 | 处于上层：OP 内部常用 WebAuthn 验证用户，再签发 OIDC ID Token 给各应用 |
| **SAML 2.0** | 企业级联邦 SSO | 取决于 IdP 底层认证方式 | 处于上层：企业 IdP 可用 Passkey 登录，再向各 SP 签发 SAML Assertion |

---

## 5. 本地官方原文索引

完整元信息与校验哈希见 `sources/SOURCES.md`：

- `w3c-webauthn-spec.html` — Web Authentication: An API for accessing Public Key Credentials (W3C Spec / Level 3)
- `fido-ctap-2.1.html` — Client to Authenticator Protocol (CTAP) v2.1 (FIDO Alliance)
