# SCIM 2.0 跨域身份目录同步协议速查指南

| 元信息 | 内容 |
| --- | --- |
| **标准全称** | System for Cross-domain Identity Management (SCIM) 2.0 |
| **发布机构** | IETF（SCIM Working Group） |
| **核心编号 / 版本** | `RFC 7643`（Core Schema）、`RFC 7644`（Protocol） |
| **适用场景** | 企业身份目录（IdP）向云端应用/SaaS（SP）**自动化同步用户与群组全生命周期（入职预置、属性/组变更、离职即时去激活）**的标准 REST/JSON 协议。 |

---

## 1. 解决什么问题

### 为何诞生
单靠 SSO（SAML 2.0 / OIDC）只能解决「员工登录时的认证与即时建号（JIT Provisioning）」，但在企业规模化运维中存在三大严重缺口：
1. **离职权限残留（Deprovisioning 盲区）**：员工离职或被移出项目组后，只要不再触发新登录，其在下游应用内已有的活跃会话、个人 API 令牌和协作资源访问权依然长期有效；
2. **入职前无法预配置**：新员工在首次登录前系统里不存在其记录，管理员无法提前分配群组、席位与项目权限；
3. **专有集成成本爆炸**：若每个 SaaS 应用都设计一套自定义 CSV 导入或私有 REST 接口，企业 IT 部门将面临极高的对接与维护成本。

SCIM 2.0 通过定义统一的 JSON 数据模型（`RFC 7643`）与标准化 HTTP/REST 协议（`RFC 7644`），让企业目录能够以低成本、近实时、自动化的方式在跨云应用中创建、更新、分组管理和禁用用户。

### 不解决什么
- **不是身份认证协议**：SCIM 不负责用户登录和签发用户会话，它只管理目录中的用户/群组实体数据，通常与 SAML 2.0 或 OIDC 协同部署。
- **不定义应用内部细粒度 RBAC 权限**：SCIM 同步的是 `User`、`Group` 及其成员关系，如何将 `Group` 映射为应用内部的角色与数据权限由目标应用自行定义。
- **不定义双向多主冲突解决**：SCIM 2.0 标准实践以目录客户端（IdP）为单一事实来源（Source of Truth）向服务端（SP）单向同步，不内置分布式双向合并语义。

---

## 2. 核心概念与标准流程

### 关键角色、资源模型与端点
- **SCIM Client**：发起同步请求的上游目录系统（通常是企业身份管理平台 / IdP）。
- **SCIM Service Provider（SP）**：暴露 SCIM 2.0 REST 接口、接收目录变更并落盘的目标应用。
- **核心 Schema（`RFC 7643` §3–§4）**：
  - `User`（`urn:ietf:params:scim:schemas:core:2.0:User`）：核心字段含 `id`（SP 生成的不可变主键）、`externalId`（Client 侧外部主键）、`userName`（唯一登录标识）、`name`、`emails`、`active`（布尔启停状态）、`groups`（只读成员组列表）、`meta`（含 `resourceType`、`created`、`lastModified`、`version`）；
  - `EnterpriseUser` 扩展（`urn:ietf:params:scim:schemas:extension:enterprise:2.0:User`）：补充 `employeeNumber`、`department`、`costCenter`、`organization`、`manager` 等组织信息；
  - `Group`（`urn:ietf:params:scim:schemas:core:2.0:Group`）：含 `displayName` 与多值 `members`（成员引用数组）。
- **标准发现与操作端点（`RFC 7644` §3.2、§4）**：
  - 元数据发现：`GET /ServiceProviderConfig`、`GET /ResourceTypes`、`GET /Schemas`；
  - 资源操作：`POST /Users`（创建）、`GET /Users?filter=...`（查询）、`GET /Users/{id}`（读取）、`PUT /Users/{id}`（全量替换）、`PATCH /Users/{id}`（增量更新）、`DELETE /Users/{id}`（删除）、`POST /Bulk`（批量操作），规范推荐媒体类型为 `application/scim+json`。

### 标准流程：目录发现、入职预置、群组变更与离职去激活

```mermaid
sequenceDiagram
    autonumber
    participant C as SCIM Client (企业目录 / IdP)
    participant SP as SCIM Service Provider (目标应用)

    C->>SP: GET /scim/v2/ServiceProviderConfig (带租户级 Bearer Token)
    SP-->>C: 200 OK (声明支持的 patch / bulk / filter / etag 能力)

    Note over C,SP: 阶段一：新员工入职 / 分配应用
    C->>SP: GET /scim/v2/Users?filter=userName eq "alice@example.com"
    SP-->>C: 200 OK (totalResults: 0)
    C->>SP: POST /scim/v2/Users (userName, externalId, name, emails, active: true)
    SP-->>C: 201 Created (返回 SP 生成的 id 与完整 User 资源)

    Note over C,SP: 阶段二：群组成员增量变更
    C->>SP: PATCH /scim/v2/Groups/{groupId} (Operations: add member {id})
    SP-->>C: 200 OK / 204 No Content

    Note over C,SP: 阶段三：员工离职 / 取消应用授权
    C->>SP: PATCH /scim/v2/Users/{id} (Operations: replace active = false)
    Note over SP: 标记用户禁用 + 立即吊销所有活跃会话与长效凭证
    SP-->>C: 200 OK (返回 active: false 的更新后资源)
```

---

## 3. 核心安全红线与工程常见坑

1. **`PATCH` 操作方言与现实非标准变体（工程最大兼容性坑）**（`RFC 7644` §3.5.2）
   - SCIM PATCH 虽受 JSON Patch（`RFC 6902`）启发，但**不支持数组下标索引**，且仅允许 `add`、`remove`、`replace` 三种操作，同时引入了属性路径过滤语法（如 `emails[type eq "work"].value`、`members[value eq "u-123"]`）。
   - **现实互操作坑**：不同主流企业目录客户端在实现 PATCH 时存在大量非严格写法：
     - `op` 大小写不统一（规范为小写，但部分客户端发送 `Add` / `Replace` / `Remove`）——服务端必须做**大小写不敏感解析**；
     - 省略 `path` 而将多字段打包在 `value` 对象内（如 `{"op":"replace","value":{"active":false,"displayName":"..."}}`），或用点号路径直接更新扩展属性（如 `urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department`）；
     - 部分客户端把布尔值 `active` 错发为字符串 `"False"` / `"True"`。服务端需在保持类型安全前提下妥善兼容这些常见变体。

2. **离职去激活（`active: false`）联动吊销与幂等重试语义**（`RFC 7643` §4.1.1、`RFC 7644` §3.5、§3.6、§3.12）
   - 绝大多数企业目录在员工离职或取消应用指派时，发送的是 **`PATCH active=false`（软禁用）**而非 `DELETE`（以便保留审计日志与数据归属，并支持返聘重新启用 `active=true`）。SP 侧处理 `active: false` 时，**必须同步强制踢下线、吊销该用户所有活跃会话、Refresh Token 及个人访问令牌**，否则离职回收形同虚设。
   - 目录同步任务常伴随周期性重试与全量重放：创建重复 `userName` 时必须规范返回 HTTP **`409 Conflict`** 及 `"scimType": "uniqueness"`（`RFC 7644` §3.12），以便客户端识别冲突并转为关联/更新；对同一组成员重复 `add` 或移除不存在成员执行 `remove` 时应保持**幂等成功**，避免卡死整批同步队列。

3. **厘清 `id`、`externalId` 与 `userName` 的语义边界及大小写规则**（`RFC 7643` §2.2、§3.1、§4.1.1、`RFC 7644` §7.8）
   - `id` 必须由 SP 唯一生成且对客户端**只读（`mutability: "readOnly"`）**，忽略客户端在 `POST` 中传入的任何 `id`；`externalId` 是客户端侧的外部键（不保证跨租户唯一，但应完整保存并原样回显，方便客户端重命名用户邮箱后仍能定位记录）。
   - `userName` 默认大小写不敏感（`caseExact: false`），数据库唯一索引与 `filter` 查询必须执行一致的规范化/大小写折叠策略，防止 `Alice@example.com` 与 `alice@example.com` 冲突或重复创建。

4. **多租户严格隔离与高权 Bearer Token 最小作用域控制**（`RFC 7644` §2、§6.1、§6.2、§7.3）
   - SCIM 凭据具备在组织内批量建号、加群和删改成员的极高权限。服务端必须强制将每个 SCIM Token（或 OAuth Client Credentials）绑定至**单一确定租户**（推荐通过租户专属端点路径或令牌声明确定，§6.1）。
   - 所有按 `{id}` 执行的 `GET`、`PUT`、`PATCH`、`DELETE` 以及 `Members` 关联操作，必须在数据层**强制附加 `tenant_id` 边界过滤**，杜绝跨租户 IDOR 越权读写或将外部租户用户拉入本租户群组。

5. **`filter` 语法防注入与分页索引“从 1 开始”陷阱**（`RFC 7644` §3.4.2）
   - SCIM 过滤表达式支持 `eq`、`ne`、`co`、`sw`、`ew`、`pr`、`gt`/`lt` 及逻辑组合 `and`/`or`/`not`。**严禁**将 `filter` 字符串拼接为数据库查询语句，必须经词法/语法解析器生成 AST，并对可查询字段做严格白名单映射，同时限制表达式嵌套深度防止 DoS。
   - **经典实现错误**：SCIM 分页参数 **`startIndex` 是从 1 开始（1-based）而非 0 开始**！若客户端传 `startIndex=1&count=100`，服务端按 0-based 处理会静默漏掉首条记录，引发客户端持续重拉或误删同步成员。

6. **禁止回显敏感字段、避免 URL 泄漏 PII 与 ETag 并发防覆盖**（`RFC 7643` §2.2、§9.2、`RFC 7644` §3.4.3、§3.14、§7.5.2）
   - Schema 中标记 `returned: "never"` 的敏感字段（如 `password`）**绝不能**出现在任何 `GET` / `POST` / `PUT` 响应中。
   - 带有邮箱或姓名等个人敏感信息的查询宜同时支持 `POST /.search`（`RFC 7644` §3.4.3），防止 PII 明文落入反向代理与网关的 URL 访问日志（§7.5.2）。
   - 若服务端声明支持 `etag`（`meta.version`），需正确处理 `If-Match` / `If-None-Match` 请求头并在版本冲突时返回 `412 Precondition Failed`，防止并发 `PUT` 覆盖丢失字段。

---

## 4. 与相邻标准的关系

| 标准 | 核心定位 | 通信方式与方向 | 与 SCIM 2.0 的边界 |
| --- | --- | --- | --- |
| **SCIM 2.0** | 跨域用户/组目录供给与回收 | JSON / HTTPS REST（IdP → SP 推送） | 专注离线/准实时账号与群组生命周期管理，不做登录认证 |
| **SAML 2.0** | 企业级联邦 Web SSO | XML / 浏览器 Redirect & POST | 负责用户登录认证；常与 SCIM 2.0 组合实现完整企业集成 |
| **OpenID Connect (OIDC)** | 现代联邦身份认证 | JSON / JWT + HTTPS REST | 负责现代登录认证与实时声明获取，不负责离职异步推送回收 |
| **LDAP** | 局域网/内网树形目录查询协议 | 二进制 ASN.1 over TCP/TLS | 适合内网直连目录检索，难以跨越公网防火墙与现代云 SaaS 互操作；SCIM 2.0 即其云原生替代方案 |

---

## 5. 本地官方原文索引

完整元信息与校验哈希见 `sources/SOURCES.md`：

- `rfc7643-scim-core-schema.txt` — RFC 7643: System for Cross-domain Identity Management (SCIM): Core Schema
- `rfc7644-scim-protocol.txt` — RFC 7644: System for Cross-domain Identity Management (SCIM): Protocol
