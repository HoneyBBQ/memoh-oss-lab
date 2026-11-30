# Memoh Cloud 2.0 · 前端 & UI/UX 协同交付简报（IAM + Billing）

> **当前状态：`Draft · 待团队评审后正式交付`**  
> 本文档基于 `Proposed Baseline` 预梳理，**尚未经团队架构与产品评审会拍板**；待 [团队架构评审会总议程](../adr/review-meeting-agenda.md) 敲定相关 ADR（尤其是 `D4/D5/D7`、`B1–B4`）后，再刷定终版正式交付前端与 UI/UX 团队。

- **面向对象**：UI/UX 设计负责人、前端技术负责人（FE Tech Lead）
- **适用范围**：平台底座首批核心域——**[IAM 2.0](../domains/iam/baseline.md)**（身份、团队、权限、凭证）与 **[Billing 2.0](../domains/billing/baseline.md)**（商业目录、订阅、LLM 积分、充值、跳转收银台、票据与风控）
- **协作约定**：本简报不是“静态功能列表”，而是前端与设计的**状态契约、交互红线与联调入口**；后端后续所有接口变更通过同仓单一 Protobuf 契约（`proto/`）与 `buf generate` 自动生成的 `web/packages/api-sdk/`（`Connect-Web` v2 + `Connect-Query` v2）保持 100% 零漂移。

---

## 第一部分 · 交付给 UI/UX 负责人（能力、必画状态与不可妥协红线）

### 1. 两个物理分离的端面（切勿混画入口）
| 端面 | 域名形态 | 目标用户 | 登录方式 |
| --- | --- | --- | --- |
| **客户主站（`web/app`）** | 主站根域（`app.<root>`，经 Envoy 直连 API） | 外部付费/免费团队成员 | Passkey、邮箱 OTP、第三方 OAuth（Google/GitHub 等）（密码登录去留待评审 `D7`） |
| **职员管理台（`web/admin`）** | 独立管理域名（`admin.<root>`，独立管理端口） | 内部客服 / 运营 / 超级管理员 | 仅内部 Authentik OIDC（不与主站共享登录态与 Cookie） |
| **云沙箱预览面** | 独立沙箱根域（`*.sandbox-root`） | 打开预览或暴露端口的访问者 | 通过主站短暂 POST Handoff 自动交接，**不在 URL 拼 Token** |

### 2. 角色 × 核心能力可见性矩阵

#### A. 客户主站（团队内 3 角色：`OWNER` / `ADMIN` / `MEMBER`）
| 模块 | 核心能力 | `OWNER` | `ADMIN` | `MEMBER` | 无权限时的 UI 策略 |
| --- | --- | --- | --- | --- | --- |
| **个人账号** | Passkey / OAuth 绑定、TOTP MFA、活跃会话查看与踢出、账号注销（Tombstone） | ✅ | ✅ | ✅ | 仅限本人操作 |
| **团队管理** | 查看成员与团队信息 | ✅ | ✅ | ✅ | — |
| | 邀请成员、改角色、移出成员、管理团队 API Key | ✅ | ✅ | ❌ | **隐藏**写操作入口 |
| | 转让团队所有权、解散/软删团队（带宽限期） | ✅ | ❌ | ❌ | **置灰或隐藏**并提示仅 Owner 可操作 |
| **订阅与权益** | 查看当前套餐、配额使用率、LLM 积分余额与消耗明细 | ✅ | ✅ | ✅（不含敏感财务单据） | 成员不展示发票税号/卡号/管理员备注 |
| | 购买/升级/降级套餐、取消续费、兑换优惠码/激活码 | ✅ | ✅ | ❌ | **置灰**并提示联系团队管理员 |
| **支付与票据** | 充值余额、跳转绑卡/换卡、设默认支付方式、支付逾期账单、查看/打印 A4 发票与收据 | ✅ | ✅ | ❌ | **隐藏**支付方式与法定票据 Tab |

#### B. 职员管理台（4 职员角色：`READONLY` / `SUPPORT` / `OPS` / `SUPERADMIN`）
| 能力 | `READONLY` | `SUPPORT` | `OPS` | `SUPERADMIN` |
| --- | --- | --- | --- | --- |
| 只读排查团队/账单/审计日志（须填排障理由） | ✅ | ✅ | ✅ | ✅ |
| Waitlist 审批、工单协同、查看支付核销队列 | ❌ | ✅ | ✅ | ✅ |
| 商品目录/价格版本发布与销售点开关、手工发放赠金/补偿、普通退款发起、支付核销处置、黑名单管理 | ❌ | ❌ | ✅ | ✅ |
| 高额退款**双人四眼复核（Maker ≠ Checker）**、Break-Glass 紧急自批、RFI 质询豁免、全局发单闸门（`release_gate`）、职员角色变更 | ❌ | ❌ | ❌ | ✅ |

---

### 3. UI 必须画全的「非正常状态机清单」（最防返工！）

设计稿除正常态（Happy Path）外，**必须覆盖以下全部非正常态**：

1. **注册与准入态（IAM）**：
   * **Waitlist 候补态**：`PENDING`（排队等待页，不可进工作台）→ `APPROVED`（放行建队）；
   * **单免费团队上限拦截**：用户已有 1 个活跃免费团队时再新建免费团队，明确提示“每账号限 1 个免费团队，可升级现有团队或新建付费团队”；
   * **团队软删宽限期态**：顶栏展示倒计时横幅，宽限期内仅 Owner 可一键恢复，所有业务写操作禁用。
2. **订阅与欠费降解态（Billing ↔ IAM 软锁）**：
   * **`ACTIVE`**（正常）→ 续费失败进 **`PAST_DUE`（72h 催缴窗口）**：**权益仍可用**，顶栏强提示“续费失败，72 小时内请更新支付方式或手动支付”，展示明确原因（如 `NO_MANDATE` / 卡硬拒 / 需 3DS 验证）；
   * **72h 耗尽 → `SOFT_LOCKED`（欠费软锁宽限期）**：顶栏红色锁定横幅 + 禁用新建/自动任务/沙箱启动 + **保留历史数据只读** + 提供一键补缴恢复入口；
   * **软锁期满 → `ENDED`**：回落免费套餐，超出免费配额的资源明确标注受限原因；
   * **期末待生效降级/取消**：订阅页清晰展示“当前周期至 `YYYY-MM-DD` 有效，到期后自动切换为 `目标套餐`”，并提供一键撤销待生效变更。
3. **支付跳转、回跳轮询与人工核销态（Billing Checkout）**：
   * **`REDIRECTING`**：点击支付后展示正在跳转至官方收银台（Airwallex / Stripe / Alipay）；
   * **`PROCESSING`（回跳页 `/billing/return?operation_id=...`）**：展示“正在确认支付结果...”进度条并轮询精确操作状态；
   * **`MANUAL_REVIEW`（支付结果歧义进入人工核销）**：**硬停态**——停止自动轮询、**禁用重试/再付按钮**、明确提示“支付状态核实中（请勿重复付款），客服将在 SLA 内处理”；
   * **`RELEASE_GATE_CLOSED`（`503` 维护闸门关闭）**：展示计费维护横幅，保留当前订单草稿稍后可重试；
   * **`409 PRICE_CHANGED` / `409 FORFEITED_CREDIT_ACKNOWLEDGEMENT_REQUIRED`**：报价变化时弹出最新价格对比并**清空用户旧确认勾选（绝不自动重提）**；升级存在未用折算作废时展示明确作废金额与下次扣款日复选框。
4. **卡片质询（RFI）与拒付止损态**：
   * **`PAYMENT_INQUIRY_HOLD`（预争议质询）**：仅在对应卡片上标黄提示“该卡存在发卡行核查，已暂停自动续费，您仍可手动支付或更换默认卡”，**不锁团队**；
   * **`DISPUTE_FROZEN`（正式拒付）**：全站红色止损横幅（已冻结 API Key 与算力），指引联系财务处理。
5. **AI 对话流与云沙箱异步态**：
   * **LLM 流式断流态**：网络/上游中途中断时（Connect Server Streaming 流尾返回结构化 `ErrorDetail` 或连接异常断开）明确展示“回复生成中断（可重试）”，绝不伪装成已完整回复；
   * **LLM 余额不足（计费超额码）vs 上游模型故障（`Unavailable` / `502/503`）**：严格按 `common.v1.ErrorDetail.code` 区分——仅平台确认的额度不足引导充值/升级，上游依赖故障提示“模型服务暂时繁忙，请稍后重试”（绝不误报客户积分不足）；
   * **云沙箱过渡态**：创建/启动/停止/删除均展示异步进度态，不阻塞页面。

---

### 4. 不可妥协的安全、合规与展示红线（设计不得凭直觉改写）

1. **展示单位红线（已锁定）**：
   * **仅 LLM 用量与额度部分**（套餐附带 LLM 额度、LLM 消耗明细、LLM 可用余额）展示为 **积分（Credits）**；
   * **非 LLM 部分**（套餐月/年订阅费、钱包法币充值额、发票、收据、退款金额、未来按法币计价的沙箱/存储费）**一律直接展示精确法币金额**，按 ISO-4217 货币小数位格式化（日元 0 位、美元/人民币 2 位、巴林第纳尔 3 位）。
2. **纯跳转收银台红线（已锁定）**：
   * 2.0 统一采用 **Hosted Redirect 跳转收银台**（Airwallex HPP / Stripe Checkout / Alipay），**不在 Memoh 主站画任何银行卡号/CVV 输入框**，不加载第三方支付 JS SDK。
3. **绑卡与默认卡交互红线**：
   * **绑卡动作绝不隐式自动扣缴逾期账单**（绑卡成功后弹窗或按钮引导用户显式点击“立即支付逾期账单”）；
   * 切换默认支付方式须明确提示 **“仅对后续新续费生效，不影响已发起的在途扣款”**；删除默认卡后展示“未设置默认自动扣款方式”（不自动帮用户挑另一张卡扣款）。
4. **安全防枚举与凭据红线**：
   * 登录失败、找回密码、不存在的邮箱一律使用**统一模糊文案**，禁止提示“该邮箱未注册”；
   * API Key 明文**仅在创建成功弹窗展示 1 次**（强制提示复制），关闭后永不可再查明文；
   * 删队、转让 Owner、创建高权限 Key 强制二次输入确认（或近期认证 Step-Up）。
5. **法定票据与码类引导红线**：
   * **发票（Invoice）**与**收据（Receipt）**是两张独立 A4 可打印单据，不可合并混淆；
   * 结账页「优惠码（Promotion Code）」与计费页「兑换激活码（Activation Code）」分开摆放，但用户输入放反时需支持后端返回引导码一键跳转带入。

---

## 第二部分 · 交付给前端技术负责人（契约包与工程集成规范）

### 1. 单源 Protobuf 契约与零手写 `fetch`
* **同仓生成产物**：前后端共享单一 `proto/` 契约真源，`make gen`（底层运行 `buf generate`）直接生成 **`web/packages/api-sdk/`**（基于 **`@bufbuild/protobuf` v2 + `@connectrpc/connect-web` v2 + `@connectrpc/connect-query` v2**，CI `buf lint` + `buf breaking` + `buf generate` 强校验零漂移）：
  * 主站 `web/app`（`:8080`）与管理台 `web/admin`（`:8081`）直接使用 `@connectrpc/connect-query` 导出的强类型 Query / Mutation Hooks 与客户端描述符，彻底告别手写 `fetch` 与前后端类型漂移；
  * 5% 浏览器侧非 RPC 跳转动作（OAuth/OIDC 登录回调、云沙箱 `POST Handoff` 表单交接）走 `httpkit.RegisterRedirect` 暴露的受控边缘端点；全双工 WebSocket 帧载荷直接复用 Protobuf 生成类型。
* **Connect Server Streaming 流式消费**：AI 对话增量输出、异步日志等服务端单向流统一通过 Connect Server Streaming（`AsyncIterable`）消费，响应消息使用 Protobuf `oneof` 判别联合（TypeScript 原生 `switch (chunk.payload.case)` 全类型穷举）；流中途发生额度耗尽或上游异常时，Connect 协议在流尾 EndStream 帧直接抛出携带 `common.v1.ErrorDetail` 的 `ConnectError`，禁止对不可重试错误做盲目退避重连。
* **金额与大整型防溢出（铁律）**：Protobuf 中所有 `int64` / `uint64`（如 `nano-USD` 与 ISO-4217 最小单位金额）在线上 Connect JSON 自动按**十进制字符串**序列化，并在 `@bufbuild/protobuf` v2 中映射为原生 TypeScript **`bigint`**（JS `Number.MAX_SAFE_INTEGER` 在 `nano-USD` 下仅约 `$900 万`）；前端金额计算与展示统一使用共享 ISO-4217 小数位工具库，**严禁手写 `/ 100` 或 `* 100`**。

### 2. 鉴权、写幂等、回跳与错误详情集成规则
1. **鉴权与 CSRF**：主站 Connect-Web Transport 开启 `credentials: "include"` 自动携带 `HttpOnly + Secure + SameSite=Lax` `__Host-` Cookie（后端 `httpkit.EdgeMiddleware` 统一启用 Go `net/http.CrossOriginProtection` 校验 `Sec-Fetch-Site` 与精确 `Origin` 白名单，前端无需手写 CSRF Token 传递）；WebSocket 建连前先调 ConnectRPC 换取秒级一次性 Ticket；跨根域沙箱预览通过 `POST /edge/sandbox-handoff`（`httpkit.RegisterRedirect`）自动提交表单交接。
2. **`Idempotency-Key` 生命周期**：所有核心写操作（建队、结账、升级、充值、兑换、退款）在发起时生成并锁定 1 个 UUID 放入 Connect 请求 Header `Idempotency-Key`：
   * 网络超时或收到 `Unavailable`（如 `RELEASE_GATE_CLOSED`）重试时**必须复传原 Key**；
   * 用户改动了套餐、币种、金额或优惠码后**必须生成新 Key**。
3. **跳转回跳页轮询规则**：`/billing/return` **绝不信任 URL Query 上的 `?status=success`**，必须拿 `operation_id`/`attempt_id` 调用后端状态查询 RPC，按 `PROCESSING` / `SUCCEEDED` / `FAILED` / `MANUAL_REVIEW` 状态驱动 UI。
4. **禁止前端猜业务资格 + 缓存严格隔离**：
   * 卡片是否可用、订阅能做哪些操作直接渲染后端读接口返回的 `allowed_actions` / `availability_status` / `unavailable_reason`；
   * TanStack Query / Connect-Query 缓存键强制结合 **`(user_id, team_id, role)`** 隔离，切团队、角色降权或登出时必须全量清空计费与团队缓存。
5. **统一 `ConnectError` + `common.v1.ErrorDetail` 错误路由表**（通过 SDK 统一辅助函数解包 `common.v1.ErrorDetail` 中的稳定 `code`、`retryable`、`retry_after` 与 `fields`）：
   * `Code.Unauthenticated`（`401`）→ 跳转登录保留回跳路径；
   * 计费额度不足错误码（如 `BILL_INSUFFICIENT_CREDITS`）→ 弹出充值/升级引导（展示精确 `code`）；
   * `Code.PermissionDenied`（`403`，含 `SOFT_LOCKED`）→ 无权或软锁提示（不清空表单）；
   * `Code.AlreadyExists` / `Code.Aborted`（`PRICE_CHANGED`）→ 重拉报价、清确认态、绝不自动重提；
   * `Code.Aborted`（`PAYMENT_IN_PROGRESS_PLEASE_WAIT`）→ 切到在途结果查询；
   * `Code.InvalidArgument`（多字段参数校验失败）→ 按 `ErrorDetail.fields[]` 精确标红对应表单字段；
   * `Code.ResourceExhausted`（速率限流）→ 读取 `ErrorDetail.retry_after` 倒计时提示；
   * `Code.Unavailable`（上游繁忙或 `RELEASE_GATE_CLOSED`）→ 依赖维护/上游繁忙提示（区分 `ErrorDetail.retryable`）。

### 3. 30 秒离线本地全状态联调底座
执行 **`make dev` + `make seed`**（30 秒全离线，零外部账号依赖）即可拉起完整后端并获得覆盖所有冷门状态的确定性账号（示例口径，具体随 `domains/*/internal/seed/fixtures.go` 同步生成）：

| 预设测试账号 | 覆盖状态 | 适用验收场景 |
| --- | --- | --- |
| `owner@demo.local` | 正常付费团队 Owner（含有效套餐、多类积分块与发票/收据） | 主链路、升级/降级、发票打印、成员管理 |
| `free-owner@demo.local` | 免费团队 Owner（已占满单免费团队槽位） | 免费团队拦截、首次升级跳转结账 |
| `pastdue@demo.local` | `PAST_DUE` 72h 催缴中团队 | 顶栏警示、补缴、换卡不隐式扣款 |
| `locked@demo.local` | `SOFT_LOCKED` 欠费软锁团队 | 只读禁用态、一键恢复解锁 |
| `waitlist@demo.local` | Waitlist `PENDING` 账号 | 候补排队态 |
| `member@demo.local` | 普通 `MEMBER` 成员 | 权限隐藏/置灰、隐私字段脱敏验收 |
| `staff-ops@demo.local` / `staff-super@demo.local` | 职员管理台 `OPS` / `SUPERADMIN`（走 `MockOIDC` 一键登录） | 管理台审批、退款四眼复核、核销队列 |

---

## 第三部分 · 需要与产品 / UIUX / 前端共同敲定的待拍板清单

以下决策直接影响界面文案与交互细节，建议在首次 30 分钟三方过会中同步确认：
- **IAM**：`D4`（个人 PAT 是否需要）、`D5`（软删与软锁宽限天数）、`D7`（是否彻底取消密码登录）；
- **Billing**：`B1`（LLM 展示积分换算比，偏向 `1 Credit = $0.001`）、`B2`（套餐周期附带 LLM 额度是否重置不结转）、`B3`（流式尾款超预留容忍策略）、`B4`（中国区续费默认 CIT 链接 + 可选钱包代扣交互）。
