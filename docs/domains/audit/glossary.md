# Audit 领域术语词典（Audit Glossary）

> **归属范围**：仅收录 **不可变安全与合规审计域（`domains/audit/`）** 专属术语；全局工程术语见 [全局架构术语词典](../../architecture/glossary.md)，身份与 WORM 基础概念见 [IAM 术语词典](../iam/glossary.md)，跨处引用直接走锚点链接，绝不重复拷贝。  
> 每条固定三段：**一句话人话** / **例子或反例** / **延伸阅读**。

---

<a id="audit-three-stream-isolation"></a>
### 三流物理拆表隔离（Team / Security / Staff Split）
- **一句话人话**：把「给客户管理员看的团队操作账（`audit_team_events`）」、「给用户自己看的账号安全记录（`audit_security_events`）」和「给内部合规官看的员工后台操作账（`audit_staff_events`）」拆成 3 张物理独立的表，绝不混在一张大表里靠 `if` 过滤。
- **反例**：如果三类日志混存一表，某次列表查询漏写一个受众过滤条件，客户团队 Owner 就会直接拉出平台客服的内部风控工单备注甚至跨团队排障轨迹。
- **延伸阅读**：[Audit 2.0 架构基线](baseline.md) · [IAM 2.0 基线](../iam/baseline.md)

<a id="audit-batch-merkle-manifest"></a>
### 小时级批次 Merkle 清单链（vs 逐行同步哈希链）
- **一句话人话**：不在每次业务写数据库时排队串行计算“区块链式上一行哈希”，而是每小时把已定型的审计日志打包压缩，算出一棵哈希树根（Merkle Root）并连上“上一小时清单哈希”数字签名后锁进独立 S3 WORM 存储（AWS CloudTrail 同款架构）。
- **反例**：在 PostgreSQL 写事务里做逐行 `prev_hash` 串行链，会让高并发业务全部卡在争抢“最后一行排他锁”上；而且一旦数据库超管权限泄露，攻击者篡改数据后花 2 秒重算一遍整表哈希就能抹平痕迹，远不如锁在独立对象存储里的签名清单链可靠。
- **延伸阅读**：[Audit 2.0 架构基线](baseline.md) · [NIST SP 800-53 `AU-9`](../../standards/nist-sp-800-53-iam-audit/README.md)

<a id="audit-object-lock-modes"></a>
### S3 Object Lock 合规模式（`COMPLIANCE` vs `GOVERNANCE`）
- **一句话人话**：对象存储防篡改锁的两个档位——`GOVERNANCE`（治理模式）日常不可删改，但保留受控的最高特权紧急覆盖口子；`COMPLIANCE`（合规模式）一旦写入，在锁定期满前**连云账号最高 Root 管理员和云厂商客服都绝对无法删除或缩短期限**。
- **例子**：`COMPLIANCE` 是金融与 SOC 2 审计的最高级别防篡改铁证，但若初期代码写出死循环灌入数十 TB 垃圾文件并误设 7 年锁定期，就必须为这批文件付满 7 年存储费；因此工程上常在首月用 `GOVERNANCE` 验证归档体量稳定后再切入 `COMPLIANCE`。
- **延伸阅读**：[Audit 2.0 架构基线（`AU1`）](baseline.md) · [IAM 词典 · WORM](../iam/glossary.md#worm-audit)

<a id="audit-crypto-shredding"></a>
### 按主体信封密钥加密擦除（Crypto-Shredding）
- **一句话人话**：当某段个人敏感信息必须写进物理上绝对不可修改的 WORM 冷归档时，先用“该用户专属的一把 32 字节小钥匙（DEK）”加密后再归档；将来用户行使 GDPR 注销权时，直接把数据库里那把小钥匙销毁，冷归档里的密文瞬间变成永久无法还原的乱码。
- **技巧**：每用户的小钥匙用平台唯一的 KMS 主密钥做信封加密（Envelope Encryption）存在 PostgreSQL 表里，不需要在云 KMS 里开百万把按月计费的托管密钥，额外云 KMS 成本为 \$0。
- **延伸阅读**：[Audit 2.0 架构基线（`AU2`）](baseline.md) · [GDPR 数据擦除标准](../../standards/gdpr-data-erasure/README.md)

<a id="audit-returning-allowlist-diff"></a>
### PG 18 `RETURNING OLD, NEW` 白名单差异快照
- **一句话人话**：利用 PostgreSQL 18 原生语法在 `UPDATE` 的同一条 SQL 里直接取回明确列出的“修改前字段值”和“修改后字段值”，再交由 Go 强类型白名单构造器 `audit.Diff` 生成变更对比，严禁把整行记录一股脑转成 JSON 落库。
- **反例**：如果图省事在 SQL 里写 `to_jsonb(NEW.*)` 整行导出，半年后有人给这张表新增了一个 `secret_hash` 或内部令牌列，全站敏感凭据就会静默漏进不可删除的审计归档里。
- **延伸阅读**：[Audit 2.0 架构基线](baseline.md) · [A3 数据层规范](../../architecture/03-team-isolation-and-data-layer.md)

<a id="audit-anti-flood-coalescing"></a>
### 认证失败防泛洪窗口折叠（Anti-Flood Coalescing）
- **一句话人话**：当攻击者用脚本对某个真实账号每秒暴力撞库上万次时，只把窗口内前 10 次失败逐条写进审计表，后续数千次在内存里折叠合并为 1 条“本 5 分钟窗口共拦截 N 次失败尝试”的汇总审计记录。
- **原因**：既给受害用户和安全团队保留了完整的被攻击时间线与量级证据，又防止攻击者利用“每次输错验证码都强制写一行数据库”把生产 PostgreSQL 磁盘撑爆（Storage DoS）。
- **延伸阅读**：[Audit 2.0 架构基线](baseline.md) · [NIST SP 800-53 `AU-4`/`AU-5`](../../standards/nist-sp-800-53-iam-audit/README.md)
