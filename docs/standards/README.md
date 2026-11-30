# 纯技术标准与行业参考库（Standards）

本目录存放 **与具体业务项目完全无关** 的通用技术标准、协议规范与权威白皮书调研，按 **「一个标准一个子目录」** 组织，供团队成员快速查证概念、协议流程与安全红线，并由 `domains/`、`architecture/`、`adr/` 通过相对链接直接引用。

## 单个标准子目录的统一结构

```text
standards/<standard-slug>/
├── README.md          # 团队快速导读（与项目无关）：解决什么问题、核心概念/流程、常见工程坑、相邻标准对比、原文索引
└── sources/           # 官方原文存档（RFC .txt / 官方白皮书 .pdf / 权威规范 .md/.html 及校验清单 SOURCES.md）
```

## 已归档标准总览（24 个核心标准，含 144 份官方原文）

| 标准导读 | 标准 / 规范名称 | 发布机构 | 本地官方原文（`sources/`） | 状态 |
| --- | --- | --- | --- | --- |
| [oauth-2.0-2.1](oauth-2.0-2.1/README.md) | OAuth 2.0 / 2.1、PKCE、Native Apps、Device Flow、Token Exchange、Security BCP | IETF | `SOURCES.md`（7 份：`RFC 6749/7636/8252/8628/8693/9700` + `draft-ietf-oauth-v2-1`） | 已归档 |
| [oidc](oidc/README.md) | OpenID Connect Core 1.0 & Discovery | OpenID Foundation | `SOURCES.md`（2 份：Core 1.0 + Discovery 1.0） | 已归档 |
| [webauthn-passkeys](webauthn-passkeys/README.md) | WebAuthn (FIDO2) & Passkeys / CTAP 2.1 | W3C / FIDO Alliance | `SOURCES.md`（2 份：W3C WebAuthn Spec + FIDO CTAP 2.1） | 已归档 |
| [saml-2.0](saml-2.0/README.md) | SAML 2.0 Core & Technical Overview | OASIS | `SOURCES.md`（2 份官方 PDF） | 已归档 |
| [scim-2.0](scim-2.0/README.md) | SCIM 2.0 跨域身份目录同步协议 | IETF | `SOURCES.md`（2 份：`RFC 7643` + `RFC 7644`） | 已归档 |
| [totp-hotp](totp-hotp/README.md) | 动态一次性口令（TOTP / HOTP） | IETF | `SOURCES.md`（2 份：`RFC 6238` + `RFC 4226`） | 已归档 |
| [jwt-jws](jwt-jws/README.md) | JSON Web Token / Signature / EdDSA / JWT BCP | IETF | `SOURCES.md`（4 份：`RFC 7519/7515/8037/8725`） | 已归档 |
| [spiffe-mtls](spiffe-mtls/README.md) | SPIFFE / SVID / Workload API 与 OAuth 2.0 mTLS（含[交互教学页](spiffe-mtls/interactive-guide.html)） | CNCF / IETF | `SOURCES.md`（6 份：SPIFFE 核心规范 + `RFC 8705`） | 已归档 |
| [api-key-design](api-key-design/README.md) | API Key 格式规范（前缀/CRC32/Secret Scanning）、Bearer Token 与平滑轮换 | IETF / OWASP / GitHub | `SOURCES.md`（3 份：`RFC 6750` + GitHub Token 规范 + OWASP REST） | 已归档 |
| [nist-sp-800-63](nist-sp-800-63/README.md) | 数字身份指南 Rev. 4（IAL/AAL/FAL、同步 Passkey、现代密码与防枚举） | NIST | `SOURCES.md`（3 份官方 PDF：800-63-4 / 63B-4 / 63C-4） | 已归档 |
| [nist-sp-800-53-iam-audit](nist-sp-800-53-iam-audit/README.md) | 访问控制（AC-2/5/6）与安全审计（AU-2/3/9/11）控制项 | NIST | `SOURCES.md`（1 份官方 PDF：800-53 Rev.5） | 已归档 |
| [owasp-auth-session](owasp-auth-session/README.md) | Web 认证、会话管理、CSRF、MFA、找回与日志安全速查 | OWASP | `SOURCES.md`（6 份官方 Cheat Sheet Markdown） | 已归档 |
| [aws-saas-architecture](aws-saas-architecture/README.md) | 多租户 SaaS 架构基石（Control/Application Plane、Silo/Pool、Tenant Context） | AWS | `SOURCES.md`（2 份官方白皮书 PDF） | 已归档 |
| [gdpr-data-erasure](gdpr-data-erasure/README.md) | GDPR 第 17 条被遗忘权、Tombstone/假名化与财税留存豁免 | EU | `SOURCES.md`（5 份法规条款原文 + EUR-Lex 链接） | 已归档 |
| [http-proxy-and-streaming](http-proxy-and-streaming/README.md) | HTTP/1.1 & HTTP/2 反向代理、Hop-by-Hop/Forwarded 头、SSE 流式透传与 WebSocket | IETF / WHATWG | `SOURCES.md`（7 份：`RFC 9110/9112/9113/6455/8441/7239` + WHATWG SSE） | 已归档 |
| [http-rate-limiting-and-cors](http-rate-limiting-and-cors/README.md) | 分层限流（`429`/RateLimit 头）、抗放大、严格 CORS、Fetch Metadata 与边缘安全头 | IETF / W3C / OWASP | `SOURCES.md`（7 份：`RFC 6585` + RateLimit Draft + W3C Fetch Metadata + OWASP API4/8/Headers/DoS） | 已归档 |
| [postgres-multi-tenancy-and-migrations](postgres-multi-tenancy-and-migrations/README.md) | PostgreSQL 17 多租户隔离（RLS/`SET LOCAL`）、PgBouncer 事务池、Expand-and-Contract 迁移与锁序 | PostgreSQL / PgBouncer | `SOURCES.md`（6 份：PG 17 官方核心文档 + PgBouncer 特性矩阵） | 已归档 |
| [http-idempotency-and-identifiers](http-idempotency-and-identifiers/README.md) | `Idempotency-Key` 写幂等与指纹校验、UUIDv7 时间有序主键、`RFC 9457` Problem Details 错误格式 | IETF / Stripe | `SOURCES.md`（4 份：`draft-ietf-httpapi-idempotency-key-header-09` + `RFC 9562` + `RFC 9457` + Stripe） | 已归档 |
| [connectrpc-and-protobuf-contracts](connectrpc-and-protobuf-contracts/README.md) | Connect 协议 vs gRPC HTTP/2、K8s L4 均衡、`AIP-193` 错误码与 `AIP-180` 零破坏滚动演进 | Buf / CNCF / Google | `SOURCES.md`（5 份：Connect 协议 + gRPC HTTP/2 & Status Codes + AIP-180/193） | 已归档 |
| [cloudevents-and-transactional-outbox](cloudevents-and-transactional-outbox/README.md) | CloudEvents v1.0.2、Transactional Outbox / `SKIP LOCKED`、Full Jitter/DLQ 与租约 Fencing Token | CNCF / AWS / PG | `SOURCES.md`（10 份：CloudEvents v1.0.2 + AWS Outbox/Jitter/Leader + PG 17 + Kleppmann） | 已归档 |
| [opentelemetry-and-telemetry](opentelemetry-and-telemetry/README.md) | OpenTelemetry OTLP、W3C Trace Context、宽事件日志、防高基数爆炸与导出期白名单防泄漏 | CNCF / W3C | `SOURCES.md`（6 份：W3C Trace Context + OTel OTLP/Logs/Trace/Metrics/HTTP SemConv） | 已归档 |
| [cloud-native-ha-and-security](cloud-native-ha-and-security/README.md) | Twelve-Factor、K8s 探针与零丢包优雅停机、PDB/TopologySpread、KEDA 弹性与默认拒绝 NetworkPolicy/PSS | CNCF / K8s / KEDA | `SOURCES.md`（7 份：K8s 5 篇核心规范 + KEDA + 12-Factor） | 已归档 |
| [double-entry-ledger-and-revrec](double-entry-ledger-and-revrec/README.md) | 不可变复式记账、ASC 606 / IFRS 15 收入确认、预付费积分块 FIFO、两阶段预留与 ISO-4217 / `nano-USD` 定点精度 | IFRS / SIX / TigerBeetle / Stripe / Orb / Lago | `SOURCES.md`（17 份：ISO-4217 XML、IFRS 15 全文、TigerBeetle、Modern Treasury、Stripe、Orb、Lago） | 已归档 |
| [payment-rails-sca-and-pci](payment-rails-sca-and-pci/README.md) | PCI-DSS v4.0.1 SAQ-A、PSD2 3DS2 SCA（CIT/MIT）、多 PSP 区域钱包约束、Fail-Closed 支付证据与拒付风控 | PCI SSC / EU / Stripe / Airwallex | `SOURCES.md`（28 份：EU 2018/389 全文、PCI SSC、Stripe 16 篇、Airwallex 9 篇） | 已归档 |

*(后续进入网关、计费、可观测性等全局或其他领域时，继续按同样规范向本目录平行新增子目录。)*
