# Memoh

[English](README.md)

Memoh 是一个可自托管的开源平台，提供无密码身份认证、多租户团队访问控制与事务型通知能力。单一 `memoh-oss` 二进制同时承载公网客户接口（`:18080`）、隔离职员管理面（`:18081`）、内网工作负载 RPC（`:19090`）以及基于 PostgreSQL 18 与 Redis 的后台异步作业。

## 核心能力

- **无密码优先的身份与多因素认证**：支持邮箱 OTP、WebAuthn 通行密钥（Passkey）、TOTP 验证器与恢复码、Google / GitHub / Apple OAuth、通用 OIDC 职员单点登录（支持声明式自定义角色）及离线 Break-Glass 应急恢复。
- **多租户强隔离**：以团队为根租户，依托 PostgreSQL 18 `FORCE ROW LEVEL SECURITY` 与最小权限数据库角色（零 `BYPASSRLS`）实现行级隔离。
- **机器凭证与 CLI 授权**：支持作用域受限的个人访问令牌（PAT）、团队 API Key、可配置轮换宽限期以及 RFC 8628 CLI 设备授权流。
- **事务型通知系统**：物理隔离的高优认证队列与常规投递队列、内置 SMTP 投递、纯 Go 离线编译的多语言邮件与站内信模板（`kernel/i18n`）、运行时模板覆写目录及 RFC 8058 一键退订。
- **强类型接口契约**：基于 ConnectRPC v2 与 Protobuf（`memoh.*`），提供离线确定性的 Go 与 TypeScript SDK（`@memoh/api-sdk`）代码生成。

## 本地快速启动

前置依赖：**[mise](https://mise.jdx.dev/)**（按 [`mise.toml`](mise.toml) 自动锁定 Go 1.27、Node.js 26、pnpm、Buf、sqlc、golangci-lint v2、Air 与 govulncheck）及 **Docker 与 Compose**。

```sh
mise install
mise run up
```

`mise run up` 会启动预置 6 个最小权限角色的 PostgreSQL 18、Redis 8、本地邮件调试台 Mailpit（`http://127.0.0.1:18025`）、RustFS S3（`http://127.0.0.1:19000`，控制台 `:19001`）与 Mock OIDC（`http://127.0.0.1:18095/default`），自动完成数据库迁移与幂等开发数据注入，并通过 Air 热重载运行 `memoh-oss`（传入 `OBS=1` 可同时启动 Grafana OTEL-LGTM，传入 `WATCH=0` 关闭热重载）。

常用开发命令：

```sh
mise run dev:urls       # 查看本地全部服务端点（自动适配 .worktree.env）
mise run seed           # 写入确定性的本地开发测试数据（PROFILE=rich|minimal，JSON=1）
mise run sim            # 运行本地 devsim 认证引导与邮件渲染仿真场景
mise run email:audit    # 将全部内置邮件渲染至 Mailpit 并执行 caniemail HTML 兼容性审计
mise run gen            # 重生成 Protobuf、Web SDK、sqlc、邮件模板与配置 JSON Schema
mise run check          # 运行静态检查、生成物漂移校验、前端校验、编译与竞态测试
mise run worktree:env   # 为并行 Git worktree 在 .worktree.env 生成无冲突隔离端口
mise run dev:down       # 停止本地依赖容器
```

## 文档导航（英文主文档）

- **[Self-Hosting Guide](docs/self-hosting.md)** — 自托管部署架构、PostgreSQL 18 角色初始化、配置参考、诊断端点开关与 TLS/PQC 加固。
- **[Authentication & Access Control](docs/authentication.md)** — OTP、Passkey、TOTP MFA、OAuth / 通用 OIDC、自定义职员角色、Break-Glass 与机器凭证配置。
- **[Email & Localization Customization](docs/email-customization.md)** — SMTP 投递配置、纯 Go 模板编译、运行时模板覆写（`templates_override_dir`）与扩展多语言词包。

## 社区、Agent 与安全

- **[Contributing Guide](CONTRIBUTING.md)** — 外部贡献流程、测试规范与 PR 检查清单。
- **[Agent Guide](AGENTS.md)** — 仓库架构速查、边界红线与 L0/L1/L2 `mise` 校验命令。
- **[Security Policy](SECURITY.md)** — 安全漏洞披露通道与安全基线说明。
