# Memoh

[English](README.md)

Memoh 是一个可自托管的开源平台，提供身份认证、团队访问控制与个人站内信通知能力。单一 `memoh-oss` 二进制仅需 **PostgreSQL 18** 即可启动（Redis 可选），默认以单租户模式仅监听公网客户接口（`:18080`），并支持按需开启多租户团队、隔离职员管理面（`:18081`）与内网工作负载 RPC（`:19090`）。

## 核心能力

- **1 分钟自托管与灵活认证**：默认内置可选 Argon2id 本地密码与首次 Web Setup 向导（零 SMTP / 零外部 IdP 开箱即用），同时支持 WebAuthn 通行密钥（Passkey）、TOTP 验证器与恢复码、Google / GitHub / Apple OAuth、客户通用 OIDC（Keycloak、Authelia、Pocket ID、Zitadel）、可选宿主注入邮箱 OTP（`iam/spi.OutboundMailer`）及一次性可复制团队邀请链接（`MANUAL_LINK`）。
- **零 RLS 退化的单租户与多租户**：默认运行于单一默认工作区（`public.iam_instance_state`）并全程坚守 PostgreSQL 18 `FORCE ROW LEVEL SECURITY` 与最小权限角色（零 `BYPASSRLS`），未来可零数据迁移切换至多租户团队。
- **可选零 Redis 与纯环境变量启动**：支持免 YAML 文件纯 `MEMOH_*` 环境变量启动（仅需 `MEMOH_DB__DSN` 与 `MEMOH_SECURITY__SECRET_KEY`，经 HKDF 自动派生子密钥），省略 `redis.addrs` 时平滑降级至进程内存限流。
- **机器凭证与 CLI 授权**：支持作用域受限的个人访问令牌（PAT）、团队 API Key、可配置轮换宽限期以及 RFC 8628 CLI 设备授权流。
- **个人站内信与 4NF 渠道偏好**：基于 `FORCE RLS` 强隔离的个人收件箱（`public.notif_inbox_items`）、4NF 单渠道原子偏好继承（`public.notif_preferences`）、纯文本 `text/template` + `kernel/i18n` 多语言词包、运行时覆写目录与开放 `spi.Extension` 扩展缝。
- **强类型接口契约**：基于 ConnectRPC v2 与 Protobuf（`memoh.*`），提供离线确定性的 Go 与 TypeScript SDK（`@memoh/api-sdk`）代码生成。

## 快速自托管（双容器 Docker Compose）

通过 [`deploy/compose.yaml`](deploy/compose.yaml) 仅需两个容器（`memoh-oss` + PostgreSQL 18，零 Redis、零 SMTP、免配置文件）即可启动：

```sh
export POSTGRES_PASSWORD="$(openssl rand -hex 24)"
export MEMOH_SECRET_KEY="$(openssl rand -hex 32)"
docker compose -f deploy/compose.yaml up -d
```

更多关于 `strict_tls`、自定义域名、可选 Redis、多租户切换与 `memoh-oss reset-password` 应急重置请见 [Self-Hosting Guide](docs/self-hosting.md)。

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
mise run sim            # 运行本地 devsim 认证引导与安全仿真场景
mise run gen            # 重生成 Protobuf、Web SDK、sqlc 与配置 JSON Schema
mise run check          # 运行静态检查、生成物漂移校验、前端校验、编译与竞态测试
mise run worktree:env   # 为并行 Git worktree 在 .worktree.env 生成无冲突隔离端口
mise run dev:down       # 停止本地依赖容器
```

## 文档导航（英文主文档）

- **[Self-Hosting Guide](docs/self-hosting.md)** — 双容器 Docker Compose 快速部署、纯环境变量零文件启动、`private_network` 与 `strict_tls`、可选零 Redis、单/多租户开关、应急密码重置与 PostgreSQL 18 加固。
- **[Authentication & Access Control](docs/authentication.md)** — `SiteService/GetSiteMeta` 能力发现、Argon2id 本地密码与首次 Setup、客户通用 OIDC、Passkey、TOTP MFA、`MANUAL_LINK` 邀请、宿主注入 OTP、按需职员角色与机器凭证。
- **[Personal Inbox, Preferences & Localization](docs/notifications-and-inbox.md)** — 个人站内信收件箱、4NF 单渠道偏好继承、纯文本模板覆写与扩展多语言词包。

## 社区、Agent 与安全

- **[Contributing Guide](CONTRIBUTING.md)** — 外部贡献流程、测试规范与 PR 检查清单。
- **[Agent Guide](AGENTS.md)** — 仓库架构速查、边界红线与 L0/L1/L2 `mise` 校验命令。
- **[Security Policy](SECURITY.md)** — 安全漏洞披露通道与安全基线说明。
