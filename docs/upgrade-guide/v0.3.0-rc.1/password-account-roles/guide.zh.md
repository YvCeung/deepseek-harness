---
kind: upgrade-guide
description: "密码账号增加持久化管理角色，并采用带版本号的 SQLite 结构。"
---

# 密码账号角色

[English](guide.md) | 中文

## 变更

密码提供方在 `/admin/users` 增加仅管理员可用的账号创建页面。无版本号的 SQLite 数据库升级到 schema version 1，增加默认值为 `user` 的 `role` 字段，保留现有用户名和密码哈希。未配置角色的账号属于普通用户。管理员登录时若未指定 `next` 目标，现在会进入管理页。登录、登出和管理路径必须不同。

## 迁移

1. 启动新构建前，备份账号数据库和 `$DSH_HOME/profiles/web/cordis.patch.yml`。默认数据库为 `$DSH_HOME/auth.sqlite`；数据库打开时应使用 SQLite 备份操作。
2. 在密码插件的 `config.users` 中为指定管理员设置 `role: admin`。使用 `sync: update` 激活一次以更新现有账号；这也会重新应用配置密码。其他账号可省略 `role` 或使用 `user`。
3. 重启 Web profile，以管理员登录。确认管理页可打开，创建普通用户，并确认该用户可使用工作区，但访问管理地址时收到 HTTP 403。这些角色不隔离共享工作区或工具。
4. 不要用旧版密码提供方打开升级后的数据库。降级前须恢复升级前的备份；备份之后创建的账号不在该备份中。
