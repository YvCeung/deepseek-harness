---
description: "面向暴露到网络的 Web GUI 的账号密码登录：服务端渲染表单、内存或 SQLite 中的 scrypt 账号记录，以及按 authority 签发的 Cookie。"
kind: "package-reference"
---

# @deepseek-ai/dsh-host-authentication-password

[English](README.md) | 中文

## 概述

用账号门禁替代启动 Token Provider：匿名 `/login` 路由渲染表单，登录成功后签发按 authority 限定的 Cookie，此后携带该 Cookie 的每个请求都被接纳为该 Host 的 owner。账号存放在内存或 SQLite 中，由单个配置字段切换。当 Web GUI 监听网络地址、而启动 URL 成为访客与 Host 之间唯一屏障时，使用本包。

## 目录

- [使用方式](#use-this-package)
- [配置](#configuration)
- [账号](#accounts)
- [实现说明](#understand-the-implementation)
- [延伸阅读](#further-exploration)
- [模型体验](#model-experience)
- [已知限制与待办](#known-limitations-and-deferred-work)
- [开发说明](#dev-note)

-----

<a id="use-this-package"></a>
## 使用方式

把本函数式插件与 Connection、Credentials 一起挂载，并替代 `@deepseek-ai/dsh-host-authentication-token`。两者都注册 `connection.authentication` 校验器，也都拥有首页路由，因此同一组合只运行其中一个。`web` profile 从 [`dsh-web-app`](../../bundle/web-app/README.zh.md) 挂载 Token Provider；在该 profile 自己的 patch 文件中禁用那一行并插入本插件：

```yaml
# $DSH_HOME/profiles/web/cordis.patch.yml
- id: authentication-token
  disabled: true

- insert:
    - id: authentication-password
      name: '@deepseek-ai/dsh-host-authentication-password'
      config:
        backend: sqlite
        users:
          - username: admin
            role: admin
            password: change-me
```

profile 在重载时重新读取自己的 patch；未启用 HMR 时由下一次 `dsh web` 生效。把包本身装入 profile 仍走常规的 `dsh plugin --profile web add`。

插件需要 `ctx.credentials` 保存 Cookie 签名密钥。该记录（`host-authentication-password/browser-session`，kind 为 `grant`）在首次激活时创建，因此重启后既有 Cookie 仍然有效。

### 路由与跳转

| 路由 | 行为 |
|---|---|
| `GET`/`HEAD` `/login` | 渲染表单；请求已携带有效 Cookie 时跳转到 `./`。 |
| `POST` `/login` | 失败时返回带错误提示的表单；成功时写入新 Cookie 并跳转；其他 Content-Type 返回 `415`，超过 8 KiB 的请求体返回 `413`，来源处于失败窗口内返回 `429`。 |
| `GET`/`HEAD` `/logout` | 清除 Cookie、撤销该会话的 Peer，并跳转到登录页。 |

其余 `GET` 或 `HEAD` 请求若 `Accept` 头包含 `text/html` 且未携带有效 Cookie，会被跳转到登录页，使浏览器导航落在登录页而不是未授权页面。静态资源、API 与升级请求仍交给各自的路由处理；缺少 Cookie 时它们返回 `401`。

```text
GET /sessions/1 -> 303 /login?next=%2Fsessions%2F1
POST /login     -> 303 /sessions/1  + Set-Cookie
GET /           -> 200 (the application)
```

`next` 仅在其为本地绝对路径时生效，其他值一律回落到 `/`。

<a id="configuration"></a>
## 配置

| 字段 | 默认值 | 含义 |
|---|---|---|
| `backend` | `sqlite` | `memory` 把账号保存在进程内，退出即丢失；`sqlite` 写入数据库文件。 |
| `path` | `<harness home>/auth.sqlite` | SQLite 数据库路径，或 `:memory:` 表示进程内数据库。缺失的父目录与文件本身按 owner-only（`0700`/`0600`）创建。内存后端忽略此字段。 |
| `users` | `[]` | 在此声明的账号，见[账号](#accounts)。 |
| `sync` | `create` | `users` 与已存账号的相会方式：`create` 只补齐缺失账号、不改动已有账号；`update` 还替换已存密码哈希。 |
| `cookieMaxAgeDays` | `7` | 浏览器会话的绝对有效期。Cookie 不会续期，会话在该期限到达时结束。 |
| `loginPath` | `/login` | 登录页的绝对路径。把 GUI 挂在路径前缀下的部署可改写它，但 `/logout` 保持固定。 |
| `adminPath` | `/admin/users` | 管理员账号页面，须与登录和登出路径不同。 |
| `adminPageSize` | `50` | 管理页面每页账号数，范围为 1–200。 |

切换存储介质只需改一个字段。从 `memory` 切到 `sqlite` 时，下一次激活会把配置中的账号写入新库；切回 `memory` 会丢弃写入数据库的全部账号。

### 失败窗口

同一请求来源在五分钟内被拒绝十次后，该来源需要等完窗口剩余时间；登录成功会清空计数。这些上限固定在本包内而不做成配置，因为能放宽它们的部署等于没有选择防爆破策略。位于反向代理之后时，来源是代理的地址，一个访客的失败会被所有访客共享；公网部署请只接受你控制的反向代理，或直接暴露监听端口。

<a id="accounts"></a>
## 账号

`users` 的每一项包含 `username`，以及下列恰好一项：

| 键 | 含义 |
|---|---|
| `password` | 明文密码，在进入任何存储前用 scrypt（N=16384、r=8、p=1、16 字节盐）哈希。 |
| `passwordHash` | 由本包哈希生成的记录，供不能保存明文的配置使用。 |

同时声明两者或两者都未声明的条目会让激活失败，并在消息中点名该账号。`sync: create` 从不改写已存账号，因此运行时写入的密码可跨重启保留；若要在 `create` 下修改密码，请删除该行，或用一次 `update` 激活。

对不存在的用户名的登录仍会对一条固定的诱饵记录执行一次 scrypt 校验，因此响应内容与耗时不会暴露哪些账号存在。

### 管理员账号

在配置账号上设置 `role: admin` 即可允许账号管理；省略角色时默认为 `user`。`sync: update` 用配置中的角色和密码替换对应存储值；`sync: create` 保持已有记录不变。旧 SQLite 账号通过事务升级到 schema version 1，角色为 `user`；要提升现有账号权限，须设置其配置角色并以 `sync: update` 激活一次。遇到更高数据库版本时拒绝打开，不会降级。

管理员从 `/login` 登录后进入 `adminPath`，除非请求指定了本地 `next` 目标。管理员可以分页查看账号列表，并提交用户名、密码和确认密码。服务端始终创建 `user` 角色，要求有效管理员会话及绑定该会话的 CSRF 令牌，且不会覆盖重复用户名。用户名为不含控制字符的 1–128 个字符，密码为 8–1024 个字符。响应不会包含密码或哈希。新账号可立即登录，SQLite 中的账号跨重启保留。普通用户读取或写入管理页面均收到 HTTP 403。

此角色区分保护共享同一 Host 的可信成员之间的账号管理 HTTP 路由，不隔离 Session、设置、凭据、文件访问或工具；能够通过这些共享能力修改 Host 配置或数据库的用户仍属于可信操作者。管理页面根据 `Accept-Language` 显示中文或英文，登录页继续使用双语文案。

<a id="understand-the-implementation"></a>
## 实现说明

<details>
<summary>Implementation internals — click to expand</summary>

激活时打开账号介质、应用配置中的账号、读取或创建签名密钥，并注册一个 `AuthenticationProvider`。该 Provider 用与 Token Provider 相同的方式推导请求 authority——纯 HTTP 下为 `url.host`，TLS 下为 `url.origin`——取出以它命名的 Cookie，校验 HMAC-SHA256 签名、内嵌的 authority 与过期时间，然后返回登录时创建的 Peer。

一次浏览器登录拥有一个 `owner` principal 的 Connection Peer，在其第一个被接纳的请求上创建，并被复用到会话过期或登出为止。已登出的 nonce 会一直被拒绝到它的 Cookie 本该过期，因此登出并不只是清除浏览器 Cookie。重启不会终止未到期的会话，因为签名密钥与账号介质都比进程存活更久；重启会丢弃 Peer 对象，它们在下一个被接纳的请求上重建。

登录页和管理页均不含脚本与外部资源，因此随附的 `Content-Security-Policy`（`default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'`）无需例外。每个插入值都经过 HTML 转义。`Referrer-Policy: same-origin` 保留浏览器表单的同源 `Origin` 请求头，使请求通过来源校验，同时不向其他来源发送 Referer。卸载时会等待正在处理的表单请求结束再关闭数据库，并阻止尚未完成的账号创建提交。

签名密钥是每个 Harness home 的一条凭据记录，由该 home 的所有会话共享。Cookie 名为 `dsh-pwd-` 加 authority 的摘要，因此同一主机名上不同端口的两个 Host 签发的 Cookie 可在同一浏览器中共存。

</details>

-----

<a id="further-exploration"></a>
## 延伸阅读

- [`dsh-host-authentication-token`](../authentication-token/README.zh.md) —— 本包替代的启动 Token Provider，以及两者共用的 Cookie 与 authority 规则。
- [`dsh-client-connection`](../../client/connection/README.zh.md) —— 本包注册所用的 `connection.authentication` 校验器注册表。
- [Web 服务器子系统](../../../docs/subsystems/web-server.zh.md) —— 路由、授权策略与请求瀑布。

<a id="model-experience"></a>
## 模型体验

无：本包认证 HTTP 调用方并渲染登录页，不注册工具、提示词段落或 Session 事件。

#### KV Cache effect

无直接影响。

## 已知限制与待办

<a id="known-limitations-and-deferred-work"></a>

- 每次登录都是 `owner` principal。门禁决定谁可以访问该 Host，不在其内区分用户；两个账号看到相同的 Session、设置与凭据。
- 管理员通过服务端渲染页面创建普通账号；浏览器中不提供改密、自助注册、删除账号或提升管理员权限的操作。
- 登出状态保存在进程内存中，因此重启前已登出的 Cookie 在过期前会重新可用。
- 失败窗口以 socket 地址为键，位于反向代理之后时那是代理的地址。
- 登录页携带固定的中英双语文案，不跟随 Client 语言。

<a id="dev-note"></a>
### 开发备注

无。
