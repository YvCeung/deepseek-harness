---
description: "Account and password login for a network-exposed Web GUI: a server-rendered form, scrypt account records in memory or SQLite, and authority-scoped signed Cookies."
kind: "package-reference"
---

# @deepseek-ai/dsh-host-authentication-password

English | [中文](README.zh.md)

## Summary

Replaces the launch-token provider with an account gate: an anonymous `/login` route renders a form, a successful attempt signs an authority-scoped Cookie, and every later request carrying that Cookie is admitted as the Host's owner. Accounts live in memory or in SQLite, chosen by one configuration field. Use this package when the Web GUI listens on a network address and the launch URL would otherwise be the only thing standing between visitors and the Host.

## Table of Contents

- [Use this package](#use-this-package)
- [Configuration](#configuration)
- [Accounts](#accounts)
- [Understand the implementation](#understand-the-implementation)
- [Further Exploration](#further-exploration)
- [Model Experience](#model-experience)
- [Known Limitations and Deferred Work](#known-limitations-and-deferred-work)
- [Dev Note](#dev-note)

-----

<a id="use-this-package"></a>
## Use this package

Mount this function plugin beside Connection and Credentials, in place of `@deepseek-ai/dsh-host-authentication-token`. Both register a `connection.authentication` verifier and both own the index route, so a composition runs exactly one of them. The `web` profile mounts the token provider from [`dsh-web-app`](../../bundle/web-app/README.md); disable that row and insert this one in the profile's own patch file:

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

The profile re-reads its patch on a reload; without HMR the next `dsh web` applies it. Installing the package itself into the profile is the usual `dsh plugin --profile web add` write.

The plugin needs `ctx.credentials` for its Cookie signing secret. That record (`host-authentication-password/browser-session`, kind `grant`) is created on first activation, so a restart keeps every issued Cookie valid.

### Routes and redirects

| Route | Answer |
|---|---|
| `GET`/`HEAD` `/login` | The form, or a redirect to `./` when the request already carries a valid Cookie. |
| `POST` `/login` | The form with a failure message, a redirect on success with the new Cookie, `415` for another content type, `413` for a body over 8 KiB, and `429` while a source waits out its failure window. |
| `GET`/`HEAD` `/logout` | Clears the Cookie, revokes the session's Peer, and redirects to the login page. |

Any other `GET` or `HEAD` request whose `Accept` header names `text/html` is redirected to the login page while it carries no valid Cookie, so a browser navigation lands there instead of on an unauthorized page. Asset, API, and upgrade requests are left to the routes that own them; they answer `401` without a Cookie.

```text
GET /sessions/1 -> 303 /login?next=%2Fsessions%2F1
POST /login     -> 303 /sessions/1  + Set-Cookie
GET /           -> 200 (the application)
```

`next` is only honoured when it is a local absolute path; anything else falls back to `/`.

<a id="configuration"></a>
## Configuration

| Field | Default | Meaning |
|---|---|---|
| `backend` | `sqlite` | `memory` keeps accounts in the process and loses them at exit; `sqlite` stores them in a database file. |
| `path` | `<harness home>/auth.sqlite` | SQLite database path, or `:memory:` for an in-process database. Missing parent directories and the file itself are created owner-only (`0700`/`0600`). Ignored by the memory backend. |
| `users` | `[]` | Accounts declared here; see [Accounts](#accounts). |
| `sync` | `create` | How `users` meets a stored account: `create` adds missing ones and leaves existing ones untouched, `update` also replaces a stored password hash. |
| `cookieMaxAgeDays` | `7` | Absolute browser session lifetime. A Cookie is never renewed, so a session ends at that deadline. |
| `loginPath` | `/login` | Absolute path of the login page. A deployment that serves the GUI under a prefix can move it, but `/logout` stays fixed. |
| `adminPath` | `/admin/users` | Administrator account page; must differ from the login and logout paths. |
| `adminPageSize` | `50` | Accounts per administration page, from 1 to 200. |

Switching medium is one field. Moving from `memory` to `sqlite` seeds the configured accounts into the new database on the next activation; moving back discards every account written to the database.

### Failure window

Ten refused attempts from one request source within five minutes make that source wait out the rest of the window; a successful login clears it. The limits are fixed in this package rather than configured, because a deployment that can widen them has not chosen a brute-force policy. Behind a reverse proxy the source is the proxy's address, so one visitor's failures are shared by every visitor; restrict public deployments to a proxy you control, or expose the listener directly.

<a id="accounts"></a>
## Accounts

Each entry of `users` carries `username` and exactly one of:

| Key | Meaning |
|---|---|
| `password` | Plaintext password, hashed with scrypt (N=16384, r=8, p=1, 16-byte salt) before it reaches any store. |
| `passwordHash` | A record produced by this package's hashing, for configuration that must not hold the plaintext. |

An entry that declares both or neither fails activation with a message naming the account. `sync: create` never rewrites a stored account, so a password written at runtime survives a restart; to change a password with `create`, delete the row or switch to `update` for one activation.

A login for a name that does not exist still runs one scrypt verification against a fixed decoy record, so the response and its timing do not reveal which accounts exist.

### Administrator accounts

Set `role: admin` on a configured account to allow account management; omitted roles default to `user`. With `sync: update`, configured roles and passwords replace the corresponding stored values. With `sync: create`, existing records remain unchanged. Legacy SQLite accounts migrate transactionally to schema version 1 with role `user`; to promote an existing account, set its configured role and use `sync: update` for one activation. Later schema versions are refused rather than downgraded.

Administrators sign in at `/login` and land on `adminPath` unless a local `next` destination was requested. They can view a paginated account list and submit a username, password, and confirmation. The server always creates role `user`, requires a live administrator session and a session-bound CSRF token, and never replaces a duplicate username. Usernames contain 1–128 characters without control characters; passwords contain 8–1024 characters. Passwords and hashes are omitted from responses. New accounts can sign in immediately and persist in SQLite across restarts. Ordinary users receive HTTP 403 for both administration reads and writes.

This role distinction protects account-management HTTP routes for trusted collaborators sharing one Host. It does not isolate Sessions, settings, credentials, filesystem access, or tools; users who can edit Host configuration or the database through those shared capabilities remain trusted operators. The administration page follows English or Chinese `Accept-Language`; the login page remains bilingual.

<a id="understand-the-implementation"></a>
## Understand the implementation

<details>
<summary>Implementation internals — click to expand</summary>

Activation opens the account medium, applies the configured accounts, reads or creates the signing secret, and registers one `AuthenticationProvider`. The provider derives the request authority the same way the token provider does — `url.host` under plain HTTP, `url.origin` under TLS — finds the Cookie named after it, verifies the HMAC-SHA256 signature and the embedded authority and expiry, and returns the Peer that login created.

One browser login owns one Connection Peer with the `owner` principal, created on its first admitted request and reused until the session expires or signs out. A signed-out nonce stays refused until its Cookie would have expired, so clearing the browser Cookie is not the only effect of signing out. A restart does not cancel outstanding sessions, because both the signing secret and the account medium outlive the process; it does drop the Peer objects, which are recreated on the next admitted request.

Login and administration pages carry no script or external asset, so the packaged `Content-Security-Policy` (`default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'`) needs no exception. Every interpolated value is HTML-escaped. `Referrer-Policy: same-origin` preserves the browser form's same-origin `Origin` header for request admission while withholding referrers from other origins. Unloading waits for active form handlers before closing the database and prevents pending account creation from committing.

The signing secret is one credential record per Harness home, shared by every session of that home. The Cookie name is `dsh-pwd-` followed by a digest of the authority, so two Hosts on one hostname — different ports — issue Cookies that coexist in one browser.

</details>

-----

<a id="further-exploration"></a>
## Further Exploration

- [`dsh-host-authentication-token`](../authentication-token/README.md) — the launch-token provider this package replaces, and the Cookie and authority rules it shares.
- [`dsh-client-connection`](../../client/connection/README.md) — `connection.authentication`, the verifier registry this package registers on.
- [Web server subsystem](../../../docs/subsystems/web-server.md) — routes, authorization policies, and the request waterfall.

<a id="model-experience"></a>
## Model Experience

None, as the package authenticates HTTP callers and renders a login page without registering a tool, prompt section, or Session event.

#### KV Cache effect

No direct effect.

## Known Limitations and Deferred Work

<a id="known-limitations-and-deferred-work"></a>

- Every login is the `owner` principal. The gate decides who may reach this Host; it does not separate Users inside it, and two accounts see the same Sessions, settings, and credentials.
- Administrators create ordinary accounts through the server-rendered page; there is no password-change page, self-service registration, account deletion, or administrator promotion in the browser.
- Sign-out state lives in process memory, so a signed-out Cookie becomes usable again across a restart until it expires.
- The failure window keys on the socket address, which is the reverse proxy's address behind one.
- The login page carries fixed bilingual English and Chinese copy; it does not follow the Client locale.

<a id="dev-note"></a>
### Dev Note

None.
